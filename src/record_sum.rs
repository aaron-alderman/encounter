// Metered fast paths for record-valued numeric folds.
// The interpreter remains responsible for every nonmatching program or value.
use super::{Env, Expr, Meter, Map, Step, Value, numeric_input, numeric_result, reference, truth};

fn binding(expr: &Expr, name: &str) -> bool {
    matches!(expr, Expr::Ref(path) if path.as_slice() == [name])
}

fn operator<'a>(expr: &'a Expr, name: &str) -> Option<&'a [Expr]> {
    match expr {
        Expr::Apply(op, args) if op == name => Some(args),
        _ => None,
    }
}

fn field<'a>(expr: &'a Expr, row: &str) -> Option<&'a str> {
    let Expr::Ref(path) = expr else { return None; };
    let [binding, field] = path.as_slice() else { return None; };
    (binding == row).then_some(field)
}

fn histogram_fields<'a>(row: &str, accumulator: &str, initial: &Expr, body: &'a [Step], yielded: &Expr) -> Option<(&'a str, &'a str)> {
    if !matches!(initial, Expr::Record(fields) if fields.is_empty()) { return None; }
    let [
        Step::Let(previous, lookup),
        Step::Let(defaulted, choose),
        Step::Port { name, args: Expr::Record(args), into },
    ] = body else { return None; };
    if name != "record.put" || !binding(yielded, into) { return None; }
    let names = [row, accumulator, previous.as_str(), defaulted, into];
    if names.iter().enumerate().any(|(index, name)| names[..index].contains(name)) { return None; }

    let [record, key] = operator(lookup, "at")? else { return None; };
    let key_field = field(key, row)?;
    let [condition, when_found, zero] = operator(choose, "if")? else { return None; };
    if !binding(record, accumulator) || !binding(condition, previous) || !binding(when_found, previous)
        || !matches!(zero, Expr::Literal(value) if value.as_f64()==Some(0.0))
    { return None; }

    let [(record_name, record), (key_name, key), (value_name, value)] = args.as_slice() else { return None; };
    if record_name != "record" || key_name != "key" || value_name != "value"
        || !binding(record, accumulator) || field(key, row)? != key_field
    { return None; }
    let [prior, added] = operator(value, "add")? else { return None; };
    if !binding(prior, defaulted) { return None; }
    Some((key_field, field(added, row)?))
}

fn rows<'a>(input: &Expr, env: &'a Env) -> Option<&'a [Value]> {
    let Expr::Ref(path) = input else { return None; };
    reference(path, env).ok()??.as_array().map(Vec::as_slice)
}

fn histogram(rows: &[Value], key_field: &str, value_field: &str, meter: &mut Meter) -> Option<Value> {
    // The fold step itself is already charged. Its two operands cost one each.
    // Each iteration costs 4 for each let, 7 for record.put, and 1 for yield.
    let cost = rows.len().checked_mul(16)?.checked_add(2)?;
    if meter.remaining() < cost { return None; }
    let mut sums = Map::new();
    for row in rows {
        if super::is_absent(row) { return None; }
        let key = row.get(key_field)?.as_str()?;
        if key.contains('\0') { return None; }
        let value = row.get(value_field)?.as_f64()?;
        let previous = sums.get(key).map_or(0.0, numeric_input);
        let total = numeric_result(previous + value).ok()?;
        if let Some(slot) = sums.get_mut(key) {
            *slot = total;
        } else {
            sums.insert(key.to_owned(), total);
        }
    }
    meter.charge(cost).ok()?;
    Some(Value::Object(sums))
}

struct CountSum<'a> {
    count: &'a str,
    total: &'a str,
    condition: &'a str,
    value: &'a str,
}

fn count_sum_shape<'a>(
    row: &str, accumulator: &str, initial: &'a Expr, body: &'a [Step], yielded: &Expr,
) -> Option<CountSum<'a>> {
    let Expr::Record(initial) = initial else { return None; };
    let [(count, Expr::Literal(count_zero)), (total, Expr::Literal(total_zero))] = initial.as_slice()
        else { return None; };
    if count == total || count_zero.as_i64() != Some(0) || total_zero.as_i64() != Some(0) {
        return None;
    }

    let [Step::Let(next, carry), Step::When(condition, update)] = body else { return None; };
    if row == accumulator || row == next || accumulator == next
        || !binding(carry, accumulator) || !binding(yielded, next)
    {
        return None;
    }
    let [Step::Let(updated, Expr::Record(fields))] = update.as_slice() else { return None; };
    let [(updated_count, count_expr), (updated_total, total_expr)] = fields.as_slice()
        else { return None; };
    if updated != next || updated_count != count || updated_total != total {
        return None;
    }
    let [prior_count, Expr::Literal(one)] = operator(count_expr, "add")?
        else { return None; };
    let [prior_total, added] = operator(total_expr, "add")? else { return None; };
    if one.as_i64() != Some(1) || field(prior_count, accumulator)? != count
        || field(prior_total, accumulator)? != total
    {
        return None;
    }
    Some(CountSum { count, total, condition: field(condition, row)?, value: field(added, row)? })
}

fn count_sum(rows: &[Value], shape: CountSum<'_>, meter: &mut Meter) -> Option<Value> {
    // The fold dispatch is already charged. Reading the list and creating
    // the initial record cost four. Each row costs five, plus eight if the
    // update executes (let, record and two three-node additions).
    let base_cost = rows.len().checked_mul(5)?.checked_add(4)?;
    if meter.remaining() < base_cost { return None; }

    // In this range, the interpreter's f64 additions and conversion to and
    // from JSON integers are exact. Other values take the original path.
    const MAX_EXACT: u64 = (1 << 53) - 1;
    let mut count = 0_i64;
    let mut total = 0_i64;
    for row in rows {
        if super::is_absent(row) { return None; }
        let fields = row.as_object()?;
        if fields.get(shape.condition).is_some_and(truth) {
            let value = fields.get(shape.value)?.as_i64()?;
            if value.unsigned_abs() > MAX_EXACT { return None; }
            total = total.checked_add(value)?;
            if total.unsigned_abs() > MAX_EXACT { return None; }
            count = count.checked_add(1)?;
        }
    }
    if count.unsigned_abs() > MAX_EXACT { return None; }
    let update_cost = usize::try_from(count).ok()?.checked_mul(8)?;
    let cost = base_cost.checked_add(update_cost)?;
    if meter.remaining() < cost { return None; }

    let mut result = Map::new();
    result.insert(shape.count.to_owned(), Value::from(count));
    result.insert(shape.total.to_owned(), Value::from(total));
    meter.charge(cost).ok()?;
    Some(Value::Object(result))
}

pub(super) fn fold(
    input: &Expr, row: &str, accumulator: &str, initial: &Expr, body: &[Step],
    yielded: &Expr, env: &Env, meter: &mut Meter,
) -> Option<Value> {
    if let Some((key, value)) = histogram_fields(row, accumulator, initial, body, yielded) {
        return histogram(rows(input, env)?, key, value, meter);
    }
    let shape = count_sum_shape(row, accumulator, initial, body, yielded)?;
    count_sum(rows(input, env)?, shape, meter)
}
