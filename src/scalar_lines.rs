// An admitted JSON-lines entry can execute a small pure scalar process
// directly in indexed slots. Unrecognised entries use the source evaluator.
use super::{
    Expr, Meter, Step, absent, calculate_numbers, join_part, js_space, js_string, list,
    lookup_member, numeric_input, numeric_result, reference_path, source_v2, surface_equal, text, truth,
};
use crate::{Result, compat_value, fail};
use serde_json::Value;
use std::{borrow::Cow, collections::BTreeMap, sync::Arc};

const SLOTS: usize = 16;

pub(crate) struct LinePlan {
    body: Vec<Instruction>,
    result: usize,
    json_input: bool,
    datasets: Arc<BTreeMap<String, Value>>,
}

enum Instruction {
    Let(usize, Operand),
    When(Operand, Vec<Instruction>),
    Calculate(usize, &'static str, Vec<Operand>),
    Assert(Operand, String),
    Fold {
        input: Operand,
        item: usize,
        accumulator: usize,
        initial: Operand,
        yielded: Operand,
        into: usize,
    },
    Port(usize, Port, Vec<Operand>),
}

enum Port { Trim, LowerCase, Data, Join }

enum Operand {
    Ref(usize, Vec<String>),
    Literal(Value),
    Equal(Box<Operand>, Box<Operand>),
    Not(Box<Operand>),
    Apply(Pure, Vec<Operand>),
}

#[derive(Clone, Copy)]
enum Pure {
    SurfaceEqual, At(bool), Or, If, Count, Includes, List, Add, Concat, Calculate,
}

impl Pure {
    fn named(name: &str, arity: usize) -> Option<Self> {
        Some(match (name, arity) {
            ("surface.eq", 2) => Self::SurfaceEqual,
            ("at", 2) => Self::At(false),
            ("surface.at", 2) => Self::At(true),
            ("or", _) => Self::Or,
            ("if", 3) => Self::If,
            ("count", 1) => Self::Count,
            ("includes", 2) => Self::Includes,
            ("list", _) => Self::List,
            ("add", 2) => Self::Add,
            ("concat", _) => Self::Concat,
            (source_v2::CALCULATE, 3) => Self::Calculate,
            _ => return None,
        })
    }
}

enum Slot<'a> {
    Borrowed(&'a Value),
    Scalar(Value),
}

impl Slot<'_> {
    fn value(&self) -> &Value {
        match self {
            Self::Borrowed(value) => value,
            Self::Scalar(value) => value,
        }
    }

    fn into_value(self) -> Value {
        match self {
            Self::Borrowed(value) => value.clone(),
            Self::Scalar(value) => value,
        }
    }
}

fn arguments<'a>(record: &'a Expr, names: &[&str]) -> Option<impl Iterator<Item = &'a Expr>> {
    let Expr::Record(fields) = record else { return None; };
    if !fields.iter().map(|(name, _)| name.as_str()).eq(names.iter().copied()) { return None; }
    Some(fields.iter().map(|(_, value)| value))
}

fn ref_is(expression: &Expr, name: &str) -> bool {
    matches!(expression, Expr::Ref(path) if path.as_slice() == [name])
}

impl LinePlan {
    pub(super) fn compile(
        processes: &BTreeMap<String, Vec<Step>>,
        datasets: Arc<BTreeMap<String, Value>>,
    ) -> Option<Self> {
        let entry = processes.get("cli.main")?;
        let (steps, inherited) = Self::json_wrapper(processes, entry).unwrap_or((entry, None));
        let mut slots = BTreeMap::from([("eventInput", 0)]);
        collect_slots(steps, &mut slots)?;
        if inherited.is_some_and(|name| slots.contains_key(name)) { return None; }
        Some(Self {
            body: compile_steps(steps, &slots)?, result: *slots.get("result")?,
            json_input: inherited.is_some(), datasets,
        })
    }

    fn json_wrapper<'a>(
        processes: &'a BTreeMap<String, Vec<Step>>, entry: &'a [Step],
    ) -> Option<(&'a [Step], Option<&'a str>)> {
        let [Step::Port { name: parse, args: parse_args, into: parsed },
             Step::Port { name: call, args: call_args, into: output }] = entry
        else { return None; };
        if parse != "json.parse" || call != "kernel.invoke" || output != "result"
            || matches!(parsed.as_str(), "eventInput" | "result")
        { return None; }
        let Expr::Apply(at, args) = arguments(parse_args, &["text"])?.next()? else { return None; };
        let [line, Expr::Literal(index)] = args.as_slice() else { return None; };
        if at != "at" || !ref_is(line, "eventInput") || index.as_u64() != Some(0) { return None; }
        let mut args = arguments(call_args, &["query", "input"])?;
        let Expr::Literal(Value::String(target)) = args.next()? else { return None; };
        if !ref_is(args.next()?, parsed) { return None; }

        Some((processes.get(target)?, Some(parsed)))
    }

    pub(crate) fn run(&self, line: &str, meter: &mut Meter) -> Result<Value> {
        let input = if self.json_input {
            charge_nodes(meter, 5)?; // Step, record, at, input reference and index.
            meter.charge(line.len())?;
            let parsed = serde_json::from_str(line)?;
            compat_value::external(&parsed)?;
            charge_nodes(meter, 4)?; // Step, record, query and argument reference.
            parsed
        } else {
            Value::Array(vec![Value::String(line.to_owned())])
        };
        let mut slots = [const { None }; SLOTS];
        slots[0] = Some(Slot::Borrowed(&input));
        execute(&self.body, &mut slots, &self.datasets, meter)?;
        slots[self.result].take().map(Slot::into_value).ok_or_else(|| fail("missing result"))
    }
}

fn collect_slots<'a>(steps: &'a [Step], slots: &mut BTreeMap<&'a str, usize>) -> Option<()> {
    for step in steps {
        let name = match step {
            Step::Let(name, _) | Step::Port { into: name, .. } => name,
            Step::Fold { item, accumulator, into, body, .. } if body.is_empty() && item != accumulator => {
                for name in [item, accumulator, into] {
                    let index = slots.len();
                    slots.entry(name).or_insert(index);
                }
                if slots.len() > SLOTS { return None; }
                continue;
            }
            Step::When(_, body) => { collect_slots(body, slots)?; continue; }
            Step::Assert(..) => continue,
            _ => return None,
        };
        let index = slots.len();
        slots.entry(name).or_insert(index);
        if slots.len() > SLOTS { return None; }
    }
    Some(())
}

fn operand(expr: &Expr, slots: &BTreeMap<&str, usize>) -> Option<Operand> {
    Some(match expr {
        Expr::Ref(path) => Operand::Ref(*slots.get(path.first()?.as_str())?, path.clone()),
        Expr::Literal(value) if !value.is_array() && !value.is_object() => Operand::Literal(value.clone()),
        Expr::Apply(op, args) if op == "eq" && args.len() == 2 =>
            Operand::Equal(Box::new(operand(&args[0], slots)?), Box::new(operand(&args[1], slots)?)),
        Expr::Apply(op, args) if op == "not" && args.len() == 1 =>
            Operand::Not(Box::new(operand(&args[0], slots)?)),
        Expr::Apply(op, args) => Operand::Apply(Pure::named(op, args.len())?,
            args.iter().map(|arg| operand(arg, slots)).collect::<Option<_>>()?),
        _ => return None,
    })
}

fn compile_steps(steps: &[Step], slots: &BTreeMap<&str, usize>) -> Option<Vec<Instruction>> {
    steps.iter().map(|step| Some(match step {
        Step::Let(name, rhs) => Instruction::Let(*slots.get(name.as_str())?, operand(rhs, slots)?),
        Step::When(condition, body) => Instruction::When(operand(condition, slots)?, compile_steps(body, slots)?),
        Step::Port { name, args, into } if name == "number.calculate" => {
            let mut args = arguments(args, &["operation", "values"])?;
            let Expr::Literal(Value::String(operation)) = args.next()? else { return None; };
            let (operation, count) = match operation.as_str() {
                "subtract" => ("subtract", 2),
                "divide" => ("divide", 2),
                "multiply" => ("multiply", 2),
                "round" => ("round", 1),
                _ => return None,
            };
            let Expr::Apply(list, values) = args.next()? else { return None; };
            if list != "list" || values.len() != count { return None; }
            Instruction::Calculate(*slots.get(into.as_str())?, operation,
                values.iter().map(|value| operand(value, slots)).collect::<Option<_>>()?)
        }
        Step::Assert(condition, message) => Instruction::Assert(operand(condition, slots)?, message.clone()),
        Step::Fold { items, item, accumulator, initial, yielded, into, body } if body.is_empty() => Instruction::Fold {
            input: operand(items, slots)?, item: *slots.get(item.as_str())?, accumulator: *slots.get(accumulator.as_str())?,
            initial: operand(initial, slots)?, yielded: operand(yielded, slots)?, into: *slots.get(into.as_str())?,
        },
        Step::Port { name, args, into } => {
            let (port, fields): (_, &[_]) = match name.as_str() {
                "text.trim" => (Port::Trim, &["value"]),
                "text.lowerCase" => (Port::LowerCase, &["value"]),
                "application.data" => (Port::Data, &["name"]),
                "text.join" => (Port::Join, &["values", "separator"]),
                _ => return None,
            };
            Instruction::Port(*slots.get(into.as_str())?, port, arguments(args, fields)?
                .map(|arg| operand(arg, slots)).collect::<Option<_>>()?)
        }
        _ => return None,
    })).collect()
}

fn charge_nodes(meter: &mut Meter, count: usize) -> Result<()> {
    if meter.remaining() >= count { return meter.charge(count); }
    // Preserve the remaining balance when the original unit charges refuse.
    for _ in 0..count { meter.charge(1)?; }
    Ok(())
}

fn evaluate<'a>(operand: &'a Operand, slots: &[Option<Slot<'a>>; SLOTS], meter: &mut Meter) -> Result<Slot<'a>> {
    meter.charge(1)?;
    Ok(match operand {
        Operand::Ref(index, path) => {
            let source = slots[*index].as_ref().ok_or_else(|| fail(format!("unknown binding {}", path[0])))?;
            let missing = || Slot::Scalar(absent());
            match source {
                Slot::Borrowed(value) => reference_path(path, value)?.map(Slot::Borrowed).unwrap_or_else(missing),
                Slot::Scalar(value) => reference_path(path, value)?.map(|value| Slot::Scalar(value.clone())).unwrap_or_else(missing),
            }
        }
        Operand::Literal(value) => Slot::Borrowed(value),
        Operand::Equal(left, right) => {
            let left = evaluate(left, slots, meter)?;
            let right = evaluate(right, slots, meter)?;
            let (left, right) = (left.value(), right.value());
            Slot::Scalar(Value::Bool(if left.is_number() && right.is_number() {
                left.as_f64() == right.as_f64()
            } else { left == right }))
        }
        Operand::Not(input) => Slot::Scalar(Value::Bool(!truth(evaluate(input, slots, meter)?.value()))),
        Operand::Apply(op, args) => return apply(*op, args, slots, meter),
    })
}

fn apply<'a>(op: Pure, args: &'a [Operand], slots: &[Option<Slot<'a>>; SLOTS], meter: &mut Meter) -> Result<Slot<'a>> {
    let get = |index: usize, meter: &mut Meter| evaluate(&args[index], slots, meter);
    Ok(Slot::Scalar(match op {
        Pure::SurfaceEqual => Value::Bool(surface_equal(get(0, meter)?.value(), get(1, meter)?.value())?),
        Pure::At(surface) => {
            let collection = get(0, meter)?;
            let key = get(1, meter)?;
            match collection {
                Slot::Borrowed(value) => return Ok(match lookup_member(value, key.value(), surface)? {
                    Cow::Borrowed(value) => Slot::Borrowed(value),
                    Cow::Owned(value) => Slot::Scalar(value),
                }),
                Slot::Scalar(value) => lookup_member(&value, key.value(), surface)?.into_owned(),
            }
        }
        Pure::Or => {
            let mut first = Slot::Scalar(Value::Null);
            for arg in args {
                let value = evaluate(arg, slots, meter)?;
                if !truth(first.value()) && truth(value.value()) { first = value; }
            }
            return Ok(first);
        }
        Pure::If => return get(if truth(get(0, meter)?.value()) { 1 } else { 2 }, meter),
        Pure::Count => {
            let input = get(0, meter)?;
            if let Some(text) = input.value().as_str() { Value::from(text.encode_utf16().count()) }
            else if let Some(list) = input.value().as_array() { Value::from(list.len()) }
            else { absent() }
        }
        Pure::Includes => {
            let input = get(0, meter)?;
            let item = get(1, meter)?;
            Value::Bool(if let Some(text) = input.value().as_str() {
                text.contains(&js_string(item.value()))
            } else { list(input.value())?.contains(item.value()) })
        }
        Pure::List => Value::Array(args.iter()
            .map(|arg| evaluate(arg, slots, meter).map(Slot::into_value)).collect::<Result<_>>()?),
        Pure::Add => numeric_result(numeric_input(get(0, meter)?.value()) + numeric_input(get(1, meter)?.value()))?,
        Pure::Concat => {
            let mut output = String::new();
            for arg in args {
                let value = evaluate(arg, slots, meter)?;
                if let Some(text) = value.value().as_str() { output.push_str(text); }
                else { output.push_str(&join_part(value.value())); }
            }
            Value::String(output)
        }
        Pure::Calculate => {
            let operation = get(0, meter)?;
            let operation = text(operation.value())?;
            let left = get(1, meter)?;
            let right = get(2, meter)?;
            calculate_numbers(operation, &[numeric_input(left.value()), numeric_input(right.value())])?
        }
    }))
}

fn fold<'a>(
    rows: impl Iterator<Item = Slot<'a>>, slots: &mut [Option<Slot<'a>>; SLOTS],
    item: usize, accumulator: usize, mut value: Slot<'a>, yielded: &'a Operand, meter: &mut Meter,
) -> Result<Slot<'a>> {
    let old_item = slots[item].take();
    let old_accumulator = slots[accumulator].take();
    for row in rows {
        slots[item] = Some(row);
        slots[accumulator] = Some(value);
        value = evaluate(yielded, slots, meter)?;
    }
    slots[item] = old_item;
    slots[accumulator] = old_accumulator;
    Ok(value)
}

fn execute<'a>(
    instructions: &'a [Instruction], slots: &mut [Option<Slot<'a>>; SLOTS],
    datasets: &'a BTreeMap<String, Value>, meter: &mut Meter,
) -> Result<()> {
    for instruction in instructions {
        meter.charge(1)?;
        match instruction {
            Instruction::Let(into, rhs) => slots[*into] = Some(evaluate(rhs, slots, meter)?),
            Instruction::When(condition, body) => {
                if truth(evaluate(condition, slots, meter)?.value()) { execute(body, slots, datasets, meter)?; }
            }
            Instruction::Calculate(into, operation, args) => {
                charge_nodes(meter, 3)?; // Record, operation literal and list.
                let mut values = [0.0; 2];
                for (value, arg) in values.iter_mut().zip(args) {
                    *value = numeric_input(evaluate(arg, slots, meter)?.value());
                }
                slots[*into] = Some(Slot::Scalar(calculate_numbers(operation, &values[..args.len()])?));
            }
            Instruction::Assert(condition, message) => {
                if !truth(evaluate(condition, slots, meter)?.value()) { return Err(fail(message.clone())); }
            }
            Instruction::Fold { input, item, accumulator, initial, yielded, into } => {
                let input = evaluate(input, slots, meter)?;
                let initial = evaluate(initial, slots, meter)?;
                let output = match input {
                    Slot::Borrowed(value) => fold(list(value)?.iter().map(Slot::Borrowed),
                        slots, *item, *accumulator, initial, yielded, meter)?,
                    Slot::Scalar(value) => {
                        list(&value)?;
                        let Value::Array(values) = value else { unreachable!("validated list") };
                        fold(values.into_iter().map(Slot::Scalar),
                            slots, *item, *accumulator, initial, yielded, meter)?
                    }
                };
                slots[*into] = Some(output);
            }
            Instruction::Port(into, port, args) => {
                meter.charge(1)?; // Argument record.
                let first = evaluate(&args[0], slots, meter)?;
                let value = match port {
                    Port::Trim => Slot::Scalar(Value::String(text(first.value())?.trim_matches(js_space).to_owned())),
                    Port::LowerCase => Slot::Scalar(Value::String(text(first.value())?.to_lowercase())),
                    Port::Data => {
                        let name = text(first.value())?;
                        Slot::Borrowed(datasets.get(name).ok_or_else(|| fail(format!("unknown application dataset {name}")))?)
                    }
                    Port::Join => {
                        let separator = evaluate(&args[1], slots, meter)?;
                        let list = list(first.value())?;
                        let separator = text(separator.value())?;
                        let mut output = String::new();
                        for (index, value) in list.iter().enumerate() {
                            if index > 0 { output.push_str(separator); }
                            if let Some(value) = value.as_str() { output.push_str(value); }
                            else { output.push_str(&join_part(value)); }
                        }
                        Slot::Scalar(Value::String(output))
                    }
                };
                slots[*into] = Some(value);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::Programme;
    use serde_json::json;
    use std::collections::BTreeSet;

    const SOURCE: &str = r#"process-module "temple/surface-process-module/1"

process scalar:
  let sample = $eventInput.sample
  let result = null
  when $sample:
    port number.calculate { operation = "subtract"; values = list($sample.high, $sample.low) } → difference
    when not(eq($difference, 0)):
      port number.calculate { operation = "divide"; values = list($difference, $sample.divisor) } → result

process cli.main:
  port json.parse { text = at($eventInput, 0) } → input
  port kernel.invoke { query = "scalar"; input = $input } → result
"#;

    #[test]
    fn scalar_lines_match_source_results_refusals_and_fuel() -> Result<()> {
        let grants = BTreeSet::from(["json.parse", "kernel.invoke", "number.calculate"]);
        let programme = Programme::admit(&[SOURCE.to_owned()], "cli.main", &grants, &mut Meter::new(100_000))?;
        let plan = programme.scalar_lines().expect("admitted scalar line plan");
        for line in [
            r#"{"sample":{"high":7,"low":3,"divisor":2}}"#,
            r#"{"sample":{"high":7,"low":7,"divisor":0}}"#,
            r#"{"sample":{"high":7,"low":3,"divisor":0}}"#,
            r#"{"sample":{"high":"7","low":false,"divisor":"2"}}"#,
            r#"{"sample":{"high":7,"low":3}}"#,
            r#"{"sample":true}"#,
            r#"{"sample":null}"#,
            r#"{"sample":false}"#,
            r#"{}"#,
            r#"{"\u0000invalid":1}"#,
            r#"{"sample":"#,
        ] {
            for fuel in 0..=line.len() + 72 {
                let mut reference = Meter::new(fuel);
                let expected = programme.run("cli.main", json!([line]), &mut reference);
                let mut actual = Meter::new(fuel);
                let result = plan.run(line, &mut actual);
                assert_eq!(result.map_err(|e| e.to_string()), expected.map_err(|e| e.to_string()), "line {line:?} and fuel {fuel}");
                assert_eq!(actual.remaining(), reference.remaining(), "line {line:?} and fuel {fuel}");
            }
        }
        let source = SOURCE.replace("let sample = $eventInput.sample", "let sample = $input");
        let programme = Programme::admit(&[source], "cli.main", &grants, &mut Meter::new(100_000))?;
        assert!(programme.scalar_lines().is_none());
        Ok(())
    }
}

#[cfg(test)]
mod direct_tests {
    use super::*;
    use crate::process::Programme;
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn direct_lines_match_source_for_data_ports_folds_and_exact_fuel() -> Result<()> {
        let source = r#"process-module "temple/surface-process-module/2"

process cli.main:
  assert count(eventInput) <= 1
    otherwise "shape"
  let label = port text.trim { value = or(at(eventInput, 0), "all") }
  let key = port text.lowerCase { value = label }
  let group = port application.data { name = key }
  let amount = 9
  let minutes = fold group.minutes as amount using sum = 0:
    yield sum + amount
  let details = if(count(group.rows), group.rows, ["empty"])
  let body = port text.join {
    values = details
    separator = "|"
  }
  let result = f"{body}:{minutes}:{amount}"
"#;
        let grants = BTreeSet::from(["application.data", "text.trim", "text.lowerCase", "text.join", "number.calculate"]);
        let mut programme = Programme::admit(&[source.to_owned()], "cli.main", &grants, &mut Meter::new(100_000))?;
        programme.bind_dataset("all".to_owned(), json!({"rows":["one", null, true], "minutes":[2,3,4]}));
        programme.bind_dataset("open".to_owned(), json!({"rows":[], "minutes":[]}));
        programme.bind_dataset("invalid".to_owned(), json!({"rows":[], "minutes":"missing list"}));
        let plan = programme.scalar_lines().expect("admitted direct line plan");
        for line in ["", "  ALL  ", "open", "invalid", "missing"] {
            for fuel in 0..=175 {
                let mut reference = Meter::new(fuel);
                let expected = programme.run("cli.main", json!([line]), &mut reference);
                let mut actual = Meter::new(fuel);
                let result = plan.run(line, &mut actual);
                assert_eq!(result.map_err(|error| error.to_string()), expected.map_err(|error| error.to_string()), "{line:?} at {fuel}");
                assert_eq!(actual.remaining(), reference.remaining(), "{line:?} at {fuel}");
            }
        }
        Ok(())
    }
}
