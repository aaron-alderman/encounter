// Small pure ports can consume an admitted argument record directly.
use super::{Env, Expr, Invoke, Meter, Value, bounded_match, compat_value, js_space, observe, text};
use crate::Result;

#[derive(Clone, Copy)]
pub(super) enum ScalarPort {
    Trim,
    LowerCase,
    Matches,
    ParseNumber,
    IsNatural,
    CsvRead,
}

impl ScalarPort {
    pub(super) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "text.trim" => Self::Trim,
            "text.lowerCase" => Self::LowerCase,
            "text.matches" => Self::Matches,
            "number.parse" => Self::ParseNumber,
            "number.isNatural" => Self::IsNatural,
            "csv.read" => Self::CsvRead,
            _ => return None,
        })
    }

    pub(super) fn from_record(self, args: &Value, meter: &mut Meter) -> Result<Value> {
        let first = if matches!(self, Self::CsvRead) { &args["text"] } else { &args["value"] };
        let second = match self {
            Self::Matches => Some(&args["pattern"]),
            Self::ParseNumber => args.get("radix"),
            _ => None,
        };
        self.run(first, second, args.get("flags"), meter)
    }

    pub(super) fn from_expression(
        self, args: &Expr, env: &Env, meter: &mut Meter, invoke: Invoke<'_>,
    ) -> Option<Result<Value>> {
        let Expr::Record(fields) = args else { return None; };
        let (first, second) = match (self, fields.as_slice()) {
            (Self::CsvRead, [(key, first)]) if key == "text" => (first, None),
            (Self::Trim | Self::LowerCase | Self::IsNatural | Self::ParseNumber, [(key, first)])
                if key == "value" => (first, None),
            (Self::Matches, [(key, first), (other, second)]) if key == "value" && other == "pattern" =>
                (first, Some(second)),
            (Self::ParseNumber, [(key, first), (other, second)]) if key == "value" && other == "radix" =>
                (first, Some(second)),
            _ => return None,
        };
        Some((|| {
            meter.charge(1)?;
            let first = observe(first, env, meter, invoke)?;
            let second = second.map(|expr| observe(expr, env, meter, invoke)).transpose()?;
            self.run(&first, second.as_deref(), None, meter)
        })())
    }

    fn run(self, first: &Value, second: Option<&Value>, flags: Option<&Value>, meter: &mut Meter) -> Result<Value> {
        Ok(match self {
            Self::Trim => Value::String(text(first)?.trim_matches(js_space).to_owned()),
            Self::LowerCase => Value::String(text(first)?.to_lowercase()),
            Self::IsNatural => Value::Bool(first.as_u64().is_some()),
            Self::ParseNumber => compat_value::parse_number(first, second),
            Self::CsvRead => crate::csv::read(text(first)?)?,
            Self::Matches => {
                let subject = text(first)?;
                let pattern = text(second.unwrap_or(&Value::Null))?;
                let flags = flags.and_then(Value::as_str).unwrap_or_default();
                match bounded_match(subject, pattern, flags) {
                    Ok(value) => Value::Bool(value),
                    Err(_) => compat_value::regex_matches(subject, pattern, flags, meter)?,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::evaluate;
    use serde_json::json;

    #[test]
    fn inventory_borrowed_ports_preserve_arguments_refusals_and_fuel() {
        let scope = Env::new();
        let cases = [
            (ScalarPort::Trim, vec![("value", json!("  sku\r\n"))]),
            (ScalarPort::Trim, vec![("value", json!(18))]),
            (ScalarPort::LowerCase, vec![("value", json!("ÖPEN"))]),
            (ScalarPort::ParseNumber, vec![("value", json!("12")), ("radix", json!(10))]),
            (ScalarPort::Matches, vec![("value", json!("sku-9")), ("pattern", json!("^[a-z][a-z0-9-]*$"))]),
            (ScalarPort::Matches, vec![("value", json!("x")), ("pattern", json!("["))]),
            (ScalarPort::CsvRead, vec![("text", json!("id,\"unclosed"))]),
        ];
        for (port, fields) in cases {
            let args = Expr::Record(fields.into_iter().map(|(key, value)| (key.to_owned(), Expr::Literal(value))).collect());
            for fuel in [0, 1, 2, 3, 4, 18, 128] {
                let mut normal_meter = Meter::new(fuel);
                let normal = evaluate(&args, &scope, &mut normal_meter, None)
                    .and_then(|record| port.from_record(&record, &mut normal_meter));
                let mut direct_meter = Meter::new(fuel);
                let direct = port.from_expression(&args, &scope, &mut direct_meter, None).expect("known record shape");
                assert_eq!(normal.map_err(|error| error.to_string()), direct.map_err(|error| error.to_string()));
                assert_eq!(normal_meter.remaining(), direct_meter.remaining());
            }
        }

        let reordered = Expr::Record(vec![
            ("radix".to_owned(), Expr::Literal(json!(10))),
            ("value".to_owned(), Expr::Literal(json!("12"))),
        ]);
        let mut meter = Meter::new(128);
        assert!(ScalarPort::ParseNumber.from_expression(&reordered, &scope, &mut meter, None).is_none());
        assert_eq!(meter.remaining(), 128);
    }
}
