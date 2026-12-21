// Version 2 expressions lower to the shared Encounter instruction model.
use super::Expr;
use super::{Parser, operator_arity};
use crate::{Result, fail};
use serde_json::{Value, json};

pub(super) const HEADER: &str = "process-module \"temple/surface-process-module/2\"";
pub(super) const INVOKE: &str = "v2.invoke";
pub(super) const CALCULATE: &str = "v2.calculate";

pub(super) fn is_v2(source: &str) -> bool {
    source.lines().map(str::trim).find(|line| !line.is_empty() && !line.starts_with('#')) == Some(HEADER)
}

// The image codec uses the same bound for the lowered expression tree.
pub(super) fn check_depth(expr: &Expr, depth: usize) -> Result<()> {
    if depth > 32 { return Err(fail("expression-depth")); }
    match expr {
        Expr::Record(fields) => {
            for (_, value) in fields { check_depth(value, depth + 1)?; }
        }
        Expr::Apply(_, args) => {
            for value in args { check_depth(value, depth + 1)?; }
        }
        Expr::Literal(_) | Expr::Ref(_) => {}
    }
    Ok(())
}

pub(super) fn apply(name: &str, args: Vec<Expr>) -> Expr {
    Expr::Apply(name.to_owned(), args)
}

const INFIX: &[(&str, &str)] = &[
    ("==", "eq"), ("!=", "eq"), ("<=", "lessEqual"), (">=", "greaterEqual"),
    ("<", "less"), (">", "greater"), ("+", "add"), ("-", "subtract"),
    ("*", "multiply"), ("/", "divide"), ("%", "remainder"),
];

pub(super) fn numeric_operation(name: &str) -> bool {
    INFIX.iter().any(|&(_, operation)| operation == name) && !matches!(name, "eq" | "add")
}

impl Parser<'_> {
    pub(super) fn binding(&mut self) -> Result<String> {
        let name = self.identifier()?;
        if matches!(name.as_str(), "null" | "true" | "false") {
            return Err(fail(format!("reserved binding name {name}")));
        }
        Ok(name)
    }

    fn identifier(&mut self) -> Result<String> {
        self.rest = self.rest.trim_start();
        if !self.rest.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
            return Err(fail("expected identifier"));
        }
        let end = self.rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(self.rest.len());
        let (name, rest) = self.rest.split_at(end);
        self.rest = rest;
        Ok(name.to_owned())
    }

    pub(super) fn expr_v2(&mut self, depth: usize) -> Result<Expr> {
        if depth > 30 { return Err(fail("expression-depth")); }
        let left = self.atom_v2(depth)?;
        for &(token, operator) in INFIX {
            let Some(rest) = self.rest.trim_start().strip_prefix(token) else { continue; };
            self.rest = rest;
            let right = self.atom_v2(depth + 1)?;
            if let Some(&(next, _)) = INFIX.iter().find(|(token, _)| self.rest.trim_start().starts_with(token)) {
                return Err(fail(format!("Add parentheses to show which operation happens first (before {next}).")));
            }
            return Ok(match token {
                "==" | "+" => apply(operator, vec![left, right]),
                "!=" => apply("not", vec![apply("eq", vec![left, right])]),
                _ => apply(CALCULATE, vec![Expr::Literal(json!(operator)), left, right]),
            });
        }
        Ok(left)
    }

    fn atom_v2(&mut self, depth: usize) -> Result<Expr> {
        if self.take("(") {
            let value = self.expr_v2(depth + 1)?;
            self.expect(")")?;
            return Ok(value);
        }
        if self.take("[") {
            return Ok(apply("list", self.arguments_v2("]", depth)?));
        }
        if self.take("{") {
            return self.fields_v2(depth);
        }
        if self.take("f\"") {
            return self.interpolation(depth);
        }
        if self.rest.starts_with('"') {
            return self.expr(depth);
        }
        if self.rest.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
            return self.number_v2();
        }
        let name = self.identifier()?;
        match name.as_str() {
            "null" => return Ok(Expr::Literal(Value::Null)),
            "true" => return Ok(Expr::Literal(Value::Bool(true))),
            "false" => return Ok(Expr::Literal(Value::Bool(false))),
            _ => {}
        }
        let mut path = vec![name];
        while let Some(rest) = self.rest.strip_prefix('.') {
            self.rest = rest;
            path.push(self.identifier()?);
        }
        // Keep newlines available to separate fields inside records.
        if !self.rest.trim_start_matches([' ', '\t']).starts_with('(') {
            return Ok(Expr::Ref(path));
        }
        self.expect("(")?;
        let name = path.join(".");
        let mut args = self.arguments_v2(")", depth)?;
        if operator_arity(&name, args.len()) {
            return Ok(apply(&name, args));
        }
        if (0..=5).any(|arity| operator_arity(&name, arity)) {
            return Err(fail(format!("wrong number of arguments for {name}")));
        }
        if args.len() != 1 {
            return Err(fail(format!("Process {name} takes one input value.")));
        }
        args.insert(0, Expr::Literal(json!(name)));
        Ok(apply(INVOKE, args))
    }

    fn number_v2(&mut self) -> Result<Expr> {
        let start = self.rest;
        let digits = |text: &str| text.bytes().take_while(u8::is_ascii_digit).count();
        let whole = start.strip_prefix('-').unwrap_or(start);
        let mut rest = &whole[digits(whole)..];
        if let Some(fraction) = rest.strip_prefix('.') {
            rest = &fraction[digits(fraction)..];
        }
        if let Some(exponent) = rest.strip_prefix(['e', 'E']) {
            let exponent = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            rest = &exponent[digits(exponent)..];
        }
        let token = &start[..start.len() - rest.len()];
        let number = serde_json::from_str::<serde_json::Number>(token)
            .map_err(|_| fail(format!("invalid number {token}")))?;
        self.rest = rest;
        Ok(Expr::Literal(Value::Number(number)))
    }

    fn arguments_v2(&mut self, close: &str, depth: usize) -> Result<Vec<Expr>> {
        let mut args = Vec::new();
        while !self.take(close) {
            args.push(self.expr_v2(depth + 1)?);
            if self.take(close) { break; }
            self.expect(",")?;
        }
        Ok(args)
    }

    fn fields_v2(&mut self, depth: usize) -> Result<Expr> {
        let mut fields = Vec::new();
        while !self.take("}") {
            let key = if self.rest.starts_with('"') {
                let Expr::Literal(Value::String(key)) = self.expr(depth + 1)? else {
                    return Err(fail("expected text field name"));
                };
                key
            } else {
                self.identifier()?
            };
            if key.contains('\0') || fields.iter().any(|(name, _)| name == &key) {
                return Err(fail("invalid or duplicate record field"));
            }
            self.expect("=")?;
            fields.push((key, self.expr_v2(depth + 1)?));
            let tail = self.rest.trim_start_matches([' ', '\t', '\r']);
            if !(tail.starts_with('\n') || tail.starts_with('}')) {
                return Err(fail("Put each record field on its own line."));
            }
        }
        Ok(Expr::Record(fields))
    }

    pub(super) fn interpolation(&mut self, depth: usize) -> Result<Expr> {
        let mut parts = Vec::new();
        let mut raw = String::new();
        let flush = |raw: &mut String, parts: &mut Vec<Expr>| -> Result<()> {
            if !raw.is_empty() {
                let value: String = serde_json::from_str(&format!("\"{raw}\""))?;
                parts.push(Expr::Literal(json!(value)));
                raw.clear();
            }
            Ok(())
        };
        loop {
            if let Some(rest) = self.rest.strip_prefix("{{") {
                raw.push('{');
                self.rest = rest;
            } else if let Some(rest) = self.rest.strip_prefix("}}") {
                raw.push('}');
                self.rest = rest;
            } else if let Some(rest) = self.rest.strip_prefix('{') {
                flush(&mut raw, &mut parts)?;
                self.rest = rest;
                parts.push(self.expr_v2(depth + 1)?);
                self.expect("}")?;
            } else {
                let c = self.rest.chars().next().ok_or_else(|| fail("unclosed interpolated text"))?;
                self.rest = &self.rest[c.len_utf8()..];
                match c {
                    '"' => {
                        flush(&mut raw, &mut parts)?;
                        return Ok(apply("concat", parts));
                    }
                    '}' => return Err(fail("Write }} to include a literal closing brace.")),
                    '\\' => {
                        let escaped = self.rest.chars().next().ok_or_else(|| fail("unclosed string escape"))?;
                        raw.push(c);
                        raw.push(escaped);
                        self.rest = &self.rest[escaped.len_utf8()..];
                    }
                    _ => raw.push(c),
                }
            }
        }
    }
}
