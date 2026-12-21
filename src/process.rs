#[cfg(feature = "hosted")]
#[path = "scalar_lines.rs"]
pub(crate) mod scalar_lines;

#[path = "borrowed_ports.rs"]
mod borrowed_ports;
use borrowed_ports::ScalarPort;

#[cfg(all(feature = "hosted", not(feature = "test-faults")))]
#[path = "record_sum.rs"]
mod record_sum;

// Source-command/1 is a closed subset of the Encounter surface language.
// Source is admitted by the compiler. Pinned images use a separate checked
// instruction codec. Inspection data is never consumed as a programme.
#[cfg(feature = "hosted")]
#[path = "html_source.rs"]
mod html_source;
#[path = "source_v2.rs"]
mod source_v2;
#[path = "shared_eval.rs"]
mod shared_eval;
#[path = "surface.rs"]
mod surface;
#[path = "compiled.rs"]
mod compiled;
#[cfg(feature = "hosted")]
#[path = "browser_wasm.rs"]
pub(crate) mod browser_wasm;
use crate::{compat_value, Result, fail, rel};
#[cfg(feature = "hosted")]
use crate::{attachment::Mount, store::Store};
#[cfg(feature = "hosted")]
use std::rc::Weak;
use serde_json::{Map, Value, json};
use unicode_normalization::UnicodeNormalization;
use std::{borrow::Cow, cell::OnceCell, collections::{BTreeMap, BTreeSet}, ops::Deref, ptr::NonNull, rc::Rc, sync::Arc};

#[cfg(feature = "hosted")]
pub(crate) const CSS_RENDERER: &str = include_str!(env!("ENCOUNTER_CSS_RENDERER"));

#[cfg(feature = "hosted")]
pub(crate) const HTML_RENDERER: [&str; 3] = [
    include_str!(env!("ENCOUNTER_HTML_ESCAPE")),
    include_str!(env!("ENCOUNTER_HTML_CSS_TEXT")),
    include_str!(env!("ENCOUNTER_HTML_SERIALIZE")),
];

#[cfg(feature = "hosted")]
pub(crate) const HTML_PORTS: [&str; 7] = [
    "record.entries", "text.join", "text.matches", "text.replaceAll", "value.describe", "value.string", "value.type",
];
// Immutable projections retain the JSON root. A collection of projections
// can be iterated directly and only needs JSON storage at a value boundary.
#[derive(Clone)]
pub(crate) enum Binding {
    Whole(Rc<Value>),
    Projected(ValueProjection),
    Collection(Rc<BoundCollection>),
    Record(Rc<BoundRecord>),
}

#[derive(Clone)]
pub(crate) struct ValueProjection(Rc<Value>, NonNull<Value>);

pub(crate) struct BoundCollection {
    items: Vec<Binding>,
    materialized: OnceCell<Value>,
}

pub(crate) struct BoundRecord {
    fields: Vec<(String, Binding)>,
    materialized: OnceCell<Value>,
}

impl BoundRecord {
    fn find(&self, name: &str) -> Option<&Binding> {
        self.fields.iter().rev().find_map(|(key, value)| (key == name).then_some(value))
    }
}

enum BoundItems<'a> {
    Json(&'a Rc<Value>, std::slice::Iter<'a, Value>),
    Collection(std::slice::Iter<'a, Binding>),
}

impl Iterator for BoundItems<'_> {
    type Item = Binding;

    fn next(&mut self) -> Option<Binding> {
        match self {
            Self::Json(owner, rows) => rows.next()
                .map(|row| Binding::Projected(ValueProjection(Rc::clone(owner), NonNull::from(row)))),
            Self::Collection(rows) => rows.next().cloned(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = match self {
            Self::Json(_, rows) => rows.len(),
            Self::Collection(rows) => rows.len(),
        };
        (len, Some(len))
    }
}

impl From<Rc<Value>> for Binding {
    fn from(owner: Rc<Value>) -> Self { Self::Whole(owner) }
}

impl Binding {
    fn new(value: Value) -> Self { Rc::new(value).into() }

    fn collection(items: Vec<Self>) -> Self {
        Self::Collection(Rc::new(BoundCollection { items, materialized: OnceCell::new() }))
    }

    fn record(fields: Vec<(String, Self)>) -> Self {
        Self::Record(Rc::new(BoundRecord { fields, materialized: OnceCell::new() }))
    }

    fn into_value(self) -> Value {
        match self {
            Self::Whole(value) => Rc::unwrap_or_clone(value),
            Self::Projected(..) => (*self).clone(),
            Self::Record(record) => match Rc::try_unwrap(record) {
                Ok(owned) => {
                    if let Some(value) = owned.materialized.into_inner() { value }
                    else {
                        let mut map = Map::with_capacity(owned.fields.len());
                        for (name, value) in owned.fields { map.insert(name, value.into_value()); }
                        Value::Object(map)
                    }
                }
                Err(shared) => Self::Record(shared).deref().clone(),
            },
            Self::Collection(collection) => match Rc::try_unwrap(collection) {
                Ok(owned) => owned.materialized.into_inner()
                    .unwrap_or_else(|| Value::Array(owned.items.into_iter().map(Self::into_value).collect())),
                Err(shared) => {
                    if let Some(value) = shared.materialized.get() { value.clone() }
                    else { Value::Array(shared.items.iter().map(|item| (**item).clone()).collect()) }
                }
            },
        }
    }

    fn select(&self, member: impl FnOnce(&Value) -> Result<Cow<'_, Value>>) -> Result<Self> {
        Ok(match member(self)? {
            Cow::Borrowed(value) if std::ptr::eq(value, &**self) => self.clone(),
            Cow::Borrowed(value) => match self {
                Self::Whole(owner) | Self::Projected(ValueProjection(owner, _)) =>
                    Self::Projected(ValueProjection(Rc::clone(owner), NonNull::from(value))),
                Self::Collection(_) | Self::Record(_) => Self::new(value.clone()),
            },
            Cow::Owned(value) => Self::new(value),
        })
    }

    fn at(&self, key: &Value, surface: bool) -> Result<Self> {
        if let Self::Collection(rows) = self {
            if let Some(index) = array_index(key, surface) {
                return Ok(rows.items.get(index as usize).cloned().unwrap_or_else(|| Self::new(absent())));
            }
            if surface && key.as_str() == Some("length") {
                return Ok(Self::new(Value::from(rows.items.len())));
            }
        }
        if let Self::Record(record) = self {
            let name = if let Some(index) = key.as_u64() { Cow::Owned(index.to_string()) }
                else if surface { key.as_str().map(Cow::Borrowed).unwrap_or_else(|| Cow::Owned(js_string(key))) }
                else { Cow::Borrowed(text(key)?) };
            if name.contains('\0') { return Ok(Self::new(absent())); }
            return Ok(record.find(&name).cloned().unwrap_or_else(|| Self::new(absent())));
        }
        self.select(|value| lookup_member(value, key, surface))
    }

    fn into_items(self) -> Result<Vec<Self>> {
        match self {
            Self::Collection(rows) => Ok(match Rc::try_unwrap(rows) {
                Ok(rows) => rows.items,
                Err(rows) => rows.items.clone(),
            }),
            Self::Whole(value) if Rc::strong_count(&value) == 1 => {
                match Rc::unwrap_or_clone(value) {
                    Value::Array(items) => Ok(items.into_iter().map(Self::new).collect()),
                    _ => Err(fail("expected list")),
                }
            }
            other => Ok(other.items()?.collect()),
        }
    }

    fn items(&self) -> Result<BoundItems<'_>> {
        Ok(match self {
            Self::Whole(owner) | Self::Projected(ValueProjection(owner, _)) => BoundItems::Json(owner, list(self)?.iter()),
            Self::Collection(rows) => BoundItems::Collection(rows.items.iter()),
            Self::Record(_) => return Err(fail("expected list")),
        })
    }
}

impl Deref for Binding {
    type Target = Value;

    fn deref(&self) -> &Value {
        match self {
            Self::Whole(value) => value,
            // Projection pointers come only from an immutable reference into
            // the retained JSON root. Collections never produce these pointers.
            Self::Projected(ValueProjection(_, value)) => unsafe { value.as_ref() },
            Self::Collection(rows) => rows.materialized.get_or_init(||
                Value::Array(rows.items.iter().map(|item| (**item).clone()).collect())),
            Self::Record(record) => record.materialized.get_or_init(|| {
                let mut object = Map::with_capacity(record.fields.len());
                for (key, value) in &record.fields { object.insert(key.clone(), (**value).clone()); }
                Value::Object(object)
            }),
        }
    }
}

#[derive(Clone)]
enum Local {
    Bound(Binding),
    Hidden,
    Vacant,
}

#[derive(Clone, Default)]
pub(crate) struct Env {
    bindings: BTreeMap<String, Local>,
    parent: Option<Rc<Env>>,
}

impl Env {
    pub(crate) fn new() -> Self { Self::default() }

    fn child(parent: &Rc<Self>) -> Self {
        Self { bindings: BTreeMap::new(), parent: Some(Rc::clone(parent)) }
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Binding> {
        match self.bindings.get(name) {
            Some(Local::Bound(value)) => Some(value),
            Some(Local::Hidden) => None,
            Some(Local::Vacant) | None => self.parent.as_deref().and_then(|parent| parent.get(name)),
        }
    }

    pub(crate) fn insert(&mut self, name: String, value: impl Into<Binding>) {
        self.bindings.insert(name, Local::Bound(value.into()));
    }

    fn bind(&mut self, name: &str, value: Binding) {
        if let Some(slot) = self.bindings.get_mut(name) {
            *slot = Local::Bound(value);
        } else {
            self.insert(name.to_owned(), value);
        }
    }

    fn remove(&mut self, name: &str) -> Option<Binding> {
        if let Some(value) = self.bindings.get_mut(name) {
            match value {
                Local::Bound(_) => {
                    let Local::Bound(binding) = std::mem::replace(value, Local::Hidden) else { unreachable!() };
                    return Some(binding);
                }
                Local::Hidden => return None,
                Local::Vacant => (),
            }
        }
        let inherited = self.get(name).cloned()?;
        self.bindings.insert(name.to_owned(), Local::Hidden);
        Some(inherited)
    }

    // Loop iterations start with the parent scope visible again. Reuse the
    // frame's storage and keys, and release every prior iteration's value.
    fn reset(&mut self) {
        for slot in self.bindings.values_mut() { *slot = Local::Vacant; }
    }
}

impl<B: Into<Binding>> FromIterator<(String, B)> for Env {
    fn from_iter<I: IntoIterator<Item = (String, B)>>(iter: I) -> Self {
        Self { bindings: iter.into_iter().map(|(name, value)| (name, Local::Bound(value.into()))).collect(), parent: None }
    }
}

impl<const N: usize> From<[(String, Rc<Value>); N]> for Env {
    fn from(bindings: [(String, Rc<Value>); N]) -> Self { bindings.into_iter().collect() }
}
type Lines<'a> = Vec<(usize, &'a str)>;

const ABSENT_KEY: &str = "\0encounter.absent";

fn absent() -> Value { json!({(ABSENT_KEY):true}) }

fn is_absent(value: &Value) -> bool { value.get(ABSENT_KEY).is_some() }

#[derive(Debug)]
enum Expr {
    Literal(Value),
    Ref(Vec<String>),
    Record(Vec<(String, Expr)>),
    Apply(String, Vec<Expr>),
}

enum Step {
    Let(String, Expr),
    Assert(Expr, String),
    When(Expr, Vec<Step>),
    Call(String),
    Each { items: Expr, item: String, body: Vec<Step> },
    Try { body: Vec<Step>, error: String, catch: Vec<Step> },
    Fold { items: Expr, item: String, accumulator: String, initial: Expr,
        body: Vec<Step>, yielded: Expr, into: String },
    Port { name: String, args: Expr, into: String },
}

#[derive(Debug)]
struct RuntimeLimit(&'static str);

impl std::fmt::Display for RuntimeLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(self.0) }
}

impl std::error::Error for RuntimeLimit {}

#[derive(Clone)]
pub struct Meter(usize, #[cfg(feature = "test-faults")] Option<Rc<std::cell::RefCell<Trace>>>);

impl Meter {
    pub fn new(limit: usize) -> Self { Self(limit, #[cfg(feature = "test-faults")] None) }

    pub(crate) fn remaining(&self) -> usize { self.0 }

    fn with_credit(&self, count: usize) -> Self { Self(self.0.saturating_add(count), #[cfg(feature = "test-faults")] self.1.clone()) }

    pub(crate) fn charge(&mut self, count: usize) -> Result<()> {
        self.0 = self.0.checked_sub(count).ok_or(RuntimeLimit("meter-exhausted"))?;
        Ok(())
    }
}

#[cfg(feature = "test-faults")]
#[derive(Default)]
pub(crate) struct Trace {
    events: Vec<Value>,
    operands: Option<Vec<Value>>,
    dropped: usize,
}

#[cfg(feature = "test-faults")]
impl Meter {
    pub(crate) fn with_trace(&self) -> Self {
        Self(self.0, Some(Rc::new(std::cell::RefCell::new(Trace::default()))))
    }

    pub(crate) fn take_trace(&self) -> Value {
        let mut trace = self.1.as_ref().expect("trace meter").borrow_mut();
        json!({"events":std::mem::take(&mut trace.events),"dropped":trace.dropped})
    }

    fn note_lookup(&self, collection: &Expr, key: &Value, result: &Value) {
        if !self.1.as_ref().is_some_and(|trace| trace.borrow().operands.is_some()) { return; }
        if let (Expr::Ref(path), Some(key)) = (collection, key.as_str()) {
            let mut field = path.clone();
            field.push(key.to_owned());
            self.note_operand(&field, Some(result));
        }
    }

    fn note_bound_operand(&self, path: &[String], value: &Binding) {
        if let Binding::Collection(rows) = value {
            if let Some(trace) = &self.1
                && let Some(operands) = trace.borrow_mut().operands.as_mut()
                && operands.len() < 24
            {
                operands.push(json!({"ref":path,"observed":{"kind":"list","count":rows.items.len()}}));
            }
        } else {
            self.note_operand(path, Some(value));
        }
    }

    fn note_operand(&self, path: &[String], value: Option<&Value>) {
        if let Some(trace) = &self.1 {
            if let Some(operands) = trace.borrow_mut().operands.as_mut() {
                if operands.len() < 24 {
                    operands.push(json!({"ref":path,"observed":observation(value)}));
                }
            }
        }
    }
}

#[cfg(feature = "test-faults")]
fn observation(value: Option<&Value>) -> Value {
    match value {
        None => json!({"kind":"absent"}),
        Some(v) if is_absent(v) => json!({"kind":"absent"}),
        Some(Value::Array(rows)) => json!({"kind":"list","count":rows.len()}),
        Some(Value::Object(fields)) => json!({"kind":"record","count":fields.len()}),
        Some(Value::String(text)) => json!({"kind":"text","value":text.chars().take(120).collect::<String>(),
            "truncated":text.chars().nth(120).is_some()}),
        Some(v) => v.clone(),
    }
}

struct Parser<'a> { rest: &'a str }

impl<'a> Parser<'a> {
    fn take(&mut self, prefix: &str) -> bool {
        self.rest = self.rest.trim_start();
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<()> {
        if self.take(token) { Ok(()) } else { Err(fail(format!("expected {token} near {}", self.rest))) }
    }

    fn word(&mut self) -> Result<String> {
        self.rest = self.rest.trim_start();
        let end = self.rest.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
            .unwrap_or(self.rest.len());
        if end == 0 { return Err(fail("expected source name")); }
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        Ok(word.to_owned())
    }

    fn end(&self) -> Result<()> {
        if self.rest.trim().is_empty() { Ok(()) } else { Err(fail(format!("unexpected source tail {}", self.rest))) }
    }

    fn expr(&mut self, depth: usize) -> Result<Expr> {
        if depth > 32 { return Err(fail("expression-depth")); }
        if self.take("$") {
            return Ok(Expr::Ref(self.word()?.split('.').map(str::to_owned).collect()));
        }
        if self.take("{") {
            let mut fields = Vec::new();
            if !self.take("}") {
                loop {
                    let key = if self.rest.trim_start().starts_with('"') {
                        match self.expr(depth + 1)? {
                            Expr::Literal(Value::String(key)) => key,
                            _ => return Err(fail("expected quoted field")),
                        }
                    } else { self.word()? };
                    if key.contains('\0') || fields.iter().any(|(name, _)| name == &key) {
                        return Err(fail("duplicate record field"));
                    }
                    self.expect("=")?;
                    fields.push((key, self.expr(depth + 1)?));
                    if self.take("}") { break; }
                    self.expect(";")?;
                }
            }
            return Ok(Expr::Record(fields));
        }
        if self.rest.starts_with('"') {
            let mut reader = serde_json::Deserializer::from_str(self.rest).into_iter::<String>();
            let value = reader.next().ok_or_else(|| fail("unclosed text"))??;
            self.rest = &self.rest[reader.byte_offset()..];
            return Ok(Expr::Literal(json!(value)));
        }
        let word = self.word()?;
        if self.take("(") {
            let mut args = Vec::new();
            if !self.take(")") {
                loop {
                    args.push(self.expr(depth + 1)?);
                    if self.take(")") { break; }
                    self.expect(",")?;
                }
            }
            let valid = operator_arity(&word, args.len());
            if !valid { return Err(fail(format!("unsupported expression {word}"))); }
            return Ok(Expr::Apply(word, args));
        }
        Ok(Expr::Literal(match word.as_str() {
            "true" => json!(true),
            "false" => json!(false),
            "null" => Value::Null,
            _ => {
                let numeric = serde_json::from_str::<Value>(&word).ok()
                    .filter(Value::is_number)
                    .ok_or_else(|| fail(format!("unsupported atom {word}")))?;
                if numeric.is_f64() {
                    let n = numeric.as_f64().ok_or_else(|| fail("invalid numeric literal"))?;
                    if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
                        json!(n as i64)
                    } else { numeric }
                } else { numeric }
            }
        }))
    }
}

fn operator_arity(name: &str, length: usize) -> bool {
    match name {
        "list" | "concat" | "and" | "or" => true,
        "not" | "count" | "distinct" | "range" | "isArray" | "raise" => length == 1,
        "eq" | "includes" | "append" | "at" | "add" => length == 2,
        "if" | "let" | "map" | "filter" | "every" | "some" => length == 3,
        "fold" => length == 5,
        _ => false,
    }
}

fn lines(source: &str) -> Result<BTreeMap<String, Lines<'_>>> {
    let mut source = source.lines().filter(|line| {
        let line = line.trim();
        !line.is_empty() && !line.starts_with('#')
    });
    let header = source.next();
    if !matches!(header, Some("process-module \"temple/surface-process-module/1\"" | source_v2::HEADER)) {
        return Err(fail("unsupported source module"));
    }
    let mut modules = BTreeMap::new();
    let mut current = None;
    let mut source = source.peekable();
    if source.peek().is_some_and(|line| line.starts_with("profile ")) {
        let profile = source.next().unwrap().trim_start_matches("profile ");
        serde_json::from_str::<String>(profile)?;
    }
    for line in source {
        if let Some(name) = line.strip_prefix("process ").and_then(|line| line.strip_suffix(':')) {
            if modules.insert(name.to_owned(), Vec::new()).is_some() {
                return Err(fail("duplicate process"));
            }
            current = Some(name);
        } else {
            let body = current.and_then(|name| modules.get_mut(name))
                .ok_or_else(|| fail("source body without process"))?;
            let stripped = line.trim_start_matches(' ');
            if line.len() == stripped.len() { return Err(fail("expected source indentation")); }
            body.push((line.len() - stripped.len(), stripped));
        }
    }
    Ok(modules)
}

// Join only expression continuations. Delimiters inside quoted text are inert.
fn statement(lines: &[(usize, &str)], cursor: &mut usize, v2: bool) -> Result<String> {
    let mut result = String::new();
    let mut delimiters = Vec::new();
    loop {
        let (_, line) = lines.get(*cursor).ok_or_else(|| fail("unclosed source expression"))?;
        *cursor += 1;
        let mut quoted = false;
        let mut escaped = false;
        let mut rest = *line;
        while let Some(c) = rest.chars().next() {
            if v2 && !quoted && let Some(content) = rest.strip_prefix("f\"") {
                let mut parser = Parser { rest: content };
                parser.interpolation(0)?;
                rest = parser.rest;
                continue;
            }
            rest = &rest[c.len_utf8()..];
            if quoted {
                if escaped { escaped = false; }
                else if c == '\\' { escaped = true; }
                else if c == '"' { quoted = false; }
            } else {
                match c {
                    '"' => quoted = true,
                    '(' => delimiters.push(')'),
                    '{' => delimiters.push('}'),
                    '[' if v2 => delimiters.push(']'),
                    ']' if v2 && delimiters.pop() != Some(c) => return Err(fail("unbalanced source expression")),
                    ')' | '}' if delimiters.pop() != Some(c) => return Err(fail("unbalanced source expression")),
                    _ => (),
                }
            }
        }
        if quoted { return Err(fail("unclosed source text")); }
        result.push_str(line);
        if delimiters.is_empty() { return Ok(result); }
        result.push(if v2 { '\n' } else { ' ' });
    }
}

fn block(lines: &[(usize, &str)], cursor: &mut usize, indent: usize, in_fold: bool, v2: bool) -> Result<Vec<Step>> {
    if indent > 32 { return Err(fail("block-depth")); }
    let mut steps = Vec::new();
    while let Some(&(level, line)) = lines.get(*cursor) {
        if level < indent { break; }
        if level != indent { return Err(fail("unsupported source indentation")); }
        if in_fold && line.starts_with("yield ") { break; }
        let line = statement(lines, cursor, v2)?;
        let mut p = Parser { rest: &line };
        let step = if p.take("let ") {
            let name = p.source_binding(v2)?;
            p.expect("=")?;
            if v2 && p.take("port ") {
                let port = p.word()?;
                if !p.rest.trim_start().starts_with('{') { return Err(fail("Expected a port argument record.")); }
                Step::Port { name: port, args: p.source_expr(v2)?, into: name }
            } else if v2 && p.take("fold ") {
                fold_block(&mut p, lines, cursor, indent, Some(name))?
            } else {
                Step::Let(name, p.source_expr(v2)?)
            }
        } else if !v2 && p.take("port ") {
            let name = p.word()?;
            let args = p.source_expr(v2)?;
            p.expect("→")?;
            Step::Port { name, args, into: p.word()? }
        } else if p.take("when ") {
            let condition = p.source_expr(v2)?;
            p.expect(":")?;
            let body = block(lines, cursor, indent + 2, false, v2)?;
            if body.is_empty() { return Err(fail("empty when block")); }
            Step::When(condition, body)
        } else if !v2 && p.take("call ") {
            Step::Call(p.word()?)
        } else if p.take("each ") {
            let items = p.source_expr(v2)?;
            p.expect("as ")?;
            let item = p.source_binding(v2)?;
            p.expect(":")?;
            let body = block(lines, cursor, indent + 2, false, v2)?;
            Step::Each { items, item, body }
        } else if p.take("try:") {
            let body = block(lines, cursor, indent + 2, false, v2)?;
            let &(level, catch) = lines.get(*cursor).ok_or_else(|| fail("missing catch"))?;
            if level != indent { return Err(fail("expected catch indentation")); }
            let mut handler = Parser { rest: catch };
            handler.expect("catch ")?;
            let error = handler.source_binding(v2)?;
            handler.expect(":")?;
            handler.end()?;
            *cursor += 1;
            let catch = block(lines, cursor, indent + 2, false, v2)?;
            Step::Try { body, error, catch }
        } else if !v2 && p.take("fold ") {
            fold_block(&mut p, lines, cursor, indent, None)?
        } else if p.take("assert ") {
            let condition = p.source_expr(v2)?;
            let &(level, otherwise) = lines.get(*cursor).ok_or_else(|| fail("missing otherwise"))?;
            if level != indent + 2 { return Err(fail("expected otherwise indentation")); }
            let message = if v2 { statement(lines, cursor, v2)? } else {
                *cursor += 1;
                otherwise.to_owned()
            };
            let mut message = Parser { rest: &message };
            message.expect("otherwise ")?;
            let expression = message.source_expr(v2)?;
            message.end()?;
            match expression {
                Expr::Literal(Value::String(text)) => Step::Assert(condition, text),
                expression if v2 => Step::When(source_v2::apply("not", vec![condition]), vec![
                    Step::Let("result".to_owned(), source_v2::apply("raise", vec![expression])),
                ]),
                _ => return Err(fail("expected refusal text")),
            }
        } else {
            return Err(fail(format!("unsupported command-profile statement {line}")));
        };
        p.end()?;
        steps.push(step);
    }
    Ok(steps)
}

impl Parser<'_> {
    fn source_expr(&mut self, v2: bool) -> Result<Expr> {
        if !v2 { return self.expr(0); }
        {
            let expression = self.expr_v2(0)?;
            source_v2::check_depth(&expression, 0)?;
            Ok(expression)
        }
    }

    fn source_binding(&mut self, v2: bool) -> Result<String> {
        if v2 { return self.binding(); }
        self.word()
    }
}

fn fold_block(
    head: &mut Parser<'_>, lines: &[(usize, &str)], cursor: &mut usize, indent: usize, destination: Option<String>,
) -> Result<Step> {
    let v2 = destination.is_some();
    let items = head.source_expr(v2)?;
    head.expect("as ")?;
    let item = head.source_binding(v2)?;
    head.expect(if v2 { "using " } else { ";" })?;
    let accumulator = head.source_binding(v2)?;
    if v2 && item == accumulator { return Err(fail("fold bindings must differ")); }
    head.expect(if v2 { "=" } else { "starts " })?;
    let initial = head.source_expr(v2)?;
    head.expect(":")?;
    let body = block(lines, cursor, indent + 2, true, v2)?;
    if lines.get(*cursor).map(|(level, _)| *level) != Some(indent + 2) {
        return Err(fail("missing fold yield"));
    }
    let tail = statement(lines, cursor, v2)?;
    let mut tail = Parser { rest: &tail };
    tail.expect("yield ")?;
    let yielded = tail.source_expr(v2)?;
    let into = if let Some(name) = destination { name } else {
        tail.expect("→")?;
        tail.word()?
    };
    tail.end()?;
    Ok(Step::Fold { items, item, accumulator, initial, body, yielded, into })
}

pub fn supports_port(name: &str) -> bool {
    #[cfg(feature = "hosted")]
    if matches!(name, "html.select" | "html.edit") { return true; }
    #[cfg(not(feature = "hosted"))]
    if matches!(name, "storage.snapshot" | "storage.operation" | "storage.cas" | "storage.history"
        | "source.directory" | "source.readText" | "attachment.verify" | "http.decodePathSegment") {
        return false;
    }
    matches!(name, "matrix.rank" | "matrix.vectorMultiply" | "text.normalizeNfc" | "kernel.invoke" | "text.trim" | "text.matches" | "record.entries"
        | "list.take" | "record.fromEntries" | "record.put" | "digest.sha256" | "signature.ed25519.verify" | "application.data" | "text.slice" | "text.lowerCase"
        | "text.indexOf" | "text.startsWith" | "text.endsWith" | "number.calculate" | "number.isNatural" | "time.formatUtc"
        | "time.parseRfc3339" | "http.decodePathSegment" | "path.resolvePosix" | "rel.encode" | "rel.decode" | "scalar.read"
        | "storage.snapshot" | "storage.operation" | "storage.cas" | "storage.history"
        | "text.join" | "text.replaceAll" | "value.describe" | "value.string" | "value.type"
        | "record.get" | "scalar.quoteValue" | "text.split" | "source.observe"
        | "json.parse" | "json.stringify" | "json.canonical" | "decompiler.literal" | "number.parse" | "number.format" | "value.freeze"
        | "value.sort" | "value.sortJson" | "value.groupTextPairs" | "text.trimFields" | "text.base64url"
        | "json.canonicalCompact" | "text.compare" | "text.upperCase" | "text.utf8Length"
        | "text.match" | "text.matchAll" | "text.replace" | "kernel.evaluate"
        | "source.catalogue" | "source.directory" | "source.readText" | "encounter.execute" | "attachment.verify" | "csv.read" | "reflection.image")
}

pub(crate) fn supports_runtime_port(name: &str) -> bool {
    if supports_port(name) { return true; }
    #[cfg(feature = "hosted")]
    return crate::browser_host::supports_port(name) || crate::peer_host::supports_port(name);
    #[cfg(not(feature = "hosted"))]
    false
}

fn check_port(name: &str, grants: &BTreeSet<&str>) -> Result<()> {
    if !grants.contains(name) { return Err(fail(format!("port not granted: {name}"))); }
    if !supports_runtime_port(name) { return Err(fail(format!("unsupported source port: {name}"))); }
    Ok(())
}

fn expression_callees(expr: &Expr, grants: &BTreeSet<&str>, calls: &mut Vec<String>) -> Result<()> {
    match expr {
        Expr::Record(fields) => {
            for (_, value) in fields { expression_callees(value, grants, calls)?; }
        }
        Expr::Apply(name, args) => {
            match (name.as_str(), args.as_slice()) {
                (source_v2::INVOKE, [Expr::Literal(Value::String(query)), _]) => {
                    check_port("kernel.invoke", grants)?;
                    calls.push(query.clone());
                }
                (source_v2::CALCULATE, [Expr::Literal(Value::String(operation)), _, _])
                    if source_v2::numeric_operation(operation) => check_port("number.calculate", grants)?,
                (source_v2::INVOKE | source_v2::CALCULATE, _) => return Err(fail("invalid source expression instruction")),
                _ => {}
            }
            for arg in args { expression_callees(arg, grants, calls)?; }
        }
        Expr::Literal(_) | Expr::Ref(_) => {}
    }
    Ok(())
}

fn callees(steps: &[Step], grants: &BTreeSet<&str>, calls: &mut Vec<String>) -> Result<()> {
    for step in steps {
        match step {
            Step::Let(_, expr) | Step::Assert(expr, _) => expression_callees(expr, grants, calls)?,
            Step::When(expr, body) | Step::Each { items: expr, body, .. } => {
                expression_callees(expr, grants, calls)?;
                callees(body, grants, calls)?;
            }
            Step::Fold { items, initial, yielded, body, .. } => {
                for expr in [items, initial, yielded] { expression_callees(expr, grants, calls)?; }
                callees(body, grants, calls)?;
            }
            Step::Call(name) => calls.push(name.clone()),
            Step::Try { body, catch, .. } => {
                callees(body, grants, calls)?;
                callees(catch, grants, calls)?;
            }
            Step::Port { name, args, .. } => {
                check_port(name, grants)?;
                if name == "kernel.invoke" {
                    let Expr::Record(fields) = args else { return Err(fail("call must use a literal query")); };
                    let Some((_, Expr::Literal(Value::String(query)))) = fields.iter().find(|(field, _)| field == "query") else {
                        return Err(fail("call must use a literal query"));
                    };
                    calls.push(query.clone());
                }
                expression_callees(args, grants, calls)?;
            }
        }
    }
    Ok(())
}

#[cfg(feature = "hosted")]
enum BrowserBinding {
    Root(Rc<crate::browser_host::Session>),
    Child(Weak<crate::browser_host::Session>),
}

pub struct Programme {
    steps: Arc<BTreeMap<String, Vec<Step>>>,
    datasets: Arc<BTreeMap<String, Value>>,
    #[cfg(feature = "hosted")]
    store: Option<Store>,
    #[cfg(feature = "hosted")]
    attachment: Option<Mount>,
    catalogue: Option<Arc<Value>>,
    #[cfg(feature = "hosted")]
    command_sources: Option<crate::command_sources::Sources>,
    image_reflection: Option<(Value, Value)>,
    #[cfg(feature = "hosted")]
    browser_host: Option<BrowserBinding>,
    #[cfg(feature = "hosted")]
    peer_host: Option<(Arc<crate::peer_host::PeerHost>, bool)>,
}

/// Admitted code and data with no connection, store, or browser session bindings.
pub(crate) struct SharedProgramme {
    steps: Arc<BTreeMap<String, Vec<Step>>>,
    datasets: Arc<BTreeMap<String, Value>>,
    catalogue: Option<Arc<Value>>,
}

impl SharedProgramme {
    pub(crate) fn run(&self, name: &str, input: Value, meter: &mut Meter) -> Result<Value> {
        let mut programme = Programme::from_shared_steps(Arc::clone(&self.steps));
        programme.datasets = Arc::clone(&self.datasets);
        programme.catalogue = self.catalogue.clone();
        programme.run(name, input, meter)
    }
}

impl Programme {
    fn from_steps(steps: BTreeMap<String, Vec<Step>>) -> Self {
        Self::from_shared_steps(Arc::new(steps))
    }

    fn from_shared_steps(steps: Arc<BTreeMap<String, Vec<Step>>>) -> Self {
        Self {
            steps, datasets: Arc::default(), catalogue: None, image_reflection: None,
            #[cfg(feature = "hosted")]
            store: None,
            #[cfg(feature = "hosted")]
            attachment: None,
            #[cfg(feature = "hosted")]
            command_sources: None,
            #[cfg(feature = "hosted")]
            browser_host: None,
            #[cfg(feature = "hosted")]
            peer_host: None,
        }
    }

    #[cfg(feature = "hosted")]
    pub(crate) fn scalar_lines(&self) -> Option<scalar_lines::LinePlan> {
        scalar_lines::LinePlan::compile(&self.steps, Arc::clone(&self.datasets))
    }

    pub(crate) fn into_shared(self) -> Result<SharedProgramme> {
        #[cfg(feature = "hosted")]
        if self.store.is_some() || self.attachment.is_some() || self.command_sources.is_some()
            || self.browser_host.is_some() || self.peer_host.is_some() {
            return Err(fail("live host bindings cannot be shared as module code"));
        }
        if self.image_reflection.is_some() { return Err(fail("image reflection cannot be shared as module code")); }
        Ok(SharedProgramme { steps: self.steps, datasets: self.datasets, catalogue: self.catalogue })
    }

    pub(crate) fn static_loader(source: &str, meter: &mut Meter) -> Result<Value> {
        meter.charge(source.len())?;
        let modules = lines(source)?;
        let body = modules.get("loader.declaration").filter(|_| modules.len() == 1)
            .ok_or_else(|| fail("Expected one static loader declaration"))?;
        let v2 = source_v2::is_v2(source);
        let steps = block(body, &mut 0, 2, false, v2)?;
        if v2 { callees(&steps, &BTreeSet::new(), &mut Vec::new())?; }
        let [Step::Let(name, expression)] = steps.as_slice() else { return Err(fail("Expected a static loader result")); };
        if name != "result" { return Err(fail("Expected a static loader result")); }
        value(expression, &Env::new(), meter)
    }

    pub fn admit(sources: &[String], root: &str, grants: &BTreeSet<&str>, meter: &mut Meter) -> Result<Self> {
        Self::admit_entries(sources, &[root], grants, meter)
    }

    pub fn admit_entries(sources: &[String], roots: &[&str], grants: &BTreeSet<&str>, meter: &mut Meter) -> Result<Self> {
        let mut definitions = BTreeMap::new();
        for source in sources {
            meter.charge(source.len())?;
            let v2 = source_v2::is_v2(source);
            for (name, body) in lines(source)? {
                if definitions.insert(name, (body, v2)).is_some() { return Err(fail("duplicate linked process")); }
            }
        }
        fn visit(
            name: &str, definitions: &BTreeMap<String, (Lines<'_>, bool)>, grants: &BTreeSet<&str>,
            active: &mut BTreeSet<String>, admitted: &mut BTreeMap<String, Vec<Step>>,
        ) -> Result<()> {
            if admitted.contains_key(name) || active.contains(name) { return Ok(()); }
            if active.len() >= 64 { return Err(fail("process link depth")); }
            active.insert(name.to_owned());
            let (lines, v2) = definitions.get(name).ok_or_else(|| fail(format!("missing-process: {name}")))?;
            let steps = block(lines, &mut 0, 2, false, *v2)
                .map_err(|error| fail(format!("{name}: {error}")))?;
            if steps.is_empty() { return Err(fail("empty process")); }
            let mut calls = Vec::new();
            callees(&steps, grants, &mut calls)
                .map_err(|error| fail(format!("{name}: {error}")))?;
            for call in calls { visit(&call, definitions, grants, active, admitted)?; }
            active.remove(name);
            admitted.insert(name.to_owned(), steps);
            Ok(())
        }
        let mut admitted = BTreeMap::new();
        for root in roots {
            visit(root, &definitions, grants, &mut BTreeSet::new(), &mut admitted)?;
        }
        Ok(Self::from_steps(admitted))
    }

    // Supplement admission's first error with an inventory of the declared
    // module bodies. This includes helpers that may be outside an entry closure.
    pub fn syntax_inventory(sources: &[String]) -> Result<Value> {
        let mut statements = BTreeSet::new();
        let mut parsed_blockers = BTreeMap::new();
        for source in sources {
            for (name, body) in lines(source)? {
                for (_, line) in &body {
                    let keyword = line.split_ascii_whitespace().next().unwrap_or("");
                    if matches!(keyword, "choose" | "set") {
                        statements.insert(keyword.to_owned());
                    }
                }
                if let Err(error) = block(&body, &mut 0, 2, false, source_v2::is_v2(source)) {
                    parsed_blockers.insert(name, error.to_string());
                }
            }
        }
        Ok(json!({"unsupportedStatementTokens":statements,"firstBlockerByProcess":parsed_blockers}))
    }

    pub fn require_grants(&self, entry: &str, grants: &BTreeSet<&str>) -> Result<()> {
        let mut pending = vec![entry.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) { continue; }
            let body = self.steps.get(&name).ok_or_else(|| fail("missing restricted entry"))?;
            callees(body, grants, &mut pending)?;
        }
        Ok(())
    }

    #[cfg(feature = "hosted")]
    pub fn bind_browser_host(&mut self, host: crate::browser_host::Session) {
        self.browser_host = Some(BrowserBinding::Root(Rc::new(host)));
    }

    #[cfg(feature = "hosted")]
    pub fn bind_peer_host(&mut self, host: Arc<crate::peer_host::PeerHost>, outbound: bool) {
        self.peer_host = Some((host, outbound));
    }

    #[cfg(feature = "hosted")]
    pub fn browser_session(&self) -> Result<Rc<crate::browser_host::Session>> {
        match &self.browser_host {
            Some(BrowserBinding::Root(session)) => Some(Rc::clone(session)),
            Some(BrowserBinding::Child(session)) => session.upgrade(),
            None => None,
        }.ok_or_else(|| fail("missing native browser session"))
    }

    #[cfg(feature = "hosted")]
    pub(crate) fn bind_child_browser(&mut self, session: Weak<crate::browser_host::Session>) {
        self.browser_host = Some(BrowserBinding::Child(session));
    }

    pub fn bind_dataset(&mut self, name: String, data: Value) {
        Arc::make_mut(&mut self.datasets).insert(name, data);
    }

    pub fn bind_catalogue(&mut self, sources: Value) { self.catalogue = Some(Arc::new(sources)); }

    #[cfg(feature = "hosted")]
    pub(crate) fn bind_command_sources(&mut self, sources: crate::command_sources::Sources) {
        self.command_sources = Some(sources);
    }

    pub fn bind_image_reflection(&mut self, identity: Value, files: Value) {
        self.image_reflection = Some((identity, files));
    }

    pub fn bind_reflection_operators(&mut self, roles: Value) {
        if let Some((identity, _)) = self.image_reflection.as_mut() {
            identity["operators"] = roles;
        }
    }

    fn reflect_image(&self, args: &Value, meter: &mut Meter) -> Result<Value> {
        let Some((identity, files)) = self.image_reflection.as_ref() else { return Ok(Value::Null); };
        let fields = args.as_object().ok_or_else(|| fail("expected image reflection coordinates"))?;
        let result = match fields.len() {
            0 => identity.clone(),
            1 if fields.contains_key("path") => files.get(text(&args["path"])?).cloned().unwrap_or(Value::Null),
            1 if fields.contains_key("process") => self.compiled_process(text(&args["process"])?),
            _ => return Err(fail("choose one image file or compiled process")),
        };
        meter.charge(result.to_string().len())?;
        Ok(result)
    }

    #[cfg(feature = "hosted")]
    pub fn bind_attachment(&mut self, mount: Option<Mount>) { self.attachment = mount; }

    #[cfg(feature = "hosted")]
    pub fn bind_store(&mut self, store: Store) {
        self.store = Some(store);
    }

    #[cfg(feature = "hosted")]
    fn storage(&self) -> Result<&Store> {
        self.store.as_ref().ok_or_else(|| fail("missing storage binding"))
    }

    #[cfg(feature = "hosted")]
    pub fn snapshot(&self) -> Result<Value> { self.storage()?.snapshot(None) }

    pub fn run(&self, name: &str, input: Value, meter: &mut Meter) -> Result<Value> {
        #[cfg(feature = "hosted")]
        let env = match &self.browser_host {
            Some(BrowserBinding::Root(session)) => session.root_bindings(),
            _ => Env::new(),
        };
        #[cfg(not(feature = "hosted"))]
        let env = Env::new();
        self.invoke(name, input, env, meter, 0)
    }

    pub(crate) fn run_bound(&self, name: &str, bindings: &Map<String, Value>, meter: &mut Meter) -> Result<Value> {
        let env = bindings.iter().map(|(key, value)| (key.clone(), Rc::new(value.clone()))).collect();
        let steps = self.steps.get(name).ok_or_else(|| fail(format!("missing process {name}")))?;
        self.execute_result(steps, env, meter, 0, name)?.ok_or_else(|| fail(format!("{name}: missing result")))
    }

    pub fn run_child(&self, name: &str, input: Value, env: Env, meter: &mut Meter, parent_depth: usize) -> Result<Value> {
        self.invoke(name, input, env, meter, parent_depth + 1)
    }

    fn invoke(&self, name: &str, input: Value, mut env: Env, meter: &mut Meter, depth: usize) -> Result<Value> {
        let steps = self.steps.get(name).ok_or_else(|| fail("missing-process"))?;
        env.insert("eventInput".to_owned(), Rc::new(input));
        let result = self.execute_result(steps, env, meter, depth, name)?;
        #[cfg(feature = "hosted")]
        let mut result = result;
        #[cfg(feature = "hosted")]
        if let Some(BrowserBinding::Root(session)) = &self.browser_host {
            if let Some(value) = &mut result { session.finish_preparation(name, value, meter)?; }
            if session.is_surface() { return Ok(result.unwrap_or(Value::Null)); }
        }
        #[cfg(feature = "hosted")]
        if matches!(self.browser_host, Some(BrowserBinding::Child(_))) { return Ok(result.unwrap_or(Value::Null)); }
        result.ok_or_else(|| fail("missing result"))
    }

    fn execute_result(&self, steps: &[Step], mut env: Env, meter: &mut Meter, depth: usize, process: &str) -> Result<Option<Value>> {
        #[cfg(all(feature = "hosted", not(feature = "test-faults")))]
        if let Some((Step::Let(name, Expr::Record(fields)), prefix)) = steps.split_last()
            && name == "result"
        {
            self.execute(prefix, &mut env, meter, depth, process, &[])?;
            meter.charge(1)?; // Let instruction.
            meter.charge(1)?; // Result record.
            let invoke = |query: &str, input, scope: &Env, meter: &mut Meter| {
                self.execute_port(process, "kernel.invoke", json!({"query":query, "input":input}),
                    &mut scope.clone(), meter, depth)
            };
            let mut values = Vec::with_capacity(fields.len());
            for (key, expr) in fields {
                values.push((key, bind_value(expr, &env, meter, Some(&invoke))?));
            }
            // Every field has been evaluated in source order. Release the local
            // roots so values solely owned by the result can move into it.
            drop(env);
            let mut record = Map::with_capacity(fields.len());
            for (key, value) in values {
                record.insert(key.clone(), value.into_value());
            }
            return Ok(Some(Value::Object(record)));
        }
        self.execute(steps, &mut env, meter, depth, process, &[])?;
        Ok(env.remove("result").map(Binding::into_value))
    }

    fn execute(&self, steps: &[Step], env: &mut Env, meter: &mut Meter, depth: usize, process: &str, parent: &[usize]) -> Result<()> {
        if depth > 96 { return Err(Box::new(RuntimeLimit("process depth limit"))); }
        let invoke = |query: &str, input, scope: &Env, meter: &mut Meter| {
            self.execute_port(process, "kernel.invoke", json!({"query":query, "input":input}),
                &mut scope.clone(), meter, depth)
        };
        let eval = |expr, scope: &Env, meter: &mut Meter| evaluate(expr, scope, meter, Some(&invoke));
        for (index, step) in steps.iter().enumerate() {
            let address = Vec::new();
            #[cfg(feature = "test-faults")]
            let trace = meter.1.clone();
            #[cfg(feature = "test-faults")]
            let address = if trace.is_some() { let mut path = parent.to_vec(); path.push(index); path } else { address };
            #[cfg(not(feature = "test-faults"))]
            let _ = (index, parent);
            #[cfg(feature = "test-faults")]
            let record = |kind: &str, data: Value| {
                if let Some(trace) = &trace {
                    let mut trace = trace.borrow_mut();
                    if trace.events.len() < 6000 {
                        trace.events.push(json!({"process":process,"address":address,"kind":kind,"data":data}));
                    } else { trace.dropped += 1; }
                }
            };
            let nested = |field| {
                if address.is_empty() { return Vec::new(); }
                let mut path = address.clone();
                path.push(field);
                path
            };
            meter.charge(1)?;
            match step {
                Step::Let(name, expr) => {
                    let value = let_value(name, expr, env, meter, Some(&invoke));
                    env.bind(name, value?);
                }
                Step::Assert(expr, message) => {
                    #[cfg(feature = "test-faults")]
                    if let Some(trace) = &trace { trace.borrow_mut().operands = Some(Vec::new()); }
                    let checked = observe(expr, env, meter, Some(&invoke));
                    #[cfg(feature = "test-faults")]
                    if let Some(trace) = &trace {
                        let operands = trace.borrow_mut().operands.take();
                        record("assert", json!({"passed":checked.as_ref().is_ok_and(|value| truth(value)),
                            "fault":checked.is_err(),"operands":operands}));
                    }
                    if !truth(checked?.as_ref()) {
                        return Err(fail(message));
                    }
                }
                Step::When(expr, body) => {
                    #[cfg(feature = "test-faults")]
                    if let Some(trace) = &trace { trace.borrow_mut().operands = Some(Vec::new()); }
                    let checked = observe(expr, env, meter, Some(&invoke));
                    #[cfg(feature = "test-faults")]
                    if let Some(trace) = &trace {
                        let operands = trace.borrow_mut().operands.take();
                        record("when", json!({"taken":checked.as_ref().is_ok_and(|value| truth(value)),
                            "fault":checked.is_err(),"operands":operands}));
                    }
                    if truth(checked?.as_ref()) { self.execute(body, env, meter, depth, process, &nested(2))?; }
                }
                Step::Call(name) => {
                    let steps = self.steps.get(name).ok_or_else(|| fail("missing-process"))?;
                    // A process call is a function boundary: it may read caller inputs, but only its result returns.
                    let mut scope = env.clone();
                    self.execute(steps, &mut scope, meter, depth + 1, name, &[])?;
                    if let Some(result) = scope.get("result") {
                        env.insert("result".to_owned(), result.clone());
                    }
                }
                Step::Each { items, item, body } => {
                    let values = bind_value(items, env, meter, Some(&invoke))?;
                    let parent = Rc::new(env.clone());
                    let mut local = Env::child(&parent);
                    for binding in values.items()? {
                        local.bind(item, binding);
                        self.execute(body, &mut local, meter, depth, process, &nested(3))?;
                        local.reset();
                    }
                }
                Step::Try { body, error, catch } => {
                    if let Err(fault) = self.execute(body, env, meter, depth, process, &nested(1)) {
                        if fault.is::<RuntimeLimit>() { return Err(fault); }
                        env.bind(error, Binding::new(json!({"name":"Error","message":fault.to_string()})));
                        #[cfg(feature = "test-faults")]
                        if trace.is_some() { record("catch", json!({"diagnostic":fault.to_string().chars().take(240).collect::<String>()})); }
                        self.execute(catch, env, meter, depth, process, &nested(3))?;
                    }
                }
                Step::Fold { items, item, accumulator, initial, body, yielded, into } => {
                    #[cfg(all(feature = "hosted", not(feature = "test-faults")))]
                    if let Some(value) = record_sum::fold(items, item, accumulator, initial, body, yielded, env, meter) {
                        env.insert(into.clone(), Rc::new(value));
                        continue;
                    }
                    let values = bind_value(items, env, meter, Some(&invoke))?;
                    let mut acc = bind_value(initial, env, meter, Some(&invoke))?;
                    let parent = Rc::new(env.clone());
                    let mut local = Env::child(&parent);
                    for binding in values.items()? {
                        local.bind(item, binding);
                        local.bind(accumulator, acc);
                        self.execute(body, &mut local, meter, depth, process, &nested(5))?;
                        acc = fold_yield(yielded, accumulator, &mut local, meter, Some(&invoke))?;
                        local.reset();
                    }
                    env.bind(into, acc);
                }
                Step::Port { name, args, into } => {
                    #[cfg(not(feature = "test-faults"))]
                    if name == "record.fromEntries"
                        && let Expr::Record(fields) = args
                        && let [(key, entries)] = fields.as_slice()
                        && key == "entries"
                    {
                        meter.charge(1)?; // Argument record.
                        let entries = bind_value(entries, env, meter, Some(&invoke))?;
                        let rows = entries.items()?;
                        let mut result = Map::with_capacity(rows.size_hint().0);
                        for row in rows {
                            let mut pair = row.items()?;
                            if pair.size_hint().0 != 2 { return Err(fail("expected pair")); }
                            let key = pair.next().expect("validated pair");
                            let value = pair.next().expect("validated pair");
                            let key = text(&key)?;
                            if key.contains('\0') { return Err(fail("reserved record key")); }
                            result.insert(key.to_owned(), value.into_value());
                        }
                        env.bind(into, Binding::new(Value::Object(result)));
                        continue;
                    }
                    #[cfg(not(feature = "test-faults"))]
                    if let Some(result) = ScalarPort::named(name)
                        .and_then(|port| port.from_expression(args, env, meter, Some(&invoke)))
                    {
                        env.bind(into, Binding::new(result?));
                        continue;
                    }
                    let args = eval(args, env, meter)?;
                    #[cfg(feature = "test-faults")]
                    let query = if trace.is_some() && name == "kernel.invoke" { args["query"].as_str().map(str::to_owned) } else { None };
                    #[cfg(feature = "test-faults")]
                    if trace.is_some() { record("port-start", json!({"port":name,"query":query})); }
                    let result = self.execute_port(process, name, args, env, meter, depth);
                    #[cfg(feature = "test-faults")]
                    if trace.is_some() {
                        record("port-end", json!({"port":name,"query":query,"ok":result.is_ok(),
                            "result":result.as_ref().ok().map(|v| observation(Some(v))),
                            "revision":if name == "storage.cas" { result.as_ref().ok().and_then(|v| v["revision"].as_u64()) } else { None },
                            "sourceHash":if name == "storage.cas" { result.as_ref().ok().and_then(|v| v["sourceHash"].as_str()) } else { None }}));
                    }
                    let result = result?;
                    env.bind(into, Binding::new(result));
                }
            }
        }
        Ok(())
    }
    fn execute_port(&self, process: &str, name: &str, args: Value, env: &mut Env, meter: &mut Meter, depth: usize) -> Result<Value> {
        #[cfg(not(feature = "hosted"))]
        let _ = process;
        Ok(match name {
            #[cfg(feature = "hosted")]
            name if crate::browser_host::supports_port(name) => self.browser_session()?.port(process, name, &args, env, meter, depth)?,
            #[cfg(feature = "hosted")]
            name if crate::peer_host::supports_port(name) => {
                let (host, outbound) = self.peer_host.as_ref().ok_or_else(|| fail("missing Temple peer binding"))?;
                meter.charge(serde_json::to_vec(&args)?.len())?;
                let result = host.effect(name, &args, *outbound)?;
                meter.charge(serde_json::to_vec(&result)?.len())?;
                result
            }
            "kernel.evaluate" => {
                meter.charge(serde_json::to_vec(&args)?.len())?;
                let expression = surface::expression(&args["expression"], 0)?;
                let bindings = args["bindings"].as_object().ok_or_else(|| fail("expected evaluation bindings"))?;
                let locals = bindings.iter().map(|(key, value)| (key.clone(), Rc::new(value.clone()))).collect();
                value(&expression, &locals, meter)?
            }
            "json.parse" => {
                let input = text(&args["text"])?;
                meter.charge(input.len())?;
                let parsed = serde_json::from_str(input)?;
                compat_value::external(&parsed)?;
                parsed
            }
            "json.stringify" | "decompiler.literal" => {
                let input = args.get("value").ok_or_else(|| fail("missing JSON value"))?;
                let output = compat_value::stringify(input, &args["space"])?;
                meter.charge(output.len())?;
                json!(output)
            }
            "value.freeze" => args["value"].clone(),
            "value.sort" => {
                let mut values = list(&args["values"])?.to_vec();
                meter.charge(values.len().saturating_mul(8))?;
                values.sort_by(|a, b| match args["mode"].as_str() {
                    Some("numeric") => {
                        let a = numeric_input(a);
                        let b = numeric_input(b);
                        if a == b { std::cmp::Ordering::Equal } else { a.total_cmp(&b) }
                    }
                    Some("locale") => compat_value::compare(&js_string(a), &js_string(b)),
                    _ => js_string(a).encode_utf16().cmp(js_string(b).encode_utf16()),
                });
                Value::Array(values)
            }
            "value.sortJson" => {
                let mut entries = Vec::new();
                for value in list(&args["values"])? {
                    let key = compat_value::stringify(value, &Value::Null)?;
                    meter.charge(key.len().saturating_add(8))?;
                    entries.push((key, value));
                }
                entries.sort_by(|(left, _), (right, _)| compat_value::compare(left, right));
                Value::Array(entries.into_iter().map(|(_, value)| value.clone()).collect())
            }
            "value.groupTextPairs" => {
                let mut groups = std::collections::BTreeMap::<&str, Vec<&Value>>::new();
                let mut keys = Vec::new();
                for entry in list(&args["entries"])? {
                    let [key, value] = list(entry)? else { return Err(fail("Expected a text-keyed pair")); };
                    let key = text(key)?;
                    meter.charge(key.len().saturating_add(8))?;
                    let group = groups.entry(key).or_default();
                    if group.is_empty() { keys.push(key); }
                    group.push(value);
                }
                keys.sort_by(|left, right| compat_value::compare(left, right));
                Value::Array(keys.into_iter().map(|key| json!([key, groups[key]])).collect())
            }
            "text.trimFields" => {
                let fields = list(&args["fields"])?;
                let mut values = list(&args["values"])?.to_vec();
                for value in &mut values {
                    let record = value.as_object_mut().ok_or_else(|| fail("Expected a record of text fields"))?;
                    for field in fields {
                        let item = record.get_mut(text(field)?).ok_or_else(|| fail("Missing text field"))?;
                        let trimmed = text(item)?.trim_matches(js_space);
                        meter.charge(trimmed.len().saturating_add(1))?;
                        *item = json!(trimmed);
                    }
                }
                Value::Array(values)
            }
            "text.base64url" => {
                use base64ct::{Base64UrlUnpadded, Encoding};
                let bytes = text(&args["value"])?.as_bytes();
                meter.charge(bytes.len())?;
                json!(Base64UrlUnpadded::encode_string(bytes))
            }
            "text.compare" => json!(compat_value::compare(text(&args["left"])?, text(&args["right"])?) as i32),
            "text.upperCase" => json!(text(&args["value"])?.to_uppercase()),
            "text.utf8Length" => json!(text(&args["value"])?.len()),
            #[cfg(feature = "hosted")]
            "html.select" => html_source::select(&args, meter)?,
            #[cfg(feature = "hosted")]
            "html.edit" => html_source::edit(&args, meter)?,
            "text.match" | "text.matchAll" | "text.replace" => compat_value::regex_port(name, &args, meter)?,
            "number.format" => compat_value::format_number(&args["value"], &args["digits"])?,
            "kernel.invoke" => self.invoke(text(&args["query"])?, args.get("input").cloned().unwrap_or(json!({})), env.clone(), meter, depth + 1)?,
            #[cfg(feature = "hosted")]
            "attachment.verify" => json!(self.attachment.as_ref().is_some_and(|mount| mount.read(&args).is_ok())),
            #[cfg(feature = "hosted")]
            "storage.snapshot" => self.storage()?.snapshot(args.get("revision"))?,
            #[cfg(feature = "hosted")]
            "storage.operation" => self.storage()?.operation(&args["operationId"])?,
            #[cfg(feature = "hosted")]
            "storage.cas" => {
                if let Some(BrowserBinding::Root(session)) = &self.browser_host {
                    session.require_store_write()?;
                }
                self.storage()?.cas(&args)?
            }
            #[cfg(feature = "hosted")]
            "storage.history" => self.storage()?.history()?,
            "reflection.image" => self.reflect_image(&args, meter)?,
            "rel.encode" => json!(rel::encode(&args["value"], text(&args["kind"])?)?),
            "rel.decode" => rel::decode(text(&args["text"])?, text(&args["kind"])?)?,
            "scalar.read" => rel::scalar(text(&args["text"])?)?,
            "scalar.quoteValue" => json!(rel::literal(&args["value"])?),
            "record.get" => {
                let key = text(&args["key"])?;
                if key.contains('\0') { return Err(fail("reserved record key")); }
                args["record"].get(key).cloned().unwrap_or(Value::Null)
            }
            "text.split" if args["pattern"] == r"\r?\n" => {
                let mut parts = text(&args["value"])?.split('\n').peekable();
                let mut result = Vec::new();
                while let Some(part) = parts.next() {
                    result.push(if parts.peek().is_some() { part.strip_suffix('\r').unwrap_or(part) } else { part });
                }
                json!(result)
            }
            "source.catalogue" if args.as_object().is_some_and(Map::is_empty) =>
                self.catalogue.as_deref().cloned().ok_or_else(|| fail("missing source catalogue binding"))?,
            #[cfg(feature = "hosted")]
            "source.directory" | "source.readText" => {
                let sources = self.command_sources.as_ref().ok_or_else(|| fail("missing local command source binding"))?;
                let path = text(&args["path"])?;
                if name == "source.directory" { sources.directory(path, meter)? }
                else { sources.read_text(path, meter)? }
            }
            "source.observe" => {
                let source = text(&args["text"])?;
                if text(&args["file"])?.encode_utf16().count() > 4096 {
                    return Err(fail("source identity length limit"));
                }
                let (_, expression) = authored_action(source, meter)?;
                json!({"sourceHash":rel::hash(source),"module":{
                    "protocol":"temple/surface-process-module/1",
                    "queries":{"run":[{"let":"result","value":expression}]}
                }})
            }
            "encounter.execute" => {
                if !args.as_object().is_some_and(|fields| fields.len() == 3)
                    || args["entry"] != "run" || !args.as_object().is_some_and(|fields| fields.contains_key("input")) {
                    return Err(fail("expected source, run entry and input"));
                }
                let (expression, _) = authored_action(text(&args["text"])?, meter)?;
                let locals = Env::from([("eventInput".to_owned(), Rc::new(args["input"].clone()))]);
                value(&expression, &locals, meter)?
            }
            "text.split" => compat_value::regex_port(name, &args, meter)?,
            "text.join" => json!(list(&args["values"])?.iter().map(join_part)
                .collect::<Vec<_>>().join(text(&args["separator"])?)),
            "text.replaceAll" => json!(text(&args["value"])?.replace(text(&args["search"])?, text(&args["replacement"])?)),
            "value.type" => json!(js_type(&args["value"])),
            "value.string" => json!(js_string(&args["value"])),
            "value.describe" => json!({"type":js_type(&args["value"]),
                "array":args["value"].is_array(),"null":args["value"].is_null(),
                "plain":args["value"].is_object() && !is_absent(&args["value"]),
                "finite":args["value"].is_number(),"dataOnly":true,"dense":true}),
            "record.put" => {
                let mut record = args["record"].as_object()
                    .ok_or_else(|| fail("expected record"))?.clone();
                let key = text(&args["key"])?;
                if key.contains('\0') { return Err(fail("reserved record key")); }
                let value = args.get("value").ok_or_else(|| fail("missing record value"))?;
                record.shift_remove(compat_value::ADMISSION);
                record.insert(key.to_owned(), value.clone());
                Value::Object(record)
            }
            "digest.sha256" => json!(rel::hash(text(&args["text"])?)),
            "json.canonical" | "json.canonicalCompact" => {
                let encoded = if name == "json.canonical" { compat_value::canonical_json(&args["value"])? }
                    else { compat_value::canonical_json_compact(&args["value"])? };
                meter.charge(encoded.len())?;
                json!(encoded)
            }
            "signature.ed25519.verify" => json!(crate::signature::verify_ed25519(
                text(&args["text"])?, text(&args["publicKey"])?, text(&args["signature"])?, meter,
            )?),
            "record.entries" => {
                let value = &args["value"];
                if let Some(items) = value.as_array() {
                    json!(items.iter().enumerate().map(|(index, item)| json!([index.to_string(), item]))
                        .collect::<Vec<_>>())
                } else {
                    let record = value.as_object().filter(|_| !is_absent(value))
                        .ok_or_else(|| fail("expected record"))?;
                    Value::Array(compat_value::fields(record).iter().map(|(key, value)| json!([key, value])).collect())
                }
            }
            "application.data" => {
                let fields = args.as_object().ok_or_else(|| fail("expected data arguments"))?;
                let dataset = match fields.get("name") {
                    None if fields.is_empty() => "",
                    Some(name) if fields.len() == 1 => text(name)?,
                    _ => return Err(fail("unsupported data arguments")),
                };
                self.datasets.get(dataset).cloned()
                    .ok_or_else(|| fail(format!("unknown application dataset {dataset}")))?
            }
            "list.take" => {
                let values = list(&args["values"])?;
                let limit = args["limit"].as_u64().ok_or_else(|| fail("Expected a nonnegative list limit"))?;
                let count = values.len().min(usize::try_from(limit)?);
                meter.charge(count)?;
                Value::Array(values[..count].to_vec())
            }
            "record.fromEntries" => {
                let entries = list(&args["entries"])?;
                let mut result = Map::with_capacity(entries.len());
                for entry in entries { insert_entry(&mut result, entry)?; }
                Value::Object(result)
            }
            "text.startsWith" => json!(text(&args["value"])?.starts_with(text(&args["search"])?)),
            "text.endsWith" => json!(text(&args["value"])?.ends_with(text(&args["search"])?)),
            "text.indexOf" => {
                let value = text(&args["value"])?;
                let from = numeric_input(&args["from"]).max(0.0) as usize;
                let offset = value.char_indices().scan(0, |units, (offset, ch)| {
                    let prior = *units;
                    *units += ch.len_utf16();
                    Some((prior, offset))
                }).find_map(|(units, offset)| (units >= from).then_some(offset)).unwrap_or(value.len());
                let index = value[offset..].find(text(&args["search"])?).map(|i| i + offset)
                    .map(|offset| value[..offset].encode_utf16().count() as i64).unwrap_or(-1);
                json!(index)
            }
            "text.slice" => {
                let value = text(&args["value"])?;
                let length = value.encode_utf16().count();
                let boundary = |n: &Value| {
                    let n = numeric_input(n) as i64;
                    if n < 0 { length.saturating_sub(n.unsigned_abs() as usize) }
                    else { (n as usize).min(length) }
                };
                let start = boundary(&args["start"]);
                let end = args.get("end").filter(|v| !is_absent(v)).map_or(length, boundary);
                let units: Vec<_> = value.encode_utf16().skip(start).take(end.saturating_sub(start)).collect();
                json!(String::from_utf16_lossy(&units))
            }
            "number.calculate" => calculate(text(&args["operation"])?, list(&args["values"])?)?,
            "matrix.rank" => matrix_rank(&args["matrix"], args.get("tolerance").map(numeric_input).unwrap_or(1e-12), meter)?,
            "matrix.vectorMultiply" => matrix_vector_multiply(&args["matrix"], &args["vector"], meter)?,
            #[cfg(feature = "hosted")]
            "http.decodePathSegment" => {
                let encoded = text(&args["value"])?;
                meter.charge(encoded.len())?;
                json!(crate::http::decode_path(encoded)?)
            }
            "path.resolvePosix" => {
                use std::path::{Component, Path, PathBuf};
                let base = text(&args["base"])?;
                let path = text(&args["path"])?;
                if !base.starts_with('/') || base.contains('\0') || path.contains('\0') {
                    return Err(fail("Expected a POSIX path and an absolute base"));
                }
                meter.charge(base.len().saturating_add(path.len()))?;
                let joined = Path::new(base).join(path);
                let mut result = PathBuf::from("/");
                for part in joined.components() {
                    match part {
                        Component::Normal(name) => result.push(name),
                        Component::ParentDir => { result.pop(); }
                        Component::RootDir | Component::CurDir => {}
                        Component::Prefix(_) => return Err(fail("Unsupported POSIX path prefix")),
                    }
                }
                json!(result)
            }
            "time.parseRfc3339" => {
                let source = text(&args["value"])?;
                meter.charge(source.len())?;
                let instant = chrono::DateTime::parse_from_rfc3339(source)
                    .map_err(|_| fail("Expected an RFC 3339 timestamp"))?;
                json!(instant.timestamp_millis())
            }
            "time.formatUtc" => {
                let millis = args["milliseconds"].as_i64().ok_or_else(|| fail("expected integer UTC milliseconds"))?;
                let instant = chrono::DateTime::from_timestamp_millis(millis).ok_or_else(|| fail("UTC instant out of range"))?;
                let precision = if args["fractional"] == true { chrono::SecondsFormat::Millis } else { chrono::SecondsFormat::Secs };
                json!(instant.to_rfc3339_opts(precision, true))
            }
            "text.normalizeNfc" => {
                let value = text(&args["value"])?;
                meter.charge(value.len())?;
                json!(value.nfc().collect::<String>())
            }
            "text.trim" | "text.lowerCase" | "text.matches" | "number.parse" | "number.isNatural" | "csv.read" =>
                ScalarPort::named(name).expect("matched scalar port").from_record(&args, meter)?,
            _ => return Err(fail(format!("unbound port {name}"))),
        })
    }

}

// The authoring ABI admits only a single pure scalar expression for run.
// Its observation is inspection data. Execution reparses the source and
// supplies only the declared event input under the caller's meter.
fn authored_action(source: &str, meter: &mut Meter) -> Result<(Expr, Value)> {
    fn observe(expression: &Expr) -> Result<Value> {
        match expression {
            Expr::Literal(value) if value.is_number() || value.is_boolean()
                || value.as_str().is_some_and(|text| !text.starts_with('$')) => Ok(value.clone()),
            Expr::Ref(path) if path.as_slice() == ["eventInput"] => Ok(json!("$eventInput")),
            Expr::Apply(name, args) if matches!(name.as_str(), "concat" | "add" | "eq" | "if") => {
                let mut observed = vec![json!(name)];
                for arg in args { observed.push(observe(arg)?); }
                Ok(Value::Array(observed))
            }
            _ => Err(fail("ACTION: Only the declared input and supported pure scalar expressions are available.")),
        }
    }

    if source.encode_utf16().count() > 160_000 { return Err(fail("source text length limit")); }
    meter.charge(source.len())?;
    let definitions = lines(source)?;
    let body = definitions.get("run").filter(|_| definitions.len() == 1)
        .ok_or_else(|| fail("ACTION: This profile requires exactly one process named run."))?;
    if source_v2::is_v2(source) { return Err(fail("ACTION: This profile requires source version 1.")); }
    let mut steps = block(body, &mut 0, 2, false, false)?;
    if steps.len() != 1 { return Err(fail("ACTION: Use one expression-valued result.")); }
    let Some(Step::Let(name, expression)) = steps.pop() else {
        return Err(fail("ACTION: Use one expression-valued result."));
    };
    if name != "result" { return Err(fail("ACTION: Use one expression-valued result.")); }
    let observed = observe(&expression)?;
    Ok((expression, observed))
}

fn js_type(value: &Value) -> &'static str {
    if is_absent(value) { return "undefined"; }
    match value {
        Value::Bool(_) => "boolean", Value::Number(_) => "number", Value::String(_) => "string",
        _ => "object",
    }
}

pub(crate) fn js_string(value: &Value) -> String {
    if is_absent(value) { return "undefined".to_owned(); }
    match value {
        Value::String(text) => text.clone(),
        Value::Object(_) => "[object Object]".to_owned(),
        Value::Array(values) => values.iter().map(join_part)
            .collect::<Vec<_>>().join(","),
        _ => value.to_string(),
    }
}

fn join_part(value: &Value) -> String {
    if value.is_null() || is_absent(value) { String::new() } else { js_string(value) }
}

fn text(value: &Value) -> Result<&str> {
    value.as_str().ok_or_else(|| fail("invalid-arguments: expected text"))
}

fn integer(value: &Value) -> Result<i64> {
    value.as_i64().ok_or_else(|| fail("expected integer"))
}

fn index(value: &Value) -> Result<usize> {
    Ok(usize::try_from(integer(value)?)?)
}

fn list(value: &Value) -> Result<&[Value]> {
    value.as_array().map(Vec::as_slice).ok_or_else(|| fail("expected list"))
}

fn truth(value: &Value) -> bool {
    if is_absent(value) { return false; }
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::String(value) => !value.is_empty(),
        Value::Number(value) => value.as_f64() != Some(0.0),
        _ => true,
    }
}

pub(crate) fn js_space(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000D}' | '\u{0020}' | '\u{00A0}' | '\u{1680}' |
        '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' |
        '\u{3000}' | '\u{FEFF}')
}

pub(crate) fn numeric_input(value: &Value) -> f64 {
    match value {
        Value::Null => 0.0,
        Value::Bool(value) => if *value { 1.0 } else { 0.0 },
        Value::Number(value) => value.as_f64().unwrap_or(f64::NAN),
        Value::Object(_) => f64::NAN,
        Value::String(_) | Value::Array(_) => {
            let string = js_string(value);
            let text = string.trim_matches(js_space);
            if text.is_empty() { return 0.0; }
            // Number accepts zero-padded decimal strings such as the month
            // and day extracted from an ISO date.
            if let Some(prefix) = text.get(..2) {
                let radix = match prefix {
                    "0x" | "0X" => Some(16),
                    "0o" | "0O" => Some(8),
                    "0b" | "0B" => Some(2),
                    _ => None,
                };
                if let Some(radix) = radix {
                    let digits = &text[2..];
                    if digits.is_empty() { return f64::NAN; }
                    return digits.chars().fold(0.0, |value, digit|
                        value * f64::from(radix) + digit.to_digit(radix).map_or(f64::NAN, f64::from));
                }
            }
            match text {
                "Infinity" | "+Infinity" => f64::INFINITY,
                "-Infinity" => f64::NEG_INFINITY,
                _ if text.bytes().all(|byte| byte.is_ascii_digit() || b"+-.eE".contains(&byte)) =>
                    text.parse::<f64>().unwrap_or(f64::NAN),
                _ => f64::NAN,
            }
        }
    }
}

fn matrix_rows(value: &Value, meter: &mut Meter) -> Result<Vec<Vec<f64>>> {
    let rows = value.as_array().ok_or_else(|| fail("matrix must be an array of rows"))?;
    meter.charge(rows.len())?;
    let mut result = Vec::with_capacity(rows.len());
    let mut width = None;
    for row in rows {
        let values = row.as_array().ok_or_else(|| fail("matrix row must be an array"))?;
        if width.is_some_and(|expected| expected != values.len()) {
            return Err(fail("matrix rows must have equal width"));
        }
        width = Some(values.len());
        meter.charge(values.len())?;
        let values = values.iter().map(numeric_input).collect::<Vec<_>>();
        if values.iter().any(|value| !value.is_finite()) {
            return Err(fail("matrix values must be finite numbers"));
        }
        result.push(values);
    }
    Ok(result)
}

fn matrix_rank(value: &Value, tolerance: f64, meter: &mut Meter) -> Result<Value> {
    if !tolerance.is_finite() || tolerance < 0.0 { return Err(fail("matrix rank tolerance must be finite and nonnegative")); }
    let mut matrix = matrix_rows(value, meter)?;
    let rows = matrix.len();
    let columns = matrix.first().map_or(0, Vec::len);
    let (mut pivot_row, mut rank) = (0, 0);
    for column in 0..columns {
        if pivot_row == rows { break; }
        meter.charge(rows - pivot_row)?;
        let best = (pivot_row..rows).max_by(|left, right|
            matrix[*left][column].abs().total_cmp(&matrix[*right][column].abs())).unwrap();
        if matrix[best][column].abs() <= tolerance { continue; }
        matrix.swap(pivot_row, best);
        let pivot = matrix[pivot_row][column];
        meter.charge((rows - pivot_row - 1).saturating_mul(columns - column))?;
        for row in pivot_row + 1..rows {
            let factor = matrix[row][column] / pivot;
            for entry in column..columns { matrix[row][entry] -= factor * matrix[pivot_row][entry]; }
        }
        pivot_row += 1;
        rank += 1;
    }
    Ok(json!(rank))
}

fn matrix_vector_multiply(matrix: &Value, vector: &Value, meter: &mut Meter) -> Result<Value> {
    let matrix = matrix_rows(matrix, meter)?;
    let vector = vector.as_array().ok_or_else(|| fail("vector must be an array"))?;
    meter.charge(vector.len())?;
    let vector = vector.iter().map(numeric_input).collect::<Vec<_>>();
    if matrix.first().is_some_and(|row| row.len() != vector.len()) {
        return Err(fail("matrix width must equal vector length"));
    }
    if vector.iter().any(|value| !value.is_finite()) { return Err(fail("vector values must be finite numbers")); }
    meter.charge(matrix.len().saturating_mul(vector.len()))?;
    let result = matrix.iter().map(|row| row.iter().zip(&vector).map(|(a, b)| a * b).sum::<f64>()).collect::<Vec<_>>();
    if result.iter().any(|value| !value.is_finite()) { return Err(fail("matrix vector product is nonfinite")); }
    Ok(json!(result))
}

fn calculate(operation: &str, values: &[Value]) -> Result<Value> {
    let numbers: Vec<_> = values.iter().map(numeric_input).collect();
    calculate_numbers(operation, &numbers)
}

fn calculate_numbers(operation: &str, numbers: &[f64]) -> Result<Value> {
    let operand = |index| numbers.get(index).copied().unwrap_or(f64::NAN);
    let a = operand(0);
    let b = operand(1);
    let result = match operation {
        "add" => numbers.iter().sum(),
        "ceil" => a.ceil(),
        "abs" => a.abs(),
        "power" => a.powf(b),
        "sin" => a.sin(),
        "cos" => a.cos(),
        "hypot" => a.hypot(b),
        "uint32" => if a.is_finite() { a.trunc().rem_euclid(4_294_967_296.0) } else { 0.0 },
        "divide" => a / b,
        "subtract" => a - b,
        "remainder" => a % b,
        "floor" => a.floor(),
        "multiply" => numbers.iter().product(),
        "round" => {
            let floor = a.floor();
            if a - floor >= 0.5 { floor + 1.0 } else { floor }
        }
        "min" | "max" if numbers.iter().any(|n| n.is_nan()) => f64::NAN,
        "min" => numbers.iter().copied().fold(f64::INFINITY, f64::min),
        "max" => numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        "less" => return Ok(json!(a < b)),
        "greater" => return Ok(json!(a > b)),
        "lessEqual" => return Ok(json!(a <= b)),
        "greaterEqual" => return Ok(json!(a >= b)),
        _ => return Err(fail(format!("unsupported number.calculate operation {operation}"))),
    };
    numeric_result(result)
}

pub(crate) fn numeric_result(result: f64) -> Result<Value> {
    if !result.is_finite() { return Err(fail("Nonfinite numeric result")); }
    if result.fract() == 0.0 && result.abs() <= 9_007_199_254_740_991.0 {
        return Ok(json!(result as i64));
    }
    Ok(json!(result))
}

fn decimal_pattern(value: &str, whole: usize, fraction: usize) -> bool {
    let digits = |text: &str, maximum| (1..=maximum).contains(&text.len())
        && text.bytes().all(|byte| byte.is_ascii_digit());
    match value.split_once('.') {
        Some((left, right)) => digits(left, whole) && digits(right, fraction),
        None => digits(value, whole),
    }
}

fn date_pattern(value: &str) -> bool {
    let [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2] = value.as_bytes() else { return false; };
    let digits = [y1, y2, y3, y4, m1, m2, d1, d2];
    if *y1 == b'0' || !digits.iter().all(|digit| digit.is_ascii_digit()) { return false; }
    let pair = |left, right| (left - b'0') * 10 + right - b'0';
    (1..=12).contains(&pair(*m1, *m2)) && (1..=31).contains(&pair(*d1, *d2))
}

fn bounded_match(value: &str, pattern: &str, flags: &str) -> Result<bool> {
    let mut chars = value.bytes();
    match (pattern, flags) {
        ("^[a-zA-Z][a-zA-Z0-9-]*$", "") => return Ok(chars.next().is_some_and(|b| b.is_ascii_alphabetic())
            && chars.all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        ("^[a-zA-Z_:][a-zA-Z0-9_:.-]*$", "") => return Ok(chars.next().is_some_and(|b| b.is_ascii_alphabetic() || b"_:".contains(&b))
            && chars.all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))),
        ("^[a-f0-9]{64}$", "") => return Ok(value.len() == 64
            && value.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))),
        (r"^https?://[^\s]+$", "") => {
            let rest = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://"));
            return Ok(rest.is_some_and(|rest| !rest.is_empty() && !rest.chars().any(js_space)));
        }
        ("^[A-Za-z][A-Za-z0-9_.-]{0,63}$", "") => return Ok(value.len() <= 64
            && chars.next().is_some_and(|b| b.is_ascii_alphabetic())
            && chars.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))),
        ("^on", "i") => return Ok(value.as_bytes().get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"on"))),
        ("^\\s*(javascript|data):", "i") => {
            let text = value.trim_start_matches(js_space).to_ascii_lowercase();
            return Ok(text.starts_with("javascript:") || text.starts_with("data:"));
        }
        ("^[1-9][0-9]{3}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])$", "") =>
            return Ok(date_pattern(value)),
        ("^[0-9]{1,2}([.][0-9]{1,2})?$", "") => return Ok(decimal_pattern(value, 2, 2)),
        ("^[0-9]{1,9}([.][0-9]{1,4})?$", "") => return Ok(decimal_pattern(value, 9, 4)),
        ("^[0-9]{1,9}$", "") => return Ok(decimal_pattern(value, 9, 0)),
        (_, "") => (),
        _ => return Err(fail("unsupported-pattern")),
    }
    let (minimum, maximum) = pattern.strip_prefix(r"^[\s\S]{")
        .and_then(|pattern| pattern.strip_suffix("}$"))
        .and_then(|bounds| bounds.split_once(','))
        .ok_or_else(|| fail("unsupported-pattern"))?;
    let minimum = match minimum { "0" => 0, "1" => 1, _ => return Err(fail("unsupported-pattern")) };
    let maximum = maximum.parse::<usize>().ok().filter(|n| (minimum..=160_000).contains(n))
        .ok_or_else(|| fail("unsupported-pattern"))?;
    Ok((minimum..=maximum).contains(&value.encode_utf16().count()))
}

fn reference_root<'a>(path: &[String], env: &'a Env) -> Result<&'a Binding> {
    env.get(&path[0]).ok_or_else(|| fail(format!("unknown binding {}", path[0])))
}

fn reference_location<'a>(path: &[String], env: &'a Env) -> Result<Option<(&'a Binding, usize)>> {
    let mut current = reference_root(path, env)?;
    let mut start = 1;
    while start < path.len() {
        let Binding::Record(fields) = current else { break; };
        if let Some(next) = fields.find(&path[start]) { current = next; }
        else if start + 1 == path.len() { return Ok(None); }
        else { return Err(fail("invalid reference path")); }
        start += 1;
    }
    Ok(Some((current, start)))
}

fn reference<'a>(path: &[String], env: &'a Env) -> Result<Option<&'a Value>> {
    match reference_location(path, env)? {
        Some((root, start)) => reference_tail(path, start, root),
        None => Ok(None),
    }
}

fn reference_path<'a>(path: &[String], current: &'a Value) -> Result<Option<&'a Value>> {
    reference_tail(path, 1, current)
}

fn reference_tail<'a>(path: &[String], start: usize, mut current: &'a Value) -> Result<Option<&'a Value>> {
    for (index, key) in path.iter().enumerate().skip(start) {
        if !current.is_object() || is_absent(current) { return Err(fail("invalid reference path")); }
        if let Some(value) = current.get(key) { current = value; }
        else if index + 1 == path.len() { return Ok(None); }
        else { return Err(fail("invalid reference path")); }
    }
    Ok(Some(current))
}
fn array_index(key: &Value, surface: bool) -> Option<u64> {
    key.as_u64().or_else(|| {
        if !surface { return None; }
        let key = key.as_str()?;
        key.parse::<u64>().ok().filter(|n| n.to_string() == key)
    })
}

fn lookup_member<'a>(value: &'a Value, key: &Value, surface: bool) -> Result<Cow<'a, Value>> {
    let numeric = array_index(key, surface && !value.is_object());
    let item = if let Some(index) = numeric {
        if let Some(text) = value.as_str() {
            return Ok(Cow::Owned(text.encode_utf16().nth(index as usize)
                .map(|unit| json!(String::from_utf16_lossy(&[unit]))).unwrap_or_else(absent)));
        }
        if value.is_object() { value.get(index.to_string()) } else { value.get(index as usize) }
    } else if surface {
        let key = js_string(key);
        if key.contains('\0') { return Ok(Cow::Owned(absent())); }
        if key == "length" {
            if let Some(list) = value.as_array() { return Ok(Cow::Owned(json!(list.len()))); }
            if let Some(text) = value.as_str() { return Ok(Cow::Owned(json!(text.encode_utf16().count()))); }
        }
        value.get(key.as_str())
    } else {
        let key = text(key)?;
        if key.contains('\0') { return Ok(Cow::Owned(absent())); }
        value.get(key)
    };
    Ok(item.map(Cow::Borrowed).unwrap_or_else(|| Cow::Owned(absent())))
}

fn lookup<'a>(collection: Cow<'a, Value>, key: &Value, surface: bool) -> Result<Cow<'a, Value>> {
    match collection {
        Cow::Borrowed(value) => lookup_member(value, key, surface),
        Cow::Owned(value) => Ok(Cow::Owned(lookup_member(&value, key, surface)?.into_owned())),
    }
}

type Invoke<'a> = Option<&'a dyn Fn(&str, Value, &Env, &mut Meter) -> Result<Value>>;

fn observe<'a>(expr: &'a Expr, env: &'a Env, meter: &mut Meter, invoke: Invoke<'_>) -> Result<Cow<'a, Value>> {
    match expr {
        Expr::Ref(path) => {
            meter.charge(1)?;
            let found = reference(path, env)?;
            #[cfg(feature = "test-faults")]
            meter.note_operand(path, found);
            Ok(found.map(Cow::Borrowed).unwrap_or_else(|| Cow::Owned(absent())))
        }
        Expr::Literal(value) => {
            meter.charge(1)?;
            Ok(Cow::Borrowed(value))
        }
        Expr::Apply(op, args) if matches!(op.as_str(), "at" | "surface.at") => {
            meter.charge(1)?;
            let collection = observe(&args[0], env, meter, invoke)?;
            let key = evaluate(&args[1], env, meter, invoke)?;
            let result = lookup(collection, &key, op == "surface.at")?;
            #[cfg(feature = "test-faults")]
            meter.note_lookup(&args[0], &key, &result);
            Ok(result)
        }
        _ => evaluate(expr, env, meter, invoke).map(Cow::Owned),
    }
}

fn bind_value(expr: &Expr, env: &Env, meter: &mut Meter, invoke: Invoke<'_>) -> Result<Binding> {
    match expr {
        Expr::Ref(path) => {
            meter.charge(1)?;
            let Some((root, start)) = reference_location(path, env)? else {
                #[cfg(feature = "test-faults")]
                meter.note_operand(path, None);
                return Ok(Binding::new(absent()));
            };
            if start == path.len() {
                #[cfg(feature = "test-faults")]
                meter.note_bound_operand(path, root);
                return Ok(root.clone());
            }
            root.select(|root| {
                let found = reference_tail(path, start, root)?;
                #[cfg(feature = "test-faults")]
                meter.note_operand(path, found);
                Ok(found.map(Cow::Borrowed).unwrap_or_else(|| Cow::Owned(absent())))
            })
        }
        Expr::Apply(op, args) if matches!(op.as_str(), "at" | "surface.at") => {
            meter.charge(1)?;
            let collection = bind_value(&args[0], env, meter, invoke)?;
            let key = evaluate(&args[1], env, meter, invoke)?;
            let result = collection.at(&key, op == "surface.at")?;
            #[cfg(feature = "test-faults")]
            meter.note_lookup(&args[0], &key, &result);
            Ok(result)
        }
        Expr::Record(fields) if fields.iter().all(|(name, _)| !name.contains('\0')) => {
            meter.charge(1)?;
            let mut bindings = Vec::with_capacity(fields.len());
            for (name, expression) in fields {
                bindings.push((name.clone(), bind_value(expression, env, meter, invoke)?));
            }
            Ok(Binding::record(bindings))
        }
        Expr::Apply(op, args) if op == "list" => {
            meter.charge(1)?;
            let mut bindings = Vec::with_capacity(args.len().min(meter.remaining()));
            for arg in args { bindings.push(bind_value(arg, env, meter, invoke)?); }
            Ok(Binding::collection(bindings))
        }
        Expr::Apply(op, args) if op == "map" || op == "filter" => {
            meter.charge(1)?;
            collection_value(op == "map", args, env, meter, invoke)
        }
        Expr::Apply(op, args) if op == "if" => {
            meter.charge(1)?;
            let branch = if truth(observe(&args[0], env, meter, invoke)?.as_ref()) { 1 } else { 2 };
            bind_value(&args[branch], env, meter, invoke)
        }
        _ => evaluate(expr, env, meter, invoke).map(Binding::new),
    }
}

fn insert_entry(result: &mut Map<String, Value>, entry: &Value) -> Result<()> {
    let [key, value] = list(entry)? else { return Err(fail("expected pair")); };
    let key = text(key)?;
    if key.contains('\0') { return Err(fail("reserved record key")); }
    result.insert(key.to_owned(), value.clone());
    Ok(())
}

fn collection_value(
    map: bool, args: &[Expr], env: &Env, meter: &mut Meter, invoke: Invoke<'_>,
) -> Result<Binding> {
    let input = bind_value(&args[0], env, meter, invoke)?;
    let binding = evaluate(&args[1], env, meter, invoke)?;
    let name = text(&binding)?;
    let rows = input.items()?;
    let mut result = if map { Vec::with_capacity(rows.size_hint().0.min(meter.remaining())) } else { Vec::new() };
    let mut local = env.clone();
    for item in rows {
        local.bind(name, item);
        if map {
            result.push(bind_value(&args[2], &local, meter, invoke)?);
        } else if truth(observe(&args[2], &local, meter, invoke)?.as_ref()) {
            result.push(local.get(name).expect("iteration binding").clone());
        }
    }
    Ok(Binding::collection(result))
}

fn let_value(name: &str, expr: &Expr, env: &mut Env, meter: &mut Meter, invoke: Invoke<'_>) -> Result<Binding> {
    if let Expr::Apply(operation, args) = expr
        && operation == "list"
        && let [item @ Expr::Ref(path)] = args.as_slice()
        && path.as_slice() == [name]
    {
        meter.charge(1)?;
        let item = bind_value(item, env, meter, invoke)?;
        env.remove(name);
        return Ok(Binding::collection(vec![item]));
    }
    bind_value(expr, env, meter, invoke)
}

fn fold_yield(expr: &Expr, accumulator: &str, env: &mut Env, meter: &mut Meter, invoke: Invoke<'_>) -> Result<Binding> {
    // The iteration owns its accumulator. Move append operands where possible.
    if let Expr::Apply(operation, args) = expr
        && operation == "append"
        && let [left, right] = args.as_slice()
        && matches!(left, Expr::Ref(path) if path.as_slice() == [accumulator])
    {
        meter.charge(1)?;
        bind_value(left, env, meter, invoke)?.items()?;
        let added = bind_value(right, env, meter, invoke)?;
        added.items()?;
        if let Expr::Ref(path) = right
            && let [name] = path.as_slice()
            && name != accumulator
        {
            env.remove(name);
        }
        let binding = env.remove(accumulator).ok_or_else(|| fail("Missing fold accumulator"))?;
        if matches!(binding, Binding::Collection(_)) || matches!(added, Binding::Collection(_)) {
            let mut items = binding.into_items()?;
            items.extend(added.into_items()?);
            return Ok(Binding::collection(items));
        }
        let Value::Array(mut items) = binding.into_value() else { unreachable!("validated list") };
        let Value::Array(added) = added.into_value() else { unreachable!("validated list") };
        items.extend(added);
        return Ok(Binding::new(Value::Array(items)));
    }
    bind_value(expr, env, meter, invoke)
}

fn surface_equal(left: &Value, right: &Value) -> Result<bool> {
    Ok(if is_absent(left) || is_absent(right) {
        is_absent(left) && is_absent(right)
    } else if left.is_number() && right.is_number() {
        left.as_f64() == right.as_f64()
    } else if left.is_array() != right.is_array() || left.is_object() != right.is_object() {
        false
    } else if left.is_array() || left.is_object() {
        compat_value::stringify(left, &Value::Null)? == compat_value::stringify(right, &Value::Null)?
    } else {
        left == right
    })
}

fn value(expr: &Expr, env: &Env, meter: &mut Meter) -> Result<Value> {
    evaluate(expr, env, meter, None)
}

fn evaluate(expr: &Expr, env: &Env, meter: &mut Meter, invoke: Invoke<'_>) -> Result<Value> {
    meter.charge(1)?;
    match expr {
        Expr::Literal(v) => Ok(v.clone()),
        Expr::Ref(path) => {
            let found = reference(path, env)?;
            #[cfg(feature = "test-faults")]
            meter.note_operand(path, found);
            Ok(found.cloned().unwrap_or_else(absent))
        },
        Expr::Record(fields) => {
            let mut record = Map::with_capacity(fields.len());
            for (key, expr) in fields {
                record.insert(key.clone(), evaluate(expr, env, meter, invoke)?);
            }
            Ok(Value::Object(record))
        },
        Expr::Apply(op, args) => {
            let get = |index, meter: &mut Meter| evaluate(&args[index], env, meter, invoke);
            let read = |index, meter: &mut Meter| observe(&args[index], env, meter, invoke);
            match op.as_str() {
                source_v2::INVOKE => {
                    let invoke = invoke.ok_or_else(|| fail("process calls require an admitted programme"))?;
                    let query = get(0, meter)?;
                    invoke(text(&query)?, get(1, meter)?, env, meter)
                }
                source_v2::CALCULATE => calculate(text(&get(0, meter)?)?, &[get(1, meter)?, get(2, meter)?]),
                "isArray" => {
                    let input = bind_value(&args[0], env, meter, invoke)?;
                    Ok(Value::Bool(match input {
                        Binding::Collection(_) => true,
                        Binding::Record(_) => false,
                        other => other.is_array(),
                    }))
                },
                "raise" => Err(fail(js_string(&get(0, meter)?))),
                "let" => {
                    let key = get(0, meter)?;
                    let mut locals = env.clone();
                    locals.bind(text(&key)?, bind_value(&args[1], env, meter, invoke)?);
                    evaluate(&args[2], &locals, meter, invoke)
                }
                "if" => get(if truth(read(0, meter)?.as_ref()) { 1 } else { 2 }, meter),
                "or" => {
                    // The reference lowers or to a fold over an evaluated
                    // argument list and retains its first truthy value.
                    let mut first = Value::Null;
                    for arg in args {
                        let candidate = evaluate(arg, env, meter, invoke)?;
                        if !truth(&first) && truth(&candidate) { first = candidate; }
                    }
                    Ok(first)
                }
                "and" => {
                    let mut last = json!(true);
                    for arg in args {
                        last = evaluate(arg, env, meter, invoke)?;
                        if !truth(&last) { break; }
                    }
                    Ok(last)
                }
                "count" => {
                    let input = bind_value(&args[0], env, meter, invoke)?;
                    Ok(match input {
                        Binding::Collection(rows) => Value::from(rows.items.len()),
                        Binding::Record(_) => absent(),
                        other if other.is_string() => Value::from(other.as_str().unwrap().encode_utf16().count()),
                        other if other.is_array() => Value::from(other.as_array().unwrap().len()),
                        _ => absent(),
                    })
                }
                "fold" => {
                    let input = bind_value(&args[0], env, meter, invoke)?;
                    let binding = get(1, meter)?;
                    let accumulator = get(2, meter)?;
                    let binding = text(&binding)?;
                    let accumulator = text(&accumulator)?;
                    if binding == accumulator { return Err(fail("fold bindings must differ")); }
                    let mut result = get(3, meter)?;
                    let mut local = env.clone();
                    for item in input.items()? {
                        local.bind(binding, item);
                        local.bind(accumulator, Binding::new(result));
                        result = evaluate(&args[4], &local, meter, invoke)?;
                    }
                    Ok(result)
                }
                "add" => numeric_result(numeric_input(&get(0, meter)?) + numeric_input(&get(1, meter)?)),
                "distinct" => {
                    let input = read(0, meter)?;
                    let mut result = Vec::new();
                    for row in list(&input)? {
                        if !result.contains(row) { result.push(row.clone()); }
                    }
                    Ok(Value::Array(result))
                }
                "range" | "surface.range" => {
                    let end = index(&get(0, meter)?)?;
                    if end > if op == "surface.range" { 1_000_000 } else { 20_000 } { return Err(fail("range limit")); }
                    meter.charge(end)?;
                    Ok(json!((1..=end).collect::<Vec<_>>()))
                }
                "list" => Ok(Value::Array(args.iter().map(|arg| evaluate(arg, env, meter, invoke)).collect::<Result<_>>()?)),
                "concat" => {
                    let mut result = String::new();
                    for arg in args {
                        let part = observe(arg, env, meter, invoke)?;
                        match part.as_ref() {
                            Value::String(text) => result.push_str(text),
                            other => result.push_str(&join_part(other)),
                        }
                    }
                    Ok(json!(result))
                }
                "eq" => {
                    let left = read(0, meter)?;
                    let right = read(1, meter)?;
                    Ok(json!(if left.is_number() && right.is_number() {
                        left.as_f64() == right.as_f64()
                    } else { left == right }))
                }
                "not" => Ok(json!(!truth(read(0, meter)?.as_ref()))),
                "includes" => {
                    let input = read(0, meter)?;
                    let item = get(1, meter)?;
                    if let Some(text) = input.as_str() { Ok(json!(text.contains(&js_string(&item)))) }
                    else { Ok(json!(list(&input)?.contains(&item))) }
                }
                "append" => {
                    let mut left = list(read(0, meter)?.as_ref())?.to_vec();
                    left.extend_from_slice(list(read(1, meter)?.as_ref())?);
                    Ok(Value::Array(left))
                }
                "surface.eq" => {
                    let left = read(0, meter)?;
                    let right = read(1, meter)?;
                    Ok(json!(surface_equal(&left, &right)?))
                }
                "at" | "surface.at" => {
                    let collection = read(0, meter)?;
                    let key = get(1, meter)?;
                    let result = lookup(collection, &key, op == "surface.at")?;
                    #[cfg(feature = "test-faults")]
                    meter.note_lookup(&args[0], &key, &result);
                    Ok(result.into_owned())
                },
                "map" | "filter" => Ok(collection_value(op == "map", args, env, meter, invoke)?.into_value()),
                "every" | "some" => {
                    let input = bind_value(&args[0], env, meter, invoke)?;
                    let binding = get(1, meter)?;
                    let binding = text(&binding)?;
                    let mut local = env.clone();
                    let every = op == "every";
                    for item in input.items()? {
                        local.bind(binding, item);
                        let selected = observe(&args[2], &local, meter, invoke)?;
                        if truth(&selected) != every { return Ok(Value::Bool(!every)); }
                    }
                    Ok(Value::Bool(every))
                }
                _ => Err(fail("unsupported expression")),
            }
        }
    }
}

#[cfg(test)]
#[path = "binding_tests.rs"]
mod binding_tests;
