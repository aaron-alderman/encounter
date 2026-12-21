use super::*;

fn path(parts: &[&str]) -> Expr {
    Expr::Ref(parts.iter().map(|part| (*part).to_owned()).collect())
}

#[test]
fn borrowed_projection_survives_rebinding_and_scope_exit() -> Result<()> {
    let mut env = Env::new();
    env.bind("input", Binding::new(json!({"rows":[{"name":"kept"}]})));
    let expression = Expr::Apply(
        "at".to_owned(),
        vec![path(&["input", "rows"]), Expr::Literal(json!(0))],
    );
    let mut meter = Meter::new(3);
    let selected = bind_value(&expression, &env, &mut meter, None)?;
    assert_eq!(meter.remaining(), 0);
    env.bind("input", Binding::new(json!({"rows":[]})));
    drop(env);
    assert_eq!(selected.into_value(), json!({"name":"kept"}));
    Ok(())
}

#[test]
fn borrowed_predicate_keeps_short_circuit_and_fuel() -> Result<()> {
    let mut env = Env::new();
    env.bind("rows", Binding::new(json!([
        {"state":{"enabled":false}},
        {"state":{"enabled":true}},
        {"state":"invalid path if this row is visited"},
    ])));
    env.bind("row", Binding::new(json!("outer")));
    let expression = Expr::Apply(
        "some".to_owned(),
        vec![
            path(&["rows"]),
            Expr::Literal(json!("row")),
            path(&["row","state","enabled"]),
        ],
    );
    let error = evaluate(&expression, &env, &mut Meter::new(4), None).unwrap_err();
    assert!(error.is::<RuntimeLimit>());
    let mut exact = Meter::new(5);
    assert_eq!(evaluate(&expression, &env, &mut exact, None)?, json!(true));
    assert_eq!(exact.remaining(), 0);
    assert_eq!(&**env.get("row").unwrap(), &json!("outer"));
    Ok(())
}

#[test]
fn borrowed_fold_item_keeps_original_value_when_accumulator_grows() -> Result<()> {
    let mut env = Env::new();
    env.bind("acc", Binding::new(json!([{"key":"original"}])));
    let selection = Expr::Apply(
        "at".to_owned(),
        vec![path(&["acc"]), Expr::Literal(json!(0))],
    );
    let original = bind_value(&selection, &env, &mut Meter::new(3), None)?;
    let append = Expr::Apply(
        "append".to_owned(),
        vec![path(&["acc"]), Expr::Literal(json!([{"key":"added"}]))],
    );
    let mut exact = Meter::new(3);
    assert_eq!(
        fold_yield(&append, "acc", &mut env, &mut exact, None)?.into_value(),
        json!([{"key":"original"},{"key":"added"}]),
    );
    assert_eq!(exact.remaining(), 0);
    assert_eq!(original.into_value(), json!({"key":"original"}));
    Ok(())
}

#[test]
fn inventory_moves_a_rebound_singleton_into_its_fold_without_losing_aliases() -> Result<()> {
    let mut env = Env::new();
    env.bind("acc", Binding::new(json!([])));
    env.bind("outcome", Binding::new(json!({"key":"kept"})));
    let shared = bind_value(&path(&["outcome"]), &env, &mut Meter::new(1), None)?;
    let singleton = Expr::Apply("list".to_owned(), vec![path(&["outcome"])]);
    assert!(let_value("outcome", &singleton, &mut env, &mut Meter::new(1), None).is_err());
    assert_eq!(&**env.get("outcome").unwrap(), &json!({"key":"kept"}));

    let mut exact = Meter::new(2);
    let wrapped = let_value("outcome", &singleton, &mut env, &mut exact, None)?;
    env.bind("outcome", wrapped);
    assert_eq!(exact.remaining(), 0);
    let append = Expr::Apply("append".to_owned(), vec![path(&["acc"]), path(&["outcome"])]);
    let mut exact = Meter::new(3);
    assert_eq!(fold_yield(&append, "acc", &mut env, &mut exact, None)?.into_value(), json!([{"key":"kept"}]));
    assert_eq!(exact.remaining(), 0);
    assert_eq!(shared.into_value(), json!({"key":"kept"}));
    Ok(())
}

#[test]
fn frame_reset_restores_parent_visibility_and_removes_iteration_locals() {
    let mut parent = Env::new();
    parent.bind("shared", Binding::new(json!("parent")));
    let mut frame = Env::child(&Rc::new(parent));
    frame.bind("shared", Binding::new(json!("child")));
    frame.bind("iteration", Binding::new(json!(1)));
    assert_eq!(frame.remove("shared").unwrap().into_value(), json!("child"));
    assert!(frame.get("shared").is_none());
    frame.reset();
    assert_eq!(&**frame.get("shared").unwrap(), &json!("parent"));
    assert!(frame.get("iteration").is_none());
    assert_eq!(frame.remove("shared").unwrap().into_value(), json!("parent"));
    assert!(frame.get("shared").is_none());
    frame.reset();
    assert_eq!(&**frame.get("shared").unwrap(), &json!("parent"));
}

#[test]
fn frame_terminal_record_matches_the_source_interpreter() -> Result<()> {
    let source = r#"process-module "temple/surface-process-module/2"

process cli.main:
  let items = eventInput.items
  let count = fold items as item using tally = 0:
    let entry = item.enabled
    yield if(entry, tally + 1, tally)
  let result = {
    items = items
    count = count
    last = eventInput.last.name
    again = items
  }
"#;
    let programme = Programme::admit(&[source.to_owned()], "cli.main", &BTreeSet::new(), &mut Meter::new(100_000))?;
    let steps = programme.steps.get("cli.main").unwrap();
    for input in [
        json!({"items":[{"enabled":true},{"enabled":false}], "last":{"name":"ok"}}),
        json!({"items":[{"enabled":true}], "last":null}),
        json!({"items":[], "last":{"name":"empty"}}),
    ] {
        for fuel in 0..=92 {
            let mut reference = Meter::new(fuel);
            let mut env = Env::new();
            env.bind("eventInput", Binding::new(input.clone()));
            let expected = programme.execute(steps, &mut env, &mut reference, 0, "cli.main", &[])
                .map(|()| env.remove("result").unwrap().into_value());
            let mut actual = Meter::new(fuel);
            let result = programme.run("cli.main", input.clone(), &mut actual);
            assert_eq!(result.map_err(|e| e.to_string()), expected.map_err(|e| e.to_string()), "{fuel} for {input}");
            assert_eq!(actual.remaining(), reference.remaining());
        }
    }
    Ok(())
}

#[test]
fn projected_collection_preserves_order_lookup_and_exact_fuel() -> Result<()> {
    let mut env = Env::new();
    env.bind("rows", Binding::new(json!([
        [true, {"name":"first"}],
        [false, {"name":"skip"}],
        [true, {"name":"last"}],
    ])));
    let select = |index| Expr::Apply(
        "at".to_owned(),
        vec![path(&["row"]), Expr::Literal(json!(index))],
    );
    let filter = Expr::Apply(
        "filter".to_owned(),
        vec![path(&["rows"]), Expr::Literal(json!("row")), select(0)],
    );
    let mut exact = Meter::new(12);
    let filtered = bind_value(&filter, &env, &mut exact, None)?;
    assert_eq!(exact.remaining(), 0);
    let error = bind_value(&filter, &env, &mut Meter::new(11), None).err().unwrap();
    assert!(error.is::<RuntimeLimit>());
    env.bind("filtered", filtered);

    let mapper = Expr::Apply(
        "map".to_owned(),
        vec![path(&["filtered"]), Expr::Literal(json!("row")), select(1)],
    );
    let mut exact = Meter::new(9);
    let selected = bind_value(&mapper, &env, &mut exact, None)?;
    assert_eq!(exact.remaining(), 0);
    drop(env);
    let Binding::Collection(rows) = &selected else { panic!("expected shared collection") };
    assert!(rows.materialized.get().is_none());
    assert_eq!(selected.at(&json!(1), false)?.into_value(), json!({"name":"last"}));
    assert_eq!(selected.at(&json!("length"), true)?.into_value(), json!(2));
    assert!(rows.materialized.get().is_none());
    assert!(is_absent(&*selected.at(&json!("01"), true)?));
    assert_eq!(selected.into_value(), json!([{"name":"first"},{"name":"last"}]));
    Ok(())
}

#[test]
fn deferred_record_reference_keeps_path_errors_and_fuel() -> Result<()> {
    let expression = Expr::Record(vec![
        ("row".to_owned(), Expr::Record(vec![("name".to_owned(), Expr::Literal(json!("first")))])),
        ("flag".to_owned(), Expr::Literal(json!(true))),
    ]);
    let mut env = Env::new();
    let mut exact = Meter::new(4);
    let record = bind_value(&expression, &env, &mut exact, None)?;
    assert_eq!(exact.remaining(), 0);
    env.bind("record", record.clone());
    let Binding::Record(outer) = &record else { panic!("expected deferred record") };
    let mut exact = Meter::new(1);
    let name = bind_value(&path(&["record","row","name"]), &env, &mut exact, None)?;
    assert_eq!(exact.remaining(), 0);
    assert_eq!(&*name, &json!("first"));
    assert!(is_absent(&*bind_value(&path(&["record","row","missing"]), &env, &mut Meter::new(1), None)?));
    let missing = bind_value(&path(&["record","row","missing","leaf"]), &env, &mut Meter::new(1), None)
        .err().expect("missing intermediate field must refuse");
    assert_eq!(missing.to_string(), "invalid reference path");
    assert!(outer.materialized.get().is_none());
    drop(env);
    assert_eq!(record.into_value(), json!({"row":{"name":"first"},"flag":true}));
    Ok(())
}

#[test]
fn version_one_call_preserves_bindings_in_the_caller() -> Result<()> {
    let source = r#"process-module "temple/surface-process-module/1"

process main:
  call prepare
  let result = $input.bindingKey

process prepare:
  let input = $eventInput
  let result = true
"#;
    let mut meter = Meter::new(1000);
    let programme = Programme::admit(&[source.to_owned()], "main", &BTreeSet::new(), &mut meter)?;
    assert_eq!(programme.run("main", json!({"bindingKey": "retained"}), &mut meter)?, json!("retained"));
    Ok(())
}
