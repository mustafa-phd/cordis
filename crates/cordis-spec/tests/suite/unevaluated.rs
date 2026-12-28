use cordis_spec::schema::{ObjectAdditional, SchemaError, SchemaKind, SchemaType, TupleRest};
use cordis_spec::value::ConfigValue;

fn s_str() -> SchemaType {
  SchemaType::string()
}
fn s_int() -> SchemaType {
  SchemaType::integer()
}
fn s_bool() -> SchemaType {
  SchemaType::boolean()
}
fn assert_err(res: Result<impl std::fmt::Debug, SchemaError>, path: &str, needle: &str) {
  let err = res.expect_err("expected validation failure");
  assert_eq!(err.path, path, "unexpected path in {err}");
  assert!(err.message.contains(needle), "expected {needle:?} in {err}");
}
fn assert_parity(schema: &SchemaType, cases: &[ConfigValue]) {
  let compiled = schema.compile();
  for v in cases {
    assert_eq!(compiled.validate(v), schema.validate(v), "validate parity mismatch for {v:?}");
    let (sr, cr) = (schema.resolve(v), compiled.resolve(v));
    assert_eq!(cr, sr, "resolve parity mismatch for {v:?}");
  }
}

#[test]
fn unevaluated_properties_all_of_closed_open_and_schema() {
  let base = SchemaType::object().required_field("host", s_str()).optional_field("port", s_int()).lenient().build();
  let tls = SchemaType::object().optional_field("cert", s_str()).optional_field("key", s_str()).lenient().build();
  let composed = SchemaType::all_of([base, tls]);

  let closed = composed.clone().unevaluated_properties(ObjectAdditional::Closed);
  let ok_vals = [cfg_val!({ "host" => "localhost" }), cfg_val!({ "host" => "localhost", "port" => 443, "cert" => "a.pem", "key" => "a.key" })];
  for v in &ok_vals {
    assert!(closed.validate(v).is_ok(), "expected ok for {v:?}");
  }
  let typo = cfg_val!({ "host" => "localhost", "typo" => 1 });
  assert_err(closed.validate(&typo), "$.typo", "unevaluated property \"typo\" is not allowed");
  assert_parity(&closed, &[ok_vals[0].clone(), ok_vals[1].clone(), typo.clone()]);

  let open = composed.clone().unevaluated_properties(ObjectAdditional::Open);
  assert!(open.validate(&typo).is_ok());
  assert_parity(&open, &[ok_vals[0].clone(), typo.clone()]);

  let schema_pol = composed.unevaluated_properties(ObjectAdditional::Schema(Box::new(s_str())));
  let extra_str = cfg_val!({ "host" => "localhost", "extra" => "ok" });
  let extra_int = cfg_val!({ "host" => "localhost", "extra" => 42 });
  assert!(schema_pol.validate(&extra_str).is_ok());
  assert_err(schema_pol.validate(&extra_int), "$.extra", "expected string, got number");
  assert_parity(&schema_pol, &[extra_str, extra_int]);
}

#[test]
fn unevaluated_properties_union_oneof_conditional_and_not() {
  // Union (anyOf): merges annotations from ALL matching variants, discards failing variants
  let u_a = SchemaType::object().required_field("a", s_int()).lenient().build();
  let u_b = SchemaType::object().required_field("b", s_str()).lenient().build();
  let u_c = SchemaType::object().required_field("c", s_bool()).optional_field("ghost", s_int()).lenient().build();
  let union_s = SchemaType::union([u_a, u_b, u_c]).unevaluated_properties(ObjectAdditional::Closed);
  let both_ab = cfg_val!({ "a" => 1, "b" => "x" });
  let leaked_ghost = cfg_val!({ "a" => 1, "ghost" => 9 }); // u_c fails (missing "c"), so "ghost" must NOT be evaluated
  assert!(union_s.validate(&both_ab).is_ok());
  assert_err(union_s.validate(&leaked_ghost), "$.ghost", "unevaluated property \"ghost\"");
  assert_parity(&union_s, &[both_ab, leaked_ghost]);

  // OneOf: only the single matching variant's annotations apply
  let o1 = SchemaType::object().required_field("kind", SchemaType::literal("a")).required_field("x", s_int()).lenient().build();
  let o2 = SchemaType::object().required_field("kind", SchemaType::literal("b")).required_field("y", s_str()).lenient().build();
  let oneof_s = SchemaType::from(SchemaKind::OneOf { variants: vec![o1, o2] }).unevaluated_properties(ObjectAdditional::Closed);
  let valid_a = cfg_val!({ "kind" => "a", "x" => 1 });
  let cross_branch = cfg_val!({ "kind" => "a", "x" => 1, "y" => "bad" });
  assert!(oneof_s.validate(&valid_a).is_ok());
  assert_err(oneof_s.validate(&cross_branch), "$.y", "unevaluated property \"y\"");
  assert_parity(&oneof_s, &[valid_a, cross_branch]);

  // Conditional: if + then merged; when if fails, if annotations are discarded and else applies
  let cond = SchemaType::conditional(
    SchemaType::object().required_field("tls", SchemaType::literal(true)).lenient().build(),
    Some(SchemaType::object().required_field("cert", s_str()).lenient().build()),
    Some(SchemaType::object().required_field("tls", SchemaType::literal(false)).optional_field("plain_port", s_int()).lenient().build()),
  )
  .unevaluated_properties(ObjectAdditional::Closed);
  let tls_ok = cfg_val!({ "tls" => true, "cert" => "c.pem" });
  let tls_bad = cfg_val!({ "tls" => true, "cert" => "c.pem", "plain_port" => 80 });
  let plain_ok = cfg_val!({ "tls" => false, "plain_port" => 80 });
  let plain_bad = cfg_val!({ "tls" => false, "cert" => "c.pem" });
  assert!(cond.validate(&tls_ok).is_ok());
  assert_err(cond.validate(&tls_bad), "$.plain_port", "unevaluated property \"plain_port\"");
  assert!(cond.validate(&plain_ok).is_ok());
  assert_err(cond.validate(&plain_bad), "$.cert", "unevaluated property \"cert\"");
  assert_parity(&cond, &[tls_ok, tls_bad, plain_ok, plain_bad]);

  // Conditional without then / else
  let cond_no_then = SchemaType::conditional(SchemaType::object().required_field("a", s_int()).lenient().build(), None, None).unevaluated_properties(ObjectAdditional::Closed);
  assert!(cond_no_then.validate(&cfg_val!({ "a" => 1 })).is_ok());
  assert_err(cond_no_then.validate(&cfg_val!({ "a" => 1, "b" => 2 })), "$.b", "unevaluated property \"b\"");
  assert!(cond_no_then.validate(&cfg_val!({})).is_ok());
  assert_err(cond_no_then.validate(&cfg_val!({ "a" => "wrong_type" })), "$.a", "unevaluated property \"a\"");

  // Not: annotations from negated subschema are ALWAYS discarded
  let not_s = SchemaType::not(SchemaType::object().required_field("secret", s_int()).lenient().build()).unevaluated_properties(ObjectAdditional::Closed);
  assert!(not_s.validate(&cfg_val!({})).is_ok());
  assert_err(not_s.validate(&cfg_val!({ "secret" => "not-int" })), "$.secret", "unevaluated property \"secret\"");
  assert_parity(&not_s, &[cfg_val!({}), cfg_val!({ "secret" => "not-int" })]);
}

#[test]
fn unevaluated_properties_refs_defs_map_property_names_and_nested() {
  // Ref + Defs
  let defs_s = SchemaType::defs(
    [("meta", SchemaType::object().required_field("id", s_str()).lenient().build()), ("body", SchemaType::object().required_field("count", s_int()).lenient().build())],
    SchemaType::all_of([SchemaType::ref_def("meta"), SchemaType::ref_def("body")]).unevaluated_properties(ObjectAdditional::Closed),
  );
  assert!(defs_s.validate(&cfg_val!({ "id" => "abc", "count" => 3 })).is_ok());
  assert_err(defs_s.validate(&cfg_val!({ "id" => "abc", "count" => 3, "extra" => true })), "$.extra", "unevaluated property \"extra\"");
  assert_parity(&defs_s, &[cfg_val!({ "id" => "abc", "count" => 3 }), cfg_val!({ "id" => "abc", "count" => 3, "extra" => true })]);

  // Map evaluates all keys via additionalProperties
  let map_s = SchemaType::map(s_int()).unevaluated_properties(ObjectAdditional::Closed);
  assert!(map_s.validate(&cfg_val!({ "k1" => 1, "k2" => 2 })).is_ok());
  assert_err(map_s.validate(&cfg_val!({ "k1" => "bad" })), "$.k1", "expected number");

  // Object with catchall (additionalProperties: Schema) evaluates extra keys
  let catchall_s = SchemaType::object().required_field("a", s_int()).catchall(s_str()).build().unevaluated_properties(ObjectAdditional::Closed);
  assert!(catchall_s.validate(&cfg_val!({ "a" => 1, "b" => "ok" })).is_ok());

  // PropertyNames does NOT mark properties as evaluated
  let pn_s = SchemaType::object()
    .required_field("good", s_int())
    .lenient()
    .property_names(SchemaType::from(SchemaKind::String { min_len: Some(2), max_len: None, one_of: None, format: None }))
    .build()
    .unevaluated_properties(ObjectAdditional::Closed);
  assert!(pn_s.validate(&cfg_val!({ "good" => 1 })).is_ok());
  assert_err(pn_s.validate(&cfg_val!({ "good" => 1, "also_valid_name" => 2 })), "$.also_valid_name", "unevaluated property \"also_valid_name\"");

  // Nested UnevaluatedProperties: inner Open or Schema marks properties evaluated for outer Closed
  let inner_open = SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Open).unevaluated_properties(ObjectAdditional::Closed);
  assert!(inner_open.validate(&cfg_val!({ "a" => 1, "anything" => true })).is_ok());

  let inner_schema =
    SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Schema(Box::new(s_str()))).unevaluated_properties(ObjectAdditional::Closed);
  assert!(inner_schema.validate(&cfg_val!({ "a" => 1, "b" => "ok" })).is_ok());
  assert_err(inner_schema.validate(&cfg_val!({ "a" => 1, "b" => 99 })), "$.b", "expected string");

  // Nested child objects are scoped independently
  let child = SchemaType::all_of([SchemaType::object().required_field("x", s_int()).lenient().build(), SchemaType::object().optional_field("y", s_int()).lenient().build()])
    .unevaluated_properties(ObjectAdditional::Closed);
  let parent = SchemaType::all_of([SchemaType::object().required_field("child", child).lenient().build()]).unevaluated_properties(ObjectAdditional::Closed);
  assert!(parent.validate(&cfg_val!({ "child" => { "x" => 1, "y" => 2 } })).is_ok());
  assert_err(parent.validate(&cfg_val!({ "child" => { "x" => 1, "z" => 3 } })), "$.child.z", "unevaluated property \"z\"");
  assert_err(parent.validate(&cfg_val!({ "child" => { "x" => 1 }, "x" => 1 })), "$.x", "unevaluated property \"x\"");

  // Non-object values pass through UnevaluatedProperties cleanly
  let opt_obj = SchemaType::object().required_field("a", s_int()).lenient().build().optional().unevaluated_properties(ObjectAdditional::Closed);
  assert!(opt_obj.validate(&cfg_val!(null)).is_ok());
  assert!(opt_obj.validate(&cfg_val!({ "a" => 1 })).is_ok());
  assert_err(opt_obj.validate(&cfg_val!({ "a" => 1, "b" => 2 })), "$.b", "unevaluated property \"b\"");
}

#[test]
fn unevaluated_items_tuple_array_contains_and_applicators() {
  // Tuple with prefixItems + contains + unevaluatedItems: Closed
  let t_contains = SchemaType::tuple([s_str(), s_int()]).open().contains(SchemaType::literal("ok")).build().unevaluated_items(TupleRest::Closed);
  assert!(t_contains.validate(&cfg_val!(["head", 1, "ok", "ok"])).is_ok());
  assert_err(t_contains.validate(&cfg_val!(["head", 1, "ok", "extra"])), "$[3]", "unevaluated item at index 3 is not allowed");
  assert_parity(&t_contains, &[cfg_val!(["head", 1, "ok", "ok"]), cfg_val!(["head", 1, "ok", "extra"])]);

  // contains with min_contains(0) MUST still mark all matching elements evaluated
  let t_min0 = SchemaType::tuple([s_str()]).open().contains(s_int()).min_contains(0).build().unevaluated_items(TupleRest::Closed);
  assert!(t_min0.validate(&cfg_val!(["a"])).is_ok());
  assert!(t_min0.validate(&cfg_val!(["a", 1, 2, 3])).is_ok());
  assert_err(t_min0.validate(&cfg_val!(["a", 1, "nope"])), "$[2]", "unevaluated item at index 2 is not allowed");

  // Open and Schema policies for unevaluatedItems
  let t_open = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Open);
  assert!(t_open.validate(&cfg_val!(["a", 1, true])).is_ok());

  let t_schema = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Schema(Box::new(s_bool())));
  assert!(t_schema.validate(&cfg_val!(["a", true, false])).is_ok());
  assert_err(t_schema.validate(&cfg_val!(["a", true, 99])), "$[2]", "expected boolean, got number");
  assert_parity(&t_schema, &[cfg_val!(["a", true, false]), cfg_val!(["a", true, 99])]);

  // Array evaluates all items
  let arr_s = SchemaType::array(s_int()).build().unevaluated_items(TupleRest::Closed);
  assert!(arr_s.validate(&cfg_val!([1, 2, 3])).is_ok());

  // Composed Tuple via AllOf + Conditional + Union
  let composed_tuple = SchemaType::all_of([
    SchemaType::tuple([s_str()]).open().build(),
    SchemaType::conditional(SchemaType::tuple([SchemaType::literal("pair")]).open().build(), Some(SchemaType::tuple([s_str(), s_int()]).open().build()), None),
  ])
  .unevaluated_items(TupleRest::Closed);
  assert!(composed_tuple.validate(&cfg_val!(["solo"])).is_ok());
  assert!(composed_tuple.validate(&cfg_val!(["pair", 42])).is_ok());
  assert_err(composed_tuple.validate(&cfg_val!(["solo", 42])), "$[1]", "unevaluated item at index 1");
  assert_err(composed_tuple.validate(&cfg_val!(["pair", 42, 99])), "$[2]", "unevaluated item at index 2");

  // Nested UnevaluatedItems: inner Open marks all items evaluated for outer Closed
  let nested_open = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Open).unevaluated_items(TupleRest::Closed);
  assert!(nested_open.validate(&cfg_val!(["a", 1, 2])).is_ok());

  // Cross-nesting: UnevaluatedProperties wrapping UnevaluatedItems on an array (and vice versa)
  let cross = SchemaType::tuple([s_str()]).open().build().unevaluated_properties(ObjectAdditional::Closed).unevaluated_items(TupleRest::Closed);
  assert!(cross.validate(&cfg_val!(["a"])).is_ok());
  assert_err(cross.validate(&cfg_val!(["a", 1])), "$[1]", "unevaluated item at index 1");
}

#[test]
fn unevaluated_resolve_with_defaults_and_fallback_defaults() {
  let b1 = SchemaType::object().required_field("a", s_int()).field_with_default("b", s_int(), cfg_val!(10)).lenient().build();
  let b2 = SchemaType::object().field_with_default("c", s_str(), cfg_val!("hi")).lenient().build();
  let schema = SchemaType::all_of([b1, b2]).unevaluated_properties(ObjectAdditional::Closed);

  let input = cfg_val!({ "a" => 1 });
  let resolved = schema.resolve(&input).expect("resolve should succeed with defaults marked evaluated");
  assert_eq!(resolved.get("a"), Some(&cfg_val!(1)));
  assert_eq!(resolved.get("b"), Some(&cfg_val!(10)));
  assert_eq!(resolved.get("c"), Some(&cfg_val!("hi")));
  assert!(schema.validate(&resolved).is_ok());

  let with_typo = cfg_val!({ "a" => 1, "typo" => true });
  assert_err(schema.resolve(&with_typo), "$.typo", "unevaluated property \"typo\"");
  assert_parity(&schema, &[input, with_typo]);

  // Defaults inside unevaluatedProperties: Schema(...)
  let extra_obj = SchemaType::object().required_field("v", s_int()).field_with_default("enabled", s_bool(), cfg_val!(true)).build();
  let with_extra_def = SchemaType::object().required_field("name", s_str()).lenient().build().unevaluated_properties(ObjectAdditional::Schema(Box::new(extra_obj.clone())));
  let r2 = with_extra_def.resolve(&cfg_val!({ "name" => "svc", "plug" => { "v" => 7 } })).unwrap();
  assert_eq!(r2.get("plug").and_then(|p| p.get("enabled")), Some(&cfg_val!(true)));
  assert_parity(&with_extra_def, &[cfg_val!({ "name" => "svc", "plug" => { "v" => 7 } })]);

  // Defaults inside unevaluatedItems: Schema(...)
  let tuple_extra_def = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Schema(Box::new(extra_obj)));
  let r3 = tuple_extra_def.resolve(&cfg_val!(["hdr", { "v" => 9 }])).unwrap();
  assert_eq!(r3.as_array().unwrap()[1].get("enabled"), Some(&cfg_val!(true)));
  assert_parity(&tuple_extra_def, &[cfg_val!(["hdr", { "v" => 9 }])]);
}

#[test]
fn unevaluated_large_bitset_over_64_entries() {
  // > 64 properties across two AllOf branches (exercises EvalBitSet Vec<u64> fallback)
  let mut b1 = SchemaType::object().lenient();
  let mut b2 = SchemaType::object().lenient();
  let mut entries = Vec::new();
  for i in 0..100 {
    let k = format!("k{i:03}");
    if i % 2 == 0 {
      b1 = b1.required_field(&k, s_int());
    } else {
      b2 = b2.required_field(&k, s_int());
    }
    entries.push((k, cfg_val!(i as i64)));
  }
  let schema = SchemaType::all_of([b1.build(), b2.build()]).unevaluated_properties(ObjectAdditional::Closed);
  let valid = ConfigValue::object(entries.clone());
  assert!(schema.validate(&valid).is_ok());

  let mut bad_entries = entries;
  bad_entries.push(("k_extra".into(), cfg_val!(999)));
  let invalid = ConfigValue::object(bad_entries);
  assert_err(schema.validate(&invalid), "$.k_extra", "unevaluated property \"k_extra\"");
  assert_parity(&schema, &[valid, invalid]);

  // > 64 array items with prefixItems + contains
  let mut prefix = Vec::new();
  let mut items = Vec::new();
  for i in 0..70 {
    prefix.push(s_int());
    items.push(cfg_val!(i as i64));
  }
  let t_schema = SchemaType::tuple(prefix).open().contains(SchemaType::literal("mark")).min_contains(0).build().unevaluated_items(TupleRest::Closed);
  items.push(cfg_val!("mark"));
  assert!(t_schema.validate(&ConfigValue::Array(items.clone())).is_ok());
  items.push(cfg_val!("unmarked"));
  assert_err(t_schema.validate(&ConfigValue::Array(items)), "$[71]", "unevaluated item at index 71");
}

#[test]
fn unevaluated_cyclic_ref_bounds_json_schema_and_postcard() {
  // Cyclic $ref wrapped in UnevaluatedProperties hits depth/step limits cleanly
  let cyclic = SchemaType::defs([("loop", SchemaType::all_of([SchemaType::ref_def("loop")]))], SchemaType::ref_def("loop").unevaluated_properties(ObjectAdditional::Closed));
  let err = cyclic.validate(&cfg_val!({ "a" => 1 })).expect_err("cyclic ref must fail");
  assert!(err.message.contains("depth exceeded") || err.message.contains("step budget exceeded"), "unexpected error: {err}");
  assert_parity(&cyclic, &[cfg_val!({ "a" => 1 })]);

  // JSON Schema Draft 2020-12 inline emission
  let composed = SchemaType::all_of([SchemaType::object().required_field("a", s_int()).lenient().build(), SchemaType::ref_def("extra")]).unevaluated_properties(ObjectAdditional::Closed);
  let with_defs = SchemaType::defs([("extra", SchemaType::object().optional_field("b", s_str()).lenient().build())], composed);
  let js = with_defs.to_json_schema(Some("Composed"), None);
  assert_eq!(js.get("$schema"), Some(&cfg_val!("https://json-schema.org/draft/2020-12/schema")));
  assert!(js.get("allOf").is_some());
  assert_eq!(js.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  assert!(js.get("$defs").is_some());

  let open_js = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Open).to_json_schema(None, None);
  assert!(open_js.get("prefixItems").is_some());
  assert_eq!(open_js.get("unevaluatedItems"), Some(&cfg_val!(true)));

  let schema_js = SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Schema(Box::new(s_int()))).to_json_schema(None, None);
  assert_eq!(schema_js.get("unevaluatedItems").and_then(|v| v.get("type")), Some(&cfg_val!("integer")));

  // Directly nested UnevaluatedProperties wraps inner in allOf to avoid duplicate keys
  let nested_js =
    SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Open).unevaluated_properties(ObjectAdditional::Closed).to_json_schema(None, None);
  assert_eq!(nested_js.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  assert_eq!(nested_js.get("allOf").and_then(|v| v.as_array()).map(<[_]>::len), Some(1));

  // Postcard binary round-trips for all modes
  for s in [
    SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Closed),
    SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Open),
    SchemaType::object().required_field("a", s_int()).lenient().build().unevaluated_properties(ObjectAdditional::Schema(Box::new(s_str()))),
    SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Closed),
    SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Open),
    SchemaType::tuple([s_str()]).open().build().unevaluated_items(TupleRest::Schema(Box::new(s_int()))),
  ] {
    let bytes = postcard::to_allocvec(&s).expect("postcard encode");
    let decoded: SchemaType = postcard::from_bytes(&bytes).expect("postcard decode");
    assert_eq!(decoded, s);
  }
}

#[test]
fn unevaluated_json_schema_collision_wrapping() {
  fn assert_unique_keys(v: &ConfigValue) {
    match v {
      ConfigValue::Object(o) => {
        let mut seen = std::collections::HashSet::new();
        for (k, val) in o.as_slice() {
          assert!(seen.insert(k.as_str()), "duplicate JSON Schema key {k:?} in {o:?}");
          assert_unique_keys(val);
        }
      }
      ConfigValue::Array(arr) => arr.iter().for_each(assert_unique_keys),
      _ => {}
    }
  }

  let base_obj = SchemaType::object().required_field("a", s_int()).lenient().build();
  let base_tup = SchemaType::tuple([s_str()]).open().build();

  // 1. Indirect UnevaluatedProperties nesting through Defs preserves root metadata and $defs
  let via_defs = SchemaType::defs([("extra", SchemaType::string())], base_obj.clone().unevaluated_properties(ObjectAdditional::Open)).unevaluated_properties(ObjectAdditional::Closed);
  let js_defs = via_defs.to_json_schema(Some("ViaDefs"), Some("Indirect collision"));
  assert_unique_keys(&js_defs);
  assert_eq!(js_defs.get("$schema"), Some(&cfg_val!("https://json-schema.org/draft/2020-12/schema")));
  assert_eq!(js_defs.get("title"), Some(&cfg_val!("ViaDefs")));
  assert_eq!(js_defs.get("description"), Some(&cfg_val!("Indirect collision")));
  assert!(js_defs.get("$defs").is_some());
  assert_eq!(js_defs.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  let defs_inner = &js_defs.get("allOf").and_then(ConfigValue::as_array).expect("wrapped in allOf")[0];
  assert_eq!(defs_inner.get("$schema"), None);
  assert_eq!(defs_inner.get("unevaluatedProperties"), Some(&cfg_val!(true)));

  // 2. Indirect nesting through sibling unevaluated wrapper (both directions) and PropertyNames
  let props_via_items = base_obj.clone().unevaluated_properties(ObjectAdditional::Open).unevaluated_items(TupleRest::Closed).unevaluated_properties(ObjectAdditional::Closed);
  let js_pvi = props_via_items.to_json_schema(None, None);
  assert_unique_keys(&js_pvi);
  assert_eq!(js_pvi.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  let pvi_inner = &js_pvi.get("allOf").and_then(ConfigValue::as_array).expect("wrapped in allOf")[0];
  assert_eq!(pvi_inner.get("unevaluatedProperties"), Some(&cfg_val!(true)));
  assert_eq!(pvi_inner.get("unevaluatedItems"), Some(&cfg_val!(false)));

  let items_via_props = base_tup.clone().unevaluated_items(TupleRest::Open).unevaluated_properties(ObjectAdditional::Closed).unevaluated_items(TupleRest::Closed);
  let js_ivp = items_via_props.to_json_schema(None, None);
  assert_unique_keys(&js_ivp);
  assert_eq!(js_ivp.get("unevaluatedItems"), Some(&cfg_val!(false)));
  let ivp_inner = &js_ivp.get("allOf").and_then(ConfigValue::as_array).expect("wrapped in allOf")[0];
  assert_eq!(ivp_inner.get("unevaluatedItems"), Some(&cfg_val!(true)));
  assert_eq!(ivp_inner.get("unevaluatedProperties"), Some(&cfg_val!(false)));

  let props_via_pn = SchemaType::from(cordis_spec::schema::SchemaKind::PropertyNames { inner: Box::new(base_obj.clone().unevaluated_properties(ObjectAdditional::Open)), names: Box::new(s_str()) })
    .unevaluated_properties(ObjectAdditional::Closed);
  let js_pvp = props_via_pn.to_json_schema(None, None);
  assert_unique_keys(&js_pvp);
  assert_eq!(js_pvp.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  let pvp_inner = &js_pvp.get("allOf").and_then(ConfigValue::as_array).expect("wrapped in allOf")[0];
  assert_eq!(pvp_inner.get("unevaluatedProperties"), Some(&cfg_val!(true)));
  assert!(pvp_inner.get("propertyNames").is_some());

  // 3. Triple nesting for both UnevaluatedProperties and UnevaluatedItems
  let triple_props =
    base_obj.clone().unevaluated_properties(ObjectAdditional::Open).unevaluated_properties(ObjectAdditional::Schema(Box::new(s_str()))).unevaluated_properties(ObjectAdditional::Closed);
  let js_tp = triple_props.to_json_schema(None, None);
  assert_unique_keys(&js_tp);
  assert_eq!(js_tp.get("unevaluatedProperties"), Some(&cfg_val!(false)));
  let tp_mid = &js_tp.get("allOf").and_then(ConfigValue::as_array).expect("outer allOf")[0];
  assert_eq!(tp_mid.get("unevaluatedProperties").and_then(|v| v.get("type")), Some(&cfg_val!("string")));
  let tp_leaf = &tp_mid.get("allOf").and_then(ConfigValue::as_array).expect("mid allOf")[0];
  assert_eq!(tp_leaf.get("unevaluatedProperties"), Some(&cfg_val!(true)));

  let triple_items = base_tup.unevaluated_items(TupleRest::Open).unevaluated_items(TupleRest::Schema(Box::new(s_int()))).unevaluated_items(TupleRest::Closed);
  let js_ti = triple_items.to_json_schema(None, None);
  assert_unique_keys(&js_ti);
  assert_eq!(js_ti.get("unevaluatedItems"), Some(&cfg_val!(false)));
  let ti_mid = &js_ti.get("allOf").and_then(ConfigValue::as_array).expect("outer allOf")[0];
  assert_eq!(ti_mid.get("unevaluatedItems").and_then(|v| v.get("type")), Some(&cfg_val!("integer")));
  let ti_leaf = &ti_mid.get("allOf").and_then(ConfigValue::as_array).expect("mid allOf")[0];
  assert_eq!(ti_leaf.get("unevaluatedItems"), Some(&cfg_val!(true)));

  // 4. Non-colliding sibling wrappers remain flat (no spurious allOf)
  let flat_js = base_obj.unevaluated_items(TupleRest::Closed).unevaluated_properties(ObjectAdditional::Closed).to_json_schema(None, None);
  assert_unique_keys(&flat_js);
  assert_eq!(flat_js.get("allOf"), None);
  assert_eq!(flat_js.get("unevaluatedItems"), Some(&cfg_val!(false)));
  assert_eq!(flat_js.get("unevaluatedProperties"), Some(&cfg_val!(false)));
}
