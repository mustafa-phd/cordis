use std::collections::HashMap;
use std::sync::Arc;

use cordis_template::error::{SourceSpan, TemplateError, VmErrorKind};
use cordis_template::ir::{CompiledTemplate, PropSchema, TemplateCompiler};
use cordis_template::render::{RenderContext, render_to_string};
use cordis_template::value::TemplateValue;
use cordis_template::vm::{HostRegistry, VmLimits, compile_expression, compile_frontmatter, eval_expression, hash_frontmatter, normalize_frontmatter};

#[test]
fn field_access_handles_map_list_string_null_and_type_mismatch() {
  let mut map = HashMap::new();
  map.insert("title".to_owned(), TemplateValue::from("Cordis"));
  let env = HashMap::from([
    ("m".to_owned(), TemplateValue::Map(map)),
    ("list".to_owned(), TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)])),
    ("s".to_owned(), TemplateValue::from("héllo")),
    ("n".to_owned(), TemplateValue::Null),
    ("num".to_owned(), TemplateValue::Int(42)),
  ]);
  let hosts = HostRegistry::new();
  let limits = VmLimits::default();

  let eval = |expr: &str| eval_expression(expr, &env, &hosts, &limits);

  assert_eq!(eval("m.title").unwrap(), TemplateValue::from("Cordis"));
  assert_eq!(eval("m.missing").unwrap(), TemplateValue::Null);
  assert_eq!(eval("list.length").unwrap(), TemplateValue::Int(2));
  assert_eq!(eval("s.length").unwrap(), TemplateValue::Int(6));
  assert_eq!(eval("n.anything").unwrap(), TemplateValue::Null);
  assert!(matches!(eval("num.bad"), Err(TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. })));
  assert_eq!(eval("m.title").unwrap(), TemplateValue::from("Cordis"));
}

#[test]
fn expression_compiler_rejects_empty_trailing_and_statement_syntax() {
  let limits = VmLimits::default();
  for bad in ["", "   ", "1 2", "let x = 1;", "x = 2"] {
    let err = compile_expression(bad, SourceSpan::default(), &limits).expect_err(&format!("expected parse error for `{bad}`"));
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad}`, got {err:?}");
  }
}

#[test]
fn strict_equality_and_right_associative_short_circuit_ternary() {
  let tpl_src = r#"---
        const eq_int = 1 === 1;
        const eq_str_mismatch = 1 === "1";
        const eq_bool_mismatch = 0 === false;
        const ne_str = 1 !== "1";
        const ne_same = "a" !== "a";
        const simple_t = true ? "yes" : "no";
        const simple_f = false ? "yes" : "no";
        const right_assoc = false ? "a" : true ? "b" : "c";
        const right_assoc_else = false ? "a" : false ? "b" : "c";
        const nested_then = true ? (false ? "x" : "y") : "z";
        const short_circuit_then = true ? 42 : (1 / 0);
        const short_circuit_else = false ? (1 / 0) : 99;
        const prec = (1 === 1 || false) ? "ok" : "bad";
    ---
<p>{eq_int}|{eq_str_mismatch}|{eq_bool_mismatch}|{ne_str}|{ne_same}|{simple_t}|{simple_f}|{right_assoc}|{right_assoc_else}|{nested_then}|{short_circuit_then}|{short_circuit_else}|{prec}</p>"#;

  let limits = VmLimits::default();
  let compiled = TemplateCompiler::new().with_limits(limits).compile(tpl_src).expect("compile");
  let bytes = compiled.to_postcard().expect("encode");
  let decoded = CompiledTemplate::from_postcard(&bytes).expect("decode");
  assert_eq!(decoded, compiled);

  let html = render_to_string(&decoded, &HashMap::new(), &RenderContext::new().with_limits(limits)).expect("execute");
  assert_eq!(html, "<p>true|false|false|true|false|yes|no|b|c|y|42|99|ok</p>");

  // Deeply nested ternary respects VmLimits::max_depth
  let tight = VmLimits { max_depth: 4, ..VmLimits::default() };
  let deep_ternary = "const x = a ? 1 : b ? 2 : c ? 3 : d ? 4 : 5;";
  let err = compile_frontmatter(deep_ternary, &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. }));
}

#[test]
fn branching_field_access_and_direct_field_access_evaluate_correctly() {
  let mut map_a = HashMap::new();
  map_a.insert("foo".to_owned(), TemplateValue::from("from_a"));
  let mut map_b = HashMap::new();
  map_b.insert("foo".to_owned(), TemplateValue::from("from_b"));

  let env = HashMap::from([
    ("a".to_owned(), TemplateValue::Map(map_a.clone())),
    ("b".to_owned(), TemplateValue::Map(map_b.clone())),
    ("truthy".to_owned(), TemplateValue::Bool(true)),
    ("falsy".to_owned(), TemplateValue::Bool(false)),
    ("empty".to_owned(), TemplateValue::Null),
  ]);
  let hosts = HostRegistry::new();
  let limits = VmLimits::default();

  let eval_res = |expr: &str| eval_expression(expr, &env, &hosts, &limits);
  let eval = |expr: &str| eval_res(expr).expect("eval");

  // Ternary branches
  assert_eq!(eval("(true ? a : b).foo"), TemplateValue::from("from_a"));
  assert_eq!(eval("(false ? a : b).foo"), TemplateValue::from("from_b"));
  assert_eq!(eval("(truthy ? a : b).foo"), TemplateValue::from("from_a"));
  assert_eq!(eval("(falsy ? a : b).foo"), TemplateValue::from("from_b"));

  // Logical OR branches
  assert_eq!(eval("(a || b).foo"), TemplateValue::from("from_a"));
  assert_eq!(eval("(falsy || b).foo"), TemplateValue::from("from_b"));
  assert_eq!(eval("(empty || b).foo"), TemplateValue::from("from_b"));

  // Logical AND branches
  assert_eq!(eval("(a && b).foo"), TemplateValue::from("from_b"));
  assert_eq!(eval("(empty && b).foo"), TemplateValue::Null);
  assert!(matches!(eval_res("(falsy && b).foo"), Err(TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. })));

  // Direct `a.foo` and branch followed by direct `a.foo` in frontmatter
  assert_eq!(eval("a.foo"), TemplateValue::from("from_a"));
  let schema = PropSchema::new().with_prop("a").with_prop("b");
  let tpl = TemplateCompiler::new().compile_with_props("---\nconst x = (true ? a : b).foo; const y = a.foo;\n---\n<p>{x}|{y}</p>", schema).expect("compile frontmatter");
  let props = HashMap::from([("a".to_owned(), TemplateValue::Map(map_a)), ("b".to_owned(), TemplateValue::Map(map_b))]);
  assert_eq!(render_to_string(&tpl, &props, &RenderContext::new()).expect("render"), "<p>from_a|from_a</p>");
}

#[test]
fn frontmatter_normalization_and_hashing_are_deterministic() {
  let crlf = "  const x = 1;\r\nconst y = x + 2;\r\n  ";
  let lf = "const x = 1;\nconst y = x + 2;";
  assert_eq!(normalize_frontmatter(crlf), lf);
  assert_eq!(hash_frontmatter(crlf), hash_frontmatter(lf));
  assert_ne!(hash_frontmatter(lf), hash_frontmatter("const x = 2;"));
}

#[test]
fn multi_hop_and_indexed_reads_succeed_under_tight_allocation_budget() {
  let mut nested = HashMap::with_capacity(3_201);
  for k in 0..3_200 {
    nested.insert(format!("sibling_{k:04}"), TemplateValue::from("payload-value"));
  }
  nested.insert("leaf".to_owned(), TemplateValue::from("ok"));

  let mut root = HashMap::new();
  root.insert("nested".to_owned(), TemplateValue::Map(nested));

  let items: Vec<TemplateValue> = (0..1_000).map(|i| TemplateValue::String(format!("item-{i:04}-{}", "x".repeat(80)))).collect();

  let props = HashMap::from([("root".to_owned(), TemplateValue::Map(root)), ("items".to_owned(), TemplateValue::List(items)), ("idx".to_owned(), TemplateValue::Int(500))]);
  let tight = VmLimits { max_allocations: 256, ..VmLimits::default() };
  let ctx = RenderContext::new().with_limits(tight);

  let tpl = TemplateCompiler::new().compile("<p>{props.root.nested.leaf}|{props.items[props.idx]}</p>").expect("compile");
  let expected = format!("<p>ok|item-0500-{}</p>", "x".repeat(80));
  assert_eq!(render_to_string(&tpl, &props, &ctx).expect("render"), expected);
}

#[test]
fn materialization_enforces_allocation_budget() {
  let big_list: Vec<TemplateValue> = (0..200).map(|i| TemplateValue::String(format!("entry-{i:04}-payload"))).collect();
  let env = HashMap::from([("big".to_owned(), TemplateValue::List(big_list))]);

  let mut hosts = HostRegistry::new();
  hosts.register("echo", |args| Ok(args.first().cloned().unwrap_or(TemplateValue::Null)));

  let tight = VmLimits { max_allocations: 128, ..VmLimits::default() };

  for expr in ["[big]", "{ a: big }", "echo(big)", "\"\" + big"] {
    let err = eval_expression(expr, &env, &hosts, &tight).expect_err(&format!("expected AllocationLimitExceeded for `{expr}`"));
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 128 }, .. }), "expected AllocationLimitExceeded(128) for `{expr}`, got {err:?}");
  }
}

#[test]
fn wide_list_and_nesting_depth_enforce_max_depth() {
  let hosts = HostRegistry::new();
  let limits = VmLimits::default();
  let expr = "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]";
  let val = eval_expression(expr, &HashMap::new(), &hosts, &limits).expect("eval wide list");
  let expected = TemplateValue::List((1..=16).map(TemplateValue::Int).collect());
  assert_eq!(val, expected);

  let tight_depth = VmLimits { max_depth: 4, ..VmLimits::default() };
  let deep_nested = "[[[[[[1]]]]]]";
  let err = eval_expression(deep_nested, &HashMap::new(), &hosts, &tight_depth).expect_err("expected DepthExceeded when nesting exceeds max_depth");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::DepthExceeded { limit: 4 }, .. }));
}

#[test]
fn block_scoping_allows_sibling_if_else_consts_and_does_not_leak() {
  let tpl_src = r#"---
        let chosen = "";
        if flag == 1 {
            const label = "branch-one";
            chosen = label;
        } else if flag == 2 {
            const label = "branch-two";
            chosen = label;
        } else {
            const label = "branch-else";
            chosen = label;
        }
        let looped = "";
        for item in ["a", "b"] {
            const tag = item + "!";
            looped = looped + tag;
        }
    ---
<p>{chosen}|{looped}</p>"#;

  let tpl = TemplateCompiler::new().compile_with_props(tpl_src, PropSchema::new().with_prop("flag")).expect("compile sibling if/else consts");

  for (flag, expected) in [(1, "branch-one"), (2, "branch-two"), (3, "branch-else")] {
    let props = HashMap::from([("flag".to_owned(), TemplateValue::Int(flag))]);
    let html = render_to_string(&tpl, &props, &RenderContext::new()).expect("render");
    assert_eq!(html, format!("<p>{expected}|a!b!</p>"));
  }

  // Referencing a block-local variable after block exit fails with UndefinedVariable
  let leak_res =
    TemplateCompiler::new().compile("---\nif true { const secret = 42; }\nconst leaked = secret;\n---\n<p>{leaked}</p>").and_then(|t| render_to_string(&t, &HashMap::new(), &RenderContext::new()));
  assert!(matches!(
      leak_res,
      Err(TemplateError::Vm {
          kind: VmErrorKind::UndefinedVariable(ref name),
          ..
      }) if name == "secret"
  ));
}

#[test]
fn block_scoping_shadowing_self_ref_init_and_multiple_redeclarations() {
  let tpl_src = r#"---
        let x = 10;
        const c = 100;
        let seen_inner_let = 0;
        let seen_inner_const = 0;
        let seen_redecl = 0;

        if true {
            let x = x + 1;
            seen_inner_let = x;
            const c = c + 5;
            seen_inner_const = c;
        }

        if true {
            const x = x + 20;
            seen_redecl = x;
        }
        x = x + 1;

        let outer_after_redecl = 0;
        if true {
            let x = 1000;
            let x = x + 1;
            let x = x + 1;
            outer_after_redecl = x;
        }
    ---
<p>{seen_inner_let}|{seen_inner_const}|{seen_redecl}|{outer_after_redecl}|{x}|{c}</p>"#;

  let tpl = TemplateCompiler::new().compile(tpl_src).expect("compile shadowing");
  let html = render_to_string(&tpl, &HashMap::new(), &RenderContext::new()).expect("execute shadowing");
  assert_eq!(html, "<p>11|105|30|1002|11|100</p>");
}

#[test]
fn block_scoping_rejects_same_block_const_redeclaration() {
  let ctx = RenderContext::new();
  for script in ["if true { const a = 1; const a = 2; }", "if true { const a = 1; let a = 2; }", "const a = 1; if true { const a = 2; const a = 3; }", "if true { let a = 1; const a = 2; let a = 3; }"]
  {
    let src = format!("---\n{script}\n---\n<p>ok</p>");
    let res = TemplateCompiler::new().compile(&src).and_then(|t| render_to_string(&t, &HashMap::new(), &ctx));
    assert!(
      matches!(
          res,
          Err(TemplateError::Vm {
              kind: VmErrorKind::ConstReassignment(ref name),
              ..
          }) if name == "a"
      ),
      "expected ConstReassignment(a) for `{script}`, got {res:?}"
    );
  }
}

#[test]
fn frontmatter_for_in_map_iterates_keys_in_deterministic_sorted_order() {
  let tpl_src = r#"---
        let out = "";
        for k in data {
            out = out + k + "=" + data[k] + ";";
        }
    ---
<p>{out}</p>"#;

  let tpl = TemplateCompiler::new().compile_with_props(tpl_src, PropSchema::new().with_prop("data")).expect("compile map loop");

  let pairs = [("zebra", "1"), ("apple", "2"), ("mango", "3"), ("banana", "4"), ("cherry", "5"), ("date", "6"), ("fig", "7"), ("grape", "8"), ("kiwi", "9"), ("lemon", "10")];
  let mut map = HashMap::with_capacity(pairs.len());
  for (k, v) in pairs {
    map.insert(k.to_owned(), TemplateValue::from(v));
  }

  let expected = "<p>apple=2;banana=4;cherry=5;date=6;fig=7;grape=8;kiwi=9;lemon=10;mango=3;zebra=1;</p>";

  // Run across freshly built HashMaps to ensure independence from HashMap iteration order
  for _ in 0..5 {
    let fresh_map: HashMap<String, TemplateValue> = map.clone().into_iter().collect();
    let props = HashMap::from([("data".to_owned(), TemplateValue::Map(fresh_map))]);
    let html = render_to_string(&tpl, &props, &RenderContext::new()).expect("render map loop");
    assert_eq!(html, expected);
  }

  // Allocation budget is still enforced during map iteration
  let tight = VmLimits { max_allocations: 5, ..VmLimits::default() };
  let props = HashMap::from([("data".to_owned(), TemplateValue::Map(map))]);
  let err = render_to_string(&tpl, &props, &RenderContext::new().with_limits(tight)).expect_err("expected AllocationLimitExceeded");
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 5 }, .. }));
}

#[test]
fn host_calls_and_errors_propagate_cleanly_through_render() {
  let mut hosts = HostRegistry::new();
  hosts.register("boom", |_| Err("host boom".to_owned()));
  let tpl = TemplateCompiler::new().compile("---\nconst x = boom();\n---\n<p>{x}</p>").expect("compile");
  let ctx = RenderContext::new().with_hosts(Arc::new(hosts));
  let err = render_to_string(&tpl, &HashMap::new(), &ctx).unwrap_err();
  assert!(matches!(
      err,
      TemplateError::Vm {
          kind: VmErrorKind::HostCallFailed(ref msg),
          ..
      } if msg == "host boom"
  ));
}

#[test]
fn large_local_list_and_map_indexed_reads_succeed_under_default_limits() {
  let n = 1_000usize;

  // 1. N=1000 full loop over local list under default VmLimits (65,536 allocations).
  // Cloning the container per read would charge ~10,000,000 allocations; borrowing charges ~10,000.
  let list_tpl = TemplateCompiler::new()
    .compile_with_props(
      r#"---
                let first = "";
                let mid = "";
                let last = "";
                let count = 0;
                for i in indices {
                    const item = items[i];
                    if i == 0 { first = item; }
                    if i == 500 { mid = item; }
                    if i == 999 { last = item; }
                    count = count + 1;
                }
            ---
<p>{count}|{first}|{mid}|{last}</p>"#,
      PropSchema::new().with_prop("items").with_prop("indices"),
    )
    .expect("compile large list template");

  let items: Vec<TemplateValue> = (0..n).map(|i| TemplateValue::String(format!("item-{i:04}"))).collect();
  let indices: Vec<TemplateValue> = (0..n).map(|i| TemplateValue::Int(i as i64)).collect();
  let list_props = HashMap::from([("items".to_owned(), TemplateValue::List(items)), ("indices".to_owned(), TemplateValue::List(indices))]);
  let list_html = render_to_string(&list_tpl, &list_props, &RenderContext::new()).expect("N=1000 local list indexed reads must succeed under default VmLimits");
  assert_eq!(list_html, "<p>1000|item-0000|item-0500|item-0999</p>");

  // 2. N=1000 full loop over local map under default VmLimits (65,536 allocations).
  // Neither `for k in data` nor `data[k]` clones the map container.
  let map_tpl = TemplateCompiler::new()
    .compile_with_props(
      r#"---
                let first = "";
                let mid = "";
                let last = "";
                let count = 0;
                for k in data {
                    const v = data[k];
                    if k == "k0000" { first = v; }
                    if k == "k0500" { mid = v; }
                    if k == "k0999" { last = v; }
                    count = count + 1;
                }
            ---
<p>{count}|{first}|{mid}|{last}</p>"#,
      PropSchema::new().with_prop("data"),
    )
    .expect("compile large map template");

  let mut map = HashMap::with_capacity(n);
  for i in 0..n {
    map.insert(format!("k{i:04}"), TemplateValue::String(format!("val-{i:04}")));
  }
  let map_props = HashMap::from([("data".to_owned(), TemplateValue::Map(map))]);
  let map_html = render_to_string(&map_tpl, &map_props, &RenderContext::new()).expect("N=1000 local map indexed reads must succeed under default VmLimits");
  assert_eq!(map_html, "<p>1000|val-0000|val-0500|val-0999</p>");

  // 3. Oversized local list & map (each > 80,000 weight > default 65,536 limit):
  // direct indexed reads and chained access succeed without cloning the container.
  let payload = "x".repeat(80);
  let nested_tpl = TemplateCompiler::new()
    .compile_with_props(
      "---\nconst a = records[0].tags[0];\nconst b = records[777].tags[1];\nconst c = bigmap[\"k0999\"];\n---\n<span>{a}|{b}|{c}</span>",
      PropSchema::new().with_prop("records").with_prop("bigmap"),
    )
    .expect("compile chained access template");
  let records: Vec<TemplateValue> = (0..n)
    .map(|i| {
      TemplateValue::Map(HashMap::from([
        ("pad".to_owned(), TemplateValue::String(payload.clone())),
        ("tags".to_owned(), TemplateValue::List(vec![TemplateValue::String(format!("t0-{i}")), TemplateValue::String(format!("t1-{i}"))])),
      ]))
    })
    .collect();
  let bigmap: HashMap<String, TemplateValue> = (0..n).map(|i| (format!("k{i:04}"), TemplateValue::String(format!("v{i:04}-{payload}")))).collect();
  let nested_props = HashMap::from([("records".to_owned(), TemplateValue::List(records)), ("bigmap".to_owned(), TemplateValue::Map(bigmap))]);
  let nested_html = render_to_string(&nested_tpl, &nested_props, &RenderContext::new()).expect("chained indexed + field read must succeed under default VmLimits");
  assert_eq!(nested_html, format!("<span>t0-0|t1-777|v0999-{payload}</span>"));
}

#[test]
fn indexed_reads_preserve_bounds_type_errors_and_extracted_value_budget() {
  let env = HashMap::from([
    ("items".to_owned(), TemplateValue::List(vec![TemplateValue::String("a".repeat(64)), TemplateValue::from("ok")])),
    ("map".to_owned(), TemplateValue::Map(HashMap::from([("k".to_owned(), TemplateValue::from("v"))]))),
    ("s".to_owned(), TemplateValue::from("hello")),
    ("empty".to_owned(), TemplateValue::Null),
    ("num".to_owned(), TemplateValue::Int(7)),
  ]);
  let hosts = HostRegistry::new();
  let limits = VmLimits::default();
  let eval = |e: &str| eval_expression(e, &env, &hosts, &limits);

  // Out-of-bounds, negative index, missing key, and null indexing return Null
  assert_eq!(eval("items[1]").unwrap(), TemplateValue::from("ok"));
  assert_eq!(eval("items[99]").unwrap(), TemplateValue::Null);
  assert_eq!(eval("items[-1]").unwrap(), TemplateValue::Null);
  assert_eq!(eval("map[\"k\"]").unwrap(), TemplateValue::from("v"));
  assert_eq!(eval("map[\"missing\"]").unwrap(), TemplateValue::Null);
  assert_eq!(eval("empty[0]").unwrap(), TemplateValue::Null);
  assert_eq!(eval("empty[\"k\"]").unwrap(), TemplateValue::Null);

  // Type mismatch errors
  for bad in ["items[\"0\"]", "map[0]", "s[0]", "num[0]"] {
    assert!(matches!(eval(bad), Err(TemplateError::Vm { kind: VmErrorKind::TypeMismatch(_), .. })), "expected TypeMismatch for `{bad}`");
  }

  // Extracted value still enforces VmLimits::max_allocations
  let tight = VmLimits { max_allocations: 16, ..VmLimits::default() };
  assert_eq!(eval_expression("items[1]", &env, &hosts, &tight).unwrap(), TemplateValue::from("ok"));
  assert!(matches!(eval_expression("items[0]", &env, &hosts, &tight), Err(TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 16 }, .. })));
}

#[test]
fn thousand_row_each_table_renders_under_default_limits_with_exact_html() {
  let tpl_src =
    concat!("<table><tbody>", "{#each items as item, idx}", "<tr data-row={idx}><td>{idx}</td><td>{item.name}</td><td>{item.role}</td><td>{item.score}</td></tr>", "{/each}", "</tbody></table>");
  let schema = PropSchema::new().with_prop("items");
  let compiled = TemplateCompiler::new().compile_with_props(tpl_src, schema).expect("compile 1000-row table");

  // Round-trip through postcard to verify compiled bytecode serialization
  let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().expect("encode")).expect("decode");
  assert_eq!(decoded, compiled);

  let items: Vec<TemplateValue> = (0..1_000)
    .map(|i| {
      TemplateValue::Map(HashMap::from([
        ("name".to_owned(), TemplateValue::from(format!("User{i}"))),
        ("role".to_owned(), TemplateValue::from(if i % 2 == 0 { "eng" } else { "ops" })),
        ("score".to_owned(), TemplateValue::Int((i * 10) as i64)),
      ]))
    })
    .collect();
  let props = HashMap::from([("items".to_owned(), TemplateValue::List(items))]);

  let html = render_to_string(&decoded, &props, &RenderContext::new()).expect("1000-row table must succeed under VmLimits::default()");

  let mut expected = String::from("<table><tbody>");
  for i in 0..1_000 {
    let role = if i % 2 == 0 { "eng" } else { "ops" };
    expected.push_str(&format!("<tr data-row=\"{i}\"><td>{i}</td><td>User{i}</td><td>{role}</td><td>{}</td></tr>", i * 10));
  }
  expected.push_str("</tbody></table>");
  assert_eq!(html, expected);
}

#[test]
fn bytecode_vm_arithmetic_short_circuit_nested_loops_and_frontmatter_mutations() {
  let tpl_src = r#"---
        let sum = 0;
        let bonus = 1 + 2 * 3 - 4 / 2 + 7 % 4;
        const neg = -bonus;
        const sc_and = false && (1 / 0);
        const sc_or = true || (1 / 0);
        const tern = bonus == 8 ? (sc_or ? "yes" : "no") : "bad";
        for n in [1, 2, 3, 4] {
            sum = sum + n;
        }
    ---
<p>{sum}|{bonus}|{neg}|{sc_and}|{sc_or}|{tern}</p>{#each groups as g, gi}[{gi}:{#each g.vals as v, vi}{vi}={v},{/each}]{/each}"#;

  let schema = PropSchema::new().with_prop("groups");
  let compiled = TemplateCompiler::new().compile_with_props(tpl_src, schema).expect("compile");
  let decoded = CompiledTemplate::from_postcard(&compiled.to_postcard().expect("encode")).expect("decode");
  assert_eq!(decoded, compiled);

  let props = HashMap::from([(
    "groups".to_owned(),
    TemplateValue::List(vec![
      TemplateValue::Map(HashMap::from([("vals".to_owned(), TemplateValue::List(vec![TemplateValue::Int(10), TemplateValue::Int(20)]))])),
      TemplateValue::Map(HashMap::from([("vals".to_owned(), TemplateValue::List(vec![TemplateValue::Int(30)]))])),
    ]),
  )]);

  let html = render_to_string(&decoded, &props, &RenderContext::new()).expect("render");
  assert_eq!(html, "<p>10|8|-8|false|true|yes</p>[0:0=10,1=20,][1:0=30,]");

  // Reassigning a prop or const in frontmatter fails with ConstReassignment
  let prop_reassign = TemplateCompiler::new().compile_with_props("---\nval = 2;\n---\n<p>{val}</p>", PropSchema::new().with_prop("val")).expect("compile");
  let err = render_to_string(&prop_reassign, &HashMap::from([("val".to_owned(), TemplateValue::Int(1))]), &RenderContext::new()).unwrap_err();
  assert!(matches!(
      err,
      TemplateError::Vm {
          kind: VmErrorKind::ConstReassignment(ref n),
          ..
      } if n == "val"
  ));
}

#[test]
fn deserialized_malformed_bytecode_is_rejected_with_invalid_bytecode() {
  // Compile a template with a ternary (has JumpIfFalse + Jump + Const + Load)
  let compiled = TemplateCompiler::new().compile("<p>{flag ? 100 : 200}</p>").expect("compile");
  let valid_bytes = compiled.to_postcard().expect("encode");
  assert_eq!(CompiledTemplate::from_postcard(&valid_bytes).expect("valid decode"), compiled);

  // Mutating bytes inside the serialized CompiledScript ops/indices must trigger
  // VmErrorKind::InvalidBytecode on out-of-bounds jump targets or pool indices.
  let mut saw_invalid_bytecode = false;
  for pos in 0..valid_bytes.len() {
    for replacement in [0x7eu8, 0x7fu8] {
      let mut mutated = valid_bytes.clone();
      if mutated[pos] == replacement {
        continue;
      }
      mutated[pos] = replacement;
      if let Err(TemplateError::Vm { kind: VmErrorKind::InvalidBytecode(_), .. }) = CompiledTemplate::from_postcard(&mutated) {
        saw_invalid_bytecode = true;
        break;
      }
    }
    if saw_invalid_bytecode {
      break;
    }
  }
  assert!(saw_invalid_bytecode, "expected mutated bytecode payload to trigger VmErrorKind::InvalidBytecode");
}

#[test]
fn lex_string_literals_handle_utf8_and_escaped_multibyte_chars_without_panicking() {
  let env = HashMap::new();
  let hosts = HostRegistry::new();
  let limits = VmLimits::default();

  let eval = |expr: &str| eval_expression(expr, &env, &hosts, &limits);

  assert_eq!(eval("\"a\\éb\"").unwrap(), TemplateValue::from("aéb"));
  assert_eq!(eval("\"\\中\\🦀\"").unwrap(), TemplateValue::from("中🦀"));
  assert_eq!(eval("'caf\\é\\n\\🦀'").unwrap(), TemplateValue::from("café\n🦀"));
  assert_eq!(eval("\"日本語🦀café\"").unwrap(), TemplateValue::from("日本語🦀café"));
  assert_eq!(eval("\"\\n\\r\\t\\\\\\\"\\'\\0\"").unwrap(), TemplateValue::from("\n\r\t\\\"'\0"));

  // Unterminated escape must return a parse error without panicking
  assert!(compile_expression("\"abc\\", SourceSpan::new(1, 1, 0), &limits).is_err());

  // Frontmatter string literals with escaped multi-byte UTF-8 characters
  let tpl = "---\nconst a = \"héllo \\🦀 \\中\";\nconst b = 'caf\\é';\n---\n<p>{a}|{b}</p>";
  let compiled = TemplateCompiler::new().compile(tpl).expect("compile");
  let html = render_to_string(&compiled, &env, &RenderContext::new()).expect("render");
  assert_eq!(html, "<p>héllo 🦀 中|café</p>");
}

#[test]
fn for_init_and_for_next_enforce_pre_clone_alloc_bounds_without_double_charging() {
  let compiler = TemplateCompiler::new();
  let tpl = "---\nlet n = 0;\nfor item in items {\n  n = n + 1;\n}\n---\n<p>{n}</p>";
  let compiled = compiler.compile_with_props(tpl, PropSchema::new().with_prop("items")).expect("compile");

  // Borrowed list: 2 strings of 50 bytes each (total weight = 100)
  let items = vec![TemplateValue::from("a".repeat(50)), TemplateValue::from("b".repeat(50))];
  let props = HashMap::from([("items".to_owned(), TemplateValue::List(items))]);

  // Budget smaller than borrowed list byte weight must fail with AllocationLimitExceeded
  let tight_ctx = RenderContext::new().with_limits(VmLimits { max_allocations: 80, ..VmLimits::default() });
  let err = render_to_string(&compiled, &props, &tight_ctx).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 80 }, .. }), "expected AllocationLimitExceeded(80), got {err:?}");

  // Single-charge budget (110, well below 200 double-charge) must succeed without double-charging in ForNext
  let exact_ctx = RenderContext::new().with_limits(VmLimits { max_allocations: 110, ..VmLimits::default() });
  let html = render_to_string(&compiled, &props, &exact_ctx).expect("single-charge allocation budget should not be double-charged in ForNext");
  assert_eq!(html, "<p>2</p>");

  // Owned list literal moves without cloning and enforces max_loop_iterations
  let owned_tpl = "---\nlet n = 0;\nfor x in [1, 2, 3, 4] {\n  n = n + x;\n}\n---\n<p>{n}</p>";
  let owned_compiled = compiler.compile(owned_tpl).expect("compile owned list");
  let loop_ctx = RenderContext::new().with_limits(VmLimits { max_loop_iterations: 3, ..VmLimits::default() });
  let loop_err = render_to_string(&owned_compiled, &HashMap::new(), &loop_ctx).unwrap_err();
  assert!(matches!(loop_err, TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 3 }, .. }), "expected LoopLimitExceeded(3), got {loop_err:?}");
}

#[test]
fn map_iteration_in_for_init_and_each_enforces_alloc_and_bounded_loop_limits() {
  let compiler = TemplateCompiler::new();
  let fm_tpl = "---\nlet out = \"\";\nfor k in data {\n  out = out + k;\n}\n---\n<p>{out}</p>";
  let fm_compiled = compiler.compile_with_props(fm_tpl, PropSchema::new().with_prop("data")).expect("compile frontmatter map loop");

  let each_tpl = "<p>{#each data as k}{k}{/each}</p>";
  let each_compiled = compiler.compile_with_props(each_tpl, PropSchema::new().with_prop("data")).expect("compile each map loop");

  // 40 keys of 50 bytes each => total key bytes = 2,000
  let mut big_map = HashMap::new();
  for i in 0..40 {
    let key = format!("k{i:02}_{}", "x".repeat(46));
    assert_eq!(key.len(), 50);
    big_map.insert(key, TemplateValue::Int(i));
  }
  let props = HashMap::from([("data".to_owned(), TemplateValue::Map(big_map))]);

  // 1. Tight byte budget (100) must trip AllocationLimitExceeded in both ForInit and {#each}
  let alloc_ctx = RenderContext::new().with_limits(VmLimits { max_loop_iterations: 100, max_allocations: 100, ..VmLimits::default() });
  for (label, tpl) in [("ForInit", &fm_compiled), ("Each", &each_compiled)] {
    let err = render_to_string(tpl, &props, &alloc_ctx).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 100 }, .. }), "{label}: expected AllocationLimitExceeded(100), got {err:?}");
  }

  // 2. With max_loop_iterations = 2, only cap = 3 keys are cloned (40 index + 3*50 = 190 bytes),
  //    well under max_allocations = 400 (whereas cloning all 40 keys would need 2,040 bytes).
  //    Both ForInit and {#each} must therefore hit LoopLimitExceeded(2), proving bounded selection.
  let bounded_ctx = RenderContext::new().with_limits(VmLimits { max_loop_iterations: 2, max_allocations: 400, ..VmLimits::default() });
  for (label, tpl) in [("ForInit", &fm_compiled), ("Each", &each_compiled)] {
    let err = render_to_string(tpl, &props, &bounded_ctx).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 2 }, .. }), "{label}: expected LoopLimitExceeded(2) with bounded key cloning, got {err:?}");
  }

  // 3. Owned map literal in both frontmatter `for` and `{#each}` iterates in sorted order
  //    and enforces max_loop_iterations.
  let owned_each = compiler.compile("<p>{#each { c: 3, a: 1, b: 2 } as k}{k},{/each}</p>").expect("compile owned map each");
  let ok_html = render_to_string(&owned_each, &HashMap::new(), &RenderContext::new()).expect("render owned map each");
  assert_eq!(ok_html, "<p>a,b,c,</p>");

  let owned_loop_err = render_to_string(&owned_each, &HashMap::new(), &bounded_ctx).unwrap_err();
  assert!(matches!(owned_loop_err, TemplateError::Vm { kind: VmErrorKind::LoopLimitExceeded { limit: 2 }, .. }), "expected LoopLimitExceeded(2) for owned map each, got {owned_loop_err:?}");
}

#[test]
fn pre_allocation_budgets_enforce_containers_map_keys_concat_and_json_contexts() {
  let compiler = TemplateCompiler::new();
  let hosts = HostRegistry::new();

  // 1. Borrowed string key length is charged in Op::MakeMap
  let long_key = "k".repeat(120);
  let map_key_expr = format!("{{ \"{long_key}\": 1 }}");
  let tight = VmLimits { max_allocations: 50, ..VmLimits::default() };
  let err = eval_expression(&map_key_expr, &HashMap::new(), &hosts, &tight).unwrap_err();
  assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 50 }, .. }), "expected AllocationLimitExceeded for large map key, got {err:?}");

  // 2. Oversized list and map literals fail before container allocation
  let list_expr = format!("[{}]", vec!["1"; 40].join(", "));
  let tiny = VmLimits { max_allocations: 10, ..VmLimits::default() };
  let list_err = eval_expression(&list_expr, &HashMap::new(), &hosts, &tiny).unwrap_err();
  assert!(matches!(list_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. }), "expected AllocationLimitExceeded for list literal, got {list_err:?}");

  let map_expr = format!("{{{}}}", (0..20).map(|i| format!("k{i}: {i}")).collect::<Vec<_>>().join(", "));
  let map_err = eval_expression(&map_expr, &HashMap::new(), &hosts, &tiny).unwrap_err();
  assert!(matches!(map_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 10 }, .. }), "expected AllocationLimitExceeded for map literal, got {map_err:?}");

  // 3. String concatenation (string+string, mixed string+map, and empty "" + "" charging 1 unit)
  let big_str_env = HashMap::from([
    ("a".to_owned(), TemplateValue::from("a".repeat(40))),
    ("b".to_owned(), TemplateValue::from("b".repeat(40))),
    ("m".to_owned(), TemplateValue::Map((0..30).map(|i| (format!("k{i:02}"), TemplateValue::Int(i))).collect())),
  ]);
  let concat_err = eval_expression("a + b", &big_str_env, &hosts, &tight).unwrap_err();
  assert!(matches!(concat_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 50 }, .. }), "expected AllocationLimitExceeded for string+string, got {concat_err:?}");

  let mixed_err = eval_expression("\"pre:\" + m", &big_str_env, &hosts, &tight).unwrap_err();
  assert!(matches!(mixed_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 50 }, .. }), "expected AllocationLimitExceeded for mixed string+map, got {mixed_err:?}");

  let zero_budget = VmLimits { max_allocations: 0, ..VmLimits::default() };
  let empty_err = eval_expression("\"\" + \"\"", &HashMap::new(), &hosts, &zero_budget).unwrap_err();
  assert!(matches!(empty_err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 0 }, .. }), "empty concat must still charge 1 unit, got {empty_err:?}");

  // 4. Bounded JSON rendering in text, style, and script contexts + non-finite float -> null
  let schema = PropSchema::new().with_prop("data");
  let props = HashMap::from([("data".to_owned(), big_str_env["m"].clone())]);
  let tight_ctx = RenderContext::new().with_limits(VmLimits { max_allocations: 20, ..VmLimits::default() });
  for (label, src) in [("text", "<p>{data}</p>"), ("style", "<style set:text={data}></style>"), ("script", "<script type=\"application/json\" set:json={data}></script>")] {
    let tpl = compiler.compile_with_props(src, schema.clone()).expect("compile json render tpl");
    let err = render_to_string(&tpl, &props, &tight_ctx).unwrap_err();
    assert!(matches!(err, TemplateError::Vm { kind: VmErrorKind::AllocationLimitExceeded { limit: 20 }, .. }), "{label}: expected AllocationLimitExceeded(20), got {err:?}");
  }

  let nan_tpl = compiler.compile_with_props("<script type=\"application/json\" set:json={data}></script>", schema).expect("compile nan script");
  let nan_props = HashMap::from([("data".to_owned(), TemplateValue::List(vec![TemplateValue::Float(f64::NAN), TemplateValue::Float(f64::INFINITY), TemplateValue::Int(3)]))]);
  let nan_html = render_to_string(&nan_tpl, &nan_props, &RenderContext::new()).expect("render non-finite json");
  assert_eq!(nan_html, "<script type=\"application/json\">[null,null,3]</script>");
}

#[test]
fn frontmatter_if_parses_compound_parenthesized_and_unparenthesized_conditions() {
  let compiler = TemplateCompiler::new();
  let tpl = compiler
    .compile_with_props(
      r#"---
let out = "";
if (a) && (b) { out = out + "1,"; }
if a && b { out = out + "2,"; }
if (a || b) && c { out = out + "3,"; }
if (x + y) > 10 { out = out + "4,"; }
if (obj).flag { out = out + "5,"; }
if (!c) {
  out = out + "bad,";
} else if (a || b) && c {
  out = out + "6,";
}
if (c) { out = out + "7"; }
---
<p>{out}</p>"#,
      PropSchema::new().with_prop("a").with_prop("b").with_prop("c").with_prop("x").with_prop("y").with_prop("obj"),
    )
    .expect("compile compound if conditions");

  let props = HashMap::from([
    ("a".to_owned(), TemplateValue::Bool(true)),
    ("b".to_owned(), TemplateValue::Bool(true)),
    ("c".to_owned(), TemplateValue::Bool(true)),
    ("x".to_owned(), TemplateValue::Int(6)),
    ("y".to_owned(), TemplateValue::Int(7)),
    ("obj".to_owned(), TemplateValue::Map(HashMap::from([("flag".to_owned(), TemplateValue::Bool(true))]))),
  ]);
  let html = render_to_string(&tpl, &props, &RenderContext::new()).expect("render compound if");
  assert_eq!(html, "<p>1,2,3,4,5,6,7</p>");

  // Mismatched parentheses must still return parse errors
  for bad in ["---\nif (a { const x = 1; }\n---", "---\nif (a)) { const x = 1; }\n---"] {
    let err = compiler.compile(bad).unwrap_err();
    assert!(matches!(err, TemplateError::Parse { .. }), "expected Parse error for `{bad}`, got {err:?}");
  }
}
