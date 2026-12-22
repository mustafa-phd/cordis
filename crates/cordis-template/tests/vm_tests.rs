use std::collections::HashMap;
use std::sync::Arc;

use cordis_template::error::{SourceSpan, TemplateError, VmErrorKind};
use cordis_template::ir::{CompiledTemplate, PropSchema, TemplateCompiler};
use cordis_template::render::{RenderContext, render_to_string};
use cordis_template::value::TemplateValue;
use cordis_template::vm::{
    HostRegistry, VmLimits, compile_expression, compile_frontmatter, eval_expression,
    hash_frontmatter, normalize_frontmatter,
};

#[test]
fn field_access_handles_map_list_string_null_and_type_mismatch() {
    let mut map = HashMap::new();
    map.insert("title".to_owned(), TemplateValue::from("Cordis"));
    let env = HashMap::from([
        ("m".to_owned(), TemplateValue::Map(map)),
        (
            "list".to_owned(),
            TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)]),
        ),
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
    assert!(matches!(
        eval("num.bad"),
        Err(TemplateError::Vm {
            kind: VmErrorKind::TypeMismatch(_),
            ..
        })
    ));
    assert_eq!(eval("m.title").unwrap(), TemplateValue::from("Cordis"));
}

#[test]
fn expression_compiler_rejects_empty_trailing_and_statement_syntax() {
    let limits = VmLimits::default();
    for bad in ["", "   ", "1 2", "let x = 1;", "x = 2"] {
        let err = compile_expression(bad, SourceSpan::default(), &limits)
            .expect_err(&format!("expected parse error for `{bad}`"));
        assert!(
            matches!(err, TemplateError::Parse { .. }),
            "expected Parse error for `{bad}`, got {err:?}"
        );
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
    let compiled = TemplateCompiler::new()
        .with_limits(limits)
        .compile(tpl_src)
        .expect("compile");
    let bytes = compiled.to_postcard().expect("encode");
    let decoded = CompiledTemplate::from_postcard(&bytes).expect("decode");
    assert_eq!(decoded, compiled);

    let html = render_to_string(
        &decoded,
        &HashMap::new(),
        &RenderContext::new().with_limits(limits),
    )
    .expect("execute");
    assert_eq!(
        html,
        "<p>true|false|false|true|false|yes|no|b|c|y|42|99|ok</p>"
    );

    // Deeply nested ternary respects VmLimits::max_depth
    let tight = VmLimits {
        max_depth: 4,
        ..VmLimits::default()
    };
    let deep_ternary = "const x = a ? 1 : b ? 2 : c ? 3 : d ? 4 : 5;";
    let err = compile_frontmatter(deep_ternary, &tight).unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::DepthExceeded { limit: 4 },
            ..
        }
    ));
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
    assert!(matches!(
        eval_res("(falsy && b).foo"),
        Err(TemplateError::Vm {
            kind: VmErrorKind::TypeMismatch(_),
            ..
        })
    ));

    // Direct `a.foo` and branch followed by direct `a.foo` in frontmatter
    assert_eq!(eval("a.foo"), TemplateValue::from("from_a"));
    let schema = PropSchema::new().with_prop("a").with_prop("b");
    let tpl = TemplateCompiler::new()
        .compile_with_props(
            "---\nconst x = (true ? a : b).foo; const y = a.foo;\n---\n<p>{x}|{y}</p>",
            schema,
        )
        .expect("compile frontmatter");
    let props = HashMap::from([
        ("a".to_owned(), TemplateValue::Map(map_a)),
        ("b".to_owned(), TemplateValue::Map(map_b)),
    ]);
    assert_eq!(
        render_to_string(&tpl, &props, &RenderContext::new()).expect("render"),
        "<p>from_a|from_a</p>"
    );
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
        nested.insert(
            format!("sibling_{k:04}"),
            TemplateValue::from("payload-value"),
        );
    }
    nested.insert("leaf".to_owned(), TemplateValue::from("ok"));

    let mut root = HashMap::new();
    root.insert("nested".to_owned(), TemplateValue::Map(nested));

    let items: Vec<TemplateValue> = (0..1_000)
        .map(|i| TemplateValue::String(format!("item-{i:04}-{}", "x".repeat(80))))
        .collect();

    let props = HashMap::from([
        ("root".to_owned(), TemplateValue::Map(root)),
        ("items".to_owned(), TemplateValue::List(items)),
        ("idx".to_owned(), TemplateValue::Int(500)),
    ]);
    let tight = VmLimits {
        max_allocations: 256,
        ..VmLimits::default()
    };
    let ctx = RenderContext::new().with_limits(tight);

    let tpl = TemplateCompiler::new()
        .compile("<p>{props.root.nested.leaf}|{props.items[props.idx]}</p>")
        .expect("compile");
    let expected = format!("<p>ok|item-0500-{}</p>", "x".repeat(80));
    assert_eq!(
        render_to_string(&tpl, &props, &ctx).expect("render"),
        expected
    );
}

#[test]
fn materialization_enforces_allocation_budget() {
    let big_list: Vec<TemplateValue> = (0..200)
        .map(|i| TemplateValue::String(format!("entry-{i:04}-payload")))
        .collect();
    let env = HashMap::from([("big".to_owned(), TemplateValue::List(big_list))]);

    let mut hosts = HostRegistry::new();
    hosts.register("echo", |args| {
        Ok(args.first().cloned().unwrap_or(TemplateValue::Null))
    });

    let tight = VmLimits {
        max_allocations: 128,
        ..VmLimits::default()
    };

    for expr in ["[big]", "{ a: big }", "echo(big)", "\"\" + big"] {
        let err = eval_expression(expr, &env, &hosts, &tight)
            .expect_err(&format!("expected AllocationLimitExceeded for `{expr}`"));
        assert!(
            matches!(
                err,
                TemplateError::Vm {
                    kind: VmErrorKind::AllocationLimitExceeded { limit: 128 },
                    ..
                }
            ),
            "expected AllocationLimitExceeded(128) for `{expr}`, got {err:?}"
        );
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

    let tight_depth = VmLimits {
        max_depth: 4,
        ..VmLimits::default()
    };
    let deep_nested = "[[[[[[1]]]]]]";
    let err = eval_expression(deep_nested, &HashMap::new(), &hosts, &tight_depth)
        .expect_err("expected DepthExceeded when nesting exceeds max_depth");
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::DepthExceeded { limit: 4 },
            ..
        }
    ));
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

    let tpl = TemplateCompiler::new()
        .compile_with_props(tpl_src, PropSchema::new().with_prop("flag"))
        .expect("compile sibling if/else consts");

    for (flag, expected) in [(1, "branch-one"), (2, "branch-two"), (3, "branch-else")] {
        let props = HashMap::from([("flag".to_owned(), TemplateValue::Int(flag))]);
        let html = render_to_string(&tpl, &props, &RenderContext::new()).expect("render");
        assert_eq!(html, format!("<p>{expected}|a!b!</p>"));
    }

    // Referencing a block-local variable after block exit fails with UndefinedVariable
    let leak_res = TemplateCompiler::new()
        .compile(
            "---\nif true { const secret = 42; }\nconst leaked = secret;\n---\n<p>{leaked}</p>",
        )
        .and_then(|t| render_to_string(&t, &HashMap::new(), &RenderContext::new()));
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

    let tpl = TemplateCompiler::new()
        .compile(tpl_src)
        .expect("compile shadowing");
    let html =
        render_to_string(&tpl, &HashMap::new(), &RenderContext::new()).expect("execute shadowing");
    assert_eq!(html, "<p>11|105|30|1002|11|100</p>");
}

#[test]
fn block_scoping_rejects_same_block_const_redeclaration() {
    let ctx = RenderContext::new();
    for script in [
        "if true { const a = 1; const a = 2; }",
        "if true { const a = 1; let a = 2; }",
        "const a = 1; if true { const a = 2; const a = 3; }",
        "if true { let a = 1; const a = 2; let a = 3; }",
    ] {
        let src = format!("---\n{script}\n---\n<p>ok</p>");
        let res = TemplateCompiler::new()
            .compile(&src)
            .and_then(|t| render_to_string(&t, &HashMap::new(), &ctx));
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

    let tpl = TemplateCompiler::new()
        .compile_with_props(tpl_src, PropSchema::new().with_prop("data"))
        .expect("compile map loop");

    let pairs = [
        ("zebra", "1"),
        ("apple", "2"),
        ("mango", "3"),
        ("banana", "4"),
        ("cherry", "5"),
        ("date", "6"),
        ("fig", "7"),
        ("grape", "8"),
        ("kiwi", "9"),
        ("lemon", "10"),
    ];
    let mut map = HashMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        map.insert(k.to_owned(), TemplateValue::from(v));
    }

    let expected =
        "<p>apple=2;banana=4;cherry=5;date=6;fig=7;grape=8;kiwi=9;lemon=10;mango=3;zebra=1;</p>";

    // Run across freshly built HashMaps to ensure independence from HashMap iteration order
    for _ in 0..5 {
        let fresh_map: HashMap<String, TemplateValue> = map.clone().into_iter().collect();
        let props = HashMap::from([("data".to_owned(), TemplateValue::Map(fresh_map))]);
        let html = render_to_string(&tpl, &props, &RenderContext::new()).expect("render map loop");
        assert_eq!(html, expected);
    }

    // Allocation budget is still enforced during map iteration
    let tight = VmLimits {
        max_allocations: 5,
        ..VmLimits::default()
    };
    let props = HashMap::from([("data".to_owned(), TemplateValue::Map(map))]);
    let err = render_to_string(&tpl, &props, &RenderContext::new().with_limits(tight))
        .expect_err("expected AllocationLimitExceeded");
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::AllocationLimitExceeded { limit: 5 },
            ..
        }
    ));
}

#[test]
fn host_calls_and_errors_propagate_cleanly_through_render() {
    let mut hosts = HostRegistry::new();
    hosts.register("boom", |_| Err("host boom".to_owned()));
    let tpl = TemplateCompiler::new()
        .compile("---\nconst x = boom();\n---\n<p>{x}</p>")
        .expect("compile");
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
