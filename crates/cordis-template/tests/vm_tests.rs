use std::collections::HashMap;

use cordis_core::integrity::blake3_hash;

use cordis_template::error::{SourceSpan, TemplateError, VmErrorKind};
use cordis_template::value::TemplateValue;
use cordis_template::vm::*;

#[test]
fn compiler_fuses_load_local_and_field_into_load_local_field() {
    let mut slots = HashMap::new();
    slots.insert("props".to_owned(), 0u16);
    let chunk = compile_expression(
        "props.title",
        &slots,
        SourceSpan::default(),
        &VmLimits::default(),
    )
    .expect("compile props.title");
    assert!(
        chunk
            .ops
            .iter()
            .any(|op| matches!(op, Op::LoadLocalField { slot: 0, .. })),
        "expected fused Op::LoadLocalField, got {:?}",
        chunk.ops
    );
    assert!(
        !chunk
            .ops
            .iter()
            .any(|op| matches!(op, Op::LoadLocal(_) | Op::GetField(_))),
        "expected no unfused LoadLocal/GetField"
    );
}

#[test]
fn load_local_field_handles_map_list_string_null_and_type_mismatch() {
    let mut slots = HashMap::new();
    slots.insert("m".to_owned(), 0u16);
    slots.insert("list".to_owned(), 1u16);
    slots.insert("s".to_owned(), 2u16);
    slots.insert("n".to_owned(), 3u16);
    slots.insert("num".to_owned(), 4u16);

    let mut map = HashMap::new();
    map.insert("title".to_owned(), TemplateValue::from("Cordis"));
    let locals = vec![
        TemplateValue::Map(map),
        TemplateValue::List(vec![TemplateValue::Int(1), TemplateValue::Int(2)]),
        TemplateValue::from("héllo"),
        TemplateValue::Null,
        TemplateValue::Int(42),
    ];
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let mut stack = VmStack::with_capacity(8);

    let eval = |expr: &str, stack: &mut _| {
        let chunk =
            compile_expression(expr, &slots, SourceSpan::default(), &limits).expect("compile");
        eval_expression_with_stack(&chunk, &locals, &hosts, &limits, stack)
    };

    assert_eq!(
        eval("m.title", &mut stack).unwrap(),
        TemplateValue::from("Cordis")
    );
    assert_eq!(eval("m.missing", &mut stack).unwrap(), TemplateValue::Null);
    assert_eq!(
        eval("list.length", &mut stack).unwrap(),
        TemplateValue::Int(2)
    );
    assert_eq!(eval("s.length", &mut stack).unwrap(), TemplateValue::Int(6));
    assert_eq!(eval("n.anything", &mut stack).unwrap(), TemplateValue::Null);
    assert!(matches!(
        eval("num.bad", &mut stack),
        Err(TemplateError::Vm {
            kind: VmErrorKind::TypeMismatch(_),
            ..
        })
    ));
    // Stack remains clean and reusable after an error
    assert_eq!(
        eval("m.title", &mut stack).unwrap(),
        TemplateValue::from("Cordis")
    );
}

#[test]
fn borrowed_locals_reject_mutating_opcodes_with_invalid_bytecode() {
    let locals = vec![TemplateValue::List(vec![TemplateValue::Int(1)])];
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let mut stack = VmStack::with_capacity(8);

    for bad_op in [
        Op::StoreLocal(0),
        Op::IterInit {
            iter_slot: 0,
            idx_slot: 0,
        },
        Op::IterNext {
            iter_slot: 0,
            idx_slot: 0,
            item_slot: 0,
            jump_end: 1,
        },
    ] {
        let mut ops = Vec::new();
        let mut spans = Vec::new();
        if matches!(bad_op, Op::StoreLocal(_) | Op::IterInit { .. }) {
            ops.push(Op::LoadConst(0));
            spans.push(SourceSpan::default());
        }
        ops.push(bad_op);
        spans.push(SourceSpan::default());
        let chunk = BytecodeChunk {
            hash: blake3_hash(b"test"),
            ops,
            spans,
            constants: vec![TemplateValue::List(vec![TemplateValue::Int(1)])],
            local_count: 1,
            slot_map: HashMap::new(),
            imports: Vec::new(),
        };
        let err =
            eval_expression_with_stack(&chunk, &locals, &hosts, &limits, &mut stack).unwrap_err();
        assert!(
            matches!(
                err,
                TemplateError::Vm {
                    kind: VmErrorKind::InvalidBytecode(_),
                    ..
                }
            ),
            "expected InvalidBytecode, got {err:?}"
        );
    }
}

#[test]
fn strict_equality_and_right_associative_short_circuit_ternary() {
    let script = r#"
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
    "#;
    let limits = VmLimits::default();
    let chunk = compile_frontmatter(script, &limits).expect("compile");
    let bytes = chunk.to_postcard().expect("encode");
    let decoded = BytecodeChunk::from_postcard(&bytes).expect("decode");
    assert_eq!(decoded, chunk);

    let frame =
        execute_chunk(&decoded, Vec::new(), &HostRegistry::new(), &limits).expect("execute");
    let get = |name: &str| frame.get_slot(decoded.slot_map[name]).cloned();

    assert_eq!(get("eq_int"), Some(TemplateValue::Bool(true)));
    assert_eq!(get("eq_str_mismatch"), Some(TemplateValue::Bool(false)));
    assert_eq!(get("eq_bool_mismatch"), Some(TemplateValue::Bool(false)));
    assert_eq!(get("ne_str"), Some(TemplateValue::Bool(true)));
    assert_eq!(get("ne_same"), Some(TemplateValue::Bool(false)));
    assert_eq!(get("simple_t"), Some(TemplateValue::from("yes")));
    assert_eq!(get("simple_f"), Some(TemplateValue::from("no")));
    assert_eq!(get("right_assoc"), Some(TemplateValue::from("b")));
    assert_eq!(get("right_assoc_else"), Some(TemplateValue::from("c")));
    assert_eq!(get("nested_then"), Some(TemplateValue::from("y")));
    assert_eq!(get("short_circuit_then"), Some(TemplateValue::Int(42)));
    assert_eq!(get("short_circuit_else"), Some(TemplateValue::Int(99)));
    assert_eq!(get("prec"), Some(TemplateValue::from("ok")));

    // Deeply nested ternary respects VmLimits::max_depth
    let tight = VmLimits {
        max_depth: 4,
        ..VmLimits::default()
    };
    let deep_ternary = "const x = a ? 1 : b ? 2 : c ? 3 : d ? 4 : 5;";
    let err = compile_frontmatter_with_prebound(
        deep_ternary,
        &[
            "a".to_owned(),
            "b".to_owned(),
            "c".to_owned(),
            "d".to_owned(),
        ],
        &tight,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::DepthExceeded { limit: 4 },
            ..
        }
    ));
}

#[test]
fn branching_field_access_skips_peephole_fusion_while_direct_access_fuses() {
    let mut slots = HashMap::new();
    slots.insert("a".to_owned(), 0u16);
    slots.insert("b".to_owned(), 1u16);
    slots.insert("truthy".to_owned(), 2u16);
    slots.insert("falsy".to_owned(), 3u16);
    slots.insert("empty".to_owned(), 4u16);

    let mut map_a = HashMap::new();
    map_a.insert("foo".to_owned(), TemplateValue::from("from_a"));
    let mut map_b = HashMap::new();
    map_b.insert("foo".to_owned(), TemplateValue::from("from_b"));

    let locals = vec![
        TemplateValue::Map(map_a),
        TemplateValue::Map(map_b),
        TemplateValue::Bool(true),
        TemplateValue::Bool(false),
        TemplateValue::Null,
    ];
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let mut stack = VmStack::with_capacity(8);

    let eval_res = |expr: &str, stack: &mut _| {
        let chunk =
            compile_expression(expr, &slots, SourceSpan::default(), &limits).expect("compile");
        eval_expression_with_stack(&chunk, &locals, &hosts, &limits, stack)
    };
    let eval = |expr: &str, stack: &mut _| eval_res(expr, stack).expect("eval");

    // Ternary branches
    assert_eq!(
        eval("(true ? a : b).foo", &mut stack),
        TemplateValue::from("from_a")
    );
    assert_eq!(
        eval("(false ? a : b).foo", &mut stack),
        TemplateValue::from("from_b")
    );
    assert_eq!(
        eval("(truthy ? a : b).foo", &mut stack),
        TemplateValue::from("from_a")
    );
    assert_eq!(
        eval("(falsy ? a : b).foo", &mut stack),
        TemplateValue::from("from_b")
    );

    // Logical OR branches
    assert_eq!(
        eval("(a || b).foo", &mut stack),
        TemplateValue::from("from_a")
    );
    assert_eq!(
        eval("(falsy || b).foo", &mut stack),
        TemplateValue::from("from_b")
    );
    assert_eq!(
        eval("(empty || b).foo", &mut stack),
        TemplateValue::from("from_b")
    );

    // Logical AND branches
    assert_eq!(
        eval("(a && b).foo", &mut stack),
        TemplateValue::from("from_b")
    );
    assert_eq!(eval("(empty && b).foo", &mut stack), TemplateValue::Null);
    // Short-circuited `Bool(false)` still executes `GetField`, producing `TypeMismatch`.
    assert!(matches!(
        eval_res("(falsy && b).foo", &mut stack),
        Err(TemplateError::Vm {
            kind: VmErrorKind::TypeMismatch(_),
            ..
        })
    ));

    // Direct `a.foo` still compiles to fused `Op::LoadLocalField`
    let direct =
        compile_expression("a.foo", &slots, SourceSpan::default(), &limits).expect("compile a.foo");
    assert!(
        direct
            .ops
            .iter()
            .any(|op| matches!(op, Op::LoadLocalField { slot: 0, .. })),
        "expected direct `a.foo` to fuse into Op::LoadLocalField, got {:?}",
        direct.ops
    );
    assert!(
        !direct
            .ops
            .iter()
            .any(|op| matches!(op, Op::LoadLocal(_) | Op::GetField(_))),
        "expected no unfused LoadLocal/GetField for direct `a.foo`"
    );

    // Direct `a.foo` following a branch still fuses
    let after_branch = compile_frontmatter_with_prebound(
        "const x = (true ? a : b).foo; const y = a.foo;",
        &["a".to_owned(), "b".to_owned()],
        &limits,
    )
    .expect("compile frontmatter");
    assert!(
        after_branch
            .ops
            .iter()
            .any(|op| matches!(op, Op::LoadLocalField { slot: 0, .. })),
        "expected `a.foo` after branch to fuse into Op::LoadLocalField"
    );
    let frame = execute_chunk(&after_branch, locals[..2].to_vec(), &hosts, &limits)
        .expect("execute frontmatter");
    assert_eq!(
        frame.get_slot(after_branch.slot_map["x"]).cloned(),
        Some(TemplateValue::from("from_a"))
    );
    assert_eq!(
        frame.get_slot(after_branch.slot_map["y"]).cloned(),
        Some(TemplateValue::from("from_a"))
    );
}

#[test]
fn frontmatter_cache_key_is_collision_resistant_and_aligned_with_hash_frontmatter() {
    // Embedded NUL bytes in source cannot mimic prebound_locals boundaries
    let k1 = compute_frontmatter_cache_key("a\0b", &["c".to_owned()]);
    let k2 = compute_frontmatter_cache_key("a", &["b".to_owned(), "c".to_owned()]);
    assert_ne!(k1, k2);

    // Empty vs non-empty prebound_locals with NUL-crafted source cannot collide
    let k_empty = compute_frontmatter_cache_key("a\0b\0", &[]);
    let k_nonempty = compute_frontmatter_cache_key("a", &["b".to_owned()]);
    assert_ne!(k_empty, k_nonempty);

    // Embedded NUL inside a prebound local name cannot mimic two separate locals
    let k_single = compute_frontmatter_cache_key("const x = 1;", &["a\0b".to_owned()]);
    let k_pair = compute_frontmatter_cache_key("const x = 1;", &["a".to_owned(), "b".to_owned()]);
    assert_ne!(k_single, k_pair);

    // `BytecodeCache::get(&hash_frontmatter(src))` stays aligned with `get_or_compile`
    let cache = BytecodeCache::new();
    let limits = VmLimits::default();
    let src = "const x = 1;\r\nconst y = x + 2;";
    let compiled = cache.get_or_compile(src, &limits).expect("compile");
    let hash = hash_frontmatter("const x = 1;\nconst y = x + 2;");
    assert_eq!(compiled.hash, hash);
    let fetched = cache.get(&hash).expect("cache hit via hash_frontmatter");
    assert!(std::sync::Arc::ptr_eq(&compiled, &fetched));
}

#[test]
fn borrowed_stack_multi_hop_and_indexed_reads_do_not_charge_container_weight() {
    let mut slots = HashMap::new();
    slots.insert("root".to_owned(), 0u16);
    slots.insert("items".to_owned(), 1u16);
    slots.insert("idx".to_owned(), 2u16);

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

    let locals = vec![
        TemplateValue::Map(root),
        TemplateValue::List(items),
        TemplateValue::Int(500),
    ];
    let hosts = HostRegistry::new();
    let tight = VmLimits {
        max_allocations: 256,
        ..VmLimits::default()
    };

    // Multi-hop `{root.nested.leaf}` ignores all 3,200 sibling keys.
    let multihop = compile_expression("root.nested.leaf", &slots, SourceSpan::default(), &tight)
        .expect("compile multihop");
    let env = LocalEnv::Base(&locals);
    let mut borrowed_budget = VmBudget::new(tight);
    let borrowed =
        eval_expression_borrowed_with_budget(&multihop, &env, &hosts, &mut borrowed_budget)
            .expect("borrowed multihop");
    assert_eq!(borrowed.as_ref(), &TemplateValue::from("ok"));
    assert_eq!(
        borrowed_budget.allocations(),
        0,
        "borrowed multi-hop traversal must not charge any allocations"
    );

    let mut owned_budget = VmBudget::new(tight);
    let owned = eval_expression_with_budget(&multihop, &locals, &hosts, &mut owned_budget)
        .expect("owned multihop");
    assert_eq!(owned, TemplateValue::from("ok"));
    assert_eq!(
        owned_budget.allocations(),
        2,
        "owned return should only charge the leaf string weight"
    );

    // Indexed `items[idx]` borrows directly without walking the 1,000-element list.
    let indexed = compile_expression("items[idx]", &slots, SourceSpan::default(), &tight)
        .expect("compile indexed");
    let mut idx_borrowed_budget = VmBudget::new(tight);
    let idx_borrowed =
        eval_expression_borrowed_with_budget(&indexed, &env, &hosts, &mut idx_borrowed_budget)
            .expect("borrowed indexed");
    let expected = format!("item-0500-{}", "x".repeat(80));
    assert_eq!(
        idx_borrowed.as_ref(),
        &TemplateValue::from(expected.as_str())
    );
    assert_eq!(idx_borrowed_budget.allocations(), 0);

    let mut idx_owned_budget = VmBudget::new(tight);
    let idx_owned = eval_expression_with_budget(&indexed, &locals, &hosts, &mut idx_owned_budget)
        .expect("owned indexed");
    assert_eq!(idx_owned, TemplateValue::from(expected.as_str()));
    assert_eq!(idx_owned_budget.allocations(), expected.len());
}

#[test]
fn borrowed_stack_materialization_enforces_allocation_budget() {
    let mut slots = HashMap::new();
    slots.insert("big".to_owned(), 0u16);

    let big_list: Vec<TemplateValue> = (0..200)
        .map(|i| TemplateValue::String(format!("entry-{i:04}-payload")))
        .collect();
    let locals = vec![TemplateValue::List(big_list)];

    let mut hosts = HostRegistry::new();
    hosts.register("echo", |args| {
        Ok(args.first().cloned().unwrap_or(TemplateValue::Null))
    });

    let tight = VmLimits {
        max_allocations: 128,
        ..VmLimits::default()
    };

    for expr in ["big", "[big]", "{ a: big }", "echo(big)", "\"\" + big"] {
        let chunk = compile_expression(expr, &slots, SourceSpan::default(), &tight)
            .unwrap_or_else(|e| panic!("compile `{expr}` failed: {e:?}"));
        let err = eval_expression(&chunk, &locals, &hosts, &tight)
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
fn operand_stack_overflow_spills_cleanly_and_enforces_max_depth() {
    let hosts = HostRegistry::new();
    let limits = VmLimits::default();
    let expr = "[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]";
    let chunk = compile_expression(expr, &HashMap::new(), SourceSpan::default(), &limits)
        .expect("compile wide list");
    let val = eval_expression(&chunk, &[], &hosts, &limits).expect("eval wide list");
    let expected = TemplateValue::List((1..=16).map(TemplateValue::Int).collect());
    assert_eq!(val, expected);

    let tight_depth = VmLimits {
        max_depth: 10,
        ..VmLimits::default()
    };
    let err = eval_expression(&chunk, &[], &hosts, &tight_depth)
        .expect_err("expected DepthExceeded when stack exceeds max_depth");
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::DepthExceeded { limit: 10 },
            ..
        }
    ));
}

#[test]
fn block_scoping_allows_sibling_if_else_consts_and_does_not_leak_slot_map() {
    let script = r#"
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
    "#;
    let limits = VmLimits::default();
    let hosts = HostRegistry::new();
    let chunk = compile_frontmatter_with_prebound(script, &["flag".to_owned()], &limits)
        .expect("compile sibling if/else consts");

    // Block-local bindings must not leak into BytecodeChunk::slot_map
    assert!(chunk.slot_map.contains_key("flag"));
    assert!(chunk.slot_map.contains_key("chosen"));
    assert!(chunk.slot_map.contains_key("looped"));
    assert!(!chunk.slot_map.contains_key("label"));
    assert!(!chunk.slot_map.contains_key("tag"));
    assert!(!chunk.slot_map.contains_key("item"));

    for (flag, expected) in [(1, "branch-one"), (2, "branch-two"), (3, "branch-else")] {
        let frame = execute_chunk(&chunk, vec![TemplateValue::Int(flag)], &hosts, &limits)
            .expect("execute");
        assert_eq!(
            frame.get_slot(chunk.slot_map["chosen"]),
            Some(&TemplateValue::from(expected))
        );
        assert_eq!(
            frame.get_slot(chunk.slot_map["looped"]),
            Some(&TemplateValue::from("a!b!"))
        );
    }

    // Referencing a block-local variable after block exit fails with UndefinedVariable
    let leak_err = compile_frontmatter(
        "if true { const secret = 42; }\nconst leaked = secret;",
        &limits,
    )
    .unwrap_err();
    assert!(matches!(
        leak_err,
        TemplateError::Vm {
            kind: VmErrorKind::UndefinedVariable(ref name),
            ..
        } if name == "secret"
    ));
}

#[test]
fn block_scoping_shadowing_self_ref_init_and_multiple_redeclarations() {
    let script = r#"
        let x = 10;
        const c = 100;
        let seen_inner_let = 0;
        let seen_inner_const = 0;
        let seen_redecl = 0;

        if true {
            // Initializer reads outer `x` (10) before inserting inner binding
            let x = x + 1;
            seen_inner_let = x;
            // Inner `const` shadowing outer `const` and reading outer `c`
            const c = c + 5;
            seen_inner_const = c;
        }

        // Outer `x` remains mutable and unchanged; inner `const` did not freeze it
        if true {
            const x = x + 20;
            seen_redecl = x;
        }
        x = x + 1;

        // Multiple `let` redeclarations inside one block restore outer `x` on exit
        let outer_after_redecl = 0;
        if true {
            let x = 1000;
            let x = x + 1;
            let x = x + 1;
            outer_after_redecl = x;
        }
    "#;
    let limits = VmLimits::default();
    let hosts = HostRegistry::new();
    let chunk = compile_frontmatter(script, &limits).expect("compile shadowing");
    let frame = execute_chunk(&chunk, Vec::new(), &hosts, &limits).expect("execute shadowing");

    let get = |name: &str| frame.get_slot(chunk.slot_map[name]).cloned();
    assert_eq!(get("seen_inner_let"), Some(TemplateValue::Int(11)));
    assert_eq!(get("seen_inner_const"), Some(TemplateValue::Int(105)));
    assert_eq!(get("seen_redecl"), Some(TemplateValue::Int(30)));
    assert_eq!(get("outer_after_redecl"), Some(TemplateValue::Int(1002)));
    assert_eq!(get("x"), Some(TemplateValue::Int(11)));
    assert_eq!(get("c"), Some(TemplateValue::Int(100)));
}

#[test]
fn block_scoping_rejects_same_block_const_redeclaration() {
    let limits = VmLimits::default();

    for script in [
        "if true { const a = 1; const a = 2; }",
        "if true { const a = 1; let a = 2; }",
        "const a = 1; if true { const a = 2; const a = 3; }",
        "if true { let a = 1; const a = 2; let a = 3; }",
    ] {
        let err = compile_frontmatter(script, &limits)
            .expect_err(&format!("expected ConstReassignment for `{script}`"));
        assert!(
            matches!(
                err,
                TemplateError::Vm {
                    kind: VmErrorKind::ConstReassignment(ref name),
                    ..
                } if name == "a"
            ),
            "expected ConstReassignment(a) for `{script}`, got {err:?}"
        );
    }
}

#[test]
fn frontmatter_for_in_map_iterates_keys_in_deterministic_sorted_order() {
    let script = r#"
        let out = "";
        for k in data {
            out = out + k + "=" + data[k] + ";";
        }
    "#;
    let limits = VmLimits::default();
    let hosts = HostRegistry::new();
    let chunk = compile_frontmatter_with_prebound(script, &["data".to_owned()], &limits)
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
        "apple=2;banana=4;cherry=5;date=6;fig=7;grape=8;kiwi=9;lemon=10;mango=3;zebra=1;";

    // Run across freshly built HashMaps to ensure independence from HashMap iteration order
    for _ in 0..5 {
        let fresh_map: HashMap<String, TemplateValue> = map.clone().into_iter().collect();
        let frame = execute_chunk(&chunk, vec![TemplateValue::Map(fresh_map)], &hosts, &limits)
            .expect("execute map loop");
        assert_eq!(
            frame.get_slot(chunk.slot_map["out"]),
            Some(&TemplateValue::from(expected))
        );
    }

    // Allocation budget is still enforced during map iteration init
    let tight = VmLimits {
        max_allocations: 5,
        ..VmLimits::default()
    };
    let err = execute_chunk(&chunk, vec![TemplateValue::Map(map)], &hosts, &tight)
        .expect_err("expected AllocationLimitExceeded");
    assert!(matches!(
        err,
        TemplateError::Vm {
            kind: VmErrorKind::AllocationLimitExceeded { limit: 5 },
            ..
        }
    ));
}
