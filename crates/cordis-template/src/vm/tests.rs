use std::collections::HashMap;

use cordis_core::integrity::blake3_hash;

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

use super::*;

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

    let eval = |expr: &str, stack: &mut VmStack| {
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
