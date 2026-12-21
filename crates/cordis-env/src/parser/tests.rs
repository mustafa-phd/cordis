use std::collections::BTreeMap;

use super::expand::MAX_EXPANDED_VALUE_BYTES;
use super::expand_env;

fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
    items
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn expand_env_linear_forward_chain_500_vars() {
    let mut entries = Vec::with_capacity(500);
    for i in 0..499 {
        entries.push((format!("V{i}"), format!("${{V{}}}", i + 1)));
    }
    entries.push(("V499".to_string(), "leaf-value".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 500);
    assert_eq!(expanded.get("V0").map(String::as_str), Some("leaf-value"));
    assert_eq!(expanded.get("V250").map(String::as_str), Some("leaf-value"));
    assert_eq!(expanded.get("V499").map(String::as_str), Some("leaf-value"));
}

#[test]
fn expand_env_fallback_diamond_22_levels() {
    // Non-empty leaf.
    let mut non_empty = Vec::with_capacity(23);
    for i in 0..22 {
        non_empty.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
    }
    non_empty.push(("V22".to_string(), "ok".to_string()));

    let expanded = expand_env(&non_empty, &BTreeMap::new());
    assert_eq!(expanded.get("V0").map(String::as_str), Some("ok"));

    // Empty leaf forces both branches of `:-` at every level (2^22 paths without memoization).
    let mut empty_leaf = Vec::with_capacity(24);
    empty_leaf.push(("ROOT".to_string(), "${V0:-resolved}".to_string()));
    for i in 0..22 {
        empty_leaf.push((format!("V{i}"), format!("${{V{}:-${{V{}}}}}", i + 1, i + 1)));
    }
    empty_leaf.push(("V22".to_string(), String::new()));

    let expanded = expand_env(&empty_leaf, &BTreeMap::new());
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("ROOT").map(String::as_str), Some("resolved"));
}

#[test]
fn expand_env_concatenation_bomb_is_capped_and_utf8_safe() {
    // 30-level doubling chain would produce 4 * 2^30 = 4 GiB without the cap.
    let mut entries = Vec::with_capacity(31);
    for i in 0..30 {
        entries.push((format!("V{i}"), format!("${{V{}}}${{V{}}}", i + 1, i + 1)));
    }
    entries.push(("V30".to_string(), "abcd".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    let v0 = expanded.get("V0").expect("V0 should exist");
    assert_eq!(v0.len(), MAX_EXPANDED_VALUE_BYTES);
    assert!(v0.starts_with("abcdabcd"));

    // Multi-byte UTF-8 seed (7 bytes: 4 + 2 + 1) ensures truncation stays on a char boundary.
    let mut utf8_entries = Vec::with_capacity(21);
    for i in 0..20 {
        utf8_entries.push((format!("U{i}"), format!("${{U{}}}${{U{}}}", i + 1, i + 1)));
    }
    utf8_entries.push(("U20".to_string(), "🦀éa".to_string()));

    let expanded_utf8 = expand_env(&utf8_entries, &BTreeMap::new());
    let u0 = expanded_utf8.get("U0").expect("U0 should exist");
    assert!(u0.len() <= MAX_EXPANDED_VALUE_BYTES);
    assert!(u0.len() >= MAX_EXPANDED_VALUE_BYTES - 3);
    assert!(u0.starts_with("🦀éa🦀éa"));
}

#[test]
fn expand_env_cyclic_references_and_cycle_tainting() {
    // Self-cycle.
    let self_cycle = expand_env(&pairs(&[("SELF", "s:${SELF}")]), &BTreeMap::new());
    assert_eq!(self_cycle.get("SELF").map(String::as_str), Some("s:"));

    // Direct 2-node cycle: B must not cache its cycle-tainted value "b:" from A's DFS.
    let two_cycle = expand_env(
        &pairs(&[("A", "a:${B}"), ("B", "b:${A}")]),
        &BTreeMap::new(),
    );
    assert_eq!(two_cycle.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(two_cycle.get("B").map(String::as_str), Some("b:a:b:"));

    // Tail leading into a cycle.
    let tail_cycle = expand_env(
        &pairs(&[("X", "x:${A}"), ("A", "a:${B}"), ("B", "b:${A}")]),
        &BTreeMap::new(),
    );
    assert_eq!(tail_cycle.get("X").map(String::as_str), Some("x:a:b:"));
    assert_eq!(tail_cycle.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(tail_cycle.get("B").map(String::as_str), Some("b:a:b:"));

    // Entry point referencing both nodes of a cycle in one expression.
    let multi_entry = expand_env(
        &pairs(&[("C", "${A}|${B}"), ("A", "a:${B}"), ("B", "b:${A}")]),
        &BTreeMap::new(),
    );
    assert_eq!(multi_entry.get("C").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(multi_entry.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(multi_entry.get("B").map(String::as_str), Some("b:a:b:"));
}

#[test]
fn expand_env_escaped_dollar_and_utf8_literals() {
    let entries = pairs(&[
        ("FOO", "bar"),
        ("ESC_VAR", r"\$FOO"),
        ("ESC_BRACED", r"\${FOO}"),
        ("MIXED", r"pre_\$FOO_${FOO}_$FOO-post"),
        ("ESC_IN_FALLBACK", r"${UNSET:-\$literal}"),
        ("LITERAL_DOLLAR", "cost=$1 end=$ unclosed=${FOO"),
        ("UTF8", "héllo_${FOO}_🦀_$FOO"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("ESC_VAR").map(String::as_str), Some("$FOO"));
    assert_eq!(
        expanded.get("ESC_BRACED").map(String::as_str),
        Some("${FOO}")
    );
    assert_eq!(
        expanded.get("MIXED").map(String::as_str),
        Some("pre_$FOO_bar_bar-post")
    );
    assert_eq!(
        expanded.get("ESC_IN_FALLBACK").map(String::as_str),
        Some("$literal")
    );
    assert_eq!(
        expanded.get("LITERAL_DOLLAR").map(String::as_str),
        Some("cost=$1 end=$ unclosed=${FOO")
    );
    assert_eq!(
        expanded.get("UTF8").map(String::as_str),
        Some("héllo_bar_🦀_bar")
    );
}

#[test]
fn expand_env_braced_operators_all_four() {
    let entries = pairs(&[
        ("SET", "val"),
        ("EMPTY", ""),
        // `:-` default when unset or empty
        ("COLON_DASH_SET", "${SET:-def}"),
        ("COLON_DASH_EMPTY", "${EMPTY:-def}"),
        ("COLON_DASH_UNSET", "${UNSET:-def}"),
        // `-` default only when unset
        ("DASH_SET", "${SET-def}"),
        ("DASH_EMPTY", "${EMPTY-def}"),
        ("DASH_UNSET", "${UNSET-def}"),
        // `:+` alternate when set and non-empty
        ("COLON_PLUS_SET", "${SET:+alt}"),
        ("COLON_PLUS_EMPTY", "${EMPTY:+alt}"),
        ("COLON_PLUS_UNSET", "${UNSET:+alt}"),
        // `+` alternate when set (even if empty)
        ("PLUS_SET", "${SET+alt}"),
        ("PLUS_EMPTY", "${EMPTY+alt}"),
        ("PLUS_UNSET", "${UNSET+alt}"),
        // Nested fallback
        ("NESTED", "${UNSET:-${EMPTY:-nested_default}}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("COLON_DASH_SET").map(String::as_str),
        Some("val")
    );
    assert_eq!(
        expanded.get("COLON_DASH_EMPTY").map(String::as_str),
        Some("def")
    );
    assert_eq!(
        expanded.get("COLON_DASH_UNSET").map(String::as_str),
        Some("def")
    );
    assert_eq!(expanded.get("DASH_SET").map(String::as_str), Some("val"));
    assert_eq!(expanded.get("DASH_EMPTY").map(String::as_str), Some(""));
    assert_eq!(expanded.get("DASH_UNSET").map(String::as_str), Some("def"));
    assert_eq!(
        expanded.get("COLON_PLUS_SET").map(String::as_str),
        Some("alt")
    );
    assert_eq!(
        expanded.get("COLON_PLUS_EMPTY").map(String::as_str),
        Some("")
    );
    assert_eq!(
        expanded.get("COLON_PLUS_UNSET").map(String::as_str),
        Some("")
    );
    assert_eq!(expanded.get("PLUS_SET").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("PLUS_EMPTY").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("PLUS_UNSET").map(String::as_str), Some(""));
    assert_eq!(
        expanded.get("NESTED").map(String::as_str),
        Some("nested_default")
    );
}

#[test]
fn expand_env_process_env_precedence_empty_and_non_empty() {
    let mut process_env = BTreeMap::new();
    process_env.insert("P_NONEMPTY".to_string(), "from_proc".to_string());
    process_env.insert("P_EMPTY".to_string(), String::new());
    process_env.insert("ONLY_PROC_EMPTY".to_string(), String::new());

    let entries = pairs(&[
        ("REF_NONEMPTY_BEFORE", "${P_NONEMPTY}"),
        ("REF_EMPTY_BEFORE", "${P_EMPTY:-fallback}"),
        ("P_NONEMPTY", "from_file"),
        ("P_EMPTY", "from_file"),
        ("REF_NONEMPTY_AFTER", "${P_NONEMPTY}"),
        ("REF_EMPTY_AFTER", "${P_EMPTY:-fallback}"),
        ("PROC_EMPTY_COLON_DASH", "${ONLY_PROC_EMPTY:-def}"),
        ("PROC_EMPTY_DASH", "${ONLY_PROC_EMPTY-def}"),
        ("PROC_EMPTY_COLON_PLUS", "${ONLY_PROC_EMPTY:+alt}"),
        ("PROC_EMPTY_PLUS", "${ONLY_PROC_EMPTY+alt}"),
    ]);

    let expanded = expand_env(&entries, &process_env);
    assert_eq!(
        expanded.get("P_NONEMPTY").map(String::as_str),
        Some("from_proc")
    );
    assert_eq!(expanded.get("P_EMPTY").map(String::as_str), Some(""));
    assert_eq!(
        expanded.get("REF_NONEMPTY_BEFORE").map(String::as_str),
        Some("from_proc")
    );
    assert_eq!(
        expanded.get("REF_NONEMPTY_AFTER").map(String::as_str),
        Some("from_proc")
    );
    assert_eq!(
        expanded.get("REF_EMPTY_BEFORE").map(String::as_str),
        Some("fallback")
    );
    assert_eq!(
        expanded.get("REF_EMPTY_AFTER").map(String::as_str),
        Some("from_file")
    );
    assert_eq!(
        expanded.get("PROC_EMPTY_COLON_DASH").map(String::as_str),
        Some("def")
    );
    assert_eq!(
        expanded.get("PROC_EMPTY_DASH").map(String::as_str),
        Some("")
    );
    assert_eq!(
        expanded.get("PROC_EMPTY_COLON_PLUS").map(String::as_str),
        Some("")
    );
    assert_eq!(
        expanded.get("PROC_EMPTY_PLUS").map(String::as_str),
        Some("alt")
    );
}
