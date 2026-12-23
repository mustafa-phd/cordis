use std::collections::BTreeMap;

use cordis_cli::env::parser::{MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, expand_env};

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

    let tail_start = 499 - (MAX_EXPANSION_DEPTH - 1);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("V250").map(String::as_str), Some(""));
    assert_eq!(
        expanded
            .get(&format!("V{}", tail_start - 1))
            .map(String::as_str),
        Some("")
    );
    assert_eq!(
        expanded.get(&format!("V{tail_start}")).map(String::as_str),
        Some("leaf-value")
    );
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

#[test]
fn expand_env_unmatched_open_brace_burst() {
    let burst = "${A".repeat(8_000);
    let burst_with_tail = format!("{}${{A}}", "${A".repeat(4_000));
    let entries = pairs(&[
        ("A", "x"),
        ("BURST", &burst),
        ("BURST_TAIL", &burst_with_tail),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("BURST").map(String::as_str),
        Some(burst.as_str())
    );
    assert_eq!(
        expanded.get("BURST_TAIL").map(String::as_str),
        Some(format!("{}x", "${A".repeat(4_000)).as_str())
    );
}

#[test]
fn expand_env_mixed_unmatched_outer_and_matched_inner_braces() {
    let entries = pairs(&[
        ("SET", "top"),
        ("B", "ok"),
        ("C", "yes"),
        ("UNMATCHED_OUTER", "${A${B}"),
        ("SANDWICH", "${A${B}${C"),
        ("UNMATCHED_DEFAULT_HEADER", "${A:-${B}${C}"),
        ("UNTAKEN_FALLBACK_THEN_NEXT", "${SET:-${B}}${C}"),
        ("NESTED_UNTAKEN_THEN_NEXT", "${SET:-${U1:-${U2:-deep}}}${C}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("UNMATCHED_OUTER").map(String::as_str),
        Some("${Aok")
    );
    assert_eq!(
        expanded.get("SANDWICH").map(String::as_str),
        Some("${Aok${C")
    );
    assert_eq!(
        expanded.get("UNMATCHED_DEFAULT_HEADER").map(String::as_str),
        Some("${A:-okyes")
    );
    assert_eq!(
        expanded
            .get("UNTAKEN_FALLBACK_THEN_NEXT")
            .map(String::as_str),
        Some("topyes")
    );
    assert_eq!(
        expanded.get("NESTED_UNTAKEN_THEN_NEXT").map(String::as_str),
        Some("topyes")
    );
}

#[test]
fn expand_env_escaped_braces_and_backslashes() {
    let entries = pairs(&[
        ("FOO", "bar"),
        ("DOUBLE_BS_BRACE", r"\\${FOO}"),
        ("TRIPLE_BS_BRACE", r"\\\${FOO}"),
        ("ESCAPED_CLOSE_MATCHED", r"${UNSET:-a\}}"),
        ("ESCAPED_CLOSE_UNMATCHED", r"${UNSET:-a\}"),
        ("ESCAPED_BS_BEFORE_CLOSE", r"${UNSET:-\\}"),
        ("ESCAPED_DOLLAR_IN_FALLBACK", r"${UNSET:-\${FOO}}"),
        ("DOUBLE_BS_IN_FALLBACK", r"${UNSET:-\\${FOO}}"),
        ("ESCAPED_THEN_MATCHED", r"\${A}${FOO}"),
        ("DOUBLE_BS_THEN_MATCHED", r"\\${A}${FOO}"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("DOUBLE_BS_BRACE").map(String::as_str),
        Some(r"\${FOO}")
    );
    assert_eq!(
        expanded.get("TRIPLE_BS_BRACE").map(String::as_str),
        Some(r"\\${FOO}")
    );
    assert_eq!(
        expanded.get("ESCAPED_CLOSE_MATCHED").map(String::as_str),
        Some(r"a\}")
    );
    assert_eq!(
        expanded.get("ESCAPED_CLOSE_UNMATCHED").map(String::as_str),
        Some(r"${UNSET:-a\}")
    );
    assert_eq!(
        expanded.get("ESCAPED_BS_BEFORE_CLOSE").map(String::as_str),
        Some(r"\\")
    );
    assert_eq!(
        expanded
            .get("ESCAPED_DOLLAR_IN_FALLBACK")
            .map(String::as_str),
        Some("${FOO}")
    );
    assert_eq!(
        expanded.get("DOUBLE_BS_IN_FALLBACK").map(String::as_str),
        Some(r"\${FOO}")
    );
    assert_eq!(
        expanded.get("ESCAPED_THEN_MATCHED").map(String::as_str),
        Some("${A}bar")
    );
    assert_eq!(
        expanded.get("DOUBLE_BS_THEN_MATCHED").map(String::as_str),
        Some(r"\${A}bar")
    );
}

#[test]
fn expand_env_deeply_nested_fallbacks() {
    const DEPTH: usize = 1_000;

    let nested = build_nested_fallbacks("U", DEPTH, "leaf");
    let untaken_with_tail = format!("${{SET:-{nested}}}${{TAIL}}");
    let entries = pairs(&[
        ("SET", "short_circuit"),
        ("TAIL", "_done"),
        ("DEEP", &nested),
        ("UNTAKEN_DEEP", &untaken_with_tail),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("DEEP").map(String::as_str), Some(""));
    assert_eq!(
        expanded.get("UNTAKEN_DEEP").map(String::as_str),
        Some("short_circuit_done")
    );
}

#[test]
fn expand_env_linear_time_large_unmatched_and_nested_inputs() {
    // Runs on the default thread stack now that recursion is bounded by MAX_EXPANSION_DEPTH.
    let unmatched = "${A".repeat(16_000);
    let nested = build_nested_fallbacks("N", 3_200, "resolved");

    let entries = pairs(&[("UNMATCHED", &unmatched), ("NESTED", &nested)]);
    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("UNMATCHED").map(String::as_str),
        Some(unmatched.as_str())
    );
    assert_eq!(expanded.get("NESTED").map(String::as_str), Some(""));
}

fn build_nested_fallbacks(prefix: &str, depth: usize, leaf: &str) -> String {
    let mut nested = String::with_capacity(depth * (prefix.len() + 6) + leaf.len());
    for i in 0..depth {
        nested.push_str(&format!("${{{prefix}{i}:-"));
    }
    nested.push_str(leaf);
    for _ in 0..depth {
        nested.push('}');
    }
    nested
}

#[test]
fn expand_env_nested_fallbacks_at_and_above_max_depth() {
    assert_eq!(cordis_cli::env::MAX_EXPANSION_DEPTH, 64);
    assert_eq!(cordis_cli::env::parser::MAX_EXPANSION_DEPTH, 64);

    let within_limit = build_nested_fallbacks("W", MAX_EXPANSION_DEPTH - 1, "leaf");
    let at_limit = build_nested_fallbacks("A", MAX_EXPANSION_DEPTH, "leaf");
    let above_limit = build_nested_fallbacks("B", MAX_EXPANSION_DEPTH + 10, "leaf");
    // References TAIL_VAR at depth == MAX_EXPANSION_DEPTH so TAIL_VAR hits the cutoff
    // during DEEP_REF_TAIL expansion, verifying memoization is not poisoned for TAIL_VAR.
    let deep_ref_tail = build_nested_fallbacks("T", MAX_EXPANSION_DEPTH - 1, "${TAIL_VAR}");

    let entries = pairs(&[
        ("WITHIN", &within_limit),
        ("AT_LIMIT", &at_limit),
        ("ABOVE_LIMIT", &above_limit),
        ("DEEP_REF_TAIL", &deep_ref_tail),
        ("TAIL_VAR", "tail_ok"),
    ]);

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.get("WITHIN").map(String::as_str), Some("leaf"));
    assert_eq!(expanded.get("AT_LIMIT").map(String::as_str), Some(""));
    assert_eq!(expanded.get("ABOVE_LIMIT").map(String::as_str), Some(""));
    assert_eq!(expanded.get("DEEP_REF_TAIL").map(String::as_str), Some(""));
    assert_eq!(
        expanded.get("TAIL_VAR").map(String::as_str),
        Some("tail_ok")
    );
}

#[test]
fn expand_env_acyclic_var_chain_at_and_above_max_depth() {
    let total = MAX_EXPANSION_DEPTH + 11;
    let mut entries = Vec::with_capacity(total);
    for i in 0..total - 1 {
        entries.push((format!("V{i}"), format!("$V{}", i + 1)));
    }
    entries.push((format!("V{}", total - 1), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), total);

    // V{tail_start} is MAX_EXPANSION_DEPTH - 1 hops from the leaf (reaches leaf at depth 63).
    let tail_start = (total - 1) - (MAX_EXPANSION_DEPTH - 1);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(
        expanded
            .get(&format!("V{}", tail_start - 1))
            .map(String::as_str),
        Some("")
    );
    assert_eq!(
        expanded.get(&format!("V{tail_start}")).map(String::as_str),
        Some("leaf")
    );
    assert_eq!(
        expanded.get(&format!("V{}", total - 1)).map(String::as_str),
        Some("leaf")
    );
}

#[test]
fn expand_env_acyclic_diamond_65_levels_bounded() {
    let mut entries = Vec::with_capacity(65);
    for i in 0..64 {
        entries.push((format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1)));
    }
    entries.push(("V64".to_string(), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 65);
    // V0 reaches V64 at depth 64 == MAX_EXPANSION_DEPTH, so V0 is depth-capped to empty.
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    // V1 reaches V64 at depth 63 < MAX_EXPANSION_DEPTH, doubling "leaf" up to the byte cap.
    let v1 = expanded.get("V1").expect("V1 should exist");
    assert_eq!(v1.len(), MAX_EXPANDED_VALUE_BYTES);
    assert!(v1.starts_with("leafleaf"));
    assert_eq!(expanded.get("V64").map(String::as_str), Some("leaf"));
}

#[test]
fn expand_env_cyclic_diamond_36_levels_bounded() {
    let mut entries = Vec::with_capacity(36);
    for i in 0..35 {
        entries.push((format!("V{i}"), format!("$V{}$V{}", i + 1, i + 1)));
    }
    entries.push(("V35".to_string(), "$V0".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), 36);
    assert_eq!(expanded.get("V0").map(String::as_str), Some(""));
    assert_eq!(expanded.get("V35").map(String::as_str), Some(""));
}

#[test]
fn expand_env_multi_cycle_branching_graph_bounded_and_sound() {
    // 24-node multi-cycle branching graph with overlapping forward and back edges.
    const N: usize = 24;
    let mut entries = Vec::with_capacity(N);
    for i in 0..N {
        let next1 = (i + 1) % N;
        let next2 = (i + 2) % N;
        let back = i / 2;
        entries.push((format!("C{i}"), format!("$C{next1}$C{next2}$C{back}")));
    }

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(expanded.len(), N);
    for i in 0..N {
        let val = expanded
            .get(&format!("C{i}"))
            .expect("cycle node should exist");
        assert!(val.len() <= MAX_EXPANDED_VALUE_BYTES);
    }

    // Indirect sibling cycle entry: ROOT references C -> A <-> B, then B directly.
    // A's cached result under C must be invalidated when C unwinds so B does not read stale A.
    let indirect = expand_env(
        &pairs(&[
            ("ROOT", "${C}|${B}"),
            ("C", "${A}"),
            ("A", "a:${B}"),
            ("B", "b:${A}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(indirect.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(indirect.get("C").map(String::as_str), Some("a:b:"));
    assert_eq!(indirect.get("A").map(String::as_str), Some("a:b:"));
    assert_eq!(indirect.get("B").map(String::as_str), Some("b:a:b:"));
}

#[test]
fn expand_env_preserves_trailing_suffix_after_deep_inline_fallback_and_refs() {
    let deep_fallback = format!(
        "{}_suffix",
        build_nested_fallbacks("U", MAX_EXPANSION_DEPTH, "leaf")
    );
    let deep_fallback_var_tail = format!(
        "{}${{TAIL}}",
        build_nested_fallbacks("W", MAX_EXPANSION_DEPTH + 5, "leaf")
    );

    let mut entries = Vec::with_capacity(MAX_EXPANSION_DEPTH + 6);
    entries.push(("TAIL".to_string(), "_tail".to_string()));
    entries.push(("DEEP_FALLBACK".to_string(), deep_fallback));
    entries.push(("DEEP_FALLBACK_TAIL".to_string(), deep_fallback_var_tail));
    entries.push(("BRACED_REF".to_string(), "${DEEP_0}_suffix".to_string()));
    entries.push(("UNBRACED_REF".to_string(), "$DEEP_0-suffix".to_string()));
    for i in 0..MAX_EXPANSION_DEPTH {
        entries.push((format!("DEEP_{i}"), format!("$DEEP_{}", i + 1)));
    }
    entries.push((format!("DEEP_{MAX_EXPANSION_DEPTH}"), "leaf".to_string()));

    let expanded = expand_env(&entries, &BTreeMap::new());
    assert_eq!(
        expanded.get("DEEP_FALLBACK").map(String::as_str),
        Some("_suffix")
    );
    assert_eq!(
        expanded.get("DEEP_FALLBACK_TAIL").map(String::as_str),
        Some("_tail")
    );
    assert_eq!(
        expanded.get("BRACED_REF").map(String::as_str),
        Some("_suffix")
    );
    assert_eq!(
        expanded.get("UNBRACED_REF").map(String::as_str),
        Some("-suffix")
    );
}

#[test]
fn expand_env_inline_fallback_drains_tainted_bucket() {
    // Inline fallback `:-` referencing cycle entry A must drain tainted_buckets[depth + 1]
    // before sibling B is expanded so B does not read stale (A, 2) or poison ctx.memo.
    let direct = expand_env(
        &pairs(&[
            ("ROOT", "${X:-${A}}|${B}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(direct.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(direct.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(direct.get("A").map(String::as_str), Some("a:b:a:"));

    // Nested inline fallbacks with the same cycle.
    let nested = expand_env(
        &pairs(&[
            ("ROOT", "${X:-${Y:-${A}}}|${Z:-${B}}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(nested.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(nested.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(nested.get("A").map(String::as_str), Some("a:b:a:"));

    // Alternate operators (`:+`, `+`, `-`) with the same cycle.
    let colon_plus = expand_env(
        &pairs(&[
            ("SET", "1"),
            ("ROOT", "${SET:+${A}}|${B}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(
        colon_plus.get("ROOT").map(String::as_str),
        Some("a:b:|b:a:")
    );
    assert_eq!(colon_plus.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(colon_plus.get("A").map(String::as_str), Some("a:b:a:"));

    let plus = expand_env(
        &pairs(&[
            ("EMPTY", ""),
            ("ROOT", "${EMPTY+${A}}|${B}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(plus.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(plus.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(plus.get("A").map(String::as_str), Some("a:b:a:"));

    let dash = expand_env(
        &pairs(&[
            ("ROOT", "${UNSET-${A}}|${B}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(dash.get("ROOT").map(String::as_str), Some("a:b:|b:a:"));
    assert_eq!(dash.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(dash.get("A").map(String::as_str), Some("a:b:a:"));

    // Byte-capped fallback exit must still drain tainted entries before returning.
    let big = "x".repeat(MAX_EXPANDED_VALUE_BYTES);
    let byte_capped = expand_env(
        &pairs(&[
            ("BIG", &big),
            ("ROOT", "${M:+ok}|${C}"),
            ("M", "${X:-${A}${BIG}}"),
            ("C", "${B}"),
            ("B", "b:${A}"),
            ("A", "a:${B}"),
        ]),
        &BTreeMap::new(),
    );
    assert_eq!(byte_capped.get("ROOT").map(String::as_str), Some("ok|b:a:"));
    assert_eq!(byte_capped.get("C").map(String::as_str), Some("b:a:"));
    assert_eq!(byte_capped.get("B").map(String::as_str), Some("b:a:"));
    assert_eq!(byte_capped.get("A").map(String::as_str), Some("a:b:a:"));
}
