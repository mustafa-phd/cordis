#![forbid(unsafe_code)]

use std::time::Instant;

use cordis_fs::glob::*;

#[test]
fn glob_pattern_dot_matches_literal_dot_only() {
    let dot = GlobPattern::compile(".");
    assert!(dot.matches("."));
    assert!(!dot.matches("a"));
    assert!(!dot.matches("any/nested/path.txt"));
}

#[test]
fn glob_matcher_supports_picomatch_dot_true_patterns_and_braces() {
    let m = GlobMatcher::new(&[
        "**/.*".to_owned(),
        "sub/**".to_owned(),
        "*.html".to_owned(),
        "private/*".to_owned(),
        "blocked-root.txt".to_owned(),
        "{a,b}.txt".to_owned(),
        "/leading/{x,{y,z}}.md".to_owned(),
    ]);

    assert!(m.is_match(".secret"));
    assert!(m.is_match("nested/.env"));
    assert!(m.is_match("/nested/.env"));
    assert!(m.is_match("sub/index.html"));
    assert!(m.is_match("sub/deep/file.txt"));
    assert!(m.is_match("hello.html"));
    assert!(!m.is_match("dir/hello.html"));
    assert!(m.is_match("private/hidden.txt"));
    assert!(!m.is_match("private/nested/hidden.txt"));
    assert!(m.is_match("blocked-root.txt"));
    assert!(m.is_match("a.txt"));
    assert!(m.is_match("b.txt"));
    assert!(m.is_match("leading/x.md"));
    assert!(m.is_match("leading/y.md"));
    assert!(m.is_match("leading/z.md"));
    assert!(!m.is_match("public.txt"));
    assert!(!m.is_match(""));
    assert!(!m.is_match("/"));
    assert!(!GlobMatcher::default().is_match("a.txt"));
}

#[test]
fn glob_matcher_handles_deep_paths_over_stack_threshold() {
    let deep_segments: Vec<String> = (0..40).map(|i| format!("seg{i}")).collect();
    let deep_path = deep_segments.join("/");
    let matcher = GlobMatcher::new(&["**/*39".to_owned()]);
    assert!(matcher.is_match(&deep_path));

    let exact_deep = GlobMatcher::new(std::slice::from_ref(&deep_path));
    assert!(exact_deep.is_match(&deep_path));
    assert!(!exact_deep.is_match(&format!("{deep_path}/extra")));

    let mid_wildcard = GlobMatcher::new(&["seg0/**/seg20/**/seg39".to_owned()]);
    assert!(mid_wildcard.is_match(&deep_path));
}

#[test]
fn glob_matcher_handles_utf8_and_dotfiles() {
    let utf8_glob = GlobMatcher::new(&["文档/**/报告-?.txt".to_owned()]);
    assert!(utf8_glob.is_match("文档/2026/报告-甲.txt"));
    assert!(!utf8_glob.is_match("文档/2026/报告-甲乙.txt"));

    let bracket_utf8 = GlobMatcher::new(&["caf[éè]/file.txt".to_owned()]);
    assert!(bracket_utf8.is_match("café/file.txt"));
    assert!(bracket_utf8.is_match("cafè/file.txt"));
    assert!(!bracket_utf8.is_match("cafe/file.txt"));

    // Matches picomatch `{ dot: true }` semantics.
    let dot_glob = GlobMatcher::new(&["**/*.env".to_owned()]);
    assert!(dot_glob.is_match(".hidden/app.env"));
    assert!(dot_glob.is_match(".env"));
}

#[test]
fn adversarial_wildcard_and_globstar_patterns_are_fast() {
    let char_pat = GlobPattern::compile("*a*a*a*a*a*a*b");
    let long_a = "a".repeat(32);
    let long_ab = format!("{}b", "a".repeat(31));

    let t0 = Instant::now();
    assert!(!char_pat.matches(&long_a));
    let char_elapsed = t0.elapsed();
    assert!(char_pat.matches(&long_ab));

    let seg_pat = GlobPattern::compile("**/a/**/a/**/a/**/a/**/b");
    let deep_a = vec!["a"; 24].join("/");
    let deep_ab = format!("{deep_a}/b");

    let t1 = Instant::now();
    assert!(!seg_pat.matches(&deep_a));
    let seg_elapsed = t1.elapsed();
    assert!(seg_pat.matches(&deep_ab));

    #[cfg(not(debug_assertions))]
    {
        assert!(
            char_elapsed.as_micros() < 1_000,
            "expected *a*a*a*a*a*a*b on 32-char input < 1ms, took {char_elapsed:?}"
        );
        assert!(
            seg_elapsed.as_micros() < 1_000,
            "expected **/a/**/a/**/a/**/a/**/b at depth 24 < 1ms, took {seg_elapsed:?}"
        );
    }
    #[cfg(debug_assertions)]
    {
        let _ = (char_elapsed, seg_elapsed);
    }
}

#[test]
fn adversarial_repeated_brace_groups_compile_linearly_and_match_fast() {
    let pat25 = "{a,b}".repeat(25);
    let t0 = Instant::now();
    let matcher25 = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
    let compile_elapsed = t0.elapsed();

    let all_a = "a".repeat(25);
    let all_b = "b".repeat(25);
    let mixed = format!("{}a", "ab".repeat(12));
    let wrong_char = format!("{}c", "a".repeat(24));

    let t1 = Instant::now();
    assert!(matcher25.is_match(&all_a));
    assert!(matcher25.is_match(&all_b));
    assert!(matcher25.is_match(&mixed));
    assert!(!matcher25.is_match(&wrong_char));
    assert!(!matcher25.is_match(&"a".repeat(24)));
    assert!(!matcher25.is_match(&"a".repeat(26)));
    let match_elapsed = t1.elapsed();

    // Also verify `k = 18` via `GlobMatcher::new` (previously expanded 262,144 branches).
    let pat18 = "{a,b}".repeat(18);
    let matcher18 = GlobMatcher::new(&[pat18]);
    assert!(matcher18.is_match(&"a".repeat(18)));
    assert!(matcher18.is_match(&"b".repeat(18)));
    assert!(!matcher18.is_match(&"c".repeat(18)));

    // Empty-alternative brace chains must not overflow epsilon-closure stack.
    let empty_chain = format!("{}x", "{,}".repeat(25));
    let empty_matcher = GlobMatcher::try_new(&[empty_chain]).unwrap();
    assert!(empty_matcher.is_match("x"));
    assert!(!empty_matcher.is_match("y"));

    #[cfg(not(debug_assertions))]
    {
        assert!(
            compile_elapsed.as_micros() < 1_000,
            "expected 25-group brace compile < 1ms, took {compile_elapsed:?}"
        );
        assert!(
            match_elapsed.as_micros() < 1_000,
            "expected 25-group brace match < 1ms, took {match_elapsed:?}"
        );
    }
    #[cfg(debug_assertions)]
    {
        let _ = (compile_elapsed, match_elapsed);
    }
}

#[test]
fn glob_matcher_enforces_depth_and_expansion_limits() {
    // Nesting depth > 16 returns NestedBraceTooDeep.
    let deep = format!("{}a{}", "{".repeat(17), "}".repeat(17));
    assert!(matches!(
        GlobMatcher::try_new(std::slice::from_ref(&deep)),
        Err(GlobError::NestedBraceTooDeep { .. })
    ));
    // GlobMatcher::new skips over-limit patterns safely while preserving valid ones.
    let safe = GlobMatcher::new(&[deep, "*.rs".to_owned()]);
    assert!(safe.is_match("lib.rs"));
    assert!(!safe.is_match("a"));

    // Automaton state budget > 4096 returns PatternTooComplex.
    let many_patterns: Vec<String> = (0..100)
        .map(|i| format!("prefix_{i}_{}*suffix", "x".repeat(50)))
        .collect();
    assert!(matches!(
        GlobMatcher::try_new(&many_patterns),
        Err(GlobError::PatternTooComplex { .. })
    ));
}

#[test]
fn glob_matcher_literal_fast_path_and_brace_edge_cases() {
    let lit_only = GlobMatcher::try_new(&[
        "exact/path.txt".to_owned(),
        "/leading/literal.md".to_owned(),
        r"escaped\*star.txt".to_owned(),
        r"\{literal,brace\}.txt".to_owned(),
    ])
    .unwrap();
    assert!(lit_only.is_match("exact/path.txt"));
    assert!(lit_only.is_match("leading/literal.md"));
    assert!(lit_only.is_match("escaped*star.txt"));
    assert!(!lit_only.is_match("escapedXXstar.txt"));
    assert!(lit_only.is_match("{literal,brace}.txt"));
    assert!(!lit_only.is_match("literal.txt"));

    // Malformed unclosed braces are treated as literals (while closed inner braces still work).
    let unclosed = GlobMatcher::try_new(&[
        "foo{bar".to_owned(),
        "foo{a,b".to_owned(),
        "outer{a,{b,c}".to_owned(),
    ])
    .unwrap();
    assert!(unclosed.is_match("foo{bar"));
    assert!(unclosed.is_match("foo{a,b"));
    assert!(unclosed.is_match("outer{a,b"));
    assert!(unclosed.is_match("outer{a,c"));
    assert!(!unclosed.is_match("outer{a,d"));

    // Empty alternatives, leading slash inside braces, globstar + braces, and bracket edge cases.
    let edges = GlobMatcher::try_new(&[
        "{a,}.txt".to_owned(),
        "{/x,/y}.md".to_owned(),
        "{src,lib}/**/*.ts".to_owned(),
        "[!a-z].bin".to_owned(),
        "[^0-9].bin".to_owned(),
        "[]a].bin".to_owned(),
        "[a-].bin".to_owned(),
        "[unclosed".to_owned(),
        r"dangling\".to_owned(),
    ])
    .unwrap();
    assert!(edges.is_match("a.txt"));
    assert!(edges.is_match(".txt"));
    assert!(edges.is_match("x.md"));
    assert!(edges.is_match("y.md"));
    assert!(edges.is_match("src/index.ts"));
    assert!(edges.is_match("src/a/b/index.ts"));
    assert!(edges.is_match("lib/deep/mod.ts"));
    assert!(!edges.is_match("dist/index.ts"));
    assert!(edges.is_match("Z.bin"));
    assert!(edges.is_match("].bin"));
    assert!(edges.is_match("-.bin"));
    assert!(edges.is_match("[unclosed"));
    assert!(!edges.is_match("dangling"));
}

#[test]
fn glob_bracket_classes_ascii_unicode_ranges_and_negation() {
    let ascii_range = GlobPattern::compile("file_[a-f0-3].txt");
    assert!(ascii_range.matches("file_a.txt"));
    assert!(ascii_range.matches("file_f.txt"));
    assert!(ascii_range.matches("file_0.txt"));
    assert!(ascii_range.matches("file_3.txt"));
    assert!(!ascii_range.matches("file_g.txt"));
    assert!(!ascii_range.matches("file_4.txt"));

    // Reversed range [z-a] still matches a..=z.
    let reversed = GlobPattern::compile("[z-a].log");
    assert!(reversed.matches("m.log"));
    assert!(!reversed.matches("M.log"));

    // Negated bracket must never match '/'.
    let negated = GlobPattern::compile("dir/[!a-z]/file");
    assert!(negated.matches("dir/9/file"));
    assert!(negated.matches("dir/Ω/file"));
    assert!(!negated.matches("dir/m/file"));
    assert!(!negated.matches("dir///file"));

    // Unicode ranges + overlapping/adjacent ranges + negation.
    let unicode = GlobPattern::compile("doc_[α-δγ-ζ].md");
    assert!(unicode.matches("doc_α.md"));
    assert!(unicode.matches("doc_δ.md"));
    assert!(unicode.matches("doc_ζ.md"));
    assert!(!unicode.matches("doc_η.md"));
    assert!(!unicode.matches("doc_a.md"));

    let neg_unicode = GlobPattern::compile("doc_[^α-ω].md");
    assert!(neg_unicode.matches("doc_A.md"));
    assert!(neg_unicode.matches("doc_甲.md"));
    assert!(!neg_unicode.matches("doc_β.md"));
    assert!(!neg_unicode.matches("doc_/.md"));

    // Mixed ASCII + Unicode range crossing 127..128 boundary.
    let mixed = GlobPattern::compile("[~-é].txt");
    assert!(mixed.matches("~.txt"));
    assert!(mixed.matches("é.txt"));
    assert!(!mixed.matches("a.txt"));
}

#[test]
fn glob_matcher_prefix_bucketing_and_reusable_scratch_accuracy() {
    // 150 distinct static first-segment buckets + literals + wildcard fallback.
    let mut patterns: Vec<String> = (0..150).map(|i| format!("pkg_{i:03}/**/*.rs")).collect();
    patterns.push("pkg_042/src/[a-z]*.ts".to_owned());
    patterns.push("exact/file.toml".to_owned());
    patterns.push("*.lock".to_owned());

    let matcher = GlobMatcher::try_new(&patterns).expect("compile bucketed matcher");

    // Verify prefix bucket hits and misses across many calls (reusing thread-local scratch).
    for i in 0..150 {
        assert!(matcher.is_match(&format!("pkg_{i:03}/src/lib.rs")));
        assert!(matcher.is_match(&format!("/pkg_{i:03}/a/b/c.rs")));
        assert!(!matcher.is_match(&format!("pkg_{i:03}/src/lib.py")));
    }
    assert!(matcher.is_match("pkg_042/src/app.ts"));
    assert!(!matcher.is_match("pkg_042/src/123.ts"));
    assert!(!matcher.is_match("pkg_043/src/app.ts"));
    assert!(matcher.is_match("exact/file.toml"));
    assert!(matcher.is_match("Cargo.lock"));
    assert!(!matcher.is_match("unmatched_dir/src/lib.rs"));

    // Trailing /** matches the prefix directory itself as well as descendants.
    let subtree = GlobMatcher::try_new(&["workspace/**".to_owned()]).unwrap();
    assert!(subtree.is_match("workspace"));
    assert!(subtree.is_match("workspace/a"));
    assert!(subtree.is_match("workspace/a/b/c"));
    assert!(!subtree.is_match("workspace2/a"));
}
