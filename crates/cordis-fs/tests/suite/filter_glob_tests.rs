use std::sync::Arc;
use std::time::Instant;

use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
use cordis_fs::glob::{GlobError, GlobMatcher, GlobPattern};

#[test]
fn posix_glob_semantics_and_utf8() {
  // Basic wildcards
  assert!(GlobPattern::compile("*.ts").matches("index.ts"));
  assert!(!GlobPattern::compile("*.ts").matches("index.js"));
  assert!(GlobPattern::compile("a?c").matches("abc"));
  assert!(!GlobPattern::compile("a?c").matches("ac"));
  assert!(GlobPattern::compile("***").matches(""));
  assert!(GlobPattern::compile(".").matches("."));
  assert!(!GlobPattern::compile(".").matches("any/nested/path.txt"));
  let dot_filter = create_filter(&WatchFilter::Patterns(vec![".".to_owned()])).unwrap();
  assert!(dot_filter("any/nested/path.txt", false));

  // Globstar zero, one, and many segments
  let gs = GlobPattern::compile("src/**/index.ts");
  assert!(gs.matches("src/index.ts"));
  assert!(gs.matches("src/a/index.ts"));
  assert!(gs.matches("src/a/b/c/index.ts"));
  assert!(!gs.matches("lib/a/index.ts"));

  // Consecutive and trailing globstars
  assert!(GlobPattern::compile("a/**/**/b").matches("a/b"));
  assert!(GlobPattern::compile("a/**/**/b").matches("a/x/y/b"));
  assert!(GlobPattern::compile("a/**").matches("a"));
  assert!(GlobPattern::compile("a/**").matches("a/b/c"));

  // Backslash escapes and dangling backslash
  assert!(GlobPattern::compile(r"a\*b").matches("a*b"));
  assert!(!GlobPattern::compile(r"a\*b").matches("axxxb"));
  assert!(GlobPattern::compile(r"*\?").matches("foo?"));
  assert!(!GlobPattern::compile(r"*\?").matches("foox"));
  assert!(GlobPattern::compile(r"a\\b").matches(r"a\b"));
  assert!(!GlobPattern::compile(r"a\").matches("a"));
  assert!(!GlobPattern::compile(r"*\").matches("a"));

  // Bracket ranges, negated brackets, literal ], trailing -, unclosed [
  assert!(GlobPattern::compile("[a-z].txt").matches("m.txt"));
  assert!(!GlobPattern::compile("[a-z].txt").matches("M.txt"));
  assert!(GlobPattern::compile("[!a-z].txt").matches("M.txt"));
  assert!(!GlobPattern::compile("[!a-z].txt").matches("m.txt"));
  assert!(GlobPattern::compile("[^0-9].txt").matches("x.txt"));
  assert!(!GlobPattern::compile("[^0-9].txt").matches("5.txt"));
  assert!(GlobPattern::compile("[]a].txt").matches("].txt"));
  assert!(GlobPattern::compile("[]a].txt").matches("a.txt"));
  assert!(GlobPattern::compile("[!]].txt").matches("a.txt"));
  assert!(!GlobPattern::compile("[!]].txt").matches("].txt"));
  assert!(GlobPattern::compile("[a-].txt").matches("-.txt"));
  assert!(GlobPattern::compile("[a-].txt").matches("a.txt"));
  assert!(GlobPattern::compile("[abc").matches("[abc"));
  assert!(!GlobPattern::compile("[abc").matches("a"));
  assert!(GlobPattern::compile("[").matches("["));
  assert!(GlobPattern::compile("[]").matches("[]"));

  // Multi-byte UTF-8
  assert!(GlobPattern::compile("café/?/*.rs").matches("café/🦀/main.rs"));
  assert!(GlobPattern::compile("[α-ω]*").matches("βeta"));
  assert!(!GlobPattern::compile("[!α-ω]*").matches("βeta"));
}

#[test]
fn trailing_negated_rules_exclude_descendants_in_single_pass() {
  let filter = WatchFilter::Patterns(vec!["**".to_owned(), "!node_modules".to_owned()]);
  let pred = create_filter(&filter).unwrap();
  assert!(!pred("node_modules", true));
  assert!(!pred("node_modules/pkg", true));
  assert!(!pred("node_modules/pkg/index.js", false));
  assert!(pred("src", true));
  assert!(pred("src/index.ts", false));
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
  let deep_a = ["a"; 24].join("/");
  let deep_ab = format!("{deep_a}/b");

  let t1 = Instant::now();
  assert!(!seg_pat.matches(&deep_a));
  let seg_elapsed = t1.elapsed();
  assert!(seg_pat.matches(&deep_ab));

  #[cfg(not(debug_assertions))]
  {
    assert!(char_elapsed.as_micros() < 1_000, "expected *a*a*a*a*a*a*b on 32-char input < 1ms, took {char_elapsed:?}");
    assert!(seg_elapsed.as_micros() < 1_000, "expected **/a/**/a/**/a/**/a/**/b at depth 24 < 1ms, took {seg_elapsed:?}");
  }
  #[cfg(debug_assertions)]
  {
    let _ = (char_elapsed, seg_elapsed);
  }
}

#[test]
fn fifty_one_rules_depth_20_is_fast() {
  let mut patterns = vec!["**".to_owned()];
  for i in 0..50 {
    patterns.push(format!("!ignored_{i:02}/**/*.tmp"));
  }
  let pred = create_filter(&WatchFilter::Patterns(patterns)).unwrap();
  let deep_path = (0..20).map(|i| format!("dir_{i:02}")).collect::<Vec<_>>().join("/") + "/index.ts";

  let t0 = Instant::now();
  assert!(pred(&deep_path, false));
  let elapsed = t0.elapsed();

  #[cfg(not(debug_assertions))]
  assert!(elapsed.as_micros() < 500, "expected 51 rules at depth 20 < 0.50ms, took {elapsed:?}");
  #[cfg(debug_assertions)]
  let _ = elapsed;
}

fn reference_contains(base: &str, path: &str) -> bool {
  base.is_empty() || path == base || (path.len() > base.len() && path.starts_with(base) && path.as_bytes()[base.len()] == b'/')
}

fn reference_matches_upward(pattern: Option<&GlobPattern>, path: &str) -> bool {
  let Some(pattern) = pattern else {
    return true;
  };
  let mut end = path.len();
  loop {
    if pattern.matches(&path[..end]) {
      return true;
    }
    match path[..end].rfind('/') {
      Some(pos) if pos > 0 => end = pos,
      _ => return false,
    }
  }
}

fn ref_normalize(raw: &str) -> Option<String> {
  if raw.starts_with('/') {
    return None;
  }
  let mut segs = Vec::new();
  for s in raw.split('/') {
    if s == ".." {
      segs.pop()?;
    } else if !s.is_empty() && s != "." {
      segs.push(s);
    }
  }
  Some(if segs.is_empty() { ".".to_owned() } else { segs.join("/") })
}

fn ref_base(pattern: &str) -> String {
  if pattern == "." {
    return String::new();
  }
  let mut out = Vec::new();
  for seg in pattern.split('/') {
    let mut un = String::new();
    let mut cs = seg.chars();
    let mut wild = false;
    while let Some(c) = cs.next() {
      if c == '\\' {
        if let Some(n) = cs.next() {
          un.push(n);
        } else {
          wild = true;
          break;
        }
      } else if matches!(c, '*' | '?' | '[') {
        wild = true;
        break;
      } else {
        un.push(c);
      }
    }
    if wild {
      break;
    }
    out.push(un);
  }
  out.join("/")
}

fn reference_create_filter(entries: &[String]) -> FsResult<FilterPredicate> {
  struct RefRule {
    negated: bool,
    pattern: Option<GlobPattern>,
    base: String,
  }
  let mut rules = Vec::with_capacity(entries.len());
  for entry in entries {
    let (negated, raw) = match entry.strip_prefix('!') {
      Some(rest) => (true, rest),
      None => (false, entry.as_str()),
    };
    let Some(pattern) = ref_normalize(raw) else {
      return Err(FsError::new(FsErrorCode::InvalidPath, None, format!("filter entry {entry:?} leads outside the watched directory")));
    };
    let base = ref_base(&pattern);
    let compiled = if pattern == "." { None } else { Some(GlobPattern::compile(&pattern)) };
    rules.push(RefRule { negated, pattern: compiled, base });
  }
  Ok(Arc::new(move |path: &str, is_directory: bool| {
    let mut matched_index: Option<usize> = None;
    for (idx, rule) in rules.iter().enumerate().rev() {
      if reference_matches_upward(rule.pattern.as_ref(), path) {
        matched_index = Some(idx);
        break;
      }
    }
    if let Some(idx) = matched_index
      && !rules[idx].negated
    {
      return true;
    }
    let after = matched_index.map(|i| i + 1).unwrap_or(0);
    is_directory && rules[after..].iter().any(|r| !r.negated && (reference_contains(&r.base, path) || reference_contains(path, &r.base)))
  }))
}

fn assert_parity(patterns: &[&str], paths: &[&str]) {
  let owned: Vec<String> = patterns.iter().map(|s| (*s).to_owned()).collect();
  let actual = create_filter(&WatchFilter::Patterns(owned.clone())).unwrap();
  let expected = reference_create_filter(&owned).unwrap();
  let compiled = CompiledWatchFilter::compile(&WatchFilter::Patterns(owned)).unwrap();
  for &path in paths {
    for is_dir in [false, true] {
      let exp = expected(path, is_dir);
      assert_eq!(actual(path, is_dir), exp, "create_filter mismatch for patterns={patterns:?}, path={path:?}, is_dir={is_dir}");
      assert_eq!(compiled.matches(path, is_dir), exp, "CompiledWatchFilter mismatch for patterns={patterns:?}, path={path:?}, is_dir={is_dir}");
    }
  }
}

#[test]
fn nested_negations_and_reinclusions_parity() {
  let patterns = &["**", "!dist", "dist/keep", "!dist/keep/tmp", "dist/keep/tmp/important.txt", "!dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt"];
  let paths = &[
    "", "src", "src/index.ts", "dist", "dist/app.js", "dist/other", "dist/other/file.js", "dist/keep", "dist/keep/a.js", "dist/keep/tmp", "dist/keep/tmp/junk.log", "dist/keep/tmp/sub",
    "dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt/nested",
  ];
  assert_parity(patterns, paths);

  let pred = create_filter(&WatchFilter::Patterns(patterns.iter().map(|s| (*s).to_owned()).collect())).unwrap();
  assert!(pred("dist", true));
  assert!(!pred("dist", false));
  assert!(!pred("dist/other", true));
  assert!(pred("dist/keep", true));
  assert!(pred("dist/keep/a.js", false));
  assert!(pred("dist/keep/tmp", true));
  assert!(!pred("dist/keep/tmp", false));
  assert!(!pred("dist/keep/tmp/sub", true));
  assert!(pred("dist/keep/tmp/important.txt", false));
}

#[test]
fn directory_descent_covers_ancestor_and_descendant_positive_rules() {
  // Ancestor positive wildcard (contains(&r.base, path))
  assert_parity(&["**", "!dist", "**/*.keep"], &["", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);
  assert_parity(&["**", "!dist", "dist/**/*.keep"], &["", "src", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);

  // Descendant positive rule (contains(path, &r.base)) with sibling pruning
  assert_parity(&["!a/b", "a/b/d/file.txt"], &["", "a", "a/b", "a/b/c", "a/b/c/file.txt", "a/b/d", "a/b/d/file.txt", "a/b/"]);

  // Positive rule before negation does not re-enable directory descent
  assert_parity(&["a/b/d/file.txt", "!a/b"], &["", "a", "a/b", "a/b/d", "a/b/d/file.txt"]);

  // Empty pattern list matches nothing
  assert_parity(&[], &["", "a", "a/b"]);
}

#[test]
fn escaped_literals_and_dangling_backslashes_parity() {
  let paths = &["", "a", "a*", "a*b", "axxxb", r"a\b", r"a\", "a/b", "a/b/c", "src", "src/a[bc", "src/a?b", "src/a*b/nested.txt", "src/a", "src/a/nested.txt", "foo", "foo?"];

  assert_parity(&[r"a\*b", r"src/a\[bc", r"src/a\?b", r"a\\b"], paths);
  assert_parity(&[r"a\", r"a\/b", r"*\", r"\", r"a\\\", r"src/a\"], paths);
  assert_parity(&[".", r"!a\*b", r"!src/a\", r"src/a/nested.txt"], paths);
  assert_parity(&["src/a[bc"], paths);

  // Verify dangling backslash never matches its unescaped literal
  let pred = create_filter(&WatchFilter::Patterns(vec![r"a\".to_owned()])).unwrap();
  assert!(!pred("a", false));
  assert!(!pred(r"a\", false));

  // Verify escaped literal matches exact unescaped path and descendants in O(1)
  let esc = create_filter(&WatchFilter::Patterns(vec![r"src/a\*b".to_owned()])).unwrap();
  assert!(esc("src/a*b", false));
  assert!(esc("src/a*b/child.rs", false));
  assert!(!esc("src/axxxb", false));
}

#[test]
fn empty_path_and_root_rules_parity() {
  let paths = &["", "a", "a/b", ".hidden", "/leading"];
  assert_parity(&["."], paths);
  assert_parity(&["!."], paths);
  assert_parity(&[".", "!src"], paths);
  assert_parity(&["*"], paths);
  assert_parity(&["**"], paths);
  assert_parity(&["*.ts"], paths);
  assert_parity(&["!.", "src/main.rs"], paths);
  assert_parity(&["src/main.rs"], paths);
  assert_parity(&["./src/../src/./main.rs"], paths);
}

#[test]
fn invalid_escaping_paths_return_invalid_path_error() {
  for bad in ["/etc/passwd", "../outside", "a/../../outside", "!/abs", "!.."] {
    let err = match create_filter(&WatchFilter::Patterns(vec![bad.to_owned()])) {
      Ok(_) => panic!("expected InvalidPath for {bad:?}"),
      Err(err) => err,
    };
    assert_eq!(err.code, FsErrorCode::InvalidPath);
    assert!(err.message.contains("leads outside the watched directory"), "unexpected message for {bad:?}: {}", err.message);
  }
}

#[test]
fn compiled_predicate_preserves_ancestor_pruning() {
  let compiled = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| !(is_dir && rel == "blocked")))).unwrap();
  assert!(compiled.matches("allowed/sub/file.txt", false));
  assert!(!compiled.matches("blocked", true));
  assert!(!compiled.matches("blocked/sub/file.txt", false));
}

#[test]
fn disjoint_base_scaling_is_independent_of_rule_count() {
  let build_filter = |n: usize| {
    let mut patterns = Vec::with_capacity(n + 1);
    patterns.push(".".to_owned());
    for i in 0..n {
      patterns.push(format!("!disjoint_{i:04}/**/*.tmp"));
    }
    create_filter(&WatchFilter::Patterns(patterns)).unwrap()
  };

  let small = build_filter(10);
  let large = build_filter(800);
  let active_file = "active/sub/dir/deep/file.ts";
  let active_dir = "active/sub/dir/deep";

  // Correctness checks on both disjoint and matching paths
  assert!(small(active_file, false));
  assert!(large(active_file, false));
  assert!(large(active_dir, true));
  assert!(!large("disjoint_0799/a/b/c.tmp", false));
  assert!(large("disjoint_0799/a/b/c.rs", false));

  // Directory descent with 800 negated disjoint bases and no trailing positive rules
  let mut dir_patterns = vec![".".to_owned(), "!excluded".to_owned()];
  for i in 0..800 {
    dir_patterns.push(format!("other_{i:04}/nested/file.txt"));
  }
  let dir_filter = create_filter(&WatchFilter::Patterns(dir_patterns)).unwrap();
  assert!(!dir_filter("excluded", true));
  assert!(!dir_filter("excluded/sub", true));
  assert!(dir_filter("other_0500", true));
  assert!(dir_filter("other_0500/nested", true));

  let iters = 10_000u32;
  let t_small = Instant::now();
  for _ in 0..iters {
    assert!(std::hint::black_box(small(active_file, false)));
  }
  let small_elapsed = t_small.elapsed();

  let t_large = Instant::now();
  for _ in 0..iters {
    assert!(std::hint::black_box(large(active_file, false)));
  }
  let large_elapsed = t_large.elapsed();

  let t_dir = Instant::now();
  for _ in 0..iters {
    assert!(!std::hint::black_box(dir_filter("excluded", true)));
  }
  let dir_elapsed = t_dir.elapsed();

  #[cfg(not(debug_assertions))]
  {
    // With O(D) trie lookup, 800 disjoint rules should stay well within 5x of 10 rules
    // (previously ~4900x slower at 200 rules).
    let max_allowed_ns = small_elapsed.as_nanos().max(100_000) * 5;
    assert!(large_elapsed.as_nanos() <= max_allowed_ns, "800 disjoint rules regressed vs 10 rules: small={small_elapsed:?}, large={large_elapsed:?}");
    assert!(dir_elapsed.as_millis() < 50, "800-rule directory descent took too long for {iters} calls: {dir_elapsed:?}");
  }
  #[cfg(debug_assertions)]
  let _ = (small_elapsed, large_elapsed, dir_elapsed);
}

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
    assert!(compile_elapsed.as_micros() < 1_000, "expected 25-group brace compile < 1ms, took {compile_elapsed:?}");
    assert!(match_elapsed.as_micros() < 1_000, "expected 25-group brace match < 1ms, took {match_elapsed:?}");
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
  assert!(matches!(GlobMatcher::try_new(std::slice::from_ref(&deep)), Err(GlobError::NestedBraceTooDeep { .. })));
  // GlobMatcher::new skips over-limit patterns safely while preserving valid ones.
  let safe = GlobMatcher::new(&[deep, "*.rs".to_owned()]);
  assert!(safe.is_match("lib.rs"));
  assert!(!safe.is_match("a"));

  // Automaton state budget > 4096 returns PatternTooComplex.
  let many_patterns: Vec<String> = (0..100).map(|i| format!("prefix_{i}_{}*suffix", "x".repeat(50))).collect();
  assert!(matches!(GlobMatcher::try_new(&many_patterns), Err(GlobError::PatternTooComplex { .. })));
}

#[test]
fn glob_matcher_literal_fast_path_and_brace_edge_cases() {
  let lit_only = GlobMatcher::try_new(&["exact/path.txt".to_owned(), "/leading/literal.md".to_owned(), r"escaped\*star.txt".to_owned(), r"\{literal,brace\}.txt".to_owned()]).unwrap();
  assert!(lit_only.is_match("exact/path.txt"));
  assert!(lit_only.is_match("leading/literal.md"));
  assert!(lit_only.is_match("escaped*star.txt"));
  assert!(!lit_only.is_match("escapedXXstar.txt"));
  assert!(lit_only.is_match("{literal,brace}.txt"));
  assert!(!lit_only.is_match("literal.txt"));

  // Malformed unclosed braces are treated as literals (while closed inner braces still work).
  let unclosed = GlobMatcher::try_new(&["foo{bar".to_owned(), "foo{a,b".to_owned(), "outer{a,{b,c}".to_owned()]).unwrap();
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

#[test]
fn glob_pattern_and_matcher_utf8_long_paths_and_indexed_buckets() {
  // Multi-byte UTF-8 with ?, *, **, and character classes.
  let utf8_pat = GlobPattern::compile("café/?*/[а-я]*.rs");
  assert!(utf8_pat.matches("café/日本語/файл.rs"));
  assert!(!utf8_pat.matches("café//файл.rs"));
  assert!(!utf8_pat.matches("café/日本語/file.rs"));

  // >512-byte path exercises heap BitSet fallback cleanly.
  let long_seg = "a".repeat(300);
  let long_path = format!("dir/{long_seg}/{long_seg}/leaf.ts");
  assert!(long_path.len() > 512);
  let long_pat = GlobPattern::compile("dir/**/leaf.ts");
  assert!(long_pat.matches(&long_path));
  assert!(!long_pat.matches(&format!("dir/{long_seg}/{long_seg}/leaf.rs")));

  // Indexed GlobMatcher across literal, brace-prefix segment bucket, extension bucket, byte bucket, and fallback.
  let matcher = GlobMatcher::try_new(&["exact/path.txt".to_owned(), "{src,lib}/**/*.{ts,rs}".to_owned(), "**/*.wasm".to_owned(), "z[0-9]*.log".to_owned(), "?/fallback/*.md".to_owned()]).unwrap();

  assert!(matcher.is_match("exact/path.txt"));
  assert!(matcher.is_match("src/deep/mod.rs"));
  assert!(matcher.is_match("lib/index.ts"));
  assert!(!matcher.is_match("bin/index.ts"));
  assert!(matcher.is_match("a/b/c/module.wasm"));
  assert!(matcher.is_match("z42_run.log"));
  assert!(!matcher.is_match("a42_run.log"));
  assert!(matcher.is_match("x/fallback/readme.md"));
  assert!(!matcher.is_match("xy/fallback/readme.md"));
}

#[test]
fn glob_matcher_static_prefix_max_depth_and_can_match_under() {
  // static_prefix_dirs
  assert_eq!(GlobMatcher::try_new(&["target_dir/sub_0/*.rs".into()]).unwrap().static_prefix_dirs(), vec!["target_dir", "sub_0"]);
  assert_eq!(GlobMatcher::try_new(&["crates/*".into()]).unwrap().static_prefix_dirs(), vec!["crates"]);
  assert_eq!(GlobMatcher::try_new(&["crates/**".into()]).unwrap().static_prefix_dirs(), vec!["crates"]);
  assert_eq!(GlobMatcher::try_new(&["crates/a/*.rs".into(), "crates/b/*.rs".into()]).unwrap().static_prefix_dirs(), vec!["crates"]);
  assert!(GlobMatcher::try_new(&["crates/a/*.rs".into(), "packages/b/*.rs".into()]).unwrap().static_prefix_dirs().is_empty());
  assert_eq!(GlobMatcher::try_new(&["src/a/b.rs".into()]).unwrap().static_prefix_dirs(), vec!["src", "a"]);
  assert!(GlobMatcher::try_new(&["README.md".into()]).unwrap().static_prefix_dirs().is_empty());
  assert_eq!(GlobMatcher::try_new(&["{a/b/x,a/b/y}.rs".into()]).unwrap().static_prefix_dirs(), vec!["a", "b"]);
  assert!(GlobMatcher::try_new(&["**/*.rs".into()]).unwrap().static_prefix_dirs().is_empty());
  assert!(GlobMatcher::default().static_prefix_dirs().is_empty());

  // max_depth
  assert_eq!(GlobMatcher::default().max_depth(), Some(0));
  assert_eq!(GlobMatcher::try_new(&["*.rs".into()]).unwrap().max_depth(), Some(1));
  assert_eq!(GlobMatcher::try_new(&["crates/*".into()]).unwrap().max_depth(), Some(2));
  assert_eq!(GlobMatcher::try_new(&["target_dir/sub_0/*.rs".into()]).unwrap().max_depth(), Some(3));
  assert_eq!(GlobMatcher::try_new(&["{a,b/c}/*.rs".into()]).unwrap().max_depth(), Some(3));
  assert_eq!(GlobMatcher::try_new(&["a/b/c.rs".into()]).unwrap().max_depth(), Some(3));
  assert_eq!(GlobMatcher::try_new(&["**/*.rs".into()]).unwrap().max_depth(), None);
  assert_eq!(GlobMatcher::try_new(&["crates/**".into()]).unwrap().max_depth(), None);
  assert_eq!(GlobMatcher::try_new(&["**".into()]).unwrap().max_depth(), None);
  assert_eq!(GlobMatcher::try_new(&["*.rs".into(), "**/*.ts".into()]).unwrap().max_depth(), None);

  // can_match_under
  let lit = GlobMatcher::try_new(&["a/b/c.rs".into()]).unwrap();
  assert!(lit.can_match_under(""));
  assert!(lit.can_match_under("a"));
  assert!(lit.can_match_under("a/b"));
  assert!(!lit.can_match_under("a/b/c.rs"));
  assert!(!lit.can_match_under("x"));

  let single = GlobMatcher::try_new(&["*.rs".into()]).unwrap();
  assert!(!single.can_match_under("src"));

  let crates = GlobMatcher::try_new(&["crates/*".into()]).unwrap();
  assert!(crates.can_match_under("crates"));
  assert!(!crates.can_match_under("crates/cordis-fs"));
  assert!(!crates.can_match_under("packages"));

  let nested = GlobMatcher::try_new(&["a/*/b/*.rs".into()]).unwrap();
  assert!(nested.can_match_under("a"));
  assert!(nested.can_match_under("a/x"));
  assert!(nested.can_match_under("a/x/b"));
  assert!(!nested.can_match_under("a/x/c"));
  assert!(!nested.can_match_under("a/x/b/d"));

  let brace = GlobMatcher::try_new(&["{src,lib}/**/*.rs".into()]).unwrap();
  assert!(brace.can_match_under("src"));
  assert!(brace.can_match_under("lib/sub"));
  assert!(!brace.can_match_under("target"));

  let subtree = GlobMatcher::try_new(&["src/**".into()]).unwrap();
  assert!(subtree.can_match_under("src"));
  assert!(subtree.can_match_under("src/deep"));
  assert!(!subtree.can_match_under("src2"));

  let any_rs = GlobMatcher::try_new(&["**/*.rs".into()]).unwrap();
  assert!(any_rs.can_match_under("any/deep/dir"));

  let dangling = GlobMatcher::try_new(&[r"a/b\".into()]).unwrap();
  assert!(!dangling.can_match_under("a"));
}

#[test]
fn glob_single_segment_wildcards_and_globstar_edge_cases() {
  // Single-segment '*' must never cross '/'
  let star_root = GlobPattern::compile("*.rs");
  assert!(star_root.matches("lib.rs"));
  assert!(star_root.matches(".rs"));
  assert!(!star_root.matches("src/lib.rs"));
  assert!(!star_root.matches("a/b/lib.rs"));

  let star_mid = GlobPattern::compile("src/*/mod.rs");
  assert!(star_mid.matches("src/a/mod.rs"));
  assert!(star_mid.matches("src//mod.rs"));
  assert!(!star_mid.matches("src/mod.rs"));
  assert!(!star_mid.matches("src/a/b/mod.rs"));

  // Non-standalone '**' and '***' remain single-segment wildcards
  let inline_stars = GlobPattern::compile("a**b");
  assert!(inline_stars.matches("ab"));
  assert!(inline_stars.matches("axxxb"));
  assert!(!inline_stars.matches("a/b"));
  assert!(!inline_stars.matches("a/x/b"));

  let triple_star = GlobPattern::compile("***");
  assert!(triple_star.matches(""));
  assert!(triple_star.matches("segment"));
  assert!(!triple_star.matches("a/b"));

  // '?' matches exactly one Unicode scalar value and never crosses '/'
  let q_pat = GlobPattern::compile("a?c");
  assert!(q_pat.matches("abc"));
  assert!(q_pat.matches("aéc"));
  assert!(q_pat.matches("a🦀c"));
  assert!(!q_pat.matches("a/c"));
  assert!(!q_pat.matches("ac"));
  assert!(!q_pat.matches("abbc"));
  assert!(!GlobPattern::compile("a??c").matches("a🦀c"));

  // Zero-segment, single-segment, and multi-segment '**'
  let lead_gs = GlobPattern::compile("**/foo?.rs");
  assert!(lead_gs.matches("foo1.rs"));
  assert!(lead_gs.matches("a/foo2.rs"));
  assert!(lead_gs.matches("a/b/c/foo🦀.rs"));
  assert!(!lead_gs.matches("a/foo.rs"));
  assert!(!lead_gs.matches("barfoo1.rs"));

  let mid_gs = GlobPattern::compile("src/**/test_*.rs");
  assert!(mid_gs.matches("src/test_a.rs"));
  assert!(mid_gs.matches("src/x/test_a.rs"));
  assert!(mid_gs.matches("src/x/y/z/test_a.rs"));
  assert!(!mid_gs.matches("src/x/test_a/b.rs"));
  assert!(!mid_gs.matches("src2/test_a.rs"));

  let trail_gs = GlobPattern::compile("crates/**");
  assert!(trail_gs.matches("crates"));
  assert!(trail_gs.matches("crates/cordis-fs"));
  assert!(trail_gs.matches("crates/cordis-fs/src/lib.rs"));
  assert!(!trail_gs.matches("crates2/cordis-fs"));

  let multi_gs = GlobPattern::compile("a/**/b/**/c?.txt");
  assert!(multi_gs.matches("a/b/c1.txt"));
  assert!(multi_gs.matches("a/x/y/b/z/c2.txt"));
  assert!(!multi_gs.matches("a/x/b/c12.txt"));
  assert!(!multi_gs.matches("a/x/c1.txt"));

  // GlobMatcher parity for single-segment '*', '?', and '**'
  let gm = GlobMatcher::try_new(&["pkg/*/file_?.rs".into(), "docs/**/index.md".into(), "dist/**".into()]).unwrap();
  assert!(gm.is_match("pkg/fs/file_a.rs"));
  assert!(gm.is_match("pkg/fs/file_🦀.rs"));
  assert!(!gm.is_match("pkg/a/b/file_a.rs"));
  assert!(!gm.is_match("pkg/fs/file_ab.rs"));
  assert!(gm.is_match("docs/index.md"));
  assert!(gm.is_match("docs/a/b/index.md"));
  assert!(gm.is_match("dist"));
  assert!(gm.is_match("dist/a/b/c.js"));
  assert!(!gm.is_match("dist2/a.js"));
  assert!(gm.can_match_under("pkg"));
  assert!(gm.can_match_under("pkg/fs"));
  assert!(!gm.can_match_under("pkg/fs/sub"));
  assert!(gm.can_match_under("docs/deep/nested"));
  assert!(gm.can_match_under("dist/sub"));
  assert!(!gm.can_match_under("other"));
}
