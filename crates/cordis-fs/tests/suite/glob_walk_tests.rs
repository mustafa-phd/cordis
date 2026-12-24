use std::sync::Arc;
use std::time::{Duration, Instant};

use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::filter::{CompiledWatchFilter, FilterPredicate, WatchFilter, create_filter};
use cordis_fs::glob::{GlobError, GlobMatcher, GlobPattern};

fn median_duration(samples: usize, mut f: impl FnMut()) -> Duration {
  f();
  let mut times = Vec::with_capacity(samples);
  for _ in 0..samples {
    let start = Instant::now();
    f();
    times.push(start.elapsed());
  }
  times.sort_unstable();
  times[samples / 2]
}

fn sv(xs: &[&str]) -> Vec<String> {
  xs.iter().map(|s| (*s).to_owned()).collect()
}

fn check_pat(pat: &str, yes: &[&str], no: &[&str]) {
  let g = GlobPattern::compile(pat);
  for s in yes {
    assert!(g.matches(s), "expected {pat:?} to match {s:?}");
  }
  for s in no {
    assert!(!g.matches(s), "expected {pat:?} NOT to match {s:?}");
  }
}

fn check_matcher(pats: &[&str], yes: &[&str], no: &[&str]) {
  let m = GlobMatcher::try_new(&sv(pats)).unwrap();
  for s in yes {
    assert!(m.is_match(s), "expected {pats:?} to match {s:?}");
  }
  for s in no {
    assert!(!m.is_match(s), "expected {pats:?} NOT to match {s:?}");
  }
}

#[test]
fn posix_glob_semantics_utf8_brackets_and_edge_cases() {
  for (pat, yes, no) in [
    ("*.ts", &["index.ts"][..], &["index.js"][..]),
    ("*.rs", &["lib.rs", ".rs"], &["src/lib.rs", "a/b/lib.rs"]),
    ("src/*/mod.rs", &["src/a/mod.rs", "src//mod.rs"], &["src/mod.rs", "src/a/b/mod.rs"]),
    ("a**b", &["ab", "axxxb"], &["a/b", "a/x/b"]),
    ("***", &["", "segment"], &["a/b"]),
    (".", &["."], &["a", "any/nested/path.txt"]),
    ("a?c", &["abc", "aéc", "a🦀c"], &["a/c", "ac", "abbc"]),
    ("a??c", &[], &["a🦀c"]),
    ("src/**/index.ts", &["src/index.ts", "src/a/index.ts", "src/a/b/c/index.ts"], &["lib/a/index.ts"]),
    ("a/**/**/b", &["a/b", "a/x/y/b"], &[]),
    ("a/**", &["a", "a/b/c"], &[]),
    ("**/foo?.rs", &["foo1.rs", "a/foo2.rs", "a/b/c/foo🦀.rs"], &["a/foo.rs", "barfoo1.rs"]),
    ("src/**/test_*.rs", &["src/test_a.rs", "src/x/test_a.rs", "src/x/y/z/test_a.rs"], &["src/x/test_a/b.rs", "src2/test_a.rs"]),
    ("crates/**", &["crates", "crates/cordis-fs", "crates/cordis-fs/src/lib.rs"], &["crates2/cordis-fs"]),
    ("a/**/b/**/c?.txt", &["a/b/c1.txt", "a/x/y/b/z/c2.txt"], &["a/x/b/c12.txt", "a/x/c1.txt"]),
    (r"a\*b", &["a*b"], &["axxxb"]),
    (r"*\?", &["foo?"], &["foox"]),
    (r"a\\b", &[r"a\b"], &[]),
    (r"a\", &[], &["a"]),
    (r"*\", &[], &["a"]),
    ("[a-z].txt", &["m.txt"], &["M.txt"]),
    ("[!a-z].txt", &["M.txt"], &["m.txt"]),
    ("[^0-9].txt", &["x.txt"], &["5.txt"]),
    ("[]a].txt", &["].txt", "a.txt"], &[]),
    ("[!]].txt", &["a.txt"], &["].txt"]),
    ("[a-].txt", &["-.txt", "a.txt"], &[]),
    ("[abc", &["[abc"], &["a"]),
    ("[", &["["], &[]),
    ("[]", &["[]"], &[]),
    ("café/?/*.rs", &["café/🦀/main.rs"], &[]),
    ("[α-ω]*", &["βeta"], &[]),
    ("[!α-ω]*", &[], &["βeta"]),
    ("file_[a-f0-3].txt", &["file_a.txt", "file_f.txt", "file_0.txt", "file_3.txt"], &["file_g.txt", "file_4.txt"]),
    ("[z-a].log", &["m.log"], &["M.log"]),
    ("dir/[!a-z]/file", &["dir/9/file", "dir/Ω/file"], &["dir/m/file", "dir///file"]),
    ("doc_[α-δγ-ζ].md", &["doc_α.md", "doc_δ.md", "doc_ζ.md"], &["doc_η.md", "doc_a.md"]),
    ("doc_[^α-ω].md", &["doc_A.md", "doc_甲.md"], &["doc_β.md", "doc_/.md"]),
    ("[~-é].txt", &["~.txt", "é.txt"], &["a.txt"]),
    ("café/?*/[а-я]*.rs", &["café/日本語/файл.rs"], &["café//файл.rs", "café/日本語/file.rs"]),
  ] {
    check_pat(pat, yes, no);
  }
  assert!(create_filter(&WatchFilter::Patterns(sv(&["."]))).unwrap()("any/nested/path.txt", false));

  let long_seg = "a".repeat(300);
  let long_path = format!("dir/{long_seg}/{long_seg}/leaf.ts");
  assert!(long_path.len() > 512);
  check_pat("dir/**/leaf.ts", &[&long_path], &[&format!("dir/{long_seg}/{long_seg}/leaf.rs")]);
}

#[test]
fn trailing_negated_rules_and_compiled_predicate() {
  let pred = create_filter(&WatchFilter::Patterns(sv(&["**", "!node_modules"]))).unwrap();
  for (p, d, exp) in [("node_modules", true, false), ("node_modules/pkg", true, false), ("node_modules/pkg/index.js", false, false), ("src", true, true), ("src/index.ts", false, true)] {
    assert_eq!(pred(p, d), exp, "{p}");
  }
  let compiled = CompiledWatchFilter::compile(&WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| !(is_dir && rel == "blocked")))).unwrap();
  assert!(compiled.matches("allowed/sub/file.txt", false));
  assert!(!compiled.matches("blocked", true));
  assert!(!compiled.matches("blocked/sub/file.txt", false));
}

#[test]
fn adversarial_wildcard_globstar_and_filter_performance() {
  let char_pat = GlobPattern::compile("*a*a*a*a*a*a*b");
  let (long_a, long_ab) = ("a".repeat(32), format!("{}b", "a".repeat(31)));
  let char_elapsed = median_duration(9, || {
    assert!(!std::hint::black_box(char_pat.matches(&long_a)));
  });
  assert!(char_pat.matches(&long_ab));

  let seg_pat = GlobPattern::compile("**/a/**/a/**/a/**/a/**/b");
  let deep_a = ["a"; 24].join("/");
  let seg_elapsed = median_duration(9, || {
    assert!(!std::hint::black_box(seg_pat.matches(&deep_a)));
  });
  assert!(seg_pat.matches(&format!("{deep_a}/b")));

  let mut patterns = vec!["**".to_owned()];
  patterns.extend((0..50).map(|i| format!("!ignored_{i:02}/**/*.tmp")));
  let pred = create_filter(&WatchFilter::Patterns(patterns)).unwrap();
  let deep_path = (0..20).map(|i| format!("dir_{i:02}")).collect::<Vec<_>>().join("/") + "/index.ts";
  let filter_elapsed = median_duration(9, || {
    assert!(std::hint::black_box(pred(&deep_path, false)));
  });

  #[cfg(not(debug_assertions))]
  {
    assert!(char_elapsed < Duration::from_millis(5), "char median={char_elapsed:?}");
    assert!(seg_elapsed < Duration::from_millis(5), "seg median={seg_elapsed:?}");
    assert!(filter_elapsed < Duration::from_millis(5), "filter median={filter_elapsed:?}");
  }
  #[cfg(debug_assertions)]
  let _ = (char_elapsed, seg_elapsed, filter_elapsed);
}

fn ref_contains(base: &str, path: &str) -> bool {
  base.is_empty() || path == base || (path.len() > base.len() && path.starts_with(base) && path.as_bytes()[base.len()] == b'/')
}

fn ref_matches_upward(pat: Option<&GlobPattern>, path: &str) -> bool {
  let Some(pat) = pat else { return true };
  let mut end = path.len();
  loop {
    if pat.matches(&path[..end]) {
      return true;
    }
    match path[..end].rfind('/') {
      Some(pos) if pos > 0 => end = pos,
      _ => return false,
    }
  }
}

fn ref_create_filter(entries: &[String]) -> FsResult<FilterPredicate> {
  let mut rules = Vec::with_capacity(entries.len());
  for entry in entries {
    let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
    if raw.starts_with('/') {
      return Err(FsError::new(FsErrorCode::InvalidPath, None, format!("filter entry {entry:?} leads outside the watched directory")));
    }
    let mut segs = Vec::new();
    for s in raw.split('/') {
      if s == ".." {
        if segs.pop().is_none() {
          return Err(FsError::new(FsErrorCode::InvalidPath, None, format!("filter entry {entry:?} leads outside the watched directory")));
        }
      } else if !s.is_empty() && s != "." {
        segs.push(s);
      }
    }
    let pat = if segs.is_empty() { ".".to_owned() } else { segs.join("/") };
    let base = if pat == "." {
      String::new()
    } else {
      let mut out = Vec::new();
      for seg in pat.split('/') {
        let (mut un, mut cs, mut wild) = (String::new(), seg.chars(), false);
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
    };
    let compiled = (pat != ".").then(|| GlobPattern::compile(&pat));
    rules.push((neg, compiled, base));
  }
  Ok(Arc::new(move |path: &str, is_dir: bool| {
    let matched = rules.iter().enumerate().rev().find(|(_, r)| ref_matches_upward(r.1.as_ref(), path)).map(|(i, _)| i);
    if matched.is_some_and(|i| !rules[i].0) {
      return true;
    }
    is_dir && rules[matched.map_or(0, |i| i + 1)..].iter().any(|r| !r.0 && (ref_contains(&r.2, path) || ref_contains(path, &r.2)))
  }))
}

fn assert_parity(patterns: &[&str], paths: &[&str]) {
  let owned = sv(patterns);
  let actual = create_filter(&WatchFilter::Patterns(owned.clone())).unwrap();
  let expected = ref_create_filter(&owned).unwrap();
  let compiled = CompiledWatchFilter::compile(&WatchFilter::Patterns(owned)).unwrap();
  for &path in paths {
    for is_dir in [false, true] {
      let exp = expected(path, is_dir);
      assert_eq!(actual(path, is_dir), exp, "create_filter mismatch patterns={patterns:?} path={path:?} is_dir={is_dir}");
      assert_eq!(compiled.matches(path, is_dir), exp, "CompiledWatchFilter mismatch patterns={patterns:?} path={path:?} is_dir={is_dir}");
    }
  }
}

#[test]
fn watch_filter_parity_and_validation() {
  let nested = &["**", "!dist", "dist/keep", "!dist/keep/tmp", "dist/keep/tmp/important.txt", "!dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt"];
  assert_parity(
    nested,
    &[
      "", "src", "src/index.ts", "dist", "dist/app.js", "dist/other", "dist/other/file.js", "dist/keep", "dist/keep/a.js", "dist/keep/tmp", "dist/keep/tmp/junk.log", "dist/keep/tmp/sub",
      "dist/keep/tmp/important.txt", "dist/keep/tmp/important.txt/nested",
    ],
  );
  let pred = create_filter(&WatchFilter::Patterns(sv(nested))).unwrap();
  for (p, d, exp) in [
    ("dist", true, true),
    ("dist", false, false),
    ("dist/other", true, false),
    ("dist/keep", true, true),
    ("dist/keep/a.js", false, true),
    ("dist/keep/tmp", true, true),
    ("dist/keep/tmp", false, false),
    ("dist/keep/tmp/sub", true, false),
    ("dist/keep/tmp/important.txt", false, true),
  ] {
    assert_eq!(pred(p, d), exp, "{p}");
  }

  assert_parity(&["**", "!dist", "**/*.keep"], &["", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);
  assert_parity(&["**", "!dist", "dist/**/*.keep"], &["", "src", "dist", "dist/sub", "dist/sub/a.keep", "dist/sub/a.tmp"]);
  assert_parity(&["!a/b", "a/b/d/file.txt"], &["", "a", "a/b", "a/b/c", "a/b/c/file.txt", "a/b/d", "a/b/d/file.txt", "a/b/"]);
  assert_parity(&["a/b/d/file.txt", "!a/b"], &["", "a", "a/b", "a/b/d", "a/b/d/file.txt"]);
  assert_parity(&[], &["", "a", "a/b"]);

  let esc_paths = &["", "a", "a*", "a*b", "axxxb", r"a\b", r"a\", "a/b", "a/b/c", "src", "src/a[bc", "src/a?b", "src/a*b/nested.txt", "src/a", "src/a/nested.txt", "foo", "foo?"];
  for pats in [&[r"a\*b", r"src/a\[bc", r"src/a\?b", r"a\\b"][..], &[r"a\", r"a\/b", r"*\", r"\", r"a\\\", r"src/a\"], &[".", r"!a\*b", r"!src/a\", r"src/a/nested.txt"], &["src/a[bc"]] {
    assert_parity(pats, esc_paths);
  }
  let dang = create_filter(&WatchFilter::Patterns(sv(&[r"a\"]))).unwrap();
  assert!(!dang("a", false) && !dang(r"a\", false));
  let esc = create_filter(&WatchFilter::Patterns(sv(&[r"src/a\*b"]))).unwrap();
  assert!(esc("src/a*b", false) && esc("src/a*b/child.rs", false) && !esc("src/axxxb", false));

  let root_paths = &["", "a", "a/b", ".hidden", "/leading"];
  for pats in [&["."][..], &["!."], &[".", "!src"], &["*"], &["**"], &["*.ts"], &["!.", "src/main.rs"], &["src/main.rs"], &["./src/../src/./main.rs"]] {
    assert_parity(pats, root_paths);
  }

  for bad in ["/etc/passwd", "../outside", "a/../../outside", "!/abs", "!.."] {
    let err = create_filter(&WatchFilter::Patterns(sv(&[bad]))).err().unwrap_or_else(|| panic!("expected InvalidPath for {bad:?}"));
    assert_eq!(err.code, FsErrorCode::InvalidPath);
    assert!(err.message.contains("leads outside the watched directory"));
  }
}

#[test]
fn disjoint_base_scaling_is_independent_of_rule_count() {
  let build = |n: usize| {
    let mut p = vec![".".to_owned()];
    p.extend((0..n).map(|i| format!("!disjoint_{i:04}/**/*.tmp")));
    create_filter(&WatchFilter::Patterns(p)).unwrap()
  };
  let (small, large) = (build(10), build(800));
  let (active_file, active_dir) = ("active/sub/dir/deep/file.ts", "active/sub/dir/deep");
  assert!(small(active_file, false) && large(active_file, false) && large(active_dir, true));
  assert!(!large("disjoint_0799/a/b/c.tmp", false) && large("disjoint_0799/a/b/c.rs", false));

  let mut dir_pats = sv(&[".", "!excluded"]);
  dir_pats.extend((0..800).map(|i| format!("other_{i:04}/nested/file.txt")));
  let dir_filter = create_filter(&WatchFilter::Patterns(dir_pats)).unwrap();
  assert!(!dir_filter("excluded", true) && !dir_filter("excluded/sub", true) && dir_filter("other_0500", true) && dir_filter("other_0500/nested", true));

  let iters = 2_000u32;
  let bench = |f: &FilterPredicate, path: &str, dir: bool, exp: bool| {
    median_duration(5, || {
      for _ in 0..iters {
        assert_eq!(std::hint::black_box(f(path, dir)), exp);
      }
    })
  };
  let (s_el, l_el, d_el) = (bench(&small, active_file, false, true), bench(&large, active_file, false, true), bench(&dir_filter, "excluded", true, false));
  #[cfg(not(debug_assertions))]
  {
    assert!(l_el <= s_el.max(Duration::from_millis(1)) * 8, "small={s_el:?} large={l_el:?}");
    assert!(d_el < Duration::from_millis(50), "dir={d_el:?}");
  }
  #[cfg(debug_assertions)]
  let _ = (s_el, l_el, d_el);
}

#[test]
fn glob_matcher_braces_deep_paths_utf8_limits_and_buckets() {
  check_matcher(
    &["**/.*", "sub/**", "*.html", "private/*", "blocked-root.txt", "{a,b}.txt", "/leading/{x,{y,z}}.md"],
    &[
      ".secret", "nested/.env", "/nested/.env", "sub/index.html", "sub/deep/file.txt", "hello.html", "private/hidden.txt", "blocked-root.txt", "a.txt", "b.txt", "leading/x.md", "leading/y.md",
      "leading/z.md",
    ],
    &["dir/hello.html", "private/nested/hidden.txt", "public.txt", "", "/"],
  );
  assert!(!GlobMatcher::default().is_match("a.txt"));

  let deep_path = (0..40).map(|i| format!("seg{i}")).collect::<Vec<_>>().join("/");
  check_matcher(&["**/*39", "seg0/**/seg20/**/seg39"], &[&deep_path], &[]);
  check_matcher(&[&deep_path], &[&deep_path], &[&format!("{deep_path}/extra")]);

  check_matcher(&["文档/**/报告-?.txt"], &["文档/2026/报告-甲.txt"], &["文档/2026/报告-甲乙.txt"]);
  check_matcher(&["caf[éè]/file.txt"], &["café/file.txt", "cafè/file.txt"], &["cafe/file.txt"]);
  check_matcher(&["**/*.env"], &[".hidden/app.env", ".env"], &[]);

  check_matcher(
    &["exact/path.txt", "/leading/literal.md", r"escaped\*star.txt", r"\{literal,brace\}.txt"],
    &["exact/path.txt", "leading/literal.md", "escaped*star.txt", "{literal,brace}.txt"],
    &["escapedXXstar.txt", "literal.txt"],
  );
  check_matcher(&["foo{bar", "foo{a,b", "outer{a,{b,c}"], &["foo{bar", "foo{a,b", "outer{a,b", "outer{a,c"], &["outer{a,d"]);
  check_matcher(
    &["{a,}.txt", "{/x,/y}.md", "{src,lib}/**/*.ts", "[!a-z].bin", "[^0-9].bin", "[]a].bin", "[a-].bin", "[unclosed", r"dangling\"],
    &["a.txt", ".txt", "x.md", "y.md", "src/index.ts", "src/a/b/index.ts", "lib/deep/mod.ts", "Z.bin", "].bin", "-.bin", "[unclosed"],
    &["dist/index.ts", "dangling"],
  );
  check_matcher(
    &["exact/path.txt", "{src,lib}/**/*.{ts,rs}", "**/*.wasm", "z[0-9]*.log", "?/fallback/*.md"],
    &["exact/path.txt", "src/deep/mod.rs", "lib/index.ts", "a/b/c/module.wasm", "z42_run.log", "x/fallback/readme.md"],
    &["bin/index.ts", "a42_run.log", "xy/fallback/readme.md"],
  );
  check_matcher(
    &["pkg/*/file_?.rs", "docs/**/index.md", "dist/**"],
    &["pkg/fs/file_a.rs", "pkg/fs/file_🦀.rs", "docs/index.md", "docs/a/b/index.md", "dist", "dist/a/b/c.js"],
    &["pkg/a/b/file_a.rs", "pkg/fs/file_ab.rs", "dist2/a.js"],
  );

  // Repeated braces linear compilation + empty-alternative chains
  let pat25 = "{a,b}".repeat(25);
  let c_el = median_duration(9, || {
    let m = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
    std::hint::black_box(&m);
  });
  let m25 = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
  let (a25, b25, ab25, ac25, a24, a26) = ("a".repeat(25), "b".repeat(25), format!("{}a", "ab".repeat(12)), format!("{}c", "a".repeat(24)), "a".repeat(24), "a".repeat(26));
  let m_el = median_duration(9, || {
    assert!(std::hint::black_box(m25.is_match(&a25)) && std::hint::black_box(m25.is_match(&b25)) && std::hint::black_box(m25.is_match(&ab25)));
    assert!(!std::hint::black_box(m25.is_match(&ac25)) && !std::hint::black_box(m25.is_match(&a24)) && !std::hint::black_box(m25.is_match(&a26)));
  });
  let m18 = GlobMatcher::new(&["{a,b}".repeat(18)]);
  assert!(m18.is_match(&"a".repeat(18)) && m18.is_match(&"b".repeat(18)) && !m18.is_match(&"c".repeat(18)));
  let em = GlobMatcher::try_new(&[format!("{}x", "{,}".repeat(25))]).unwrap();
  assert!(em.is_match("x") && !em.is_match("y"));
  #[cfg(not(debug_assertions))]
  {
    assert!(c_el < Duration::from_millis(5), "compile median={c_el:?}");
    assert!(m_el < Duration::from_millis(5), "match median={m_el:?}");
  }
  #[cfg(debug_assertions)]
  let _ = (c_el, m_el);

  // Depth & state limits
  let deep = format!("{}a{}", "{".repeat(17), "}".repeat(17));
  assert!(matches!(GlobMatcher::try_new(std::slice::from_ref(&deep)), Err(GlobError::NestedBraceTooDeep { .. })));
  let safe = GlobMatcher::new(&[deep, "*.rs".to_owned()]);
  assert!(safe.is_match("lib.rs") && !safe.is_match("a"));
  let many: Vec<String> = (0..100).map(|i| format!("prefix_{i}_{}*suffix", "x".repeat(50))).collect();
  assert!(matches!(GlobMatcher::try_new(&many), Err(GlobError::PatternTooComplex { .. })));

  // Prefix bucketing across 150 buckets
  let mut pats: Vec<String> = (0..150).map(|i| format!("pkg_{i:03}/**/*.rs")).collect();
  pats.extend(sv(&["pkg_042/src/[a-z]*.ts", "exact/file.toml", "*.lock"]));
  let bucketed = GlobMatcher::try_new(&pats).unwrap();
  for i in 0..150 {
    assert!(bucketed.is_match(&format!("pkg_{i:03}/src/lib.rs")) && bucketed.is_match(&format!("/pkg_{i:03}/a/b/c.rs")) && !bucketed.is_match(&format!("pkg_{i:03}/src/lib.py")));
  }
  assert!(bucketed.is_match("pkg_042/src/app.ts") && !bucketed.is_match("pkg_042/src/123.ts") && !bucketed.is_match("pkg_043/src/app.ts"));
  assert!(bucketed.is_match("exact/file.toml") && bucketed.is_match("Cargo.lock") && !bucketed.is_match("unmatched_dir/src/lib.rs"));
  check_matcher(&["workspace/**"], &["workspace", "workspace/a", "workspace/a/b/c"], &["workspace2/a"]);
}

#[test]
fn glob_matcher_static_prefix_max_depth_and_can_match_under() {
  assert!(GlobMatcher::default().static_prefix_dirs().is_empty());
  assert_eq!(GlobMatcher::default().max_depth(), Some(0));
  for (pats, exp_pre, exp_depth) in [
    (&["target_dir/sub_0/*.rs"][..], &["target_dir", "sub_0"][..], Some(3)),
    (&["crates/*"], &["crates"], Some(2)),
    (&["crates/**"], &["crates"], None),
    (&["crates/a/*.rs", "crates/b/*.rs"], &["crates"], Some(3)),
    (&["crates/a/*.rs", "packages/b/*.rs"], &[], Some(3)),
    (&["src/a/b.rs"], &["src", "a"], Some(3)),
    (&["README.md"], &[], Some(1)),
    (&["{a/b/x,a/b/y}.rs"], &["a", "b"], Some(3)),
    (&["**/*.rs"], &[], None),
    (&["*.rs"], &[], Some(1)),
    (&["{a,b/c}/*.rs"], &[], Some(3)),
    (&["**"], &[], None),
    (&["*.rs", "**/*.ts"], &[], None),
  ] {
    let m = GlobMatcher::try_new(&sv(pats)).unwrap();
    assert_eq!(m.static_prefix_dirs(), exp_pre, "{pats:?}");
    assert_eq!(m.max_depth(), exp_depth, "{pats:?}");
  }

  for (pats, yes, no) in [
    (&["a/b/c.rs"][..], &["", "a", "a/b"][..], &["a/b/c.rs", "x"][..]),
    (&["*.rs"], &[], &["src"]),
    (&["crates/*"], &["crates"], &["crates/cordis-fs", "packages"]),
    (&["a/*/b/*.rs"], &["a", "a/x", "a/x/b"], &["a/x/c", "a/x/b/d"]),
    (&["{src,lib}/**/*.rs"], &["src", "lib/sub"], &["target"]),
    (&["src/**"], &["src", "src/deep"], &["src2"]),
    (&["**/*.rs"], &["any/deep/dir"], &[]),
    (&[r"a/b\"], &[], &["a"]),
    (&["pkg/*/file_?.rs", "docs/**/index.md", "dist/**"], &["pkg", "pkg/fs", "docs/deep/nested", "dist/sub"], &["pkg/fs/sub", "other"]),
  ] {
    let m = GlobMatcher::try_new(&sv(pats)).unwrap();
    for d in yes {
      assert!(m.can_match_under(d), "expected can_match_under({d:?}) for {pats:?}");
    }
    for d in no {
      assert!(!m.can_match_under(d), "expected !can_match_under({d:?}) for {pats:?}");
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod walk_tests {
  #[cfg(feature = "memory")]
  use std::collections::BTreeMap;
  #[cfg(any(feature = "memory", feature = "local"))]
  use std::sync::Arc;
  #[cfg(feature = "memory")]
  use std::sync::Mutex;

  #[cfg(feature = "memory")]
  use cordis_core::lock::lock;
  #[cfg(feature = "memory")]
  use cordis_fs::{
    EntryType, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, FsResult, MemoryFs, MemoryTree, MkdirOptions, OpContext, RealpathResult, Stats, SupportedOps, TransferOptions, WriteOptions,
    WriteResult, provider::BoxFuture, provider::ByteStream, provider::Capabilities, provider::DirEntryStream,
  };
  #[cfg(any(feature = "memory", feature = "local"))]
  use cordis_fs::{Fs, WalkEntry, WalkOptions};
  #[cfg(any(feature = "memory", feature = "local"))]
  use futures_util::StreamExt;
  #[cfg(feature = "memory")]
  use url::Url;

  #[cfg(feature = "memory")]
  type CallLog = Arc<Mutex<Vec<String>>>;

  #[cfg(feature = "memory")]
  struct CountingProvider {
    inner: Arc<dyn FsProvider>,
    readdir_urls: CallLog,
    realpath_urls: CallLog,
  }

  #[cfg(feature = "memory")]
  impl CountingProvider {
    fn new(inner: Arc<dyn FsProvider>) -> (Arc<Self>, CallLog) {
      let (p, rd, _) = Self::with_realpath(inner);
      (p, rd)
    }
    fn with_realpath(inner: Arc<dyn FsProvider>) -> (Arc<Self>, CallLog, CallLog) {
      let (rd, rp) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
      (Arc::new(Self { inner, readdir_urls: Arc::clone(&rd), realpath_urls: Arc::clone(&rp) }), rd, rp)
    }
  }

  #[cfg(feature = "memory")]
  impl FsProvider for CountingProvider {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn write(&self, url: Url, body: ByteStream, opts: TransferOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
      self.inner.write(url, body, opts, ctx)
    }
    fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, follow, ctx)
    }
    fn readdir(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
      lock(&self.readdir_urls).push(url.as_str().to_owned());
      self.inner.readdir(url, ctx)
    }
    fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
      lock(&self.realpath_urls).push(url.as_str().to_owned());
      self.inner.realpath(url, ctx)
    }
    fn mkdir(&self, url: Url, recursive: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.mkdir(url, recursive, ctx)
    }
    fn symlink(&self, target: String, link: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
      self.inner.symlink(target, link, ctx)
    }
    fn read_link(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
      self.inner.read_link(url, ctx)
    }
  }

  #[cfg(any(feature = "memory", feature = "local"))]
  async fn collect_walk(mut s: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<WalkEntry>>) -> Vec<WalkEntry> {
    let mut out = Vec::new();
    while let Some(item) = s.next().await {
      out.push(item.expect("walk entry"));
    }
    out
  }

  #[cfg(any(feature = "memory", feature = "local"))]
  async fn walk_paths(s: futures_util::stream::BoxStream<'static, cordis_fs::FsResult<WalkEntry>>) -> Vec<String> {
    collect_walk(s).await.into_iter().map(|e| e.relative_path).collect()
  }

  #[cfg(feature = "memory")]
  fn mem_from_tree(tree: BTreeMap<String, MemoryTree>) -> Arc<MemoryFs> {
    let mem = MemoryFs::new();
    mem.populate("mem:", &tree).unwrap();
    Arc::new(mem)
  }

  #[cfg(feature = "memory")]
  fn sample_tree() -> BTreeMap<String, MemoryTree> {
    BTreeMap::from([
      ("README.md".into(), MemoryTree::text("readme")),
      (
        "src".into(),
        MemoryTree::dir([("lib.rs", MemoryTree::text("pub fn a() {}")), ("nested", MemoryTree::dir([("mod.rs", MemoryTree::text("pub mod m;")), ("notes.txt", MemoryTree::text("hi"))]))]),
      ),
      ("target".into(), MemoryTree::dir([("debug", MemoryTree::dir([("app.rs", MemoryTree::text("generated"))]))])),
      (".git".into(), MemoryTree::dir([("HEAD", MemoryTree::text("ref: refs/heads/main"))])),
    ])
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn memory_walk_and_glob_recursive() {
    let fs = Fs::new();
    let _g = fs.mount("mem:", mem_from_tree(sample_tree())).unwrap();

    let entries = collect_walk(fs.walk("mem:///", WalkOptions::default())).await;
    let summary: Vec<(&str, EntryType, usize)> = entries.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect();
    for exp in
      [("README.md", EntryType::File, 1), ("src", EntryType::Directory, 1), ("src/lib.rs", EntryType::File, 2), ("src/nested", EntryType::Directory, 2), ("src/nested/mod.rs", EntryType::File, 3)]
    {
      assert!(summary.contains(&exp));
    }
    assert_eq!(entries.iter().find(|e| e.relative_path == "src/lib.rs").unwrap().url.as_str(), "mem:///src/lib.rs");

    let opts = WalkOptions { exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() };
    assert_eq!(walk_paths(fs.glob("mem:///", &["**/*.rs".into()], opts)).await, vec!["src/lib.rs", "src/nested/mod.rs"]);
    assert!(collect_walk(fs.glob("mem:///", &[], WalkOptions::default())).await.is_empty());

    let mut bad = fs.glob("mem:///", &["{a,{b,{c,{d,{e,{f,{g,{h,{i,{j,{k,{l,{m,{n,{o,{p,{q}}}}}}}}}}}}}}}}}".into()], WalkOptions::default());
    assert_eq!(bad.next().await.unwrap().unwrap_err().code, FsErrorCode::InvalidPath);
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn walk_depth_include_dirs_max_entries_and_exclude_pruning() {
    let fs = Fs::new();
    let (prov, calls) = CountingProvider::new(mem_from_tree(sample_tree()));
    let _g = fs.mount("mem:", prov).unwrap();

    assert!(collect_walk(fs.walk("mem:///", WalkOptions { max_depth: Some(0), ..WalkOptions::default() })).await.is_empty());
    assert!(lock(&calls).is_empty());

    assert_eq!(walk_paths(fs.walk("mem:///", WalkOptions { max_depth: Some(1), ..WalkOptions::default() })).await, vec![".git", "README.md", "src", "target"]);
    assert_eq!(lock(&calls).as_slice(), &["mem:///"]);

    assert_eq!(
      walk_paths(fs.walk("mem:///", WalkOptions { min_depth: 2, max_depth: Some(2), include_dirs: false, exclude: vec![".git".into(), "target".into()], ..WalkOptions::default() })).await,
      vec!["src/lib.rs"]
    );
    assert!(collect_walk(fs.walk("mem:///", WalkOptions { max_entries: Some(0), ..WalkOptions::default() })).await.is_empty());
    assert_eq!(collect_walk(fs.walk("mem:///", WalkOptions { max_entries: Some(2), include_dirs: false, ..WalkOptions::default() })).await.len(), 2);
    assert_eq!(walk_paths(fs.glob("mem:///", &["**/*.rs".into()], WalkOptions { max_entries: Some(1), exclude: vec!["target".into()], ..WalkOptions::default() })).await, vec!["src/lib.rs"]);

    lock(&calls).clear();
    let paths = walk_paths(fs.walk("mem:///", WalkOptions { exclude: vec![".git".into(), "target/**".into()], ..WalkOptions::default() })).await;
    assert!(!paths.iter().any(|p| p.starts_with(".git") || p.starts_with("target")) && paths.iter().any(|p| p == "src/nested/mod.rs"));
    assert!(!lock(&calls).iter().any(|u| u.contains("/.git") || u.contains("/target")));
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn policy_prunes_denied_root_and_symlink_targets_before_readdir() {
    let base = Fs::new();
    let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
    let _g = base.mount("mem:", prov).unwrap();
    for d in ["mem:///public/sub", "mem:///secret/deep"] {
      base.mkdir(d, MkdirOptions { recursive: true }).await.unwrap();
    }
    for (p, c) in [("mem:///public/a.txt", "ok"), ("mem:///public/sub/b.rs", "fn b() {}"), ("mem:///secret/deep/leak.rs", "secret")] {
      base.write_file(p, c, WriteOptions::default()).await.unwrap();
    }
    base.symlink("../secret", "mem:///public/escape").await.unwrap();
    let restricted = base.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();

    assert_eq!(restricted.walk("mem:///secret/", WalkOptions::default()).next().await.unwrap().unwrap_err().code, FsErrorCode::InterceptDenied);
    assert!(lock(&calls).is_empty());

    assert_eq!(walk_paths(restricted.glob("mem:///public/", &["**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["sub/b.rs"]);
    assert!(!lock(&calls).iter().any(|u| u.contains("/secret") || u.contains("/escape")));
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn memory_symlink_cycles_and_early_stream_drop() {
    let fs = Fs::new();
    let (prov, calls) = CountingProvider::new(Arc::new(MemoryFs::new()));
    let _g = fs.mount("mem:", prov).unwrap();
    for d in ["mem:///root/a", "mem:///root/b"] {
      fs.mkdir(d, MkdirOptions { recursive: true }).await.unwrap();
    }
    fs.write_file("mem:///root/a/one.txt", "1", WriteOptions::default()).await.unwrap();
    fs.write_file("mem:///root/b/two.txt", "2", WriteOptions::default()).await.unwrap();
    for (t, l) in [("..", "mem:///root/a/back"), ("../b", "mem:///root/a/to_b"), ("../a", "mem:///root/b/to_a"), ("missing_target", "mem:///root/dangling")] {
      fs.symlink(t, l).await.unwrap();
    }

    let no_follow = collect_walk(fs.walk("mem:///root", WalkOptions { follow_symlinks: false, ..WalkOptions::default() })).await;
    assert_eq!(no_follow.iter().find(|e| e.relative_path == "a/to_b").unwrap().entry_type, EntryType::Symlink);
    assert!(!no_follow.iter().any(|e| e.relative_path.contains("to_b/two.txt")));

    lock(&calls).clear();
    let followed = collect_walk(fs.walk("mem:///root", WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await;
    assert_eq!(followed.iter().filter(|e| e.relative_path.ends_with("two.txt")).count(), 1);
    assert!(followed.iter().any(|e| e.relative_path == "dangling" && e.entry_type == EntryType::Symlink));
    assert_eq!(lock(&calls).len(), 3);

    // Early stream drop stops further readdir calls
    let tree = BTreeMap::from([
      ("a".into(), MemoryTree::dir([("a1", MemoryTree::dir([("f1.txt", MemoryTree::text("1"))]))])),
      ("b".into(), MemoryTree::dir([("b1", MemoryTree::dir([("f2.txt", MemoryTree::text("2"))]))])),
      ("c".into(), MemoryTree::dir([("c1", MemoryTree::dir([("f3.txt", MemoryTree::text("3"))]))])),
    ]);
    let fs2 = Fs::new();
    let (prov2, calls2) = CountingProvider::new(mem_from_tree(tree));
    let _g2 = fs2.mount("mem:", prov2).unwrap();
    let mut s = fs2.walk("mem:///", WalkOptions::default());
    assert_eq!(s.next().await.unwrap().unwrap().relative_path, "a");
    drop(s);
    assert_eq!(lock(&calls2).as_slice(), &["mem:///"]);
  }

  #[cfg(feature = "local")]
  #[tokio::test]
  async fn local_fs_walk_glob_and_batched_readdir() {
    let dir = crate::common::TempDir::new("walk-glob");
    for (p, c) in [("Cargo.toml", "[package]"), ("src/main.rs", "fn main() {}"), ("src/deep/helper.rs", "pub fn h() {}"), ("target/out/gen.rs", "// gen")] {
      dir.write(p, c);
    }
    let fs = crate::common::local_fs();
    let root = dir.url("");
    assert_eq!(
      walk_paths(fs.walk(&root, WalkOptions { exclude: vec!["target".into()], include_dirs: false, ..WalkOptions::default() })).await,
      vec!["Cargo.toml", "src/main.rs", "src/deep/helper.rs"]
    );
    assert_eq!(walk_paths(fs.glob(&root, &["**/*.rs".into()], WalkOptions { exclude: vec!["target".into()], ..WalkOptions::default() })).await, vec!["src/main.rs", "src/deep/helper.rs"]);

    // >256 files exercises multi-batch streaming in LocalFs::readdir
    let bdir = crate::common::TempDir::new("walk-batched");
    for i in 0..300 {
      bdir.write(format!("pkg/sub/f_{i:03}.rs"), format!("// {i}"));
    }
    bdir.write("other/deep/skip.rs", "// skip");
    let matched = collect_walk(fs.glob(bdir.url(""), &["pkg/sub/*.rs".into()], WalkOptions::default())).await;
    assert_eq!(matched.len(), 300);
    assert_eq!(matched.first().unwrap().relative_path, "pkg/sub/f_000.rs");
    assert_eq!(matched.last().unwrap().relative_path, "pkg/sub/f_299.rs");
    assert!(matched.windows(2).all(|w| w[0].relative_path < w[1].relative_path));
  }

  #[cfg(all(feature = "local", unix))]
  #[tokio::test]
  async fn local_fs_symlink_cycle_and_policy_pruning() {
    let allowed = crate::common::TempDir::new("walk-allowed");
    let outside = crate::common::TempDir::new("walk-outside");
    allowed.write("sub/ok.txt", "ok");
    outside.write("secret.txt", "secret");
    allowed.symlink(allowed.path(), "sub/loop_root");
    allowed.symlink(outside.path(), "escape");
    let (confined, _g) = crate::common::make_confined_fs(allowed.path());
    assert_eq!(walk_paths(confined.walk(allowed.url(""), WalkOptions { follow_symlinks: true, include_dirs: false, ..WalkOptions::default() })).await, vec!["sub/ok.txt"]);
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn glob_static_prefix_and_subtree_pruning() {
    let tree = BTreeMap::from([
      ("README.md".into(), MemoryTree::text("readme")),
      (
        "target_dir".into(),
        MemoryTree::dir([
          (
            "sub_0",
            MemoryTree::dir([("a.rs", MemoryTree::text("a")), ("b.rs", MemoryTree::text("b")), ("note.txt", MemoryTree::text("n")), ("deep", MemoryTree::dir([("c.rs", MemoryTree::text("c"))]))]),
          ),
          ("sub_1", MemoryTree::dir([("other.rs", MemoryTree::text("o"))])),
        ]),
      ),
      (
        "crates".into(),
        MemoryTree::dir([
          ("alpha", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("a"))]))])),
          ("beta", MemoryTree::dir([("src", MemoryTree::dir([("lib.rs", MemoryTree::text("b"))]))])),
        ]),
      ),
      ("src".into(), MemoryTree::dir([("main.rs", MemoryTree::text("m"))])),
      ("lib".into(), MemoryTree::dir([("mod.rs", MemoryTree::text("m"))])),
      ("docs".into(), MemoryTree::dir([("guide.md", MemoryTree::text("g"))])),
      (
        "a".into(),
        MemoryTree::dir([(
          "x",
          MemoryTree::dir([
            ("keep", MemoryTree::dir([("ok.rs", MemoryTree::text("ok")), ("deep", MemoryTree::dir([("no.rs", MemoryTree::text("no"))]))])),
            ("skip", MemoryTree::dir([("no.rs", MemoryTree::text("no"))])),
          ]),
        )]),
      ),
    ]);
    let fs = Fs::new();
    let (prov, calls) = CountingProvider::new(mem_from_tree(tree));
    let _g = fs.mount("mem:", prov).unwrap();

    let matched = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/*.rs".into()], WalkOptions::default())).await;
    assert_eq!(matched.iter().map(|e| (e.relative_path.as_str(), e.depth)).collect::<Vec<_>>(), vec![("target_dir/sub_0/a.rs", 3), ("target_dir/sub_0/b.rs", 3)]);
    assert_eq!(lock(&calls).as_slice(), &["mem:///target_dir/sub_0/"]);

    for pat in ["missing/sub/*.rs", "README.md/*.rs"] {
      lock(&calls).clear();
      assert!(collect_walk(fs.glob("mem:///", &[pat.into()], WalkOptions::default())).await.is_empty() && lock(&calls).is_empty());
    }
    for ex in ["target_dir", "target_dir/", "target_dir/sub_0/"] {
      lock(&calls).clear();
      assert!(collect_walk(fs.glob("mem:///", &["target_dir/sub_0/*.rs".into()], WalkOptions { exclude: vec![ex.into()], ..WalkOptions::default() })).await.is_empty() && lock(&calls).is_empty());
    }

    lock(&calls).clear();
    let wd = collect_walk(fs.glob("mem:///", &["target_dir/sub_0/**".into()], WalkOptions { include_dirs: true, max_depth: Some(2), ..WalkOptions::default() })).await;
    assert_eq!(wd.iter().map(|e| (e.relative_path.as_str(), e.entry_type, e.depth)).collect::<Vec<_>>(), vec![("target_dir/sub_0", EntryType::Directory, 2)]);
    assert!(lock(&calls).is_empty());
    assert_eq!(
      walk_paths(fs.glob("mem:///", &["target_dir/sub_0/**".into()], WalkOptions { include_dirs: false, ..WalkOptions::default() })).await,
      vec!["target_dir/sub_0/a.rs", "target_dir/sub_0/b.rs", "target_dir/sub_0/note.txt", "target_dir/sub_0/deep/c.rs"]
    );

    lock(&calls).clear();
    assert_eq!(walk_paths(fs.glob("mem:///", &["crates/*".into()], WalkOptions::default())).await, vec!["crates/alpha", "crates/beta"]);
    assert_eq!(lock(&calls).as_slice(), &["mem:///crates/"]);

    lock(&calls).clear();
    assert_eq!(walk_paths(fs.glob("mem:///", &["{src,lib}/**/*.rs".into()], WalkOptions::default())).await, vec!["lib/mod.rs", "src/main.rs"]);
    assert_eq!(lock(&calls).as_slice(), &["mem:///", "mem:///lib/", "mem:///src/"]);

    lock(&calls).clear();
    assert_eq!(walk_paths(fs.glob("mem:///", &["a/*/keep/*.rs".into()], WalkOptions::default())).await, vec!["a/x/keep/ok.rs"]);
    assert_eq!(lock(&calls).as_slice(), &["mem:///a/", "mem:///a/x/", "mem:///a/x/keep/"]);
  }

  #[cfg(feature = "memory")]
  #[tokio::test]
  async fn follow_symlinks_realpath_pruning_and_static_prefix_policy() {
    let fs = Fs::new();
    let (prov, rdc, rpc) = CountingProvider::with_realpath(Arc::new(MemoryFs::new()));
    let _g = fs.mount("mem:", prov).unwrap();
    for d in ["mem:///tree/a/b/c", "mem:///tree/d/e", "mem:///public/ok", "mem:///public/denied", "mem:///real_target"] {
      fs.mkdir(d, MkdirOptions { recursive: true }).await.unwrap();
    }
    for (p, c) in [("mem:///tree/a/b/c/one.rs", "1"), ("mem:///tree/d/e/two.rs", "2"), ("mem:///public/ok/a.rs", "a"), ("mem:///public/denied/secret.rs", "s"), ("mem:///real_target/link.rs", "l")] {
      fs.write_file(p, c, WriteOptions::default()).await.unwrap();
    }

    assert_eq!(walk_paths(fs.glob("mem:///tree", &["**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs", "d/e/two.rs"]);
    assert_eq!(lock(&rpc).as_slice(), &["mem:///tree/"]);

    lock(&rdc).clear();
    lock(&rpc).clear();
    assert_eq!(walk_paths(fs.glob("mem:///tree", &["a/b/**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs"]);
    assert_eq!(lock(&rpc).as_slice(), &["mem:///tree/a/b/"]);
    assert_eq!(lock(&rdc).as_slice(), &["mem:///tree/a/b/", "mem:///tree/a/b/c/"]);

    fs.symlink("..", "mem:///tree/a/b/back").await.unwrap();
    fs.symlink(".", "mem:///tree/a/b/c/self_loop").await.unwrap();
    lock(&rpc).clear();
    assert_eq!(walk_paths(fs.glob("mem:///tree", &["a/b/**/*.rs".into()], WalkOptions { follow_symlinks: true, ..WalkOptions::default() })).await, vec!["a/b/c/one.rs"]);
    assert!(!lock(&rpc).iter().any(|u| u == "mem:///tree/a/b/c"));

    // Static prefix respects policy confinement and nofollow symlinks
    fs.symlink("../real_target", "mem:///public/sym_dir").await.unwrap();
    let restricted = fs.with_intercept(FsIntercept::allow("mem:///public/", FsPermissionSet::READ)).unwrap();
    lock(&rdc).clear();
    assert_eq!(restricted.glob("mem:///real_target/", &["sub/*.rs".into()], WalkOptions::default()).next().await.unwrap().unwrap_err().code, FsErrorCode::InterceptDenied);
    assert!(lock(&rdc).is_empty());

    assert_eq!(walk_paths(restricted.glob("mem:///public/", &["ok/*.rs".into()], WalkOptions::default())).await, vec!["ok/a.rs"]);
    assert_eq!(lock(&rdc).as_slice(), &["mem:///public/ok/"]);

    for (target_fs, follow) in [(&fs, false), (&restricted, true)] {
      lock(&rdc).clear();
      assert!(collect_walk(target_fs.glob("mem:///public/", &["sym_dir/*.rs".into()], WalkOptions { follow_symlinks: follow, ..WalkOptions::default() })).await.is_empty());
      assert!(lock(&rdc).is_empty());
    }
  }
}
