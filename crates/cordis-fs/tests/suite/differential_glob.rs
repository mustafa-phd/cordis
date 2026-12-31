use crate::seeded_rng::SplitMix64;
use cordis_fs::{FsErrorCode, GlobMatcher};

/// Token representation for the simple, obviously-correct DP reference glob matcher.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RefToken {
  Literal(u8),
  AnyChar,
  AnySegment,
  /// `**/` at segment boundary: matches zero or more path segments (each ending in `/`).
  GlobStarSlash,
  /// `**` anywhere: matches zero or more arbitrary bytes including `/`.
  GlobStarAny,
  CharClass {
    negated: bool,
    items: Vec<ClassItem>,
  },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassItem {
  Single(u8),
  Range(u8, u8),
}

fn expand_brace_tokens(pattern: &str) -> Vec<Vec<RefToken>> {
  // Find the first balanced `{...}` group respecting backslash escapes and character classes `[...]`.
  let bytes = pattern.as_bytes();
  let mut i = 0;
  let mut in_class = false;
  while i < bytes.len() {
    match bytes[i] {
      b'\\' => {
        i += 2;
      }
      b'[' if !in_class => {
        in_class = true;
        i += 1;
      }
      b']' if in_class => {
        in_class = false;
        i += 1;
      }
      b'{' if !in_class => {
        // Scan for matching `}` and top-level `,` splits.
        let start = i;
        let mut depth = 1usize;
        let mut j = i + 1;
        let mut inner_class = false;
        let mut commas = Vec::new();
        while j < bytes.len() && depth > 0 {
          match bytes[j] {
            b'\\' => {
              j += 2;
              continue;
            }
            b'[' if !inner_class => inner_class = true,
            b']' if inner_class => inner_class = false,
            b'{' if !inner_class => depth += 1,
            b'}' if !inner_class => {
              depth -= 1;
              if depth == 0 {
                break;
              }
            }
            b',' if !inner_class && depth == 1 => commas.push(j),
            _ => {}
          }
          j += 1;
        }
        if depth == 0 {
          let prefix_tokens = parse_ref_tokens(&pattern[..start]);
          let suffix_alts = expand_brace_tokens(&pattern[j + 1..]);
          let mut alts = Vec::new();
          let mut prev = start + 1;
          for c in commas {
            alts.push(&pattern[prev..c]);
            prev = c + 1;
          }
          alts.push(&pattern[prev..j]);
          let mut out = Vec::new();
          for alt in alts {
            let alt_variants = expand_brace_tokens(alt);
            for av in &alt_variants {
              for sv in &suffix_alts {
                let mut combined = Vec::with_capacity(prefix_tokens.len() + av.len() + sv.len());
                combined.extend_from_slice(&prefix_tokens);
                combined.extend_from_slice(av);
                combined.extend_from_slice(sv);
                out.push(combined);
              }
            }
          }
          return out;
        }
        i += 1;
      }
      _ => i += 1,
    }
  }
  vec![parse_ref_tokens(pattern)]
}

fn parse_ref_tokens(pat: &str) -> Vec<RefToken> {
  let bytes = pat.as_bytes();
  let mut tokens = Vec::new();
  let mut i = 0;
  while i < bytes.len() {
    match bytes[i] {
      b'\\' => {
        if i + 1 < bytes.len() {
          tokens.push(RefToken::Literal(bytes[i + 1]));
          i += 2;
        } else {
          i += 1;
        }
      }
      b'?' => {
        tokens.push(RefToken::AnyChar);
        i += 1;
      }
      b'*' => {
        let start = i;
        while i < bytes.len() && bytes[i] == b'*' {
          i += 1;
        }
        let stars = i - start;
        let at_seg_start = start == 0 || bytes[start - 1] == b'/';
        if stars == 2 && at_seg_start {
          if i == bytes.len() {
            tokens.push(RefToken::GlobStarAny);
          } else if bytes[i] == b'/' {
            tokens.push(RefToken::GlobStarSlash);
            i += 1;
          } else {
            tokens.push(RefToken::AnySegment);
          }
        } else {
          tokens.push(RefToken::AnySegment);
        }
      }
      b'[' => {
        if let Some((tok, next_i)) = parse_char_class(bytes, i) {
          tokens.push(tok);
          i = next_i;
        } else {
          tokens.push(RefToken::Literal(b'['));
          i += 1;
        }
      }
      b => {
        tokens.push(RefToken::Literal(b));
        i += 1;
      }
    }
  }
  tokens
}

fn parse_char_class(bytes: &[u8], start: usize) -> Option<(RefToken, usize)> {
  let mut i = start + 1;
  if i >= bytes.len() {
    return None;
  }
  let negated = if bytes[i] == b'!' || bytes[i] == b'^' {
    i += 1;
    true
  } else {
    false
  };
  let mut items = Vec::new();
  let mut first = true;
  while i < bytes.len() {
    if bytes[i] == b']' && !first {
      return Some((RefToken::CharClass { negated, items }, i + 1));
    }
    first = false;
    let c = if bytes[i] == b'\\' && i + 1 < bytes.len() {
      let esc = bytes[i + 1];
      i += 2;
      esc
    } else {
      let ch = bytes[i];
      i += 1;
      ch
    };
    if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] != b']' {
      i += 1;
      let end = if bytes[i] == b'\\' && i + 1 < bytes.len() {
        let esc = bytes[i + 1];
        i += 2;
        esc
      } else {
        let ch = bytes[i];
        i += 1;
        ch
      };
      items.push(ClassItem::Range(c, end));
    } else {
      items.push(ClassItem::Single(c));
    }
  }
  None
}

fn match_char_class(negated: bool, items: &[ClassItem], ch: u8) -> bool {
  if ch == b'/' {
    return false;
  }
  let matched = items.iter().any(|item| match *item {
    ClassItem::Single(c) => ch == c,
    ClassItem::Range(a, b) => a <= ch && ch <= b,
  });
  if negated { !matched } else { matched }
}

/// Bottom-up DP matcher for a single expanded glob pattern against a normalized path.
fn dp_match_tokens(tokens: &[RefToken], path: &[u8]) -> bool {
  let m = tokens.len();
  let n = path.len();
  let mut dp = vec![vec![false; n + 1]; m + 1];
  dp[m][n] = true;

  for ti in (0..m).rev() {
    for pi in (0..=n).rev() {
      dp[ti][pi] = match &tokens[ti] {
        RefToken::Literal(c) => pi < n && path[pi] == *c && dp[ti + 1][pi + 1],
        RefToken::AnyChar => pi < n && path[pi] != b'/' && dp[ti + 1][pi + 1],
        RefToken::CharClass { negated, items } => pi < n && match_char_class(*negated, items, path[pi]) && dp[ti + 1][pi + 1],
        RefToken::AnySegment => {
          // Match 0 bytes OR consume 1 non-'/' byte and stay on AnySegment.
          dp[ti + 1][pi] || (pi < n && path[pi] != b'/' && dp[ti][pi + 1])
        }
        RefToken::GlobStarAny => {
          // Match 0 bytes OR consume 1 arbitrary byte and stay on GlobStarAny.
          dp[ti + 1][pi] || (pi < n && dp[ti][pi + 1])
        }
        RefToken::GlobStarSlash => {
          // Match 0 segments (skip `**/`) OR consume through any `/` in `path[pi..]`.
          if dp[ti + 1][pi] {
            true
          } else {
            let mut matched = false;
            for k in pi..n {
              if path[k] == b'/' && dp[ti + 1][k + 1] {
                matched = true;
                break;
              }
            }
            matched
          }
        }
      };
    }
  }
  dp[0][0]
}

fn strip_trailing_globstar_prefix(pat: &str) -> Option<&str> {
  let mut p = pat.strip_suffix("/**")?;
  if p.bytes().rev().take_while(|&b| b == b'\\').count() % 2 != 0 {
    return None;
  }
  while let Some(next) = p.strip_suffix("/**") {
    p = next;
  }
  Some(p)
}

fn ref_match_single(raw_pattern: &str, raw_path: &str) -> bool {
  let norm_path = raw_path.trim_start_matches('/');
  if norm_path.is_empty() {
    return false;
  }
  let trimmed_pat = raw_pattern.trim_start_matches('/');
  if trimmed_pat.is_empty() {
    return false;
  }
  let path_bytes = norm_path.as_bytes();
  let expanded = expand_brace_tokens(trimmed_pat);

  // GlobMatcher's `fg_globstar_prefix` applies to the top-level pattern before brace expansion.
  let top_prefix = strip_trailing_globstar_prefix(trimmed_pat);

  for tokens in expanded {
    let trimmed = match tokens.iter().position(|t| *t != RefToken::Literal(b'/')) {
      Some(idx) => &tokens[idx..],
      None => &[],
    };
    if dp_match_tokens(trimmed, path_bytes) {
      return true;
    }
  }

  if let Some(pre) = top_prefix {
    for tokens in expand_brace_tokens(pre) {
      let trimmed = match tokens.iter().position(|t| *t != RefToken::Literal(b'/')) {
        Some(idx) => &tokens[idx..],
        None => &[],
      };
      if dp_match_tokens(trimmed, path_bytes) {
        return true;
      }
    }
  }

  false
}

fn ref_match_any(patterns: &[&str], path: &str) -> bool {
  patterns.iter().any(|p| ref_match_single(p, path))
}

fn has_malformed_glob_syntax(pat: &str) -> bool {
  let bytes = pat.as_bytes();
  let mut i = 0;
  let mut in_class = false;
  let mut brace_depth = 0usize;
  while i < bytes.len() {
    match bytes[i] {
      b'\\' => {
        i += 2;
        continue;
      }
      b'[' if !in_class => in_class = true,
      b']' if in_class => in_class = false,
      b'{' if !in_class => brace_depth += 1,
      b'}' if !in_class => {
        if brace_depth == 0 {
          return true;
        }
        brace_depth -= 1;
      }
      _ => {}
    }
    i += 1;
  }
  in_class || brace_depth > 0
}

fn assert_glob_parity(seed: u64, case_idx: usize, patterns: &[&str], paths: &[&str]) {
  let matcher = match GlobMatcher::try_new(patterns.iter().copied()) {
    Ok(m) => m,
    Err(e) => {
      assert_eq!(e.code, FsErrorCode::InvalidPath, "unexpected GlobMatcher error code at seed={seed:#018x} case={case_idx} patterns={patterns:?}: {e}");
      assert!(patterns.iter().any(|p| has_malformed_glob_syntax(p)), "GlobMatcher::try_new rejected valid pattern at seed={seed:#018x} case={case_idx} patterns={patterns:?}: {e}");
      return;
    }
  };
  for &path in paths {
    let actual = matcher.is_match(path);
    let expected = ref_match_any(patterns, path);
    assert_eq!(actual, expected, "glob mismatch at seed={seed:#018x} case={case_idx} patterns={patterns:?} path={path:?}: GlobMatcher={actual} ref={expected}");
  }
}

#[test]
fn differential_glob_adversarial_fast_paths_and_edge_cases() {
  let paths: &[&str] = &[
    "", "/", "a", "ab", "a.rs", ".rs", "a.ts", "a.toml", "a.md", "README.md", "src/lib.rs", "src/main.rs", "src/nested/deep/file.rs", "src/nested/deep/file_test.rs", "src/nested/.rs", "src/a/b/c.ts",
    "pkg/a/index.js", "pkg/b/index.js", "pkg/c/index.js", "node_modules", "node_modules/pkg/index.js", "a/node_modules/b/c.js", "a/node_modules", "my_node_modules/a.js", "node_modules_extra/a.js",
    "foo", "foo/", "foo/bar", "foo/bar/baz", "foobar", "a/b/c", "a/x/b/y/c", "a/b", "axb", "!important.txt", "star*file.txt", "q?mark.txt", "brace{a}.txt", "bracket[0].txt", "file0.txt", "file9.txt",
    "filea.txt", "fileZ.txt", "/src/lib.rs", "///a/b/c", "a.b.rs", "dir/a.b.rs",
  ];

  // Exercise every fast path in GlobMatcher:
  // literals, escaped literals, prefix, suffix, simple ext, brace ext, any_depth_dirs,
  // mid-segment prefix, multi-wildcard, **, **/*, ?, [...], escapes, braces, leading / and !.
  let pattern_sets: &[&[&str]] = &[
    // Literals & escaped literals
    &["README.md"],
    &["/src/lib.rs"],
    &[r"star\*file.txt"],
    &[r"q\?mark.txt"],
    &[r"brace\{a\}.txt"],
    &[r"bracket\[0\].txt"],
    &["!important.txt"],
    &[r"\!important.txt"],
    // Extension fast path (single + brace expanded)
    &["**/*.rs"],
    &["**/*.{rs,ts,toml}"],
    &["**/*.rs", "**/*.md"],
    // Any-depth dir fast path
    &["**/node_modules/**"],
    &["**/node_modules/**", "**/pkg/**"],
    // Prefix & suffix fast paths
    &["src/*"],
    &["src/**"],
    &["src/**/*"],
    &["foo/**"],
    &["foo/*"],
    &["*.md"],
    &["*.rs"],
    &["**/*_test.rs"],
    &["src/**/*.rs"],
    &["src/*_test.rs"],
    // Multi-wildcard & globstar variants
    &["a*b*c"],
    &["*/*/*"],
    &["a/**/b/**/c"],
    &["**/a/**/b/**"],
    &["**"],
    &["**/*"],
    &["src/***"],
    // `?` and character classes
    &["file?.txt"],
    &["file[0-9].txt"],
    &["file[!0-9].txt"],
    &["file[^a-z].txt"],
    &["file[a-zA-Z].txt"],
    &["src/[lm]*.rs"],
    // Braces (simple & nested)
    &["pkg/{a,b}/index.js"],
    &["{src,pkg}/{a,b}/*.{js,ts}"],
    &["src/{lib,{main,other}}.rs"],
    // Multi-pattern combinations mixing fast paths and general patterns
    &["README.md", "**/*.rs", "**/node_modules/**", "pkg/{a,b}/index.js", "file[0-9].txt"],
  ];

  for (idx, patterns) in pattern_sets.iter().enumerate() {
    assert_glob_parity(0, idx, patterns, paths);
  }
}

fn gen_segment(rng: &mut SplitMix64) -> String {
  const ATOMS: &[&str] = &["a", "b", "c", "foo", "bar", "0", "9", "x", ".rs", ".ts", "_t", ".env", ".hidden", " ", "my file", "café", "日本語", "🦀"];
  let parts = 1 + rng.next_usize(3);
  let mut out = String::new();
  for _ in 0..parts {
    out.push_str(rng.choose(ATOMS));
  }
  out
}

fn gen_path(rng: &mut SplitMix64) -> String {
  if rng.next_usize(20) == 0 {
    return String::new();
  }
  let lead_slash = rng.next_usize(8) == 0;
  let segs = 1 + rng.next_usize(4);
  let mut out = String::new();
  if lead_slash {
    out.push('/');
  }
  for i in 0..segs {
    if i > 0 {
      if rng.next_usize(8) == 0 {
        out.push_str("//");
      } else {
        out.push('/');
      }
    }
    out.push_str(&gen_segment(rng));
  }
  out
}

fn gen_pattern_piece(rng: &mut SplitMix64, allow_brace: bool) -> String {
  match rng.next_usize(if allow_brace { 14 } else { 13 }) {
    0 => (*rng.choose(&["a", "b", "c", "foo", "bar", "x", ".rs", ".ts", "_t", "0", "9", ".env", ".hidden", " ", "my file", "café", "日本語", "🦀"])).to_owned(),
    1 => "*".to_owned(),
    2 => "?".to_owned(),
    3 => "[a-c]".to_owned(),
    4 => "[!0-9]".to_owned(),
    5 => "[0-9a-b]".to_owned(),
    6 => r"\*".to_owned(),
    7 => r"\?".to_owned(),
    8 => ".rs".to_owned(),
    9 => "[abc".to_owned(),
    10 => "[!0-9".to_owned(),
    11 => "{a,b".to_owned(),
    12 => "{foo".to_owned(),
    _ => {
      let a = gen_pattern_piece(rng, false);
      let b = gen_pattern_piece(rng, false);
      format!("{{{a},{b}}}")
    }
  }
}

fn gen_pattern(rng: &mut SplitMix64) -> String {
  // Include dedicated generators for GlobMatcher fast paths as well as arbitrary compositions.
  match rng.next_usize(10) {
    0 => format!("**/*.{}", rng.choose(&["rs", "ts", "md", "txt"])),
    1 => format!("**/*.{{{},{}}}", rng.choose(&["rs", "ts"]), rng.choose(&["md", "txt", "rs"])),
    2 => format!("**/{}/**", rng.choose(&["a", "foo", "bar", "x", ".hidden", "café", "my file"])),
    3 => format!("{}/**", rng.choose(&["a", "foo", "a/b", "café", "a//b"])),
    4 => format!("{}*{}", rng.choose(&["a", "foo/", "", ".env", "café/"]), rng.choose(&[".rs", ".ts", "b", "", "🦀"])),
    _ => {
      let segs = 1 + rng.next_usize(3);
      let mut out = String::new();
      if rng.next_usize(6) == 0 {
        out.push('/');
      }
      for s in 0..segs {
        if s > 0 {
          if rng.next_usize(8) == 0 {
            out.push_str("//");
          } else {
            out.push('/');
          }
        }
        if rng.next_usize(4) == 0 {
          out.push_str("**");
        } else {
          let pieces = 1 + rng.next_usize(3);
          for _ in 0..pieces {
            out.push_str(&gen_pattern_piece(rng, true));
          }
        }
      }
      out
    }
  }
}

#[test]
fn differential_glob_seeded_randomized_corpora() {
  const SEEDS: &[u64] =
    &[0x1111_2222_3333_4444, 0xabcd_ef01_2345_6789, 0xfeed_face_cafe_beef, 0x0bad_f00d_dead_c0de, 0x0123_4567_89ab_cdef, 0x9999_8888_7777_6666, 0x2468_ace0_1357_9bdf, 0xc0ff_ee00_1234_5678];

  for &seed in SEEDS {
    let mut rng = SplitMix64::new(seed);
    let paths: Vec<String> = (0..50).map(|_| gen_path(&mut rng)).collect();
    let path_refs: Vec<&str> = paths.iter().map(String::as_str).collect();

    for case_idx in 0..100 {
      let pat_count = 1 + rng.next_usize(3);
      let owned_pats: Vec<String> = (0..pat_count).map(|_| gen_pattern(&mut rng)).collect();
      let pat_refs: Vec<&str> = owned_pats.iter().map(String::as_str).collect();
      assert_glob_parity(seed, case_idx, &pat_refs, &path_refs);
    }
  }
}
