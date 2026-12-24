use std::collections::BTreeMap;

use cordis_fs::env::{
  EnvConfig, EnvError, EnvMap, EnvParseDiagnosticKind, expand_env, is_sensitive_key, parse_dotenv, parse_dotenv_with_diagnostics,
  parser::{MAX_EXPANDED_ENTRIES, MAX_EXPANDED_VALUE_BYTES, MAX_EXPANSION_DEPTH, MAX_TOTAL_EXPANDED_BYTES, MAX_TOTAL_EXPANSION_STEPS},
  push_str_capped, try_resolve_env_files,
};

#[test]
fn env_path_validation_rejects_traversal_nul_windows_unc_drive_and_mode_injection() {
  let empty_penv = BTreeMap::new();

  // Traversal, absolute, Windows/UNC, drive-letter, backslash, and NUL attempts in env_dir
  let bad_dirs = [
    "..", "../", "../outside", "a/../b", "a/b/..", "./../secret", "/", "///", "/etc", "/etc/cordis", "//server/share", "//server/share/sub", r"sub\dir", r"..\secret", r"\etc\passwd",
    r"\\server\share", r"\\?\C:\Windows\System32", r"\\.\pipe\cordis", "C:", "c:", "C:foo", "c:foo/bar", "C:/Windows/System32", r"C:\Windows\System32", "Z:/secret", "\0", "sub\0dir", "sub/\0",
  ];
  for bad in bad_dirs {
    let cfg = EnvConfig { env_dir: Some(bad.into()), ..Default::default() };
    assert!(matches!(try_resolve_env_files(&cfg, &empty_penv), Err(EnvError::Config(_))), "env_dir={bad:?} must be rejected");
  }

  // Same hostile inputs plus empty/whitespace in explicit env_file_path
  let bad_files = [
    "", "   ", "\t\n", "..", "../.env", "a/../.env", "a/b/../../.env", "./../.env", "/", "/etc/passwd", "//server/share/.env", r"dir\.env", r"..\.env", r"\\server\share\.env", r"\\?\C:\secret\.env",
    r"\\.\pipe\env", "C:", "C:.env", "d:.env", "C:/secret/.env", r"D:\secret\.env", "\0", ".env\0", "sub/\0.env",
  ];
  for bad in bad_files {
    let cfg = EnvConfig { env_file_path: vec![bad.into()], ..Default::default() };
    assert!(matches!(try_resolve_env_files(&cfg, &empty_penv), Err(EnvError::Config(_))), "env_file_path={bad:?} must be rejected");
  }

  // Mode injection via config.mode AND via process_env["CORDIS_ENV"]
  let bad_modes = ["..", "../prod", "a..b", "dev/prod", r"dev\prod", "/prod", "prod\0", "\0", r"\\server\share"];
  for bad in bad_modes {
    let cfg = EnvConfig { mode: Some(bad.into()), ..Default::default() };
    assert!(matches!(try_resolve_env_files(&cfg, &empty_penv), Err(EnvError::Config(_))), "config.mode={bad:?} must be rejected");

    let injected_penv = BTreeMap::from([("CORDIS_ENV".into(), bad.into())]);
    assert!(matches!(try_resolve_env_files(&EnvConfig::default(), &injected_penv), Err(EnvError::Config(_))), "CORDIS_ENV={bad:?} must be rejected");
  }

  // Boundary normalizations for benign env_dir values
  for neutral in [None, Some(""), Some("   "), Some("."), Some("./")] {
    let cfg = EnvConfig { env_dir: neutral.map(str::to_string), ..Default::default() };
    let files = try_resolve_env_files(&cfg, &empty_penv).unwrap();
    assert_eq!(files, vec!["./.env", "./.env.local", "./.env.development", "./.env.development.local"]);
  }
}

#[test]
fn env_dangerous_keys_sensitive_redaction_and_boundary_parsing() {
  // Every sensitive marker must be detected and redacted in EnvMap::Debug
  let sensitive_keys =
    ["app_secret", "AUTH_TOKEN", "db_password", "user_passwd", "rsa_private_key", "gcp_credential", "basic_auth", "stripe_api_key", "aws_access_key", "jwt_signing_key", "kms_encryption_key"];
  let mut map = BTreeMap::new();
  for (idx, k) in sensitive_keys.iter().enumerate() {
    assert!(is_sensitive_key(k), "expected sensitive key: {k:?}");
    map.insert((*k).to_string(), format!("super-sensitive-val-{idx}"));
  }
  map.insert("PUBLIC_HOST".into(), "localhost".into());
  let env_map = EnvMap::new(map);
  assert!(!env_map.is_empty());
  assert_eq!(env_map.get("PUBLIC_HOST"), Some("localhost"));
  assert_eq!(env_map.as_map().len(), sensitive_keys.len() + 1);
  let dbg = format!("{env_map:?}");
  for idx in 0..sensitive_keys.len() {
    assert!(!dbg.contains(&format!("super-sensitive-val-{idx}")), "secret leaked in Debug: {dbg}");
  }
  assert!(dbg.contains("[REDACTED]") && dbg.contains("localhost"));

  // Empty & boundary parser inputs: empty, whitespace/comments, CRLF/CR, diagnostics, duplicate override
  assert!(parse_dotenv("").is_empty());
  assert!(parse_dotenv("   \n\t\n# comment only\r\n").is_empty());
  let parsed = parse_dotenv_with_diagnostics("export A=1\r\nB: two # trailing\rC=\nA=override\nBAD\n=no_key\nBAD KEY=x\nQ='unclosed\n", Some(".env"));
  let pairs: Vec<_> = parsed.entries.iter().map(|e| (e.key.as_str(), e.value.as_str())).collect();
  assert_eq!(pairs, vec![("A", "override"), ("B", "two"), ("C", ""), ("Q", "unclosed\n")]);
  let kinds: Vec<_> = parsed.diagnostics.iter().map(|d| d.kind).collect();
  assert_eq!(kinds, vec![EnvParseDiagnosticKind::MissingSeparator, EnvParseDiagnosticKind::InvalidKey, EnvParseDiagnosticKind::InvalidKey, EnvParseDiagnosticKind::UnclosedQuote]);

  // push_str_capped boundary behavior (zero cap, exact cap, multi-byte UTF-8 truncation)
  let mut out = String::new();
  assert!(push_str_capped(&mut out, "abc", Some(0)));
  assert!(out.is_empty());
  assert!(push_str_capped(&mut out, "éé", Some(3))); // 'é' is 2 UTF-8 bytes -> must stop at 2 bytes
  assert_eq!(out, "é");
  let mut exact = String::new();
  assert!(push_str_capped(&mut exact, "abcd", Some(4)));
  assert_eq!(exact, "abcd");

  // Expansion bounds: cycles, depth limit, blowup cap
  let self_cycle = vec![("SELF".into(), "${SELF}".into())];
  assert_eq!(expand_env(&self_cycle, &BTreeMap::new()).get("SELF").map(String::as_str), Some(""));
  let deep: Vec<_> = (0..=(MAX_EXPANSION_DEPTH + 4)).map(|i| (format!("D{i}"), format!("${{D{}}}", i + 1))).chain(std::iter::once((format!("D{}", MAX_EXPANSION_DEPTH + 5), "end".into()))).collect();
  assert_eq!(expand_env(&deep, &BTreeMap::new()).get("D0").map(String::as_str), Some(""));
  let mut exp_bomb = vec![("B0".into(), "z".repeat(512))];
  for i in 1..=20 {
    exp_bomb.push((format!("B{i}"), format!("${{B{p}}}${{B{p}}}", p = i - 1)));
  }
  assert!(expand_env(&exp_bomb, &BTreeMap::new())["B20"].len() <= MAX_EXPANDED_VALUE_BYTES);
}

#[test]
fn env_unmatched_open_brace_linear_time_and_total_budgets() {
  use std::time::{Duration, Instant};

  // 1. Unmatched `${` repeated 50,000 times with a trailing `}` must complete in linear time (not O(N^2)).
  let n = 50_000usize;
  let hostile = format!("{}}}", "${".repeat(n));
  let start = Instant::now();
  let expanded = expand_env(&[("HOSTILE".into(), hostile)], &BTreeMap::new());
  let elapsed = start.elapsed();
  assert!(elapsed < Duration::from_secs(2), "expand_env took too long on unmatched ${{ with trailing }}: {elapsed:?}");
  assert_eq!(expanded["HOSTILE"], "${".repeat(n - 1));

  // Mixed unmatched outer `${` and matched inner `${INNER}` preserves outer prefix and expands inner.
  let mixed = format!("{}prefix_${{INNER}}", "${".repeat(10_000));
  let mixed_out = expand_env(&[("INNER".into(), "ok".into()), ("MIXED".into(), mixed)], &BTreeMap::new());
  assert_eq!(mixed_out["MIXED"], format!("{}prefix_ok", "${".repeat(10_000)));

  // 2. Total expanded bytes across all keys must stay bounded by MAX_TOTAL_EXPANDED_BYTES.
  let mut entries = vec![("BASE".into(), "x".repeat(MAX_EXPANDED_VALUE_BYTES))];
  for i in 0..64 {
    entries.push((format!("K{i}"), "${BASE}".into()));
  }
  let budgeted = expand_env(&entries, &BTreeMap::new());
  let total_bytes: usize = budgeted.values().map(String::len).sum();
  assert!(total_bytes <= MAX_TOTAL_EXPANDED_BYTES, "total expanded bytes {total_bytes} exceeded budget {MAX_TOTAL_EXPANDED_BYTES}");

  // 3. Entry-count cap bounds the number of expanded keys.
  let many: Vec<(String, String)> = (0..(MAX_EXPANDED_ENTRIES + 500)).map(|i| (format!("E{i}"), "v".into())).collect();
  let capped = expand_env(&many, &BTreeMap::new());
  assert!(capped.len() <= MAX_EXPANDED_ENTRIES, "expanded entry count {} exceeded cap {MAX_EXPANDED_ENTRIES}", capped.len());

  // 4. Shared global expansion step budget across keys prevents per-key reset amplification.
  // Build many small cyclic diamonds (each key burns ~500 steps without memoizing, well under
  // per-key MAX_EXPANSION_STEPS, so only the shared global MAX_TOTAL_EXPANSION_STEPS cap stops later keys).
  let num_groups = (MAX_TOTAL_EXPANSION_STEPS / 500) + 32;
  let mut stepped = Vec::with_capacity(num_groups * 12);
  for g in 0..num_groups {
    // Each K{g} triggers a 9-level binary diamond ending in a cycle back to K{g} (2^9 - 1 = 511 steps, unmemoized)
    // plus a tail leaf `${LEAF{g}}` that only resolves while global steps remain.
    stepped.push((format!("K{g}"), format!("${{G{g}_0}}${{LEAF{g}}}")));
    for d in 0..8 {
      stepped.push((format!("G{g}_{d}"), format!("${{G{g}_{n}}}${{G{g}_{n}}}", n = d + 1)));
    }
    stepped.push((format!("G{g}_8"), format!("${{K{g}}}")));
    stepped.push((format!("LEAF{g}"), "resolved".into()));
  }
  let stepped_out = expand_env(&stepped, &BTreeMap::new());
  let resolved_count = (0..num_groups).filter(|g| stepped_out.get(&format!("K{g}")).is_some_and(|v| v == "resolved")).count();
  assert!(resolved_count > 0 && resolved_count < num_groups, "expected shared global step budget to cap resolutions across keys, got {resolved_count}/{num_groups}");
}

#[test]
fn env_child_expansion_bounded_by_total_expanded_bytes() {
  // Child expansions triggered inside conditional modifiers (${K:+...}) must charge the global
  // total_bytes budget and cap per-child output so repeated references cannot bypass MAX_TOTAL_EXPANDED_BYTES.
  let big = "a".repeat(MAX_EXPANDED_VALUE_BYTES);
  let mut entries = vec![("BIG".into(), big)];
  for i in 0..64 {
    entries.push((format!("REF{i}"), "${BIG:+ok}".into()));
  }
  let out = expand_env(&entries, &BTreeMap::new());
  let total_bytes: usize = out.values().map(String::len).sum();
  assert!(total_bytes <= MAX_TOTAL_EXPANDED_BYTES, "total bytes {total_bytes} exceeded {MAX_TOTAL_EXPANDED_BYTES}");

  // Tainted (cyclic) child expansion referencing large values must also stay strictly bounded.
  let mut cyclic = vec![("SEED".into(), "b".repeat(MAX_EXPANDED_VALUE_BYTES))];
  for i in 0..32 {
    cyclic.push((format!("C{i}"), format!("${{C{i}:-}}${{SEED:+x}}")));
  }
  let cyclic_out = expand_env(&cyclic, &BTreeMap::new());
  let cyclic_bytes: usize = cyclic_out.values().map(String::len).sum();
  assert!(cyclic_bytes <= MAX_TOTAL_EXPANDED_BYTES, "cyclic total bytes {cyclic_bytes} exceeded {MAX_TOTAL_EXPANDED_BYTES}");
}

#[cfg(not(target_arch = "wasm32"))]
mod native_security {
  use std::collections::BTreeMap;
  use std::io::{ErrorKind, Read as _, Write as _};
  use std::path::Path;

  use cordis_fs::env::{DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvValueSource, FileReader, FsFileReader, load_env_from_files, load_env_with_config, read_bounded_regular_file};
  use cordis_fs::{
    ConfineError, SafeOpenOptions, canonicalize_confined, canonicalize_under_canon_root, create_dir_all_leaf_nofollow, create_dir_all_nofollow, ensure_parent, has_traversal_or_abs,
    is_symlink_io_error, non_empty_parent, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir, parent_dir_or_dot,
    read_bounded_bytes, read_bounded_bytes_async, read_bounded_bytes_display, read_bounded_bytes_in_dir, read_bounded_bytes_nofollow, read_bounded_string, read_bounded_string_async,
    read_bounded_string_display, read_bounded_string_in_dir, read_bounded_string_nofollow, resolve_relative_path,
  };

  #[cfg(unix)]
  use crate::common::ModeRestore;
  use crate::common::TempDir;

  #[test]
  fn fs_file_reader_and_env_loader_enforce_confinement_prefix_and_readonly() {
    let base = TempDir::new("env-sec-base");
    let outside = TempDir::new("env-sec-outside");
    let _outside_secret = outside.write("secret.env", b"SECRET=escaped\n");
    base.write(".env", b"CORDIS_SAFE=from_file\nCORDIS_OVERRIDE=from_file\nLD_PRELOAD=/tmp/evil.so\nPATH=/evil/bin\nOTHER_KEY=hidden\n");
    base.write("empty.env", b"");
    base.write("exact.env", b"12345");
    base.write("bad_utf8.env", [0xff, 0xfe, 0xfd]);
    base.mkdir("subdir");

    let reader = FsFileReader::new(base.path());

    // Traversal, absolute, UNC forward-slash, and NUL byte rejections
    for bad in ["..", "../secret.env", "subdir/../../secret.env", "./../secret.env", "/", "/etc/passwd", "//server/share/.env", "\0", ".env\0", "subdir/\0.env"] {
      assert!(matches!(reader.read_to_string(bad), Err(EnvError::PermissionDenied(_))), "FsFileReader must deny {bad:?}");
    }

    // Empty path and directory-as-file rejected as non-regular file
    for non_reg in ["", ".", "subdir", "subdir/"] {
      assert!(matches!(reader.read_to_string(non_reg), Err(EnvError::Io(_))), "FsFileReader must reject directory/empty {non_reg:?}");
    }

    // Missing file and invalid UTF-8
    assert!(matches!(reader.read_to_string("does_not_exist.env"), Err(EnvError::NotFound(_))));
    assert!(matches!(reader.read_to_string("bad_utf8.env"), Err(EnvError::Io(_))));

    // Boundary sizes on read_bounded_regular_file: 0-byte file with max=0, exact limit, limit+1
    let empty_path = base.join("empty.env");
    let exact_path = base.join("exact.env");
    assert_eq!(read_bounded_regular_file(&empty_path, &empty_path, 0).unwrap(), "");
    assert_eq!(read_bounded_regular_file(&exact_path, &exact_path, 5).unwrap(), "12345");
    assert!(matches!(read_bounded_regular_file(&exact_path, &exact_path, 4), Err(EnvError::Io(ref m)) if m.contains("exceeds maximum allowed size")));
    assert!(matches!(read_bounded_regular_file(&exact_path, &exact_path, 0), Err(EnvError::Io(ref m)) if m.contains("exceeds maximum allowed size")));

    // Real non-mocked load_env_with_config: process_env precedence, dangerous key stripping, prefix allowlist
    let penv = BTreeMap::from([("CORDIS_OVERRIDE".into(), "from_proc".into()), ("PROC_ONLY".into(), "denied_by_prefix".into())]);
    let loaded = load_env_with_config(&reader, &penv, &EnvConfig::default()).unwrap();
    assert_eq!(loaded.env.get("CORDIS_OVERRIDE"), Some("from_proc"));
    assert_eq!(loaded.sources.get("CORDIS_OVERRIDE"), Some(&EnvValueSource::ProcessEnv));
    assert_eq!(loaded.env.get("CORDIS_SAFE"), Some("from_file"));

    // Prefix allowlist denies non-matching keys from both file and process_env
    let pref_cfg = EnvConfig { env_prefix: vec!["CORDIS_".into()], ..Default::default() };
    let pref_loaded = load_env_with_config(&reader, &penv, &pref_cfg).unwrap();
    assert_eq!(pref_loaded.env.get("CORDIS_SAFE"), Some("from_file"));
    assert_eq!(pref_loaded.env.get("CORDIS_OVERRIDE"), Some("from_proc"));
    assert_eq!(pref_loaded.env.get("OTHER_KEY"), None);
    assert_eq!(pref_loaded.env.get("PROC_ONLY"), None);
    assert!(!pref_loaded.sources.contains_key("OTHER_KEY") && !pref_loaded.sources.contains_key("PROC_ONLY"));

    // Empty-string prefix fails closed (does not act as wildcard)
    let empty_pref_cfg = EnvConfig { env_prefix: vec!["".into()], ..Default::default() };
    let denied_all = load_env_with_config(&reader, &penv, &empty_pref_cfg).unwrap();
    assert!(denied_all.env.is_empty());
    assert!(denied_all.file_keys.is_empty());
    assert!(denied_all.sources.is_empty());

    // Explicit empty files list fails with Config error
    assert!(matches!(load_env_from_files(&reader, &penv, &[], true, &EnvConfig::default()), Err(EnvError::Config(_))));

    // Oversized file exceeding DEFAULT_MAX_ENV_FILE_BYTES rejected
    let _oversized = base.write("huge.env", vec![b'X'; DEFAULT_MAX_ENV_FILE_BYTES + 1]);
    assert!(matches!(reader.read_to_string("huge.env"), Err(EnvError::Io(ref m)) if m.contains("exceeds maximum allowed size")));
  }

  #[tokio::test]
  async fn confine_and_safe_open_negative_and_boundary_invariants() {
    let parent = TempDir::new("confine-parent");
    let base = parent.mkdir("root");
    let _sibling = parent.mkdir("root_sibling"); // Prefix-confusion sibling directory!
    let sibling_secret = parent.write("root_sibling/secret.txt", b"sibling-secret");
    let nested = parent.mkdir("root/sub");
    let reg = parent.write("root/sub/data.txt", b"abcdef");
    let empty = parent.write("root/empty.txt", b"");
    let bad_utf8 = parent.write("root/bad.bin", [0x80, 0xff]);

    // 1. has_traversal_or_abs
    for bad in ["..", "../", "../a", "a/../b", "a/b/..", "/", "/abs/path", "//unc/share"] {
      assert!(has_traversal_or_abs(Path::new(bad)), "expected traversal/abs for {bad:?}");
    }
    for ok in ["", ".", "./a", "a/b", "..hidden", "a..b"] {
      assert!(!has_traversal_or_abs(Path::new(ok)), "expected relative for {ok:?}");
    }

    // 2. non_empty_parent, parent_dir_or_dot, resolve_relative_path, ensure_parent
    assert_eq!(non_empty_parent(Path::new("")), None);
    assert_eq!(non_empty_parent(Path::new("file.txt")), None);
    assert_eq!(non_empty_parent(Path::new("/")), None);
    assert_eq!(non_empty_parent(Path::new("a/b")), Some(Path::new("a")));
    assert_eq!(parent_dir_or_dot(Path::new("")), Path::new("."));
    assert_eq!(parent_dir_or_dot(Path::new("file.txt")), Path::new("."));
    assert_eq!(parent_dir_or_dot(Path::new("a/b")), Path::new("a"));
    assert_eq!(resolve_relative_path(&base, "sub/data.txt"), base.join("sub/data.txt"));
    assert_eq!(resolve_relative_path(&base, &sibling_secret), sibling_secret);
    let deep_target = base.join("created_parent/leaf.txt");
    ensure_parent(&deep_target).unwrap();
    assert!(base.join("created_parent").is_dir());

    // 3. canonicalize_confined & canonicalize_under_canon_root: sibling-prefix confusion, allow_equal, missing base/target, NUL
    let canon_base = std::fs::canonicalize(&base).unwrap();
    assert!(matches!(canonicalize_confined(&base, &sibling_secret, true), Err(ConfineError::Escapes)));
    assert!(matches!(canonicalize_under_canon_root(&canon_base, &sibling_secret, true), Err(ConfineError::Escapes)));
    assert!(matches!(canonicalize_confined(&base, &base.join("../root_sibling/secret.txt"), true), Err(ConfineError::Escapes)));
    assert!(matches!(canonicalize_confined(&base, &base, false), Err(ConfineError::Escapes)));
    assert_eq!(canonicalize_confined(&base, &base, true).unwrap(), canon_base);
    assert!(matches!(canonicalize_confined(&base.join("no_such_base"), &reg, true), Err(ConfineError::BaseIo(_))));
    assert!(matches!(canonicalize_confined(&base, &base.join("no_such_file"), true), Err(ConfineError::TargetIo(_))));
    assert!(matches!(canonicalize_confined(&base, Path::new(&format!("{}/bad\0file", base.display())), true), Err(ConfineError::TargetIo(_))));

    // 4. Bounded read boundaries (0, exact, +1, invalid UTF-8, directory, NUL)
    assert_eq!(read_bounded_bytes(&empty, 0).unwrap(), b"");
    assert_eq!(read_bounded_string(&empty, 0).unwrap(), "");
    assert_eq!(read_bounded_bytes(&reg, 6).unwrap(), b"abcdef");
    assert_eq!(read_bounded_string_nofollow(&reg, 6).unwrap(), "abcdef");
    assert_eq!(read_bounded_bytes_async(&reg, 6).await.unwrap(), b"abcdef");
    assert_eq!(read_bounded_string_async(&reg, 6).await.unwrap(), "abcdef");
    assert_eq!(read_bounded_bytes(&reg, 5).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_bytes_display(&reg, Path::new("virt/x"), 5).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_string_display(&reg, Path::new("virt/x"), 5).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_bytes_nofollow(&reg, 5).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_bytes_async(&reg, 5).await.unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_string(&bad_utf8, 16).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_string_nofollow(&bad_utf8, 16).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_string_async(&bad_utf8, 16).await.unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_bytes(&nested, 16).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(read_bounded_bytes_nofollow(&nested, 16).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert!(read_bounded_bytes(Path::new(&format!("{}/bad\0.txt", base.display())), 16).is_err());
    assert!(read_bounded_bytes_nofollow(Path::new(&format!("{}/bad\0.txt", base.display())), 16).is_err());

    // 5. safe_open traversal, empty/non-file suffixes, NUL, and read-only / no-clobber enforcement
    let anchor = open_dir_nofollow(&base).unwrap();
    for bad in ["", ".", "..", "sub/data.txt/", "sub/data.txt/.", "sub/data.txt/.."] {
      assert_eq!(open_file_nofollow(Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
      assert_eq!(open_file_nofollow_in(&base, Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
      assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
      assert_eq!(open_file_leaf_nofollow(Path::new(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(open_dir_nofollow(Path::new("")).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(open_dir_leaf_nofollow(Path::new("")).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(create_dir_all_nofollow(Path::new(""), None).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(create_dir_all_leaf_nofollow(Path::new(""), None).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(open_dir_nofollow(&base.join("../root_sibling")).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(create_dir_all_nofollow(&base.join("../escaped_dir"), None).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert!(!parent.join("escaped_dir").exists());
    assert_eq!(open_file_nofollow_in_dir(&anchor, &sibling_secret, SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new("../root_sibling/secret.txt"), SafeOpenOptions::read_only()).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert!(open_file_nofollow_in_dir(&anchor, Path::new("bad\0.txt"), SafeOpenOptions::read_only()).is_err());

    // Read-only FD enforcement: writing to a file opened with SafeOpenOptions::read_only() must fail
    let mut ro_file = open_file_nofollow_in_dir(&anchor, Path::new("sub/data.txt"), SafeOpenOptions::read_only()).unwrap();
    let mut content = String::new();
    ro_file.read_to_string(&mut content).unwrap();
    assert_eq!(content, "abcdef");
    assert!(ro_file.write_all(b"tamper").is_err(), "read_only handle must reject writes");
    assert_eq!(std::fs::read(&reg).unwrap(), b"abcdef");

    // write_create_new refuses to clobber an existing file
    assert_eq!(open_file_nofollow_in_dir(&anchor, Path::new("sub/data.txt"), SafeOpenOptions::write_create_new()).unwrap_err().kind(), ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&reg).unwrap(), b"abcdef");

    // CapDir-anchored bounded reads enforce size limit and reject traversal
    assert_eq!(read_bounded_bytes_in_dir(&anchor, Path::new("sub/data.txt"), Path::new("virt/data.txt"), 6).unwrap(), b"abcdef");
    assert_eq!(read_bounded_string_in_dir(&anchor, Path::new("sub/data.txt"), Path::new("virt/data.txt"), 6).unwrap(), "abcdef");
    assert_eq!(read_bounded_bytes_in_dir(&anchor, Path::new("sub/data.txt"), Path::new("virt/data.txt"), 5).unwrap_err().kind(), ErrorKind::InvalidData);
    assert_eq!(read_bounded_string_in_dir(&anchor, Path::new("../root_sibling/secret.txt"), Path::new("virt/escape"), 64).unwrap_err().kind(), ErrorKind::InvalidInput);

    // ensure_parent rejects '..' traversal without creating escaped directories
    assert!(ensure_parent(&base.join("../escaped_parent/leaf.txt")).is_err());
    assert!(!parent.join("escaped_parent").exists());

    // is_symlink_io_error returns false for ordinary NotFound on non-symlink paths
    let nf_err = open_file_nofollow_in_dir(&anchor, Path::new("sub/missing.txt"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(!is_symlink_io_error(&nf_err, &anchor, Path::new("sub/missing.txt")));
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn unix_symlink_escape_fifo_and_readonly_permissions_enforcement() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    use std::time::Duration;

    let base = TempDir::new("unix-env-confine-base");
    let outside = TempDir::new("unix-env-confine-out");
    let outside_secret = outside.write("secret.env", b"OUTSIDE_SECRET=leaked\n");
    let nested = base.mkdir("nested");
    let nested_env = base.write("nested/ok.env", b"NESTED_OK=1\n");

    // Symlinks: leaf escape, dir escape, chained escape, dangling, and in-root dir/file links
    let leaf_escape = base.symlink(&outside_secret, "escape_leaf.env");
    let _dir_escape = base.symlink(outside.path(), "escape_dir");
    let _chained_escape = base.symlink(&leaf_escape, "chained_escape.env");
    let _dangling = base.symlink(outside.join("dangling_target.env"), "dangling.env");
    let in_dir_link = base.symlink(&nested, "in_dir_link");
    let _in_file_link = base.symlink(&nested_env, "in_file_link.env");

    // FIFO inside base
    let fifo = base.join("pipe.env");
    assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());

    // 1. FsFileReader rejects all escaping symlinks, dangling symlinks, and FIFOs without hanging
    let reader = FsFileReader::new(base.path());
    for bad in ["escape_leaf.env", "escape_dir/secret.env", "chained_escape.env", "dangling.env", "in_file_link.env", "in_dir_link/ok.env"] {
      assert!(matches!(reader.read_to_string(bad), Err(EnvError::PermissionDenied(_))), "expected PermissionDenied for {bad:?}");
    }

    let reader_for_fifo = reader.clone();
    let fifo_err =
      tokio::time::timeout(Duration::from_secs(2), tokio::task::spawn_blocking(move || reader_for_fifo.read_to_string("pipe.env"))).await.expect("FsFileReader hung on FIFO").unwrap().unwrap_err();
    assert!(matches!(fifo_err, EnvError::Io(_)), "expected Io error for FIFO, got {fifo_err:?}");

    // 2. confine & safe_open symlink escape and nofollow enforcement
    assert!(matches!(canonicalize_confined(base.path(), &base.join("chained_escape.env"), true), Err(ConfineError::Escapes)));
    assert!(read_bounded_bytes_nofollow(&in_dir_link.join("ok.env"), 64).is_err());
    assert!(read_bounded_string_nofollow(&base.join("in_file_link.env"), 64).is_err());

    // ensure_parent must reject intermediate symlinks without creating directories outside
    assert!(ensure_parent(&base.join("escape_dir/should_not_exist/leaf.txt")).is_err());
    assert!(!outside.join("should_not_exist").exists());
    assert!(ensure_parent(&base.join("in_dir_link/via_symlink/leaf.txt")).is_err());
    assert!(!nested.join("via_symlink").exists());

    // open_dir_leaf_nofollow: permits symlinked ancestor, rejects leaf symlink and regular file
    assert!(open_dir_leaf_nofollow(&in_dir_link).is_err());
    assert!(open_dir_leaf_nofollow(&nested_env).is_err());
    let deep_real = base.mkdir("nested/child_dir");
    assert!(open_dir_leaf_nofollow(&in_dir_link.join("child_dir")).is_ok());
    assert!(deep_real.is_dir());

    // is_symlink_io_error detects both leaf and intermediate symlink rejections
    let anchor = open_dir_nofollow(base.path()).unwrap();
    let leaf_err = open_file_nofollow_in_dir(&anchor, Path::new("escape_leaf.env"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(is_symlink_io_error(&leaf_err, &anchor, Path::new("escape_leaf.env")));
    let dir_err = open_file_nofollow_in_dir(&anchor, Path::new("escape_dir/secret.env"), SafeOpenOptions::read_only()).unwrap_err();
    assert!(is_symlink_io_error(&dir_err, &anchor, Path::new("escape_dir/secret.env")));

    // Dangling symlink with append_create must NOT create target outside
    let dang_target = outside.join("must_not_create.env");
    let dang_link = base.symlink(&dang_target, "dang_create.env");
    assert!(open_file_nofollow(&dang_link, SafeOpenOptions::append_create()).is_err());
    assert!(!dang_target.exists());

    // 4. Read-only file & directory enforcement (0o444 file inside 0o555 dir)
    let ro_dir = base.mkdir("readonly_dir");
    let ro_file = base.write("readonly_dir/.env", b"READONLY_KEY=ok\n");
    std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o444)).unwrap();
    let _restore_file = ModeRestore(ro_file.clone(), 0o644);
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _restore_dir = ModeRestore(ro_dir.clone(), 0o755);

    let ro_reader = FsFileReader::new(&ro_dir);
    assert_eq!(ro_reader.read_to_string(".env").unwrap(), "READONLY_KEY=ok\n");
    assert_eq!(read_bounded_string_nofollow(&ro_file, 64).unwrap(), "READONLY_KEY=ok\n");

    // Unreadable file (0o000) returns PermissionDenied when not running as root
    let uid_out = Command::new("id").arg("-u").output().expect("id -u");
    let uid: u32 = String::from_utf8_lossy(&uid_out.stdout).trim().parse().unwrap_or(0);
    if uid != 0 {
      let no_read = base.write("secret_000.env", b"TOP_SECRET=1\n");
      std::fs::set_permissions(&no_read, std::fs::Permissions::from_mode(0o000)).unwrap();
      let _restore_no_read = ModeRestore(no_read.clone(), 0o644);
      assert!(matches!(reader.read_to_string("secret_000.env"), Err(EnvError::PermissionDenied(_))));
      assert_eq!(open_file_nofollow(&ro_file, SafeOpenOptions::append_create()).unwrap_err().kind(), ErrorKind::PermissionDenied);
    }
  }

  #[test]
  fn expand_env_empty_process_override_wins_before_after_and_posix_ops() {
    use cordis_fs::env::{expand_env, parse_dotenv};
    use std::collections::BTreeMap;

    let raw = "\
BEFORE=$FOO
BEFORE_DEF=${FOO:-fallback}
BEFORE_UNSET=${FOO-fallback}
BEFORE_ALT_COLON=${FOO:+alt}
BEFORE_ALT=${FOO+alt}
FOO=from_dotenv
AFTER=$FOO
AFTER_DEF=${FOO:-fallback}
AFTER_UNSET=${FOO-fallback}
AFTER_ALT_COLON=${FOO:+alt}
AFTER_ALT=${FOO+alt}
SELF=$SELF:suffix
USE_SELF=prefix:${SELF}:end
";
    let parsed = parse_dotenv(raw);
    let mut process_env = BTreeMap::new();
    process_env.insert("FOO".into(), String::new());
    process_env.insert("SELF".into(), String::new());

    let expanded = expand_env(&parsed, &process_env);
    assert_eq!(expanded.get("FOO").map(String::as_str), Some(""));
    assert_eq!(expanded.get("BEFORE").map(String::as_str), Some(""));
    assert_eq!(expanded.get("AFTER").map(String::as_str), Some(""));
    assert_eq!(expanded.get("BEFORE_DEF").map(String::as_str), Some("fallback"));
    assert_eq!(expanded.get("AFTER_DEF").map(String::as_str), Some("fallback"));
    assert_eq!(expanded.get("BEFORE_UNSET").map(String::as_str), Some(""));
    assert_eq!(expanded.get("AFTER_UNSET").map(String::as_str), Some(""));
    assert_eq!(expanded.get("BEFORE_ALT_COLON").map(String::as_str), Some(""));
    assert_eq!(expanded.get("AFTER_ALT_COLON").map(String::as_str), Some(""));
    assert_eq!(expanded.get("BEFORE_ALT").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("AFTER_ALT").map(String::as_str), Some("alt"));
    assert_eq!(expanded.get("SELF").map(String::as_str), Some(""));
    assert_eq!(expanded.get("USE_SELF").map(String::as_str), Some("prefix::end"));
  }
}
