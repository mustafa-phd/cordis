use cordis_fs::*;
use url::Url;

#[test]
fn path_normalization_posix_windows_unc_and_segments() {
  let file_base = Url::parse("file:///workspace/app/").unwrap();
  assert_eq!(resolve_path("foo/bar.txt", Some(&file_base)).unwrap().as_str(), "file:///workspace/app/foo/bar.txt");
  assert_eq!(resolve_path("../baz/", Some(&file_base)).unwrap().as_str(), "file:///workspace/baz/");
  assert_eq!(resolve_path("/etc/hosts", Some(&file_base)).unwrap().as_str(), "file:///etc/hosts");
  assert_eq!(resolve_path(r"C:\Users\app\a.txt", Some(&file_base)).unwrap().as_str(), "file:///C:/Users/app/a.txt");
  assert_eq!(resolve_path(r"\\server\share\dir\file.txt", Some(&file_base)).unwrap().as_str(), "file://server/share/dir/file.txt");
  // Special characters in path names are percent-encoded
  assert_eq!(resolve_path(["a#b?c%d.txt", r"x\y"], Some(&file_base)).unwrap().as_str(), "file:///workspace/app/a%23b%3Fc%25d.txt/x%5Cy");
  // `is_url` requires >= 2-char scheme so `C:\foo` is not a URL
  assert!(!is_url(r"C:\foo"));
  assert!(is_url("memory:///a.txt"));
  assert!(is_url("s3://bucket/key"));
  // Segments reject empty, `.`, `..`, and `/`
  assert_eq!(resolve_path(["a/b"], Some(&file_base)).unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(resolve_path([".."], Some(&file_base)).unwrap_err().code, FsErrorCode::InvalidPath);
  // `assert_location` rejects query, fragment, and `%2F`
  let bad_q = Url::parse("memory:///a.txt?x=1").unwrap();
  assert_eq!(assert_location(&bad_q).unwrap_err().code, FsErrorCode::InvalidPath);
  let bad_f = Url::parse("memory:///a.txt#frag").unwrap();
  assert_eq!(assert_location(&bad_f).unwrap_err().code, FsErrorCode::InvalidPath);
  let bad_sep = Url::parse("memory:///a%2Fb.txt").unwrap();
  assert_eq!(assert_location(&bad_sep).unwrap_err().code, FsErrorCode::InvalidPath);
}

#[test]
fn glob_filter_matches_and_negates() {
  let filter = WatchFilter::Patterns(vec!["src/**/*.ts".to_owned(), "!src/**/*.spec.ts".to_owned()]);
  let pred = create_filter(&filter).unwrap();
  assert!(pred("src", true));
  assert!(pred("src/a.ts", false));
  assert!(pred("src/nested/b.ts", false));
  assert!(!pred("src/a.spec.ts", false));
  assert!(!pred("lib/b.ts", false));

  // Escaping root fails with InvalidPath
  let bad = WatchFilter::Patterns(vec!["../outside".to_owned()]);
  assert_eq!(create_filter(&bad).err().expect("expected InvalidPath").code, FsErrorCode::InvalidPath);
}

#[test]
fn postcard_serialization_roundtrip() {
  let stats = Stats { entry_type: EntryType::File, size: 42, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(12345), dev: Some(99), version: Some("rev-7".to_owned()) };
  let encoded = postcard::to_allocvec(&stats).unwrap();
  let decoded: Stats = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, stats);

  let err = FsError::new(FsErrorCode::VersionMismatch, Some(Url::parse("memory:///a.txt").unwrap()), "mismatch");
  let encoded_err = postcard::to_allocvec(&err).unwrap();
  let decoded_err: FsError = postcard::from_bytes(&encoded_err).unwrap();
  assert_eq!(decoded_err, err);

  let write_opts = WriteOptions { append: true, ..WriteOptions::default() };
  let decoded_wo: WriteOptions = postcard::from_bytes(&postcard::to_allocvec(&write_opts).unwrap()).unwrap();
  assert_eq!(decoded_wo, write_opts);

  let caps = Capabilities { append: true, ..Capabilities::default() };
  let decoded_caps: Capabilities = postcard::from_bytes(&postcard::to_allocvec(&caps).unwrap()).unwrap();
  assert_eq!(decoded_caps, caps);
}

#[test]
fn display_includes_url_when_present() {
  let url = Url::parse("file:///workspace/missing.txt").unwrap();
  let err = FsError::new(FsErrorCode::NotFound, Some(url), "No such file or directory");
  assert_eq!(err.to_string(), "FsError(NotFound, file:///workspace/missing.txt): No such file or directory");
}

#[test]
fn display_omits_url_when_none() {
  let err = FsError::new(FsErrorCode::InvalidPath, None, "path is invalid");
  assert_eq!(err.to_string(), "FsError(InvalidPath): path is invalid");
}

#[test]
fn display_keeps_consistent_header_when_message_mentions_url() {
  let url = Url::parse("memory:///a.txt").unwrap();
  let err = FsError::new(FsErrorCode::VersionMismatch, Some(url.clone()), format!("expected version \"v1\" at {url}, found no entry"));
  assert_eq!(err.to_string(), "FsError(VersionMismatch, memory:///a.txt): expected version \"v1\" at memory:///a.txt, found no entry");
}

#[test]
fn intercept_denied_display_serialization_and_distinction_from_permission_denied() {
  assert_ne!(FsErrorCode::InterceptDenied, FsErrorCode::PermissionDenied);
  assert_eq!(FsErrorCode::InterceptDenied.to_string(), "InterceptDenied");

  let url = Url::parse("file:///workspace/secret.env").unwrap();
  let err = FsError::intercept_denied(Some(url.clone()), "blocked by intercept policy");
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url(), Some(&url));
  assert_eq!(err.to_string(), "FsError(InterceptDenied, file:///workspace/secret.env): blocked by intercept policy");

  let encoded = postcard::to_allocvec(&err).unwrap();
  let decoded: FsError = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, err);
  assert_eq!(decoded.code, FsErrorCode::InterceptDenied);
}

#[test]
fn permission_set_bitflags_and_ops() {
  let rw = FsPermissionSet::READ | FsPermissionSet::WRITE;
  assert!(rw.contains(FsPermissionSet::READ));
  assert!(rw.contains(FsPermissionSet::WRITE));
  assert!(!rw.contains(FsPermissionSet::WATCH));
  assert_eq!(rw & FsPermissionSet::READ_WATCH, FsPermissionSet::READ);
  assert!(FsPermissionSet::NONE.is_empty());
  assert_eq!(FsPermissionSet::from_bits_truncate(0xFF), FsPermissionSet::ALL);
}

#[test]
fn prefix_trie_enforces_segment_boundaries_and_schemes() {
  let intercept =
    FsIntercept::allow("file:///workspace/public", FsPermissionSet::READ).with_rule("file:///workspace/public/uploads/", FsPermissionSet::WRITE).with_scheme("memory", FsPermissionSet::READ_WATCH);
  let policy = FsPolicy::compile(intercept).unwrap();

  let pub_file = Url::parse("file:///workspace/public/index.html").unwrap();
  let pub_dir = Url::parse("file:///workspace/public").unwrap();
  let sibling_file = Url::parse("file:///workspace/public2/index.html").unwrap();
  let upload_file = Url::parse("file:///workspace/public/uploads/a.bin").unwrap();
  let mem_file = Url::parse("memory:///data/item.json").unwrap();

  assert!(policy.permits(&pub_file, FsPermissionSet::READ));
  assert!(!policy.permits(&pub_file, FsPermissionSet::WRITE));
  assert!(policy.permits(&pub_dir, FsPermissionSet::READ));
  assert!(!policy.permits(&sibling_file, FsPermissionSet::READ));
  assert!(policy.permits(&upload_file, FsPermissionSet::READ));
  assert!(policy.permits(&upload_file, FsPermissionSet::WRITE));
  assert!(policy.permits(&upload_file, FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert!(!policy.permits(&upload_file, FsPermissionSet::WATCH));
  assert!(policy.permits(&mem_file, FsPermissionSet::READ));
  assert!(policy.permits(&mem_file, FsPermissionSet::WATCH));
  assert!(!policy.permits(&mem_file, FsPermissionSet::WRITE));
}

#[test]
fn nested_intersection_never_widens_parent() {
  let outer = FsIntercept::allow("file:///workspace/", FsPermissionSet::READ | FsPermissionSet::WRITE);
  let inner = FsIntercept::allow("file:///workspace/docs/", FsPermissionSet::READ).with_rule("file:///etc/", FsPermissionSet::ALL).with_scheme("memory", FsPermissionSet::ALL);

  let merged = outer.intersect(&inner);
  let policy = FsPolicy::compile(merged).unwrap();

  let doc = Url::parse("file:///workspace/docs/readme.md").unwrap();
  let root_file = Url::parse("file:///workspace/secret.txt").unwrap();
  let etc_file = Url::parse("file:///etc/hosts").unwrap();
  let mem_file = Url::parse("memory:///a.txt").unwrap();

  assert!(policy.permits(&doc, FsPermissionSet::READ));
  assert!(!policy.permits(&doc, FsPermissionSet::WRITE));
  assert!(!policy.permits(&root_file, FsPermissionSet::READ));
  assert!(!policy.permits(&etc_file, FsPermissionSet::READ));
  assert!(!policy.permits(&mem_file, FsPermissionSet::READ));

  // Reversed order (narrow outer, wide inner) also stays narrow.
  let reversed = inner.intersect(&outer);
  let rev_policy = FsPolicy::compile(reversed).unwrap();
  assert!(rev_policy.permits(&doc, FsPermissionSet::READ));
  assert!(!rev_policy.permits(&doc, FsPermissionSet::WRITE));
  assert!(!rev_policy.permits(&root_file, FsPermissionSet::READ));
  assert!(!rev_policy.permits(&etc_file, FsPermissionSet::READ));
}

#[test]
fn invalid_prefix_rejected_on_compile() {
  let bad = FsIntercept::allow("not a valid url", FsPermissionSet::READ);
  let err = FsPolicy::compile(bad).unwrap_err();
  assert_eq!(err.code, FsErrorCode::InvalidPath);
}

#[test]
fn write_and_transfer_options_sync_defaults_and_roundtrip() {
  assert!(!WriteOptions::default().sync);
  assert!(!TransferOptions::default().sync);

  for sync in [false, true] {
    let wo = WriteOptions { exclusive: true, mode: Some(0o600), atomic: true, if_match: Some("v1".to_owned()), append: false, sync };
    let decoded_wo: WriteOptions = postcard::from_bytes(&postcard::to_allocvec(&wo).unwrap()).unwrap();
    assert_eq!(decoded_wo, wo);

    let to = TransferOptions { exclusive: false, atomic: true, mode: Some(0o644), if_match: Some("v2".to_owned()), append: true, sync };
    let decoded_to: TransferOptions = postcard::from_bytes(&postcard::to_allocvec(&to).unwrap()).unwrap();
    assert_eq!(decoded_to, to);
  }

  // Legacy payloads omitting `sync` deserialize cleanly via `#[serde(default)]`.
  use serde::Deserialize;
  use serde::de::value::{Error as ValueError, MapDeserializer};

  let legacy_wo = MapDeserializer::<_, ValueError>::new([("exclusive", false), ("atomic", true)].into_iter());
  let decoded_legacy_wo = WriteOptions::deserialize(legacy_wo).unwrap();
  assert!(decoded_legacy_wo.atomic);
  assert!(!decoded_legacy_wo.append);
  assert!(!decoded_legacy_wo.sync);

  let legacy_to = MapDeserializer::<_, ValueError>::new([("exclusive", true), ("atomic", false)].into_iter());
  let decoded_legacy_to = TransferOptions::deserialize(legacy_to).unwrap();
  assert!(decoded_legacy_to.exclusive);
  assert!(!decoded_legacy_to.append);
  assert!(!decoded_legacy_to.sync);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn collect_stream_moves_single_chunk_without_copy_and_concatenates_multi_chunk() {
  use futures_util::stream;

  // Empty stream returns empty Vec without error.
  let empty = collect_stream(empty_stream()).await.unwrap();
  assert!(empty.is_empty());

  // Single-chunk stream moves the original Vec buffer directly (same heap pointer & capacity).
  let original = vec![42u8; 4096];
  let orig_ptr = original.as_ptr();
  let orig_cap = original.capacity();
  let collected = collect_stream(bytes_stream(original)).await.unwrap();
  assert_eq!(collected.len(), 4096);
  assert_eq!(collected.as_ptr(), orig_ptr, "single-chunk collect_stream must move Vec without copying");
  assert_eq!(collected.capacity(), orig_cap);

  // Leading empty chunk followed by a single data chunk still moves the data chunk without copy.
  let payload = vec![7u8; 1024];
  let payload_ptr = payload.as_ptr();
  let s: ByteStream = Box::pin(stream::iter(vec![Ok(Vec::new()), Ok(payload)]));
  let collected = collect_stream(s).await.unwrap();
  assert_eq!(collected.len(), 1024);
  assert_eq!(collected.as_ptr(), payload_ptr);

  // Multi-chunk stream concatenates in exact order.
  let s: ByteStream = Box::pin(stream::iter(vec![Ok(b"hello ".to_vec()), Ok(b"cordis".to_vec()), Ok(b"!".to_vec())]));
  assert_eq!(collect_stream(s).await.unwrap(), b"hello cordis!");

  // Error propagation stops immediately and returns the error.
  let s: ByteStream = Box::pin(stream::iter(vec![Ok(b"ok".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "boom"))]));
  assert_eq!(collect_stream(s).await.unwrap_err().code, FsErrorCode::Unknown);
}

#[test]
fn fs_policy_lookup_accuracy_overlapping_siblings_and_nested_intersections() {
  let intercept = FsIntercept::allow("file:///workspace/", FsPermissionSet::READ)
    .with_rule("file:///workspace/sub/", FsPermissionSet::WRITE)
    .with_rule("file:///workspace/sub/deep/", FsPermissionSet::WATCH)
    .with_rule("file:///workspace/exact", FsPermissionSet::READ_WATCH)
    .with_scheme("memory", FsPermissionSet::READ);
  let policy = FsPolicy::compile(intercept).unwrap();

  let u = |s: &str| Url::parse(s).unwrap();

  // Overlapping prefixes accumulate permissions.
  assert!(policy.permits(&u("file:///workspace/a.txt"), FsPermissionSet::READ));
  assert!(!policy.permits(&u("file:///workspace/a.txt"), FsPermissionSet::WRITE));
  assert!(policy.permits(&u("file:///workspace/sub/b.txt"), FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert!(!policy.permits(&u("file:///workspace/sub/b.txt"), FsPermissionSet::WATCH));
  assert!(policy.permits(&u("file:///workspace/sub/deep/c.txt"), FsPermissionSet::ALL));

  // Sibling prefix boundaries must not collide.
  assert!(policy.permits(&u("file:///workspace/sub2/x.txt"), FsPermissionSet::READ));
  assert!(!policy.permits(&u("file:///workspace/sub2/x.txt"), FsPermissionSet::WRITE));
  assert!(!policy.permits(&u("file:///workspace/sub-other/x.txt"), FsPermissionSet::WRITE));
  assert!(!policy.permits(&u("file:///workspace/sub!/x.txt"), FsPermissionSet::WRITE));
  assert!(!policy.permits(&u("file:///workspace2/a.txt"), FsPermissionSet::READ));
  assert!(policy.permits(&u("file:///workspace/exact"), FsPermissionSet::READ_WATCH));
  assert!(policy.permits(&u("file:///workspace/exact/"), FsPermissionSet::READ_WATCH));
  assert!(!policy.permits(&u("file:///workspace/exact2"), FsPermissionSet::WATCH));

  // Root URL prefix `file:///` covers all file URLs.
  let root_pol = FsPolicy::compile(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
  assert!(root_pol.permits(&u("file:///"), FsPermissionSet::READ));
  assert!(root_pol.permits(&u("file:///etc/hosts"), FsPermissionSet::READ));
  assert!(!root_pol.permits(&u("memory:///a.txt"), FsPermissionSet::READ));

  // Catch-all and scheme-only rules compose with prefix rules.
  let mixed = FsPolicy::compile(FsIntercept::allow("", FsPermissionSet::READ).with_scheme("memory", FsPermissionSet::WATCH).with_rule("memory:///rw/", FsPermissionSet::WRITE)).unwrap();
  assert!(mixed.permits(&u("file:///any"), FsPermissionSet::READ));
  assert!(!mixed.permits(&u("file:///any"), FsPermissionSet::WATCH));
  assert!(mixed.permits(&u("memory:///any"), FsPermissionSet::READ_WATCH));
  assert!(mixed.permits(&u("memory:///rw/item"), FsPermissionSet::ALL));

  // Nested intersection with overlapping rules stays narrow.
  let outer = FsIntercept::allow("file:///workspace/", FsPermissionSet::READ | FsPermissionSet::WRITE).with_rule("file:///workspace/sub/", FsPermissionSet::WATCH);
  let inner = FsIntercept::allow("file:///workspace/sub/", FsPermissionSet::READ | FsPermissionSet::WATCH);
  let narrowed = FsPolicy::compile(outer.intersect(&inner)).unwrap();
  assert!(narrowed.permits(&u("file:///workspace/sub/a.txt"), FsPermissionSet::READ_WATCH));
  assert!(!narrowed.permits(&u("file:///workspace/sub/a.txt"), FsPermissionSet::WRITE));
  assert!(!narrowed.permits(&u("file:///workspace/root.txt"), FsPermissionSet::READ));
}

#[test]
fn fs_policy_lookup_scales_sublinearly_with_many_rules() {
  let mut intercept = FsIntercept::deny_all();
  for i in 0..5_000usize {
    intercept = intercept.with_rule(format!("file:///tenants/tenant_{i:05}/data/"), FsPermissionSet::READ);
  }
  intercept = intercept.with_rule("file:///tenants/tenant_04999/data/uploads/", FsPermissionSet::WRITE);
  let policy = FsPolicy::compile(intercept).unwrap();

  let hit = Url::parse("file:///tenants/tenant_04999/data/uploads/report.bin").unwrap();
  let sibling = Url::parse("file:///tenants/tenant_04999/data2/report.bin").unwrap();
  let miss = Url::parse("file:///tenants/tenant_99999/data/report.bin").unwrap();

  assert!(policy.permits(&hit, FsPermissionSet::READ | FsPermissionSet::WRITE));
  assert!(!policy.permits(&hit, FsPermissionSet::WATCH));
  assert!(!policy.permits(&sibling, FsPermissionSet::READ));
  assert!(!policy.permits(&miss, FsPermissionSet::READ));

  let start = std::time::Instant::now();
  for _ in 0..2_000 {
    assert!(policy.permits(&hit, FsPermissionSet::READ | FsPermissionSet::WRITE));
    assert!(!policy.permits(&miss, FsPermissionSet::READ));
  }
  let elapsed = start.elapsed();
  #[cfg(not(debug_assertions))]
  assert!(elapsed.as_millis() < 100, "4,000 policy lookups across 5,000 rules took too long: {elapsed:?}");
  #[cfg(debug_assertions)]
  let _ = elapsed;
}

#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
#[tokio::test]
async fn fs_policy_confinement_root_selects_tightest_overlapping_rule() {
  use std::os::unix::fs::symlink;
  use std::sync::Arc;

  let base = crate::common::TempDir::new("policy-confinement-root");
  let root = std::fs::canonicalize(base.path()).unwrap();
  let sub = root.join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  std::fs::write(root.join("parent_secret.txt"), b"parent").unwrap();
  std::fs::write(sub.join("ok.txt"), b"ok").unwrap();
  symlink("../parent_secret.txt", sub.join("up_link")).unwrap();

  let root_url = Url::from_directory_path(&root).unwrap();
  let sub_url = Url::from_directory_path(&sub).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  // Outer grants READ on root/, inner grants WRITE on sub/.
  // A WRITE on sub/up_link must be confined to sub/ (NOT root/), blocking ../parent_secret.txt.
  let scoped = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ).with_rule(sub_url.as_str(), FsPermissionSet::WRITE)).unwrap();

  let err = scoped.file(sub_url.join("up_link").unwrap()).unwrap().write("blocked", WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read_to_string(root.join("parent_secret.txt")).unwrap(), "parent");
}

#[test]
fn fs_policy_root_prefixes_isolate_authorities_and_preserve_confinement_root() {
  let u = |s: &str| Url::parse(s).unwrap();

  // `memory:///` permits empty-authority root and its descendants, but blocks cross-host URLs.
  let mem_root = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ)).unwrap();
  assert!(mem_root.permits(&u("memory:///"), FsPermissionSet::READ));
  assert!(mem_root.permits(&u("memory:///allowed/file.txt"), FsPermissionSet::READ));
  assert!(!mem_root.permits(&u("memory://other-host/secret"), FsPermissionSet::READ));
  assert!(!mem_root.permits(&u("memory://other-host/"), FsPermissionSet::READ));
  assert!(!mem_root.permits(&u("memory://other-host"), FsPermissionSet::READ));

  // `file:///` permits local root and its descendants, blocks cross-host URLs,
  // and returns `Some(file:///)` from `confinement_root`.
  let file_root = FsPolicy::compile(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
  assert!(file_root.permits(&u("file:///"), FsPermissionSet::READ));
  assert!(file_root.permits(&u("file:///etc/hosts"), FsPermissionSet::READ));
  assert!(!file_root.permits(&u("file://evil.com/secret"), FsPermissionSet::READ));
  assert!(!file_root.permits(&u("file://evil.com/"), FsPermissionSet::READ));
  assert_eq!(file_root.confinement_root(&u("file:///etc/hosts"), FsPermissionSet::READ), Some(u("file:///")));
  assert_eq!(file_root.confinement_root(&u("file:///"), FsPermissionSet::READ), Some(u("file:///")));
  assert_eq!(file_root.confinement_root(&u("file://evil.com/secret"), FsPermissionSet::READ), None);

  // Host-qualified root `memory://host/` only matches that host, not sibling hosts or empty-host root.
  let host_root = FsPolicy::compile(FsIntercept::allow("memory://host/", FsPermissionSet::READ)).unwrap();
  assert!(host_root.permits(&u("memory://host/"), FsPermissionSet::READ));
  assert!(host_root.permits(&u("memory://host"), FsPermissionSet::READ));
  assert!(host_root.permits(&u("memory://host/data/item.txt"), FsPermissionSet::READ));
  assert!(!host_root.permits(&u("memory://host2/data/item.txt"), FsPermissionSet::READ));
  assert!(!host_root.permits(&u("memory://other-host/data/item.txt"), FsPermissionSet::READ));
  assert!(!host_root.permits(&u("memory:///data/item.txt"), FsPermissionSet::READ));

  // `FsIntercept::intersect` preserves authority isolation for root prefixes.
  let cross_host_intersect = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ).intersect(&FsIntercept::allow("memory://other-host/secret/", FsPermissionSet::READ))).unwrap();
  assert!(!cross_host_intersect.permits(&u("memory://other-host/secret/file.txt"), FsPermissionSet::READ));
  assert!(!cross_host_intersect.permits(&u("memory:///secret/file.txt"), FsPermissionSet::READ));

  let same_host_intersect = FsPolicy::compile(FsIntercept::allow("memory:///", FsPermissionSet::READ).intersect(&FsIntercept::allow("memory:///sub/", FsPermissionSet::READ))).unwrap();
  assert!(same_host_intersect.permits(&u("memory:///sub/file.txt"), FsPermissionSet::READ));
  assert!(!same_host_intersect.permits(&u("memory:///other.txt"), FsPermissionSet::READ));
  assert!(!same_host_intersect.permits(&u("memory://other-host/sub/file.txt"), FsPermissionSet::READ));
}

#[test]
fn fs_policy_trie_unrestricted_scheme_nested_and_confinement_semantics() {
  let u = |s: &str| Url::parse(s).unwrap();

  let unrestricted = FsPolicy::compile(FsIntercept::unrestricted()).unwrap();
  assert!(unrestricted.permits(&u("file:///anything/at/all"), FsPermissionSet::ALL));
  assert_eq!(unrestricted.confinement_root(&u("file:///anything/at/all"), FsPermissionSet::READ), None);

  let deny_all = FsPolicy::compile(FsIntercept::deny_all()).unwrap();
  assert!(!deny_all.permits(&u("file:///a"), FsPermissionSet::READ));
  assert!(deny_all.permits(&u("file:///a"), FsPermissionSet::NONE));
  assert_eq!(deny_all.confinement_root(&u("file:///a"), FsPermissionSet::READ), None);

  let scheme_wide = FsPolicy::compile(FsIntercept::deny_all().with_scheme("file", FsPermissionSet::READ)).unwrap();
  assert!(scheme_wide.permits(&u("file:///any/path"), FsPermissionSet::READ));
  assert!(!scheme_wide.permits(&u("file:///any/path"), FsPermissionSet::WRITE));
  assert_eq!(scheme_wide.confinement_root(&u("file:///any/path"), FsPermissionSet::READ), None);

  let nested =
    FsPolicy::compile(FsIntercept::allow("file:///a/", FsPermissionSet::READ).with_rule("file:///a/b/", FsPermissionSet::WRITE).with_rule("file:///a/b/c/", FsPermissionSet::WATCH)).unwrap();
  assert_eq!(nested.confinement_root(&u("file:///a/f.txt"), FsPermissionSet::READ), Some(u("file:///a")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/f.txt"), FsPermissionSet::WRITE), Some(u("file:///a/b")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/f.txt"), FsPermissionSet::READ | FsPermissionSet::WRITE), Some(u("file:///a/b")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/c/f.txt"), FsPermissionSet::ALL), Some(u("file:///a/b/c")));
}
