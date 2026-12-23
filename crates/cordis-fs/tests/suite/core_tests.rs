use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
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
  assert_eq!(nested.confinement_root(&u("file:///a/b/f.txt"), FsPermissionSet::READ), Some(u("file:///a")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/c/f.txt"), FsPermissionSet::READ), Some(u("file:///a")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/f.txt"), FsPermissionSet::WRITE), Some(u("file:///a/b")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/c/f.txt"), FsPermissionSet::WRITE), Some(u("file:///a/b")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/f.txt"), FsPermissionSet::READ | FsPermissionSet::WRITE), Some(u("file:///a/b")));
  assert_eq!(nested.confinement_root(&u("file:///a/b/c/f.txt"), FsPermissionSet::ALL), Some(u("file:///a/b/c")));
}

#[cfg(all(feature = "local", unix, not(target_arch = "wasm32")))]
#[tokio::test]
async fn fs_policy_confinement_root_mixed_read_write_preserves_parent_read_root() {
  use std::os::unix::fs::symlink;

  let base = crate::common::TempDir::new("mixed-rw-confinement-root");
  let root = std::fs::canonicalize(base.path()).unwrap();
  let child = root.join("uploads");
  std::fs::create_dir_all(&child).unwrap();
  std::fs::write(root.join("shared.txt"), b"readable-from-parent").unwrap();
  symlink("../shared.txt", child.join("link_to_parent.txt")).unwrap();

  let root_url = Url::from_directory_path(&root).unwrap();
  let child_url = Url::from_directory_path(&child).unwrap();
  let link_url = child_url.join("link_to_parent.txt").unwrap();

  let policy = FsPolicy::compile(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ).with_rule(child_url.as_str(), FsPermissionSet::WRITE)).unwrap();
  let expected_root = Url::parse(root_url.as_str().trim_end_matches('/')).unwrap();
  let expected_child = Url::parse(child_url.as_str().trim_end_matches('/')).unwrap();

  assert_eq!(policy.confinement_root(&link_url, FsPermissionSet::READ), Some(expected_root));
  assert_eq!(policy.confinement_root(&link_url, FsPermissionSet::WRITE), Some(expected_child));

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(root_url.as_str(), FsPermissionSet::READ).with_rule(child_url.as_str(), FsPermissionSet::WRITE)).unwrap();

  // READ through child/link_to_parent.txt resolves under parent READ confinement root and succeeds.
  assert_eq!(scoped.read_bytes(link_url.clone(), None).await.expect("read under parent READ root"), b"readable-from-parent");

  // WRITE through child/link_to_parent.txt stays confined to child WRITE root and fails closed.
  let err = scoped.write_file(link_url, b"blocked".to_vec(), WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read(root.join("shared.txt")).unwrap(), b"readable-from-parent");
}

#[test]
fn watch_options_default_has_no_debounce_or_filter() {
  let opts = WatchOptions::default();
  assert!(opts.filter.is_none());
  assert!(opts.debounce_ms.is_none());
}

#[test]
fn emit_event_notifies_both_event_and_change_listeners_and_filters_tmp() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

  let ev_cb = Arc::clone(&events);
  let unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
  let ch_cb = Arc::clone(&changes);
  let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

  let file_url = Url::parse("file:///workspace/a.txt").unwrap();
  watcher.emit_event(WatchEvent { url: file_url.clone(), kind: WatchEventKind::Remove });

  // Temporary atomic write files are filtered out
  let tmp_url = Url::parse("file:///workspace/.cordis-0123456789ab.tmp").unwrap();
  watcher.emit_event(WatchEvent { url: tmp_url, kind: WatchEventKind::Create });

  assert_eq!(lock(&events).as_slice(), &[WatchEvent { url: file_url.clone(), kind: WatchEventKind::Remove }]);
  assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));

  // Unsubscribing on_event stops typed events while on_change stays active
  unsub_ev();
  let file2 = Url::parse("file:///workspace/b.txt").unwrap();
  watcher.emit_change(file2.clone());
  assert_eq!(lock(&events).len(), 1);
  assert_eq!(lock(&changes).as_slice(), &[file_url, file2]);

  // After dispose, no further events are delivered
  watcher.dispose();
  watcher.emit_event(WatchEvent { url: Url::parse("file:///workspace/c.txt").unwrap(), kind: WatchEventKind::Create });
  assert_eq!(lock(&changes).len(), 2);
}

#[test]
fn emit_event_excludes_directory_lifecycle_events_from_on_change() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));

  let ev_cb = Arc::clone(&events);
  let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
  let ch_cb = Arc::clone(&changes);
  let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

  let dir_url = Url::parse("file:///workspace/subdir").unwrap();
  let file_url = Url::parse("file:///workspace/subdir/file.txt").unwrap();

  let create_dir = WatchEvent { url: dir_url.clone(), kind: WatchEventKind::CreateDir };
  let create_file = WatchEvent { url: file_url.clone(), kind: WatchEventKind::Create };
  let remove_dir = WatchEvent { url: dir_url, kind: WatchEventKind::RemoveDir };

  assert!(create_dir.is_dir());
  assert!(!create_dir.is_file());
  assert!(create_file.is_file());
  assert!(!create_file.is_dir());
  assert!(remove_dir.is_dir());

  watcher.emit_event(create_dir.clone());
  watcher.emit_event(create_file.clone());
  watcher.emit_event(remove_dir.clone());

  assert_eq!(lock(&events).as_slice(), &[create_dir, create_file, remove_dir]);
  assert_eq!(lock(&changes).as_slice(), std::slice::from_ref(&file_url));
}

#[test]
fn unsubscribe_removes_all_four_hook_types_in_o1() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

  let change_hits = Arc::new(AtomicUsize::new(0));
  let event_hits = Arc::new(AtomicUsize::new(0));
  let ready_hits = Arc::new(AtomicUsize::new(0));
  let error_hits = Arc::new(AtomicUsize::new(0));

  let c = Arc::clone(&change_hits);
  let unsub_change = watcher.on_change(move |_| {
    c.fetch_add(1, Ordering::Relaxed);
  });
  let e = Arc::clone(&event_hits);
  let unsub_event = watcher.on_event(move |_| {
    e.fetch_add(1, Ordering::Relaxed);
  });
  let r = Arc::clone(&ready_hits);
  let unsub_ready = watcher.on_ready(move || {
    r.fetch_add(1, Ordering::Relaxed);
  });
  let err_c = Arc::clone(&error_hits);
  let unsub_error = watcher.on_error(move |_| {
    err_c.fetch_add(1, Ordering::Relaxed);
  });

  unsub_change();
  unsub_event();
  unsub_ready();
  unsub_error();

  watcher.emit_change(Url::parse("file:///workspace/x.txt").unwrap());
  watcher.emit_ready();
  watcher.emit_error(FsError::invalid_path(None, "missing"));

  assert_eq!(change_hits.load(Ordering::Relaxed), 0);
  assert_eq!(event_hits.load(Ordering::Relaxed), 0);
  assert_eq!(ready_hits.load(Ordering::Relaxed), 0);
  assert_eq!(error_hits.load(Ordering::Relaxed), 0);
  assert!(watcher.is_ready());

  // Late on_ready subscriber fires immediately once watcher is already ready.
  let late_hits = Arc::new(AtomicUsize::new(0));
  let l = Arc::clone(&late_hits);
  let unsub_late = watcher.on_ready(move || {
    l.fetch_add(1, Ordering::Relaxed);
  });
  assert_eq!(late_hits.load(Ordering::Relaxed), 1);
  unsub_late();
}

#[test]
fn dispose_marks_watcher_closed() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));
  assert!(!watcher.is_closed());
  watcher.dispose();
  assert!(watcher.is_closed());
}

#[test]
fn emit_event_drops_urls_denied_by_watcher_policy() {
  let root = Url::parse("file:///workspace/allowed/").unwrap();
  let policy = Arc::new(FsPolicy::compile(FsIntercept::allow(root.as_str(), FsPermissionSet::WATCH)).unwrap());
  let watcher = Arc::new(Watcher::new(root.clone(), WatchOptions::default()).with_policy(Some(Arc::clone(&policy))));
  assert!(watcher.policy().is_some());

  let events = Arc::new(Mutex::new(Vec::<WatchEvent>::new()));
  let changes = Arc::new(Mutex::new(Vec::<Url>::new()));
  let ev_cb = Arc::clone(&events);
  let _unsub_ev = watcher.on_event(move |ev| lock(&ev_cb).push(ev));
  let ch_cb = Arc::clone(&changes);
  let _unsub_ch = watcher.on_change(move |url| lock(&ch_cb).push(url));

  let allowed_file = Url::parse("file:///workspace/allowed/ok.txt").unwrap();
  let denied_file = Url::parse("file:///workspace/secret/leak.txt").unwrap();

  watcher.emit_event(WatchEvent { url: denied_file.clone(), kind: WatchEventKind::Create });
  watcher.emit_change(denied_file);
  watcher.emit_event(WatchEvent { url: allowed_file.clone(), kind: WatchEventKind::Create });

  assert_eq!(lock(&events).as_slice(), &[WatchEvent { url: allowed_file.clone(), kind: WatchEventKind::Create }]);
  assert_eq!(lock(&changes).as_slice(), &[allowed_file]);
}

struct ReentrantDropProbe {
  watcher: Arc<Watcher>,
  dropped: Arc<AtomicUsize>,
  unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl Drop for ReentrantDropProbe {
  fn drop(&mut self) {
    // Re-acquiring read and write locks on watcher.state would deadlock if dropped under lock.
    assert!(self.watcher.is_closed());
    if let Some(unsub) = lock(&self.unsub).take() {
      unsub();
    }
    self.dropped.fetch_add(1, Ordering::SeqCst);
  }
}

#[test]
fn dispose_drops_all_hook_maps_outside_write_lock() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));
  let dropped = Arc::new(AtomicUsize::new(0));

  let make_probe = || Arc::new(ReentrantDropProbe { watcher: Arc::clone(&watcher), dropped: Arc::clone(&dropped), unsub: Mutex::new(None) });

  let p_change = make_probe();
  let p_change_c = Arc::clone(&p_change);
  let u_change = watcher.on_change(move |_| {
    let _ = &p_change_c;
  });
  *lock(&p_change.unsub) = Some(u_change);
  drop(p_change);

  let p_event = make_probe();
  let p_event_c = Arc::clone(&p_event);
  let u_event = watcher.on_event(move |_| {
    let _ = &p_event_c;
  });
  *lock(&p_event.unsub) = Some(u_event);
  drop(p_event);

  let p_ready = make_probe();
  let p_ready_c = Arc::clone(&p_ready);
  let u_ready = watcher.on_ready(move || {
    let _ = &p_ready_c;
  });
  *lock(&p_ready.unsub) = Some(u_ready);
  drop(p_ready);

  let p_error = make_probe();
  let p_error_c = Arc::clone(&p_error);
  let u_error = watcher.on_error(move |_| {
    let _ = &p_error_c;
  });
  *lock(&p_error.unsub) = Some(u_error);
  drop(p_error);

  assert_eq!(dropped.load(Ordering::SeqCst), 0);
  watcher.dispose();
  assert_eq!(dropped.load(Ordering::SeqCst), 4);
}

#[test]
fn on_hooks_on_closed_watcher_are_noops_and_drop_outside_lock() {
  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));
  watcher.emit_ready();
  watcher.dispose();

  let dropped = Arc::new(AtomicUsize::new(0));
  let called = Arc::new(AtomicUsize::new(0));

  let make_probe = || ReentrantDropProbe { watcher: Arc::clone(&watcher), dropped: Arc::clone(&dropped), unsub: Mutex::new(None) };

  let c1 = Arc::clone(&called);
  let p1 = make_probe();
  let u1 = watcher.on_change(move |_| {
    let _ = &p1;
    c1.fetch_add(1, Ordering::SeqCst);
  });

  let c2 = Arc::clone(&called);
  let p2 = make_probe();
  let u2 = watcher.on_event(move |_| {
    let _ = &p2;
    c2.fetch_add(1, Ordering::SeqCst);
  });

  let c3 = Arc::clone(&called);
  let p3 = make_probe();
  let u3 = watcher.on_ready(move || {
    let _ = &p3;
    c3.fetch_add(1, Ordering::SeqCst);
  });

  let c4 = Arc::clone(&called);
  let p4 = make_probe();
  let u4 = watcher.on_error(move |_| {
    let _ = &p4;
    c4.fetch_add(1, Ordering::SeqCst);
  });

  assert_eq!(dropped.load(Ordering::SeqCst), 4);
  assert_eq!(called.load(Ordering::SeqCst), 0);

  u1();
  u2();
  u3();
  u4();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn concurrent_dispose_wakes_on_ready_oneshot_waiter() {
  use std::time::Duration;

  let root = Url::parse("file:///workspace/").unwrap();
  let watcher = Arc::new(Watcher::new(root, WatchOptions::default()));

  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let tx_cell = Mutex::new(Some(tx));
  let _unsub = watcher.on_ready(move || {
    if let Some(tx) = lock(&tx_cell).take() {
      let _ = tx.send(());
    }
  });

  assert!(!watcher.is_ready());
  assert!(!watcher.is_closed());

  let w_dispose = Arc::clone(&watcher);
  let handle = tokio::spawn(async move {
    tokio::task::yield_now().await;
    w_dispose.dispose();
  });

  let res = tokio::time::timeout(Duration::from_secs(2), rx).await.expect("on_ready oneshot waiter must wake when watcher disposes concurrently");
  assert!(res.is_err(), "disposing before emit_ready should drop sender and return RecvError");
  handle.await.unwrap();
}

#[test]
fn decode_percent_strict_result_valid_malformed_utf8_and_parity() {
  // Fast-path plain inputs (no `%`)
  let valid_cases = [
    ("", ""),
    ("plain", "plain"),
    ("plain+text", "plain+text"),
    ("café/résumé", "café/résumé"),
    // Valid ASCII percent-encoding (start, middle, end, mixed case, NUL)
    ("%20", " "),
    ("hello%20world%21", "hello world!"),
    ("%2f%2F%3a%3A", "//::"),
    ("a%00b", "a\0b"),
    // Valid multi-byte UTF-8 percent-encoding (upper/lower/mixed hex and mixed raw UTF-8)
    ("caf%C3%A9", "café"),
    ("caf%c3%a9", "café"),
    ("caf%C3%a9", "café"),
    ("%F0%9F%A6%80", "🦀"),
    ("héllo%20%E2%9C%93", "héllo ✓"),
  ];
  for (input, expected) in valid_cases {
    let res = decode_percent_strict_result(input);
    assert_eq!(res.as_deref(), Ok(expected), "input={input:?}");
    assert_eq!(decode_percent_strict(input), res.ok(), "parity for input={input:?}");
  }

  // Malformed `%` escapes (truncated, non-hex, malformed after invalid UTF-8 bytes)
  let malformed_cases = ["%", "bad%", "bad%2", "%20%", "bad%ZZ", "%2G", "%G2", "%%20", "%FF%2", "%FF%ZZ"];
  for input in malformed_cases {
    let res = decode_percent_strict_result(input);
    assert_eq!(res, Err("malformed percent-encoding"), "input={input:?}");
    assert_eq!(decode_percent_strict(input), None, "parity for input={input:?}");
  }

  // Valid `%XX` escapes that decode to invalid UTF-8 sequences
  let invalid_utf8_cases = ["%FF", "%FF%FE", "prefix%80suffix", "%C3%28", "%ED%A0%80"];
  for input in invalid_utf8_cases {
    let res = decode_percent_strict_result(input);
    assert_eq!(res, Err("invalid UTF-8"), "input={input:?}");
    assert_eq!(decode_percent_strict(input), None, "parity for input={input:?}");
  }
}

#[test]
fn native_fs_dtos_preserve_postcard_and_json_wire_compatibility() {
  use cordis_fs::{DirEntry, EntryType, Stats};

  let kind = WatchEventKind::CreateDir;
  assert_eq!(kind, cordis_fs::watcher::WatchEventKind::CreateDir);
  assert!(kind.is_dir());
  assert!(!kind.is_file());
  assert!(WatchEventKind::Modify.is_file());
  assert!(!WatchEventKind::Modify.is_dir());

  // EntryType must serialize as lowercase strings in JSON and round-trip via postcard.
  for (et, expected_json) in [(EntryType::File, "\"file\""), (EntryType::Directory, "\"directory\""), (EntryType::Symlink, "\"symlink\""), (EntryType::Other, "\"other\"")] {
    assert_eq!(serde_json::to_string(&et).unwrap(), expected_json);
    assert_eq!(serde_json::from_str::<EntryType>(expected_json).unwrap(), et);
    let bin = postcard::to_allocvec(&et).unwrap();
    assert_eq!(postcard::from_bytes::<EntryType>(&bin).unwrap(), et);
  }

  let entry = DirEntry { name: "hello.txt".into(), entry_type: EntryType::File };
  let entry_json = serde_json::to_string(&entry).unwrap();
  assert_eq!(entry_json, r#"{"name":"hello.txt","entry_type":"file"}"#);
  assert_eq!(serde_json::from_str::<DirEntry>(&entry_json).unwrap(), entry);
  assert_eq!(postcard::from_bytes::<DirEntry>(&postcard::to_allocvec(&entry).unwrap()).unwrap(), entry);

  let stats = Stats { entry_type: EntryType::File, size: 42, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(7), dev: Some(3), version: Some("v1".into()) };
  let stats_json = serde_json::to_string(&stats).unwrap();
  assert_eq!(stats_json, r#"{"entry_type":"file","size":42,"mtime_ms":1700000000000,"mode":420,"ino":7,"dev":3,"version":"v1"}"#);
  assert_eq!(serde_json::from_str::<Stats>(&stats_json).unwrap(), stats);
  assert_eq!(postcard::from_bytes::<Stats>(&postcard::to_allocvec(&stats).unwrap()).unwrap(), stats);

  for wk in [WatchEventKind::Create, WatchEventKind::Modify, WatchEventKind::Remove, WatchEventKind::Any, WatchEventKind::CreateDir, WatchEventKind::RemoveDir] {
    let j = serde_json::to_string(&wk).unwrap();
    assert_eq!(serde_json::from_str::<WatchEventKind>(&j).unwrap(), wk);
    assert_eq!(postcard::from_bytes::<WatchEventKind>(&postcard::to_allocvec(&wk).unwrap()).unwrap(), wk);
  }
}

#[test]
fn fs_policy_confinement_root_stops_at_shallowest_grant_for_nested_and_file_rules() {
  let u = |s: &str| Url::parse(s).unwrap();

  // Parent grants READ, child grants READ | WRITE:
  // READ must stop at parent (/sandbox); WRITE and READ | WRITE must confine to child (/sandbox/sub).
  let nested = FsPolicy::compile(FsIntercept::allow("file:///sandbox/", FsPermissionSet::READ).with_rule("file:///sandbox/sub/", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(nested.confinement_root(&u("file:///sandbox/sub/link"), FsPermissionSet::READ), Some(u("file:///sandbox")));
  assert_eq!(nested.confinement_root(&u("file:///sandbox/sub/up_link"), FsPermissionSet::WRITE), Some(u("file:///sandbox/sub")));
  assert_eq!(nested.confinement_root(&u("file:///sandbox/sub/up_link"), FsPermissionSet::READ | FsPermissionSet::WRITE), Some(u("file:///sandbox/sub")));

  // Overlapping directory READ + single-file READ | WRITE:
  // READ stops at directory root; WRITE confines to the file root.
  let dir_plus_file =
    FsPolicy::compile(FsIntercept::allow("file:///sandbox/", FsPermissionSet::READ).with_rule("file:///sandbox/config.toml", FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();
  assert_eq!(dir_plus_file.confinement_root(&u("file:///sandbox/config.toml"), FsPermissionSet::READ), Some(u("file:///sandbox")));
  assert_eq!(dir_plus_file.confinement_root(&u("file:///sandbox/config.toml"), FsPermissionSet::WRITE), Some(u("file:///sandbox/config.toml")));
  assert_eq!(dir_plus_file.confinement_root(&u("file:///sandbox/config.toml"), FsPermissionSet::READ | FsPermissionSet::WRITE), Some(u("file:///sandbox/config.toml")));
}
