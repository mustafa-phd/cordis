use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_fs::entry::{FileTimes, MkdirOptions, RemoveOptions, StatOptions, WriteOptions};
use cordis_fs::error::{FsError, FsErrorCode};
use cordis_fs::fs::Fs;
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
use cordis_fs::provider::{Capabilities, FsProvider, OpContext, SupportedOps};
use cordis_fs::watcher::WatchOptions;
use url::Url;

use crate::common::TestProvider;

fn assert_not_supported(err: FsError, expected_url: &str, prefix: &str, op: &str) {
  assert_eq!(err.code, FsErrorCode::NotSupported);
  assert_eq!(err.url().map(Url::as_str), Some(expected_url));
  assert_eq!(err.message, format!("the provider mounted at {prefix} does not support {op}()"));
}

#[tokio::test]
async fn unsupported_returning_ops_report_exact_error() {
  let fs = Fs::new();
  let _guard = fs.mount("mock:", TestProvider::new(SupportedOps::default()).arc()).unwrap();

  let err = fs.file("mock:///a").unwrap().stream(None).err().unwrap();
  assert_not_supported(err, "mock:///a", "mock:", "read");

  let err = fs.file("mock:///a").unwrap().write(b"hello".to_vec(), WriteOptions::default()).await.unwrap_err();
  assert_not_supported(err, "mock:///a", "mock:", "write");

  let err = fs.rename("mock:///from", "mock:///to").await.unwrap_err();
  assert_not_supported(err, "mock:///from", "mock:", "rename");

  let err = fs.remove("mock:///a", RemoveOptions::default()).await.unwrap_err();
  assert_not_supported(err, "mock:///a", "mock:", "remove");

  let err = fs.stat("mock:///a", StatOptions::default()).await.unwrap_err();
  assert_not_supported(err, "mock:///a", "mock:", "stat");

  let err = fs.readdir("mock:///dir").await.unwrap_err();
  assert_not_supported(err, "mock:///dir/", "mock:", "readdir");

  let err = fs.mkdir("mock:///dir", MkdirOptions::default()).await.unwrap_err();
  assert_not_supported(err, "mock:///dir", "mock:", "mkdir");

  let err = fs.watch("mock:///a", WatchOptions::default()).err().unwrap();
  assert_not_supported(err, "mock:///a", "mock:", "watch");

  let err = fs.truncate("mock:///a", 0).await.unwrap_err();
  assert_not_supported(err, "mock:///a", "mock:", "truncate");

  let err = fs.set_times("mock:///a", FileTimes::default()).await.unwrap_err();
  assert_not_supported(err, "mock:///a", "mock:", "set_times");
}

#[test]
fn reroute_watchers_emits_not_supported_error() {
  let fs = Fs::new();
  let first_guard = fs.mount("mock:", TestProvider::new(SupportedOps { watch: true, ..SupportedOps::default() }).arc()).unwrap();

  let watcher = fs.watch("mock:///watched", WatchOptions::default()).unwrap();
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_clone = Arc::clone(&errors);
  let _unsub = watcher.on_error(move |err| {
    lock(&errors_clone).push(err);
  });

  drop(first_guard);

  let _second_guard = fs.mount("mock:", TestProvider::new(SupportedOps::default()).arc()).unwrap();

  let captured = lock(&errors);
  assert_eq!(captured.len(), 1);
  assert_not_supported(captured[0].clone(), "mock:///watched", "mock:", "watch");
}

#[tokio::test]
async fn mount_table_routes_catch_all_scheme_and_nested_url_prefixes_with_boundaries() {
  let fs = Fs::new();

  // Catch-all matches everything and blocks any overlapping mount.
  let catch_all = fs.mount("", TestProvider::tagged("catch-all")).unwrap();
  assert_eq!(fs.stat("alpha:///x", StatOptions::default()).await.unwrap().version.as_deref(), Some("catch-all"));
  assert_eq!(fs.mount("alpha:", TestProvider::tagged("a")).err().unwrap().code, FsErrorCode::AlreadyExists);
  assert_eq!(fs.mount("alpha://host/a/", TestProvider::tagged("a")).err().unwrap().code, FsErrorCode::AlreadyExists);
  drop(catch_all);

  // Scheme mount + disjoint URL mounts on another scheme.
  let scheme_guard = fs.mount("mem:", TestProvider::tagged("mem-scheme")).unwrap();
  let url_a = fs.mount("app://host/a", TestProvider::tagged("a")).unwrap();
  let url_a2 = fs.mount("app://host/a2/", TestProvider::tagged("a2")).unwrap();
  let url_sub = fs.mount("app://host/b/sub/", TestProvider::tagged("b-sub")).unwrap();
  let opaque = fs.mount("urn:ns", TestProvider::tagged("urn-ns")).unwrap();

  // Routing checks
  assert_eq!(fs.stat("mem:///anything", StatOptions::default()).await.unwrap().version.as_deref(), Some("mem-scheme"));
  // Trailing-slash boundary: "app://host/a/" matches "app://host/a", "app://host/a/", and descendants.
  for target in ["app://host/a", "app://host/a/", "app://host/a/nested/file"] {
    assert_eq!(fs.stat(target, StatOptions::default()).await.unwrap().version.as_deref(), Some("a"), "failed for {target}");
  }
  assert_eq!(fs.stat("app://host/a2", StatOptions::default()).await.unwrap().version.as_deref(), Some("a2"));
  assert_eq!(fs.stat("app://host/b/sub/file", StatOptions::default()).await.unwrap().version.as_deref(), Some("b-sub"));
  assert_eq!(fs.stat("app://host/b/other", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NoProvider);
  assert_eq!(fs.stat("urn:ns", StatOptions::default()).await.unwrap().version.as_deref(), Some("urn-ns"));
  assert_eq!(fs.stat("urn:ns/item", StatOptions::default()).await.unwrap().version.as_deref(), Some("urn-ns"));
  assert_eq!(fs.stat("urn:ns2", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NoProvider);

  // Overlap rejections: catch-all, scheme, ancestor, descendant, exact duplicate.
  for overlapping in ["", "mem:", "mem://host/x/", "app:", "app://host/", "app://host/a/", "app://host/a/child/", "app://host/b/", "urn:", "urn:ns/child/"] {
    assert_eq!(
      fs.mount(overlapping, TestProvider::tagged("dup")).err().unwrap_or_else(|| panic!("expected overlap for {overlapping}")).code,
      FsErrorCode::AlreadyExists,
      "expected AlreadyExists for {overlapping}"
    );
  }

  // Unmounting all `app:` URL prefixes prunes the trie so `app:` can be mounted.
  drop(url_a);
  drop(url_a2);
  drop(url_sub);
  let app_scheme = fs.mount("app:", TestProvider::tagged("app-all")).unwrap();
  assert_eq!(fs.stat("app://host/b/other", StatOptions::default()).await.unwrap().version.as_deref(), Some("app-all"));
  drop(app_scheme);
  drop(scheme_guard);
  drop(opaque);

  // Catch-all can be mounted again once all mounts are removed.
  let _catch_all_again = fs.mount("", TestProvider::tagged("again")).unwrap();
}

#[tokio::test]
async fn mount_table_handles_sibling_ascii_boundaries_bidirectional_overlaps_and_remounts() {
  let fs = Fs::new();

  // Sibling prefixes including ASCII characters before '/' ('-' = 45, '.' = 46, '/' = 47, '0' = 48).
  // In BTreeMap order: "app://host/a-b/" < "app://host/a.c/" < "app://host/a/" < "app://host/a0/".
  let g_a = fs.mount("app://host/a", TestProvider::tagged("a")).unwrap();
  let g_a_dash = fs.mount("app://host/a-b", TestProvider::tagged("a-b")).unwrap();
  let g_a_dot = fs.mount("app://host/a.c/", TestProvider::tagged("a.c")).unwrap();
  let g_a0 = fs.mount("app://host/a0", TestProvider::tagged("a0")).unwrap();
  let g_deep = fs.mount("app://host/x/y/z/", TestProvider::tagged("xyz")).unwrap();
  let g_other_scheme = fs.mount("beta:", TestProvider::tagged("beta")).unwrap();

  // Exact trailing-slash boundary matching even when "a-b/" and "a.c/" sort between "a" and "a/".
  for (target, expected) in [
    ("app://host/a", "a"),
    ("app://host/a/", "a"),
    ("app://host/a/file.txt", "a"),
    ("app://host/a-b", "a-b"),
    ("app://host/a-b/", "a-b"),
    ("app://host/a-b/file.txt", "a-b"),
    ("app://host/a.c", "a.c"),
    ("app://host/a.c/", "a.c"),
    ("app://host/a.c/sub/file.txt", "a.c"),
    ("app://host/a0", "a0"),
    ("app://host/a0/file.txt", "a0"),
    ("app://host/x/y/z", "xyz"),
    ("app://host/x/y/z/leaf", "xyz"),
    ("beta:///anything", "beta"),
  ] {
    assert_eq!(fs.stat(target, StatOptions::default()).await.unwrap().version.as_deref(), Some(expected), "wrong route for {target}");
  }

  for unmounted in ["app://host/", "app://host/a-", "app://host/a.", "app://host/a1", "app://host/x/y", "app://host/x/y/", "gamma:///anything"] {
    assert_eq!(fs.stat(unmounted, StatOptions::default()).await.unwrap_err().code, FsErrorCode::NoProvider, "expected NoProvider for {unmounted}");
  }

  // Parent-then-child overlap rejection reports the existing parent prefix.
  let child_err = fs.mount("app://host/a/sub", TestProvider::tagged("child")).err().unwrap();
  assert_eq!(child_err.code, FsErrorCode::AlreadyExists);
  assert_eq!(child_err.message, "mount app://host/a/sub/ overlaps app://host/a/");

  // Exact duplicate (with and without trailing slash) reports the existing prefix.
  for dup in ["app://host/a", "app://host/a/"] {
    let dup_err = fs.mount(dup, TestProvider::tagged("dup")).err().unwrap();
    assert_eq!(dup_err.code, FsErrorCode::AlreadyExists);
    assert_eq!(dup_err.message, "mount app://host/a/ overlaps app://host/a/");
  }

  // Child-then-parent overlap rejection reports the existing child prefix.
  let parent_err = fs.mount("app://host/x/y", TestProvider::tagged("parent")).err().unwrap();
  assert_eq!(parent_err.code, FsErrorCode::AlreadyExists);
  assert_eq!(parent_err.message, "mount app://host/x/y/ overlaps app://host/x/y/z/");

  let grand_err = fs.mount("app://host/x/", TestProvider::tagged("grand")).err().unwrap();
  assert_eq!(grand_err.code, FsErrorCode::AlreadyExists);
  assert_eq!(grand_err.message, "mount app://host/x/ overlaps app://host/x/y/z/");

  // Scheme-only overlap with existing URL prefix on the same scheme, and vice versa.
  let app_scheme_err = fs.mount("app:", TestProvider::tagged("app-scheme")).err().unwrap();
  assert_eq!(app_scheme_err.code, FsErrorCode::AlreadyExists);
  assert!(app_scheme_err.message.starts_with("mount app: overlaps app://host/"), "unexpected message: {}", app_scheme_err.message);

  let beta_child_err = fs.mount("beta://host/sub/", TestProvider::tagged("beta-sub")).err().unwrap();
  assert_eq!(beta_child_err.code, FsErrorCode::AlreadyExists);
  assert_eq!(beta_child_err.message, "mount beta://host/sub/ overlaps beta:");

  // Unmounting one sibling leaves all other siblings intact and allows remounting a replacement.
  drop(g_a);
  assert_eq!(fs.stat("app://host/a", StatOptions::default()).await.unwrap_err().code, FsErrorCode::NoProvider);
  assert_eq!(fs.stat("app://host/a-b", StatOptions::default()).await.unwrap().version.as_deref(), Some("a-b"));
  assert_eq!(fs.stat("app://host/a.c", StatOptions::default()).await.unwrap().version.as_deref(), Some("a.c"));

  let g_a_v2 = fs.mount("app://host/a/", TestProvider::tagged("a-v2")).unwrap();
  assert_eq!(fs.stat("app://host/a", StatOptions::default()).await.unwrap().version.as_deref(), Some("a-v2"));
  assert_eq!(fs.stat("app://host/a/nested", StatOptions::default()).await.unwrap().version.as_deref(), Some("a-v2"));

  // Unmounting child allows mounting parent prefix.
  drop(g_deep);
  let g_xy = fs.mount("app://host/x/y", TestProvider::tagged("xy")).unwrap();
  assert_eq!(fs.stat("app://host/x/y", StatOptions::default()).await.unwrap().version.as_deref(), Some("xy"));
  assert_eq!(fs.stat("app://host/x/y/z/leaf", StatOptions::default()).await.unwrap().version.as_deref(), Some("xy"));

  // Clean up remaining mounts and verify catch-all can be mounted and reports "" on conflict.
  drop((g_a_v2, g_a_dash, g_a_dot, g_a0, g_xy, g_other_scheme));
  let g_all = fs.mount("", TestProvider::tagged("all")).unwrap();
  let blocked = fs.mount("app://host/a", TestProvider::tagged("blocked")).err().unwrap();
  assert_eq!(blocked.code, FsErrorCode::AlreadyExists);
  assert_eq!(blocked.message, "mount app://host/a/ overlaps ");
  drop(g_all);
}

#[tokio::test]
async fn write_source_bytes_non_staged_and_staged_atomic_fallback() {
  let payload = b"direct-and-staged-bytes-payload".to_vec();
  let ops = SupportedOps { write: true, rename: true, remove: true, stat: true, ..SupportedOps::default() };

  // 1. Non-staged direct write (atomic: false) moves Vec<u8> directly.
  let direct = TestProvider::new(ops).with_caps(Capabilities { exclusive: true, ..Capabilities::default() }).with_store([]).arc();
  let fs = Fs::new();
  let _g1 = fs.mount("direct:", Arc::clone(&direct) as Arc<dyn FsProvider>).unwrap();
  fs.file("direct:///out.bin").unwrap().write(payload.clone(), WriteOptions::default()).await.unwrap();
  assert_eq!(direct.write_calls.load(Ordering::SeqCst), 1);
  assert_eq!(lock(&direct.files).get("/out.bin"), Some(&payload));

  // 2. Native atomic write (caps.atomic == true) is also non-staged.
  let native_atomic = TestProvider::new(ops).with_caps(Capabilities { atomic: true, exclusive: true, ..Capabilities::default() }).with_store([]).arc();
  let _g2 = fs.mount("native:", Arc::clone(&native_atomic) as Arc<dyn FsProvider>).unwrap();
  fs.file("native:///out.bin").unwrap().write(payload.clone(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap();
  assert_eq!(native_atomic.write_calls.load(Ordering::SeqCst), 1);
  assert_eq!(lock(&native_atomic.files).get("/out.bin"), Some(&payload));

  // 3. Staged atomic fallback (options.atomic && !caps.atomic) retries a collision and preserves payload.
  let staged = TestProvider::new(ops).with_caps(Capabilities { exclusive: true, ..Capabilities::default() }).with_store([]).with_collisions(1, false).arc();
  let _g3 = fs.mount("staged:", Arc::clone(&staged) as Arc<dyn FsProvider>).unwrap();
  fs.file("staged:///out.bin").unwrap().write(payload.clone(), WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap();
  assert_eq!(staged.write_calls.load(Ordering::SeqCst), 2, "expected 1 simulated collision + 1 successful staged write");
  assert_eq!(lock(&staged.files).get("/out.bin"), Some(&payload));
}

#[tokio::test]
async fn staged_atomic_write_attempts_temp_cleanup_on_rename_error() {
  let provider = TestProvider::new(SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() })
    .with_caps(Capabilities { exclusive: true, ..Capabilities::default() })
    .with_rename(|url, _| Err(FsError::new(FsErrorCode::Unknown, Some(url), "simulated rename failure")))
    .with_remove(|url, _| Err(FsError::intercept_denied(Some(url), "remove denied by intercept policy")))
    .arc();
  let fs = Fs::new();
  let _g = fs.mount("mock:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();
  let err = fs.write_file("mock:///dir/file.txt", b"data".as_slice(), WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert!(provider.remove_calls.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn write_pipeline_forwards_sync_for_direct_append_and_atomic_writes() {
  let provider = TestProvider::new(SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() })
    .with_caps(Capabilities { exclusive: true, append: true, ..Capabilities::default() })
    .with_stat(|url, _| Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")))
    .arc();
  let fs = Fs::new();
  let _g = fs.mount("rec:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  fs.write_file("rec:///a.txt", "one", WriteOptions::default()).await.unwrap();
  fs.write_file("rec:///a.txt", "two", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  fs.append_file("rec:///a.txt", "three", WriteOptions { sync: true, ..Default::default() }).await.unwrap();
  fs.write_file("rec:///b.txt", "four", WriteOptions { atomic: true, sync: true, ..Default::default() }).await.unwrap();
  fs.write_file("rec:///c.txt", "five", WriteOptions { atomic: true, sync: false, ..Default::default() }).await.unwrap();

  let calls = lock(&provider.recorded_writes).clone();
  assert_eq!(calls.len(), 5);
  assert!(!calls[0].sync);
  assert!(calls[1].sync);
  assert!(calls[2].sync && calls[2].append);
  assert!(calls[3].sync && calls[3].exclusive);
  assert!(!calls[4].sync && calls[4].exclusive);
}

#[tokio::test]
async fn staged_streaming_write_retries_with_full_payload_on_unpolled_already_exists() {
  let dest = Url::parse("collide:///dir/file.txt").unwrap();
  let provider = TestProvider::new(SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() })
    .with_caps(Capabilities { exclusive: true, ..Capabilities::default() })
    .with_store([(dest.path().to_owned(), b"original-content".to_vec())])
    .with_collisions(1, false)
    .arc();
  let fs = Fs::new();
  let _g = fs.mount("collide:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  let stream = cordis_fs::bytes_stream(b"full-stream-payload".to_vec());
  fs.write_file(dest.clone(), stream, WriteOptions { atomic: true, ..Default::default() }).await.unwrap();

  assert_eq!(provider.write_calls.load(Ordering::SeqCst), 2);
  assert_eq!(provider.rename_calls.load(Ordering::SeqCst), 1);
  assert_eq!(lock(&provider.files).get(dest.path()).map(Vec::as_slice), Some(b"full-stream-payload".as_slice()));
}

#[tokio::test]
async fn staged_streaming_write_fails_closed_when_polled_before_already_exists() {
  let dest = Url::parse("collide:///dir/file.txt").unwrap();
  let provider = TestProvider::new(SupportedOps { write: true, stat: true, rename: true, remove: true, ..SupportedOps::default() })
    .with_caps(Capabilities { exclusive: true, ..Capabilities::default() })
    .with_store([(dest.path().to_owned(), b"original-content".to_vec())])
    .with_collisions(1, true)
    .arc();
  let fs = Fs::new();
  let _g = fs.mount("collide:", Arc::clone(&provider) as Arc<dyn FsProvider>).unwrap();

  let stream = cordis_fs::bytes_stream(b"full-stream-payload".to_vec());
  let err = fs.write_file(dest.clone(), stream, WriteOptions { atomic: true, ..Default::default() }).await.unwrap_err();

  assert_eq!(err.code, FsErrorCode::AlreadyExists);
  assert_eq!(provider.write_calls.load(Ordering::SeqCst), 1);
  assert_eq!(provider.rename_calls.load(Ordering::SeqCst), 0);
  assert_eq!(lock(&provider.files).get(dest.path()).map(Vec::as_slice), Some(b"original-content".as_slice()));
}

#[test]
fn supported_ops_postcard_roundtrip() {
  for ops in [SupportedOps::default(), SupportedOps::ALL, SupportedOps::WITHOUT_SYMLINKS] {
    let encoded = postcard::to_allocvec(&ops).unwrap();
    let decoded: SupportedOps = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, ops);
  }
  for times in [FileTimes::default(), FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(-86_400_500) }] {
    let encoded = postcard::to_allocvec(&times).unwrap();
    let decoded: FileTimes = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, times);
  }
}

#[tokio::test]
async fn custom_provider_defaults_compile_and_return_not_supported() {
  struct MinimalProvider;
  impl FsProvider for MinimalProvider {}

  let url = Url::parse("custom:///file.txt").unwrap();
  let minimal = MinimalProvider;
  let ctx = OpContext::unconfined();
  assert_eq!(minimal.set_permissions(url.clone(), 0o644, &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(minimal.copy(url.clone(), Url::parse("custom:///copy.txt").unwrap(), &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(minimal.symlink("target".to_owned(), url.clone(), &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(minimal.read_link(url.clone(), &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(minimal.truncate(url.clone(), 10, &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(minimal.set_times(url, FileTimes::default(), &ctx).await.unwrap_err().code, FsErrorCode::NotSupported);

  let fs = Fs::new();
  let _g1 = fs.mount("custom:", Arc::new(MinimalProvider)).unwrap();
  let _g2 = fs.mount("partial:", TestProvider::new(SupportedOps { set_permissions: true, ..SupportedOps::default() }).with_set_permissions_ok().arc()).unwrap();

  assert_eq!(fs.set_permissions("custom:///a.txt", 0o644).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.symlink("target", "custom:///link").await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.read_link("custom:///link").await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.truncate("custom:///a.txt", 0).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.set_times("custom:///a.txt", FileTimes::default()).await.unwrap_err().code, FsErrorCode::NotSupported);
  assert_eq!(fs.file("custom:///a.txt").unwrap().slice(Some(0), Some(1)).truncate(0).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Partial provider: set_permissions succeeds, mkdir fails fast at mount routing.
  fs.set_permissions("partial:///a.txt", 0o644).await.unwrap();
  assert_eq!(fs.mkdir("partial:///a", Default::default()).await.unwrap_err().code, FsErrorCode::NotSupported);
}

#[test]
fn watch_invokes_returned_disposer_when_closed_before_attach() {
  let fs = Fs::new();
  let disposed = Arc::new(AtomicUsize::new(0));
  let d = Arc::clone(&disposed);
  let provider = TestProvider::new(SupportedOps { watch: true, ..SupportedOps::default() })
    .with_watch(move |watcher| {
      watcher.dispose();
      let d = Arc::clone(&d);
      Ok(Box::new(move || {
        d.fetch_add(1, Ordering::SeqCst);
      }))
    })
    .arc();
  let _guard = fs.mount("mock:///", provider).unwrap();

  let watcher = fs.watch("mock:///a.txt", WatchOptions::default()).unwrap();
  assert!(watcher.is_closed());
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[test]
fn restricted_watch_enforces_resolve_watch_url_for_symlink_capable_non_file_providers() {
  // 1. Custom provider with `realpath: true` and `resolve_watch_url` implemented.
  let fs = Fs::new();
  let provider = TestProvider::new(SupportedOps { watch: true, realpath: true, ..SupportedOps::default() })
    .with_resolve_watch_url(|url| match url.path() {
      "/allowed/internal_link" => Some(Ok(Url::parse("custom:///allowed/real.txt").unwrap())),
      "/allowed/escape_link" => Some(Ok(Url::parse("custom:///secret/marker.txt").unwrap())),
      "/allowed/error_link" => Some(Err(FsError::new(FsErrorCode::PermissionDenied, Some(url.clone()), "simulated watch resolution error"))),
      _ => Some(Ok(url.clone())),
    })
    .arc();
  let _guard = fs.mount("custom:", provider).unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::ALL)).unwrap();

  let ok_watcher = scoped.watch("custom:///allowed/internal_link", WatchOptions::default()).expect("allowed canonical watch succeeds");
  assert_eq!(ok_watcher.url().as_str(), "custom:///allowed/real.txt");
  ok_watcher.dispose();

  let escape_err = scoped.watch("custom:///allowed/escape_link", WatchOptions::default()).err().expect("escaping canonical watch must be denied");
  assert_eq!(escape_err.code, FsErrorCode::InterceptDenied);

  let resolve_err = scoped.watch("custom:///allowed/error_link", WatchOptions::default()).err().expect("resolve_watch_url error must propagate");
  assert_eq!(resolve_err.code, FsErrorCode::PermissionDenied);

  // 2. Realpath-capable non-file providers without `resolve_watch_url` fail closed under policy,
  //    while unrestricted views continue to succeed.
  let fs = Fs::new();
  let _guard = fs.mount("realpath-only:", TestProvider::new(SupportedOps { watch: true, realpath: true, ..SupportedOps::default() }).arc()).unwrap();

  let target_url = "realpath-only:///allowed/file.txt";
  let unrestricted_watcher = fs.watch(target_url, WatchOptions::default()).expect("unrestricted watch succeeds without resolve_watch_url");
  unrestricted_watcher.dispose();

  let scoped = fs.with_intercept(FsIntercept::allow("realpath-only:///allowed/", FsPermissionSet::ALL)).unwrap();
  let denied = scoped.watch(target_url, WatchOptions::default()).err().expect("restricted watch must fail closed when resolve_watch_url returns None");
  assert_eq!(denied.code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn append_file_rejects_provider_without_append_capability() {
  let fs = Fs::new();
  let _guard = fs.mount("noappend:", TestProvider::new(SupportedOps { write: true, ..SupportedOps::default() }).arc()).unwrap();
  let err = fs.append_file("noappend:///a.txt", "data", WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotSupported);
}

#[tokio::test]
async fn resolve_and_stat_redacts_denied_provider_error_url() {
  let provider = TestProvider::new(SupportedOps { stat: true, ..SupportedOps::default() })
    .with_stat(|_, _| Err(FsError::new(FsErrorCode::NotFound, Some(Url::parse("custom:///secret/hidden.txt").unwrap()), "missing custom:///secret/hidden.txt")))
    .arc();

  let fs = Fs::new();
  let _guard = fs.mount("custom:", provider).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("custom:///allowed/", FsPermissionSet::ALL)).unwrap();

  let requested = Url::parse("custom:///allowed/entry").unwrap();
  let err = scoped.resolve_and_stat(requested.clone(), StatOptions { follow: false }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(err.url.as_deref(), Some(&requested));
  assert!(!err.message.contains("secret"), "error message must not leak denied canonical path: {}", err.message);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn resolve_and_stat_default_fallback_works_for_memory_and_custom_realpath_providers() {
  use cordis_fs::entry::{EntryType, RealpathResult};

  // 1. MemoryFs (realpath: false) uses default fallback calling stat() directly.
  let mem = Arc::new(cordis_fs::MemoryFs::new());
  let fs = Fs::with_base_url("memory:///").unwrap();
  let _g = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap();
  fs.file("memory:///hello.txt").unwrap().write("hello", WriteOptions::default()).await.unwrap();

  let res = fs.resolve_and_stat("memory:///hello.txt", StatOptions::default()).await.unwrap();
  assert_eq!(res.url.as_str(), "memory:///hello.txt");
  assert_eq!(res.stats.entry_type, EntryType::File);
  assert_eq!(res.stats.size, 5);

  // 2. Custom provider with realpath: true uses default fallback calling realpath() then stat().
  fs.file("memory:///real.txt").unwrap().write("canonical", WriteOptions::default()).await.unwrap();
  fs.mkdir("memory:///real-dir", MkdirOptions::default()).await.unwrap();
  fs.file("memory:///real-dir/leaf-link").unwrap().write("leaf", WriteOptions::default()).await.unwrap();

  let mut ops = mem.supported_ops();
  ops.realpath = true;
  let custom = TestProvider::wrapping(mem)
    .with_ops(ops)
    .with_realpath(|url| {
      if url.path() == "/alias.txt" {
        return Ok(RealpathResult { url: Url::parse("custom:///real.txt").unwrap() });
      }
      if url.path() == "/dir-alias/" {
        return Ok(RealpathResult { url: Url::parse("custom:///real-dir/").unwrap() });
      }
      Ok(RealpathResult { url })
    })
    .arc();
  let _g2 = fs.mount("custom:", Arc::clone(&custom) as Arc<dyn FsProvider>).unwrap();

  let res = fs.resolve_and_stat("custom:///alias.txt", StatOptions::default()).await.unwrap();
  assert_eq!(res.url.as_str(), "custom:///real.txt");
  assert_eq!(res.stats.size, 9);
  assert_eq!(custom.realpath_calls.load(Ordering::SeqCst), 1);
  assert_eq!(custom.stat_calls.load(Ordering::SeqCst), 1);

  // 3. When follow is false, default FsProvider::resolve_and_stat calls realpath on the parent
  //    directory instead of the leaf entry and passes follow: false to stat().
  lock(&custom.recorded_realpath).clear();
  lock(&custom.recorded_stat).clear();
  let res = fs.resolve_and_stat("custom:///dir-alias/leaf-link", StatOptions { follow: false }).await.unwrap();
  assert_eq!(res.url.as_str(), "custom:///real-dir/leaf-link");
  assert_eq!(res.stats.size, 4);
  assert_eq!(*lock(&custom.recorded_realpath), vec!["custom:///dir-alias/".to_owned()]);
  assert_eq!(*lock(&custom.recorded_stat), vec![("custom:///real-dir/leaf-link".to_owned(), false)]);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_read_with_version_matches_stat_and_strips_bom() {
  use cordis_fs::memory::MemoryFs;

  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.file("memory:///bom.yml").unwrap().write("\u{FEFF}hello: world\n", WriteOptions::default()).await.unwrap();
  let stats = fs.stat("memory:///bom.yml", StatOptions::default()).await.unwrap();
  assert!(stats.version.is_some());

  let via_ref = fs.file("memory:///bom.yml").unwrap().text_with_version(None).await.unwrap();
  assert_eq!(via_ref.text, "hello: world\n");
  assert_eq!(via_ref.version, stats.version);

  fs.file("memory:///empty.yml").unwrap().write("", WriteOptions::default()).await.unwrap();
  let empty_stats = fs.stat("memory:///empty.yml", StatOptions::default()).await.unwrap();
  let empty_read = fs.file("memory:///empty.yml").unwrap().text_with_version(None).await.unwrap();
  assert_eq!(empty_read.text, "");
  assert_eq!(empty_read.version, empty_stats.version);

  let denied_fs = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ)).unwrap();
  let ref_err = denied_fs.file("memory:///bom.yml").unwrap().text_with_version(None).await.unwrap_err();
  assert_eq!(ref_err.code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn top_level_read_and_write_helpers_cover_bom_if_match_and_options() {
  use cordis_fs::memory::MemoryFs;
  use cordis_fs::provider::bytes_stream;

  let fs = Fs::with_base_url("memory:///").unwrap();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir("bin", MkdirOptions { recursive: true }).await.unwrap();

  let raw = vec![0x00, 0xFF, 0x10, 0x20];
  let write_res = fs.write_file("bin/data.bin", raw.clone(), WriteOptions::default()).await.unwrap();
  assert!(write_res.version.is_some());
  assert_eq!(fs.read_bytes("bin/data.bin", None).await.unwrap(), raw);

  fs.write_file("bin/stream.bin", bytes_stream(b"streamed".to_vec()), WriteOptions::default()).await.unwrap();
  assert_eq!(fs.read_bytes("bin/stream.bin", None).await.unwrap(), b"streamed");

  let text_res = fs.write_file("notes.txt", "\u{FEFF}hello world", WriteOptions::default()).await.unwrap();
  let version = text_res.version.expect("MemoryFs reports version");
  assert_eq!(fs.read_bytes("notes.txt", None).await.unwrap(), "\u{FEFF}hello world".as_bytes());
  assert_eq!(fs.read_text("notes.txt", None).await.unwrap(), "hello world");

  assert_eq!(fs.read_text("notes.txt", Some(version.clone())).await.unwrap(), "hello world");
  assert_eq!(fs.read_bytes("notes.txt", Some(version)).await.unwrap(), "\u{FEFF}hello world".as_bytes());
  assert_eq!(fs.read_text("notes.txt", Some("stale-version".to_owned())).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.read_bytes("notes.txt", Some("stale-version".to_owned())).await.unwrap_err().code, FsErrorCode::VersionMismatch);

  assert_eq!(fs.write_file("notes.txt", "overwrite", WriteOptions { exclusive: true, ..WriteOptions::default() }).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  let read_only = fs.with_intercept(FsIntercept::allow("memory:///notes.txt", FsPermissionSet::READ)).unwrap();
  assert_eq!(read_only.read_text("notes.txt", None).await.unwrap(), "hello world");
  assert_eq!(read_only.write_file("notes.txt", "blocked", WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[test]
fn restricted_watch_succeeds_on_memory_fs() {
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(cordis_fs::MemoryFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch("memory:///allowed/file.txt", WatchOptions::default()).expect("watch on non-symlink MemoryFs succeeds");
  assert_eq!(watcher.url().as_str(), "memory:///allowed/file.txt");
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_fs_permissions_watch_notifications_and_versions() {
  use cordis_fs::MemoryFs;

  let fs = Fs::with_base_url("memory:///").unwrap();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir("dir", Default::default()).await.unwrap();
  fs.file("dir/file.txt").unwrap().write("abcdef", WriteOptions::default()).await.unwrap();

  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_cb = Arc::clone(&seen);
  let watcher = fs.watch("dir", WatchOptions::default()).unwrap();
  let _unsub = watcher.on_change(move |url| {
    seen_cb.lock().unwrap().push(url.to_string());
  });

  let file_ref = fs.file("dir/file.txt").unwrap();
  let v0 = fs.stat("dir/file.txt", StatOptions::default()).await.unwrap().version.unwrap();

  file_ref.set_permissions(0o750).await.unwrap();
  let s1 = fs.stat("dir/file.txt", StatOptions::default()).await.unwrap();
  assert_eq!(s1.mode, Some(0o750));
  assert_ne!(s1.version.as_deref(), Some(v0.as_str()));

  let events = seen.lock().unwrap().clone();
  assert_eq!(events.len(), 1);
  assert!(events.iter().all(|u| u == "memory:///dir/file.txt"));
  watcher.dispose();
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn intercept_policy_enforces_set_permissions_on_memory() {
  use cordis_fs::MemoryFs;

  let fs = Fs::with_base_url("memory:///").unwrap();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir("ro", Default::default()).await.unwrap();
  fs.mkdir("rw", Default::default()).await.unwrap();
  fs.mkdir("secret", Default::default()).await.unwrap();

  fs.file("ro/doc.txt").unwrap().write("read-only", WriteOptions::default()).await.unwrap();
  fs.set_permissions("ro/doc.txt", 0o755).await.unwrap();
  fs.file("rw/doc.txt").unwrap().write("read-write", WriteOptions::default()).await.unwrap();
  fs.file("secret/doc.txt").unwrap().write("hidden", WriteOptions::default()).await.unwrap();

  let policy = FsIntercept::allow("memory:///ro/", FsPermissionSet::READ).with_rule("memory:///rw/", FsPermissionSet::ALL);
  let scoped = fs.with_intercept(policy).unwrap();

  assert_eq!(scoped.set_permissions("ro/doc.txt", 0o644).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.set_permissions("secret/doc.txt", 0o644).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  scoped.set_permissions("rw/doc.txt", 0o755).await.unwrap();
  assert_eq!(scoped.stat("rw/doc.txt", StatOptions::default()).await.unwrap().mode, Some(0o755));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn intercept_denies_every_fs_and_ref_method_fail_fast() {
  use cordis_fs::entry::EntryType;
  use cordis_fs::memory::MemoryFs;

  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir("memory:///allowed/sub", MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("memory:///secret", MkdirOptions { recursive: true }).await.unwrap();
  fs.file("memory:///allowed/hello.txt").unwrap().write("hello", WriteOptions::default()).await.unwrap();
  fs.file("memory:///secret/data.txt").unwrap().write("top-secret", WriteOptions::default()).await.unwrap();

  let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();

  let file_ref = deny_all.file("memory:///allowed/hello.txt").unwrap();
  assert_eq!(file_ref.stream(None).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(file_ref.bytes(None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(file_ref.text(None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(file_ref.write("nope", WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  assert_eq!(deny_all.rename("memory:///allowed/hello.txt", "memory:///allowed/moved.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.remove("memory:///allowed/hello.txt", RemoveOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.stat("memory:///allowed/hello.txt", StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.exists("memory:///allowed/hello.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.readdir("memory:///allowed").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.mkdir("memory:///allowed/newdir", MkdirOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.realpath("memory:///secret/link").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(deny_all.watch("memory:///allowed", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);

  let ro = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ_WATCH).with_base_url(Url::parse("memory:///allowed").unwrap())).unwrap();
  assert_eq!(ro.base_url().map(Url::as_str), Some("memory:///allowed/"));
  assert_eq!(ro.file("hello.txt").unwrap().text(None).await.unwrap(), "hello");
  assert!(ro.stat("hello.txt", StatOptions::default()).await.is_ok());
  assert!(ro.watch(".", WatchOptions::default()).is_ok());

  let entries = ro.readdir(".").await.unwrap();
  assert!(entries.iter().any(|e| e.name() == "hello.txt" && e.entry_type() == EntryType::File), "hello.txt in listing");
  assert_eq!(ro.file("hello.txt").unwrap().write("mutated", WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn nested_scoped_intercept_intersection_never_widens() {
  use cordis_core::Context;
  use cordis_fs::memory::MemoryFs;

  let ctx = Context::new();
  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir("memory:///workspace/docs", MkdirOptions { recursive: true }).await.unwrap();
  fs.file("memory:///workspace/docs/guide.md").unwrap().write("guide", WriteOptions::default()).await.unwrap();
  fs.file("memory:///workspace/root.txt").unwrap().write("root", WriteOptions::default()).await.unwrap();

  ctx.provide::<Fs>(Arc::new(fs)).unwrap();

  let unrestricted_scoped = ctx.service::<Fs>().unwrap();
  let unrestricted_fs = Fs::from_scoped(&unrestricted_scoped).unwrap();
  assert!(unrestricted_fs.policy().is_none());

  let outer_ctx = ctx.intercept::<Fs>(FsIntercept::allow("memory:///workspace/", FsPermissionSet::READ | FsPermissionSet::WRITE));
  let inner_ctx =
    outer_ctx.intercept::<Fs>(FsIntercept::allow("memory:///workspace/docs/", FsPermissionSet::READ).with_scheme("memory", FsPermissionSet::WATCH).with_scheme("file", FsPermissionSet::ALL));

  let scoped = inner_ctx.service::<Fs>().unwrap();
  let narrowed = Fs::from_scoped(&scoped).unwrap();

  assert_eq!(narrowed.file("memory:///workspace/docs/guide.md").unwrap().text(None).await.unwrap(), "guide");
  assert_eq!(narrowed.file("memory:///workspace/docs/guide.md").unwrap().write("no", WriteOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(narrowed.watch("memory:///workspace/docs", WatchOptions::default()).err().unwrap().code, FsErrorCode::InterceptDenied);
  assert_eq!(narrowed.stat("memory:///workspace/root.txt", StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(narrowed.stat("file:///etc/hosts", StatOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn rename_copy_dual_endpoints_and_symlink_escape_are_blocked() {
  use cordis_fs::entry::{EntryType, RealpathResult, Stats};
  use cordis_fs::memory::MemoryFs;

  let fs = Fs::new();
  let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();

  fs.mkdir("memory:///src", MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("memory:///dst", MkdirOptions { recursive: true }).await.unwrap();
  fs.mkdir("memory:///outside", MkdirOptions { recursive: true }).await.unwrap();

  fs.file("memory:///src/a.txt").unwrap().write("alpha", WriteOptions::default()).await.unwrap();
  fs.file("memory:///outside/target.txt").unwrap().write("protected", WriteOptions::default()).await.unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow("memory:///src/", FsPermissionSet::READ).with_rule("memory:///dst/", FsPermissionSet::WRITE)).unwrap();

  fs.file("memory:///dst/a.txt").unwrap().write("alpha", WriteOptions::default()).await.unwrap();

  assert_eq!(scoped.rename("memory:///src/a.txt", "memory:///dst/moved.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.rename("memory:///dst/a.txt", "memory:///src/moved.txt").await.unwrap_err().code, FsErrorCode::InterceptDenied);

  let link_url = Url::parse("sym:///dst/escape_link").unwrap();
  let outside_target = Url::parse("sym:///outside/target.txt").unwrap();
  let link_for_stat = link_url.clone();
  let link_for_rp = link_url.clone();
  let sym_provider = TestProvider::new(SupportedOps { write: true, stat: true, realpath: true, rename: true, remove: true, ..SupportedOps::default() })
    .with_caps(Capabilities { exclusive: true, atomic: false, ..Capabilities::default() })
    .with_stat(move |url, follow| {
      let entry_type = if url == link_for_stat && !follow { EntryType::Symlink } else { EntryType::File };
      Ok(Stats { entry_type, size: 9, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None })
    })
    .with_realpath(move |url| {
      let resolved = if url == link_for_rp { outside_target.clone() } else { url };
      Ok(RealpathResult { url: resolved })
    })
    .arc();
  let _sym_guard = fs.mount("sym:", Arc::clone(&sym_provider) as Arc<dyn FsProvider>).unwrap();
  let sym_scoped = fs.with_intercept(FsIntercept::allow("sym:///dst/", FsPermissionSet::WRITE)).unwrap();

  let atomic_err = sym_scoped.file(link_url.clone()).unwrap().write("pwned-atomic", WriteOptions { atomic: true, ..WriteOptions::default() }).await.unwrap_err();
  assert_eq!(atomic_err.code, FsErrorCode::InterceptDenied);

  let direct_err = sym_scoped.file(link_url).unwrap().write("pwned-direct", WriteOptions::default()).await.unwrap_err();
  assert_eq!(direct_err.code, FsErrorCode::InterceptDenied);

  assert_eq!(sym_provider.write_calls.load(Ordering::SeqCst), 0, "symlink-target intercept check must block before any provider write");
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mount_is_rejected_on_restricted_and_deny_all_views() {
  let fs = Fs::new();
  let mem = Arc::new(cordis_fs::MemoryFs::new());
  let _root_guard = fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).expect("unrestricted mount succeeds");

  let unrestricted_view = fs.with_intercept(FsIntercept::unrestricted()).unwrap();
  let temp_guard = unrestricted_view.mount("mem2:", Arc::clone(&mem) as Arc<dyn FsProvider>).expect("unrestricted derived view can mount");
  drop(temp_guard);

  let prefix_scoped = fs.with_intercept(FsIntercept::allow("memory:///allowed/", FsPermissionSet::ALL)).unwrap();
  assert_eq!(prefix_scoped.mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>).err().expect("prefix-restricted mount must fail").code, FsErrorCode::InterceptDenied);

  let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();
  assert_eq!(deny_all.mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>).err().expect("deny-all mount must fail").code, FsErrorCode::InterceptDenied);
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_read_with_version_matches_stat_for_empty_small_and_large_files() {
  use cordis_fs::local::LocalFs;

  let temp_dir = crate::common::TempDir::new("versioned-read-test");

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  let empty_url = Url::from_file_path(temp_dir.path().join("empty.yml")).unwrap();
  let small_url = Url::from_file_path(temp_dir.path().join("small.yml")).unwrap();
  let large_url = Url::from_file_path(temp_dir.path().join("large.yml")).unwrap();

  fs.file(empty_url.clone()).unwrap().write("", WriteOptions::default()).await.unwrap();
  let empty_stats = fs.stat(empty_url.clone(), StatOptions::default()).await.unwrap();
  let empty_read = fs.file(empty_url).unwrap().text_with_version(None).await.unwrap();
  assert_eq!(empty_read.text, "");
  assert!(empty_stats.version.is_some());
  assert_eq!(empty_read.version, empty_stats.version);

  fs.file(small_url.clone()).unwrap().write("\u{FEFF}- id: a\n", WriteOptions::default()).await.unwrap();
  let small_stats = fs.stat(small_url.clone(), StatOptions::default()).await.unwrap();
  let small_read = fs.file(small_url).unwrap().text_with_version(None).await.unwrap();
  assert_eq!(small_read.text, "- id: a\n");
  assert_eq!(small_read.version, small_stats.version);

  let large_body = "x".repeat(300 * 1024);
  fs.file(large_url.clone()).unwrap().write(large_body.as_str(), WriteOptions::default()).await.unwrap();
  let large_stats = fs.stat(large_url.clone(), StatOptions::default()).await.unwrap();
  let large_read = fs.file(large_url).unwrap().text_with_version(None).await.unwrap();
  assert_eq!(large_read.text.len(), large_body.len());
  assert_eq!(large_read.version, large_stats.version);
}

#[cfg(feature = "local")]
#[test]
fn dropping_local_fs_watcher_without_dispose_removes_registry_entry_sync() {
  let dir = crate::common::TempDir::new("watch-drop-sync");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  let url = Url::from_directory_path(dir.path()).unwrap();
  let watcher = fs.watch(url, WatchOptions::default()).unwrap();
  let weak = Arc::downgrade(&watcher);

  drop(watcher);

  assert!(weak.upgrade().is_none(), "Watcher Arc should be released immediately on drop (no Arc cycle)");
}

#[cfg(feature = "local")]
#[tokio::test]
async fn dropping_local_fs_watcher_without_dispose_stops_task_and_removes_entry_async() {
  use std::time::{Duration, Instant};

  let dir = crate::common::TempDir::new("watch-drop-async");
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  let url = Url::from_directory_path(dir.path()).unwrap();
  let watcher = fs.watch(url, WatchOptions::default()).unwrap();
  crate::common::wait_for_ready(&watcher).await;

  let weak = Arc::downgrade(&watcher);
  drop(watcher);

  let deadline = Instant::now() + Duration::from_secs(2);
  while weak.upgrade().is_some() && Instant::now() < deadline {
    tokio::task::yield_now().await;
  }

  assert!(weak.upgrade().is_none(), "Watcher Arc should be released on drop under Tokio runtime");
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn append_file_fails_closed_on_symlink_outside_policy() {
  use std::os::unix::fs::symlink;

  let dir = crate::common::TempDir::new("append-policy");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();
  let allowed_dir = root.join("allowed");
  let secret_file = root.join("secret/marker.txt");
  std::fs::write(&secret_file, "secret").unwrap();
  symlink("../secret/marker.txt", allowed_dir.join("escape.txt")).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let escape_url = Url::from_file_path(allowed_dir.join("escape.txt")).unwrap();
  let err = scoped.append_file(escape_url, "pwned", WriteOptions::default()).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "secret");
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_set_permissions_and_symlink_policy_enforcement() {
  use cordis_fs::LocalFs;
  use std::os::unix::fs::symlink;

  let dir = crate::common::TempDir::new("metadata-ops");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();

  let allowed_dir = root.join("allowed");
  let secret_dir = root.join("secret");
  let allowed_file = allowed_dir.join("work.txt");
  let secret_file = secret_dir.join("secret.txt");
  std::fs::write(&allowed_file, "0123456789").unwrap();
  std::fs::write(&secret_file, "classified").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let work_url = Url::from_file_path(&allowed_file).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();

  symlink("../secret/secret.txt", allowed_dir.join("escape.txt")).unwrap();

  let work_trailing = Url::parse(&format!("{work_url}/")).unwrap();
  assert_eq!(fs.set_permissions(work_trailing, 0o644).await.unwrap_err().code, FsErrorCode::NotADirectory);

  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();
  let escape_url = allowed_url.join("escape.txt").unwrap();
  assert_eq!(scoped.set_permissions(escape_url, 0o777).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(std::fs::read_to_string(&secret_file).unwrap(), "classified");
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_symlink_policy_blocks_all_escape_vectors() {
  use cordis_fs::entry::EntryType;
  use std::os::unix::fs::symlink;

  let dir = crate::common::TempDir::new("symlink-policy");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();

  let allowed_dir = root.join("allowed");
  let secret_dir = root.join("secret");
  std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();
  std::fs::write(secret_dir.join("removable.txt"), "keep-me").unwrap();
  std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let secret_url = Url::from_directory_path(&secret_dir).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  symlink("../secret/marker.txt", allowed_dir.join("escape_marker")).unwrap();
  symlink("../secret", allowed_dir.join("dir_escape")).unwrap();
  symlink("../secret/dangling_new.txt", allowed_dir.join("dangling_escape")).unwrap();
  symlink("../secret/missing_dir/deep.txt", allowed_dir.join("dangling_deep")).unwrap();
  symlink("inner.txt", allowed_dir.join("internal_link")).unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  assert_eq!(scoped.file(secret_url.join("marker.txt").unwrap()).unwrap().text(None).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  assert_eq!(scoped.file(allowed_url.join("escape_marker").unwrap()).unwrap().text(None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.file(allowed_url.join("dir_escape/marker.txt").unwrap()).unwrap().text(None).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.file(allowed_url.join("internal_link").unwrap()).unwrap().text(None).await.unwrap(), "inside-ok");

  for opts in [WriteOptions::default(), WriteOptions { atomic: true, ..WriteOptions::default() }, WriteOptions { exclusive: true, ..WriteOptions::default() }] {
    for target in ["escape_marker", "dir_escape/new.txt", "dangling_escape", "dangling_deep"] {
      assert_eq!(
        scoped.file(allowed_url.join(target).unwrap()).unwrap().write("inert", opts.clone()).await.unwrap_err().code,
        FsErrorCode::InterceptDenied,
        "write_file({target}, {opts:?}) must be denied"
      );
    }
  }
  assert_eq!(std::fs::read_to_string(secret_dir.join("marker.txt")).unwrap(), "top-secret");
  assert!(!secret_dir.join("new.txt").exists());
  assert!(!secret_dir.join("dangling_new.txt").exists());

  assert_eq!(scoped.stat(allowed_url.join("escape_marker").unwrap(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.stat(allowed_url.join("dir_escape/marker.txt").unwrap(), StatOptions { follow: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.stat(allowed_url.join("dir_escape/marker.txt").unwrap(), StatOptions { follow: false }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.stat(allowed_url.join("escape_marker").unwrap(), StatOptions { follow: false }).await.unwrap().entry_type, EntryType::Symlink);

  assert_eq!(scoped.readdir(allowed_url.join("dir_escape/").unwrap()).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  assert_eq!(scoped.mkdir(allowed_url.join("dir_escape/sub").unwrap(), MkdirOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.mkdir(allowed_url.join("dir_escape/a/b/c").unwrap(), MkdirOptions { recursive: true }).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert!(!secret_dir.join("sub").exists());
  assert!(!secret_dir.join("a").exists());

  assert_eq!(scoped.remove(allowed_url.join("dir_escape/removable.txt").unwrap(), RemoveOptions::default()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert!(secret_dir.join("removable.txt").exists());

  assert_eq!(scoped.rename(allowed_url.join("dir_escape/removable.txt").unwrap(), allowed_url.join("stolen.txt").unwrap()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.rename(allowed_url.join("inner.txt").unwrap(), allowed_url.join("dir_escape/planted.txt").unwrap()).await.unwrap_err().code, FsErrorCode::InterceptDenied);

  assert_eq!(scoped.realpath(allowed_url.join("escape_marker").unwrap()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.realpath(allowed_url.join("dir_escape/marker.txt").unwrap()).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(scoped.realpath(allowed_url.join("internal_link").unwrap()).await.unwrap(), allowed_url.join("inner.txt").unwrap());

  assert_eq!(scoped.watch(allowed_url.join("dir_escape").unwrap(), WatchOptions::default()).err().expect("watch through dir_escape must fail").code, FsErrorCode::InterceptDenied);
  assert_eq!(
    scoped.watch(allowed_url.join("dir_escape/missing_sub").unwrap(), WatchOptions::default()).err().expect("watch through dir_escape/missing_sub must fail").code,
    FsErrorCode::InterceptDenied
  );
  assert_eq!(scoped.watch(allowed_url.join("escape_marker").unwrap(), WatchOptions::default()).err().expect("watch through escape_marker must fail").code, FsErrorCode::InterceptDenied);
  let ok_watcher = scoped.watch(allowed_url.clone(), WatchOptions::default()).expect("watch on allowed dir succeeds");
  ok_watcher.dispose();

  scoped.remove(allowed_url.join("internal_link").unwrap(), RemoveOptions::default()).await.unwrap();
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_policy_blocks_preexisting_and_dynamic_symlink_escapes() {
  use std::os::unix::fs::symlink;
  use std::time::Duration;

  let dir = crate::common::TempDir::new("watch-symlink-policy");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed/sub")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();

  let allowed_dir = root.join("allowed");
  let internal_sub = allowed_dir.join("sub");
  let secret_dir = root.join("secret");
  std::fs::write(secret_dir.join("preexisting_canary.txt"), "top-secret").unwrap();
  std::fs::write(allowed_dir.join("inner.txt"), "inside-ok").unwrap();

  symlink(&secret_dir, allowed_dir.join("dir_escape")).unwrap();
  symlink(&internal_sub, allowed_dir.join("internal_link")).unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();
  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch(allowed_url.clone(), WatchOptions::default()).expect("watch on allowed dir succeeds");

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
  let _unsub_ev = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  crate::common::wait_for_ready(&watcher).await;

  std::fs::write(secret_dir.join("live_canary.txt"), b"inert-live").unwrap();
  symlink(&secret_dir, allowed_dir.join("dyn_escape")).unwrap();
  std::fs::write(allowed_dir.join("in_policy.txt"), b"ok").unwrap();
  std::fs::write(internal_sub.join("via_internal.txt"), b"ok-internal").unwrap();

  let mut recorded = Vec::new();
  let mut saw_in_policy = false;
  let mut saw_internal_link = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(saw_in_policy && saw_internal_link) {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/in_policy.txt") {
        saw_in_policy = true;
      }
      if ev.url.as_str().ends_with("/internal_link/via_internal.txt") {
        saw_internal_link = true;
      }
      recorded.push(ev);
    }
  })
  .await
  .expect("timed out waiting for in-policy watch events");

  std::fs::write(allowed_dir.join("post_check_sentinel.txt"), b"sentinel").unwrap();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      let done = ev.url.as_str().ends_with("/post_check_sentinel.txt");
      recorded.push(ev);
      if done {
        break;
      }
    }
  })
  .await
  .expect("timed out waiting for post-check sentinel watch event");

  watcher.dispose();

  assert!(saw_in_policy, "expected watch event for in_policy.txt, got: {recorded:?}");
  assert!(saw_internal_link, "expected watch event through allowed internal_link, got: {recorded:?}");
  for ev in &recorded {
    let url_str = ev.url.as_str();
    assert!(
      !url_str.contains("live_canary.txt") && !url_str.contains("preexisting_canary.txt") && !url_str.contains("dir_escape") && !url_str.contains("dyn_escape") && !url_str.contains("/secret"),
      "out-of-policy watch event leaked: {ev:?}"
    );
  }
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_dynamic_in_policy_directory_symlink() {
  use std::os::unix::fs::symlink;
  use std::time::Duration;

  let dir = crate::common::TempDir::new("watch-dyn-symlink");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed/sub")).unwrap();

  let allowed_dir = root.join("allowed");
  let internal_sub = allowed_dir.join("sub");
  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch(allowed_url.clone(), WatchOptions::default()).expect("watch on allowed dir succeeds");

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
  let _unsub_ev = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  crate::common::wait_for_ready(&watcher).await;

  // Dynamically create an in-policy directory symlink and sync the watcher so the alias
  // is registered before writing through its target.
  symlink(&internal_sub, allowed_dir.join("dyn_link")).unwrap();
  crate::common::sync_watcher_with_sentinel(&allowed_dir, &mut ev_rx, "sync_dyn_link.txt", "/sync_dyn_link.txt").await;
  std::fs::write(internal_sub.join("via_dyn.txt"), b"dynamic-ok").unwrap();

  let mut recorded = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      let matched = ev.url.as_str().ends_with("/dyn_link/via_dyn.txt");
      recorded.push(ev);
      if matched {
        break;
      }
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for /dyn_link/via_dyn.txt event, got: {recorded:?}"));

  watcher.dispose();
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_symlink_removal_stops_alias_fanout() {
  use std::os::unix::fs::symlink;
  use std::time::Duration;

  let dir = crate::common::TempDir::new("watch-remove-symlink");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed/sub")).unwrap();

  let allowed_dir = root.join("allowed");
  let internal_sub = allowed_dir.join("sub");
  let link_path = allowed_dir.join("removable_link");
  symlink(&internal_sub, &link_path).unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch(allowed_url.clone(), WatchOptions::default()).expect("watch on allowed dir succeeds");

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
  let _unsub_ev = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  crate::common::wait_for_ready(&watcher).await;

  std::fs::write(internal_sub.join("before_remove.txt"), b"before").unwrap();
  crate::common::wait_for_event_suffix(&mut ev_rx, "/removable_link/before_remove.txt", Duration::from_secs(5)).await;

  std::fs::remove_file(&link_path).unwrap();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/removable_link") && matches!(ev.kind, cordis_fs::WatchEventKind::Remove) {
        break;
      }
    }
  })
  .await
  .expect("timed out waiting for removable_link removal event");

  std::fs::write(internal_sub.join("after_remove.txt"), b"after").unwrap();
  std::fs::write(allowed_dir.join("sentinel.txt"), b"done").unwrap();

  let mut post_remove = Vec::new();
  let mut saw_canonical = false;
  let mut saw_sentinel = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(saw_canonical && saw_sentinel) {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/sub/after_remove.txt") {
        saw_canonical = true;
      }
      if ev.url.as_str().ends_with("/sentinel.txt") {
        saw_sentinel = true;
      }
      post_remove.push(ev);
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for post-remove events (saw_canonical={saw_canonical}, saw_sentinel={saw_sentinel}), got: {post_remove:?}"));

  watcher.dispose();

  for ev in &post_remove {
    assert!(!ev.url.as_str().contains("/removable_link/after_remove.txt"), "stale symlink alias leaked event after removal: {ev:?}");
  }
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_watch_symlink_cycles_do_not_hang_or_loop() {
  use std::os::unix::fs::symlink;
  use std::time::Duration;

  let dir = crate::common::TempDir::new("watch-symlink-cycles");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed/a")).unwrap();
  std::fs::create_dir_all(root.join("allowed/b")).unwrap();

  let allowed_dir = root.join("allowed");
  let dir_a = allowed_dir.join("a");
  let dir_b = allowed_dir.join("b");

  symlink(&allowed_dir, allowed_dir.join("self_loop")).unwrap();
  symlink(&allowed_dir, dir_a.join("parent_loop")).unwrap();
  symlink(&dir_b, dir_a.join("to_b")).unwrap();
  symlink(&dir_a, dir_b.join("to_a")).unwrap();
  symlink(allowed_dir.join("eloop_b"), allowed_dir.join("eloop_a")).unwrap();
  symlink(allowed_dir.join("eloop_a"), allowed_dir.join("eloop_b")).unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  let watcher = scoped.watch(allowed_url.clone(), WatchOptions::default()).expect("watch on cyclic tree succeeds without hanging");

  let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel::<cordis_fs::WatchEvent>();
  let _unsub_ev = watcher.on_event(move |ev| {
    let _ = ev_tx.send(ev);
  });

  crate::common::wait_for_ready(&watcher).await;

  std::fs::write(dir_a.join("ping.txt"), b"ping").unwrap();
  std::fs::write(allowed_dir.join("cycle_sentinel.txt"), b"ok").unwrap();

  let mut recorded = Vec::new();
  let mut saw_canonical = false;
  let mut saw_alias = false;
  let mut saw_sentinel = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    while !(saw_canonical && saw_alias && saw_sentinel) {
      let ev = ev_rx.recv().await.expect("watch event channel closed");
      if ev.url.as_str().ends_with("/a/ping.txt") {
        saw_canonical = true;
      }
      if ev.url.as_str().ends_with("/b/to_a/ping.txt") {
        saw_alias = true;
      }
      if ev.url.as_str().ends_with("/cycle_sentinel.txt") {
        saw_sentinel = true;
      }
      recorded.push(ev);
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for cyclic tree watch events, got: {recorded:?}"));

  watcher.dispose();

  for ev in &recorded {
    let url_str = ev.url.as_str();
    assert!(!url_str.contains("/self_loop/") && !url_str.contains("/parent_loop/"), "ancestor cycle symlink should not fan out events: {ev:?}");
  }
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn local_fs_resolve_and_stat_respects_follow_and_policy() {
  use cordis_fs::entry::EntryType;
  use std::os::unix::fs::symlink;

  let dir = crate::common::TempDir::new("resolve-and-stat-policy");
  let root = dir.path();
  std::fs::create_dir_all(root.join("allowed")).unwrap();
  std::fs::create_dir_all(root.join("secret")).unwrap();

  let allowed_dir = root.join("allowed");
  let secret_dir = root.join("secret");
  std::fs::write(secret_dir.join("marker.txt"), "top-secret").unwrap();

  let allowed_url = Url::from_directory_path(&allowed_dir).unwrap();

  let fs = Fs::new();
  let _guard = fs.mount("file:", Arc::new(cordis_fs::LocalFs::new())).unwrap();

  symlink("../secret/marker.txt", allowed_dir.join("escape_marker")).unwrap();
  symlink("../secret", allowed_dir.join("dir_escape")).unwrap();
  symlink("../secret/dangling_new.txt", allowed_dir.join("dangling_escape")).unwrap();
  symlink("../secret/missing_dir/deep.txt", allowed_dir.join("dangling_deep")).unwrap();

  let scoped = fs.with_intercept(FsIntercept::allow(allowed_url.as_str(), FsPermissionSet::ALL)).unwrap();

  for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep", "dir_escape/marker.txt", "dir_escape/missing.txt"] {
    let err = scoped.resolve_and_stat(allowed_url.join(name).unwrap(), StatOptions { follow: true }).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "resolve_and_stat({name}, follow: true) must be denied");
  }

  for name in ["escape_marker", "dir_escape", "dangling_escape", "dangling_deep"] {
    let link_url = allowed_url.join(name).unwrap();
    let res = scoped.resolve_and_stat(link_url.clone(), StatOptions { follow: false }).await.unwrap_or_else(|e| panic!("resolve_and_stat({name}, follow: false) failed: {e}"));
    assert_eq!(res.stats.entry_type, EntryType::Symlink);
    assert_eq!(res.url, link_url);
    assert!(!res.url.as_str().contains("/secret"), "resolved URL must not leak denied target: {}", res.url);
  }

  for name in ["dir_escape/marker.txt", "dir_escape/missing.txt"] {
    let err = scoped.resolve_and_stat(allowed_url.join(name).unwrap(), StatOptions { follow: false }).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "resolve_and_stat({name}, follow: false) must be denied");
  }

  let err = scoped.resolve_and_stat(allowed_url.join("dir_escape/").unwrap(), StatOptions { follow: false }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::InterceptDenied);
}
