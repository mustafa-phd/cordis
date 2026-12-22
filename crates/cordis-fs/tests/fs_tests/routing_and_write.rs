use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use url::Url;

use cordis_fs::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, RemoveOptions, StatOptions, Stats,
    TransferOptions, WriteOptions, WriteResult,
};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::provider::{BoxFuture, ByteStream, FsProvider, SupportedOps};
use cordis_fs::watcher::{WatchDisposer, WatchOptions, Watcher};

use cordis_fs::fs::Fs;

struct MockProvider {
    ops: SupportedOps,
    stat_type: EntryType,
}

impl MockProvider {
    fn with_ops(ops: SupportedOps) -> Arc<Self> {
        Arc::new(Self {
            ops,
            stat_type: EntryType::File,
        })
    }

    fn with_stat_type(ops: SupportedOps, stat_type: EntryType) -> Arc<Self> {
        Arc::new(Self { ops, stat_type })
    }
}

impl FsProvider for MockProvider {
    fn supported_ops(&self) -> SupportedOps {
        self.ops
    }

    fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        let entry_type = self.stat_type;
        Box::pin(async move {
            Ok(Stats {
                entry_type,
                size: 0,
                mtime_ms: 0,
                mode: None,
                ino: None,
                dev: None,
                version: None,
            })
        })
    }

    fn copy(
        &self,
        _src: Url,
        _dest: Url,
        _exclusive: bool,
        _atomic: bool,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn watch(&self, _watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
        Ok(Box::new(|| {}))
    }
}

fn assert_not_supported(err: FsError, expected_url: &str, prefix: &str, op: &str) {
    assert_eq!(err.code, FsErrorCode::NotSupported);
    assert_eq!(err.url().map(Url::as_str), Some(expected_url));
    assert_eq!(
        err.message,
        format!("the provider mounted at {prefix} does not support {op}()")
    );
}

#[tokio::test]
async fn unsupported_returning_ops_report_exact_error() {
    let fs = Fs::new();
    let _guard = fs
        .mount("mock:", MockProvider::with_ops(SupportedOps::default()))
        .unwrap();

    let err = fs.file("mock:///a").unwrap().stream(None).err().unwrap();
    assert_not_supported(err, "mock:///a", "mock:", "read");

    let err = fs
        .file("mock:///a")
        .unwrap()
        .write(b"hello".to_vec(), WriteOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "mock:///a", "mock:", "write");

    let err = fs.access("mock:///a", AccessMode::Write).await.unwrap_err();
    assert_not_supported(err, "mock:///a", "mock:", "access");

    let err = fs.rename("mock:///from", "mock:///to").await.unwrap_err();
    assert_not_supported(err, "mock:///from", "mock:", "rename");

    let err = fs
        .remove("mock:///a", RemoveOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "mock:///a", "mock:", "remove");

    let err = fs
        .stat("mock:///a", StatOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "mock:///a", "mock:", "stat");

    let err = fs.readdir("mock:///dir").await.unwrap_err();
    assert_not_supported(err, "mock:///dir/", "mock:", "readdir");

    let err = fs
        .mkdir("mock:///dir", MkdirOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "mock:///dir", "mock:", "mkdir");

    let err = fs.symlink("target", "mock:///link").await.unwrap_err();
    assert_not_supported(err, "mock:///link", "mock:", "symlink");

    let err = fs.readlink("mock:///link").await.unwrap_err();
    assert_not_supported(err, "mock:///link", "mock:", "readlink");

    let err = fs
        .watch("mock:///a", WatchOptions::default())
        .err()
        .unwrap();
    assert_not_supported(err, "mock:///a", "mock:", "watch");
}

#[tokio::test]
async fn copy_file_and_copy_link_capability_guards() {
    let fs = Fs::new();
    let src_no_read = MockProvider::with_ops(SupportedOps {
        stat: true,
        ..SupportedOps::default()
    });
    let dst_with_write = MockProvider::with_ops(SupportedOps {
        write: true,
        ..SupportedOps::default()
    });
    let _g1 = fs.mount("src1:", src_no_read).unwrap();
    let _g2 = fs.mount("dst1:", dst_with_write).unwrap();

    let err = fs
        .copy("src1:///file", "dst1:///file", CopyOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "src1:///file", "src1:", "read");

    let src_with_read = MockProvider::with_ops(SupportedOps {
        stat: true,
        read: true,
        ..SupportedOps::default()
    });
    let dst_no_write = MockProvider::with_ops(SupportedOps::default());
    let _g3 = fs.mount("src2:", src_with_read).unwrap();
    let _g4 = fs.mount("dst2:", dst_no_write).unwrap();

    let err = fs
        .copy("src2:///file", "dst2:///file", CopyOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "dst2:///file", "dst2:", "write");

    // Native same-mount copy must work without requiring ops.write or ops.read.
    let native_copy = MockProvider::with_ops(SupportedOps {
        stat: true,
        copy: true,
        ..SupportedOps::default()
    });
    let _g5 = fs.mount("same:", native_copy).unwrap();
    fs.copy("same:///a", "same:///b", CopyOptions::default())
        .await
        .unwrap();

    // copy_link guards destination symlink() and attaches `to`.
    let src_symlink = MockProvider::with_stat_type(
        SupportedOps {
            stat: true,
            ..SupportedOps::default()
        },
        EntryType::Symlink,
    );
    let dst_no_symlink = MockProvider::with_ops(SupportedOps::default());
    let _g6 = fs.mount("lsrc:", src_symlink).unwrap();
    let _g7 = fs.mount("ldst:", dst_no_symlink).unwrap();

    let err = fs
        .copy("lsrc:///link", "ldst:///link", CopyOptions::default())
        .await
        .unwrap_err();
    assert_not_supported(err, "ldst:///link", "ldst:", "symlink");
}

#[test]
fn reroute_watchers_emits_not_supported_error() {
    let fs = Fs::new();
    let watch_provider = MockProvider::with_ops(SupportedOps {
        watch: true,
        ..SupportedOps::default()
    });
    let first_guard = fs.mount("mock:", watch_provider).unwrap();

    let watcher = fs
        .watch("mock:///watched", WatchOptions::default())
        .unwrap();
    let errors = Arc::new(Mutex::new(Vec::new()));
    let errors_clone = Arc::clone(&errors);
    let _unsub = watcher.on_error(move |err| {
        lock(&errors_clone).push(err);
    });

    first_guard.unmount();

    let no_watch_provider = MockProvider::with_ops(SupportedOps::default());
    let _second_guard = fs.mount("mock:", no_watch_provider).unwrap();

    let captured = lock(&errors);
    assert_eq!(captured.len(), 1);
    assert_not_supported(captured[0].clone(), "mock:///watched", "mock:", "watch");
}

struct TaggedProvider {
    tag: &'static str,
}

impl TaggedProvider {
    fn new(tag: &'static str) -> Arc<Self> {
        Arc::new(Self { tag })
    }
}

impl FsProvider for TaggedProvider {
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            stat: true,
            ..SupportedOps::default()
        }
    }

    fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        let tag = self.tag;
        Box::pin(async move {
            Ok(Stats {
                entry_type: EntryType::File,
                size: tag.len() as u64,
                mtime_ms: 0,
                mode: None,
                ino: None,
                dev: None,
                version: Some(tag.to_owned()),
            })
        })
    }
}

#[tokio::test]
async fn mount_table_routes_catch_all_scheme_and_nested_url_prefixes_with_boundaries() {
    let fs = Fs::new();

    // Catch-all matches everything and blocks any overlapping mount.
    let catch_all = fs.mount("", TaggedProvider::new("catch-all")).unwrap();
    assert_eq!(
        fs.stat("alpha:///x", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("catch-all")
    );
    assert_eq!(
        fs.mount("alpha:", TaggedProvider::new("a"))
            .err()
            .unwrap()
            .code,
        FsErrorCode::AlreadyExists
    );
    assert_eq!(
        fs.mount("alpha://host/a/", TaggedProvider::new("a"))
            .err()
            .unwrap()
            .code,
        FsErrorCode::AlreadyExists
    );
    catch_all.unmount();

    // Scheme mount + disjoint URL mounts on another scheme.
    let scheme_guard = fs.mount("mem:", TaggedProvider::new("mem-scheme")).unwrap();
    let url_a = fs.mount("app://host/a", TaggedProvider::new("a")).unwrap();
    let url_a2 = fs
        .mount("app://host/a2/", TaggedProvider::new("a2"))
        .unwrap();
    let url_sub = fs
        .mount("app://host/b/sub/", TaggedProvider::new("b-sub"))
        .unwrap();
    let opaque = fs.mount("urn:ns", TaggedProvider::new("urn-ns")).unwrap();

    // Routing checks
    assert_eq!(
        fs.stat("mem:///anything", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("mem-scheme")
    );
    // Trailing-slash boundary: "app://host/a/" matches "app://host/a", "app://host/a/", and descendants.
    for target in ["app://host/a", "app://host/a/", "app://host/a/nested/file"] {
        assert_eq!(
            fs.stat(target, StatOptions::default())
                .await
                .unwrap()
                .version
                .as_deref(),
            Some("a"),
            "failed for {target}"
        );
    }
    assert_eq!(
        fs.stat("app://host/a2", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("a2")
    );
    assert_eq!(
        fs.stat("app://host/b/sub/file", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("b-sub")
    );
    assert_eq!(
        fs.stat("app://host/b/other", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NoProvider
    );
    assert_eq!(
        fs.stat("urn:ns", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("urn-ns")
    );
    assert_eq!(
        fs.stat("urn:ns/item", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("urn-ns")
    );
    assert_eq!(
        fs.stat("urn:ns2", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::NoProvider
    );

    // Overlap rejections: catch-all, scheme, ancestor, descendant, exact duplicate.
    for overlapping in [
        "",
        "mem:",
        "mem://host/x/",
        "app:",
        "app://host/",
        "app://host/a/",
        "app://host/a/child/",
        "app://host/b/",
        "urn:",
        "urn:ns/child/",
    ] {
        assert_eq!(
            fs.mount(overlapping, TaggedProvider::new("dup"))
                .err()
                .unwrap_or_else(|| panic!("expected overlap for {overlapping}"))
                .code,
            FsErrorCode::AlreadyExists,
            "expected AlreadyExists for {overlapping}"
        );
    }

    // Unmounting all `app:` URL prefixes prunes the trie so `app:` can be mounted.
    url_a.unmount();
    url_a2.unmount();
    url_sub.unmount();
    let app_scheme = fs.mount("app:", TaggedProvider::new("app-all")).unwrap();
    assert_eq!(
        fs.stat("app://host/b/other", StatOptions::default())
            .await
            .unwrap()
            .version
            .as_deref(),
        Some("app-all")
    );
    app_scheme.unmount();
    scheme_guard.unmount();
    opaque.unmount();

    // Catch-all can be mounted again once all mounts are removed.
    let _catch_all_again = fs.mount("", TaggedProvider::new("again")).unwrap();
}

struct StagingWriteProvider {
    atomic: bool,
    collisions_left: std::sync::atomic::AtomicUsize,
    files: Mutex<HashMap<String, Vec<u8>>>,
    write_calls: std::sync::atomic::AtomicUsize,
}

impl StagingWriteProvider {
    fn new(atomic: bool, collisions: usize) -> Arc<Self> {
        Arc::new(Self {
            atomic,
            collisions_left: std::sync::atomic::AtomicUsize::new(collisions),
            files: Mutex::new(HashMap::new()),
            write_calls: std::sync::atomic::AtomicUsize::new(0),
        })
    }
}

impl FsProvider for StagingWriteProvider {
    fn capabilities(&self) -> cordis_fs::provider::Capabilities {
        cordis_fs::provider::Capabilities {
            atomic: self.atomic,
            exclusive: true,
            ..cordis_fs::provider::Capabilities::default()
        }
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            write: true,
            rename: true,
            remove: true,
            stat: true,
            ..SupportedOps::default()
        }
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let files = lock(&self.files);
            match files.get(url.path()) {
                Some(bytes) => Ok(Stats {
                    entry_type: EntryType::File,
                    size: bytes.len() as u64,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                }),
                None => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
            }
        })
    }

    fn write(
        &self,
        url: Url,
        body: ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async move {
            self.write_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if options.exclusive {
                let prev = self.collisions_left.try_update(
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                    |n| n.checked_sub(1),
                );
                if prev.is_ok() {
                    return Err(FsError::new(
                        FsErrorCode::AlreadyExists,
                        Some(url),
                        "simulated temp collision",
                    ));
                }
            }
            let data = cordis_fs::provider::collect_stream(body).await?;
            lock(&self.files).insert(url.path().to_owned(), data);
            Ok(WriteResult::default())
        })
    }

    fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let mut files = lock(&self.files);
            let data = files
                .remove(src.path())
                .ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing"))?;
            files.insert(dest.path().to_owned(), data);
            Ok(())
        })
    }

    fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            lock(&self.files).remove(url.path());
            Ok(())
        })
    }
}

#[tokio::test]
async fn write_source_bytes_non_staged_and_staged_atomic_fallback() {
    let payload = b"direct-and-staged-bytes-payload".to_vec();

    // 1. Non-staged direct write (atomic: false) moves Vec<u8> directly.
    let direct = StagingWriteProvider::new(false, 0);
    let fs = Fs::new();
    let _g1 = fs
        .mount("direct:", Arc::clone(&direct) as Arc<dyn FsProvider>)
        .unwrap();
    fs.file("direct:///out.bin")
        .unwrap()
        .write(payload.clone(), WriteOptions::default())
        .await
        .unwrap();
    assert_eq!(
        direct.write_calls.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(lock(&direct.files).get("/out.bin"), Some(&payload));

    // 2. Native atomic write (caps.atomic == true) is also non-staged.
    let native_atomic = StagingWriteProvider::new(true, 0);
    let _g2 = fs
        .mount("native:", Arc::clone(&native_atomic) as Arc<dyn FsProvider>)
        .unwrap();
    fs.file("native:///out.bin")
        .unwrap()
        .write(
            payload.clone(),
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        native_atomic
            .write_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(lock(&native_atomic.files).get("/out.bin"), Some(&payload));

    // 3. Staged atomic fallback (options.atomic && !caps.atomic) retries a collision and preserves payload.
    let staged = StagingWriteProvider::new(false, 1);
    let _g3 = fs
        .mount("staged:", Arc::clone(&staged) as Arc<dyn FsProvider>)
        .unwrap();
    fs.file("staged:///out.bin")
        .unwrap()
        .write(
            payload.clone(),
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        staged.write_calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "expected 1 simulated collision + 1 successful staged write"
    );
    assert_eq!(lock(&staged.files).get("/out.bin"), Some(&payload));
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn resolve_and_stat_default_fallback_works_for_memory_and_custom_realpath_providers() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // 1. MemoryFs (realpath: false) uses default fallback calling stat() directly.
    let mem = Arc::new(cordis_fs::MemoryFs::new());
    let fs = Fs::with_base_url("memory:///").unwrap();
    let _g = fs
        .mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .unwrap();
    fs.file("memory:///hello.txt")
        .unwrap()
        .write("hello", WriteOptions::default())
        .await
        .unwrap();

    let res = fs
        .resolve_and_stat("memory:///hello.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(res.url.as_str(), "memory:///hello.txt");
    assert_eq!(res.stats.entry_type, EntryType::File);
    assert_eq!(res.stats.size, 5);

    // 2. Custom provider with realpath: true uses default fallback calling realpath() then stat().
    struct AliasProvider {
        inner: Arc<cordis_fs::MemoryFs>,
        realpath_calls: Arc<AtomicUsize>,
        realpath_urls: Arc<std::sync::Mutex<Vec<String>>>,
        stat_calls: Arc<AtomicUsize>,
        stat_args: Arc<std::sync::Mutex<Vec<(String, bool)>>>,
    }
    impl FsProvider for AliasProvider {
        fn capabilities(&self) -> cordis_fs::Capabilities {
            self.inner.capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            let mut ops = self.inner.supported_ops();
            ops.realpath = true;
            ops
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::RealpathResult>> {
            self.realpath_calls.fetch_add(1, Ordering::SeqCst);
            self.realpath_urls
                .lock()
                .unwrap()
                .push(url.as_str().to_owned());
            Box::pin(async move {
                if url.path() == "/alias.txt" {
                    return Ok(cordis_fs::RealpathResult {
                        url: Url::parse("custom:///real.txt").unwrap(),
                    });
                }
                if url.path() == "/dir-alias/" {
                    return Ok(cordis_fs::RealpathResult {
                        url: Url::parse("custom:///real-dir/").unwrap(),
                    });
                }
                Ok(cordis_fs::RealpathResult { url })
            })
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            self.stat_calls.fetch_add(1, Ordering::SeqCst);
            self.stat_args
                .lock()
                .unwrap()
                .push((url.as_str().to_owned(), follow));
            let mapped = Url::parse(&format!("memory://{}", url.path())).unwrap();
            let inner = Arc::clone(&self.inner);
            Box::pin(async move { inner.stat(mapped, follow).await })
        }
    }

    fs.file("memory:///real.txt")
        .unwrap()
        .write("canonical", WriteOptions::default())
        .await
        .unwrap();
    fs.mkdir("memory:///real-dir", MkdirOptions::default())
        .await
        .unwrap();
    fs.file("memory:///real-dir/leaf-link")
        .unwrap()
        .write("leaf", WriteOptions::default())
        .await
        .unwrap();
    let rp_calls = Arc::new(AtomicUsize::new(0));
    let rp_urls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let st_calls = Arc::new(AtomicUsize::new(0));
    let st_args = Arc::new(std::sync::Mutex::new(Vec::new()));
    let custom = Arc::new(AliasProvider {
        inner: mem,
        realpath_calls: Arc::clone(&rp_calls),
        realpath_urls: Arc::clone(&rp_urls),
        stat_calls: Arc::clone(&st_calls),
        stat_args: Arc::clone(&st_args),
    });
    let _g2 = fs.mount("custom:", custom).unwrap();

    let res = fs
        .resolve_and_stat("custom:///alias.txt", StatOptions::default())
        .await
        .unwrap();
    assert_eq!(res.url.as_str(), "custom:///real.txt");
    assert_eq!(res.stats.size, 9);
    assert_eq!(rp_calls.load(Ordering::SeqCst), 1);
    assert_eq!(st_calls.load(Ordering::SeqCst), 1);

    // 3. When follow is false, default FsProvider::resolve_and_stat calls realpath on the parent
    //    directory instead of the leaf entry and passes follow: false to stat().
    rp_urls.lock().unwrap().clear();
    st_args.lock().unwrap().clear();
    let res = fs
        .resolve_and_stat(
            "custom:///dir-alias/leaf-link",
            StatOptions { follow: false },
        )
        .await
        .unwrap();
    assert_eq!(res.url.as_str(), "custom:///real-dir/leaf-link");
    assert_eq!(res.stats.size, 4);
    assert_eq!(
        *rp_urls.lock().unwrap(),
        vec!["custom:///dir-alias/".to_owned()]
    );
    assert_eq!(
        *st_args.lock().unwrap(),
        vec![("custom:///real-dir/leaf-link".to_owned(), false)]
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn memory_read_with_version_matches_stat_and_strips_bom() {
    use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
    use cordis_fs::memory::MemoryFs;

    let fs = Fs::new();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    // Regular file with UTF-8 BOM
    fs.file("memory:///bom.yml")
        .unwrap()
        .write("\u{FEFF}hello: world\n", WriteOptions::default())
        .await
        .unwrap();
    let stats = fs
        .stat("memory:///bom.yml", StatOptions::default())
        .await
        .unwrap();
    assert!(stats.version.is_some());

    let via_ref = fs
        .file("memory:///bom.yml")
        .unwrap()
        .text_with_version(None)
        .await
        .unwrap();
    assert_eq!(via_ref.text, "hello: world\n");
    assert_eq!(via_ref.version, stats.version);

    let via_fs = fs
        .read_text_with_version("memory:///bom.yml", None)
        .await
        .unwrap();
    assert_eq!(via_fs, via_ref);

    // Empty file still returns matching version
    fs.file("memory:///empty.yml")
        .unwrap()
        .write("", WriteOptions::default())
        .await
        .unwrap();
    let empty_stats = fs
        .stat("memory:///empty.yml", StatOptions::default())
        .await
        .unwrap();
    let empty_read = fs
        .file("memory:///empty.yml")
        .unwrap()
        .text_with_version(None)
        .await
        .unwrap();
    assert_eq!(empty_read.text, "");
    assert_eq!(empty_read.version, empty_stats.version);

    // Policy enforcement matches read_stream
    let denied_fs = fs
        .with_intercept(FsIntercept::allow(
            "memory:///allowed/",
            FsPermissionSet::READ,
        ))
        .unwrap();
    let err = denied_fs
        .read_text_with_version("memory:///bom.yml", None)
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    let ref_err = denied_fs
        .file("memory:///bom.yml")
        .unwrap()
        .text_with_version(None)
        .await
        .unwrap_err();
    assert_eq!(ref_err.code, FsErrorCode::InterceptDenied);
}

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
#[tokio::test]
async fn local_read_with_version_matches_stat_for_empty_small_and_large_files() {
    use cordis_fs::local::LocalFs;

    let temp_dir = std::env::temp_dir().join(format!(
        "cordis-fs-versioned-read-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let fs = Fs::new();
    let local = Arc::new(LocalFs::new());
    let _guard = fs.mount("file:", local).unwrap();

    let empty_url = Url::from_file_path(temp_dir.join("empty.yml")).unwrap();
    let small_url = Url::from_file_path(temp_dir.join("small.yml")).unwrap();
    let large_url = Url::from_file_path(temp_dir.join("large.yml")).unwrap();

    // 1. Empty file (ReadInit::Empty)
    fs.file(empty_url.clone())
        .unwrap()
        .write("", WriteOptions::default())
        .await
        .unwrap();
    let empty_stats = fs
        .stat(empty_url.clone(), StatOptions::default())
        .await
        .unwrap();
    let empty_read = fs
        .file(empty_url.clone())
        .unwrap()
        .text_with_version(None)
        .await
        .unwrap();
    assert_eq!(empty_read.text, "");
    assert!(empty_stats.version.is_some());
    assert_eq!(empty_read.version, empty_stats.version);

    // 2. Small file with BOM (ReadInit::Single)
    fs.file(small_url.clone())
        .unwrap()
        .write("\u{FEFF}- id: a\n", WriteOptions::default())
        .await
        .unwrap();
    let small_stats = fs
        .stat(small_url.clone(), StatOptions::default())
        .await
        .unwrap();
    let small_read = fs
        .read_text_with_version(small_url.clone(), None)
        .await
        .unwrap();
    assert_eq!(small_read.text, "- id: a\n");
    assert_eq!(small_read.version, small_stats.version);

    // 3. Large file > 256 KiB (ReadInit::Stream)
    let large_body = "x".repeat(300 * 1024);
    fs.file(large_url.clone())
        .unwrap()
        .write(large_body.as_str(), WriteOptions::default())
        .await
        .unwrap();
    let large_stats = fs
        .stat(large_url.clone(), StatOptions::default())
        .await
        .unwrap();
    let large_read = fs
        .file(large_url.clone())
        .unwrap()
        .text_with_version(None)
        .await
        .unwrap();
    assert_eq!(large_read.text.len(), large_body.len());
    assert_eq!(large_read.version, large_stats.version);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn top_level_read_and_write_helpers_cover_bom_if_match_and_options() {
    use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
    use cordis_fs::memory::MemoryFs;
    use cordis_fs::provider::bytes_stream;

    let fs = Fs::with_base_url("memory:///").unwrap();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir("bin", MkdirOptions { recursive: true })
        .await
        .unwrap();

    // write_file with raw bytes + read_bytes roundtrip
    let raw = vec![0x00, 0xFF, 0x10, 0x20];
    let write_res = fs
        .write_file("bin/data.bin", raw.clone(), WriteOptions::default())
        .await
        .unwrap();
    assert!(write_res.version.is_some());
    assert_eq!(fs.read_bytes("bin/data.bin", None).await.unwrap(), raw);

    // write_file with a ByteStream
    fs.write_file(
        "bin/stream.bin",
        bytes_stream(b"streamed".to_vec()),
        WriteOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        fs.read_bytes("bin/stream.bin", None).await.unwrap(),
        b"streamed"
    );

    // write_text with UTF-8 BOM + read_text strips BOM + read_bytes preserves BOM
    let text_res = fs
        .write_text("notes.txt", "\u{FEFF}hello world", WriteOptions::default())
        .await
        .unwrap();
    let version = text_res.version.expect("MemoryFs reports version");
    assert_eq!(
        fs.read_bytes("notes.txt", None).await.unwrap(),
        "\u{FEFF}hello world".as_bytes()
    );
    assert_eq!(
        fs.read_text("notes.txt", None).await.unwrap(),
        "hello world"
    );

    // Conditional if_match succeeds on matching version and fails on mismatch
    assert_eq!(
        fs.read_text("notes.txt", Some(version.clone()))
            .await
            .unwrap(),
        "hello world"
    );
    assert_eq!(
        fs.read_bytes("notes.txt", Some(version)).await.unwrap(),
        "\u{FEFF}hello world".as_bytes()
    );
    assert_eq!(
        fs.read_text("notes.txt", Some("stale-version".to_owned()))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::VersionMismatch
    );
    assert_eq!(
        fs.read_bytes("notes.txt", Some("stale-version".to_owned()))
            .await
            .unwrap_err()
            .code,
        FsErrorCode::VersionMismatch
    );

    // write_text respects WriteOptions (exclusive rejects existing file)
    assert_eq!(
        fs.write_text(
            "notes.txt",
            "overwrite",
            WriteOptions {
                exclusive: true,
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap_err()
        .code,
        FsErrorCode::AlreadyExists
    );

    // Intercept policy enforcement applies to top-level helpers
    let read_only = fs
        .with_intercept(FsIntercept::allow(
            "memory:///notes.txt",
            FsPermissionSet::READ,
        ))
        .unwrap();
    assert_eq!(
        read_only.read_text("notes.txt", None).await.unwrap(),
        "hello world"
    );
    assert_eq!(
        read_only
            .write_text("notes.txt", "blocked", WriteOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mkdtemp_supports_trailing_slash_and_name_prefixes_and_rejects_missing_parent_or_policy() {
    use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
    use cordis_fs::memory::MemoryFs;

    let fs = Fs::with_base_url("memory:///workspace/").unwrap();
    let _guard = fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap();
    fs.mkdir("tmp", MkdirOptions { recursive: true })
        .await
        .unwrap();

    // Trailing-slash prefix: `tmp/` -> `memory:///workspace/tmp/<12 hex>`
    let dir1 = fs.mkdtemp("tmp/").await.unwrap();
    let dir2 = fs.mkdtemp("tmp/").await.unwrap();
    assert_ne!(dir1, dir2);
    for dir in [&dir1, &dir2] {
        let suffix = dir
            .as_str()
            .strip_prefix("memory:///workspace/tmp/")
            .expect("should preserve trailing-slash prefix");
        assert_eq!(suffix.len(), 12);
        assert!(
            suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        let stats = fs.stat(dir.clone(), StatOptions::default()).await.unwrap();
        assert_eq!(stats.entry_type, EntryType::Directory);
    }

    // Name prefix: `tmp/app-` -> `memory:///workspace/tmp/app-<12 hex>`
    let named = fs.mkdtemp("tmp/app-").await.unwrap();
    let suffix = named
        .as_str()
        .strip_prefix("memory:///workspace/tmp/app-")
        .expect("should preserve name prefix");
    assert_eq!(suffix.len(), 12);
    assert!(
        suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    let stats = fs
        .stat(named.clone(), StatOptions::default())
        .await
        .unwrap();
    assert_eq!(stats.entry_type, EntryType::Directory);

    // Non-hierarchical prefix rejected with InvalidPath
    let err = fs.mkdtemp("urn:ns").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InvalidPath);

    // Missing parent directory fails with NotFound (does not create parents)
    let err = fs.mkdtemp("nonexistent/app-").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);

    // Intercept policy denial fails with InterceptDenied
    let restricted = fs
        .with_intercept(FsIntercept::allow(
            "memory:///workspace/allowed/",
            FsPermissionSet::WRITE,
        ))
        .unwrap();
    let err = restricted.mkdtemp("tmp/app-").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
}

#[tokio::test]
async fn mkdtemp_retries_collisions_up_to_16_and_stops_immediately_on_other_errors() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MkdirScriptProvider {
        fail_code: FsErrorCode,
        failures_left: AtomicUsize,
        calls: AtomicUsize,
        recursive_seen: Mutex<Vec<bool>>,
    }

    impl MkdirScriptProvider {
        fn new(fail_code: FsErrorCode, failures: usize) -> Arc<Self> {
            Arc::new(Self {
                fail_code,
                failures_left: AtomicUsize::new(failures),
                calls: AtomicUsize::new(0),
                recursive_seen: Mutex::new(Vec::new()),
            })
        }
    }

    impl FsProvider for MkdirScriptProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                mkdir: true,
                ..SupportedOps::default()
            }
        }

        fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            lock(&self.recursive_seen).push(recursive);
            let fail = self
                .failures_left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            let code = self.fail_code;
            Box::pin(async move {
                if fail {
                    Err(FsError::new(code, Some(url), "simulated mkdir error"))
                } else {
                    Ok(())
                }
            })
        }
    }

    let fs = Fs::new();

    // 1. Retries AlreadyExists collisions and succeeds once a slot is free
    let retry_ok = MkdirScriptProvider::new(FsErrorCode::AlreadyExists, 3);
    let _g1 = fs
        .mount("retry:", Arc::clone(&retry_ok) as Arc<dyn FsProvider>)
        .unwrap();
    let created = fs.mkdtemp("retry:///tmp/job-").await.unwrap();
    assert!(created.as_str().starts_with("retry:///tmp/job-"));
    assert_eq!(retry_ok.calls.load(Ordering::SeqCst), 4);
    assert_eq!(*lock(&retry_ok.recursive_seen), vec![false; 4]);

    // 2. Exhausts all 16 attempts on persistent AlreadyExists and returns AlreadyExists
    let always_collide = MkdirScriptProvider::new(FsErrorCode::AlreadyExists, 100);
    let _g2 = fs
        .mount(
            "collide:",
            Arc::clone(&always_collide) as Arc<dyn FsProvider>,
        )
        .unwrap();
    let err = fs.mkdtemp("collide:///tmp/").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::AlreadyExists);
    assert_eq!(always_collide.calls.load(Ordering::SeqCst), 16);

    // 3. Stops immediately on non-collision errors (e.g. NotFound) without retrying
    let missing_parent = MkdirScriptProvider::new(FsErrorCode::NotFound, 100);
    let _g3 = fs
        .mount(
            "missing:",
            Arc::clone(&missing_parent) as Arc<dyn FsProvider>,
        )
        .unwrap();
    let err = fs.mkdtemp("missing:///nope/app-").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotFound);
    assert_eq!(missing_parent.calls.load(Ordering::SeqCst), 1);

    // 4. Stops immediately on NotSupported when provider lacks mkdir
    let _g4 = fs
        .mount("nomkdir:", MockProvider::with_ops(SupportedOps::default()))
        .unwrap();
    let err = fs.mkdtemp("nomkdir:///tmp/").await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::NotSupported);
}
