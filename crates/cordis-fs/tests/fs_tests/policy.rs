#[cfg(feature = "memory")]
use std::sync::Arc;

#[cfg(feature = "memory")]
use url::Url;

#[cfg(feature = "memory")]
use cordis_fs::entry::{
    AccessMode, CopyOptions, EntryType, MkdirOptions, RemoveOptions, StatOptions, Stats,
    TransferOptions, WriteOptions, WriteResult,
};
#[cfg(feature = "memory")]
use cordis_fs::error::{FsErrorCode, FsResult};
#[cfg(feature = "memory")]
use cordis_fs::intercept::{FsIntercept, FsPermissionSet};
#[cfg(feature = "memory")]
use cordis_fs::provider::{BoxFuture, ByteStream, FsProvider, SupportedOps};
#[cfg(feature = "memory")]
use cordis_fs::watcher::WatchOptions;

#[cfg(feature = "memory")]
use cordis_fs::fs::Fs;

#[cfg(feature = "memory")]
#[tokio::test]
async fn intercept_denies_every_fs_and_ref_method_fail_fast() {
    use cordis_fs::memory::MemoryFs;

    let fs = Fs::new();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    fs.mkdir("memory:///allowed/sub", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.mkdir("memory:///secret", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.file("memory:///allowed/hello.txt")
        .unwrap()
        .write("hello", WriteOptions::default())
        .await
        .unwrap();
    fs.file("memory:///secret/data.txt")
        .unwrap()
        .write("top-secret", WriteOptions::default())
        .await
        .unwrap();

    let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();

    // FileRef methods
    let file_ref = deny_all.file("memory:///allowed/hello.txt").unwrap();
    assert_eq!(
        file_ref.stream(None).err().unwrap().code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        file_ref.bytes(None).await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        file_ref.text(None).await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        file_ref
            .write("nope", WriteOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // DirRef methods
    let dir_ref = deny_all.dir("memory:///allowed").unwrap();
    assert_eq!(
        dir_ref.list().await.unwrap_err().code,
        FsErrorCode::InterceptDenied
    );

    // Every Fs entry point
    assert_eq!(
        deny_all
            .access("memory:///allowed/hello.txt", AccessMode::Write)
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .rename("memory:///allowed/hello.txt", "memory:///allowed/moved.txt")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .remove("memory:///allowed/hello.txt", RemoveOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .stat("memory:///allowed/hello.txt", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .exists("memory:///allowed/hello.txt")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .readdir("memory:///allowed")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .mkdir("memory:///allowed/newdir", MkdirOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .symlink("hello.txt", "memory:///allowed/link")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .readlink("memory:///secret/link")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .realpath("memory:///secret/link")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .copy(
                "memory:///allowed/hello.txt",
                "memory:///allowed/copy.txt",
                CopyOptions::default(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    assert_eq!(
        deny_all
            .watch("memory:///allowed", WatchOptions::default())
            .err()
            .unwrap()
            .code,
        FsErrorCode::InterceptDenied
    );

    // Read-only view allows read/stat/readdir/watch(if granted) and propagates policy to DirEntryRef children.
    let ro = fs
        .with_intercept(
            FsIntercept::allow("memory:///allowed/", FsPermissionSet::READ_WATCH)
                .with_base_url(Url::parse("memory:///allowed").unwrap()),
        )
        .unwrap();
    assert_eq!(ro.base_url().map(Url::as_str), Some("memory:///allowed/"));
    assert_eq!(
        ro.file("hello.txt").unwrap().text(None).await.unwrap(),
        "hello"
    );
    assert!(ro.stat("hello.txt", StatOptions::default()).await.is_ok());
    assert!(ro.watch(".", WatchOptions::default()).is_ok());

    let entries = ro.readdir(".").await.unwrap();
    let file_entry = entries
        .iter()
        .find_map(|e| e.as_file())
        .expect("hello.txt in listing");
    assert_eq!(file_entry.text(None).await.unwrap(), "hello");
    assert_eq!(
        file_entry
            .write("mutated", WriteOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn nested_scoped_intercept_intersection_never_widens() {
    use cordis_core::Context;
    use cordis_fs::memory::MemoryFs;

    let ctx = Context::new();
    let fs = Fs::new();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    fs.mkdir("memory:///workspace/docs", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.file("memory:///workspace/docs/guide.md")
        .unwrap()
        .write("guide", WriteOptions::default())
        .await
        .unwrap();
    fs.file("memory:///workspace/root.txt")
        .unwrap()
        .write("root", WriteOptions::default())
        .await
        .unwrap();

    ctx.provide::<Fs>(Arc::new(fs)).unwrap();

    // Unrestricted context -> zero-overhead policy: None
    let unrestricted_scoped = ctx.service::<Fs>().unwrap();
    let unrestricted_fs = Fs::from_scoped(&unrestricted_scoped).unwrap();
    assert!(unrestricted_fs.policy().is_none());

    // Outer context: READ | WRITE on memory:///workspace/
    let outer_ctx = ctx.intercept::<Fs>(FsIntercept::allow(
        "memory:///workspace/",
        FsPermissionSet::READ | FsPermissionSet::WRITE,
    ));
    // Inner context attempts to narrow to docs/ READ and widen to memory: ALL + file: ALL
    let inner_ctx = outer_ctx.intercept::<Fs>(
        FsIntercept::allow("memory:///workspace/docs/", FsPermissionSet::READ)
            .with_scheme("memory", FsPermissionSet::WATCH)
            .with_scheme("file", FsPermissionSet::ALL),
    );

    let scoped = inner_ctx.service::<Fs>().unwrap();
    let narrowed = Fs::from_scoped(&scoped).unwrap();

    // Allowed: READ under memory:///workspace/docs/
    assert_eq!(
        narrowed
            .file("memory:///workspace/docs/guide.md")
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "guide"
    );
    // Denied: WRITE under docs/ (inner narrowed out WRITE)
    assert_eq!(
        narrowed
            .file("memory:///workspace/docs/guide.md")
            .unwrap()
            .write("no", WriteOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    // Denied: WATCH (outer did not grant WATCH, inner cannot widen)
    assert_eq!(
        narrowed
            .watch("memory:///workspace/docs", WatchOptions::default())
            .err()
            .unwrap()
            .code,
        FsErrorCode::InterceptDenied
    );
    // Denied: READ outside docs/
    assert_eq!(
        narrowed
            .stat("memory:///workspace/root.txt", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    // Denied: file: scheme (outer only allowed memory:///workspace/)
    assert_eq!(
        narrowed
            .stat("file:///etc/hosts", StatOptions::default())
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn rename_copy_dual_endpoints_and_symlink_escape_are_blocked() {
    use cordis_fs::memory::MemoryFs;

    let fs = Fs::new();
    let mem = Arc::new(MemoryFs::new());
    let _guard = fs.mount("memory:", mem).unwrap();

    fs.mkdir("memory:///src", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.mkdir("memory:///dst", MkdirOptions { recursive: true })
        .await
        .unwrap();
    fs.mkdir("memory:///outside", MkdirOptions { recursive: true })
        .await
        .unwrap();

    fs.file("memory:///src/a.txt")
        .unwrap()
        .write("alpha", WriteOptions::default())
        .await
        .unwrap();
    fs.file("memory:///outside/target.txt")
        .unwrap()
        .write("protected", WriteOptions::default())
        .await
        .unwrap();

    // READ on /src/, WRITE on /dst/
    let scoped = fs
        .with_intercept(
            FsIntercept::allow("memory:///src/", FsPermissionSet::READ)
                .with_rule("memory:///dst/", FsPermissionSet::WRITE),
        )
        .unwrap();

    // copy(src -> dst) succeeds because src has READ and dst has WRITE
    scoped
        .copy(
            "memory:///src/a.txt",
            "memory:///dst/a.txt",
            CopyOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        fs.file("memory:///dst/a.txt")
            .unwrap()
            .text(None)
            .await
            .unwrap(),
        "alpha"
    );

    // copy(dst -> dst) denied because dst lacks READ
    assert_eq!(
        scoped
            .copy(
                "memory:///dst/a.txt",
                "memory:///dst/b.txt",
                CopyOptions::default(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    // copy(src -> src) denied because src lacks WRITE
    assert_eq!(
        scoped
            .copy(
                "memory:///src/a.txt",
                "memory:///src/b.txt",
                CopyOptions::default(),
            )
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // rename(src -> dst) denied because src lacks WRITE
    assert_eq!(
        scoped
            .rename("memory:///src/a.txt", "memory:///dst/moved.txt")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );
    // rename(dst -> src) denied because src lacks WRITE
    assert_eq!(
        scoped
            .rename("memory:///dst/a.txt", "memory:///src/moved.txt")
            .await
            .unwrap_err()
            .code,
        FsErrorCode::InterceptDenied
    );

    // Symlink-target write checks using a provider with realpath + symlink support
    // (both staged atomic via file_target and non-atomic direct write).
    struct SymlinkEscapeProvider {
        write_calls: std::sync::atomic::AtomicUsize,
        link_url: Url,
        outside_target: Url,
    }

    impl FsProvider for SymlinkEscapeProvider {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                write: true,
                stat: true,
                realpath: true,
                rename: true,
                remove: true,
                ..SupportedOps::default()
            }
        }

        fn capabilities(&self) -> cordis_fs::provider::Capabilities {
            cordis_fs::provider::Capabilities {
                exclusive: true,
                atomic: false,
                ..cordis_fs::provider::Capabilities::default()
            }
        }

        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            let is_link = url == self.link_url;
            Box::pin(async move {
                let entry_type = if is_link && !follow {
                    EntryType::Symlink
                } else {
                    EntryType::File
                };
                Ok(Stats {
                    entry_type,
                    size: 9,
                    mtime_ms: 0,
                    mode: Some(0o644),
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::entry::RealpathResult>> {
            let resolved = if url == self.link_url {
                self.outside_target.clone()
            } else {
                url
            };
            Box::pin(async move { Ok(cordis_fs::entry::RealpathResult { url: resolved }) })
        }

        fn write(
            &self,
            _url: Url,
            _body: ByteStream,
            _options: TransferOptions,
        ) -> BoxFuture<'_, FsResult<WriteResult>> {
            self.write_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { Ok(WriteResult::default()) })
        }
    }

    let link_url = Url::parse("sym:///dst/escape_link").unwrap();
    let outside_target = Url::parse("sym:///outside/target.txt").unwrap();
    let sym_provider = Arc::new(SymlinkEscapeProvider {
        write_calls: std::sync::atomic::AtomicUsize::new(0),
        link_url: link_url.clone(),
        outside_target,
    });
    let _sym_guard = fs
        .mount("sym:", Arc::clone(&sym_provider) as Arc<dyn FsProvider>)
        .unwrap();
    let sym_scoped = fs
        .with_intercept(FsIntercept::allow("sym:///dst/", FsPermissionSet::WRITE))
        .unwrap();

    let atomic_err = sym_scoped
        .file(link_url.clone())
        .unwrap()
        .write(
            "pwned-atomic",
            WriteOptions {
                atomic: true,
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(atomic_err.code, FsErrorCode::InterceptDenied);

    let direct_err = sym_scoped
        .file(link_url)
        .unwrap()
        .write("pwned-direct", WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(direct_err.code, FsErrorCode::InterceptDenied);

    assert_eq!(
        sym_provider
            .write_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "symlink-target intercept check must block before any provider write"
    );
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn mount_is_rejected_on_restricted_and_deny_all_views() {
    let fs = Fs::new();
    let mem = Arc::new(cordis_fs::MemoryFs::new());
    let _root_guard = fs
        .mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .expect("unrestricted mount succeeds");

    let unrestricted_view = fs.with_intercept(FsIntercept::unrestricted()).unwrap();
    let temp_guard = unrestricted_view
        .mount("mem2:", Arc::clone(&mem) as Arc<dyn FsProvider>)
        .expect("unrestricted derived view can mount");
    drop(temp_guard);

    let prefix_scoped = fs
        .with_intercept(FsIntercept::allow(
            "memory:///allowed/",
            FsPermissionSet::ALL,
        ))
        .unwrap();
    assert_eq!(
        prefix_scoped
            .mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>)
            .err()
            .expect("prefix-restricted mount must fail")
            .code,
        FsErrorCode::InterceptDenied
    );

    let deny_all = fs.with_intercept(FsIntercept::deny_all()).unwrap();
    assert_eq!(
        deny_all
            .mount("evil:", Arc::clone(&mem) as Arc<dyn FsProvider>)
            .err()
            .expect("deny-all mount must fail")
            .code,
        FsErrorCode::InterceptDenied
    );
}
