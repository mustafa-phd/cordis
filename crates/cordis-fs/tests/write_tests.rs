#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_fs::entry::{EntryType, Stats, TransferOptions, WriteOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::fs::Fs;
use cordis_fs::provider::{BoxFuture, ByteStream, Capabilities, FsProvider, SupportedOps};
use url::Url;

struct InterceptDeniedRemoveProvider {
    remove_calls: AtomicUsize,
}

impl FsProvider for InterceptDeniedRemoveProvider {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            exclusive: true,
            ..Capabilities::default()
        }
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            write: true,
            stat: true,
            rename: true,
            remove: true,
            ..SupportedOps::default()
        }
    }

    fn write(
        &self,
        _url: Url,
        _body: ByteStream,
        _options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        Box::pin(async { Ok(WriteResult::default()) })
    }

    fn stat(&self, _url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async {
            Ok(Stats {
                entry_type: EntryType::File,
                size: 0,
                mtime_ms: 0,
                mode: Some(0o644),
                ino: None,
                dev: None,
                version: None,
            })
        })
    }

    fn rename(&self, url: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            Err(FsError::new(
                FsErrorCode::Unknown,
                Some(url),
                "simulated rename failure",
            ))
        })
    }

    fn remove(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        self.remove_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            Err(FsError::intercept_denied(
                Some(url),
                "remove denied by intercept policy",
            ))
        })
    }
}

#[tokio::test]
async fn staged_atomic_write_attempts_temp_cleanup_on_rename_error() {
    let provider = Arc::new(InterceptDeniedRemoveProvider {
        remove_calls: AtomicUsize::new(0),
    });
    let fs = Fs::new();
    let _g = fs
        .mount("mock:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();
    let err = fs
        .write_file(
            "mock:///dir/file.txt",
            b"data".as_slice(),
            WriteOptions {
                atomic: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::Unknown);
    assert!(provider.remove_calls.load(Ordering::SeqCst) >= 1);
}

struct RecordingWriteProvider {
    recorded: std::sync::Mutex<Vec<TransferOptions>>,
}

impl FsProvider for RecordingWriteProvider {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            exclusive: true,
            append: true,
            ..Capabilities::default()
        }
    }

    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            write: true,
            stat: true,
            rename: true,
            remove: true,
            ..SupportedOps::default()
        }
    }

    fn write(
        &self,
        _url: Url,
        _body: ByteStream,
        options: TransferOptions,
    ) -> BoxFuture<'_, FsResult<WriteResult>> {
        self.recorded.lock().unwrap().push(options);
        Box::pin(async { Ok(WriteResult::default()) })
    }

    fn stat(&self, url: Url, _follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move { Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")) })
    }

    fn rename(&self, _src: Url, _dest: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async { Ok(()) })
    }

    fn remove(&self, _url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn write_pipeline_forwards_sync_for_direct_append_and_atomic_writes() {
    let provider = Arc::new(RecordingWriteProvider {
        recorded: std::sync::Mutex::new(Vec::new()),
    });
    let fs = Fs::new();
    let _g = fs
        .mount("rec:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();

    // Direct write with sync: false
    fs.write_file("rec:///a.txt", "one", WriteOptions::default())
        .await
        .unwrap();

    // Direct write with sync: true
    fs.write_file(
        "rec:///a.txt",
        "two",
        WriteOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Append with sync: true
    fs.append_file(
        "rec:///a.txt",
        "three",
        WriteOptions {
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Staged atomic write with sync: true
    fs.write_file(
        "rec:///b.txt",
        "four",
        WriteOptions {
            atomic: true,
            sync: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Staged atomic write with sync: false
    fs.write_file(
        "rec:///c.txt",
        "five",
        WriteOptions {
            atomic: true,
            sync: false,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let calls = provider.recorded.lock().unwrap().clone();
    assert_eq!(calls.len(), 5);
    assert!(!calls[0].sync);
    assert!(calls[1].sync);
    assert!(calls[2].sync && calls[2].append);
    assert!(calls[3].sync && calls[3].exclusive);
    assert!(!calls[4].sync && calls[4].exclusive);
}
