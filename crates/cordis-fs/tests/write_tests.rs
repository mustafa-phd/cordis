#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_fs::entry::{EntryType, Stats, TransferOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::provider::{BoxFuture, ByteStream, FsProvider, SupportedOps};
use cordis_fs::write::reserve_file;
use url::Url;

struct InterceptDeniedRemoveProvider {
    remove_calls: AtomicUsize,
}

impl FsProvider for InterceptDeniedRemoveProvider {
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            write: true,
            stat: true,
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
                mode: Some(0o444),
                ino: None,
                dev: None,
                version: None,
            })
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
async fn reserve_file_retries_cleanup_and_propagates_intercept_denied() {
    let provider = InterceptDeniedRemoveProvider {
        remove_calls: AtomicUsize::new(0),
    };
    let dest = Url::parse("mock:///dir/file.txt").unwrap();
    let err = reserve_file(&dest, &provider, &|_| true, None)
        .await
        .err()
        .expect("expected InterceptDenied");
    assert_eq!(err.code, FsErrorCode::InterceptDenied);
    assert_eq!(
        provider.remove_calls.load(Ordering::SeqCst),
        2,
        "expected initial remove + retained cleanup retry on InterceptDenied"
    );
}
