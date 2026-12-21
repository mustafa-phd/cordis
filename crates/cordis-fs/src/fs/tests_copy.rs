use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use futures_util::stream;
use url::Url;

use crate::entry::{CopyOptions, EntryType, Stats};
use crate::error::{FsError, FsErrorCode, FsResult};
use crate::provider::{BoxFuture, FsProvider, SupportedOps};

use super::Fs;
use super::copy::COPY_DIRECTORY_CONCURRENCY;

struct ConcurrentCopyProvider {
    state: Mutex<ConcurrentCopyState>,
    delay_ms: u64,
    fail_on: Option<String>,
    in_flight: std::sync::atomic::AtomicUsize,
    peak_in_flight: std::sync::atomic::AtomicUsize,
    started_copies: std::sync::atomic::AtomicUsize,
}

struct ConcurrentCopyState {
    entries: HashMap<String, Option<String>>, // None = dir, Some(content) = file
    links: HashMap<String, String>,
}

impl ConcurrentCopyProvider {
    fn new(
        entries: HashMap<String, Option<String>>,
        links: HashMap<String, String>,
        delay_ms: u64,
        fail_on: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ConcurrentCopyState { entries, links }),
            delay_ms,
            fail_on,
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            peak_in_flight: std::sync::atomic::AtomicUsize::new(0),
            started_copies: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn norm(url: &Url) -> String {
        let p = url.path().trim_end_matches('/');
        if p.is_empty() {
            "/".to_owned()
        } else {
            p.to_owned()
        }
    }

    fn resolve_link_path(state: &ConcurrentCopyState, path: &str) -> String {
        if let Some(target) = state.links.get(path) {
            return target.clone();
        }
        for (link, target) in &state.links {
            if let Some(rest) = path.strip_prefix(&format!("{link}/")) {
                return format!("{target}/{rest}");
            }
        }
        path.to_owned()
    }

    fn peak(&self) -> usize {
        self.peak_in_flight
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn started(&self) -> usize {
        self.started_copies
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl FsProvider for ConcurrentCopyProvider {
    fn supported_ops(&self) -> SupportedOps {
        SupportedOps {
            stat: true,
            readdir: true,
            mkdir: true,
            copy: true,
            readlink: true,
            symlink: true,
            remove: true,
            ..SupportedOps::default()
        }
    }

    fn capabilities(&self) -> crate::provider::Capabilities {
        crate::provider::Capabilities {
            exclusive: true,
            ..crate::provider::Capabilities::default()
        }
    }

    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        Box::pin(async move {
            let mut key = Self::norm(&url);
            let state = lock(&self.state);
            if let Some(target) = state.links.get(&key) {
                if !follow {
                    return Ok(Stats {
                        entry_type: EntryType::Symlink,
                        size: 0,
                        mtime_ms: 0,
                        mode: None,
                        ino: None,
                        dev: None,
                        version: None,
                    });
                }
                key = target.clone();
            }
            match state.entries.get(&key) {
                Some(None) => Ok(Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms: 0,
                    mode: None,
                    ino: None,
                    dev: None,
                    version: None,
                }),
                Some(Some(content)) => Ok(Stats {
                    entry_type: EntryType::File,
                    size: content.len() as u64,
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

    fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<crate::provider::DirEntryStream>> {
        Box::pin(async move {
            let raw = Self::norm(&url);
            let state = lock(&self.state);
            let resolved = Self::resolve_link_path(&state, &raw);
            let prefix = format!("{}/", resolved.trim_end_matches('/'));
            let mut items = Vec::new();
            for (k, v) in &state.entries {
                if let Some(rest) = k.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    items.push(Ok(crate::entry::DirEntry {
                        name: rest.to_owned(),
                        entry_type: if v.is_none() {
                            EntryType::Directory
                        } else {
                            EntryType::File
                        },
                    }));
                }
            }
            for k in state.links.keys() {
                if let Some(rest) = k.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    items.push(Ok(crate::entry::DirEntry {
                        name: rest.to_owned(),
                        entry_type: EntryType::Symlink,
                    }));
                }
            }
            items.sort_by(|a, b| a.as_ref().unwrap().name.cmp(&b.as_ref().unwrap().name));
            Ok(Box::pin(stream::iter(items)) as crate::provider::DirEntryStream)
        })
    }

    fn mkdir(&self, url: Url, _recursive: bool) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let key = Self::norm(&url);
            lock(&self.state).entries.insert(key, None);
            Ok(())
        })
    }

    fn copy(
        &self,
        src: Url,
        dest: Url,
        exclusive: bool,
        _atomic: bool,
    ) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            self.started_copies
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let current = self
                .in_flight
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.peak_in_flight
                .fetch_max(current, std::sync::atomic::Ordering::SeqCst);

            struct InFlightGuard<'a>(&'a std::sync::atomic::AtomicUsize);
            impl Drop for InFlightGuard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _guard = InFlightGuard(&self.in_flight);

            if self.delay_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
            }

            let src_key = Self::norm(&src);
            let dest_key = Self::norm(&dest);
            if self.fail_on.as_deref() == Some(src_key.as_str()) {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(src),
                    "injected copy failure",
                ));
            }

            let mut state = lock(&self.state);
            if exclusive && state.entries.contains_key(&dest_key) {
                return Err(FsError::new(
                    FsErrorCode::AlreadyExists,
                    Some(dest),
                    "destination already exists",
                ));
            }
            let resolved_src = Self::resolve_link_path(&state, &src_key);
            let content = state
                .entries
                .get(&resolved_src)
                .and_then(|v| v.clone())
                .ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing src"))?;
            state.entries.insert(dest_key, Some(content));
            Ok(())
        })
    }

    fn readlink(&self, url: Url) -> BoxFuture<'_, FsResult<crate::entry::ReadlinkResult>> {
        Box::pin(async move {
            let key = Self::norm(&url);
            let target =
                lock(&self.state).links.get(&key).cloned().ok_or_else(|| {
                    FsError::new(FsErrorCode::NotFound, Some(url), "missing link")
                })?;
            Ok(crate::entry::ReadlinkResult { target })
        })
    }

    fn symlink(&self, target: String, url: Url) -> BoxFuture<'_, FsResult<()>> {
        Box::pin(async move {
            let key = Self::norm(&url);
            lock(&self.state).links.insert(key, target);
            Ok(())
        })
    }
}

#[tokio::test]
async fn copy_directory_runs_concurrently_within_bound_for_flat_and_nested_trees() {
    // Flat directory with 40 files (> COPY_DIRECTORY_CONCURRENCY)
    let mut entries = HashMap::new();
    entries.insert("/src".to_owned(), None);
    for i in 0..40 {
        entries.insert(format!("/src/f{i:02}.txt"), Some(format!("data-{i}")));
    }
    let provider = ConcurrentCopyProvider::new(entries, HashMap::new(), 15, None);
    let fs = Fs::new();
    let _guard = fs
        .mount("conc:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();

    fs.copy(
        "conc:///src",
        "conc:///dest",
        CopyOptions {
            recursive: true,
            ..CopyOptions::default()
        },
    )
    .await
    .unwrap();

    assert!(
        provider.peak() > 1,
        "expected concurrent execution, got peak={}",
        provider.peak()
    );
    assert!(
        provider.peak() <= COPY_DIRECTORY_CONCURRENCY,
        "expected peak <= {COPY_DIRECTORY_CONCURRENCY}, got {}",
        provider.peak()
    );
    {
        let state = lock(&provider.state);
        for i in 0..40 {
            assert_eq!(
                state.entries.get(&format!("/dest/f{i:02}.txt")),
                Some(&Some(format!("data-{i}")))
            );
        }
    }

    // Nested directory tree: 20 subdirectories x 3 files = 60 files
    let mut nested = HashMap::new();
    nested.insert("/root".to_owned(), None);
    for d in 0..20 {
        nested.insert(format!("/root/d{d:02}"), None);
        for f in 0..3 {
            nested.insert(
                format!("/root/d{d:02}/f{f}.txt"),
                Some(format!("nested-{d}-{f}")),
            );
        }
    }
    let nested_provider = ConcurrentCopyProvider::new(nested, HashMap::new(), 10, None);
    let fs_nested = Fs::new();
    let _guard2 = fs_nested
        .mount(
            "nested:",
            Arc::clone(&nested_provider) as Arc<dyn FsProvider>,
        )
        .unwrap();

    fs_nested
        .copy(
            "nested:///root",
            "nested:///out",
            CopyOptions {
                recursive: true,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap();

    assert!(nested_provider.peak() > 1);
    assert!(
        nested_provider.peak() <= COPY_DIRECTORY_CONCURRENCY,
        "nested peak {} exceeded {COPY_DIRECTORY_CONCURRENCY}",
        nested_provider.peak()
    );
    let nested_state = lock(&nested_provider.state);
    for d in 0..20 {
        for f in 0..3 {
            assert_eq!(
                nested_state.entries.get(&format!("/out/d{d:02}/f{f}.txt")),
                Some(&Some(format!("nested-{d}-{f}")))
            );
        }
    }
}

#[tokio::test]
async fn copy_directory_dereference_symlinks_and_exclusive_conflicts() {
    let mut entries = HashMap::new();
    entries.insert(
        "/target_file.txt".to_owned(),
        Some("resolved-file".to_owned()),
    );
    entries.insert("/target_dir".to_owned(), None);
    entries.insert(
        "/target_dir/inner.txt".to_owned(),
        Some("resolved-inner".to_owned()),
    );
    entries.insert("/src".to_owned(), None);
    entries.insert("/src/plain.txt".to_owned(), Some("plain".to_owned()));

    let mut links = HashMap::new();
    links.insert("/src/file_link".to_owned(), "/target_file.txt".to_owned());
    links.insert("/src/dir_link".to_owned(), "/target_dir".to_owned());

    let provider = ConcurrentCopyProvider::new(entries, links, 2, None);
    let fs = Fs::new();
    let _guard = fs
        .mount("sym:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();

    fs.copy(
        "sym:///src",
        "sym:///dest",
        CopyOptions {
            recursive: true,
            dereference: true,
            ..CopyOptions::default()
        },
    )
    .await
    .unwrap();

    {
        let state = lock(&provider.state);
        assert_eq!(
            state.entries.get("/dest/plain.txt"),
            Some(&Some("plain".to_owned()))
        );
        assert_eq!(
            state.entries.get("/dest/file_link"),
            Some(&Some("resolved-file".to_owned()))
        );
        assert_eq!(
            state.entries.get("/dest/dir_link/inner.txt"),
            Some(&Some("resolved-inner".to_owned()))
        );
        assert!(!state.links.contains_key("/dest/file_link"));
        assert!(!state.links.contains_key("/dest/dir_link"));
    }

    // Exclusive copy into the already-populated destination fails with AlreadyExists
    let err = fs
        .copy(
            "sym:///src",
            "sym:///dest",
            CopyOptions {
                recursive: true,
                dereference: true,
                exclusive: true,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::AlreadyExists);
}

#[tokio::test]
async fn copy_directory_fails_fast_and_stops_starting_remaining_entries() {
    let mut entries = HashMap::new();
    entries.insert("/src".to_owned(), None);
    for i in 0..40 {
        entries.insert(format!("/src/f{i:02}.txt"), Some(format!("v{i}")));
    }
    let provider =
        ConcurrentCopyProvider::new(entries, HashMap::new(), 10, Some("/src/f00.txt".to_owned()));
    let fs = Fs::new();
    let _guard = fs
        .mount("fail:", Arc::clone(&provider) as Arc<dyn FsProvider>)
        .unwrap();

    let err = fs
        .copy(
            "fail:///src",
            "fail:///dest",
            CopyOptions {
                recursive: true,
                ..CopyOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::PermissionDenied);
    assert!(
        provider.started() < 40,
        "expected fail-fast to stop before starting all 40 entries, started={}",
        provider.started()
    );
    assert_eq!(
        provider.in_flight.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "in-flight count must return to 0 after fail-fast drop"
    );
}
