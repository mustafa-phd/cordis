use super::harness::*;

struct ActiveDropGuard(Arc<AtomicUsize>);
impl Drop for ActiveDropGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(crate) struct ChunkedFs {
    pub(crate) inner: MemoryFs,
    pub(crate) chunk_size: usize,
    pub(crate) fail_at_chunk: Option<usize>,
    pub(crate) reads: Arc<AtomicUsize>,
    pub(crate) active: Arc<AtomicUsize>,
}

impl FsProvider for ChunkedFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn supported_ops(&self) -> SupportedOps {
        self.inner.supported_ops()
    }

    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }

    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.inner.realpath(url)
    }

    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let chunk_size = self.chunk_size;
        let fail_at = self.fail_at_chunk;
        let active = Arc::clone(&self.active);
        Box::pin(async move {
            let res = self.inner.read(url.clone(), options).await?;
            let data = cordis_fs::collect_stream(res.stream).await?;
            active.fetch_add(1, Ordering::SeqCst);
            let guard = ActiveDropGuard(active);
            struct State {
                data: Vec<u8>,
                offset: usize,
                chunk_idx: usize,
                chunk_size: usize,
                fail_at: Option<usize>,
                url: Url,
                _guard: ActiveDropGuard,
            }
            let st = State {
                data,
                offset: 0,
                chunk_idx: 0,
                chunk_size,
                fail_at,
                url,
                _guard: guard,
            };
            let s: ByteStream = Box::pin(stream::unfold(st, |mut st| async move {
                if st.fail_at == Some(st.chunk_idx) {
                    return Some((
                        Err(FsError::new(
                            FsErrorCode::Unknown,
                            Some(st.url.clone()),
                            "simulated mid-stream read error",
                        )),
                        State {
                            offset: st.data.len(),
                            fail_at: None,
                            ..st
                        },
                    ));
                }
                if st.offset >= st.data.len() {
                    return None;
                }
                let end = (st.offset + st.chunk_size).min(st.data.len());
                let chunk = st.data[st.offset..end].to_vec();
                st.offset = end;
                st.chunk_idx += 1;
                Some((Ok(chunk), st))
            }));
            Ok(ReadResult {
                stream: s,
                version: res.version,
            })
        })
    }
}

#[tokio::test]
async fn static_39_open_text_file_only_once() {
    let mut files = BTreeMap::new();
    files.insert(
        "hello.html".to_owned(),
        MemoryTree::text("<h1>Hello</h1>\n"),
    );
    files.insert("noext".to_owned(), MemoryTree::text("plain text\n"));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 8,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let html = env.get("/hello.html").await;
    assert_eq!(html.status, 200);
    assert_eq!(
        html.headers.get("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(html.text().await.unwrap(), "<h1>Hello</h1>\n");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let noext = env.get("/noext").await;
    assert_eq!(noext.status, 200);
    assert_eq!(
        noext.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(noext.text().await.unwrap(), "plain text\n");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_40_detect_small_chunk_png_single_read() {
    let mut files = BTreeMap::new();
    files.insert("image".to_owned(), MemoryTree::bytes(PNG_1X1));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 8,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/image").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-type"), Some("image/png"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), PNG_1X1);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_41_detect_zip_beyond_first_chunk_single_read() {
    let archive = make_zip("data.bin", 192 * 1024);
    let mut files = BTreeMap::new();
    files.insert("archive".to_owned(), MemoryTree::bytes(archive.clone()));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64 * 1024,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/archive").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.headers.get("content-type"), Some("application/zip"));
    assert_eq!(res.bytes().await.unwrap().as_ref(), archive.as_slice());
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_42_serve_empty_files_single_read_no_leaks() {
    let mut files = BTreeMap::new();
    files.insert("empty.txt".to_owned(), MemoryTree::text(""));
    files.insert("empty".to_owned(), MemoryTree::text(""));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let txt = env.get("/empty.txt").await;
    assert_eq!(txt.status, 200);
    assert_eq!(
        txt.headers.get("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(txt.text().await.unwrap(), "");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let raw = env.get("/empty").await;
    assert_eq!(raw.status, 200);
    assert_eq!(
        raw.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(raw.text().await.unwrap(), "");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_43_enforce_probe_buffer_cap_and_replay_all_bytes() {
    let large_archive = make_zip("big.bin", 1200 * 1024);
    let mut files = BTreeMap::new();
    files.insert(
        "large.zip".to_owned(),
        MemoryTree::bytes(large_archive.clone()),
    );
    files.insert("large".to_owned(), MemoryTree::bytes(large_archive.clone()));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 64 * 1024,
        fail_at_chunk: None,
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let named = env.get("/large.zip").await;
    assert_eq!(named.status, 200);
    assert_eq!(named.headers.get("content-type"), Some("application/zip"));
    assert_eq!(
        named.bytes().await.unwrap().as_ref(),
        large_archive.as_slice()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);

    reads.store(0, Ordering::SeqCst);
    let unnamed = env.get("/large").await;
    assert_eq!(unnamed.status, 200);
    assert_eq!(
        unnamed.headers.get("content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(
        unnamed.bytes().await.unwrap().as_ref(),
        large_archive.as_slice()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_44_mid_stream_probe_errors_surface_without_leaks() {
    let mut files = BTreeMap::new();
    files.insert("image".to_owned(), MemoryTree::bytes(PNG_1X1));
    let reads = Arc::new(AtomicUsize::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(ChunkedFs {
        inner: build_memory_fs(files),
        chunk_size: 4,
        fail_at_chunk: Some(1),
        reads: Arc::clone(&reads),
        active: Arc::clone(&active),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let res = env.get("/image").await;
    assert_eq!(res.status, 500);
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(active.load(Ordering::SeqCst), 0);
    env.dispose().await;
}

#[tokio::test]
async fn static_45_cancel_underlying_reader_on_early_drop() {
    let active = Arc::new(AtomicUsize::new(1));
    let guard = ActiveDropGuard(Arc::clone(&active));
    let mut s: ByteStream = Box::pin(stream::unfold((0usize, guard), |(i, g)| async move {
        if i >= 128 {
            None
        } else {
            Some((Ok(vec![0x61u8; 16 * 1024]), (i + 1, g)))
        }
    }));
    let first = s.next().await.unwrap().unwrap();
    let probe = cordis_server::static_files::probe_stream_mime(&mut s, first, 1024 * 1024).await;
    let mut replay = cordis_server::static_files::create_replay_stream(s, probe);
    let _chunk = replay.next().await.unwrap().unwrap();
    assert_eq!(active.load(Ordering::SeqCst), 1);
    drop(replay);
    assert_eq!(active.load(Ordering::SeqCst), 0);
}

// ============================================================================
// 13. caching and conditional requests
// ============================================================================
