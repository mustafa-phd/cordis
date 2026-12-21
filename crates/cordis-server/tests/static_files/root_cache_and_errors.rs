use super::harness::*;

struct TrackingFs {
    inner: MemoryFs,
    root_calls: Arc<AtomicUsize>,
    fail_once: Arc<AtomicBool>,
}
impl FsProvider for TrackingFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.inner.read(url, options)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let root_calls = Arc::clone(&self.root_calls);
        let fail_once = Arc::clone(&self.fail_once);
        Box::pin(async move {
            if url.as_str() == "memory:///site/" {
                root_calls.fetch_add(1, Ordering::SeqCst);
                if fail_once.swap(false, Ordering::SeqCst) {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        Some(url),
                        "transient root unavailable",
                    ));
                }
            }
            Ok(RealpathResult { url })
        })
    }
}

#[tokio::test]
async fn static_58_cache_canonical_root_across_requests() {
    let root_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(TrackingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_once: Arc::new(AtomicBool::new(false)),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let r1 = env.get("/hello.html").await;
    assert_eq!(r1.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    let etag = r1.headers.get("etag").unwrap().to_owned();
    assert_eq!(
        env.req("GET", "/hello.html", &[("if-none-match", &etag)])
            .await
            .status,
        304
    );
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    assert_eq!(env.req("HEAD", "/hello.html", &[]).await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    assert_eq!(env.get("/missing-file.txt").await.status, 404);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);
    env.dispose().await;
}

#[tokio::test]
async fn static_59_clear_failed_canonical_root_for_transient_recovery() {
    let root_calls = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(TrackingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_once: Arc::new(AtomicBool::new(true)),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    assert_eq!(env.get("/hello.html").await.status, 404);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    let r2 = env.get("/hello.html").await;
    assert_eq!(r2.status, 200);
    assert_eq!(r2.text().await.unwrap(), "<h1>Hello</h1>\n");
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);

    assert_eq!(env.get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_60_refresh_cached_canonical_root_when_symlink_retargeted() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("retarget"));
    let v1 = tmp.0.join("v1");
    let v2 = tmp.0.join("v2");
    let current = tmp.0.join("current");
    std::fs::create_dir_all(&v1).unwrap();
    std::fs::create_dir_all(&v2).unwrap();
    std::fs::write(v1.join("app.txt"), "VERSION 1\n").unwrap();
    std::fs::write(v2.join("app.txt"), "VERSION 2\n").unwrap();
    std::fs::write(tmp.0.join("secret.txt"), "OUTSIDE SECRET\n").unwrap();
    symlink("../secret.txt", v2.join("escape.txt")).unwrap();
    symlink(&v1, &current).unwrap();

    let env = TestEnv::setup_local(&current, StaticConfig::new("")).await;
    assert_eq!(
        env.get("/app.txt").await.text().await.unwrap(),
        "VERSION 1\n"
    );

    let next_link = tmp.0.join("current-next");
    symlink(&v2, &next_link).unwrap();
    std::fs::rename(&next_link, &current).unwrap();

    assert_eq!(
        env.get("/app.txt").await.text().await.unwrap(),
        "VERSION 2\n"
    );
    let esc = env.get("/escape.txt").await;
    assert!(esc.status == 403 || esc.status == 404);
    env.dispose().await;
}

struct DelayedProbeFs {
    inner: MemoryFs,
    delays_ms: BTreeMap<String, u64>,
    default_delay_ms: u64,
    in_flight: Arc<AtomicUsize>,
    max_concurrent: Arc<AtomicUsize>,
    opened_streams: Arc<Mutex<Vec<String>>>,
}
impl FsProvider for DelayedProbeFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let delay = self
            .delays_ms
            .get(url.as_str())
            .copied()
            .unwrap_or(self.default_delay_ms);
        let in_flight = Arc::clone(&self.in_flight);
        let max_c = Arc::clone(&self.max_concurrent);
        Box::pin(async move {
            let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_c.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(delay)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(RealpathResult { url })
        })
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.opened_streams
            .lock()
            .unwrap()
            .push(url.as_str().to_owned());
        self.inner.read(url, options)
    }
}

#[tokio::test]
async fn static_61_preserve_extension_and_index_precedence_under_parallel_probing() {
    let mut delays = BTreeMap::new();
    delays.insert("memory:///site/doc.first".to_owned(), 35);
    delays.insert("memory:///site/doc.second".to_owned(), 2);
    delays.insert("memory:///site/dir/first.html".to_owned(), 35);
    delays.insert("memory:///site/dir/second.html".to_owned(), 2);
    delays.insert("memory:///site/index.html".to_owned(), 2);

    let mut files = BTreeMap::new();
    files.insert(
        "doc.first".to_owned(),
        MemoryTree::text("FIRST EXTENSION\n"),
    );
    files.insert(
        "doc.second".to_owned(),
        MemoryTree::text("SECOND EXTENSION\n"),
    );
    files.insert(
        "dir/first.html".to_owned(),
        MemoryTree::text("FIRST INDEX\n"),
    );
    files.insert(
        "dir/second.html".to_owned(),
        MemoryTree::text("SECOND INDEX\n"),
    );
    files.insert("index.html".to_owned(), MemoryTree::text("SPA FALLBACK\n"));

    let max_c = Arc::new(AtomicUsize::new(0));
    let opened = Arc::new(Mutex::new(Vec::new()));
    let provider = Arc::new(DelayedProbeFs {
        inner: build_memory_fs(files),
        delays_ms: delays,
        default_delay_ms: 10,
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_concurrent: Arc::clone(&max_c),
        opened_streams: Arc::clone(&opened),
    });

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = vec![".first".to_owned(), ".second".to_owned()];
    cfg.index = vec!["first.html".to_owned(), "second.html".to_owned()];
    cfg.spa_fallback = Some("index.html".to_owned());
    let env = TestEnv::with_provider(cfg, provider, None).await;

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let ext = env.get("/doc").await;
    assert_eq!(ext.status, 200);
    assert_eq!(ext.text().await.unwrap(), "FIRST EXTENSION\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(*opened.lock().unwrap(), vec!["memory:///site/doc.first"]);

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let dir = env.get("/dir/").await;
    assert_eq!(dir.status, 200);
    assert_eq!(dir.text().await.unwrap(), "FIRST INDEX\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(
        *opened.lock().unwrap(),
        vec!["memory:///site/dir/first.html"]
    );

    max_c.store(0, Ordering::SeqCst);
    opened.lock().unwrap().clear();
    let spa = env
        .req("GET", "/app/route", &[("accept", "text/html")])
        .await;
    assert_eq!(spa.status, 200);
    assert_eq!(spa.text().await.unwrap(), "SPA FALLBACK\n");
    assert!(max_c.load(Ordering::SeqCst) > 1);
    assert_eq!(*opened.lock().unwrap(), vec!["memory:///site/index.html"]);
    env.dispose().await;
}

#[tokio::test]
async fn static_62_bound_concurrent_candidate_probes_to_8() {
    let mut files = BTreeMap::new();
    files.insert("target.ext19".to_owned(), MemoryTree::text("FOUND LAST\n"));
    let max_c = Arc::new(AtomicUsize::new(0));
    let provider = Arc::new(DelayedProbeFs {
        inner: build_memory_fs(files),
        delays_ms: BTreeMap::new(),
        default_delay_ms: 5,
        in_flight: Arc::new(AtomicUsize::new(0)),
        max_concurrent: Arc::clone(&max_c),
        opened_streams: Arc::new(Mutex::new(Vec::new())),
    });

    let mut cfg = StaticConfig::new("memory:///site/");
    cfg.extensions = (0..20).map(|i| format!(".ext{i}")).collect();
    let env = TestEnv::with_provider(cfg, provider, None).await;

    // Warm canonical root cache
    let _ = env.get("/target.ext19").await;

    max_c.store(0, Ordering::SeqCst);
    let res = env.get("/target").await;
    assert_eq!(res.status, 200);
    assert_eq!(res.text().await.unwrap(), "FOUND LAST\n");
    let peak = max_c.load(Ordering::SeqCst);
    assert!(peak > 1 && peak <= 8, "peak concurrency was {peak}");
    env.dispose().await;
}

#[cfg(unix)]
#[tokio::test]
async fn static_63_reject_symlink_escapes_when_root_cached_with_extensions() {
    use std::os::unix::fs::symlink;
    let tmp = TempDirGuard(make_temp_dir("cached-escape"));
    let root_dir = tmp.0.join("root");
    std::fs::create_dir_all(&root_dir).unwrap();
    std::fs::write(root_dir.join("ok.txt"), "OK\n").unwrap();
    std::fs::write(tmp.0.join("outside.html"), "OUTSIDE HTML\n").unwrap();
    symlink("../outside.html", root_dir.join("escaped.html")).unwrap();
    symlink("../outside.html", root_dir.join("index.html")).unwrap();

    let mut cfg = StaticConfig::new("");
    cfg.extensions = vec![".html".to_owned()];
    cfg.index = vec!["index.html".to_owned()];
    let env = TestEnv::setup_local(&root_dir, cfg).await;

    assert_eq!(env.get("/ok.txt").await.text().await.unwrap(), "OK\n");

    for path in ["/escaped.html", "/escaped", "/"] {
        let r = env.get(path).await;
        assert!(r.status == 403 || r.status == 404, "{path} -> {}", r.status);
        assert_eq!(r.text().await.unwrap(), "");
    }
    env.dispose().await;
}

// ============================================================================
// 18. FsError logging & root invalidation
// ============================================================================

struct FailingFs {
    inner: MemoryFs,
    root_calls: Arc<AtomicUsize>,
    fail_realpath: Arc<AtomicBool>,
    fail_stat: Arc<AtomicBool>,
    fail_read: Arc<AtomicBool>,
}
impl FsProvider for FailingFs {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
        let mut ops = self.inner.supported_ops();
        ops.realpath = true;
        ops
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
        let root_calls = Arc::clone(&self.root_calls);
        let fail = self.fail_realpath.load(Ordering::SeqCst);
        Box::pin(async move {
            if url.as_str() == "memory:///site/" {
                root_calls.fetch_add(1, Ordering::SeqCst);
            }
            if fail && url.as_str().ends_with("/noext") {
                return Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "realpath failure",
                ));
            }
            Ok(RealpathResult { url })
        })
    }
    fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
        if self.fail_stat.load(Ordering::SeqCst) && url.as_str().ends_with("/noext") {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "stat failure",
                ))
            });
        }
        self.inner.stat(url, follow)
    }
    fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
        if self.fail_read.load(Ordering::SeqCst) && url.as_str().ends_with("/noext") {
            return Box::pin(async move {
                Err(FsError::new(
                    FsErrorCode::Unknown,
                    Some(url),
                    "read failure",
                ))
            });
        }
        self.inner.read(url, options)
    }
}

#[tokio::test]
async fn static_64_log_500_fs_errors_and_invalidate_cached_root() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let w_clone = Arc::clone(&warnings);
    let root_calls = Arc::new(AtomicUsize::new(0));
    let fail_realpath = Arc::new(AtomicBool::new(false));
    let fail_stat = Arc::new(AtomicBool::new(false));
    let fail_read = Arc::new(AtomicBool::new(false));

    let provider = Arc::new(FailingFs {
        inner: build_memory_fs(default_site()),
        root_calls: Arc::clone(&root_calls),
        fail_realpath: Arc::clone(&fail_realpath),
        fail_stat: Arc::clone(&fail_stat),
        fail_read: Arc::clone(&fail_read),
    });

    let ctx = Context::new();
    let _ = ctx.provide_named(
        "std:logger",
        Arc::new(ServerLogger::new(move |msg| {
            w_clone.lock().unwrap().push(msg.to_owned());
        })),
    );
    let fs = Fs::with_base_url("memory:///").unwrap();
    let _mount = fs.mount("memory:", provider).unwrap();
    let _ = ctx.provide_named("std:fs", Arc::new(fs));

    let server = Server::start(
        &ctx,
        ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let url = server.public_url();
    register(&ctx, StaticConfig::new("memory:///site/")).unwrap();
    let client = Http::register(&ctx, HttpConfig::default()).unwrap();

    let get = |path: &str| {
        let client = client.clone();
        let full = format!("{url}{path}");
        async move { client.request(&full, RequestConfig::new()).await.unwrap() }
    };

    // Warm cache
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 1);

    // 404 does not log
    assert_eq!(get("/does-not-exist").await.status, 404);
    assert!(warnings.lock().unwrap().is_empty());

    // 500 from realpath logs and invalidates cached root
    fail_realpath.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    fail_realpath.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 1);
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 2);

    // 500 from stat logs and invalidates cached root
    fail_stat.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    fail_stat.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 2);
    assert_eq!(get("/hello.html").await.status, 200);
    assert_eq!(root_calls.load(Ordering::SeqCst), 3);

    // 500 from stream read on unknown-MIME GET and HEAD logs for both
    fail_read.store(true, Ordering::SeqCst);
    assert_eq!(get("/noext").await.status, 500);
    let mut head_cfg = RequestConfig::new();
    head_cfg.method = Some("HEAD".to_owned());
    assert_eq!(
        client
            .request(&format!("{url}/noext"), head_cfg)
            .await
            .unwrap()
            .status,
        500
    );
    fail_read.store(false, Ordering::SeqCst);
    assert_eq!(warnings.lock().unwrap().len(), 4);

    let _ = ctx.fiber().dispose().await;
}

#[tokio::test]
async fn static_65_streams_chunks_incrementally_before_eof() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct GatedFs {
        inner: MemoryFs,
        release_second: Arc<tokio::sync::Notify>,
    }

    impl FsProvider for GatedFs {
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        fn supported_ops(&self) -> SupportedOps {
            self.inner.supported_ops()
        }
        fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
            self.inner.stat(url, follow)
        }
        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<cordis_fs::RealpathResult>> {
            self.inner.realpath(url)
        }
        fn read(&self, url: Url, options: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
            let release = Arc::clone(&self.release_second);
            Box::pin(async move {
                let res = self.inner.read(url, options).await?;
                let data = cordis_fs::collect_stream(res.stream).await?;
                let mid = data.len() / 2;
                let first = data[..mid].to_vec();
                let second = data[mid..].to_vec();
                let s: ByteStream = Box::pin(stream::unfold(
                    (0u8, first, second, release),
                    |(step, first, second, release)| async move {
                        match step {
                            0 => Some((Ok(first), (1, Vec::new(), second, release))),
                            1 => {
                                release.notified().await;
                                Some((Ok(second), (2, Vec::new(), Vec::new(), release)))
                            }
                            _ => None,
                        }
                    },
                ));
                Ok(ReadResult {
                    stream: s,
                    version: res.version,
                })
            })
        }
    }

    let mut files = BTreeMap::new();
    files.insert(
        "stream.txt".to_owned(),
        MemoryTree::text("FIRST-PARTSECOND-PART"),
    );
    let release = Arc::new(tokio::sync::Notify::new());
    let provider = Arc::new(GatedFs {
        inner: build_memory_fs(files),
        release_second: Arc::clone(&release),
    });
    let env = TestEnv::with_provider(StaticConfig::new("memory:///site/"), provider, None).await;

    let mut sock = TcpStream::connect(("127.0.0.1", env.server.port()))
        .await
        .unwrap();
    let req = format!(
        "GET /stream.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        env.server.port()
    );
    sock.write_all(req.as_bytes()).await.unwrap();

    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0, "socket closed before first static chunk");
            received.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&received).contains("FIRST-PART") {
                break;
            }
        }
    })
    .await
    .expect("first static chunk did not arrive before EOF");
    assert!(!String::from_utf8_lossy(&received).contains("SECOND-PART"));

    release.notify_one();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), sock.read_to_end(&mut rest))
        .await
        .expect("static stream did not complete")
        .unwrap();
    received.extend_from_slice(&rest);
    let full = String::from_utf8_lossy(&received);
    assert!(full.contains("FIRST-PARTSECOND-PART"));

    env.dispose().await;
}

// ============================================================================
// 20. Precompressed .br / .gz static sibling serving
// ============================================================================
