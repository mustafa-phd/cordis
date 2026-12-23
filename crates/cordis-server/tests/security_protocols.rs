#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cordis_core::Context;
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
use cordis_server::{
    HttpResponseData, InjectRequest, RouteOptions, Server, ServerConfig, ServerTlsConfig,
};
use futures_util::future::join_all;
use ntex::SharedCfg;
use ntex::client::Client;
use ntex::http::Method;
use ntex::tls::rustls::TlsConnector;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};

struct CertBundle {
    cert_pem: Vec<u8>,
    cert_der: Vec<u8>,
    key_pem: Vec<u8>,
    key_der: Vec<u8>,
}

struct MtlsFixture {
    ca: CertBundle,
    server: CertBundle,
    trusted_client: CertBundle,
    untrusted_client: CertBundle,
}

fn generate_ca(common_name: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
    let key = KeyPair::generate().expect("generate CA key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let cert = params.self_signed(&key).expect("self-sign CA");
    let bundle = CertBundle {
        cert_pem: cert.pem().into_bytes(),
        cert_der: cert.der().to_vec(),
        key_pem: key.serialize_pem().into_bytes(),
        key_der: key.serialize_der(),
    };
    let issuer = Issuer::new(params, key);
    (bundle, issuer)
}

fn generate_leaf(
    sans: Vec<String>,
    common_name: &str,
    eku: ExtendedKeyUsagePurpose,
    issuer: &Issuer<'static, KeyPair>,
) -> CertBundle {
    let key = KeyPair::generate().expect("generate leaf key");
    let mut params = CertificateParams::new(sans).expect("leaf params");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.extended_key_usages = vec![eku];
    let cert = params.signed_by(&key, issuer).expect("sign leaf cert");
    CertBundle {
        cert_pem: cert.pem().into_bytes(),
        cert_der: cert.der().to_vec(),
        key_pem: key.serialize_pem().into_bytes(),
        key_der: key.serialize_der(),
    }
}

fn build_mtls_fixture() -> MtlsFixture {
    let (ca, trusted_issuer) = generate_ca("Cordis Trusted Test CA");
    let (_rogue_ca, rogue_issuer) = generate_ca("Cordis Untrusted Rogue CA");
    let server = generate_leaf(
        vec!["localhost".into(), "127.0.0.1".into()],
        "localhost",
        ExtendedKeyUsagePurpose::ServerAuth,
        &trusted_issuer,
    );
    let trusted_client = generate_leaf(
        vec!["client.cordis.test".into()],
        "trusted-client",
        ExtendedKeyUsagePurpose::ClientAuth,
        &trusted_issuer,
    );
    let untrusted_client = generate_leaf(
        vec!["rogue.cordis.test".into()],
        "untrusted-client",
        ExtendedKeyUsagePurpose::ClientAuth,
        &rogue_issuer,
    );
    MtlsFixture {
        ca,
        server,
        trusted_client,
        untrusted_client,
    }
}

async fn send_tls_get(port: u16, tls_cfg: HttpTlsConfig) -> Result<(u16, String), String> {
    let rustls_cfg =
        build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .map_err(|e| e.to_string())?;
    tokio::task::spawn_blocking(move || {
        let sys = ntex::rt::System::new("mtls-test-client", ntex::rt::DefaultRuntime);
        sys.block_on(async move {
            let client = Client::builder()
                .tls_connector(TlsConnector::from(rustls_cfg))
                .build(SharedCfg::new("mtls-test-client"));
            let resp = client
                .request(Method::GET, format!("https://localhost:{port}/whoami"))
                .send()
                .await
                .map_err(|e| e.to_string())?;
            let status = resp.status().as_u16();
            let body = resp.body().await.map_err(|e| e.to_string())?;
            Ok((status, String::from_utf8_lossy(&body).into_owned()))
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn run_mtls_matrix(use_der_ca: bool, require_client_cert: bool) {
    let fixture = build_mtls_fixture();
    let ctx = Context::new();

    let mut tls_cfg = ServerTlsConfig::from_pem(
        fixture.server.cert_pem.clone(),
        fixture.server.key_pem.clone(),
    );
    if use_der_ca {
        tls_cfg.client_ca_der = vec![fixture.ca.cert_der.clone()];
    } else {
        tls_cfg.client_ca_pem = vec![fixture.ca.cert_pem.clone()];
    }
    tls_cfg.require_client_cert = require_client_cert;

    let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg))
        .await
        .expect("start mTLS server");
    let port = server.port();

    server
        .get(
            &ctx,
            "/whoami",
            Arc::new(|req, _res, _next| {
                Box::pin(async move {
                    let remote = req.remote_addr().unwrap_or("none").to_owned();
                    Ok(Some(HttpResponseData::text(200, format!("peer={remote}"))))
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    let base_client_tls = || {
        HttpTlsConfig::new()
            .with_webpki_roots(false)
            .with_custom_ca_pem(fixture.ca.cert_pem.clone())
    };

    // 1. Valid client certificate (PEM identity) succeeds and server observes peer address.
    let valid_pem_res = send_tls_get(
        port,
        base_client_tls().with_client_identity_pem(
            fixture.trusted_client.cert_pem.clone(),
            fixture.trusted_client.key_pem.clone(),
        ),
    )
    .await;
    let (status, body) = valid_pem_res.expect("valid PEM client cert must succeed");
    assert_eq!(status, 200);
    assert!(
        body == "peer=127.0.0.1" || body == "peer=::1",
        "unexpected peer identity body: {body}"
    );

    // 2. Valid client certificate (DER identity) also succeeds.
    let valid_der_res = send_tls_get(
        port,
        base_client_tls().with_client_identity_der(
            vec![fixture.trusted_client.cert_der.clone()],
            fixture.trusted_client.key_der.clone(),
        ),
    )
    .await;
    let (der_status, _) = valid_der_res.expect("valid DER client cert must succeed");
    assert_eq!(der_status, 200);

    // 3. Missing client certificate: rejected under Required, allowed under Optional.
    let no_cert_res = send_tls_get(port, base_client_tls()).await;
    if require_client_cert {
        assert!(
            no_cert_res.is_err(),
            "missing client cert must be rejected when ClientAuth::Required (der_ca={use_der_ca})"
        );
    } else {
        let (opt_status, _) =
            no_cert_res.expect("missing client cert must be allowed when ClientAuth::Optional");
        assert_eq!(opt_status, 200);
    }

    // 4. Untrusted client certificate (signed by rogue CA) is always rejected.
    let untrusted_res = send_tls_get(
        port,
        base_client_tls().with_client_identity_pem(
            fixture.untrusted_client.cert_pem.clone(),
            fixture.untrusted_client.key_pem.clone(),
        ),
    )
    .await;
    assert!(
        untrusted_res.is_err(),
        "untrusted client cert must be rejected (require={require_client_cert}, der_ca={use_der_ca})"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn live_server_mtls_required_pem_and_der_ca_bundles() {
    run_mtls_matrix(false, true).await;
    run_mtls_matrix(true, true).await;
}

#[tokio::test]
async fn live_server_mtls_optional_pem_and_der_ca_bundles() {
    run_mtls_matrix(false, false).await;
    run_mtls_matrix(true, false).await;
}

#[cfg(feature = "static-files")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "static-files")]
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{nanos}-{n}"));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "static-files")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_localfs_path_traversal_null_bytes_backslashes_and_double_encoding() {
    use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
    use cordis_server::static_files::{self, StaticConfig};

    let tmp = TempDirGuard::new("cordis-static-traversal");
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    let outside = tmp.path().join("outside.txt");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
    std::fs::write(root.join("hello.txt"), b"HELLO_INSIDE").unwrap();
    std::fs::write(sub.join("index.html"), b"<h1>sub</h1>").unwrap();

    let root_url = url::Url::from_directory_path(&root)
        .expect("root file URL")
        .to_string();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
    static_files::register(
        &confined_ctx,
        StaticConfig {
            root: root.to_string_lossy().into_owned(),
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();

    // Sanity check: legitimate inside file is served.
    let ok = server.inject(InjectRequest::get("/hello.txt")).await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "HELLO_INSIDE");

    // 1. Null-byte (%00) injection variants must be rejected with 400.
    for path in [
        "/hello.txt%00.html",
        "/%00",
        "/sub/%00/index.html",
        "/..%00/outside.txt",
        "/hello.txt%00",
    ] {
        let resp = server.inject(InjectRequest::get(path)).await;
        assert_eq!(resp.status, 400, "null-byte path {path:?} must return 400");
        assert!(!resp.text().contains("OUTSIDE_SECRET"));
        assert!(!resp.text().contains("HELLO_INSIDE"));
    }

    // 2. Backslash (\) and percent-encoded backslash (%5c / %5C) variants must return 400.
    for path in [
        "/..\\outside.txt",
        "/sub\\..\\..\\outside.txt",
        "/..%5coutside.txt",
        "/..%5Coutside.txt",
        "/%2e%2e%5coutside.txt",
        "/sub/%2e%2e%5C%2e%2e%5Coutside.txt",
    ] {
        let resp = server.inject(InjectRequest::get(path)).await;
        assert_eq!(resp.status, 400, "backslash path {path:?} must return 400");
        assert!(!resp.text().contains("OUTSIDE_SECRET"));
    }

    // 3. Double-encoded traversal (%252e%252e) must NOT decode twice or escape root.
    for path in [
        "/%252e%252e/outside.txt",
        "/%252e%252e%252foutside.txt",
        "/sub/%252e%252e/%252e%252e/outside.txt",
        "/%252e%252e%255coutside.txt",
    ] {
        let resp = server.inject(InjectRequest::get(path)).await;
        assert!(
            matches!(resp.status, 400 | 403 | 404),
            "double-encoded traversal {path:?} returned unexpected status {}",
            resp.status
        );
        assert!(
            !resp.text().contains("OUTSIDE_SECRET"),
            "double-encoded traversal {path:?} leaked outside file"
        );
    }

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "static-files", unix))]
#[tokio::test]
async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
    use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
    use cordis_server::static_files::{self, StaticConfig};

    let tmp = TempDirGuard::new("cordis-static-toctou");
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside.txt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&outside, b"OUTSIDE_SECRET_TOCTOU").unwrap();

    let target = root.join("swap.txt");
    std::fs::write(&target, b"INSIDE_SAFE_PAYLOAD").unwrap();

    let root_url = url::Url::from_directory_path(&root)
        .expect("root file URL")
        .to_string();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();

    // Confine std:fs to `root` so LocalFs uses openat2(RESOLVE_BENEATH) / O_NOFOLLOW.
    let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
    static_files::register(
        &confined_ctx,
        StaticConfig {
            root: root.to_string_lossy().into_owned(),
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let root_swap = root.clone();
    let outside_swap = outside.clone();

    // Background OS thread rapidly atomically swaps `root/swap.txt` between a
    // regular file inside `root` and a symlink pointing outside `root`.
    let swapper = std::thread::spawn(move || {
        let tmp_link = root_swap.join(".tmp-link");
        let tmp_file = root_swap.join(".tmp-file");
        let dst = root_swap.join("swap.txt");
        let mut iter = 0u64;
        while !stop_swapper.load(Ordering::Acquire) {
            if iter.is_multiple_of(2) {
                let _ = std::fs::remove_file(&tmp_link);
                if std::os::unix::fs::symlink(&outside_swap, &tmp_link).is_ok() {
                    let _ = std::fs::rename(&tmp_link, &dst);
                }
            } else {
                if std::fs::write(&tmp_file, b"INSIDE_SAFE_PAYLOAD").is_ok() {
                    let _ = std::fs::rename(&tmp_file, &dst);
                }
            }
            iter = iter.wrapping_add(1);
        }
    });

    let mut saw_safe = 0usize;
    let mut saw_rejected = 0usize;

    let requests = (0..120).map(|_| {
        let srv = server.clone();
        async move { srv.inject(InjectRequest::get("/swap.txt")).await }
    });
    let responses = join_all(requests).await;

    stop.store(true, Ordering::Release);
    swapper.join().expect("swapper thread joined");

    for resp in responses {
        let body = resp.text();
        assert!(
            !body.contains("OUTSIDE_SECRET_TOCTOU"),
            "TOCTOU symlink swap leaked outside file! status={}, body={body:?}",
            resp.status
        );
        match resp.status {
            200 => {
                // Under a mid-stream race, empty body (stream error) or safe content is acceptable,
                // never the outside secret.
                assert!(
                    body == "INSIDE_SAFE_PAYLOAD" || body.is_empty(),
                    "unexpected 200 body during TOCTOU race: {body:?}"
                );
                if body == "INSIDE_SAFE_PAYLOAD" {
                    saw_safe += 1;
                }
            }
            403 | 404 | 500 => {
                saw_rejected += 1;
            }
            other => panic!("unexpected status {other} during TOCTOU symlink-swap test"),
        }
    }

    assert!(
        saw_safe + saw_rejected > 0,
        "expected valid or fail-closed outcomes during TOCTOU symlink-swap test"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_concurrent_burst_and_eviction_under_contention() {
    use cordis_server::rate_limit::{self, RateLimitConfig, RateLimitStore};

    // 1. Direct concurrent burst against RateLimitStore across OS threads with a Barrier.
    const THREADS: usize = 32;
    const BURST: u64 = 10;

    let store = Arc::new(RateLimitStore::new(&RateLimitConfig {
        max: BURST,
        window_ms: 60_000,
        max_keys: 64,
        ..RateLimitConfig::default()
    }));
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                store.check("burst-hot-key")
            })
        })
        .collect();

    let mut allowed_remaining = BTreeSet::new();
    let mut allowed_count = 0u64;
    let mut rejected_count = 0u64;
    for h in handles {
        let res = h.join().expect("burst worker thread");
        assert_eq!(res.limit, BURST);
        assert!(res.reset_secs >= 1);
        if res.allowed {
            allowed_count += 1;
            assert!(
                allowed_remaining.insert(res.remaining),
                "duplicate remaining value {} indicates race condition",
                res.remaining
            );
        } else {
            rejected_count += 1;
            assert_eq!(res.remaining, 0);
        }
    }
    assert_eq!(allowed_count, BURST);
    assert_eq!(rejected_count, THREADS as u64 - BURST);
    assert_eq!(
        allowed_remaining,
        (0..BURST).collect::<BTreeSet<u64>>(),
        "allowed calls must observe exact remaining sequence 0..BURST"
    );

    // 2. Concurrent state eviction under contention across shards.
    let evict_store = Arc::new(RateLimitStore::new(&RateLimitConfig {
        max: 2,
        window_ms: 60_000,
        max_keys: 32,
        ..RateLimitConfig::default()
    }));

    // Exhaust canary keys first.
    let canaries: Vec<String> = (0..8).map(|i| format!("canary-{i}")).collect();
    for key in &canaries {
        assert!(evict_store.check(key).allowed);
        assert!(evict_store.check(key).allowed);
        assert!(!evict_store.check(key).allowed);
    }

    // Flood 16 threads x 64 unique keys = 1024 unseen keys >> max_keys (32) concurrently.
    const FLOOD_THREADS: usize = 16;
    const KEYS_PER_THREAD: usize = 64;
    let flood_barrier = Arc::new(Barrier::new(FLOOD_THREADS));
    let flood_handles: Vec<_> = (0..FLOOD_THREADS)
        .map(|tid| {
            let store = Arc::clone(&evict_store);
            let barrier = Arc::clone(&flood_barrier);
            std::thread::spawn(move || {
                barrier.wait();
                for k in 0..KEYS_PER_THREAD {
                    let key = format!("flood-{tid}-{k}");
                    for _ in 0..3 {
                        let r = store.check(&key);
                        assert_eq!(r.limit, 2);
                        assert!(r.remaining <= 2);
                        assert!(r.reset_secs >= 1);
                        if !r.allowed {
                            assert_eq!(r.remaining, 0);
                        }
                    }
                }
            })
        })
        .collect();
    for h in flood_handles {
        h.join().expect("flood eviction thread");
    }

    // All earlier canary keys should have been evicted and re-admitted cleanly.
    for key in &canaries {
        let readmitted = evict_store.check(key);
        assert!(
            readmitted.allowed,
            "canary {key} should have been evicted by concurrent flood"
        );
        assert_eq!(readmitted.remaining, 1);
    }

    // 3. End-to-end concurrent HTTP pipeline burst enforcement via rate_limit::register.
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    rate_limit::register(
        &ctx,
        RateLimitConfig {
            max: 8,
            window_ms: 60_000,
            max_keys: 64,
            ..RateLimitConfig::default()
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/burst",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let responses = join_all((0..24).map(|_| {
        let srv = server.clone();
        async move { srv.inject(InjectRequest::get("/burst")).await }
    }))
    .await;

    let ok_count = responses.iter().filter(|r| r.status == 200).count();
    let limited_count = responses.iter().filter(|r| r.status == 429).count();
    assert_eq!(ok_count, 8, "exactly 8 concurrent HTTP requests allowed");
    assert_eq!(
        limited_count, 16,
        "remaining 16 concurrent HTTP requests must receive 429"
    );
    for r in responses.iter().filter(|r| r.status == 429) {
        assert!(r.headers().has("retry-after"));
        assert_eq!(
            r.headers().get("x-ratelimit-remaining").as_deref(),
            Some("0")
        );
    }

    // Verify short-window expiry resets cleanly after concurrent exhaustion.
    let expiry_store = RateLimitStore::new(&RateLimitConfig {
        max: 1,
        window_ms: 30,
        max_keys: 16,
        ..RateLimitConfig::default()
    });
    assert!(expiry_store.check("win-key").allowed);
    assert!(!expiry_store.check("win-key").allowed);
    tokio::time::sleep(Duration::from_millis(45)).await;
    assert!(expiry_store.check("win-key").allowed);

    ctx.fiber().dispose().await.unwrap();
}
