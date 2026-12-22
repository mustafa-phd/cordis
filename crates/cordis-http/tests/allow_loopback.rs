#![cfg(not(target_arch = "wasm32"))]

use std::net::SocketAddr;

use cordis_http::{
    FetchInit, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, RedirectMode,
    RequestBody, RequestConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

const SSRF_PREFIX: &str = "SSRF blocked:";

fn make_fetch_init(
    pinned_addrs: Option<Vec<SocketAddr>>,
    block_private_ips: bool,
    allow_loopback: bool,
) -> FetchInit {
    FetchInit {
        method: "GET".to_owned(),
        headers: HttpHeaders::new(),
        body: RequestBody::Empty,
        keep_alive: Some(true),
        redirect: RedirectMode::Manual,
        max_redirects: None,
        connect_timeout: Some(2_000),
        headers_timeout: Some(2_000),
        body_timeout: None,
        signal: None,
        pinned_addrs,
        block_private_ips,
        allow_loopback,
        tls: None,
    }
}

async fn spawn_keep_alive_ok_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let _ = n;
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[test]
fn request_config_allow_loopback_defaults_false_and_builder_sets_true() {
    let default_cfg = RequestConfig::new();
    assert!(!default_cfg.block_private_ips);
    assert!(!default_cfg.allow_loopback);

    let cfg = RequestConfig::new()
        .block_private_ips(true)
        .allow_loopback(true);
    assert!(cfg.block_private_ips);
    assert!(cfg.allow_loopback);
}

#[tokio::test]
async fn direct_allow_loopback_permits_loopback_blocks_private_and_isolates_pools() {
    let (addr, server_handle) = spawn_keep_alive_ok_server().await;
    let transport = NtexHttpTransport::with_workers(1);
    let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();
    let pinned_url = Url::parse(&format!(
        "http://loopback.cordis.invalid:{}/probe",
        addr.port()
    ))
    .unwrap();

    // 1. Unpinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let resp = transport
        .fetch(loopback_url.clone(), make_fetch_init(None, true, true))
        .await
        .expect("unpinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(resp.text().await.unwrap(), "ok");

    // 2. Strict unpinned request (allow_loopback=false) to the exact same URL MUST fail closed
    //    and not reuse any keep-alive socket from step 1.
    let strict_err = transport
        .fetch(loopback_url.clone(), make_fetch_init(None, true, false))
        .await
        .expect_err("strict unpinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_err.message().contains(SSRF_PREFIX));

    // 3. Pinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let pinned_resp = transport
        .fetch(
            pinned_url.clone(),
            make_fetch_init(Some(vec![addr]), true, true),
        )
        .await
        .expect("pinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(pinned_resp.text().await.unwrap(), "ok");

    // 4. Strict pinned request (allow_loopback=false) with the exact same URL & pinned_addrs
    //    MUST NOT share the pinned pool entry and must fail closed.
    let strict_pinned_err = transport
        .fetch(
            pinned_url.clone(),
            make_fetch_init(Some(vec![addr]), true, false),
        )
        .await
        .expect_err("strict pinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_pinned_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_pinned_err.message().contains(SSRF_PREFIX));

    // 5. Private, metadata, and IPv6 transition targets stay blocked even with allow_loopback=true.
    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/secret",
        "http://[::ffff:127.0.0.1]:80/secret",
        "http://[fec0::1]:80/secret",
    ] {
        let err = transport
            .fetch(
                Url::parse(blocked_url).unwrap(),
                make_fetch_init(None, true, true),
            )
            .await
            .expect_err("non-native-loopback private target must fail closed");
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(err.message().contains(SSRF_PREFIX));
    }

    let pinned_meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let pinned_meta_err = transport
        .fetch(
            pinned_url,
            make_fetch_init(Some(vec![pinned_meta]), true, true),
        )
        .await
        .expect_err("pinned metadata IP must fail closed even with allow_loopback=true");
    assert_eq!(pinned_meta_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(pinned_meta_err.message().contains(SSRF_PREFIX));

    transport.close();
    server_handle.abort();
}
