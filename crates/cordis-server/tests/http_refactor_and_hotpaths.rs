#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
use cordis_server::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, compress_stream};
use cordis_server::http::{format_http_date, is_fresh, parse_form_data};
use cordis_server::{
    BodyLimit, CompressionConfig, CompressionEncoding, Headers, InjectRequest, MultipartLimits,
    RouteOptions, RouteSchema, SchemaType, Server, ServerConfig, ServerError,
};
use futures_util::{StreamExt, stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn decompress_all(enc: CompressionEncoding, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match enc {
        CompressionEncoding::Gzip => {
            flate2::read::GzDecoder::new(data)
                .read_to_end(&mut out)
                .unwrap();
        }
        CompressionEncoding::Deflate => {
            flate2::read::ZlibDecoder::new(data)
                .read_to_end(&mut out)
                .unwrap();
        }
        CompressionEncoding::Br => {
            brotli::Decompressor::new(data, 4096)
                .read_to_end(&mut out)
                .unwrap();
        }
    }
    out
}

#[tokio::test]
async fn route_schema_buffers_validated_body_for_inject_and_live_ntex() {
    let ctx = Context::new();
    let server = Server::start(&ctx, ServerConfig::new(0)).await.unwrap();

    let mut props = BTreeMap::new();
    props.insert(
        "name".to_owned(),
        SchemaType::String {
            min_length: Some(2),
            max_length: Some(32),
            enum_values: None,
        },
    );
    let item_schema = RouteSchema {
        body: Some(SchemaType::Object {
            properties: props,
            required: vec!["name".into()],
            additional_properties: false,
        }),
        ..RouteSchema::default()
    };

    // Route reading validated body via req.json()
    server
        .post(
            &ctx,
            "/validated-json",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let body: serde_json::Value = req.json().await?;
                    res.status(201).text(format!(
                        "json:{}",
                        body["name"].as_str().unwrap_or_default()
                    ));
                    Ok(None)
                })
            }),
            RouteOptions {
                schema: Some(item_schema.clone()),
                body_limit: Some(BodyLimit::Bytes(64)),
                ..RouteOptions::new()
            },
        )
        .unwrap();

    // Route reading validated body via req.bytes()
    server
        .post(
            &ctx,
            "/validated-bytes",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let raw = req.bytes().await?;
                    res.status(200).bytes(raw);
                    Ok(None)
                })
            }),
            RouteOptions {
                schema: Some(item_schema.clone()),
                ..RouteOptions::new()
            },
        )
        .unwrap();

    // Route attempting a second read after consuming the re-buffered body
    server
        .post(
            &ctx,
            "/validated-second-read",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let first = req.bytes().await?;
                    assert!(!first.is_empty());
                    let second = req.bytes().await;
                    assert!(second.is_err());
                    let err_msg = second.unwrap_err().to_string();
                    assert!(
                        err_msg.contains("already consumed"),
                        "unexpected second-read error: {err_msg}"
                    );
                    res.status(200).text("second-read-failed-as-expected");
                    Ok(None)
                })
            }),
            RouteOptions {
                schema: Some(item_schema),
                ..RouteOptions::new()
            },
        )
        .unwrap();

    // 1. Server::inject: req.json() & req.bytes() & 400 & 413 & second-read
    let inj_json = server
        .inject(InjectRequest::post("/validated-json").body(br#"{"name":"inject-ok"}"#.to_vec()))
        .await;
    assert_eq!(inj_json.status, 201);
    assert_eq!(inj_json.text(), "json:inject-ok");

    let inj_bytes = server
        .inject(InjectRequest::post("/validated-bytes").body(br#"{"name":"raw-bytes"}"#.to_vec()))
        .await;
    assert_eq!(inj_bytes.status, 200);
    assert_eq!(inj_bytes.body(), br#"{"name":"raw-bytes"}"#);

    let inj_400 = server
        .inject(InjectRequest::post("/validated-json").body(br#"{"name":"x"}"#.to_vec()))
        .await;
    assert_eq!(inj_400.status, 400);
    assert!(inj_400.text().contains("VALIDATION_ERROR"));

    let oversized = format!("{{\"name\":\"{}\"}}", "a".repeat(80));
    let inj_413 = server
        .inject(InjectRequest::post("/validated-json").body(oversized.as_bytes().to_vec()))
        .await;
    assert_eq!(inj_413.status, 413);

    let inj_second = server
        .inject(
            InjectRequest::post("/validated-second-read")
                .body(br#"{"name":"consume-once"}"#.to_vec()),
        )
        .await;
    assert_eq!(inj_second.status, 200);
    assert_eq!(inj_second.text(), "second-read-failed-as-expected");

    // 2. Live ntex TCP requests (IncomingBody::Lazy)
    let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
    let base = server.public_url();

    let live_json = http
        .post(format!("{base}/validated-json"))
        .body(br#"{"name":"live-ntex"}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(live_json.status, 201);
    assert_eq!(live_json.text().await.unwrap(), "json:live-ntex");

    let live_bytes = http
        .post(format!("{base}/validated-bytes"))
        .body(br#"{"name":"live-raw"}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(live_bytes.status, 200);
    assert_eq!(
        live_bytes.bytes().await.unwrap().as_ref(),
        br#"{"name":"live-raw"}"#
    );

    let live_400 = http
        .post(format!("{base}/validated-json"))
        .body(br#"{"name":"x","extra":true}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(live_400.status, 400);

    let live_413 = http
        .post(format!("{base}/validated-json"))
        .body(oversized.into_bytes())
        .send()
        .await
        .unwrap();
    assert_eq!(live_413.status, 413);

    let live_second = http
        .post(format!("{base}/validated-second-read"))
        .body(br#"{"name":"live-once"}"#.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(live_second.status, 200);
    assert_eq!(
        live_second.text().await.unwrap(),
        "second-read-failed-as-expected"
    );

    ctx.fiber().dispose().await.unwrap();
}

#[test]
fn concurrent_compressed_streams_do_not_stall_small_blocking_pool() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let encodings = [
            CompressionEncoding::Gzip,
            CompressionEncoding::Deflate,
            CompressionEncoding::Br,
            CompressionEncoding::Gzip,
            CompressionEncoding::Deflate,
            CompressionEncoding::Br,
        ];
        // 6 concurrent streams > max_blocking_threads(2)
        let mut senders = Vec::with_capacity(encodings.len());
        let mut tasks = Vec::with_capacity(encodings.len());

        for (idx, enc) in encodings.into_iter().enumerate() {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, ServerError>>(4);
            let input_stream = Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)));
            let mut compressed = compress_stream(enc, input_stream);
            let task = tokio::spawn(async move {
                let mut out = Vec::new();
                while let Some(chunk) = compressed.next().await {
                    out.extend_from_slice(&chunk.unwrap());
                }
                (idx, enc, out)
            });
            senders.push(tx);
            tasks.push(task);
        }

        // Yield so all 6 stream tasks are actively awaiting their upstream channels.
        tokio::task::yield_now().await;

        // While all 6 compressed streams are open and idle, unrelated spawn_blocking tasks
        // must complete promptly without stalling.
        let blocking_check = tokio::time::timeout(Duration::from_secs(2), async {
            let mut handles = Vec::new();
            for i in 0..4usize {
                handles.push(tokio::task::spawn_blocking(move || i * 2 + 1));
            }
            let mut sum = 0usize;
            for h in handles {
                sum += h.await.unwrap();
            }
            sum
        })
        .await
        .expect("spawn_blocking stalled while compressed streams were awaiting upstream");
        assert_eq!(blocking_check, 1 + 3 + 5 + 7);

        // Send both a small inline chunk and a large offloaded chunk (>= 16 KiB) to every stream.
        let small = Bytes::from("small-chunk-payload\n".repeat(16));
        assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
        let large = Bytes::from("large-chunk-payload-for-offload\n".repeat(1024));
        assert!(large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

        let mut expected = Vec::with_capacity(small.len() + large.len());
        expected.extend_from_slice(&small);
        expected.extend_from_slice(&large);

        for tx in &senders {
            tx.send(Ok(small.clone())).await.unwrap();
            tx.send(Ok(large.clone())).await.unwrap();
        }
        drop(senders);

        for task in tasks {
            let (idx, enc, out) = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("compressed stream task timed out")
                .unwrap();
            assert_eq!(
                decompress_all(enc, &out),
                expected,
                "stream {idx} ({enc:?}) roundtrip mismatch"
            );
        }
    });
}

#[test]
fn http_date_formatting_and_rfc9110_is_fresh() {
    assert_eq!(
        format_http_date(0).as_deref(),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    assert_eq!(
        format_http_date(1_700_000_000).as_deref(),
        Some("Tue, 14 Nov 2023 22:13:20 GMT")
    );
    assert_eq!(
        format_http_date(253_402_300_799).as_deref(),
        Some("Fri, 31 Dec 9999 23:59:59 GMT")
    );
    assert!(format_http_date(253_402_300_800).is_none());

    let mtime_secs: i64 = 1_700_000_000;
    let mtime_ms = mtime_secs * 1000 + 750; // sub-second component must truncate to whole seconds

    // Equal date -> fresh (304)
    let mut h_eq = Headers::new();
    h_eq.set("if-modified-since", "Tue, 14 Nov 2023 22:13:20 GMT");
    assert!(is_fresh(&h_eq, None, Some(mtime_ms)));

    // Newer If-Modified-Since date -> fresh (304)
    let mut h_newer = Headers::new();
    h_newer.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
    assert!(is_fresh(&h_newer, None, Some(mtime_ms)));

    // Older If-Modified-Since date -> stale (200)
    let mut h_older = Headers::new();
    h_older.set("if-modified-since", "Tue, 14 Nov 2023 22:13:19 GMT");
    assert!(!is_fresh(&h_older, None, Some(mtime_ms)));

    // Malformed If-Modified-Since -> stale (200)
    let mut h_bad = Headers::new();
    h_bad.set("if-modified-since", "not-a-valid-http-date");
    assert!(!is_fresh(&h_bad, None, Some(mtime_ms)));

    // RFC 850 / asctime format supported by httpdate -> fresh
    let mut h_asctime = Headers::new();
    h_asctime.set("if-modified-since", "Tue Nov 14 22:13:20 2023");
    assert!(is_fresh(&h_asctime, None, Some(mtime_ms)));

    // If-None-Match takes precedence over If-Modified-Since per RFC 9110
    let mut h_inm = Headers::new();
    h_inm.set("if-none-match", "\"different\"");
    h_inm.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
    assert!(!is_fresh(&h_inm, Some("\"actual\""), Some(mtime_ms)));
}

#[tokio::test]
async fn multipart_embedded_boundary_quoted_filename_and_streaming_limit() {
    // 1. Embedded --boundary inside binary payload + quoted filename with ';', '=', '\"', '\\'
    let boundary = "BOUND123";
    let mut binary_payload = Vec::new();
    binary_payload.extend_from_slice(b"\x00\x01prefix --BOUND123 mid-line\r\n");
    binary_payload.extend_from_slice(b"--BOUND123not-a-delimiter\r\n");
    binary_payload.extend_from_slice(b"tail\xfe\xff");

    let mut body = Vec::new();
    body.extend_from_slice(b"--BOUND123\r\n");
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"doc;1\"; filename=\"report;v=1\\\"final\\\\copy.bin\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(&binary_payload);
    body.extend_from_slice(b"\r\n--BOUND123\r\n");
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"note\"\r\n\r\n");
    body.extend_from_slice(b"hello --BOUND123 inline");
    body.extend_from_slice(b"\r\n--BOUND123--\r\n");

    let parsed = parse_form_data(&body, boundary, &MultipartLimits::default()).unwrap();
    assert_eq!(parsed.files.len(), 1);
    assert_eq!(parsed.files[0].0, "doc;1");
    assert_eq!(parsed.files[0].1.filename, "report;v=1\"final\\copy.bin");
    assert_eq!(
        parsed.files[0].1.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(parsed.files[0].1.bytes, binary_payload);
    assert_eq!(
        parsed.fields,
        vec![("note".to_owned(), "hello --BOUND123 inline".to_owned())]
    );

    // 2. Streaming max_total_size rejects with 413 before buffering oversized live stream
    let ctx = Context::new();
    let server = Server::start(
        &ctx,
        ServerConfig {
            port: 0,
            workers: Some(1),
            body_limit: BodyLimit::Unlimited,
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let port = server.port();

    server
        .post(
            &ctx,
            "/upload",
            Arc::new(|req, res, _| {
                Box::pin(async move {
                    let limits = MultipartLimits {
                        max_total_size: 256,
                        ..MultipartLimits::default()
                    };
                    let form = req.multipart(limits).await?;
                    res.status(200).text(format!("files={}", form.files.len()));
                    Ok(None)
                })
            }),
            RouteOptions::new(),
        )
        .unwrap();

    // Send chunked HTTP/1.1 request that exceeds max_total_size (256 bytes) across multiple chunks.
    // The server must reject with 413 without waiting for/buffering an unbounded body.
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: multipart/form-data; boundary=LIM\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    let chunk_data = vec![b'x'; 200];
    let chunk_frame = format!("{:x}\r\n", chunk_data.len());
    // Send two 200-byte chunks (400 > 256) and do NOT even send the terminating 0-chunk yet.
    for _ in 0..2 {
        tcp.write_all(chunk_frame.as_bytes()).await.unwrap();
        tcp.write_all(&chunk_data).await.unwrap();
        tcp.write_all(b"\r\n").await.unwrap();
    }
    tcp.flush().await.unwrap();

    let mut resp_buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), tcp.read(&mut resp_buf))
        .await
        .expect("server should respond 413 without waiting for full oversized stream")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.starts_with("HTTP/1.1 413"),
        "expected 413 Payload Too Large, got: {resp_str}"
    );
    drop(tcp);

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_precompressed_respects_q_values_and_q_zero() {
    use cordis_server::static_files::{self, StaticConfig};

    let base = std::env::temp_dir().join(format!(
        "cordis-static-qval-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("app.js"), b"RAW_JS").unwrap();
    std::fs::write(base.join("app.js.br"), b"BR_JS").unwrap();
    std::fs::write(base.join("app.js.gz"), b"GZ_JS").unwrap();
    std::fs::write(base.join("only_br.js"), b"RAW_ONLY_BR").unwrap();
    std::fs::write(base.join("only_br.js.br"), b"BR_ONLY").unwrap();

    let ctx = Context::new();
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("file:///", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    ctx.provide(Arc::new(fs)).unwrap();

    let server = Server::new_in_memory(
        &ctx,
        ServerConfig {
            compression: CompressionConfig::disabled(),
            ..ServerConfig::default()
        },
    )
    .unwrap();
    static_files::register(
        &ctx,
        StaticConfig {
            root: base.to_string_lossy().into_owned(),
            precompressed: true,
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();

    // br;q=0, gzip;q=1 -> must serve .gz, NOT .br
    let r_gz = server
        .inject(InjectRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=1"))
        .await;
    assert_eq!(r_gz.status, 200);
    assert_eq!(r_gz.body(), b"GZ_JS");
    assert_eq!(
        r_gz.headers().get("content-encoding").as_deref(),
        Some("gzip")
    );

    // br;q=0, gzip;q=0 -> must serve uncompressed
    let r_raw = server
        .inject(InjectRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=0"))
        .await;
    assert_eq!(r_raw.status, 200);
    assert_eq!(r_raw.body(), b"RAW_JS");
    assert!(r_raw.headers().get("content-encoding").is_none());

    // br;q=0.5, gzip;q=1 -> prefers .gz when both exist
    let r_pref_gz = server
        .inject(InjectRequest::get("/app.js").header("accept-encoding", "br;q=0.5, gzip;q=1"))
        .await;
    assert_eq!(r_pref_gz.status, 200);
    assert_eq!(r_pref_gz.body(), b"GZ_JS");
    assert_eq!(
        r_pref_gz.headers().get("content-encoding").as_deref(),
        Some("gzip")
    );

    // br;q=0.5, gzip;q=1 on file with only .br -> falls back to .br
    let r_fallback_br = server
        .inject(InjectRequest::get("/only_br.js").header("accept-encoding", "br;q=0.5, gzip;q=1"))
        .await;
    assert_eq!(r_fallback_br.status, 200);
    assert_eq!(r_fallback_br.body(), b"BR_ONLY");
    assert_eq!(
        r_fallback_br.headers().get("content-encoding").as_deref(),
        Some("br")
    );

    ctx.fiber().dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(all(feature = "acl", feature = "forwarded"))]
#[test]
fn precompiled_acl_and_trust_proxy_matchers_and_serde_schemas() {
    use cordis_server::acl::{AclConfig, AllowedHosts};
    use cordis_server::forwarded::TrustProxyConfig;

    // AclConfig serde roundtrip + compiled matcher
    let acl_cfg = AclConfig {
        allowed_hosts: Some(AllowedHosts::List(vec![
            "api.example.com".into(),
            "*.svc.example.com.".into(),
            "[2001:0db8::1]:8443".into(),
            "127.0.0.1:3000".into(),
        ])),
        deny_hosts: vec![
            "admin.svc.example.com".into(),
            "*.blocked.svc.example.com".into(),
        ],
    };
    let acl_json = serde_json::to_string(&acl_cfg).unwrap();
    let acl_roundtrip: AclConfig = serde_json::from_str(&acl_json).unwrap();
    assert_eq!(acl_roundtrip, acl_cfg);

    let acl_matcher = acl_cfg.compile();
    assert!(acl_matcher.allows_host("API.EXAMPLE.COM:443"));
    assert!(acl_matcher.allows_host("api.example.com."));
    assert!(acl_matcher.allows_host("v1.svc.example.com"));
    assert!(acl_matcher.allows_host("[2001:db8::1]:443"));
    assert!(acl_matcher.allows_host("2001:db8::1"));
    assert!(acl_matcher.allows_host("127.0.0.1:8080"));
    assert!(!acl_matcher.allows_host("svc.example.com"));
    assert!(!acl_matcher.allows_host("admin.svc.example.com"));
    assert!(!acl_matcher.allows_host("x.blocked.svc.example.com"));
    assert!(!acl_matcher.allows_host("unlisted.example.com"));

    // TrustProxyConfig serde roundtrip + compiled matcher (loopback, linklocal, uniquelocal, IPv4/IPv6 CIDR)
    let tp_cfg = TrustProxyConfig::Ranges(vec![
        "LoopBack".into(),
        "linklocal".into(),
        "uniquelocal".into(),
        "2001:db8:abcd::/48".into(),
    ]);
    let tp_json = serde_json::to_string(&tp_cfg).unwrap();
    let tp_roundtrip: TrustProxyConfig = serde_json::from_str(&tp_json).unwrap();
    assert_eq!(tp_roundtrip, tp_cfg);

    let tp_matcher = tp_cfg.compile();
    // IPv4 loopback -> uniquelocal -> public client
    assert_eq!(
        tp_matcher.resolve_client_ip(
            "127.0.0.1".parse().unwrap(),
            Some("198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5"),
        ),
        "198.51.100.7".parse::<IpAddr>().unwrap()
    );
    // IPv6 loopback -> linklocal -> uniquelocal -> custom IPv6 CIDR -> public IPv6 client
    assert_eq!(
        tp_matcher.resolve_client_ip(
            "::1".parse().unwrap(),
            Some("2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1"),
        ),
        "2606:2800:220:1::1".parse::<IpAddr>().unwrap()
    );
    // IPv4 linklocal proxy
    assert_eq!(
        tp_matcher.resolve_client_ip("169.254.10.20".parse().unwrap(), Some("203.0.113.42")),
        "203.0.113.42".parse::<IpAddr>().unwrap()
    );
    // Untrusted peer ignores X-Forwarded-For
    assert_eq!(
        tp_matcher.resolve_client_ip("203.0.113.5".parse().unwrap(), Some("198.51.100.99")),
        "203.0.113.5".parse::<IpAddr>().unwrap()
    );
}
