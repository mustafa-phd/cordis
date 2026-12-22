use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use cordis_cli::{DevHmrServer, NativeRuntime, WorkerConfig};
use cordis_hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE};
use cordis_logger::LoggerService;
use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateService};
use sonic_rs::JsonValueTrait;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::native_build::TempDir;

struct SseFrame {
    event: Option<String>,
    data: String,
}

struct SseClient {
    reader: BufReader<TcpStream>,
    chunked: bool,
    buf: String,
}

impl SseClient {
    async fn connect(addr: SocketAddr, cookie_pair: &str) -> Self {
        let mut stream = TcpStream::connect(addr)
            .await
            .expect("connect to loopback dev HMR SSE endpoint");
        let req = format!(
            "GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nCookie: {cookie_pair}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).await.unwrap();
        assert!(
            status_line.starts_with("HTTP/1.1 200"),
            "expected HTTP 200 on SSE stream, got: {status_line}"
        );

        let mut chunked = false;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':')
                && k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.trim().to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }

        Self {
            reader,
            chunked,
            buf: String::new(),
        }
    }

    async fn next_frame(&mut self) -> SseFrame {
        loop {
            if let Some(idx) = self.buf.find("\n\n") {
                let raw = self.buf[..idx].to_string();
                self.buf.drain(..idx + 2);
                return parse_sse_frame(&raw);
            }
            if self.chunked {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await.unwrap();
                assert!(n > 0, "unexpected EOF while reading SSE chunk size");
                let hex_str = size_line.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex_str, 16)
                    .unwrap_or_else(|e| panic!("invalid chunk size {hex_str:?}: {e}"));
                assert!(chunk_len > 0, "unexpected 0-length SSE chunk");
                let mut chunk = vec![0u8; chunk_len];
                self.reader.read_exact(&mut chunk).await.unwrap();
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).await.unwrap();
                self.buf
                    .push_str(&String::from_utf8(chunk).expect("valid utf-8 SSE chunk"));
            } else {
                let mut line = String::new();
                let n = self.reader.read_line(&mut line).await.unwrap();
                assert!(n > 0, "unexpected EOF while reading SSE stream");
                self.buf.push_str(&line);
            }
        }
    }
}

fn parse_sse_frame(raw: &str) -> SseFrame {
    let mut event = None;
    let mut data_lines = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("event:") {
            event = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
    SseFrame {
        event,
        data: data_lines.join("\n"),
    }
}

async fn fetch_session_cookie(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to loopback dev HMR server");
    let req =
        format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).expect("valid utf-8 HTTP response");
    let (head, _) = text.split_once("\r\n\r\n").expect("HTTP headers");
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("set-cookie")
        {
            return v
                .trim()
                .split(';')
                .next()
                .expect("cookie pair")
                .trim()
                .to_string();
        }
    }
    panic!("missing Set-Cookie header from {HMR_CLIENT_ROUTE}");
}

#[tokio::test]
async fn dev_hmr_server_watches_template_edits_and_emits_sse_events() {
    let tmp = TempDir::new("cordis-template-hmr");
    let templates_dir = tmp.path().join("templates");
    std::fs::create_dir_all(&templates_dir).unwrap();

    let config_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        "- id: template\n  name: \"@cordisjs/template\"\n",
    )
    .unwrap();

    let page_file = templates_dir.join("Hello.cordis");
    let v1_src = "<section>Hello v1</section>";
    std::fs::write(&page_file, v1_src).unwrap();
    let canonical_page = std::fs::canonicalize(&page_file).unwrap();

    let logger_service = LoggerService::default();
    let logger = logger_service.logger("test");
    let worker_cfg = WorkerConfig {
        path: config_path.to_string_lossy().into_owned(),
        watch: true,
        ..WorkerConfig::default()
    };

    let runtime = NativeRuntime::boot(&worker_cfg, &logger)
        .await
        .expect("boot NativeRuntime with @cordisjs/template");
    let template_service = runtime
        .ctx()
        .get_named::<TemplateService>(TEMPLATE_SERVICE_NAME)
        .expect("TemplateService must be registered on NativeRuntime");
    template_service
        .register_template(&canonical_page, v1_src)
        .expect("register initial Hello.cordis");
    assert_eq!(
        template_service
            .render(&canonical_page, &HashMap::new())
            .expect("render v1")
            .html,
        "<section>Hello v1</section>"
    );

    let hmr_server = DevHmrServer::start_for_runtime_with_debounce(&runtime, 0, Some(20))
        .await
        .expect("start DevHmrServer with template watcher");
    assert_eq!(hmr_server.watched_template_root_count(), 1);

    let addr = hmr_server.local_addr();
    let cookie = fetch_session_cookie(addr).await;
    let mut sse = SseClient::connect(addr, &cookie).await;
    let connected = tokio::time::timeout(Duration::from_secs(3), sse.next_frame())
        .await
        .expect("connected SSE frame");
    assert_eq!(connected.event.as_deref(), Some("connected"));

    // 1. Valid edit on disk refreshes TemplateService::render and emits `template:reload` SSE event.
    std::fs::write(&canonical_page, "<section>Hello v2</section>").unwrap();
    let reload_frame = tokio::time::timeout(Duration::from_secs(5), sse.next_frame())
        .await
        .expect("timed out waiting for template:reload SSE event");
    assert_eq!(reload_frame.event.as_deref(), Some("custom"));
    let envelope: sonic_rs::Value = sonic_rs::from_str(&reload_frame.data).unwrap();
    assert_eq!(
        envelope
            .get("event")
            .and_then(|v| v.get("event"))
            .and_then(|v| v.as_str()),
        Some("template:reload")
    );
    let payload_str = envelope
        .get("event")
        .and_then(|v| v.get("payload"))
        .and_then(|v| v.as_str())
        .expect("template:reload payload");
    let payload: sonic_rs::Value = sonic_rs::from_str(payload_str).unwrap();
    assert_eq!(
        payload.get("path").and_then(|v| v.as_str()),
        Some(canonical_page.to_string_lossy().as_ref())
    );
    assert!(
        payload
            .get("invalidated")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 1
    );
    assert_eq!(
        template_service
            .render(&canonical_page, &HashMap::new())
            .expect("render v2")
            .html,
        "<section>Hello v2</section>"
    );

    // 2. Syntax-error edit emits `template:error` SSE event while preserving last-known-good v2.
    std::fs::write(
        &canonical_page,
        "---\nconst broken = ;\n---\n<div>{broken}</div>",
    )
    .unwrap();
    let err_frame = tokio::time::timeout(Duration::from_secs(5), sse.next_frame())
        .await
        .expect("timed out waiting for template:error SSE event");
    assert_eq!(err_frame.event.as_deref(), Some("custom"));
    let err_envelope: sonic_rs::Value = sonic_rs::from_str(&err_frame.data).unwrap();
    assert_eq!(
        err_envelope
            .get("event")
            .and_then(|v| v.get("event"))
            .and_then(|v| v.as_str()),
        Some("template:error")
    );
    let err_payload_str = err_envelope
        .get("event")
        .and_then(|v| v.get("payload"))
        .and_then(|v| v.as_str())
        .expect("template:error payload");
    let err_payload: sonic_rs::Value = sonic_rs::from_str(err_payload_str).unwrap();
    assert_eq!(
        err_payload.get("invalidated").and_then(|v| v.as_u64()),
        Some(0)
    );
    assert!(
        err_payload
            .get("error")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(
        template_service
            .render(&canonical_page, &HashMap::new())
            .expect("render last-known-good v2 after syntax error")
            .html,
        "<section>Hello v2</section>"
    );

    // 3. Subsequent valid edit recovers and emits `template:reload` with v3 output.
    std::fs::write(&canonical_page, "<section>Hello v3</section>").unwrap();
    let recover_frame = tokio::time::timeout(Duration::from_secs(5), sse.next_frame())
        .await
        .expect("timed out waiting for recovery template:reload SSE event");
    assert_eq!(recover_frame.event.as_deref(), Some("custom"));
    let recover_envelope: sonic_rs::Value = sonic_rs::from_str(&recover_frame.data).unwrap();
    assert_eq!(
        recover_envelope
            .get("event")
            .and_then(|v| v.get("event"))
            .and_then(|v| v.as_str()),
        Some("template:reload")
    );
    assert_eq!(
        template_service
            .render(&canonical_page, &HashMap::new())
            .expect("render v3")
            .html,
        "<section>Hello v3</section>"
    );

    tokio::time::timeout(Duration::from_secs(3), hmr_server.shutdown())
        .await
        .expect("DevHmrServer shutdown must complete promptly");
    drop(sse);
    runtime.shutdown(None).await;
}
