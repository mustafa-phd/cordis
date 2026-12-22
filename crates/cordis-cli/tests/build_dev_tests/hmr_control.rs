use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cordis_cli::{
    BuildError, BuildRunOptions, DevBuildEvent, DevHmrServer, DevWatchCoordinator, NativeRuntime,
    PluginBuildSuccess, WorkerConfig, build_all_plugins, dev_build_event_to_reload_event,
    load_plugin_builds_from_file,
};
use cordis_hmr::{
    HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME,
    HmrReloadRequest, HmrReloadResponse, POSTCARD_CONTENT_TYPE, ReloadErrorPhase, ReloadEvent,
    decode_postcard,
};
use cordis_logger::LoggerService;
use cordis_package_wasm::encode_postcard;
use sonic_rs::{JsonContainerTrait, JsonValueTrait};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::native_build::{
    RevPayload, TempDir, build_static_component_wasm, build_trapping_init_component_wasm,
    write_executable_script,
};

struct RawHttpResponse {
    status_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn send_http_get(
    addr: SocketAddr,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to loopback dev HMR server");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).expect("valid utf-8 HTTP response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("HTTP response header/body separator");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    RawHttpResponse {
        status_line,
        headers,
        body: body.to_string(),
    }
}

async fn send_http_post_postcard(
    addr: SocketAddr,
    path: &str,
    bearer_token: &str,
    body: &[u8],
) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to loopback dev HMR server");
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer_token}\r\nContent-Type: {POSTCARD_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header/body separator");
    let head_str = std::str::from_utf8(&raw[..sep]).expect("valid utf-8 HTTP headers");
    let status_line = head_str.lines().next().unwrap_or_default().to_string();
    (status_line, raw[sep + 4..].to_vec())
}

async fn drive_until_sse_frame(
    runtime: &mut NativeRuntime,
    coordinator: &mut DevWatchCoordinator,
    hmr_server: &DevHmrServer,
    sse: &mut SseClient,
    logger: &cordis_logger::Logger,
) -> (SseFrame, bool) {
    let mut saw_build_ok = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        tokio::select! {
            () = runtime.next_watch_event(logger) => {}
            ev = coordinator.next_event(logger) => {
                let forwarded = hmr_server.forward_build_event(&ev, |id| coordinator.plugin_output_path(id));
                if matches!(ev, DevBuildEvent::Succeeded(_)) {
                    assert!(forwarded.is_none(), "Succeeded must not emit false Reloaded");
                    saw_build_ok = true;
                }
            }
            frame = sse.next_frame() => return (frame, saw_build_ok),
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    panic!("timed out waiting for SSE frame");
}

struct SseClient {
    reader: BufReader<TcpStream>,
    chunked: bool,
    buf: String,
}

#[derive(Debug)]
struct SseFrame {
    id: Option<String>,
    event: Option<String>,
    data: String,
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
        let mut saw_sse_content_type = false;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                if key.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
                if key.eq_ignore_ascii_case("content-type")
                    && val.to_ascii_lowercase().contains("text/event-stream")
                {
                    saw_sse_content_type = true;
                }
            }
        }
        assert!(
            saw_sse_content_type,
            "expected text/event-stream Content-Type header"
        );

        Self {
            reader,
            chunked,
            buf: String::new(),
        }
    }

    async fn next_frame(&mut self) -> SseFrame {
        loop {
            if let Some(idx) = self.buf.find("\n\n") {
                let raw_frame = self.buf[..idx].to_string();
                self.buf.drain(..idx + 2);
                return parse_sse_frame(&raw_frame);
            }

            if self.chunked {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await.unwrap();
                assert!(n > 0, "unexpected EOF while reading SSE chunk size");
                let hex_str = size_line.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex_str, 16)
                    .unwrap_or_else(|e| panic!("invalid chunk size {hex_str:?}: {e}"));
                assert!(chunk_len > 0, "unexpected terminal 0-length SSE chunk");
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
    let mut id = None;
    let mut event = None;
    let mut data_lines = Vec::new();
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("id:") {
            id = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("event:") {
            event = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start().to_string());
        }
    }
    SseFrame {
        id,
        event,
        data: data_lines.join("\n"),
    }
}

#[test]
fn dev_build_event_to_reload_event_maps_failed_and_succeeded() {
    let err = BuildError::CompileFailed {
        plugin_id: "demo".to_string(),
        exit_code: Some(1),
        stdout: String::new(),
        stderr: "error[E0425]: cannot find value `x`".to_string(),
    };
    let failed_ev = DevBuildEvent::Failed {
        plugin_id: "demo".to_string(),
        error: err.clone(),
    };
    let mapped_fail = dev_build_event_to_reload_event(&failed_ev, |id| {
        assert_eq!(id, "demo");
        Some(Path::new("/tmp/dist/demo.wasm"))
    })
    .expect("Failed maps to ReloadEvent::Failed");

    match mapped_fail {
        ReloadEvent::Failed { path, error } => {
            assert!(path.ends_with("demo.wasm"));
            assert_eq!(error.phase, ReloadErrorPhase::Compile);
            assert_eq!(error.plugin_name, "demo");
            assert_eq!(error.path, path);
            assert!(error.message.contains("cannot find value `x`"));
            assert!(error.fiber_ids.is_empty());
        }
        other => panic!("expected ReloadEvent::Failed, got {other:?}"),
    }

    let invalid_artifact_ev = DevBuildEvent::Failed {
        plugin_id: "demo".to_string(),
        error: BuildError::InvalidArtifact {
            plugin_id: "demo".to_string(),
            path: PathBuf::from("/tmp/staged/bad.wasm"),
            reason: "missing magic header".to_string(),
        },
    };
    let mapped_artifact = dev_build_event_to_reload_event(&invalid_artifact_ev, |_| None)
        .expect("InvalidArtifact maps to ReloadEvent::Failed");
    match mapped_artifact {
        ReloadEvent::Failed { path, error } => {
            assert!(path.ends_with("bad.wasm"));
            assert_eq!(error.phase, ReloadErrorPhase::Compile);
            assert!(error.message.contains("missing magic header"));
        }
        other => panic!("expected ReloadEvent::Failed, got {other:?}"),
    }

    let ok_ev = DevBuildEvent::Succeeded(PluginBuildSuccess {
        plugin_id: "demo".to_string(),
        output_path: PathBuf::from("/tmp/dist/demo.wasm"),
        duration: Duration::from_millis(12),
        bytes_written: 128,
    });
    let mapped_ok = dev_build_event_to_reload_event(&ok_ev, |_| None)
        .expect("Succeeded maps to ReloadEvent::Reloaded");
    match mapped_ok {
        ReloadEvent::Reloaded {
            path,
            plugin_name,
            replaced_fibers,
        } => {
            assert!(path.ends_with("demo.wasm"));
            assert_eq!(plugin_name, "demo");
            assert_eq!(replaced_fibers, 0);
        }
        other => panic!("expected ReloadEvent::Reloaded, got {other:?}"),
    }

    assert!(
        dev_build_event_to_reload_event(
            &DevBuildEvent::Started {
                plugin_id: "demo".to_string()
            },
            |_| None
        )
        .is_none()
    );
    assert!(
        dev_build_event_to_reload_event(
            &DevBuildEvent::Cancelled {
                plugin_id: "demo".to_string()
            },
            |_| None
        )
        .is_none()
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_hmr_server_serves_client_js_and_streams_failed_and_reloaded_sse_events() {
    let tmp = TempDir::new("dev-hmr-sse");
    let plugin_dir = tmp.path().join("plugins/counter");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

    let wasm_v1 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    let wasm_v2 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
    std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
    std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

    let compiler = plugin_dir.join("compile.sh");
    write_executable_script(
        &compiler,
        r#"#!/bin/sh
if grep -q "SYNTAX_ERROR" src/lib.rs; then
  echo 'error: expected `;`, found `}` in src/lib.rs:1:1' >&2
  exit 1
elif grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
    );

    let config_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        format!(
            "- id: counter\n  name: ./dist/counter.wasm\n  source: ./plugins/counter\n  artifact: ./staged.wasm\n  output: ./dist/counter.wasm\n  build:\n    - {}\n",
            compiler.to_string_lossy()
        ),
    )
    .unwrap();

    let specs = load_plugin_builds_from_file(
        &config_path,
        &BTreeMap::new(),
        &[],
        &BuildRunOptions::default(),
    )
    .expect("load plugin builds");
    let initial = build_all_plugins(&specs, Some(1)).await;
    assert!(initial.is_ok(), "initial build failed: {initial:?}");

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("dev-hmr-test");
    let worker_cfg = WorkerConfig {
        base_url: Some(tmp.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_string(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut runtime = NativeRuntime::boot(&worker_cfg, &logger)
        .await
        .expect("boot NativeRuntime");
    let mut coordinator =
        DevWatchCoordinator::start(runtime.fs(), specs, Duration::from_millis(30))
            .expect("start DevWatchCoordinator");
    coordinator.wait_ready().await;
    let hmr_server = DevHmrServer::start_for_runtime(&runtime, 0)
        .await
        .expect("start loopback DevHmrServer on ephemeral port");

    let addr = hmr_server.local_addr();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 0);
    assert_eq!(
        hmr_server.client_script_url(),
        format!("http://{addr}{HMR_CLIENT_ROUTE}")
    );

    // 1. Verify GET /hmr/client.js returns 200 with Cache-Control: no-store and scoped Set-Cookie.
    let client_resp = send_http_get(addr, HMR_CLIENT_ROUTE, &[]).await;
    assert!(
        client_resp.status_line.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 for /hmr/client.js, got: {}",
        client_resp.status_line
    );
    assert_eq!(
        client_resp.header("cache-control"),
        Some("no-store"),
        "expected Cache-Control: no-store"
    );
    let set_cookie = client_resp
        .header("set-cookie")
        .expect("expected Set-Cookie header on /hmr/client.js");
    assert!(
        set_cookie.contains("HttpOnly"),
        "expected HttpOnly attribute in Set-Cookie: {set_cookie}"
    );
    assert!(
        set_cookie.contains("SameSite=Strict"),
        "expected SameSite=Strict attribute in Set-Cookie: {set_cookie}"
    );
    assert!(
        set_cookie.contains("Path=/hmr/events"),
        "expected Path=/hmr/events attribute in Set-Cookie: {set_cookie}"
    );
    let cookie_pair = set_cookie
        .split(';')
        .next()
        .expect("cookie name=value pair")
        .trim();
    assert!(
        cookie_pair.starts_with(&format!("{HMR_SESSION_COOKIE_NAME}=")),
        "unexpected session cookie pair: {cookie_pair}"
    );
    assert!(
        client_resp.body.contains("cordis-error-overlay"),
        "expected Shadow DOM error overlay in /hmr/client.js"
    );

    // 2. Connect a cookie-authenticated SSE subscriber (no Authorization header).
    let mut sse = SseClient::connect(addr, cookie_pair).await;
    let connected = tokio::time::timeout(Duration::from_secs(3), sse.next_frame())
        .await
        .expect("connected SSE frame");
    assert_eq!(connected.event.as_deref(), Some("connected"));

    // 3. Trigger a failing WASM plugin build and forward coordinator events into DevHmrServer.
    let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();
    std::fs::write(&lib_rs, "SYNTAX_ERROR").unwrap();
    coordinator.notify_path(lib_rs.clone());

    let mut saw_failed_build = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && !saw_failed_build {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            ev = coordinator.next_event(&logger) => {
                hmr_server.forward_build_event(&ev, |id| coordinator.plugin_output_path(id));
                if matches!(ev, DevBuildEvent::Failed { .. }) {
                    saw_failed_build = true;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert!(saw_failed_build, "expected DevBuildEvent::Failed");

    let failed_frame = tokio::time::timeout(Duration::from_secs(3), sse.next_frame())
        .await
        .expect("failed SSE frame");
    assert_eq!(failed_frame.event.as_deref(), Some("failed"));
    assert!(failed_frame.id.is_some());
    let failed_json: sonic_rs::Value =
        sonic_rs::from_str(&failed_frame.data).expect("valid JSON in failed SSE frame");
    assert_eq!(
        failed_json.get("type").and_then(|v| v.as_str()),
        Some("failed")
    );
    let err_obj = failed_json
        .get("event")
        .and_then(|v| v.get("error"))
        .expect("structured ReloadError object");
    assert_eq!(
        err_obj.get("phase").and_then(|v| v.as_str()),
        Some("compile")
    );
    assert_eq!(
        err_obj.get("plugin_name").and_then(|v| v.as_str()),
        Some("counter")
    );
    assert!(
        err_obj
            .get("path")
            .and_then(|v| v.as_str())
            .is_some_and(|p| p.ends_with("counter.wasm")),
        "expected counter.wasm path in ReloadError: {err_obj:?}"
    );
    assert!(
        err_obj
            .get("message")
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.contains("expected `;`")),
        "expected compiler diagnostic in ReloadError.message: {err_obj:?}"
    );
    assert_eq!(
        err_obj
            .get("fiber_ids")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(0)
    );

    // 4. Trigger a subsequent clean rebuild and verify ReloadEvent::Reloaded arrives over SSE
    //    only after NativeRuntime reloads the .wasm plugin with replaced_fibers >= 1.
    std::fs::write(&lib_rs, "V2").unwrap();
    coordinator.notify_path(lib_rs);

    let mut saw_succeeded_build = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline
        && (!saw_succeeded_build || runtime.wasm_reload_count() < 1)
    {
        tokio::select! {
            () = runtime.next_watch_event(&logger) => {}
            ev = coordinator.next_event(&logger) => {
                let forwarded = hmr_server.forward_build_event(&ev, |id| coordinator.plugin_output_path(id));
                if matches!(ev, DevBuildEvent::Succeeded(_)) {
                    assert!(
                        forwarded.is_none(),
                        "DevBuildEvent::Succeeded must not emit premature Reloaded for NativeRuntime-managed plugin"
                    );
                    saw_succeeded_build = true;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
    assert!(saw_succeeded_build, "expected DevBuildEvent::Succeeded");
    assert!(
        runtime.wasm_reload_count() >= 1,
        "expected NativeRuntime to complete WASM reload"
    );

    let reloaded_frame = tokio::time::timeout(Duration::from_secs(3), sse.next_frame())
        .await
        .expect("reloaded SSE frame");
    assert_eq!(reloaded_frame.event.as_deref(), Some("reloaded"));
    let reloaded_json: sonic_rs::Value =
        sonic_rs::from_str(&reloaded_frame.data).expect("valid JSON in reloaded SSE frame");
    assert_eq!(
        reloaded_json.get("type").and_then(|v| v.as_str()),
        Some("reloaded")
    );
    assert_eq!(
        reloaded_json
            .get("event")
            .and_then(|v| v.get("plugin_name"))
            .and_then(|v| v.as_str()),
        Some("counter")
    );
    assert!(
        reloaded_json
            .get("event")
            .and_then(|v| v.get("path"))
            .and_then(|v| v.as_str())
            .is_some_and(|p| p.ends_with("counter.wasm"))
    );
    let replaced_fibers = reloaded_json
        .get("event")
        .and_then(|v| v.get("replaced_fibers"))
        .and_then(|v| v.as_u64())
        .expect("replaced_fibers integer in reloaded SSE event");
    assert!(
        replaced_fibers >= 1,
        "expected replaced_fibers >= 1 after real WASM reload, got {replaced_fibers}"
    );

    // 5. Graceful shutdown completes promptly even while the SSE stream is still open.
    tokio::time::timeout(Duration::from_secs(3), hmr_server.shutdown())
        .await
        .expect("DevHmrServer shutdown must complete promptly");
    drop(sse);

    coordinator.shutdown().await;
    runtime.shutdown(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_hmr_server_binds_concurrent_ephemeral_ports_without_conflict() {
    let ctx_a = cordis_core::Context::new();
    let loader_a = cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap();
    let hmr_a = cordis_hmr::WasmHmr::with_defaults(ctx_a, loader_a);

    let ctx_b = cordis_core::Context::new();
    let loader_b = cordis_package_wasm::WasmPluginLoader::with_defaults().unwrap();
    let hmr_b = cordis_hmr::WasmHmr::with_defaults(ctx_b, loader_b);

    let srv_a = DevHmrServer::start(hmr_a.clone(), 0)
        .await
        .expect("bind first ephemeral DevHmrServer");
    let srv_b = DevHmrServer::start(hmr_b.clone(), 0)
        .await
        .expect("bind second ephemeral DevHmrServer");

    assert_ne!(srv_a.local_addr().port(), 0);
    assert_ne!(srv_b.local_addr().port(), 0);
    assert_ne!(srv_a.local_addr().port(), srv_b.local_addr().port());

    let resp_a = send_http_get(srv_a.local_addr(), HMR_CLIENT_ROUTE, &[]).await;
    let resp_b = send_http_get(srv_b.local_addr(), HMR_CLIENT_ROUTE, &[]).await;
    assert!(resp_a.status_line.starts_with("HTTP/1.1 200"));
    assert!(resp_b.status_line.starts_with("HTTP/1.1 200"));

    srv_a.shutdown().await;
    srv_b.shutdown().await;
    hmr_a.dispose();
    hmr_b.dispose();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dev_hmr_surfaces_runtime_init_and_abi_failures_with_rollback_and_post_reload() {
    let tmp = TempDir::new("dev-hmr-bridge");
    let plugin_dir = tmp.path().join("plugins/counter");
    std::fs::create_dir_all(plugin_dir.join("src")).unwrap();

    let wasm_v1 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 1 }).unwrap());
    let wasm_v2 = build_static_component_wasm(&encode_postcard(&RevPayload { rev: 2 }).unwrap());
    let wasm_trap = build_trapping_init_component_wasm();
    // Valid Component Model header (passes atomic_write_wasm), but empty component missing Cordis lifecycle ABI.
    let wasm_bad_abi: &[u8] = b"\0asm\x0d\x00\x01\x00";

    std::fs::write(plugin_dir.join("v1.wasm"), &wasm_v1).unwrap();
    std::fs::write(plugin_dir.join("v2.wasm"), &wasm_v2).unwrap();
    std::fs::write(plugin_dir.join("trap.wasm"), &wasm_trap).unwrap();
    std::fs::write(plugin_dir.join("bad_abi.wasm"), wasm_bad_abi).unwrap();
    std::fs::write(plugin_dir.join("src/lib.rs"), "V1").unwrap();

    let compiler = plugin_dir.join("compile.sh");
    write_executable_script(
        &compiler,
        r#"#!/bin/sh
if grep -q "TRAP_INIT" src/lib.rs; then
  cp trap.wasm staged.wasm
elif grep -q "BAD_ABI" src/lib.rs; then
  cp bad_abi.wasm staged.wasm
elif grep -q "V2" src/lib.rs; then
  cp v2.wasm staged.wasm
else
  cp v1.wasm staged.wasm
fi
"#,
    );

    let config_path = tmp.path().join("cordis.yml");
    std::fs::write(
        &config_path,
        format!(
            "- id: counter\n  name: ./dist/counter.wasm\n  source: ./plugins/counter\n  artifact: ./staged.wasm\n  output: ./dist/counter.wasm\n  build:\n    - {}\n",
            compiler.to_string_lossy()
        ),
    )
    .unwrap();

    let specs = load_plugin_builds_from_file(
        &config_path,
        &BTreeMap::new(),
        &[],
        &BuildRunOptions::default(),
    )
    .expect("load plugin builds");
    assert!(build_all_plugins(&specs, Some(1)).await.is_ok());

    let logger_service = LoggerService::new();
    let logger = logger_service.logger("dev-hmr-bridge-test");
    let worker_cfg = WorkerConfig {
        base_url: Some(tmp.path().to_string_lossy().into_owned()),
        path: "./cordis.yml".to_string(),
        watch: true,
        allow_unsigned_wasm: true,
        ..WorkerConfig::default()
    };
    let mut runtime = NativeRuntime::boot(&worker_cfg, &logger)
        .await
        .expect("boot NativeRuntime");
    let mut coordinator =
        DevWatchCoordinator::start(runtime.fs(), specs, Duration::from_millis(30))
            .expect("start DevWatchCoordinator");
    coordinator.wait_ready().await;
    let hmr_server = DevHmrServer::start_for_runtime(&runtime, 0)
        .await
        .expect("start loopback DevHmrServer");

    // Watched plugin is registered in WasmHmr without starting duplicate WasmHmr file watchers.
    assert_eq!(hmr_server.hmr().watched_plugin_count(), 1);
    assert_eq!(hmr_server.hmr().watched_file_count(), 0);

    let addr = hmr_server.local_addr();
    let client_resp = send_http_get(addr, HMR_CLIENT_ROUTE, &[]).await;
    let cookie_pair = client_resp
        .header("set-cookie")
        .expect("Set-Cookie header")
        .split(';')
        .next()
        .expect("cookie pair")
        .trim()
        .to_string();
    let mut sse = SseClient::connect(addr, &cookie_pair).await;
    let connected = tokio::time::timeout(Duration::from_secs(3), sse.next_frame())
        .await
        .expect("connected SSE frame");
    assert_eq!(connected.event.as_deref(), Some("connected"));

    let dist_wasm = std::fs::canonicalize(tmp.path().join("dist/counter.wasm")).unwrap();
    let lib_rs = std::fs::canonicalize(plugin_dir.join("src/lib.rs")).unwrap();

    // 1. Clean compile producing a guest that traps in `init()` must emit ReloadEvent::Failed
    //    (never a false ReloadEvent::Reloaded) and preserve the previous healthy v1 fiber.
    std::fs::write(&lib_rs, "TRAP_INIT").unwrap();
    coordinator.notify_path(lib_rs.clone());
    let (trap_frame, saw_build_ok) = drive_until_sse_frame(
        &mut runtime,
        &mut coordinator,
        &hmr_server,
        &mut sse,
        &logger,
    )
    .await;
    assert!(
        saw_build_ok,
        "expected DevBuildEvent::Succeeded for trap build"
    );
    assert_eq!(trap_frame.event.as_deref(), Some("failed"));
    let trap_json: sonic_rs::Value = sonic_rs::from_str(&trap_frame.data).unwrap();
    assert_eq!(
        trap_json
            .get("event")
            .and_then(|v| v.get("error"))
            .and_then(|v| v.get("phase"))
            .and_then(|v| v.as_str()),
        Some("settle_rollback")
    );
    assert_eq!(runtime.wasm_reload_count(), 0);
    let v1_handle = runtime
        .latest_wasm_observer(&dist_wasm)
        .expect("v1 observer remains tracked after rollback")
        .latest_handle()
        .expect("active v1 handle");
    assert_eq!(
        decode_postcard::<RevPayload>(v1_handle.init_output_bytes()).unwrap(),
        RevPayload { rev: 1 }
    );

    // 2. Clean compile producing an invalid WASM component (ABI failure) must emit
    //    ReloadEvent::Failed (phase: compile) and keep v1 active.
    std::fs::write(&lib_rs, "BAD_ABI").unwrap();
    coordinator.notify_path(lib_rs.clone());
    let (abi_frame, _) = drive_until_sse_frame(
        &mut runtime,
        &mut coordinator,
        &hmr_server,
        &mut sse,
        &logger,
    )
    .await;
    assert_eq!(abi_frame.event.as_deref(), Some("failed"));
    let abi_json: sonic_rs::Value = sonic_rs::from_str(&abi_frame.data).unwrap();
    assert_eq!(
        abi_json
            .get("event")
            .and_then(|v| v.get("error"))
            .and_then(|v| v.get("phase"))
            .and_then(|v| v.as_str()),
        Some("compile")
    );
    assert_eq!(runtime.wasm_reload_count(), 0);

    // 3. Clean rebuild to v2 emits ReloadEvent::Reloaded with replaced_fibers >= 1.
    std::fs::write(&lib_rs, "V2").unwrap();
    coordinator.notify_path(lib_rs);
    let (v2_frame, _) = drive_until_sse_frame(
        &mut runtime,
        &mut coordinator,
        &hmr_server,
        &mut sse,
        &logger,
    )
    .await;
    assert_eq!(v2_frame.event.as_deref(), Some("reloaded"));
    let v2_json: sonic_rs::Value = sonic_rs::from_str(&v2_frame.data).unwrap();
    let v2_replaced = v2_json
        .get("event")
        .and_then(|v| v.get("replaced_fibers"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        v2_replaced >= 1,
        "expected replaced_fibers >= 1, got {v2_replaced}"
    );

    // 4. POST /hmr/reload reloads watched dev plugins and returns non-zero reloaded count.
    let req_bytes = encode_postcard(&HmrReloadRequest::default()).unwrap();
    let (status_line, resp_body) =
        send_http_post_postcard(addr, HMR_RELOAD_ROUTE, hmr_server.auth_token(), &req_bytes).await;
    assert!(
        status_line.starts_with("HTTP/1.1 200"),
        "got: {status_line}"
    );
    let reload_resp: HmrReloadResponse =
        decode_postcard(&resp_body).expect("decode HmrReloadResponse postcard");
    assert_eq!(reload_resp.results.len(), 1);
    match &reload_resp.results[0] {
        ReloadEvent::Reloaded {
            path,
            replaced_fibers,
            ..
        } => {
            assert!(path.ends_with("counter.wasm"));
            assert!(*replaced_fibers >= 1);
        }
        other => panic!("expected ReloadEvent::Reloaded from POST /hmr/reload, got {other:?}"),
    }

    let v2_handle = runtime
        .latest_wasm_observer(&dist_wasm)
        .expect("v2 observer after POST /hmr/reload")
        .latest_handle()
        .expect("active v2 handle");
    assert_eq!(
        decode_postcard::<RevPayload>(v2_handle.init_output_bytes()).unwrap(),
        RevPayload { rev: 2 }
    );

    tokio::time::timeout(Duration::from_secs(3), hmr_server.shutdown())
        .await
        .expect("DevHmrServer shutdown must complete promptly");
    drop(sse);
    coordinator.shutdown().await;
    runtime.shutdown(None).await;
}
