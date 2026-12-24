//! Regression and parity tests for the `cordis-cli` module consolidation.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use cordis_cli::EnvLoadOptions;
use cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env;
use cordis_cli::runtime::config::validate_log_rotate_spec;
use cordis_cli::runtime::diagnostics::export_config_json_schema;
use cordis_cli::runtime::include::{ComponentMap, Include, IncludeConfig, lookup_config_key, resolve_config_sync};
use cordis_cli::runtime::worker::debouncer::{WatchBatch, WatchDebouncer, run_debounced_channel_loop};
use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::{Fs, LocalFs};
use cordis_spec::ConfigValue;
use tokio::sync::mpsc;

use crate::common::TempDir;

#[test]
fn validate_log_rotate_spec_delegates_to_rotation_policy() {
  for (raw, expected) in [
    ("none", "none"),
    ("  NONE ", "none"),
    ("daily", "daily"),
    ("DAILY", "daily"),
    ("size:1", "size:1b"),
    ("size:10b", "size:10b"),
    ("size:10kb", "size:10kb"),
    ("SIZE:50 MB", "size:50mb"),
    ("size:2gb", "size:2gb"),
    ("daily-or-size:100mb", "daily-or-size:100mb"),
  ] {
    let parsed = validate_log_rotate_spec(raw).unwrap_or_else(|e| panic!("expected valid spec `{raw}`: {e}"));
    assert_eq!(parsed, expected);
    assert_eq!(parsed, raw.parse::<cordis_logger::RotationPolicy>().unwrap().to_string());
  }
  for invalid in ["", "hourly", "weekly", "size:", "size:0", "size:0mb", "daily-or-size:0", "size:abc", "size:10k", "size:10x", "size:18446744073709551615kb", "daily-or-size:20000000000gb"] {
    assert!(validate_log_rotate_spec(invalid).is_err(), "expected invalid spec `{invalid}`");
    assert!(invalid.parse::<cordis_logger::RotationPolicy>().is_err(), "RotationPolicy must also reject `{invalid}`");
  }
}

#[test]
fn export_config_json_schema_preserves_all_service_schemas() {
  let root: serde_json::Value = serde_json::from_str(&export_config_json_schema(None).expect("root schema")).expect("valid json");
  assert_eq!(root["title"], "cordis.yml");
  assert_eq!(root["$schema"], "https://json-schema.org/draft/2020-12/schema");
  assert!(root["properties"]["plugins"]["items"]["properties"]["inject"]["anyOf"].is_array());
  assert!(root["properties"]["builds"]["items"]["properties"]["toolchain"]["enum"].is_array());

  for (arg, title, key) in [
    ("server", "@cordisjs/server", "port"),
    ("@cordisjs/server", "@cordisjs/server", "max_header_bytes"),
    ("http", "@cordisjs/http", "block_private_ips"),
    ("@cordisjs/http", "@cordisjs/http", "max_sse_event_bytes"),
    ("env", "@cordisjs/env", "env_prefix"),
    ("template", "@cordisjs/template", "max_fuel"),
  ] {
    let val: serde_json::Value = serde_json::from_str(&export_config_json_schema(Some(arg)).expect("service schema")).expect("valid json");
    assert_eq!(val["title"], title);
    assert!(val["properties"][key].is_object(), "missing property `{key}` in `{title}`");
  }

  assert!(export_config_json_schema(Some("unknown-service")).is_err());
}

#[test]
fn canonical_module_paths_remain_accessible() {
  assert!(!cordis_cli::runtime::diagnostics::integrity::DEFAULT_WIT_VERSION.is_empty());
  assert!(std::any::type_name::<cordis_cli::runtime::worker::supervisor::ipc::IpcMessage>().ends_with("IpcMessage"));
  const { assert!(cordis_cli::cli::env::parser::MAX_EXPANSION_DEPTH > 0) };
  assert!(std::any::type_name::<cordis_cli::CliEnvResult>().ends_with("CliEnvResult"));
  assert!(std::any::type_name::<cordis_cli::runtime::worker::debouncer::WatchDebouncer<String>>().contains("WatchDebouncer"));

  let map = ComponentMap::new();
  let logger_svc = cordis_logger::LoggerService::new();
  cordis_cli::runtime::worker::builtin_registry::register_builtin_components_with_wasm_loader(
    &map,
    Fs::new(),
    logger_svc.logger("test"),
    None,
    None,
    cordis_cli::wasm_bridges::ServerRouteRegistry::new(),
    false,
    None,
    None,
    #[cfg(feature = "template")]
    None,
    #[cfg(feature = "http")]
    None,
  );
  assert!(map.get("@cordisjs/env").is_some(), "register_builtin_components_with_wasm_loader must register @cordisjs/env");
}

#[tokio::test]
async fn run_debounced_channel_loop_coalesces_batches_and_handles_overflow() {
  let (tx, rx) = mpsc::channel::<u32>(8);
  let overflow = Arc::new(AtomicBool::new(false));
  let batches = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u32>, bool)>::new()));
  let batches_cb = Arc::clone(&batches);
  let count = Arc::new(AtomicUsize::new(0));
  let count_cb = Arc::clone(&count);
  let batch_notify = Arc::new(tokio::sync::Notify::new());
  let batch_notify_cb = Arc::clone(&batch_notify);

  let debouncer = WatchDebouncer::with_limits(Duration::from_millis(25), Duration::from_millis(200), 64);
  let ov = Arc::clone(&overflow);
  let handle = tokio::spawn(async move {
    run_debounced_channel_loop(rx, ov, debouncer, |mut batch: WatchBatch<u32>| {
      let batches_cb = Arc::clone(&batches_cb);
      let count_cb = Arc::clone(&count_cb);
      let batch_notify_cb = Arc::clone(&batch_notify_cb);
      async move {
        batch.items.sort_unstable();
        batches_cb.lock().expect("lock").push((batch.items, batch.overflowed));
        count_cb.fetch_add(1, Ordering::SeqCst);
        batch_notify_cb.notify_one();
        true
      }
    })
    .await;
  });

  tx.send(1).await.unwrap();
  tx.send(2).await.unwrap();
  tx.send(1).await.unwrap();
  tokio::time::timeout(Duration::from_secs(2), batch_notify.notified()).await.expect("first batch timed out");

  overflow.store(true, Ordering::SeqCst);
  tx.send(9).await.unwrap();
  tokio::time::timeout(Duration::from_secs(2), batch_notify.notified()).await.expect("second batch timed out");
  drop(tx);
  handle.await.unwrap();

  let recorded = batches.lock().expect("lock").clone();
  assert_eq!(count.load(Ordering::SeqCst), recorded.len());
  assert_eq!(recorded.len(), 2, "expected 2 batches, got {recorded:?}");
  assert_eq!(recorded[0], (vec![1, 2], false));
  assert_eq!(recorded[1], (vec![9], true));
}

#[tokio::test]
async fn sync_resolver_and_async_include_reach_parity_on_overlays_env_and_overrides() {
  let dir = TempDir::new("parity");
  let base_path = dir.join("cordis.yml");
  let local_path = dir.join("cordis.local.yml");
  let prod_path = dir.join("cordis.production.yml");

  std::fs::write(&base_path, "- id: srv\n  name: test:svc\n  config:\n    host: \"${HOST:-127.0.0.1}\"\n    port: 3000\n    nested:\n      a: 1\n      b: 2\n").unwrap();
  std::fs::write(&local_path, "- id: srv\n  name: test:svc\n  config:\n    nested:\n      b: 20\n").unwrap();
  std::fs::write(&prod_path, "- id: srv\n  name: test:svc\n  config:\n    port: 8080\n").unwrap();

  let mut env_bt = BTreeMap::new();
  env_bt.insert("HOST".to_owned(), "0.0.0.0".to_owned());
  env_bt.insert("APP__SRV__NESTED__A".to_owned(), "99".to_owned());
  let env_hm: HashMap<String, String> = env_bt.iter().map(|(k, v)| (k.clone(), v.clone())).collect();

  let env_opts = EnvLoadOptions { mode: Some("production".to_owned()), ..Default::default() };
  let cli_env = load_cli_env_for_config_with_process_env(&base_path.to_string_lossy(), &env_opts, &env_bt).expect("load env");
  let overrides = vec![("srv.port".to_owned(), "9090".to_owned())];

  let sync_res = resolve_config_sync(&base_path, &cli_env, Some("APP"), &overrides).expect("sync resolve");

  let components = ComponentMap::new();
  components.register("test:svc", Component::new(|_| Ok(EffectOutput::None)));
  let fs = Fs::new();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let ctx = Context::new();
  let inc = Include::start(
    ctx,
    fs,
    IncludeConfig {
      path: format!("file://{}", base_path.display()),
      mode: Some("production".to_owned()),
      env: Some(Arc::new(env_hm)),
      env_prefix: Some("APP".to_owned()),
      cli_overrides: overrides,
      ..Default::default()
    },
    components,
  )
  .await
  .expect("async include start");
  let async_val = ConfigValue::Array(inc.effective_tree());
  inc.dispose().await.unwrap();

  assert_eq!(sync_res.value, async_val);
  assert_eq!(lookup_config_key(&sync_res.value, "srv.host").and_then(ConfigValue::as_str), Some("0.0.0.0"));
  assert_eq!(lookup_config_key(&sync_res.value, "srv.port"), Some(&ConfigValue::Int(9090)));
  assert_eq!(lookup_config_key(&sync_res.value, "srv.nested.a"), Some(&ConfigValue::Int(99)));
  assert_eq!(lookup_config_key(&sync_res.value, "srv.nested.b"), Some(&ConfigValue::Int(20)));
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_cookie_auth_enforces_4096_byte_and_64_pair_dos_bounds() {
  use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, WasmHmr};
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let token = "secret-token-value".to_owned();
  let ctrl = HmrHttpControl::with_token(hmr, token.clone());
  let client = crate::common::HmrTestClient::new(&ctrl);

  // Mint read-only events cookie via GET /hmr/client.js; it must differ from auth_token.
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  // Sending reload auth_token as session cookie must be rejected -> 401 Unauthorized
  let bearer_cookie = format!("{HMR_SESSION_COOKIE_NAME}={token}");
  assert_eq!(client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &bearer_cookie)], &[]).await.status, 401);

  // Valid minted events cookie within bounds -> 200 OK
  let valid_cookie = format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}");
  let resp_ok = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &valid_cookie)], &[]).await;
  assert_eq!(resp_ok.status, 200);

  // Oversized cookie header (> 4096 bytes) -> 401 Unauthorized
  let pad = "a".repeat(4096);
  let big_cookie = format!("pad={pad}; {HMR_SESSION_COOKIE_NAME}={cookie_token}");
  let resp_big = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &big_cookie)], &[]).await;
  assert_eq!(resp_big.status, 401);

  // Too many cookie pairs (> 64 pairs, auth cookie at position 65) -> 401 Unauthorized
  let mut pairs: Vec<String> = (0..64).map(|i| format!("k{i}=v{i}")).collect();
  pairs.push(format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}"));
  let many_cookie = pairs.join("; ");
  let resp_many = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &many_cookie)], &[]).await;
  assert_eq!(resp_many.status, 401);
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_reload_enforces_path_count_and_path_length_caps() {
  use cordis_cli::builder::hmr::{HMR_RELOAD_ROUTE, HmrHttpControl, HmrReloadRequest, MAX_HMR_RELOAD_PATH_LEN, MAX_HMR_RELOAD_PATHS, WasmHmr};
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let token = "reload-cap-test-token".to_owned();
  let auth = format!("Bearer {token}");
  let ctrl = HmrHttpControl::with_token(hmr, token);
  let client = crate::common::HmrTestClient::new(&ctrl);

  let too_many_paths: Vec<String> = (0..=MAX_HMR_RELOAD_PATHS).map(|i| format!("p{i}.wasm")).collect();
  let body_many = postcard::to_allocvec(&HmrReloadRequest { paths: too_many_paths }).expect("encode postcard");
  let resp_many = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &auth), ("content-type", "application/x-postcard")], &body_many).await;
  assert_eq!(resp_many.status, 400, "expected 400 for > MAX_HMR_RELOAD_PATHS, got {}", resp_many.status);

  let long_path = "a".repeat(MAX_HMR_RELOAD_PATH_LEN + 1);
  let body_long = postcard::to_allocvec(&HmrReloadRequest { paths: vec![long_path] }).expect("encode postcard");
  let resp_long = client.send("POST", HMR_RELOAD_ROUTE, &[("host", "127.0.0.1:3000"), ("authorization", &auth), ("content-type", "application/x-postcard")], &body_long).await;
  assert_eq!(resp_long.status, 400, "expected 400 for path > MAX_HMR_RELOAD_PATH_LEN, got {}", resp_long.status);
}

#[cfg(feature = "hmr")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hmr_server_handle_serves_client_js_and_events_over_loopback() {
  use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, WasmHmr};
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let ctrl = HmrHttpControl::with_token(hmr, "loopback-hmr-token".to_owned());
  let handle = HmrServerHandle::start(0, ctrl).await.expect("start HmrServerHandle on ephemeral port");
  let port = handle.addr().port();
  assert_ne!(port, 0);

  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback");
  let req = format!("GET {HMR_CLIENT_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  stream.write_all(req.as_bytes()).await.unwrap();
  let mut resp = String::new();
  stream.read_to_string(&mut resp).await.unwrap();
  assert!(resp.starts_with("HTTP/1.1 200"), "unexpected client.js status: {resp}");
  let cookie_line = resp.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie:")).expect("missing Set-Cookie header");
  let cookie_pair = cookie_line.split_once(':').unwrap().1.trim().split(';').next().unwrap().trim().to_owned();
  assert!(cookie_pair.starts_with(&format!("{HMR_SESSION_COOKIE_NAME}=")), "unexpected cookie: {cookie_pair}");

  let mut sse = TcpStream::connect(("127.0.0.1", port)).await.expect("connect loopback for SSE");
  let sse_req = format!("GET {HMR_EVENTS_ROUTE} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: {cookie_pair}\r\n\r\n");
  sse.write_all(sse_req.as_bytes()).await.unwrap();
  let mut buf = [0u8; 512];
  let n = tokio::time::timeout(Duration::from_secs(2), sse.read(&mut buf)).await.expect("SSE header timeout").expect("SSE read");
  let head = String::from_utf8_lossy(&buf[..n]);
  assert!(head.starts_with("HTTP/1.1 200"), "unexpected SSE status: {head}");
  assert!(head.to_ascii_lowercase().contains("text/event-stream"), "missing SSE content-type: {head}");
  drop(sse);

  handle.shutdown().await;
}

#[cfg(feature = "runtime")]
#[test]
fn resolve_worker_wasm_capabilities_registers_signed_sidecar_under_both_decl_key_and_sidecar_name() {
  use cordis_cli::runtime::decl_support::decl::resolve_worker_wasm_capabilities;
  use cordis_integrity::MlDsa65Keypair;
  use cordis_package_wasm::{WasmPluginManifest, sign_wasm_artifact};

  let kp = MlDsa65Keypair::generate().expect("generate keypair");
  let mut sidecar = WasmPluginManifest::new("sidecar-canonical-name");
  sidecar.allowed_events.insert("safe:event".into());
  sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), b"\0asm\x01\0\0\0", Some(sidecar.name.clone()), Some(&sidecar)).expect("sign sidecar"));

  let policy = resolve_worker_wasm_capabilities(&["cli-injected-svc".to_owned()], &[], &[], &HashMap::new(), &[(Some("decl-alias".to_owned()), sidecar)]).expect("resolve capabilities");
  let ceilings = policy.per_plugin_ceilings().expect("per-plugin ceilings");

  for key in ["decl-alias", "sidecar-canonical-name"] {
    let caps = ceilings.get(key).unwrap_or_else(|| panic!("missing ceiling for `{key}`"));
    assert!(caps.allowed_events().contains("safe:event"), "ceiling for `{key}` must include signed event");
    assert!(!caps.allowed_inject().contains("cli-injected-svc"), "signed sidecar `{key}` must not absorb CLI --wasm-inject");
  }
}

#[cfg(unix)]
#[tokio::test]
async fn run_command_bounded_kills_hung_child_on_timeout_and_caps_output() {
  use cordis_cli::builder::run_command_bounded;

  let mut sleep_cmd = tokio::process::Command::new("sh");
  sleep_cmd.args(["-c", "sleep 30"]);
  let started = std::time::Instant::now();
  let err = run_command_bounded(&mut sleep_cmd, "sh", Duration::from_millis(120), 4096).await.expect_err("expected timeout");
  assert!(started.elapsed() < Duration::from_secs(3), "timeout took too long: {:?}", started.elapsed());
  assert!(err.to_string().contains("timed out"), "unexpected error: {err}");

  let mut loud_cmd = tokio::process::Command::new("sh");
  loud_cmd.args(["-c", "head -c 2048 /dev/zero | tr '\\0' 'x'"]);
  let (status, out, _err) = run_command_bounded(&mut loud_cmd, "sh", Duration::from_secs(5), 256).await.expect("bounded output");
  assert!(status.success());
  assert!(out.len() <= 256, "stdout exceeded cap: {} bytes", out.len());
  assert!(!out.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn supervisor_startup_timeout_kills_stalled_worker_before_start_frame() {
  use std::os::unix::fs::PermissionsExt;

  use cordis_cli::runtime::config::DaemonConfig;
  use cordis_cli::{Supervisor, WorkerConfig, WorkerLaunchSpec};

  let dir = TempDir::new("sup-startup-timeout");
  let script = dir.join("hang-worker.sh");
  std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
  std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

  let spec = WorkerLaunchSpec { program: script, pre_args: Vec::new(), extra_env: Vec::new() };
  let cfg = WorkerConfig { daemon: DaemonConfig { auto_restart: false, exit_timeout_ms: 150, ..DaemonConfig::default() }, ..WorkerConfig::default() };
  let supervisor = Supervisor::new(cfg, spec).with_startup_timeout(Duration::from_millis(150)).with_ipc_write_timeout(Duration::from_millis(200));

  let started = std::time::Instant::now();
  let result = supervisor.run().await.expect("supervisor run");
  assert!(started.elapsed() < Duration::from_secs(4), "supervisor startup timeout did not bound hang: {:?}", started.elapsed());
  assert_ne!(result.exit_code, 0, "stalled worker must not exit 0");
}
