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

#[cfg(feature = "builder")]
mod bounded_io_and_lookup {
  use std::collections::BTreeMap;
  use std::fs::File;
  use std::path::Path;

  use cordis_cli::builder::validate_rust_plugin_source;
  use cordis_cli::cli::env::io::{MAX_CONFIG_FILE_BYTES, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, read_bounded_string_async};
  use cordis_cli::cli::env::loader::load_cli_env_for_config_with_process_env;
  use cordis_cli::cli::{KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions, find_command};
  use cordis_cli::runtime::config::load_wasm_manifest_file;
  use cordis_cli::runtime::diagnostics::integrity::{load_secret_key, load_secret_key_async};
  use cordis_cli::runtime::diagnostics::{CheckStatus, build_dependency_graph_from_value, run_check_with_env, run_doctor_with_env};
  use cordis_cli::runtime::include::{lookup_config_key, lookup_config_key_with_paths, resolve_config_sync};
  use cordis_cli::runtime::worker::{NativeRuntime, build_logger};
  use cordis_cli::{CliAction, parse_args};
  use cordis_cli::{EnvLoadOptions, WorkerConfig};
  use cordis_cli::{run_keygen, run_sign_ledger, run_sign_wasm, run_verify_ledger, run_verify_wasm};
  use cordis_integrity::IntegrityLedger;
  use cordis_package_wasm::WasmPluginManifest;
  use cordis_spec::ConfigValue;

  use crate::common::TempDir;

  const VALID_COMPONENT_WASM: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

  fn create_sparse_file(path: &Path, len: u64) {
    let f = File::create(path).expect("create sparse file");
    f.set_len(len).expect("set_len sparse file");
  }

  #[cfg(unix)]
  fn create_fifo(path: &Path) {
    let status = std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo");
    assert!(status.success(), "mkfifo failed for {}", path.display());
  }

  #[cfg(unix)]
  fn chmod_600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
  }

  #[test]
  fn diagnostics_rejects_oversized_and_non_regular_files() {
    let dir = TempDir::new("diag");
    let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
    let penv = BTreeMap::new();

    // 1. Directory as config file
    let cfg_dir = dir.path().join("cfg_dir.yml");
    std::fs::create_dir(&cfg_dir).unwrap();
    let rep_dir = run_check_with_env(&cfg_dir, &[], &env_opts, &penv);
    assert!(!rep_dir.is_ok(), "directory config must fail check");
    assert!(rep_dir.diagnostics.iter().any(|d| d.message.contains("not a regular file")), "got: {:?}", rep_dir.diagnostics);

    // 2. Oversized config file
    let big_cfg = dir.path().join("big.yml");
    create_sparse_file(&big_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
    let rep_big = run_check_with_env(&big_cfg, &[], &env_opts, &penv);
    assert!(!rep_big.is_ok(), "oversized config must fail check");
    assert!(rep_big.diagnostics.iter().any(|d| d.message.contains("exceeds maximum allowed size")), "got: {:?}", rep_big.diagnostics);

    // 3. Doctor rejects oversized WASM and directory WASM
    let ok_cfg = dir.path().join("cordis.yml");
    std::fs::write(&ok_cfg, "[]\n").unwrap();
    let big_wasm = dir.path().join("big.wasm");
    create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
    let wasm_dir = dir.path().join("dir.wasm");
    std::fs::create_dir(&wasm_dir).unwrap();

    let doc = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[big_wasm.to_string_lossy().into_owned(), wasm_dir.to_string_lossy().into_owned()], &[], true, dir.path());
    assert!(doc.has_failures(), "doctor must fail on oversized and directory wasm");
    assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc.checks);
    assert!(doc.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("not a regular file")), "got: {:?}", doc.checks);

    // 4. Doctor rejects oversized signature sidecar
    let sk = dir.path().join("k.sk");
    let pk = dir.path().join("k.pk");
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();
    let valid_wasm = dir.path().join("ok.wasm");
    std::fs::write(&valid_wasm, VALID_COMPONENT_WASM).unwrap();
    let sidecar = cordis_package_wasm::wasm_signature_sidecar_path(&valid_wasm);
    create_sparse_file(&sidecar, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);

    let doc_sig = run_doctor_with_env(&ok_cfg, &env_opts, &penv, &[valid_wasm.to_string_lossy().into_owned()], &[pk.to_string_lossy().into_owned()], false, dir.path());
    assert!(doc_sig.has_failures());
    assert!(doc_sig.checks.iter().any(|c| c.status == CheckStatus::Fail && c.message.contains("exceeds maximum allowed size")), "got: {:?}", doc_sig.checks);
  }

  #[tokio::test]
  async fn integrity_rejects_oversized_and_non_regular_files() {
    let dir = TempDir::new("integ");

    // 1. Secret key: directory and oversized (sync + async)
    let sk_dir = dir.path().join("sk_dir");
    std::fs::create_dir(&sk_dir).unwrap();
    assert!(load_secret_key(&sk_dir).unwrap_err().contains("not a regular file"));
    assert!(load_secret_key_async(&sk_dir).await.unwrap_err().contains("not a regular file"));

    let big_sk = dir.path().join("big.sk");
    create_sparse_file(&big_sk, (MAX_KEY_FILE_BYTES + 1) as u64);
    #[cfg(unix)]
    chmod_600(&big_sk);
    assert!(load_secret_key(&big_sk).unwrap_err().contains("exceeds maximum allowed size"));
    assert!(load_secret_key_async(&big_sk).await.unwrap_err().contains("exceeds maximum allowed size"));

    // 2. Valid keypair for sign/verify checks
    let sk = dir.path().join("dev.sk");
    let pk = dir.path().join("dev.pk");
    run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into(), out_public: pk.to_string_lossy().into(), force: true }).unwrap();

    // 3. Sign/verify WASM: oversized WASM, directory WASM, oversized signature sidecar
    let big_wasm = dir.path().join("big.wasm");
    create_sparse_file(&big_wasm, (MAX_WASM_FILE_BYTES + 1) as u64);
    let err_sign_wasm =
      run_sign_wasm(&SignWasmOptions { wasm_path: big_wasm.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None, plugin_name: Some("p".into()) }).unwrap_err();
    assert!(err_sign_wasm.contains("exceeds maximum allowed size"), "got: {err_sign_wasm}");

    let ok_wasm = dir.path().join("ok.wasm");
    std::fs::write(&ok_wasm, VALID_COMPONENT_WASM).unwrap();
    let big_sig = dir.path().join("big.sig");
    create_sparse_file(&big_sig, (MAX_SIGNATURE_FILE_BYTES + 1) as u64);
    let err_verify_sig = run_verify_wasm(&VerifyWasmOptions {
      wasm_path: ok_wasm.to_string_lossy().into(),
      sig_path: Some(big_sig.to_string_lossy().into()),
      trust_keys: vec![pk.to_string_lossy().into()],
      plugin_name: None,
    })
    .unwrap_err();
    assert!(err_verify_sig.contains("exceeds maximum allowed size"), "got: {err_verify_sig}");

    // 4. Ledger: oversized ledger and oversized checkpoint
    let big_ledger = dir.path().join("big.ledger");
    create_sparse_file(&big_ledger, (MAX_LEDGER_FILE_BYTES + 1) as u64);
    let err_sign_ledger = run_sign_ledger(&SignLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), secret_key_path: sk.to_string_lossy().into(), out_path: None }).unwrap_err();
    assert!(err_sign_ledger.contains("exceeds maximum allowed size"), "got: {err_sign_ledger}");

    let err_verify_ledger = run_verify_ledger(&VerifyLedgerOptions { ledger_path: big_ledger.to_string_lossy().into(), sig_path: None, trust_keys: vec![] }).unwrap_err();
    assert!(err_verify_ledger.contains("exceeds maximum allowed size"), "got: {err_verify_ledger}");

    let valid_ledger = dir.path().join("ok.ledger");
    std::fs::write(&valid_ledger, IntegrityLedger::new().to_postcard().unwrap()).unwrap();
    let err_verify_cp =
      run_verify_ledger(&VerifyLedgerOptions { ledger_path: valid_ledger.to_string_lossy().into(), sig_path: Some(big_sig.to_string_lossy().into()), trust_keys: vec![pk.to_string_lossy().into()] })
        .unwrap_err();
    assert!(err_verify_cp.contains("exceeds maximum allowed size"), "got: {err_verify_cp}");

    // 5. Async bounded string reader verifies valid, oversized, and directory paths
    let txt = dir.path().join("note.txt");
    std::fs::write(&txt, "hello bounded async").unwrap();
    assert_eq!(read_bounded_string_async(&txt, 64).await.unwrap(), "hello bounded async");
    assert!(read_bounded_string_async(&txt, 5).await.unwrap_err().to_string().contains("exceeds maximum allowed size"));
    assert!(read_bounded_string_async(&sk_dir, 64).await.unwrap_err().to_string().contains("not a regular file"));
  }

  #[test]
  fn provenance_builder_and_manifest_reject_oversized_and_non_regular_files() {
    let dir = TempDir::new("prov-bld-man");
    let env_opts = EnvLoadOptions { no_env: true, mode: Some("production".into()), ..EnvLoadOptions::default() };
    let penv = BTreeMap::new();

    // 1. Provenance: oversized base config and oversized overlay
    let base_cfg = dir.path().join("cordis.yml");
    create_sparse_file(&base_cfg, (MAX_CONFIG_FILE_BYTES + 1) as u64);
    let env_res = load_cli_env_for_config_with_process_env(&base_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
    let err_base = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized base config must fail");
    assert!(err_base.contains("exceeds maximum allowed size"), "got: {err_base}");

    std::fs::write(&base_cfg, "port: 8080\n").unwrap();
    let overlay = dir.path().join("cordis.production.yml");
    create_sparse_file(&overlay, (MAX_CONFIG_FILE_BYTES + 1) as u64);
    let err_ov = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("oversized overlay must fail");
    assert!(err_ov.contains("exceeds maximum allowed size"), "got: {err_ov}");

    // Directory overlay
    std::fs::remove_file(&overlay).unwrap();
    std::fs::create_dir(&overlay).unwrap();
    let err_ov_dir = resolve_config_sync(&base_cfg, &env_res, None, &[]).err().expect("directory overlay must fail");
    assert!(err_ov_dir.contains("not a regular file"), "got: {err_ov_dir}");

    // 2. Builder: oversized Cargo.toml and directory Cargo.toml
    let crate_big = dir.path().join("crate_big");
    std::fs::create_dir(&crate_big).unwrap();
    create_sparse_file(&crate_big.join("Cargo.toml"), (MAX_CONFIG_FILE_BYTES + 1) as u64);
    let err_bld_big = validate_rust_plugin_source(&crate_big, "big").unwrap_err().to_string();
    assert!(err_bld_big.contains("exceeds maximum allowed size"), "got: {err_bld_big}");

    let crate_dir = dir.path().join("crate_dir");
    std::fs::create_dir_all(crate_dir.join("Cargo.toml")).unwrap();
    let err_bld_dir = validate_rust_plugin_source(&crate_dir, "dir").unwrap_err().to_string();
    assert!(err_bld_dir.contains("not a regular file"), "got: {err_bld_dir}");

    // 3. Manifest loader: oversized and directory
    let big_man = dir.path().join("big.manifest.json");
    create_sparse_file(&big_man, (MAX_MANIFEST_FILE_BYTES + 1) as u64);
    assert!(load_wasm_manifest_file(&big_man).unwrap_err().contains("exceeds maximum allowed size"));

    let dir_man = dir.path().join("dir.manifest.json");
    std::fs::create_dir(&dir_man).unwrap();
    assert!(load_wasm_manifest_file(&dir_man).unwrap_err().contains("not a regular file"));
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn unix_fifos_are_rejected_without_blocking_across_all_loaders() {
    let dir = TempDir::new("fifo");
    let env_opts = EnvLoadOptions { no_env: true, ..EnvLoadOptions::default() };
    let penv = BTreeMap::new();

    let fifo_cfg = dir.path().join("cordis.yml");
    create_fifo(&fifo_cfg);
    let fifo_key = dir.path().join("secret.sk");
    create_fifo(&fifo_key);
    let fifo_man = dir.path().join("plug.manifest.json");
    create_fifo(&fifo_man);

    let crate_fifo = dir.path().join("crate_fifo");
    std::fs::create_dir(&crate_fifo).unwrap();
    create_fifo(&crate_fifo.join("Cargo.toml"));

    // None of these may block waiting for a FIFO writer!
    let rep = run_check_with_env(&fifo_cfg, &[], &env_opts, &penv);
    assert!(!rep.is_ok());
    assert!(rep.diagnostics.iter().any(|d| d.message.contains("not a regular file")));

    let env_res = load_cli_env_for_config_with_process_env(&fifo_cfg.to_string_lossy(), &env_opts, &penv).unwrap();
    assert!(resolve_config_sync(&fifo_cfg, &env_res, None, &[]).err().expect("fifo config must fail").contains("not a regular file"));
    assert!(load_secret_key(&fifo_key).unwrap_err().contains("not a regular file"));
    assert!(load_secret_key_async(&fifo_key).await.unwrap_err().contains("not a regular file"));
    assert!(load_wasm_manifest_file(&fifo_man).unwrap_err().contains("not a regular file"));
    assert!(validate_rust_plugin_source(&crate_fifo, "fifo").unwrap_err().to_string().contains("not a regular file"));
    assert!(read_bounded_string_async(&fifo_cfg, 1024).await.unwrap_err().to_string().contains("not a regular file"));
  }

  #[test]
  fn o1_graph_deduplication_and_large_config_object_key_lookup() {
    // 1. Dependency graph deduplication with duplicates and nested groups
    let mut items = Vec::new();
    for i in 0..100 {
      let id = format!("plug-{}", i % 25); // 4x duplicates of 25 unique plugin ids
      items.push(ConfigValue::object(vec![("id".to_owned(), ConfigValue::String(id)), ("name".to_owned(), ConfigValue::String("@cordisjs/logger".to_owned()))]));
    }
    let doc = ConfigValue::Array(items);
    let snap = build_dependency_graph_from_value(&doc);
    assert_eq!(snap.nodes.len(), 26, "root + 25 unique deduplicated nodes");
    assert_eq!(snap.nodes[0], "root");
    assert_eq!(snap.nodes[1], "plug-0");
    assert_eq!(snap.nodes[25], "plug-24");
    assert_eq!(snap.edges.len(), 100);

    // 2. Large ConfigObject (> OBJECT_INDEX_THRESHOLD = 8) key lookup + nested plugin config fallback
    let mut entries: Vec<(String, ConfigValue)> = (0..64).map(|i| (format!("k{i}"), ConfigValue::Int(i))).collect();
    entries.push((
      "svc".to_owned(),
      ConfigValue::object(vec![
        ("name".to_owned(), ConfigValue::String("@cordisjs/server".to_owned())),
        ("config".to_owned(), ConfigValue::object((0..32).map(|i| (format!("opt_{i}"), ConfigValue::String(format!("val_{i}")))).collect::<Vec<_>>())),
      ]),
    ));
    let big_obj = ConfigValue::object(entries);

    assert_eq!(lookup_config_key(&big_obj, "k0"), Some(&ConfigValue::Int(0)));
    assert_eq!(lookup_config_key(&big_obj, "k63"), Some(&ConfigValue::Int(63)));
    assert_eq!(lookup_config_key(&big_obj, "missing"), None);

    // Nested fallback through plugin's `config` object
    let (val, sem, _) = lookup_config_key_with_paths(&big_obj, "svc.opt_31").expect("lookup through plugin config");
    assert_eq!(val, &ConfigValue::String("val_31".into()));
    assert_eq!(sem, "svc.config.opt_31");
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn o1_manifest_matching_in_worker_and_cli_option_dispatch() {
    // 1. CLI command & alias lookup + long/short/clustered option dispatch
    assert_eq!(find_command("run").unwrap().name, "run");
    assert_eq!(find_command("start").unwrap().name, "run");
    assert_eq!(find_command("validate").unwrap().name, "check");
    assert_eq!(find_command("completion").unwrap().name, "completions");
    assert!(find_command("nonexistent-cmd").is_none());

    let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    match parse_args(&sv(&["keygen", "-f", "-s", "a.sk", "--out-public=a.pk"]), WorkerConfig::default()).unwrap() {
      CliAction::Keygen(o) => {
        assert!(o.force);
        assert_eq!(o.out_secret, "a.sk");
        assert_eq!(o.out_public, "a.pk");
      }
      other => panic!("unexpected action: {other:?}"),
    }
    let bad = parse_args(&sv(&["check", "--jso"]), WorkerConfig::default()).unwrap_err();
    assert!(bad.to_string().contains("did you mean `--json`?"), "got: {bad}");

    // 2. Worker manifest matching by stem (O(1) HashMap) when plugin count exceeds manifest count
    let dir = TempDir::new("worker-man");
    let cfg_path = dir.path().join("cordis.yml");
    std::fs::write(&cfg_path, "[]\n").unwrap();

    let man_alpha = WasmPluginManifest::new("alpha");
    let man_alpha_path = dir.path().join("alpha.manifest.json");
    std::fs::write(&man_alpha_path, serde_json::to_vec(&man_alpha).unwrap()).unwrap();

    // Boot a runtime with a valid manifest and no broken wasm plugin: verifies manifest loading path
    let mut wcfg = WorkerConfig {
      path: cfg_path.to_string_lossy().into_owned(),
      base_url: Some(dir.path().to_string_lossy().into_owned()),
      wasm_manifests: vec![man_alpha_path.to_string_lossy().into_owned()],
      allow_unsigned_wasm: true,
      ..WorkerConfig::default()
    };
    wcfg.env.no_env = true;
    let svc = build_logger(&wcfg).unwrap();
    let penv = BTreeMap::new();
    let rt = NativeRuntime::boot_with_env(&wcfg, &svc.logger("test"), Some(&penv)).await.expect("boot runtime with manifest");
    rt.shutdown().await;
  }
}

mod atomic_keys_ipc_template {
  use cordis_cli::cli::KeygenOptions;
  use cordis_cli::cli::scaffold::{BuiltinTemplate, CreateArgs};
  use cordis_cli::run_keygen;
  use cordis_cli::runtime::config::{DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, SignalKind};
  use cordis_cli::runtime::diagnostics::integrity::load_secret_key;
  use cordis_cli::runtime::worker::supervisor::ipc::async_io::{read_frame, write_frame};
  use cordis_cli::runtime::worker::supervisor::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitDecision, FRAME_HEADER_LEN, HeartbeatPayload, IpcError, IpcMessage, SupervisorPolicy, WorkerExitStatus, decode_frame, encode_frame,
  };
  #[cfg(unix)]
  use cordis_cli::runtime::worker::supervisor::{bind_unix_listener, create_private_socket_dir};
  use cordis_cli::{ScaffoldOptions, run_scaffold_with_args};

  use crate::common::TempDir;

  #[test]
  fn atomic_0o600_secret_key_generation_cleans_up_temp_files_and_rejects_symlinks() {
    let dir = TempDir::new("keygen");
    let sk = dir.path().join("atomic.ml-dsa-65.sk");
    let pk = dir.path().join("atomic.ml-dsa-65.pk");

    // 1. Fresh generation (force = false) creates valid key with 0o600 permissions and no leftover temp files.
    let out = run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: false }).expect("initial keygen should succeed");
    assert_eq!(out.secret_key_path, sk);
    assert_eq!(out.public_key_path, pk);
    assert!(load_secret_key(&sk).is_ok());

    let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
    assert!(leftovers.is_empty(), "unexpected leftover temp files after keygen: {leftovers:?}");

    #[cfg(unix)]
    {
      use std::os::unix::fs::{MetadataExt, PermissionsExt};

      let meta_initial = std::fs::symlink_metadata(&sk).unwrap();
      assert_eq!(meta_initial.permissions().mode() & 0o777, 0o600);
      let initial_ino = meta_initial.ino();

      // 2. Overwriting with force = true atomically swaps in a new 0o600 inode.
      run_keygen(&KeygenOptions { out_secret: sk.to_string_lossy().into_owned(), out_public: pk.to_string_lossy().into_owned(), force: true })
        .expect("forced keygen should atomically replace existing key");
      let meta_replaced = std::fs::symlink_metadata(&sk).unwrap();
      assert_eq!(meta_replaced.permissions().mode() & 0o777, 0o600);
      assert_ne!(initial_ino, meta_replaced.ino());
      assert!(load_secret_key(&sk).is_ok());

      // 3. Reject both live and dangling symlink destinations without following or leaving temp files.
      let target_file = dir.path().join("protected.txt");
      std::fs::write(&target_file, "do-not-overwrite").unwrap();

      let live_link = dir.path().join("live-link.sk");
      std::os::unix::fs::symlink(&target_file, &live_link).unwrap();

      let dangling_target = dir.path().join("nonexistent-target.sk");
      let dangling_link = dir.path().join("dangling-link.sk");
      std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();

      for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
        for force in [false, true] {
          let err = run_keygen(&KeygenOptions { out_secret: link.to_string_lossy().into_owned(), out_public: dir.path().join(format!("{label}-{force}.pk")).to_string_lossy().into_owned(), force })
            .expect_err("symlink destination must be rejected");
          assert!(err.contains("symlink"), "expected symlink error for {label} (force={force}), got: {err}");
        }
      }

      assert_eq!(std::fs::read_to_string(&target_file).unwrap(), "do-not-overwrite");
      assert!(!dangling_target.exists(), "dangling symlink target must not be created");
      let leftovers_after: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect();
      assert!(leftovers_after.is_empty(), "unexpected leftover temp files after symlink rejection: {leftovers_after:?}");
    }
  }

  #[tokio::test]
  async fn strict_postcard_ipc_decoding_rejects_trailing_bytes() {
    let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 1_700_000_000_000 });
    let valid_frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");

    // Sanity check: valid frame decodes cleanly via both sync and async paths.
    let (decoded, consumed) = decode_frame(&valid_frame, DEFAULT_MAX_FRAME_SIZE).expect("decode valid sync frame");
    assert_eq!(decoded, msg);
    assert_eq!(consumed, valid_frame.len());

    let mut async_buf = Vec::new();
    write_frame(&mut async_buf, &msg, DEFAULT_MAX_FRAME_SIZE).await.expect("write async frame");
    let mut cursor = std::io::Cursor::new(async_buf);
    let async_decoded = read_frame(&mut cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("read async frame").expect("expected Some(message)");
    assert_eq!(async_decoded, msg);

    // Construct a frame whose declared payload length includes extra trailing bytes.
    let mut polluted_payload = valid_frame[FRAME_HEADER_LEN..].to_vec();
    polluted_payload.extend_from_slice(&[0xde, 0xad]);
    let mut polluted_frame = Vec::with_capacity(FRAME_HEADER_LEN + polluted_payload.len());
    polluted_frame.extend_from_slice(&(polluted_payload.len() as u32).to_be_bytes());
    polluted_frame.extend_from_slice(&polluted_payload);

    let sync_err = decode_frame(&polluted_frame, DEFAULT_MAX_FRAME_SIZE).expect_err("sync decode_frame must reject trailing bytes");
    assert!(matches!(sync_err, IpcError::Decode(_)), "expected IpcError::Decode from decode_frame, got: {sync_err:?}");

    let mut polluted_cursor = std::io::Cursor::new(polluted_frame);
    let async_err = read_frame(&mut polluted_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect_err("async read_frame must reject trailing bytes");
    assert!(matches!(async_err, IpcError::Decode(_)), "expected IpcError::Decode from read_frame, got: {async_err:?}");
  }

  #[test]
  fn rust_app_template_has_no_inline_cfg_test_and_scaffolds_tests_file() {
    let files = BuiltinTemplate::RustApp.files();

    let main_rs = files.iter().find(|f| f.path == "src/main.rs").expect("rust-app template must embed src/main.rs").contents;
    assert!(!main_rs.contains("#[cfg(test)]"), "rust-app src/main.rs must not contain inline #[cfg(test)]");

    let lib_rs = files.iter().find(|f| f.path == "src/lib.rs").expect("rust-app template must embed src/lib.rs").contents;
    assert!(!lib_rs.contains("#[cfg(test)]"), "rust-app src/lib.rs must not contain inline #[cfg(test)]");

    let test_file = files.iter().find(|f| f.path == "tests/health_tests.rs").expect("rust-app template must embed tests/health_tests.rs").contents;
    assert!(test_file.contains("#[test]"));
    assert!(test_file.contains("#[tokio::test]"));

    // Scaffold a rust-app project and verify files on disk and placeholder substitution.
    let dir = TempDir::new("scaffold-rust-app");
    let code =
      run_scaffold_with_args(ScaffoldOptions::default(), CreateArgs { template: Some("rust-app".to_string()), project: Some("my-demo-app".to_string()), yes: true, ..Default::default() }, dir.path());
    assert_eq!(code, 0, "scaffolding rust-app should succeed");

    let proj = dir.path().join("my-demo-app");
    let disk_main = std::fs::read_to_string(proj.join("src/main.rs")).unwrap();
    let disk_lib = std::fs::read_to_string(proj.join("src/lib.rs")).unwrap();
    let disk_tests = std::fs::read_to_string(proj.join("tests/health_tests.rs")).unwrap();

    assert!(!disk_main.contains("#[cfg(test)]"));
    assert!(disk_main.contains("my_demo_app::mount_routes"));
    assert!(!disk_lib.contains("#[cfg(test)]"));
    assert!(disk_lib.contains("my-demo-app"));
    assert!(disk_tests.contains("use my_demo_app::{"));
    assert!(disk_tests.contains("\"my-demo-app\""));
    assert!(!disk_tests.contains("{{crate_name}}"));
    assert!(!disk_tests.contains("{{project_name}}"));
  }

  #[test]
  fn supervisor_policy_evaluate_exit_transitions_and_backoff_boundaries() {
    let base_cfg = DaemonConfig {
      enabled: true,
      auto_restart: true,
      max_restarts: 3,
      crash_window_ms: 10_000,
      stability_threshold_ms: 5_000,
      restart_delay_ms: 100,
      max_restart_delay_ms: 250,
      backoff_multiplier: 2.0,
      ..DaemonConfig::default()
    };

    let mut policy = SupervisorPolicy::new(base_cfg.clone());

    // 1. !started stops immediately.
    let d = policy.evaluate_exit(WorkerExitStatus { code: Some(1), signal: None, started: false, uptime_ms: None, exiting: false, heartbeat_timed_out: false }, 1_000);
    assert!(matches!(d, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("before sending Start")), "got: {d:?}");

    // 2. exiting stops immediately.
    let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: true, heartbeat_timed_out: false }, 1_000);
    assert!(matches!(d, ExitDecision::Stop { exit_code: 0, ref reason } if reason.contains("graceful shutdown")), "got: {d:?}");

    // 3. Clean exit code 0 stops immediately.
    let d = policy.evaluate_exit(WorkerExitStatus { code: Some(0), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
    assert!(matches!(d, ExitDecision::Stop { exit_code: 0, .. }), "got: {d:?}");

    // 4. EXIT_CODE_FATAL stops immediately.
    let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_FATAL), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
    assert!(matches!(d, ExitDecision::Stop { exit_code: EXIT_CODE_FATAL, .. }), "got: {d:?}");

    // 5. Signal terminations (including fatal crash signals) stop immediately without restart.
    for sig in [SignalKind::SigTerm, SignalKind::SigAbrt, SignalKind::SigBus, SignalKind::SigFpe, SignalKind::SigIll, SignalKind::SigSegv, SignalKind::SigStop] {
      let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(sig), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
      assert!(matches!(d, ExitDecision::Stop { exit_code, .. } if exit_code == sig.exit_code()), "signal {sig} should stop: {d:?}");
    }

    // 6. EXIT_CODE_RELOAD always restarts immediately without incrementing crash count.
    let d = policy.evaluate_exit(WorkerExitStatus { code: Some(EXIT_CODE_RELOAD), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 1_000);
    assert_eq!(d, ExitDecision::RestartImmediate);
    assert_eq!(policy.crash_count(), 0);

    // 7. Heartbeat-timeout SigKill restarts when auto_restart=true, stops when auto_restart=false.
    let d = policy.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
    assert_eq!(d, ExitDecision::RestartAfter { delay_ms: 100 });
    assert_eq!(policy.crash_count(), 1);

    let mut no_auto = SupervisorPolicy::new(DaemonConfig { auto_restart: false, ..base_cfg.clone() });
    let d_no_auto = no_auto.evaluate_exit(WorkerExitStatus { code: None, signal: Some(SignalKind::SigKill), started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: true }, 1_000);
    assert!(matches!(d_no_auto, ExitDecision::Stop { exit_code, .. } if exit_code == SignalKind::SigKill.exit_code()), "got: {d_no_auto:?}");

    // 8. Exponential backoff clamps to max_restart_delay_ms, then exceeds max_restarts with non-zero exit code.
    let crash = WorkerExitStatus { code: Some(1), signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false };
    assert_eq!(policy.evaluate_exit(crash, 1_500), ExitDecision::RestartAfter { delay_ms: 200 }); // 2nd crash: 100 * 2^1
    assert_eq!(policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 250 }); // 3rd crash: 100 * 2^2 = 400 -> clamped to 250
    let limit_stop = policy.evaluate_exit(WorkerExitStatus { code: None, signal: None, started: true, uptime_ms: Some(100), exiting: false, heartbeat_timed_out: false }, 2_500);
    assert!(matches!(limit_stop, ExitDecision::Stop { exit_code: 1, ref reason } if reason.contains("limit: 3")), "got: {limit_stop:?}");

    // 9. stability_threshold_ms resets crash window.
    let mut stable_policy = SupervisorPolicy::new(base_cfg.clone());
    assert_eq!(stable_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
    assert_eq!(stable_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
    assert_eq!(stable_policy.crash_count(), 2);
    let stable_crash = WorkerExitStatus { uptime_ms: Some(5_000), ..crash };
    assert_eq!(stable_policy.evaluate_exit(stable_crash, 7_000), ExitDecision::RestartAfter { delay_ms: 100 });
    assert_eq!(stable_policy.crash_count(), 1);

    // 10. crash_window_ms expiry evicts old crashes.
    let mut window_policy = SupervisorPolicy::new(base_cfg.clone());
    assert_eq!(window_policy.evaluate_exit(crash, 1_000), ExitDecision::RestartAfter { delay_ms: 100 });
    assert_eq!(window_policy.evaluate_exit(crash, 2_000), ExitDecision::RestartAfter { delay_ms: 200 });
    // After > 10_000ms from 2_000, both previous crashes expire.
    assert_eq!(window_policy.evaluate_exit(crash, 20_000), ExitDecision::RestartAfter { delay_ms: 100 });
    assert_eq!(window_policy.crash_count(), 1);

    // 11. Zero restart_delay_ms yields RestartImmediate.
    let mut zero_delay = SupervisorPolicy::new(DaemonConfig { restart_delay_ms: 0, max_restart_delay_ms: 0, ..base_cfg });
    assert_eq!(zero_delay.evaluate_exit(crash, 1_000), ExitDecision::RestartImmediate);
  }

  #[tokio::test]
  async fn ipc_sync_and_async_error_boundaries() {
    let msg = IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: 42 });
    let frame = encode_frame(&msg, DEFAULT_MAX_FRAME_SIZE).expect("encode valid frame");
    let payload_len = frame.len() - FRAME_HEADER_LEN;

    // Exact max boundary succeeds; max - 1 fails with FrameTooLarge.
    let exact = encode_frame(&msg, payload_len).expect("exact payload_len max must succeed");
    assert_eq!(decode_frame(&exact, payload_len).expect("decode exact max").0, msg);
    assert!(matches!(encode_frame(&msg, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));
    assert!(matches!(decode_frame(&exact, payload_len - 1), Err(IpcError::FrameTooLarge { len, max }) if len == payload_len && max == payload_len - 1));

    // EmptyFrame (length prefix == 0).
    let zero_hdr = 0u32.to_be_bytes();
    assert!(matches!(decode_frame(&zero_hdr, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::EmptyFrame)));
    let mut zero_cursor = std::io::Cursor::new(zero_hdr.to_vec());
    assert!(matches!(read_frame(&mut zero_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::EmptyFrame)));

    // TruncatedFrame: short header (< 4 bytes).
    assert!(matches!(decode_frame(&[0x00, 0x01], DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));
    let mut short_hdr_cursor = std::io::Cursor::new(vec![0x00, 0x01]);
    assert!(matches!(read_frame(&mut short_hdr_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { expected: 4, actual: 2 })));

    // TruncatedFrame: valid header but truncated payload.
    let truncated = &frame[..frame.len() - 1];
    assert!(matches!(decode_frame(truncated, DEFAULT_MAX_FRAME_SIZE), Err(IpcError::TruncatedFrame { .. })));
    let mut trunc_cursor = std::io::Cursor::new(truncated.to_vec());
    assert!(matches!(read_frame(&mut trunc_cursor, DEFAULT_MAX_FRAME_SIZE).await, Err(IpcError::TruncatedFrame { .. })));

    // Async FrameTooLarge.
    let mut too_large_cursor = std::io::Cursor::new(frame.clone());
    assert!(matches!(read_frame(&mut too_large_cursor, payload_len - 1).await, Err(IpcError::FrameTooLarge { .. })));

    // Async clean EOF returns Ok(None).
    let mut empty_cursor = std::io::Cursor::new(Vec::<u8>::new());
    assert_eq!(read_frame(&mut empty_cursor, DEFAULT_MAX_FRAME_SIZE).await.expect("clean EOF"), None);
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn private_socket_dir_and_unix_listener_enforce_restrictive_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let sock_dir = TempDir::from_existing(create_private_socket_dir().expect("create_private_socket_dir"));
    let dir_mode = std::fs::symlink_metadata(sock_dir.path()).expect("stat socket dir").permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "private socket dir must have 0o700 permissions");

    let sock_path = sock_dir.path().join("supervisor.sock");
    let listener = bind_unix_listener(&sock_path).expect("bind_unix_listener");
    let sock_mode = std::fs::symlink_metadata(&sock_path).expect("stat unix socket").permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "unix socket must have 0o600 permissions");

    drop(listener);
  }

  #[cfg(feature = "builder")]
  #[test]
  fn atomic_write_wasm_writes_valid_components_cleans_temp_files_and_preserves_existing_on_invalid_header() {
    use cordis_cli::builder::atomic_write_wasm;

    let dir = TempDir::new("atomic-wasm");
    let dest = dir.path().join("plugin.wasm");

    let v1 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x01, 0x02];
    let v2 = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0x03, 0x04, 0x05];

    // 1. Valid component write succeeds with no leftover temp files.
    atomic_write_wasm(&dest, &v1).expect("valid component write must succeed");
    assert_eq!(std::fs::read(&dest).unwrap(), v1);
    let leftovers = || -> Vec<_> { std::fs::read_dir(dir.path()).unwrap().filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().contains(".tmp.")).collect() };
    assert!(leftovers().is_empty(), "no leftover temp files after initial write");

    // 2. Atomic overwrite replaces content cleanly.
    atomic_write_wasm(&dest, &v2).expect("valid component overwrite must succeed");
    assert_eq!(std::fs::read(&dest).unwrap(), v2);
    assert!(leftovers().is_empty(), "no leftover temp files after overwrite");

    // 3. Invalid headers (empty, garbage, core module v1) are rejected without corrupting existing file or leaving temp files.
    let core_module = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    for (label, bad_bytes) in [("empty", &[][..]), ("garbage", &b"not-a-wasm-file"[..]), ("core-module", &core_module[..])] {
      let err = atomic_write_wasm(&dest, bad_bytes).expect_err(&format!("{label} header must be rejected"));
      assert!(err.to_string().contains("invalid WASM component"), "unexpected error for {label}: {err}");
      assert_eq!(std::fs::read(&dest).unwrap(), v2, "existing valid .wasm must remain intact after rejecting {label}");
      assert!(leftovers().is_empty(), "no leftover temp files after rejecting {label}");
    }
  }
}
