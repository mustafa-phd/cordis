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
#[ntex::test]
async fn hmr_cookie_auth_enforces_4096_byte_and_64_pair_dos_bounds() {
  use cordis_cli::builder::hmr::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, WasmHmr};
  use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
  use ntex::util::Bytes;
  use ntex::web::test::TestRequest;

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let token = "secret-token-value".to_owned();
  let ctrl = HmrHttpControl::with_token(hmr, token.clone());

  // Mint read-only events cookie via GET /hmr/client.js; it must differ from auth_token.
  let req_js = TestRequest::get().uri(HMR_CLIENT_ROUTE).header("host", "127.0.0.1:3000").to_http_request();
  let resp_js = ctrl.handle_ntex_request(&req_js, Bytes::new()).await;
  assert_eq!(resp_js.status().as_u16(), 200);
  let cookie_token = resp_js.headers().get("set-cookie").unwrap().to_str().unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  // Sending reload auth_token as session cookie must be rejected -> 401 Unauthorized
  let req_bearer_cookie = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}={token}")).to_http_request();
  assert_eq!(ctrl.handle_ntex_request(&req_bearer_cookie, Bytes::new()).await.status().as_u16(), 401);

  // Valid minted events cookie within bounds -> 200 OK
  let req_ok = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}")).to_http_request();
  let resp_ok = ctrl.handle_ntex_request(&req_ok, Bytes::new()).await;
  assert_eq!(resp_ok.status().as_u16(), 200);

  // Oversized cookie header (> 4096 bytes) -> 401 Unauthorized
  let pad = "a".repeat(4096);
  let req_big = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", format!("pad={pad}; {HMR_SESSION_COOKIE_NAME}={cookie_token}")).to_http_request();
  let resp_big = ctrl.handle_ntex_request(&req_big, Bytes::new()).await;
  assert_eq!(resp_big.status().as_u16(), 401);

  // Too many cookie pairs (> 64 pairs, auth cookie at position 65) -> 401 Unauthorized
  let mut pairs: Vec<String> = (0..64).map(|i| format!("k{i}=v{i}")).collect();
  pairs.push(format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}"));
  let req_many = TestRequest::get().uri(HMR_EVENTS_ROUTE).header("host", "127.0.0.1:3000").header("cookie", pairs.join("; ")).to_http_request();
  let resp_many = ctrl.handle_ntex_request(&req_many, Bytes::new()).await;
  assert_eq!(resp_many.status().as_u16(), 401);
}
