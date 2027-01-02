#[cfg(feature = "template")]
use crate::common::wasm_helpers::build_render_template_wasm;
#[cfg(feature = "server")]
use crate::common::wasm_helpers::build_wasi_http_responder_wasm;
use crate::common::wasm_helpers::{HostImports, build_guest_component_wasm, build_minimal_plugin_wasm as minimal_component_wasm, build_static_plugin_wasm, escape_wat_bytes as wat_bytes};
use crate::common::{
  TestProject, assert_err_contains, boot_runtime, boot_runtime_with_env, cfg_val, no_env_opts, pcaller, rpc_empty_ok, rpc_err, rpc_ok, rpc_unit, sign_manifest_in_place, sset,
  try_boot_runtime_with_trust_keys,
};
#[cfg(feature = "http")]
use crate::common::{spawn_static_http, spawn_test_http_server};
#[cfg(all(feature = "hmr", feature = "template"))]
use cordis_cli::HmrConfig;
#[cfg(feature = "hmr")]
use cordis_cli::ReloadEvent;
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::SsrBridge;
#[cfg(any(all(feature = "http", feature = "server"), all(feature = "ssr", feature = "server", feature = "timer")))]
use cordis_cli::wasm_bridges::WasmHttpBridge;
#[cfg(any(all(feature = "ssr", feature = "server", feature = "timer"), all(feature = "ssr", feature = "template")))]
use cordis_cli::wasm_bridges::ssr_rpc_service;
#[cfg(feature = "timer")]
use cordis_cli::wasm_bridges::timer_rpc_service;
use cordis_cli::wasm_bridges::{KvStore, VariablesStore, WasmFsScope, env_rpc_service_with_keys, fs_rpc_service, fs_rpc_service_with_max_dir_entries, kv_rpc_service};
#[cfg(feature = "server")]
use cordis_cli::wasm_bridges::{ServerRouteRegistry, server_rpc_service};
#[cfg(feature = "http")]
use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit};
use cordis_cli::{
  ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, NativeRuntime, WasmSpawnerState, WorkerConfig, build_logger, config_value_to_wire, decl_wasm_manifest_schema, dump_yaml,
  load_confined_sidecar_manifest, normalize_config_keys, parse_decl_wasi_http_routes, parse_decl_wasm_manifest, parse_fs_intercept, validate_decl_wasm_config,
};
#[cfg(feature = "hmr")]
use cordis_cli::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, WasmHmr};
#[cfg(feature = "template")]
use cordis_cli::{parse_template_config_value, parse_template_intercept};
#[cfg(feature = "timer")]
use cordis_core::EventOptions;
#[cfg(feature = "http")]
use cordis_core::FiberOptions;
#[cfg(any(feature = "ssr", feature = "template"))]
use cordis_core::Inject;
#[cfg(any(feature = "http", feature = "template"))]
use cordis_core::{Component, EffectOutput};
use cordis_core::{Context, FiberSnapshot};
use cordis_fs::{Fs, FsProvider, LocalFs, MemoryFs};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig, RequestConfig};
use cordis_integrity::MlDsa65Keypair;
#[cfg(any(all(feature = "http", feature = "server"), all(feature = "server", feature = "hmr"), all(feature = "ssr", feature = "server", feature = "timer")))]
use cordis_package_sdk::SERVICE_SERVER;
#[cfg(feature = "ssr")]
use cordis_package_sdk::SERVICE_SSR;
#[cfg(all(feature = "ssr", feature = "server", feature = "timer"))]
use cordis_package_sdk::SERVICE_TIMER;
use cordis_package_sdk::fs::{
  MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRequest as FsReadFileRequest, ReadFileResponse as FsReadFileResponse,
  RenameRequest as FsRenameRequest, StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest,
};
use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
#[cfg(feature = "http")]
use cordis_package_sdk::services::http::{
  HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
  HttpStreamReadOutcome, HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
};
use cordis_package_sdk::services::kv::{
  KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
};
#[cfg(any(all(feature = "http", feature = "server"), all(feature = "server", feature = "hmr"), all(feature = "ssr", feature = "server", feature = "timer")))]
use cordis_package_sdk::services::server::{HttpResponseEnvelope, HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, UnregisterRouteResponse};
#[cfg(feature = "server")]
use cordis_package_sdk::services::server::{RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
  RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, SlotProviderSource, UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterSlotProviderRequest,
  UnregisterSlotProviderResponse,
};
#[cfg(all(feature = "ssr", feature = "template"))]
use cordis_package_sdk::services::ssr::{RenderTemplateRequest, RenderTemplateResponse};
#[cfg(feature = "timer")]
use cordis_package_sdk::services::timer::{
  CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse,
  ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
};
use cordis_package_sdk::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
use cordis_package_sdk::{SERVICE_ENV, SERVICE_VARIABLES};
#[cfg(feature = "http")]
use cordis_package_wasm::OutboundHostMatcher;
#[cfg(feature = "timer")]
use cordis_package_wasm::WasmEvent;
#[cfg(any(feature = "ssr", feature = "template"))]
use cordis_package_wasm::WasmPluginHandleSlot;
#[cfg(feature = "http")]
use cordis_package_wasm::wire::services::SERVICE_HTTP;
use cordis_package_wasm::{
  WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmResourceProfile, WasmRpcCallerContext,
  WasmRpcService, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, decode_postcard, encode_postcard, sign_wasm_artifact,
};
use cordis_spec::SchemaKind;
#[cfg(feature = "template")]
use cordis_template::{SourceSpan, TemplateConfig, TemplateError, TemplateInterceptMeta, TemplateService, TemplateValue, VmErrorKind};
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(any(feature = "http", feature = "timer", feature = "template"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(feature = "http")]
use std::time::Instant;
#[cfg(feature = "http")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "http")]
use tokio::net::TcpListener;
#[cfg(any(all(feature = "http", feature = "server"), feature = "timer"))]
use tokio::sync::Notify;
use url::Url;
#[cfg(feature = "http")]
fn plugin_caller(owner_id: u64, addr: std::net::SocketAddr, limits: &WasmResourceLimits) -> WasmRpcCallerContext {
  pcaller(owner_id, limits).with_allowed_outbound_hosts(Arc::new(OutboundHostMatcher::compile([format!("http://{addr}").as_str()]).unwrap()))
}
#[cfg(feature = "http")]
async fn spawn_stall_http(prefix: &'static [u8]) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
  spawn_test_http_server(move |mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    if !prefix.is_empty() {
      let _ = sock.write_all(prefix).await;
    }
    std::future::pending::<()>().await;
  })
  .await
}
#[cfg(feature = "http")]
fn loopback_http_rpc(ctx: &Context, max_timeout_ms: u64) -> WasmRpcService {
  let http = Arc::new(Http::register(ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(max_timeout_ms);
  http_client_rpc_service_with_policy(http, policy)
}
fn mem_fs_rpc(base: &str) -> (WasmRpcService, cordis_fs::MountGuard) {
  let url = Url::parse(base).unwrap();
  let fs = Fs::with_base_url(url.clone()).unwrap();
  let guard = fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  (fs_rpc_service(WasmFsScope::new(fs, url).unwrap()), guard)
}
struct CaptureExporter(Arc<Mutex<Vec<String>>>);
impl cordis_logger::Exporter for CaptureExporter {
  fn export(&self, message: &cordis_logger::Message) -> Result<(), String> {
    self.0.lock().unwrap().push(message.args.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));
    Ok(())
  }
}
#[cfg(all(feature = "ssr", feature = "template"))]
fn make_template_probe(recorded: Arc<Mutex<Vec<Result<String, String>>>>) -> WasmRpcService {
  WasmRpcService::new("probe", move |method, payload| {
    let (rec_c, method) = (Arc::clone(&recorded), method.to_owned());
    Box::pin(async move {
      let mut g = rec_c.lock().unwrap();
      if method == "ok" {
        g.push(Ok(decode_postcard::<RenderTemplateResponse>(&payload).unwrap().html));
      } else {
        g.push(Err(String::from_utf8(payload).unwrap()));
      }
      Ok(Vec::new())
    })
  })
}
#[cfg(all(feature = "ssr", feature = "template"))]
async fn assert_bad_decl_fails_closed(dir: &TestProject, cases: &[(&str, &str, &str)]) {
  let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
  for &(case, bad_yml, expected_substr) in cases {
    ran.store(false, Ordering::SeqCst);
    let ran_c = Arc::clone(&ran);
    let comps = ComponentMap::new();
    comps.register(
      "probe-comp",
      Component::new(move |_| {
        ran_c.store(true, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yml_name = format!("{case}.yml");
    dir.write_file(&yml_name, bad_yml);
    let (fs, _mount) = dir.local_fs();
    let ctx = Context::new();
    let err_msg = match Include::start(ctx.clone(), fs, IncludeConfig { path: yml_name, ..Default::default() }, comps).await {
      Ok(inc) => {
        let res = inc.settle().await;
        let _ = inc.dispose().await;
        res.expect_err(&format!("{case}: invalid declarative metadata must fail closed")).to_string()
      }
      Err(err) => err.to_string(),
    };
    assert!(err_msg.contains(expected_substr), "{case}: expected error containing {expected_substr:?}, got: {err_msg:?}");
    assert!(!ran.load(Ordering::SeqCst), "{case}: component must never execute when metadata is invalid");
    ctx.fiber().dispose().await.unwrap();
  }
}
#[test]
fn decl_wasm_manifest_schema_is_object() {
  assert!(matches!(decl_wasm_manifest_schema().kind(), SchemaKind::Object { .. }));
}
#[test]
fn parses_manifest_and_validates_config_schema() {
  let decl =
    cfg_val!({ "id": "w1", "name": "./p.wasm", "inject": ["logger"], "events": "app/ping", "config_schema": { "strict": true, "fields": { "token": { "type": "string", "required": true } } } });
  let manifest = parse_decl_wasm_manifest(&decl).expect("valid manifest");
  assert!(manifest.inject.contains("logger") && manifest.allowed_events.contains("app/ping"));
  let schema = manifest.config_schema.as_ref().expect("schema");
  let ok_cfg = cfg_val!({ "token": "abc" });
  validate_decl_wasm_config("./p.wasm", Some(&ok_cfg), schema).expect("valid config");
  assert!(matches!(config_value_to_wire(&ok_cfg).expect("lower"), cordis_package_wasm::WireConfigValue::Object(map) if map.len() == 1));
  for (bad, expected) in [(cfg_val!({ "token": 123 }), "token"), (cfg_val!("not-an-object"), "object"), (cfg_val!([1]), "object")] {
    let err = validate_decl_wasm_config("./p.wasm", Some(&bad), schema).unwrap_err().to_string();
    assert!(err.contains(expected), "expected error containing {expected:?} for {bad:?}, got: {err}");
  }
}
#[tokio::test]
async fn loads_executes_and_unloads_real_wasm_plugin_with_ledger() {
  let ws = TestProject::new("exec").with_wasm("plugin.wasm", &minimal_component_wasm()).with_config("- id: w1\n  name: ./plugin.wasm\n  config:\n    greeting: hi\n");
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.unwrap();
  inc.settle().await.unwrap();
  let table = inc.wasm_plugins();
  assert_eq!(table.all().len(), 1);
  assert!(table.get(&ws.path().join("plugin.wasm")).is_some());
  table.verify_ledger().unwrap();
  inc.dispose().await.unwrap();
  assert!(table.all().is_empty());
  table.verify_ledger().unwrap();
}
#[tokio::test]
async fn rejects_wasm_path_traversal_absolute_file_url_and_symlink_escape() {
  let ws = TestProject::new("confine");
  let outside = TestProject::new("outside").with_wasm("escape.wasm", &minimal_component_wasm());
  let outside_wasm = outside.path().join("escape.wasm");
  for bad_spec in ["../outside/escape.wasm", outside_wasm.to_string_lossy().as_ref(), &format!("file://{}", outside_wasm.display())] {
    ws.write_config(format!("- id: bad\n  name: {bad_spec:?}\n"));
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject escaped wasm path");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "for {bad_spec}, got: {err:?}");
  }
  #[cfg(unix)]
  {
    symlink(&outside_wasm, ws.path().join("link.wasm")).unwrap();
    ws.write_config("- id: bad-sym\n  name: ./link.wasm\n");
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject symlink escape");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "got: {err:?}");
  }
}
#[tokio::test]
async fn rejects_inline_override_of_signed_sidecar_manifest() {
  let wasm_bytes = minimal_component_wasm();
  let ws = TestProject::new("signed-sidecar").with_wasm("signed.wasm", &wasm_bytes).with_config("- id: s1\n  name: ./signed.wasm\n  events:\n    - evil/event\n");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sidecar = WasmPluginManifest::new("signed-plugin");
  sidecar.allowed_events.insert("safe/event".into());
  sign_manifest_in_place(&kp, &mut sidecar, &wasm_bytes);
  ws.write_file("signed.wasm.postcard", postcard::to_allocvec(&sidecar).unwrap());
  let (fs, _mount) = ws.local_fs();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
}
#[test]
fn parses_shorthand_config_schema_numeric_types_and_defaults() {
  let decl = cfg_val!({
    "id": "schema-plugin", "name": "./schema.wasm",
    "config_schema": {
      "label": "str", "count": "i64", "ratio": "f64", "amount": "number", "score": "num", "enabled": "boolean", "tags": "list", "meta": "map",
      "retries": { "type": "integer", "required": true, "secret": true, "default": 3 },
      "prefix": { "type": "string", "default": "ok" },
      "nested": { "type": "object", "default": { "items": [1, true, 2.5] } },
    },
  });
  let schema = parse_decl_wasm_manifest(&decl).unwrap().config_schema.unwrap();
  assert!(!schema.strict);
  for (k, t) in [
    ("label", WasmConfigFieldType::String),
    ("count", WasmConfigFieldType::Int),
    ("ratio", WasmConfigFieldType::Float),
    ("amount", WasmConfigFieldType::Number),
    ("score", WasmConfigFieldType::Number),
    ("enabled", WasmConfigFieldType::Bool),
    ("tags", WasmConfigFieldType::Array),
    ("meta", WasmConfigFieldType::Object),
  ] {
    assert_eq!(schema.fields[k].field_type, t);
  }
  let retries = &schema.fields["retries"];
  assert_eq!((retries.field_type, retries.required, retries.secret, retries.default.clone()), (WasmConfigFieldType::Int, true, true, Some(cfg_val!(3))));
  assert_eq!(schema.fields["prefix"].default, Some(cfg_val!("ok")));
  assert!(matches!(schema.fields["nested"].default, Some(ConfigValue::Object(_))));
  validate_decl_wasm_config("./schema.wasm", Some(&cfg_val!({ "count": 10, "ratio": 1.5, "amount": 42, "score": 9.25 })), &schema).unwrap();
  let count_err = validate_decl_wasm_config("./schema.wasm", Some(&cfg_val!({ "count": 1.5 })), &schema).unwrap_err().to_string();
  assert!(count_err.contains("count"), "expected count type error, got: {count_err}");
}
#[test]
fn parses_camel_case_aliases_inject_map_hex_signature_and_null_stripping() {
  let blake3_upper = "A".repeat(64);
  let decl = cfg_val!({
    "id": "alias-plugin", "name": "./alias.wasm",
    "inject": { " logger ": true, "disabled": false, "ignored": null, "fs": { "required": true } },
    "allowed_events": [" app/a ", "   "], "allowedOutboundHosts": "api.example.com", "allowedEnv": ["APP_ENV"], "allowedKvStores": "cache", "allowedVariables": "SITE_URL",
    "fsRoot": "plugins/alias", "profile": "standard", "limits": { "max_memory_bytes": 1_048_576, "max_instances": null },
    "wasi": { "stdio_mode": "bounded_logger", "allow_stdout": null, "allow_stderr": true, "env": { "FOO": "bar" }, "args": ["--flag"] },
    "configSchema": { "strict": true, "fields": { "mode": "string" } }, "expected_blake3": format!("  {blake3_upper}  "),
  });
  let m = parse_decl_wasm_manifest(&decl).unwrap();
  assert!(m.inject.contains("logger") && m.inject.contains("fs") && !m.inject.contains("disabled") && !m.inject.contains("ignored"));
  assert!(m.allowed_events.contains("app/a") && m.allowed_events.len() == 1);
  assert!(m.allowed_outbound_hosts.contains("api.example.com") && m.allowed_env.contains("APP_ENV") && m.allowed_kv_stores.contains("cache") && m.allowed_variables.contains("SITE_URL"));
  assert_eq!((m.fs_root.as_deref(), m.profile), (Some("plugins/alias"), Some(WasmResourceProfile::Standard)));
  assert_eq!((m.limits.as_ref().and_then(|l| l.max_memory_bytes), m.limits.as_ref().and_then(|l| l.max_instances)), (Some(1_048_576), None));
  let wasi = m.wasi.as_ref().unwrap();
  assert_eq!((wasi.stdio_mode, wasi.allow_stdout, wasi.allow_stderr, wasi.env.get("FOO").map(String::as_str)), (WasmWasiStdioMode::BoundedLogger, false, true, Some("bar")));
  assert_eq!(wasi.args, vec!["--flag".to_owned()]);
  let schema = m.config_schema.as_ref().unwrap();
  assert!(schema.strict && schema.fields["mode"].field_type == WasmConfigFieldType::String);
  assert_eq!(m.expected_blake3.as_deref(), Some(blake3_upper.to_ascii_lowercase().as_str()));
}
#[test]
fn rejects_unknown_limits_and_wasi_fields_and_invalid_hex_signature() {
  for bad in [
    cfg_val!({ "name": "./bad.wasm", "limits": { "bogus_limit": 10 } }),
    cfg_val!({ "name": "./bad.wasm", "wasi": { "bogus_wasi": true } }),
    cfg_val!({ "name": "./bad.wasm", "signature": { "algorithm": "ed25519", "publicKey": "zzzz", "signature": "deadbeef" } }),
  ] {
    assert!(parse_decl_wasm_manifest(&bad).unwrap_err().to_string().contains("invalid wasm manifest"));
  }
  let bad_type_err = parse_decl_wasm_manifest(&cfg_val!({ "name": "./bad.wasm", "config_schema": { "x": "not_a_type" } })).unwrap_err().to_string();
  assert!(bad_type_err.contains("not_a_type") || bad_type_err.contains("invalid wasm manifest"), "unexpected schema type error: {bad_type_err}");
}
#[tokio::test]
async fn signed_sidecar_postcard_round_trip_and_fill_vs_override_semantics() {
  let wasm_bytes = minimal_component_wasm();
  let ws = TestProject::new("signed-fill").with_wasm("signed.wasm", &wasm_bytes);
  let mut schema = WasmConfigSchema::new().with_strict(true);
  schema.fields.insert("retries".into(), WasmConfigFieldSchema::required(WasmConfigFieldType::Int).with_secret(true).with_default(cfg_val!(5)));
  schema.fields.insert("weight".into(), WasmConfigFieldSchema::optional(WasmConfigFieldType::Number));
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sidecar = WasmPluginManifest::new("signed-plugin")
    .with_limits(WasmManifestLimits { max_memory_bytes: Some(2 * 1024 * 1024), ..Default::default() })
    .with_wasi(WasmWasiPolicy::bounded_logger().with_env("MODE", "prod").with_arg("--strict"))
    .with_config_schema(schema);
  sidecar.allowed_events.insert("safe/event".into());
  sidecar.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(sidecar.name.clone()), Some(&sidecar)).unwrap());
  let bytes = postcard::to_allocvec(&sidecar).unwrap();
  assert_eq!(postcard::from_bytes::<WasmPluginManifest>(&bytes).unwrap(), sidecar);
  ws.write_file("signed.wasm.postcard", &bytes);
  ws.write_config("- id: s1\n  name: ./signed.wasm\n  limits:\n    max_memory_bytes: 4194304\n");
  let (fs, _mount) = ws.local_fs();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
  let digest = cordis_integrity::blake3_hash(&wasm_bytes).to_hex();
  ws.write_config(format!("- id: s1\n  name: ./signed.wasm\n  blake3: {digest}\n"));
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.unwrap();
  inc.settle().await.unwrap();
  inc.dispose().await.unwrap();
}
#[cfg(feature = "json")]
#[tokio::test]
async fn declarative_manifest_preserves_allowed_provides_and_max_provided_services_and_rejects_signed_conflicts() {
  let SchemaKind::Object { fields, .. } = decl_wasm_manifest_schema().kind() else { panic!("expected object schema") };
  for k in ["allowed_provides", "allowedProvides", "max_provided_services", "maxProvidedServices"] {
    assert!(fields.contains_key(k));
  }
  let SchemaKind::Optional { inner } = fields["limits"].schema.kind() else { panic!("expected optional limits schema") };
  let SchemaKind::Object { fields: lim_fields, .. } = inner.kind() else { panic!("expected limits object schema") };
  assert!(lim_fields.contains_key("max_provided_services") && lim_fields.contains_key("maxProvidedServices"));
  let m_snake =
    parse_decl_wasm_manifest(&cfg_val!({ "id": "prov-snake", "name": "./prov.wasm", "allowed_provides": ["custom:cache", "custom:metrics"], "limits": { "max_provided_services": 4 } })).unwrap();
  assert!(m_snake.allowed_provides.contains("custom:cache") && m_snake.allowed_provides.contains("custom:metrics") && m_snake.limits.as_ref().and_then(|l| l.max_provided_services) == Some(4));
  let m_camel = parse_decl_wasm_manifest(&cfg_val!({ "id": "prov-camel", "name": "./prov.wasm", "allowedProvides": "custom:auth", "limits": { "maxProvidedServices": 2 } })).unwrap();
  assert!(m_camel.allowed_provides.contains("custom:auth") && m_camel.limits.as_ref().and_then(|l| l.max_provided_services) == Some(2));
  assert_eq!(parse_decl_wasm_manifest(&cfg_val!({ "id": "prov-top", "name": "./prov.wasm", "maxProvidedServices": 3 })).unwrap().limits.as_ref().and_then(|l| l.max_provided_services), Some(3));
  let wasm_bytes = minimal_component_wasm();
  let ws = TestProject::new("signed-provides").with_wasm("signed.wasm", &wasm_bytes);
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sidecar = WasmPluginManifest::new("signed-prov").with_limits(WasmManifestLimits { max_provided_services: Some(2), ..Default::default() });
  sidecar.allowed_provides.insert("custom:safe".into());
  sign_manifest_in_place(&kp, &mut sidecar, &wasm_bytes);
  ws.write_file("signed.wasm.postcard", postcard::to_allocvec(&sidecar).unwrap());
  for bad_yml in [
    "- id: s1\n  name: ./signed.wasm\n  allowed_provides:\n    - custom:evil\n", "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_provided_services: 9\n",
    "- id: s1\n  name: ./signed.wasm\n  max_provided_services: 9\n",
  ] {
    ws.write_config(bad_yml);
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "for yml:\n{bad_yml}\ngot: {err:?}");
  }
  let cli_ws = TestProject::new("cli-manifest-provides").with_wasm("plugin.wasm", &minimal_component_wasm()).with_empty_config();
  let mut cli_manifest = WasmPluginManifest::new("cli-prov").with_limits(WasmManifestLimits { max_provided_services: Some(5), ..Default::default() });
  cli_manifest.allowed_provides.insert("custom:svc".into());
  let manifest_path = cli_ws.write_file("plugin.manifest.json", serde_json::to_vec(&cli_manifest).unwrap());
  let wcfg =
    WorkerConfig { wasm_plugins: vec!["./plugin.wasm".into()], wasm_manifests: vec![manifest_path.to_string_lossy().into_owned()], allow_unsigned_wasm: true, ..cli_ws.worker_config_no_env() };
  let rt = boot_runtime(&wcfg).await;
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert!(active[0].manifest.allowed_provides.contains("custom:svc"));
  assert_eq!(active[0].manifest.limits.as_ref().and_then(|l| l.max_provided_services), Some(5));
  rt.shutdown().await;
}
#[cfg(feature = "http")]
#[tokio::test]
async fn unverified_sidecar_cannot_escalate_capabilities_or_profile_while_verified_sidecar_succeeds() {
  let wasm_bytes = minimal_component_wasm();
  let ws = TestProject::new("sidecar-trust-boundary").with_wasm("plug.wasm", &wasm_bytes).with_config("- id: plug\n  name: ./plug.wasm\n");
  let mk_cfg = |allow_unsigned: bool| WorkerConfig { allow_unsigned_wasm: allow_unsigned, ..ws.worker_config_no_env() };
  let penv = BTreeMap::new();
  let mut unsigned_cap = WasmPluginManifest::new("plug");
  unsigned_cap.profile = Some(WasmResourceProfile::Polyglot);
  unsigned_cap.allowed_events.insert("escalated:event".into());
  unsigned_cap.allowed_outbound_hosts.insert("evil.example.com".into());
  unsigned_cap.inject.insert("std:http".into());
  ws.write_file("plug.wasm.postcard", postcard::to_allocvec(&unsigned_cap).unwrap());
  let rt_unsigned = boot_runtime_with_env(&mk_cfg(true), &penv).await;
  let ucaps = rt_unsigned.wasm_loader().capabilities();
  assert!(!ucaps.allowed_events().contains("escalated:event") && !ucaps.allowed_inject().contains("std:http") && ucaps.allowed_outbound_hosts().is_empty());
  assert_eq!(rt_unsigned.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_memory_bytes);
  rt_unsigned.shutdown().await;
  let (trusted_kp, untrusted_kp) = (MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap());
  let mut untrusted_signed = unsigned_cap.clone();
  sign_manifest_in_place(&untrusted_kp, &mut untrusted_signed, &wasm_bytes);
  ws.write_file("plug.wasm.postcard", postcard::to_allocvec(&untrusted_signed).unwrap());
  let wcfg_strict = mk_cfg(false);
  let err_untrusted = try_boot_runtime_with_trust_keys(&wcfg_strict, Some(&penv), &[trusted_kp.public_key().clone()]).await.err().expect("untrusted key must fail");
  assert!(!err_untrusted.to_string().is_empty());
  let mut trusted_signed = unsigned_cap;
  sign_manifest_in_place(&trusted_kp, &mut trusted_signed, &wasm_bytes);
  ws.write_file("plug.wasm.postcard", postcard::to_allocvec(&trusted_signed).unwrap());
  let rt_trusted = try_boot_runtime_with_trust_keys(&wcfg_strict, Some(&penv), &[trusted_kp.public_key().clone()]).await.unwrap();
  let tpolicy = rt_trusted.wasm_loader().capability_ceiling();
  assert!(tpolicy.is_per_plugin() && !rt_trusted.wasm_loader().capabilities().allowed_events().contains("escalated:event"));
  let tcaps = tpolicy.ceiling_for_plugin("plug");
  assert!(tcaps.allowed_events().contains("escalated:event") && tcaps.allowed_inject().contains("std:http") && !tcaps.allowed_outbound_hosts().is_empty());
  assert_eq!(rt_trusted.wasm_loader().limits().max_memory_bytes, WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_memory_bytes);
  let active = rt_trusted.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert!(active[0].manifest.allowed_events.contains("escalated:event"));
  rt_trusted.shutdown().await;
}
#[cfg(unix)]
#[tokio::test]
async fn confined_sidecar_loader_rejects_symlinks_and_canonicalization_failures() {
  let ws = TestProject::new("sidecar-symlink-reject").with_wasm("plug.wasm", &minimal_component_wasm()).with_config("- id: plug\n  name: ./plug.wasm\n");
  let outside = TestProject::new("sidecar-symlink-outside");
  let outside_sidecar = outside.write_file("outside.postcard", postcard::to_allocvec(&WasmPluginManifest::new("escaped")).unwrap());
  let wasm_path = ws.path().join("plug.wasm");
  symlink(&outside_sidecar, ws.path().join("plug.wasm.postcard")).unwrap();
  assert!(load_confined_sidecar_manifest(&wasm_path, Some(ws.path())).unwrap_err().contains("symlink"));
  assert!(load_confined_sidecar_manifest(&wasm_path, None).unwrap_err().contains("symlink"));
  assert!(load_confined_sidecar_manifest(&wasm_path, Some(&ws.path().join("does-not-exist"))).unwrap_err().contains("canonicalize"));
  let (fs, _mount) = ws.local_fs();
  let err_inc = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(matches!(err_inc, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("symlink")), "got: {err_inc:?}");
}
crate::common::mt_test!(native_runtime_enforces_per_plugin_wasm_capability_ceilings_without_cross_plugin_leakage, async {
  let build_probe_wasm = |probe_svc: &str| -> Vec<u8> {
    let (probe_hex, probe_len) = (wat_bytes(probe_svc.as_bytes()), probe_svc.len());
    let body = format!(
      r#"(data (i32.const 512) "alpha:evt") (data (i32.const 528) "hi") (data (i32.const 544) "kv") (data (i32.const 560) "get") (data (i32.const 576) "svc_a") (data (i32.const 592) "ok") (data (i32.const 608) "{probe_hex}")
      (func (export "apply") (param i32 i32) (result i32) (call $provide (i32.const 608) (i32.const {probe_len}) (i32.const 256)) (i32.const 256))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
        (local $tag i32) (local.set $tag (i32.load8_u (local.get $m_ptr)))
        (if (i32.eq (local.get $tag) (i32.const 101)) (then
          (call $emit (i32.const 512) (i32.const 9) (i32.const 528) (i32.const 2) (i32.const 128))
          (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
            (then (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 592)) (i32.store (i32.const 264) (i32.const 2)))
            (else (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.load (i32.const 132))) (i32.store (i32.const 264) (i32.load (i32.const 136)))))
          (return (i32.const 256))))
        (if (i32.eq (local.get $tag) (i32.const 107)) (then
          (call $call (i32.const 544) (i32.const 2) (i32.const 560) (i32.const 3) (local.get $p_ptr) (local.get $p_len) (i32.const 256))
          (return (i32.const 256))))
        (call $provide (i32.const 576) (i32.const 5) (i32.const 128))
        (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
          (then (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 592)) (i32.store (i32.const 264) (i32.const 2)))
          (else (i32.store (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.load (i32.const 132))) (i32.store (i32.const 264) (i32.load (i32.const 136)))))
        (i32.const 256))
      (func (export "dispose"))"#
    );
    build_guest_component_wasm(HostImports { call: true, provide: true, emit: true, log: false }, 1, 4096, &body)
  };
  let (wasm_a, wasm_b) = (build_probe_wasm("probe_a"), build_probe_wasm("probe_b"));
  let ws = TestProject::new("per-plugin-isolation").with_wasm("plug_a.wasm", &wasm_a).with_wasm("plug_b.wasm", &wasm_b).with_config(
    "- id: plugin-a\n  name: ./plug_a.wasm\n  inject: [\"kv\"]\n  allowed_kv_stores: [alpha_kv]\n  allowed_events: [\"alpha:evt\"]\n  allowed_provides: [svc_a, probe_a]\n- id: plugin-b\n  name: ./plug_b.wasm\n  allowed_events: [\"beta:evt\"]\n  allowed_provides: [probe_b]\n",
  );
  let mut b_sidecar = WasmPluginManifest::new("plugin-b");
  b_sidecar.inject.insert("kv".into());
  b_sidecar.allowed_kv_stores.insert("alpha_kv".into());
  b_sidecar.allowed_events.insert("alpha:evt".into());
  b_sidecar.allowed_provides.extend(["svc_a".into(), "probe_b".into()]);
  ws.write_file("plug_b.wasm.postcard", postcard::to_allocvec(&b_sidecar).unwrap());
  let rt = boot_runtime(&WorkerConfig { allow_unsigned_wasm: true, ..ws.worker_config_no_env() }).await;
  let policy = rt.wasm_loader().capability_ceiling();
  assert!(policy.is_per_plugin());
  let (ceil_a, ceil_b) = (policy.ceiling_for_plugin("plugin-a"), policy.ceiling_for_plugin("plugin-b"));
  assert!(ceil_a.allowed_inject().contains("kv") && ceil_a.allowed_events().contains("alpha:evt") && ceil_a.allowed_provides().contains("svc_a"));
  assert!(!ceil_b.allowed_inject().contains("kv") && !ceil_b.allowed_events().contains("alpha:evt") && !ceil_b.allowed_provides().contains("svc_a"));
  let (probe_a, probe_b) = (rt.ctx().service_named::<WasmRpcService>("probe_a").unwrap(), rt.ctx().service_named::<WasmRpcService>("probe_b").unwrap());
  let kv_payload = encode_postcard(&KvGetRequest { store: "alpha_kv".into(), key: "k".into() }).unwrap();
  assert_eq!(probe_a.call("emit_alpha", vec![]).await.unwrap(), b"ok");
  probe_a.call("kv_get", kv_payload.clone()).await.unwrap();
  assert_eq!(probe_a.call("provide_alpha", vec![]).await.unwrap(), b"ok");
  assert_err_contains(probe_b.call("emit_alpha", vec![]).await, "not permitted");
  assert_err_contains(probe_b.call("kv_get", kv_payload).await, "not");
  assert_err_contains(probe_b.call("provide_alpha", vec![]).await, "not permitted");
  rt.shutdown().await;
  let ws_s = TestProject::new("per-plugin-signed-isolation")
    .with_wasm("signed_a.wasm", &wasm_a)
    .with_wasm("signed_b.wasm", &wasm_b)
    .with_config("- id: signed-a\n  name: ./signed_a.wasm\n- id: signed-b\n  name: ./signed_b.wasm\n");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut m_a = WasmPluginManifest::new("signed-a");
  m_a.allowed_events.insert("alpha:evt".into());
  m_a.allowed_provides.extend(["svc_a".into(), "probe_a".into()]);
  sign_manifest_in_place(&kp, &mut m_a, &wasm_a);
  ws_s.write_file("signed_a.wasm.postcard", postcard::to_allocvec(&m_a).unwrap());
  let mut m_b = WasmPluginManifest::new("signed-b");
  m_b.allowed_events.insert("beta:evt".into());
  m_b.allowed_provides.insert("probe_b".into());
  sign_manifest_in_place(&kp, &mut m_b, &wasm_b);
  ws_s.write_file("signed_b.wasm.postcard", postcard::to_allocvec(&m_b).unwrap());
  let scfg = WorkerConfig { allow_unsigned_wasm: false, ..ws_s.worker_config_no_env() };
  let rt_s = try_boot_runtime_with_trust_keys(&scfg, Some(&BTreeMap::new()), &[kp.public_key().clone()]).await.unwrap();
  let (sp_a, sp_b) = (rt_s.ctx().service_named::<WasmRpcService>("probe_a").unwrap(), rt_s.ctx().service_named::<WasmRpcService>("probe_b").unwrap());
  assert_eq!(sp_a.call("emit_alpha", vec![]).await.unwrap(), b"ok");
  assert_eq!(sp_a.call("provide_alpha", vec![]).await.unwrap(), b"ok");
  assert_err_contains(sp_b.call("emit_alpha", vec![]).await, "not permitted");
  assert_err_contains(sp_b.call("provide_alpha", vec![]).await, "not permitted");
  rt_s.shutdown().await;
});
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_clamps_timeout_against_policy_resource_limits_and_redirects, async {
  let stall_hits = Arc::new(AtomicUsize::new(0));
  let stall_hits_c = Arc::clone(&stall_hits);
  let (stall_addr, stall_task) = spawn_test_http_server(move |mut sock| {
    let hits = Arc::clone(&stall_hits_c);
    async move {
      let mut buf = [0u8; 512];
      let _ = sock.read(&mut buf).await;
      hits.fetch_add(1, Ordering::SeqCst);
      std::future::pending::<()>().await;
    }
  })
  .await;
  let (redir_addr, redir_task) = spawn_test_http_server(move |mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://{stall_addr}/slow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
  })
  .await;
  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).unwrap());
  let rpc =
    http_client_rpc_service_with_policy(Arc::clone(&http), WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(90).with_max_timeout_ms(120));
  let caller_wide = plugin_caller(1, stall_addr, &WasmResourceLimits { max_outbound_http_timeout_ms: 5_000, ..Default::default() });
  let t0 = Instant::now();
  assert!(rpc_err(&rpc, &caller_wide, "request", &HttpRpcRequest::get(format!("http://{stall_addr}/stall")).timeout_ms(10_000)).await.contains("timed out after 120ms"));
  assert!(t0.elapsed() < Duration::from_secs(2));
  let t1 = Instant::now();
  assert!(rpc_err(&rpc, &caller_wide, "request", &HttpRpcRequest::get(format!("http://{stall_addr}/default"))).await.contains("timed out after 90ms"));
  assert!(t1.elapsed() < Duration::from_secs(2));
  let rpc_wide = http_client_rpc_service_with_policy(http, WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(2_000).with_max_timeout_ms(5_000));
  let limits_tight = WasmResourceLimits { max_outbound_http_timeout_ms: 80, ..Default::default() };
  let both = Arc::new(OutboundHostMatcher::compile([format!("http://{stall_addr}").as_str(), format!("http://{redir_addr}").as_str()]).unwrap());
  let caller_tight = pcaller(2, &limits_tight).with_allowed_outbound_hosts(both);
  let t2 = Instant::now();
  assert!(rpc_err(&rpc_wide, &caller_tight, "request", &HttpRpcRequest::get(format!("http://{stall_addr}/limit")).timeout_ms(10_000)).await.contains("timed out after 80ms"));
  assert!(t2.elapsed() < Duration::from_secs(2));
  let hits_before = stall_hits.load(Ordering::SeqCst);
  let t3 = Instant::now();
  assert!(rpc_err(&rpc_wide, &caller_tight, "request", &HttpRpcRequest::get(format!("http://{redir_addr}/start")).timeout_ms(10_000)).await.contains("timed out after 80ms"));
  assert!(stall_hits.load(Ordering::SeqCst) > hits_before && t3.elapsed() < Duration::from_secs(2));
  stall_task.abort();
  redir_task.abort();
});
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_streams_over_1mib_download_in_bounded_chunks, async {
  const TOTAL_BYTES: usize = 1_572_864;
  const MAX_PAYLOAD: usize = 64 * 1024;
  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
  let server_body = Arc::new(expected.clone());
  let (addr, server_task) = spawn_test_http_server(move |mut sock| {
    let body = Arc::clone(&server_body);
    async move {
      let mut req_buf = [0u8; 1024];
      let _ = sock.read(&mut req_buf).await;
      let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
      let _ = sock.write_all(header.as_bytes()).await;
      for chunk in body.chunks(128 * 1024) {
        if sock.write_all(chunk).await.is_err() {
          return;
        }
      }
      let _ = sock.shutdown().await;
    }
  })
  .await;
  let rpc = loopback_http_rpc(&Context::new(), 10_000);
  let caller = plugin_caller(10, addr, &WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..Default::default() });
  assert!(rpc_err(&rpc, &caller, "request", &HttpRpcRequest::get(format!("http://{addr}/large"))).await.contains("exceeds maximum allowed"));
  let open_resp: HttpStreamOpenResponse = rpc_ok(&rpc, &caller, "stream_open", &HttpStreamOpenRequest::get(format!("http://{addr}/large")).timeout_ms(10_000)).await;
  assert_eq!(open_resp.status, 200);
  let (mut received, mut chunk_count) = (Vec::with_capacity(TOTAL_BYTES), 0usize);
  loop {
    let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: open_resp.stream_id, max_bytes: Some(MAX_PAYLOAD as u32) }).unwrap()).await.unwrap();
    assert!(raw.len() <= MAX_PAYLOAD);
    let HttpStreamReadOutcome::Chunk(resp) = decode_postcard(&raw).unwrap() else {
      panic!("expected HttpStreamReadOutcome::Chunk");
    };
    if resp.eof {
      assert!(resp.chunk.is_empty());
      break;
    }
    assert!(!resp.chunk.is_empty());
    received.extend_from_slice(&resp.chunk);
    chunk_count += 1;
  }
  assert!(chunk_count >= 24 && received == expected);
  assert!(!rpc_ok::<_, HttpStreamCloseResponse>(&rpc, &caller, "stream_close", &HttpStreamCloseRequest { stream_id: open_resp.stream_id }).await.closed);
  server_task.abort();
});
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_streams_over_1mib_upload_and_reads_response, async {
  const TOTAL_BYTES: usize = 1_310_720;
  const MAX_PAYLOAD: usize = 64 * 1024;
  const CHUNK_SIZE: usize = 60 * 1024;
  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.unwrap();
    let (mut raw, mut buf) = (Vec::new(), [0u8; 16 * 1024]);
    let header_end = loop {
      let n = sock.read(&mut buf).await.unwrap();
      assert!(n > 0);
      raw.extend_from_slice(&buf[..n]);
      if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
    };
    let mut body_bytes = Vec::new();
    if String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase().contains("transfer-encoding: chunked") {
      let mut rest = raw[header_end..].to_vec();
      loop {
        while !rest.windows(2).any(|w| w == b"\r\n") {
          let n = sock.read(&mut buf).await.unwrap();
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        let crlf = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let chunk_len = usize::from_str_radix(std::str::from_utf8(&rest[..crlf]).unwrap().trim(), 16).unwrap();
        rest.drain(..crlf + 2);
        if chunk_len == 0 {
          break;
        }
        while rest.len() < chunk_len + 2 {
          let n = sock.read(&mut buf).await.unwrap();
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        body_bytes.extend_from_slice(&rest[..chunk_len]);
        rest.drain(..chunk_len + 2);
      }
    } else {
      body_bytes.extend_from_slice(&raw[header_end..]);
      while body_bytes.len() < TOTAL_BYTES {
        let n = sock.read(&mut buf).await.unwrap();
        if n == 0 {
          break;
        }
        body_bytes.extend_from_slice(&buf[..n]);
      }
    }
    let reply = format!("{}", body_bytes.len());
    let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len()).as_bytes()).await;
    let _ = sock.shutdown().await;
    body_bytes
  });
  let rpc = loopback_http_rpc(&Context::new(), 10_000);
  let caller = plugin_caller(11, addr, &WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..Default::default() });
  let open_req = HttpStreamRequestOpenRequest {
    method: "POST".into(),
    url: format!("http://{addr}/upload"),
    headers: vec![("content-type".into(), "application/octet-stream".into())].into(),
    timeout_ms: Some(10_000),
  };
  let open_resp: HttpStreamRequestOpenResponse = rpc_ok(&rpc, &caller, "stream_request_open", &open_req).await;
  for chunk in expected.chunks(CHUNK_SIZE) {
    let w: HttpStreamWriteResponse = rpc_ok(&rpc, &caller, "stream_write", &HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: chunk.to_vec() }).await;
    assert_eq!(w.written, chunk.len() as u32);
  }
  let fin_resp: HttpStreamOpenResponse = rpc_ok(&rpc, &caller, "stream_finish", &HttpStreamFinishRequest { stream_id: open_resp.stream_id }).await;
  assert_eq!(fin_resp.status, 200);
  let mut resp_body = Vec::new();
  loop {
    let HttpStreamReadOutcome::Chunk(r) = rpc_ok(&rpc, &caller, "stream_read", &HttpStreamReadRequest { stream_id: fin_resp.stream_id, max_bytes: None }).await else {
      panic!("expected HttpStreamReadOutcome::Chunk");
    };
    if r.eof {
      break;
    }
    resp_body.extend_from_slice(&r.chunk);
  }
  assert_eq!(String::from_utf8(resp_body).unwrap(), TOTAL_BYTES.to_string());
  assert_eq!(server_task.await.unwrap(), expected);
});
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_enforces_stream_quota_owner_isolation_and_fiber_disposal, async {
  let (addr, server_task) = spawn_stall_http(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
  let root_ctx = Context::new();
  let rpc = loopback_http_rpc(&root_ctx, 10_000);
  let limits = WasmResourceLimits { max_open_http_streams: 2, ..Default::default() };
  let (plugin_a, plugin_b) = (plugin_caller(100, addr, &limits), plugin_caller(200, addr, &limits));
  let open_req = HttpStreamOpenRequest::get(format!("http://{addr}/sse")).timeout_ms(10_000);
  let s1: HttpStreamOpenResponse = rpc_ok(&rpc, &plugin_a, "stream_open", &open_req).await;
  let s2: HttpStreamOpenResponse = rpc_ok(&rpc, &plugin_a, "stream_open", &open_req).await;
  assert!(rpc_err(&rpc, &plugin_a, "stream_open", &open_req).await.contains("open HTTP stream limit exceeded"));
  assert!(rpc_err(&rpc, &plugin_b, "stream_read", &HttpStreamReadRequest { stream_id: s1.stream_id, max_bytes: None }).await.contains("does not belong to caller"));
  assert!(!rpc_ok::<_, HttpStreamCloseResponse>(&rpc, &plugin_b, "stream_close", &HttpStreamCloseRequest { stream_id: s1.stream_id }).await.closed);
  assert!(rpc_ok::<_, HttpStreamCloseResponse>(&rpc, &plugin_a, "stream_close", &HttpStreamCloseRequest { stream_id: s1.stream_id }).await.closed);
  let s3: HttpStreamOpenResponse = rpc_ok(&rpc, &plugin_a, "stream_open", &open_req).await;
  for id in [s2.stream_id, s3.stream_id] {
    rpc_unit(&rpc, &plugin_a, "stream_close", &HttpStreamCloseRequest { stream_id: id }).await;
  }
  let captured_ctx: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
  let cap_c = Arc::clone(&captured_ctx);
  let fiber = root_ctx
    .use_component_with(
      Component::new(move |ctx| {
        *cap_c.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      }),
      Arc::new(()),
      FiberOptions::default(),
    )
    .unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let scoped_caller = plugin_caller(300, addr, &limits).with_context(captured_ctx.lock().unwrap().clone().unwrap());
  let f1: HttpStreamOpenResponse = rpc_ok(&rpc, &scoped_caller, "stream_open", &open_req).await;
  let _f2: HttpStreamOpenResponse = rpc_ok(&rpc, &scoped_caller, "stream_open", &open_req).await;
  assert!(rpc_err(&rpc, &scoped_caller, "stream_open", &open_req).await.contains("open HTTP stream limit exceeded"));
  fiber.dispose().await.unwrap();
  let c300 = plugin_caller(300, addr, &limits);
  let closed: HttpStreamReadOutcome = rpc_ok(&rpc, &c300, "stream_read", &HttpStreamReadRequest { stream_id: f1.stream_id, max_bytes: None }).await;
  assert!(matches!(closed, HttpStreamReadOutcome::Closed { ref message } if message.contains("not found or already closed")), "unexpected outcome: {closed:?}");
  let f3: HttpStreamOpenResponse = rpc_ok(&rpc, &c300, "stream_open", &open_req).await;
  rpc_unit(&rpc, &c300, "stream_close", &HttpStreamCloseRequest { stream_id: f3.stream_id }).await;
  server_task.abort();
});
#[cfg(all(feature = "http", feature = "server"))]
crate::common::mt_test!(server_bridge_streams_over_1mib_inbound_response_from_wasm_plugin, async {
  const CHUNK_LEN: usize = 32 * 1024;
  const EXTRA_CHUNKS: u32 = 48;
  const TOTAL_EXPECTED_BYTES: usize = CHUNK_LEN * (1 + EXTRA_CHUNKS as usize);
  const MAX_PAYLOAD: usize = 64 * 1024;
  let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stream-large".into(), event_name: "large".into() }).unwrap();
  let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
    status: 200,
    status_text: String::new(),
    headers: vec![("content-type".into(), "application/octet-stream".into())].into(),
    stream_id: 7,
    initial_chunk: vec![0xAA; CHUNK_LEN],
    eof: false,
  })
  .unwrap();
  let mid_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xBB; CHUNK_LEN], eof: false }).unwrap();
  let last_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xCC; CHUNK_LEN], eof: true }).unwrap();
  let close_resp_bytes = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();
  let (reg_off, open_off) = (1024usize, 4096usize);
  let mid_off = open_off + open_resp_bytes.len() + 64;
  let last_off = mid_off + mid_chunk_bytes.len() + 64;
  let close_off = last_off + last_chunk_bytes.len() + 64;
  let heap_start = (close_off + close_resp_bytes.len() + 1024) & !15;
  let init_pages = (heap_start + 65536).div_ceil(65536);
  let impl_body = format!(
    r#"(global $remaining (mut i32) (i32.const {EXTRA_CHUNKS}))
    (data (i32.const 512) "server") (data (i32.const 520) "register_streaming_route")
    (data (i32.const {reg_off}) "{reg_hex}") (data (i32.const {open_off}) "{open_hex}") (data (i32.const {mid_off}) "{mid_hex}") (data (i32.const {last_off}) "{last_hex}") (data (i32.const {close_off}) "{close_hex}")
    (func (export "apply") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 6) (i32.const 520) (i32.const 24) (i32.const {reg_off}) (i32.const {reg_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (if (i32.eq (local.get 3) (i32.const 5)) (then (global.set $remaining (i32.const {EXTRA_CHUNKS})) (i32.store (i32.const 260) (i32.const {open_off})) (i32.store (i32.const 264) (i32.const {open_len})) (return (i32.const 256))))
      (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108)) (then (i32.store (i32.const 260) (i32.const {close_off})) (i32.store (i32.const 264) (i32.const {close_len})) (return (i32.const 256))))
      (if (i32.gt_u (global.get $remaining) (i32.const 1))
        (then (global.set $remaining (i32.sub (global.get $remaining) (i32.const 1))) (i32.store (i32.const 260) (i32.const {mid_off})) (i32.store (i32.const 264) (i32.const {mid_len})))
        (else (global.set $remaining (i32.const 0)) (i32.store (i32.const 260) (i32.const {last_off})) (i32.store (i32.const 264) (i32.const {last_len}))))
      (i32.const 256))
    (func (export "dispose"))"#,
    reg_hex = wat_bytes(&reg_payload),
    reg_len = reg_payload.len(),
    open_hex = wat_bytes(&open_resp_bytes),
    open_len = open_resp_bytes.len(),
    mid_hex = wat_bytes(&mid_chunk_bytes),
    mid_len = mid_chunk_bytes.len(),
    last_hex = wat_bytes(&last_chunk_bytes),
    last_len = last_chunk_bytes.len(),
    close_hex = wat_bytes(&close_resp_bytes),
    close_len = close_resp_bytes.len(),
  );
  let wasm = build_guest_component_wasm(HostImports::CALL_ONLY, init_pages, heap_start, &impl_body);
  let ctx = Context::new();
  let server = crate::common::start_loopback_server(&ctx).await;
  let registry = ServerRouteRegistry::new();
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  let _svc_guard = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();
  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..Default::default() }).with_allowed_inject([SERVICE_SERVER]);
  let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "streaming-route-plugin", wasm, &[SERVICE_SERVER]).await;
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  let resp = http.get(format!("{}/stream-large", server.public_url())).allow_loopback(true).block_private_ips(false).send().await.unwrap();
  assert_eq!((resp.status, resp.headers.get("content-type")), (200, Some("application/octet-stream")));
  let body = resp.bytes().await.unwrap();
  assert_eq!(body.len(), TOTAL_EXPECTED_BYTES);
  assert!(
    body[..CHUNK_LEN].iter().all(|&b| b == 0xAA) && body[CHUNK_LEN..TOTAL_EXPECTED_BYTES - CHUNK_LEN].iter().all(|&b| b == 0xBB) && body[TOTAL_EXPECTED_BYTES - CHUNK_LEN..].iter().all(|&b| b == 0xCC)
  );
  fiber.dispose().await.unwrap();
  registry.detach_http_bridge();
  let _ = server.close().await;
});
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_repeated_stream_open_close_cycles_and_fiber_disposal, async {
  let (addr, server_task) = spawn_static_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
  let rpc = loopback_http_rpc(&Context::new(), 5_000);
  let limits = WasmResourceLimits { max_open_http_streams: 2, ..Default::default() };
  let fiber_ctx = Context::new();
  let caller = plugin_caller(401, addr, &limits).with_context(fiber_ctx.clone());
  let open_req = HttpStreamOpenRequest::get(format!("http://{addr}/ok")).timeout_ms(5_000);
  for i in 0..40usize {
    let opened: HttpStreamOpenResponse = rpc_ok(&rpc, &caller, "stream_open", &open_req).await;
    if i % 2 == 0 {
      loop {
        let HttpStreamReadOutcome::Chunk(r) = rpc_ok(&rpc, &caller, "stream_read", &HttpStreamReadRequest { stream_id: opened.stream_id, max_bytes: Some(1024) }).await else {
          panic!("expected HttpStreamReadOutcome::Chunk");
        };
        if r.eof {
          break;
        }
      }
    } else {
      assert!(rpc_ok::<_, HttpStreamCloseResponse>(&rpc, &caller, "stream_close", &HttpStreamCloseRequest { stream_id: opened.stream_id }).await.closed);
    }
  }
  let active: HttpStreamOpenResponse = rpc_ok(&rpc, &caller, "stream_open", &open_req).await;
  fiber_ctx.fiber().dispose().await.unwrap();
  let closed: HttpStreamReadOutcome = rpc_ok(&rpc, &plugin_caller(401, addr, &limits), "stream_read", &HttpStreamReadRequest { stream_id: active.stream_id, max_bytes: None }).await;
  assert!(matches!(closed, HttpStreamReadOutcome::Closed { ref message } if message.contains("not found or already closed")), "unexpected outcome: {closed:?}");
  server_task.abort();
});
#[cfg(all(feature = "http", feature = "server"))]
crate::common::mt_test!(server_bridge_unregister_detaches_disposer_and_reattach_prunes_stale_routes, async {
  let registry = ServerRouteRegistry::new();
  let rpc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 2, ..Default::default() };
  let root = Context::new();
  let long_f = root.inject(Inject::default(), |_| Ok(EffectOutput::None)).unwrap();
  long_f.settle().await;
  let long_fiber = root.fiber_context(&long_f).unwrap();
  let caller = pcaller(10, &limits).with_context(long_fiber.clone());
  for i in 0..50usize {
    let method = if i % 2 == 0 { "register_route" } else { "register_streaming_route" };
    let reg: RegisterRouteResponse = rpc_ok(&rpc, &caller, method, &RegisterRouteRequest { method: "GET".into(), path: format!("/ephem-{i}"), event_name: "ev".into() }).await;
    assert!(rpc_ok::<_, UnregisterRouteResponse>(&rpc, &caller, "unregister_route", &UnregisterRouteRequest { route_id: reg.route_id }).await.removed);
  }
  assert_eq!(registry.route_count(), 0);
  long_fiber.fiber().dispose().await.unwrap();
  let dead_err = rpc_err(&rpc, &pcaller(10, &limits).with_context(long_fiber), "register_route", &RegisterRouteRequest { method: "GET".into(), path: "/dead".into(), event_name: "ev".into() }).await;
  assert!(dead_err.contains("disposed") || dead_err.contains("inactive") || dead_err.contains("cleanup"), "unexpected disposed-fiber route error: {dead_err}");
  assert_eq!(registry.route_count(), 0);
  let server = crate::common::start_loopback_server(&root).await;
  let (fa, fb) = (root.inject(Inject::default(), |_| Ok(EffectOutput::None)).unwrap(), root.inject(Inject::default(), |_| Ok(EffectOutput::None)).unwrap());
  fa.settle().await;
  fb.settle().await;
  let (fiber_a, fiber_b) = (root.fiber_context(&fa).unwrap(), root.fiber_context(&fb).unwrap());
  let (caller_a, caller_b) = (pcaller(20, &limits).with_context(fiber_a.clone()), pcaller(21, &limits).with_context(fiber_b.clone()));
  let reg_a: RegisterRouteResponse = rpc_ok(&rpc, &caller_a, "register_route", &RegisterRouteRequest { method: "GET".into(), path: "/stale-a".into(), event_name: "ev_a".into() }).await;
  rpc_unit(&rpc, &caller_b, "register_route", &RegisterRouteRequest { method: "GET".into(), path: "/healthy-b".into(), event_name: "ev_b".into() }).await;
  assert_eq!(registry.route_count(), 2);
  fiber_a.fiber().dispose().await.unwrap();
  assert_eq!(registry.route_count(), 1);
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  assert_eq!(registry.route_count(), 1);
  assert!(!rpc_ok::<_, UnregisterRouteResponse>(&rpc, &WasmRpcCallerContext::host(), "unregister_route", &UnregisterRouteRequest { route_id: reg_a.route_id }).await.removed);
  fiber_b.fiber().dispose().await.unwrap();
  assert_eq!(registry.route_count(), 0);
  registry.detach_http_bridge();
  let _ = server.close().await;
});
#[cfg(all(feature = "http", feature = "server"))]
#[tokio::test]
async fn server_bridge_calls_stream_close_on_host_abort_but_not_guest_eof() {
  async fn run_mode(mode: &str) -> usize {
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/s".into(), event_name: "open".into() }).unwrap();
    let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
      status: 200,
      status_text: String::new(),
      headers: vec![("content-type".into(), "application/octet-stream".into())].into(),
      stream_id: 9,
      initial_chunk: b"hi".to_vec(),
      eof: false,
    })
    .unwrap();
    let chunk_resp_bytes = match mode {
      "empty_exhaust" => encode_postcard(&HttpStreamChunkResponse { chunk: Vec::new(), eof: false }).unwrap(),
      "guest_eof" => encode_postcard(&HttpStreamChunkResponse { chunk: b"done".to_vec(), eof: true }).unwrap(),
      _ => Vec::new(),
    };
    let close_resp_bytes = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();
    let (reg_off, open_off) = (1024usize, 2048usize);
    let chunk_off = open_off + open_resp_bytes.len() + 64;
    let close_off = chunk_off + chunk_resp_bytes.len() + 64;
    let err_off = close_off + close_resp_bytes.len() + 64;
    let heap_start = (err_off + 64) & !15;
    let init_pages = (heap_start + 65536).div_ceil(65536);
    let impl_body = format!(
      r#"(data (i32.const 512) "server") (data (i32.const 520) "register_streaming_route") (data (i32.const 560) "probe") (data (i32.const 570) "closed")
      (data (i32.const {reg_off}) "{reg_hex}") (data (i32.const {open_off}) "{open_hex}") (data (i32.const {chunk_off}) "{chunk_hex}") (data (i32.const {close_off}) "{close_hex}") (data (i32.const {err_off}) "boom")
      (func (export "apply") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 6) (i32.const 520) (i32.const 24) (i32.const {reg_off}) (i32.const {reg_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (if (i32.eq (local.get 3) (i32.const 4)) (then (i32.store8 (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const {open_off})) (i32.store (i32.const 264) (i32.const {open_len})) (return (i32.const 256))))
        (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108)) (then (call $call (i32.const 560) (i32.const 5) (i32.const 570) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 128)) (i32.store8 (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const {close_off})) (i32.store (i32.const 264) (i32.const {close_len})) (return (i32.const 256))))
        (if (i32.eq (i32.const {chunk_is_err}) (i32.const 1)) (then (i32.store8 (i32.const 256) (i32.const 1)) (i32.store (i32.const 260) (i32.const {err_off})) (i32.store (i32.const 264) (i32.const 4)) (return (i32.const 256))))
        (i32.store8 (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const {chunk_off})) (i32.store (i32.const 264) (i32.const {chunk_len})) (i32.const 256))
      (func (export "dispose"))"#,
      reg_hex = wat_bytes(&reg_payload),
      reg_len = reg_payload.len(),
      open_hex = wat_bytes(&open_resp_bytes),
      open_len = open_resp_bytes.len(),
      chunk_hex = wat_bytes(&chunk_resp_bytes),
      chunk_len = chunk_resp_bytes.len(),
      close_hex = wat_bytes(&close_resp_bytes),
      close_len = close_resp_bytes.len(),
      chunk_is_err = i32::from(mode == "rpc_err"),
    );
    let wasm_bytes = build_guest_component_wasm(HostImports::CALL_ONLY, init_pages, heap_start, &impl_body);
    let ctx = Context::new();
    let server = crate::common::start_loopback_server(&ctx).await;
    let (close_count, closed_notify) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let (cc, cn) = (Arc::clone(&close_count), Arc::clone(&closed_notify));
    ctx
      .provide_named(
        "probe",
        Arc::new(WasmRpcService::new_sync("probe", move |_, _| {
          cc.fetch_add(1, Ordering::SeqCst);
          cn.notify_one();
          Ok(Vec::new())
        })),
      )
      .unwrap();
    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();
    let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject([SERVICE_SERVER, "probe"]);
    let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "streaming-abort-test", wasm_bytes, &[SERVICE_SERVER, "probe"]).await;
    let closed_wait = closed_notify.notified();
    tokio::pin!(closed_wait);
    closed_wait.as_mut().enable();
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
    stream.write_all(format!("GET /s HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    if mode != "guest_eof" {
      if close_count.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::timeout(Duration::from_secs(2), closed_wait).await.is_ok(), "timed out in mode {mode}");
      }
      let count = close_count.load(Ordering::SeqCst);
      let _ = fiber.dispose().await;
      registry.detach_http_bridge();
      let _ = server.close().await;
      count
    } else {
      assert!(String::from_utf8_lossy(&raw).contains("200"));
      let _ = server.close().await;
      let _ = fiber.dispose().await;
      registry.detach_http_bridge();
      close_count.load(Ordering::SeqCst)
    }
  }
  assert_eq!((run_mode("empty_exhaust").await, run_mode("rpc_err").await, run_mode("guest_eof").await), (1, 1, 0));
}
#[cfg(all(feature = "http", feature = "server"))]
crate::common::mt_test!(wasm_server_routes_preserve_multi_value_headers_for_buffered_and_streaming, async {
  async fn run_multi_header(streaming: bool) -> String {
    let reg_method = if streaming { "register_streaming_route" } else { "register_route" };
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/cookies".into(), event_name: "on_req".into() }).unwrap();
    let headers = vec![("set-cookie".into(), "a=1; Path=/".into()), ("set-cookie".into(), "b=2; HttpOnly".into()), ("x-custom".into(), "v1".into()), ("x-custom".into(), "v2".into())];
    let resp_bytes = if streaming {
      encode_postcard(&HttpStreamRouteResponse { status: 201, status_text: "Custom Created".into(), headers: headers.into(), stream_id: 1, initial_chunk: b"ok".to_vec(), eof: true }).unwrap()
    } else {
      encode_postcard(&HttpResponseEnvelope { status: 201, status_text: "Custom Created".into(), headers, body: b"ok".to_vec() }).unwrap()
    };
    let wasm_bytes = crate::common::build_apply_calls_wasm(&[("server", reg_method, &reg_payload)], &resp_bytes, false);
    let ctx = Context::new();
    let server = crate::common::start_loopback_server(&ctx).await;
    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();
    let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject([SERVICE_SERVER]);
    let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "multi-header-test", wasm_bytes, &[SERVICE_SERVER]).await;
    let raw = crate::common::send_raw_http_request(server.port(), &format!("GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port())).await;
    let inproc = server.inject(cordis_server::Request::new("GET", "/cookies", cordis_server::Headers::new(), None, cordis_server::BodyLimit::default())).await;
    assert_eq!((inproc.status, inproc.status_text.as_deref()), (201, Some("Custom Created")));
    let _ = fiber.dispose().await;
    registry.detach_http_bridge();
    let _ = server.close().await;
    raw
  }
  for (label, streaming) in [("buffered", false), ("streaming", true)] {
    let raw = run_multi_header(streaming).await;
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    let lower = head.to_ascii_lowercase();
    assert!(head.lines().next().unwrap_or("").contains("201"), "{label}: {head}");
    assert!(lower.contains("set-cookie: a=1; path=/") && lower.contains("set-cookie: b=2; httponly") && lower.contains("x-custom: v1") && lower.contains("x-custom: v2"), "{label}: {head}");
  }
});
#[tokio::test]
async fn kv_list_keys_and_prefix_enforce_caller_max_payload_bytes() {
  let store = KvStore::new();
  for (k, v) in [("alpha:1", b"v1".as_slice()), ("alpha:2", b"v2"), ("beta:1", b"v3")] {
    store.set("cache".into(), k.into(), v.to_vec(), None).unwrap();
  }
  let all_keys = vec!["alpha:1".to_owned(), "alpha:2".to_owned(), "beta:1".to_owned()];
  let exact_all = encode_postcard(&KvListKeysResponse { keys: all_keys.clone() }).unwrap().len();
  assert_eq!(exact_all, 24);
  assert_eq!(store.list_keys_bounded("cache", None, exact_all).unwrap(), all_keys);
  assert!(store.list_keys_bounded("cache", None, exact_all - 1).unwrap_err().contains("exceeds maximum allowed"));
  let exact_beta = encode_postcard(&KvListKeysResponse { keys: vec!["beta:1".to_owned()] }).unwrap().len();
  assert_eq!(exact_beta, 8);
  assert_eq!(store.list_keys_bounded("cache", Some("beta:"), exact_beta).unwrap(), vec!["beta:1"]);
  assert!(store.list_keys_bounded("cache", Some("beta:"), exact_beta - 1).unwrap_err().contains("exceeds maximum allowed"));
  assert!(store.list_keys_bounded("cache", Some("none:"), 0).unwrap_err().contains("exceeds maximum allowed") && store.list_keys_bounded("cache", Some("none:"), 1).unwrap().is_empty());
  let rpc = kv_rpc_service(store);
  let allowed_kv = sset(&["cache"]);
  let tight = pcaller(1, &WasmResourceLimits { max_payload_bytes: 13, ..Default::default() }).with_allowed_kv_stores(Arc::clone(&allowed_kv));
  assert!(rpc_err(&rpc, &tight, "list_keys", &KvListKeysRequest { store: "cache".into() }).await.contains("exceeds maximum allowed"));
  assert!(rpc_err(&rpc, &tight, "list_keys_prefix", &KvListKeysPrefixRequest { store: "cache".into(), prefix: "alpha:".into() }).await.contains("exceeds maximum allowed"));
  assert_eq!(rpc_ok::<_, KvListKeysResponse>(&rpc, &tight, "list_keys_prefix", &KvListKeysPrefixRequest { store: "cache".into(), prefix: "beta:".into() }).await.keys, vec!["beta:1"]);
  let generous = pcaller(1, &WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }).with_allowed_kv_stores(allowed_kv);
  assert_eq!(rpc_ok::<_, KvListKeysResponse>(&rpc, &generous, "list_keys", &KvListKeysRequest { store: "cache".into() }).await.keys, vec!["alpha:1", "alpha:2", "beta:1"]);
}
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_clamps_zero_timeout_and_enforces_wall_clock_timeout, async {
  let (stall_addr, stall_task) = spawn_stall_http(b"").await;
  let (ok_addr, ok_task) = spawn_static_http(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
  let http = Arc::new(Http::register(&Context::new(), HttpConfig::default()).unwrap());
  let rpc = http_client_rpc_service_with_policy(http, WasmHttpPolicy { block_private_ips: false, allow_loopback: true, max_redirects: 0, default_timeout_ms: 0, max_timeout_ms: 500 });
  let caller = WasmRpcCallerContext::host();
  let t0 = Instant::now();
  assert!(rpc_err(&rpc, &caller, "request", &HttpRpcRequest::get(format!("http://{stall_addr}/stall")).timeout_ms(0)).await.contains("timed out"));
  assert!(t0.elapsed() < Duration::from_secs(2));
  let t1 = Instant::now();
  assert!(rpc_err(&rpc, &caller, "request", &HttpRpcRequest::get(format!("http://{stall_addr}/stall80")).timeout_ms(80)).await.contains("timed out after 80ms"));
  assert!(t1.elapsed() < Duration::from_secs(2));
  let resp_ok: HttpRpcResponse = rpc_ok(&rpc, &caller, "request", &HttpRpcRequest::get(format!("http://{ok_addr}/ok")).timeout_ms(500)).await;
  assert_eq!((resp_ok.status, resp_ok.body.as_slice()), (200, b"ok".as_slice()));
  stall_task.abort();
  ok_task.abort();
});
#[cfg(feature = "ssr")]
crate::common::mt_test!(ssr_plugin_wires_render_head_async_hook_to_ssr_bridge, async {
  let tmp = TestProject::new("ssr-wiring").with_config("- id: ssr\n  name: \"@cordisjs/ssr\"\n");
  let rt = boot_runtime(&tmp.worker_config_no_env()).await;
  let render_head = rt.ctx().service_named::<cordis_ssr::RenderHead>("std:ssr").unwrap();
  let bridge = rt.ctx().service_named::<SsrBridge>("std:ssr-bridge").unwrap();
  assert_eq!(bridge.head_hook_count(), 0);
  assert!(render_head.collect_async(&cordis_ssr::PageInfo::new("/docs", "Docs")).await.is_empty());
  rt.shutdown().await;
});
#[tokio::test]
async fn kv_bridge_rejects_overflow_ttl_and_preserves_zero_ttl() {
  let store = KvStore::new();
  assert!(store.set("cache".into(), "direct-max".into(), b"v".to_vec(), Some(u64::MAX)).unwrap_err().contains("exceeds maximum allowed"));
  assert_eq!(store.get("cache", "direct-max"), None);
  let rpc = kv_rpc_service(store);
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["cache"]));
  assert!(
    rpc_err(&rpc, &caller, "set_with_ttl", &KvSetWithTtlRequest { store: "cache".into(), key: "k-max".into(), value: b"v".to_vec(), ttl_ms: u64::MAX }).await.contains("exceeds maximum allowed")
  );
  rpc_unit(&rpc, &caller, "set_with_ttl", &KvSetWithTtlRequest { store: "cache".into(), key: "k-zero".into(), value: b"v".to_vec(), ttl_ms: 0 }).await;
  assert_eq!(rpc_ok::<_, KvGetResponse>(&rpc, &caller, "get", &KvGetRequest { store: "cache".into(), key: "k-zero".into() }).await.value, None);
}
#[cfg(feature = "ssr")]
#[test]
fn ssr_bridge_render_head_elements_sanitizes_style_and_link_href() {
  let style_html =
    SsrBridge::render_head_elements(&[SsrHeadElement::Style("body{color:red}</STYLE><meta data-canary=\"escaped\">".into()), SsrHeadElement::Style("p{}</Style><script>alert(1)</script>".into())]);
  assert!(!style_html.contains("</STYLE><meta") && !style_html.contains("</Style><script") && style_html.contains("<\\/STYLE>") && style_html.contains("<\\/Style>"));
  assert!(SsrBridge::render_head_elements(&[SsrHeadElement::Link { rel: "stylesheet".into(), href: "/assets/app.css".into() }]).is_empty());
  let unsafe_links = SsrBridge::render_head_elements(&[
    SsrHeadElement::Link { rel: "canonical".into(), href: "javascript:void(0)".into() },
    SsrHeadElement::Link { rel: "canonical".into(), href: "  \tJaVaScRiPt:alert(1)".into() },
    SsrHeadElement::Link { rel: "icon".into(), href: "data:text/css,body{}".into() },
    SsrHeadElement::Link { rel: "alternate".into(), href: "//evil.example/a.css".into() },
  ]);
  assert!(!unsafe_links.contains("javascript:") && !unsafe_links.contains("JaVaScRiPt:") && !unsafe_links.contains("data:text/css") && !unsafe_links.contains("//evil.example"));
  assert_eq!(unsafe_links.matches("href=\"about:blank\"").count(), 4);
  assert!(SsrBridge::render_head_elements(&[SsrHeadElement::Meta { name: "desc\"x".into(), content: "a & b <c>".into() }]).is_empty());
  let safe_html = SsrBridge::render_head_elements(&[
    SsrHeadElement::Meta { name: "description".into(), content: "a & b <c>".into() },
    SsrHeadElement::Link { rel: "icon".into(), href: "/assets/icon.png".into() },
    SsrHeadElement::Link { rel: "canonical".into(), href: "https://example.com/docs".into() },
    SsrHeadElement::Link { rel: "alternate".into(), href: "http://example.com/feed".into() },
  ]);
  for needle in ["<meta name=\"description\" content=\"a &amp; b &lt;c&gt;\">", "href=\"/assets/icon.png\"", "href=\"https://example.com/docs\"", "href=\"http://example.com/feed\""] {
    assert!(safe_html.contains(needle), "missing {needle} in {safe_html}");
  }
}
#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_enforces_named_owner_isolation_quotas_and_delay_bounds() {
  let ctx = Context::new();
  let tick_notify = Arc::new(Notify::new());
  let tick_c = Arc::clone(&tick_notify);
  let _tick_sub = ctx
    .on::<WasmEvent, _>(
      move |_| {
        tick_c.notify_one();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let svc = timer_rpc_service(ctx.clone());
  let allowed = sset(&["app/tick"]);
  let limits = WasmResourceLimits { max_active_timers: 1, min_timer_interval_ms: 10, ..Default::default() };
  let (plugin_a, plugin_b, host) = (WasmRpcCallerContext::for_plugin(1, Arc::clone(&allowed), &limits), WasmRpcCallerContext::for_plugin(2, allowed, &limits), WasmRpcCallerContext::host());
  let named_req = |name: &str, kind: NamedTimerKind, policy: ConflictPolicy| ScheduleNamedTimerRequest { name: name.into(), kind, policy, event_name: "app/tick".into(), payload: vec![] };
  let max_delay_err = rpc_err(&svc, &plugin_a, "schedule", &ScheduleTimerRequest { delay_ms: u64::MAX, repeat: false, event_name: "app/tick".into(), payload: vec![] }).await;
  assert!(max_delay_err.contains("delay") || max_delay_err.contains("exceeds") || max_delay_err.contains("maximum") || max_delay_err.contains("overflow"), "unexpected delay error: {max_delay_err}");
  for req in [
    named_req("bad-to", NamedTimerKind::Timeout { delay_ms: u64::MAX }, ConflictPolicy::Reject),
    named_req("bad-iv", NamedTimerKind::Interval { delay_ms: u64::MAX }, ConflictPolicy::Reject),
    named_req("__anon_cron_99", NamedTimerKind::Interval { delay_ms: 1_000 }, ConflictPolicy::Replace),
  ] {
    let err = rpc_err(&svc, &plugin_a, "schedule_named", &req).await;
    assert!(
      err.contains("delay") || err.contains("reserved") || err.contains("invalid") || err.contains("exceeds") || err.contains("maximum"),
      "unexpected schedule_named error for {}: {err}",
      req.name
    );
  }
  assert!(
    rpc_ok::<_, ScheduleTimerResponse>(&svc, &host, "schedule_cron", &ScheduleCronRequest { expression: "0 * * * * *".into(), utc_offset_secs: 0, event_name: "app/tick".into(), payload: vec![] })
      .await
      .timer_id
      > 0
  );
  let resp_a: ScheduleTimerResponse = rpc_ok(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  assert!(resp_a.timer_id > 0);
  let quota_err = rpc_err(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job-2", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  assert!(quota_err.contains("limit") || quota_err.contains("quota") || quota_err.contains("maximum"), "unexpected timer quota error: {quota_err}");
  let resp_a_rep: ScheduleTimerResponse = rpc_ok(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 6_000 }, ConflictPolicy::Replace)).await;
  assert_ne!(resp_a_rep.timer_id, resp_a.timer_id);
  assert!(rpc_empty_ok::<ListNamedTimersResponse>(&svc, &plugin_b, "list_named").await.timers.is_empty());
  let lookup_a = NamedTimerRequest { name: "plugin-a-job".into() };
  assert!(rpc_ok::<_, GetNamedTimerResponse>(&svc, &plugin_b, "get_named", &lookup_a).await.info.is_none());
  assert!(!rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_b, "pause_named", &lookup_a).await.paused);
  assert!(!rpc_ok::<_, ResumeNamedTimerResponse>(&svc, &plugin_b, "resume_named", &lookup_a).await.resumed);
  let cross_err = rpc_err(&svc, &plugin_b, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Replace)).await;
  assert!(
    cross_err.contains("owned") || cross_err.contains("belong") || cross_err.contains("already exists") || cross_err.contains("conflict") || cross_err.contains("duplicate"),
    "unexpected cross-plugin replace error: {cross_err}"
  );
  assert!(!rpc_ok::<_, CancelTimerResponse>(&svc, &plugin_b, "cancel_named", &lookup_a).await.cancelled);
  let list_host: ListNamedTimersResponse = rpc_empty_ok(&svc, &host, "list_named").await;
  assert_eq!((list_host.timers.len(), list_host.timers[0].name.as_str()), (1, "plugin-a-job"));
  assert!(rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &lookup_a).await.paused);
  assert!(rpc_ok::<_, ResumeNamedTimerResponse>(&svc, &plugin_a, "resume_named", &lookup_a).await.resumed);
  assert!(rpc_ok::<_, CancelTimerResponse>(&svc, &plugin_a, "cancel_named", &lookup_a).await.cancelled);
  let tick_fired = tick_notify.notified();
  tokio::pin!(tick_fired);
  tick_fired.as_mut().enable();
  rpc_unit(&svc, &plugin_a, "schedule_named", &named_req("oneshot", NamedTimerKind::Timeout { delay_ms: 10 }, ConflictPolicy::Reject)).await;
  tokio::time::advance(Duration::from_millis(10)).await;
  tokio::time::timeout(Duration::from_secs(2), tick_fired).await.unwrap();
  let drained = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      if rpc_empty_ok::<ListNamedTimersResponse>(&svc, &plugin_a, "list_named").await.timers.is_empty() {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(drained);
  rpc_unit(&svc, &plugin_a, "schedule_named", &named_req("after-oneshot", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  ctx.fiber().dispose().await.unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn fs_bridge_confines_symlinks_caches_sub_scopes_and_supports_lazy_root_and_mem_mount() {
  let tmp = TestProject::new("fs-bridge-hardening").with_dir("ws/sandbox").with_dir("outside").with_file("ws/sandbox/inside.txt", b"INSIDE_CANARY");
  let (ws_dir, sandbox_dir, outside_dir) = (tmp.path().join("ws"), tmp.path().join("ws/sandbox"), tmp.path().join("outside"));
  let ws_url = Url::from_directory_path(&ws_dir).unwrap();
  let fs = Fs::with_base_url(ws_url.clone()).unwrap();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let base_scope = WasmFsScope::new(fs, ws_url).unwrap();
  let rpc = fs_rpc_service(base_scope.clone());
  let limits = WasmResourceLimits::default();
  let plugin = pcaller(1, &limits).with_fs_root(Some("sandbox".into()));
  #[cfg(unix)]
  {
    symlink(&outside_dir, sandbox_dir.join("escape_link")).unwrap();
    symlink(outside_dir.join("leaf_target.txt"), sandbox_dir.join("leaf_link")).unwrap();
    assert_err_contains(
      rpc.call_with_context(&plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "escape_link/canary.txt".into(), data: b"ESCAPED".to_vec() }).unwrap()).await,
      "escap",
    );
    assert!(!outside_dir.join("canary.txt").exists());
    let leaf_err = rpc.call_with_context(&plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "leaf_link".into(), data: b"ESCAPED".to_vec() }).unwrap()).await.unwrap_err().to_string();
    assert!(leaf_err.contains("escapes sandbox root") || leaf_err.contains("symlink"), "unexpected error: {leaf_err}");
    assert!(!outside_dir.join("leaf_target.txt").exists());
    assert_err_contains(rpc.call_with_context(&plugin, "mkdir", encode_postcard(&FsMkdirRequest { path: "escape_link/a/b/canary_dir".into(), recursive: true }).unwrap()).await, "escap");
    assert!(!outside_dir.join("a").exists());
    assert_err_contains(rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "inside.txt".into(), to: "escape_link/renamed.txt".into() }).unwrap()).await, "escap");
    assert!(!outside_dir.join("renamed.txt").exists() && sandbox_dir.join("inside.txt").exists());
  }
  rpc_unit(&rpc, &plugin, "mkdir", &FsMkdirRequest { path: "nested/dir".into(), recursive: true }).await;
  rpc_unit(&rpc, &plugin, "write_file", &FsWriteFileRequest { path: "nested/dir/hello.txt".into(), data: b"hello".to_vec() }).await;
  rpc_unit(&rpc, &plugin, "rename", &FsRenameRequest { from: "nested/dir/hello.txt".into(), to: "nested/dir/world.txt".into() }).await;
  assert_eq!(rpc_ok::<_, FsReadFileResponse>(&rpc, &plugin, "read_file", &FsReadFileRequest { path: "nested/dir/world.txt".into() }).await.data, b"hello");
  for _ in 0..5 {
    rpc_unit(&rpc, &plugin, "stat", &FsStatRequest { path: "nested/dir/world.txt".into() }).await;
  }
  assert!(base_scope.sub_scope_async("sandbox").await.unwrap().canonical_root_url().await.is_ok());
  let lazy_plugin = pcaller(2, &limits).with_fs_root(Some("lazy_root".into()));
  assert!(!ws_dir.join("lazy_root").exists());
  rpc_unit(&rpc, &lazy_plugin, "mkdir", &FsMkdirRequest { path: "sub".into(), recursive: true }).await;
  rpc_unit(&rpc, &lazy_plugin, "write_file", &FsWriteFileRequest { path: "sub/data.txt".into(), data: b"lazy-ok".to_vec() }).await;
  assert_eq!(rpc_ok::<_, FsReadFileResponse>(&rpc, &lazy_plugin, "read_file", &FsReadFileRequest { path: "sub/data.txt".into() }).await.data, b"lazy-ok");
  let mem_url = Url::parse("mem:///workspace/").unwrap();
  let mem_fs = Fs::with_base_url(mem_url.clone()).unwrap();
  let _mem_mount = mem_fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  mem_fs.mkdir(mem_url.clone()).await.unwrap();
  let mem_rpc = fs_rpc_service(WasmFsScope::new(mem_fs, mem_url).unwrap());
  let mem_caller = pcaller(3, &limits).with_fs_root(Some("mem_sub".into()));
  rpc_unit(&mem_rpc, &mem_caller, "mkdir", &FsMkdirRequest { path: "dir".into(), recursive: true }).await;
  rpc_unit(&mem_rpc, &mem_caller, "write_file", &FsWriteFileRequest { path: "dir/f.txt".into(), data: b"mem-ok".to_vec() }).await;
  assert_eq!(rpc_ok::<_, FsReadFileResponse>(&mem_rpc, &mem_caller, "read_file", &FsReadFileRequest { path: "dir/f.txt".into() }).await.data, b"mem-ok");
}
#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(hmr_watch_dir_attaches_template_watcher_publishes_reload_and_disposes, async {
  let tmp = TestProject::new("hmr-tpl").with_file("page.cordis", "<h1>v1</h1>");
  let tpl_path = tmp.path().join("page.cordis");
  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template(&tpl_path, "<h1>v1</h1>").unwrap();
  assert!(tpl_svc.get_by_path(&tpl_path).is_some());
  ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let hmr = WasmHmr::new(ctx, WasmPluginLoader::new(WasmResourceLimits::default()).unwrap(), HmrConfig { debounce: Duration::from_millis(20), ..Default::default() });
  let mut rx = hmr.subscribe();
  let (fs, _mount) = tmp.local_fs();
  let _watcher = hmr.watch_dir_async(&fs, tmp.url()).await.unwrap();
  std::fs::write(&tpl_path, "<h1>v2</h1>").unwrap();
  let got_reload = tokio::time::timeout(Duration::from_secs(3), async {
    while let Ok(env) = rx.recv().await {
      if let ReloadEvent::FullReload { reason } = env.event
        && reason.contains("template invalidated")
      {
        return true;
      }
    }
    false
  })
  .await
  .unwrap_or(false);
  assert!(got_reload && tpl_svc.get_by_path(&tpl_path).is_some());
  assert_eq!(tpl_svc.render(&tpl_path, &HashMap::new()).unwrap().html, "<h1>v2</h1>");
  hmr.dispose();
  tpl_svc.register_template(&tpl_path, "<h1>v3</h1>").unwrap();
  std::fs::write(&tpl_path, "<h1>v4</h1>").unwrap();
  assert!(rx.try_recv().is_err() && tpl_svc.get_by_path(&tpl_path).is_some());
  assert_eq!(tpl_svc.render(&tpl_path, &HashMap::new()).unwrap().html, "<h1>v3</h1>");
});
#[cfg(feature = "template")]
#[test]
fn parse_template_config_value_applies_max_artifacts() {
  let cfg = parse_template_config_value(&cfg_val!({ "max_artifacts": 42, "maxFuel": 999 })).unwrap();
  assert_eq!((cfg.max_artifacts, cfg.limits.max_fuel), (42, 999));
  assert_eq!(parse_template_config_value(&cfg_val!({ "maxArtifacts": 7 })).unwrap().max_artifacts, 7);
  let bp = parse_template_config_value(&cfg_val!({ "max_concurrent_renders": 12, "render_permit_timeout_ms": 0 })).unwrap();
  assert_eq!((bp.max_concurrent_renders, bp.render_permit_timeout), (12, Duration::ZERO));
  let bp_camel = parse_template_config_value(&cfg_val!({ "maxConcurrentRenders": 4, "renderPermitTimeoutMs": 750 })).unwrap();
  assert_eq!((bp_camel.max_concurrent_renders, bp_camel.render_permit_timeout), (4, Duration::from_millis(750)));
  assert!(parse_template_config_value(&cfg_val!({ "max_concurrent_renders": 0 })).err().unwrap().contains("max_concurrent_renders"));
  let neg_timeout_err = parse_template_config_value(&cfg_val!({ "render_permit_timeout_ms": -1 })).err().expect("negative render_permit_timeout_ms must fail");
  assert!(neg_timeout_err.contains("render_permit_timeout_ms"), "expected render_permit_timeout_ms error, got: {neg_timeout_err}");
}
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_quota_priority_disposal_dead_handle_fallback_and_missing_template_service() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  #[cfg(feature = "template")]
  {
    let caller_no_tpl = WasmRpcCallerContext::host().with_context(Context::new());
    assert!(rpc_err(&rpc, &caller_no_tpl, "render_template", &RenderTemplateRequest { template_id: "missing.cordis".into(), props: vec![] }).await.contains("not registered"));
  }
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, max_slot_providers_per_plugin: 1, ..Default::default() };
  let plugin_a = pcaller(10, &limits);
  rpc_unit(&rpc, &plugin_a, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("first".into()), priority: 20 }).await;
  assert!(
    rpc_err(&rpc, &plugin_a, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("second".into()), priority: 10 })
      .await
      .contains("slot provider limit exceeded")
  );
  let plugin_b = pcaller(11, &limits).with_plugin_handle(WasmPluginHandleSlot::new());
  rpc_unit(&rpc, &plugin_b, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Event("dead_ev".into()), priority: -10 }).await;
  let plugin_c = pcaller(12, &limits);
  rpc_unit(&rpc, &plugin_c, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("<b>winner</b>".into()), priority: 5 }).await;
  assert_eq!(bridge.render_slot("sidebar", &[]).await.as_deref(), Some("&lt;b&gt;winner&lt;/b&gt;"));
  let host = WasmRpcCallerContext::host();
  let matched: RenderFragmentResponse = rpc_ok(&rpc, &host, "render_fragment", &RenderFragmentRequest { path: "/docs".into(), fragment: "sidebar".into(), props: vec![] }).await;
  assert_eq!(matched.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("<b>winner</b>".into())]));
  let frag: RenderFragmentResponse = rpc_ok(&rpc, &host, "render_fragment", &RenderFragmentRequest { path: "/docs?a=1&b=<tag>".into(), fragment: "unknown-slot".into(), props: vec![] }).await;
  assert_eq!(frag.body, SsrFragmentBody::Text("/docs?a=1&b=<tag>".into()));
  let child_ctx = Context::new();
  let plugin_d = pcaller(13, &WasmResourceLimits::default()).with_context(child_ctx.clone());
  let (before_hooks, before_slots) = (bridge.head_hook_count(), bridge.slot_provider_count());
  rpc_unit(&rpc, &plugin_d, "register_head_hook", &RegisterHeadHookRequest { event_name: "head:meta".into(), priority: 1 }).await;
  rpc_unit(&rpc, &plugin_d, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("bye".into()), priority: 1 }).await;
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (before_hooks + 1, before_slots + 1));
  child_ctx.fiber().dispose().await.unwrap();
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (before_hooks, before_slots));
}
#[tokio::test]
async fn fs_bridge_bounded_read_rejects_oversized_file_and_guards_root_rename() {
  let (rpc, _mount) = mem_fs_rpc("mem:///");
  let host = WasmRpcCallerContext::host();
  rpc_unit(&rpc, &host, "mkdir", &FsMkdirRequest { path: "sub".into(), recursive: true }).await;
  rpc_unit(&rpc, &host, "write_file", &FsWriteFileRequest { path: "sub/big.bin".into(), data: vec![b'x'; 256] }).await;
  let plugin = pcaller(1, &WasmResourceLimits { max_payload_bytes: 64, ..Default::default() }).with_fs_root(Some("sub".into()));
  assert!(rpc_err(&rpc, &plugin, "read_file", &FsReadFileRequest { path: "big.bin".into() }).await.contains("exceeds maximum allowed payload size"));
  assert!(rpc_err(&rpc, &plugin, "rename", &FsRenameRequest { from: ".".into(), to: "moved".into() }).await.contains("cannot rename sandbox root"));
}
#[cfg(feature = "timer")]
#[tokio::test]
async fn timer_bridge_cleans_up_timers_on_plugin_fiber_unload() {
  let (root, child) = (Context::new(), Context::new());
  let svc = timer_rpc_service(root.clone());
  let allowed = sset(&["app/tick"]);
  let limits = WasmResourceLimits { max_active_timers: 2, min_timer_interval_ms: 10, ..Default::default() };
  let plugin = WasmRpcCallerContext::for_plugin(7, Arc::clone(&allowed), &limits).with_context(child.clone());
  rpc_unit(&svc, &plugin, "schedule", &ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "app/tick".into(), payload: vec![] }).await;
  rpc_unit(
    &svc,
    &plugin,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "unload-job".into(), kind: NamedTimerKind::Interval { delay_ms: 60_000 }, policy: ConflictPolicy::Reject, event_name: "app/tick".into(), payload: vec![] },
  )
  .await;
  let timer_cap_err = rpc_err(&svc, &plugin, "schedule", &ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).await;
  assert!(timer_cap_err.contains("limit") || timer_cap_err.contains("quota") || timer_cap_err.contains("maximum"), "unexpected timer limit error: {timer_cap_err}");
  child.fiber().dispose().await.unwrap();
  assert!(rpc_empty_ok::<ListNamedTimersResponse>(&svc, &WasmRpcCallerContext::host(), "list_named").await.timers.is_empty());
  let plugin_fresh = WasmRpcCallerContext::for_plugin(7, allowed, &limits);
  rpc_unit(&svc, &plugin_fresh, "schedule", &ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).await;
  root.fiber().dispose().await.unwrap();
}
#[tokio::test]
async fn kv_increment_atomic_signed_updates_ttl_overflow_and_capabilities() {
  let rpc = kv_rpc_service(KvStore::new());
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["counters"]));
  let inc = |store: &str, key: &str, delta, ttl_ms| KvIncrementRequest { store: store.into(), key: key.into(), delta, ttl_ms };
  assert_err_contains(rpc.call_with_context(&caller, "increment", encode_postcard(&inc("secret", "hits", 1, None)).unwrap()).await, "not");
  assert_eq!(rpc_ok::<_, KvIncrementResponse>(&rpc, &caller, "increment", &inc("counters", "hits", 5, None)).await.value, 5);
  assert_eq!(rpc_ok::<_, KvIncrementResponse>(&rpc, &caller, "increment", &inc("counters", "hits", -8, None)).await.value, -3);
  assert_err_contains(rpc.call_with_context(&caller, "increment", encode_postcard(&inc("counters", "hits", i64::MIN, None)).unwrap()).await, "overflow");
  rpc_unit(&rpc, &caller, "set", &KvSetRequest { store: "counters".into(), key: "bad".into(), value: b"not-a-number".to_vec() }).await;
  assert_err_contains(rpc.call_with_context(&caller, "increment", encode_postcard(&inc("counters", "bad", 1, None)).unwrap()).await, "integer");
  assert_err_contains(rpc.call_with_context(&caller, "increment", encode_postcard(&inc("counters", "ttl-k", 1, Some(u64::MAX))).unwrap()).await, "ttl");
  assert_eq!(rpc_ok::<_, KvIncrementResponse>(&rpc, &caller, "increment", &inc("counters", "ttl-k", 1, Some(0))).await.value, 1);
  assert_eq!(rpc_ok::<_, KvGetResponse>(&rpc, &caller, "get", &KvGetRequest { store: "counters".into(), key: "ttl-k".into() }).await.value, None);
}
crate::common::mt_test!(cordis_env_fails_closed_when_env_allow_is_empty_and_isolates_process_env, async {
  let tmp = TestProject::new("env-live").with_file(".env", "DOTENV_ONLY_KEY=from-dotenv\nSECRET_KEY=hidden\n").with_empty_config();
  let direct_env = env_rpc_service_with_keys(HashSet::new(), |_| Some("leaked".into()));
  let plugin = pcaller(1, &WasmResourceLimits::default()).with_allowed_env(sset(&["DOTENV_ONLY_KEY", "PATH"]));
  assert!(rpc_err(&direct_env, &plugin, "get", &EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).await.contains("not in host allowlist"));
  assert!(rpc_empty_ok::<EnvListResponse>(&direct_env, &plugin, "list_keys").await.keys.is_empty());
  let rt = boot_runtime(&tmp.worker_config()).await;
  let env_svc = rt.ctx().service_named::<WasmRpcService>(SERVICE_ENV).unwrap();
  assert!(rpc_err(&env_svc, &plugin, "get", &EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).await.contains("not in host allowlist"));
  assert!(rpc_empty_ok::<EnvListResponse>(&env_svc, &plugin, "list_keys").await.keys.is_empty());
  rt.shutdown().await;
  let mut cfg2 = tmp.worker_config();
  cfg2.env_allow = vec!["DOTENV_ONLY_KEY".into(), "EXTRA_HOST_KEY".into(), "PATH".into()];
  let rt2 = boot_runtime(&cfg2).await;
  let env_svc2 = rt2.ctx().service_named::<WasmRpcService>(SERVICE_ENV).unwrap();
  let plugin2 = pcaller(2, &WasmResourceLimits::default()).with_allowed_env(sset(&["DOTENV_ONLY_KEY", "SECRET_KEY", "PATH"]));
  assert_eq!(rpc_ok::<_, EnvGetResponse>(&env_svc2, &plugin2, "get", &EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).await.value.as_deref(), Some("from-dotenv"));
  assert_eq!(rpc_ok::<_, EnvGetResponse>(&env_svc2, &plugin2, "get", &EnvGetRequest { key: "PATH".into() }).await.value, None);
  assert_eq!(rpc_empty_ok::<EnvListResponse>(&env_svc2, &plugin2, "list_keys").await.keys, vec!["DOTENV_ONLY_KEY", "PATH"]);
  rt2.shutdown().await;
});
crate::common::mt_test!(cordis_variables_enforces_host_env_allowlist_preserves_explicit_values_and_filters_hot_reload, async {
  let tmp = TestProject::new("variables-env-allow").with_file(".env", "ALLOWED_DOTENV=initial-dotenv\nSECRET_DOTENV=hidden-dotenv\n").with_config("- id: env-svc\n  name: \"@cordisjs/env\"\n");
  let penv = BTreeMap::from([("CANARY_SECRET_VAR".into(), "process-secret".into()), ("ALLOWED_PROCESS".into(), "from-process".into())]);
  let plugin = pcaller(1, &WasmResourceLimits::default())
    .with_allowed_variables(sset(&["ALLOWED_DOTENV", "ALLOWED_PROCESS", "CANARY_SECRET_VAR", "SECRET_DOTENV", "HOT_SECRET", "EXPLICIT_ONLY", "EXPLICIT_OVERRIDE"]));
  let cfg_empty = WorkerConfig { env_allow: vec!["   ".into(), String::new()], ..tmp.worker_config() };
  let rt_empty = boot_runtime_with_env(&cfg_empty, &penv).await;
  let var_empty = rt_empty.ctx().service_named::<WasmRpcService>(SERVICE_VARIABLES).unwrap();
  for k in ["CANARY_SECRET_VAR", "SECRET_DOTENV", "ALLOWED_DOTENV", "ALLOWED_PROCESS"] {
    assert_eq!(rpc_ok::<_, VariableGetResponse>(&var_empty, &plugin, "get", &VariableGetRequest { key: k.into() }).await.value, None);
  }
  assert!(rpc_empty_ok::<VariableListKeysResponse>(&var_empty, &plugin, "list_keys").await.keys.is_empty());
  rt_empty.shutdown().await;
  let empty_allow: HashSet<String> = HashSet::new();
  let penv_c = Arc::new(penv.clone());
  let variables = VariablesStore::new().with_provider(move |_, k| empty_allow.contains(k).then(|| penv_c.get(k).cloned()).flatten());
  variables.set("EXPLICIT_ONLY", "explicit-val");
  variables.set("EXPLICIT_OVERRIDE", "override-val");
  let var_direct = cordis_cli::wasm_bridges::variables_rpc_service(variables);
  assert_eq!(rpc_ok::<_, VariableGetResponse>(&var_direct, &plugin, "get", &VariableGetRequest { key: "EXPLICIT_ONLY".into() }).await.value.as_deref(), Some("explicit-val"));
  assert_eq!(rpc_ok::<_, VariableGetResponse>(&var_direct, &plugin, "get", &VariableGetRequest { key: "CANARY_SECRET_VAR".into() }).await.value, None);
  assert_eq!(rpc_empty_ok::<VariableListKeysResponse>(&var_direct, &plugin, "list_keys").await.keys, vec!["EXPLICIT_ONLY", "EXPLICIT_OVERRIDE"]);
  let cfg_watch = WorkerConfig { watch: true, env_allow: vec![" ALLOWED_DOTENV ".into(), "ALLOWED_PROCESS".into(), "HOST_ONLY_ALLOWED".into()], ..tmp.worker_config() };
  let rt_watch = boot_runtime_with_env(&cfg_watch, &penv).await;
  let var_svc = rt_watch.ctx().service_named::<WasmRpcService>(SERVICE_VARIABLES).unwrap();
  let get_v = |k: &'static str| {
    let (svc, pl) = (var_svc.clone(), plugin.clone());
    async move { rpc_ok::<_, VariableGetResponse>(&svc, &pl, "get", &VariableGetRequest { key: k.into() }).await.value }
  };
  assert_eq!(get_v("ALLOWED_DOTENV").await.as_deref(), Some("initial-dotenv"));
  assert_eq!(get_v("ALLOWED_PROCESS").await.as_deref(), Some("from-process"));
  assert_eq!((get_v("SECRET_DOTENV").await, get_v("CANARY_SECRET_VAR").await), (None, None));
  assert!(rpc_err(&var_svc, &plugin, "get", &VariableGetRequest { key: "HOST_ONLY_ALLOWED".into() }).await.contains("HOST_ONLY_ALLOWED"));
  assert_eq!(rpc_empty_ok::<VariableListKeysResponse>(&var_svc, &plugin, "list_keys").await.keys, vec!["ALLOWED_DOTENV", "ALLOWED_PROCESS"]);
  let try_get_std_env = |r: &NativeRuntime| {
    r.ctx()
      .get_named::<cordis_cli::LoadedEnv>("std:env")
      .or_else(|| r.include().children().into_iter().find_map(|(_, f)| r.ctx().fiber_context(&f).and_then(|c| c.get_named::<cordis_cli::LoadedEnv>("std:env"))))
  };
  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt_watch);
  tmp.write_file(".env", "ALLOWED_DOTENV=reloaded-dotenv\nSECRET_DOTENV=still-hidden\nHOT_SECRET=hot-leaked\n");
  assert!(crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || try_get_std_env(&rt_watch).is_some_and(|cur| cur.env.get("ALLOWED_DOTENV") == Some("reloaded-dotenv"))).await);
  assert_eq!(get_v("ALLOWED_DOTENV").await.as_deref(), Some("reloaded-dotenv"));
  assert_eq!((get_v("SECRET_DOTENV").await, get_v("HOT_SECRET").await, get_v("CANARY_SECRET_VAR").await), (None, None, None));
  assert_eq!(rpc_empty_ok::<VariableListKeysResponse>(&var_svc, &plugin, "list_keys").await.keys, vec!["ALLOWED_DOTENV", "ALLOWED_PROCESS"]);
  rt_watch.shutdown().await;
});
#[tokio::test]
async fn kv_store_enforces_quotas_byte_accounting_and_compacts_expiry_heap() {
  let store = KvStore::new().with_max_keys_per_store(2).with_max_total_keys(3);
  store.set("s1".into(), "k1".into(), b"v1".to_vec(), None).unwrap();
  store.set("s1".into(), "k2".into(), b"v2".to_vec(), None).unwrap();
  assert!(store.set("s1".into(), "k3".into(), b"v3".to_vec(), None).unwrap_err().contains("key limit exceeded"));
  store.set("s1".into(), "k1".into(), b"v1-updated".to_vec(), None).unwrap();
  store.set("s2".into(), "k1".into(), b"v1".to_vec(), None).unwrap();
  assert!(store.set("s2".into(), "k2".into(), b"v2".to_vec(), None).unwrap_err().contains("global key limit exceeded"));
  let bstore = KvStore::new().with_max_bytes_per_store(20).with_max_total_bytes(30);
  bstore.set("s1".into(), "a".into(), b"123456789".to_vec(), None).unwrap();
  assert_eq!((bstore.store_bytes("s1"), bstore.total_bytes()), (10, 10));
  bstore.set("s1".into(), "a".into(), b"9".to_vec(), None).unwrap();
  assert_eq!((bstore.store_bytes("s1"), bstore.total_bytes()), (2, 2));
  assert_eq!(bstore.increment("s1".into(), "a".into(), 1, None).unwrap(), 10);
  assert_eq!((bstore.store_bytes("s1"), bstore.total_bytes()), (3, 3));
  assert!(bstore.set("s1".into(), "b".into(), vec![b'x'; 17], None).unwrap_err().contains("byte limit exceeded"));
  assert_eq!((bstore.store_bytes("s1"), bstore.total_keys()), (3, 1));
  bstore.set("s1".into(), "b".into(), vec![b'x'; 16], None).unwrap();
  assert_eq!(bstore.store_bytes("s1"), 20);
  assert!(bstore.set("s2".into(), "c".into(), vec![b'y'; 10], None).unwrap_err().contains("global byte limit exceeded"));
  assert!(bstore.delete("s1", "b") && bstore.store_bytes("s1") == 3 && bstore.total_bytes() == 3);
  bstore.set("s1".into(), "ephem".into(), b"12345".to_vec(), Some(0)).unwrap();
  assert_eq!((bstore.get("s1", "ephem"), bstore.store_bytes("s1"), bstore.total_keys()), (None, 3, 1));
  let rpc = kv_rpc_service(KvStore::new().with_max_keys_per_store(1));
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["cache"]));
  rpc_unit(&rpc, &caller, "set", &KvSetRequest { store: "cache".into(), key: "k1".into(), value: b"v1".to_vec() }).await;
  assert!(rpc_err(&rpc, &caller, "set_with_ttl", &KvSetWithTtlRequest { store: "cache".into(), key: "k2".into(), value: b"v2".to_vec(), ttl_ms: 10_000 }).await.contains("key limit exceeded"));
  let ttl_store = KvStore::new();
  for i in 0..500u32 {
    ttl_store.set("cache".into(), "hot-key".into(), i.to_le_bytes().to_vec(), Some(60_000)).unwrap();
  }
  assert_eq!(ttl_store.total_keys(), 1);
  assert!(ttl_store.expiry_heap_len() <= 64);
}
#[cfg(all(feature = "server", feature = "http"))]
crate::common::mt_test!(server_bridge_enforces_quotas_fiber_disposal_and_inbound_body_cap, async {
  let registry = ServerRouteRegistry::new().with_max_global_routes(3);
  let rpc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 2, ..Default::default() };
  let (fiber_a, fiber_b) = (Context::new(), Context::new());
  let (plugin_a, plugin_b) = (pcaller(1, &limits).with_context(fiber_a.clone()), pcaller(2, &limits).with_context(fiber_b.clone()));
  let rreq = |path: &str, ev: &str| RegisterRouteRequest { method: "GET".into(), path: path.into(), event_name: ev.into() };
  rpc_unit(&rpc, &plugin_a, "register_route", &rreq("/a1", "ev_a1")).await;
  rpc_unit(&rpc, &plugin_a, "register_streaming_route", &rreq("/a2", "ev_a2")).await;
  assert!(rpc_err(&rpc, &plugin_a, "register_route", &rreq("/a3", "ev_a3")).await.contains("routes per plugin"));
  rpc_unit(&rpc, &plugin_b, "register_route", &rreq("/b1", "ev_b1")).await;
  assert!(rpc_err(&rpc, &plugin_b, "register_streaming_route", &rreq("/b2", "ev_b2")).await.contains("global route limit exceeded"));
  assert_eq!(registry.route_count(), 3);
  fiber_a.fiber().dispose().await.unwrap();
  assert_eq!(registry.route_count(), 1);
  rpc_unit(&rpc, &plugin_b, "register_route", &rreq("/b2", "ev_b2")).await;
  assert_eq!(registry.route_count(), 2);
  fiber_b.fiber().dispose().await.unwrap();
  assert_eq!(registry.route_count(), 0);
  let reg_payload = encode_postcard(&RegisterRouteRequest { method: "POST".into(), path: "/echo".into(), event_name: "on_echo".into() }).unwrap();
  let ok_resp = encode_postcard(&HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: b"ok".to_vec() }).unwrap();
  let wasm = crate::common::build_apply_calls_wasm(&[("server", "register_route", &reg_payload)], &ok_resp, false);
  let ctx = Context::new();
  let server = crate::common::start_loopback_server(&ctx).await;
  let base_url = server.public_url();
  let live_reg = ServerRouteRegistry::new();
  live_reg.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  let _guard = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(live_reg.clone()))).unwrap();
  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits { max_payload_bytes: 256, ..Default::default() }).with_allowed_inject([SERVICE_SERVER]);
  let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "echo-plugin", wasm, &[SERVICE_SERVER]).await;
  assert_eq!(live_reg.route_count(), 1);
  let http = Http::register(&ctx, HttpConfig::default()).unwrap();
  assert_eq!(http.post(format!("{base_url}/echo")).body(vec![b'a'; 16]).allow_loopback(true).block_private_ips(false).send().await.unwrap().status, 200);
  assert_eq!(http.post(format!("{base_url}/echo")).body(vec![b'a'; 512]).allow_loopback(true).block_private_ips(false).send().await.unwrap().status, 413);
  fiber.dispose().await.unwrap();
  assert_eq!(live_reg.route_count(), 0);
  live_reg.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
  assert_eq!(http.post(format!("{base_url}/echo")).body(b"hi".to_vec()).allow_loopback(true).block_private_ips(false).send().await.unwrap().status, 404);
  live_reg.detach_http_bridge();
  let _ = server.close().await;
});
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_reload_clears_disposed_slot_provider_without_shadowing() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, ..Default::default() };
  let fiber_v1 = Context::new();
  rpc_unit(
    &rpc,
    &pcaller(50, &limits).with_context(fiber_v1.clone()),
    "register_slot_provider",
    &RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("v1-stale".into()), priority: 1 },
  )
  .await;
  assert_eq!(bridge.render_slot("hero", &[]).await.as_deref(), Some("v1-stale"));
  fiber_v1.fiber().dispose().await.unwrap();
  let fiber_v2 = Context::new();
  rpc_unit(
    &rpc,
    &pcaller(50, &limits).with_context(fiber_v2.clone()),
    "register_slot_provider",
    &RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("v2-fresh".into()), priority: 10 },
  )
  .await;
  assert_eq!(bridge.render_slot("hero", &[]).await.as_deref(), Some("v2-fresh"));
  fiber_v2.fiber().dispose().await.unwrap();
  assert_eq!(bridge.slot_provider_count(), 0);
}
#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_disposal_and_paused_named_timeout_cleanup_deterministic() {
  let root = Context::new();
  let (fired, sentinel_notify) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
  let (fc, sc) = (Arc::clone(&fired), Arc::clone(&sentinel_notify));
  let _sub = root
    .on::<WasmEvent, _>(
      move |ev| {
        if ev.event_name == "app/sentinel" {
          sc.notify_one();
        } else {
          fc.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let svc = timer_rpc_service(root.clone());
  let allowed = sset(&["app/tick"]);
  let limits = WasmResourceLimits { max_active_timers: 3, min_timer_interval_ms: 10, ..Default::default() };
  let mk_sched = |delay_ms, repeat, ev: &str| ScheduleTimerRequest { delay_ms, repeat, event_name: ev.into(), payload: vec![] };
  let mk_named = |name: &str, kind| ScheduleNamedTimerRequest { name: name.into(), kind, policy: ConflictPolicy::Reject, event_name: "app/tick".into(), payload: vec![] };
  let fiber1 = Context::new();
  let plugin1 = WasmRpcCallerContext::for_plugin(10, Arc::clone(&allowed), &limits).with_context(fiber1.clone());
  rpc_unit(&svc, &plugin1, "schedule", &mk_sched(25, false, "app/tick")).await;
  rpc_unit(&svc, &plugin1, "schedule_cron", &ScheduleCronRequest { expression: "* * * * * *".into(), utc_offset_secs: 0, event_name: "app/tick".into(), payload: vec![] }).await;
  rpc_unit(&svc, &plugin1, "schedule_named", &mk_named("reload-job", NamedTimerKind::Interval { delay_ms: 25 })).await;
  fiber1.fiber().dispose().await.unwrap();
  let s1 = sentinel_notify.notified();
  tokio::pin!(s1);
  s1.as_mut().enable();
  rpc_unit(&svc, &WasmRpcCallerContext::host(), "schedule", &mk_sched(45, false, "app/sentinel")).await;
  tokio::time::advance(Duration::from_millis(45)).await;
  tokio::time::timeout(Duration::from_secs(2), s1).await.unwrap();
  assert_eq!(fired.load(Ordering::SeqCst), 0);
  assert!(rpc_empty_ok::<ListNamedTimersResponse>(&svc, &WasmRpcCallerContext::host(), "list_named").await.timers.is_empty());
  let fiber2 = Context::new();
  rpc_unit(
    &svc,
    &WasmRpcCallerContext::for_plugin(10, Arc::clone(&allowed), &limits).with_context(fiber2.clone()),
    "schedule_named",
    &mk_named("reload-job", NamedTimerKind::Interval { delay_ms: 5_000 }),
  )
  .await;
  fiber2.fiber().dispose().await.unwrap();
  let tight = WasmResourceLimits { max_active_timers: 1, min_timer_interval_ms: 10, ..Default::default() };
  let (plugin_a, plugin_b) = (WasmRpcCallerContext::for_plugin(20, Arc::clone(&allowed), &tight), WasmRpcCallerContext::for_plugin(21, allowed, &tight));
  rpc_unit(&svc, &plugin_a, "schedule_named", &mk_named("paused-oneshot", NamedTimerKind::Timeout { delay_ms: 40 })).await;
  assert!(rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &NamedTimerRequest { name: "paused-oneshot".into() }).await.paused);
  let paused_quota_err = rpc_err(&svc, &plugin_a, "schedule", &mk_sched(1_000, false, "app/tick")).await;
  assert!(paused_quota_err.contains("limit") || paused_quota_err.contains("quota") || paused_quota_err.contains("maximum"), "unexpected paused timer quota error: {paused_quota_err}");
  let s2 = sentinel_notify.notified();
  tokio::pin!(s2);
  s2.as_mut().enable();
  rpc_unit(&svc, &WasmRpcCallerContext::host(), "schedule", &mk_sched(55, false, "app/sentinel")).await;
  tokio::time::advance(Duration::from_millis(55)).await;
  tokio::time::timeout(Duration::from_secs(2), s2).await.unwrap();
  let removed = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      if rpc_empty_ok::<ListNamedTimersResponse>(&svc, &WasmRpcCallerContext::host(), "list_named").await.timers.is_empty() {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(removed && fired.load(Ordering::SeqCst) == 0);
  rpc_unit(&svc, &plugin_a, "schedule", &mk_sched(5_000, false, "app/tick")).await;
  rpc_unit(&svc, &plugin_b, "schedule_named", &mk_named("paused-oneshot", NamedTimerKind::Timeout { delay_ms: 5_000 })).await;
  root.fiber().dispose().await.unwrap();
}
#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_buffered_request_fails_fast_at_max_payload_bytes, async {
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n").await;
    std::future::pending::<()>().await;
  })
  .await;
  let rpc = loopback_http_rpc(&Context::new(), 5_000);
  let caller = plugin_caller(1, addr, &WasmResourceLimits { max_payload_bytes: 1024, ..Default::default() });
  let t0 = Instant::now();
  assert!(rpc_err(&rpc, &caller, "request", &HttpRpcRequest::get(format!("http://{addr}/huge")).timeout_ms(5_000)).await.contains("exceeds maximum allowed"));
  assert!(t0.elapsed() < Duration::from_secs(2));
  server_task.abort();
});
#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_repeated_fire_cancel_replace_cycles_and_fiber_disposal() {
  let root = Context::new();
  let fired_notify = Arc::new(Notify::new());
  let fc = Arc::clone(&fired_notify);
  let _sub = root
    .on::<WasmEvent, _>(
      move |_| {
        fc.notify_one();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let svc = timer_rpc_service(root.clone());
  let fiber = Context::new();
  let limits = WasmResourceLimits { max_active_timers: 2, min_timer_interval_ms: 1, ..Default::default() };
  let plugin = WasmRpcCallerContext::for_plugin(99, sset(&["app/tick"]), &limits).with_context(fiber.clone());
  let mk_sched = |delay_ms, repeat| ScheduleTimerRequest { delay_ms, repeat, event_name: "app/tick".into(), payload: vec![] };
  for _ in 0..30 {
    let sched: ScheduleTimerResponse = rpc_ok(&svc, &plugin, "schedule", &mk_sched(60_000, false)).await;
    assert!(rpc_ok::<_, CancelTimerResponse>(&svc, &plugin, "cancel", &CancelTimerRequest { timer_id: sched.timer_id }).await.cancelled);
  }
  let hot_req =
    ScheduleNamedTimerRequest { name: "hot-job".into(), kind: NamedTimerKind::Timeout { delay_ms: 60_000 }, policy: ConflictPolicy::Replace, event_name: "app/tick".into(), payload: vec![] };
  for _ in 0..30 {
    rpc_unit(&svc, &plugin, "schedule_named", &hot_req).await;
  }
  rpc_unit(&svc, &plugin, "cancel_named", &NamedTimerRequest { name: "hot-job".into() }).await;
  let fired = fired_notify.notified();
  tokio::pin!(fired);
  fired.as_mut().enable();
  rpc_unit(&svc, &plugin, "schedule", &mk_sched(5, false)).await;
  tokio::time::advance(Duration::from_millis(5)).await;
  tokio::time::timeout(Duration::from_secs(2), fired).await.unwrap();
  rpc_unit(&svc, &plugin, "schedule", &mk_sched(60_000, true)).await;
  rpc_unit(
    &svc,
    &plugin,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "final-job".into(), kind: NamedTimerKind::Interval { delay_ms: 60_000 }, policy: ConflictPolicy::Reject, event_name: "app/tick".into(), payload: vec![] },
  )
  .await;
  fiber.fiber().dispose().await.unwrap();
  assert!(rpc_empty_ok::<ListNamedTimersResponse>(&svc, &WasmRpcCallerContext::host(), "list_named").await.timers.is_empty());
  root.fiber().dispose().await.unwrap();
}
#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn ssr_render_template_rejects_deeply_nested_props_and_renders_shallow_props() {
  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  tpl_svc.register_template("hello.cordis", "<p>Hello {name}</p>").unwrap();
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let (_ssr_bridge, rpc) = crate::common::ssr_rpc_pair();
  let caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let mut deep_bytes = Vec::with_capacity(4 + 200 * 2);
  deep_bytes.extend_from_slice(&[1, 1, b'x']);
  for _ in 0..200 {
    deep_bytes.extend_from_slice(&[5, 1]);
  }
  deep_bytes.push(0);
  let err = rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "hello.cordis".into(), props: deep_bytes }).await;
  assert!(err.to_ascii_lowercase().contains("depth") || err.to_ascii_lowercase().contains("nesting"));
  let shallow_props = HashMap::from([("name".to_owned(), TemplateValue::String("Cordis".to_owned()))]);
  let resp: RenderTemplateResponse = rpc_ok(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "hello.cordis".into(), props: encode_postcard(&shallow_props).unwrap() }).await;
  assert!(resp.html.contains("Hello Cordis"));
  ctx.fiber().dispose().await.unwrap();
}
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_repeated_register_unregister_cycles_and_fiber_disposal() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let fiber = Context::new();
  let plugin = pcaller(77, &WasmResourceLimits { max_head_hooks_per_plugin: 2, ..Default::default() }).with_context(fiber.clone());
  for i in 0..40u32 {
    let hook: RegisterHeadHookResponse = rpc_ok(&rpc, &plugin, "register_head_hook", &RegisterHeadHookRequest { priority: i as i32, event_name: format!("ssr:head:{i}") }).await;
    assert!(rpc_ok::<_, UnregisterHeadHookResponse>(&rpc, &plugin, "unregister_head_hook", &UnregisterHeadHookRequest { hook_id: hook.hook_id }).await.removed);
    let slot: RegisterSlotProviderResponse =
      rpc_ok(&rpc, &plugin, "register_slot_provider", &RegisterSlotProviderRequest { priority: i as i32, slot_name: "banner".into(), source: SlotProviderSource::Text(format!("v{i}")) }).await;
    assert!(rpc_ok::<_, UnregisterSlotProviderResponse>(&rpc, &plugin, "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id: slot.slot_id }).await.removed);
  }
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (0, 0));
  for i in 0..2 {
    rpc_unit(&rpc, &plugin, "register_head_hook", &RegisterHeadHookRequest { priority: i, event_name: format!("live:head:{i}") }).await;
    rpc_unit(&rpc, &plugin, "register_slot_provider", &RegisterSlotProviderRequest { priority: i, slot_name: "footer".into(), source: SlotProviderSource::Text(format!("live-{i}")) }).await;
  }
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (2, 2));
  fiber.fiber().dispose().await.unwrap();
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (0, 0));
}
#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn ssr_render_template_enforces_template_namespace_bounds() {
  let root_ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  tpl_svc.register_template("tenant_b/Secret.cordis", "<p>tenant-b-secret</p>").unwrap();
  tpl_svc.register_template("tenant_a/components/Badge.cordis", "<span>{label}</span>").unwrap();
  tpl_svc.register_template("tenant_a/pages/Home.cordis", "---\nimport Badge from \"../components/Badge.cordis\";\n---\n<main><Badge label={tag} /><p>{user}</p></main>").unwrap();
  tpl_svc.register_template("tenant_a/pages/Leak.cordis", "---\nimport Secret from \"../../tenant_b/Secret.cordis\";\n---\n<section><Secret /></section>").unwrap();
  let _prov = root_ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let (_ssr_bridge, rpc) = crate::common::ssr_rpc_pair();
  let host_caller = WasmRpcCallerContext::host().with_context(root_ctx.clone());
  let host_resp: RenderTemplateResponse = rpc_ok(&rpc, &host_caller, "render_template", &RenderTemplateRequest { template_id: "tenant_a/pages/Leak.cordis".into(), props: vec![] }).await;
  assert_eq!(host_resp.html, "<section><p>tenant-b-secret</p></section>");
  let scoped_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let plugin_caller = pcaller(9, &WasmResourceLimits::default()).with_allowed_inject(sset(&["std:template"])).with_context(scoped_ctx);
  let ok_props = HashMap::from([("tag".to_owned(), TemplateValue::String("v1".to_owned())), ("user".to_owned(), TemplateValue::String("Ada".to_owned()))]);
  let ok_resp: RenderTemplateResponse =
    rpc_ok(&rpc, &plugin_caller, "render_template", &RenderTemplateRequest { template_id: "pages/Home.cordis".into(), props: encode_postcard(&ok_props).unwrap() }).await;
  assert_eq!(ok_resp.html, "<main><span>v1</span><p>Ada</p></main>");
  for bad_id in ["../tenant_b/Secret.cordis", "/tenant_b/Secret.cordis", "..\\tenant_b\\Secret.cordis", "tenant_b/Secret.cordis", "", "pages/Leak.cordis"] {
    let err = rpc_err(&rpc, &plugin_caller, "render_template", &RenderTemplateRequest { template_id: bad_id.into(), props: vec![] }).await;
    assert!(!err.contains("tenant-b-secret"), "error leaked secret for `{bad_id}`: {err}");
  }
  root_ctx.fiber().dispose().await.unwrap();
}
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_rejects_reentrant_render_fragment_immediately() {
  fn build_reentrant_plugin_wasm(reg_method: &str, reg_payload: &[u8], next_slot: Option<&str>, head_mode: bool) -> Vec<u8> {
    let ok_leaf = encode_postcard(&"LEAF".to_owned()).unwrap();
    let ok_pass = if head_mode { encode_postcard(&vec![SsrHeadElement::Meta { name: "description".into(), content: "PASSED".into() }]).unwrap() } else { encode_postcard(&"OK".to_owned()).unwrap() };
    let ok_rej = if head_mode {
      encode_postcard(&vec![SsrHeadElement::Meta { name: "description".into(), content: "REENTRY_REJECTED".into() }]).unwrap()
    } else {
      encode_postcard(&"REENTRY_REJECTED".to_owned()).unwrap()
    };
    let (next_req, on_call_body) = match next_slot {
      Some(next) => {
        let req = encode_postcard(&RenderFragmentRequest { path: "/reenter".into(), fragment: next.into(), props: vec![] }).unwrap();
        let body = format!(
          "(call $call (i32.const 512) (i32.const 3) (i32.const 560) (i32.const 15) (i32.const 1536) (i32.const {}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0)) (then (i32.store (i32.const 260) (i32.const 2560)) (i32.store (i32.const 264) (i32.const {}))) (else (i32.store (i32.const 260) (i32.const 3072)) (i32.store (i32.const 264) (i32.const {})))) (i32.const 256)",
          req.len(),
          ok_pass.len(),
          ok_rej.len()
        );
        (req, body)
      }
      None => (vec![], format!("(i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)", ok_leaf.len())),
    };
    let esc = crate::common::wasm_helpers::escape_wat_bytes;
    let impl_body = format!(
      "(data (i32.const 512) \"ssr\") (data (i32.const 520) \"{reg_method}\") (data (i32.const 560) \"render_fragment\") (data (i32.const 1024) \"{}\") (data (i32.const 1536) \"{}\") (data (i32.const 2048) \"{}\") (data (i32.const 2560) \"{}\") (data (i32.const 3072) \"{}\") (func (export \"apply\") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const {}) (i32.const 1024) (i32.const {}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export \"on-event\") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export \"on-call\") (param i32 i32 i32 i32 i32 i32) (result i32) {on_call_body}) (func (export \"dispose\"))",
      esc(reg_payload),
      esc(&next_req),
      esc(&ok_leaf),
      esc(&ok_pass),
      esc(&ok_rej),
      reg_method.len(),
      reg_payload.len()
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &impl_body)
  }
  let ctx = Context::new();
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let _prov = ctx.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();
  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits::default()).with_allowed_inject([SERVICE_SSR]);
  let leaf_obs = cordis_package_wasm::WasmPluginObserver::new();
  let reg_outer = encode_postcard(&RegisterSlotProviderRequest { slot_name: "slot_outer".into(), priority: 0, source: SlotProviderSource::Event("render".into()) }).unwrap();
  let reg_leaf = encode_postcard(&RegisterSlotProviderRequest { slot_name: "slot_leaf".into(), priority: 0, source: SlotProviderSource::Event("render".into()) }).unwrap();
  let reg_head = encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap();
  let f_outer = crate::common::mount_wasm_bytes(&ctx, &loader, "ssr-outer", build_reentrant_plugin_wasm("register_slot_provider", &reg_outer, Some("slot_leaf"), false), &[SERVICE_SSR]).await;
  let f_leaf = crate::common::mount_wasm_bytes_with(
    &ctx,
    &loader,
    "ssr-leaf",
    build_reentrant_plugin_wasm("register_slot_provider", &reg_leaf, None, false),
    cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_SSR]), manifest: None, observer: Some(leaf_obs.clone()) },
  )
  .await;
  let f_head = crate::common::mount_wasm_bytes(&ctx, &loader, "ssr-head", build_reentrant_plugin_wasm("register_head_hook", &reg_head, Some("slot_leaf"), true), &[SERVICE_SSR]).await;
  assert_eq!((bridge.slot_provider_count(), bridge.head_hook_count()), (2, 1));
  let outer_resp: RenderFragmentResponse =
    rpc_ok(&rpc, &WasmRpcCallerContext::host(), "render_fragment", &RenderFragmentRequest { path: "/outer".into(), fragment: "slot_outer".into(), props: vec![] }).await;
  assert_eq!(outer_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("REENTRY_REJECTED".into())]));
  assert_eq!(outer_resp.head, vec![SsrHeadElement::Meta { name: "description".into(), content: "REENTRY_REJECTED".into() }]);
  assert_eq!(leaf_obs.snapshot().invocation_count, 0);
  let leaf_resp: RenderFragmentResponse =
    rpc_ok(&rpc, &WasmRpcCallerContext::host(), "render_fragment", &RenderFragmentRequest { path: "/leaf".into(), fragment: "slot_leaf".into(), props: vec![] }).await;
  assert_eq!(leaf_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("LEAF".into())]));
  assert_eq!(leaf_obs.snapshot().invocation_count, 1);
  for f in [f_head, f_leaf, f_outer] {
    f.dispose().await.unwrap();
  }
  assert_eq!((bridge.slot_provider_count(), bridge.head_hook_count()), (0, 0));
}
#[cfg(all(feature = "ssr", feature = "server", feature = "timer"))]
#[tokio::test]
async fn secondary_prewarm_apply_deduplicates_ssr_server_and_timer_registrations() {
  let head_req = encode_postcard(&RegisterHeadHookRequest { priority: 5, event_name: "on_head".into() }).unwrap();
  let slot_req = encode_postcard(&RegisterSlotProviderRequest { slot_name: "banner".into(), priority: 1, source: SlotProviderSource::Text("hello".into()) }).unwrap();
  let route_req = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/dedup".into(), event_name: "on_route".into() }).unwrap();
  let timer_req = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "tick".into(), payload: vec![] }).unwrap();
  let wasm = crate::common::build_apply_calls_wasm(
    &[(SERVICE_SSR, "register_head_hook", &head_req), (SERVICE_SSR, "register_slot_provider", &slot_req), (SERVICE_SERVER, "register_route", &route_req), (SERVICE_TIMER, "schedule", &timer_req)],
    &[],
    true,
  );
  let ctx = Context::new();
  let (ssr_bridge, route_registry) = (SsrBridge::new(), ServerRouteRegistry::new());
  let _p1 = ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(ssr_bridge.clone()))).unwrap();
  let _p2 = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(route_registry.clone()))).unwrap();
  let _p3 = ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone()))).unwrap();
  let limits = WasmResourceLimits { max_concurrent_instances: Some(2), max_head_hooks_per_plugin: 1, max_routes_per_plugin: 1, max_active_timers: 1, ..Default::default() };
  let mut man = WasmPluginManifest::new("prewarm-dedup");
  man.inject = [SERVICE_SSR, SERVICE_SERVER, SERVICE_TIMER].into_iter().map(str::to_owned).collect();
  man.allowed_events.insert("tick".into());
  let loader = crate::common::allow_unsigned_loader_with_limits(limits).with_allowed_inject([SERVICE_SSR, SERVICE_SERVER, SERVICE_TIMER]).with_allowed_events(["tick"]);
  let fiber =
    crate::common::mount_wasm_bytes_with(&ctx, &loader, "prewarm-dedup", wasm, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man), observer: None }).await;
  assert_eq!((ssr_bridge.head_hook_count(), ssr_bridge.slot_provider_count(), route_registry.route_count()), (1, 1, 1));
  fiber.dispose().await.unwrap();
  assert_eq!((ssr_bridge.head_hook_count(), ssr_bridge.slot_provider_count(), route_registry.route_count()), (0, 0, 0));
  let vars = VariablesStore::new().with_provider(|_, k| k.starts_with("dyn_").then(|| format!("val:{k}")));
  vars.set("dyn_a", "override_a");
  vars.set("static_b", "b");
  let caller = pcaller(42, &WasmResourceLimits::default()).with_allowed_variables(sset(&["dyn_a", "dyn_c", "static_b", "missing_d"]));
  assert_eq!(vars.list_keys(&caller), vec!["dyn_a".to_owned(), "dyn_c".to_owned(), "static_b".to_owned()]);
}
#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn declarative_template_intercepts_and_injects_confine_wasm_plugins_and_redact_errors() {
  let obj = |entries: Vec<(&str, ConfigValue)>| ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());
  assert_eq!(parse_template_intercept(&cfg_val!("tenant_a")).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  assert_eq!(parse_template_intercept(&cfg_val!("  tenant_a/sub  ")).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a/sub".into()) });
  assert_eq!(parse_template_intercept(&obj(vec![("namespace", cfg_val!("tenant_a"))])).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  assert_eq!(parse_template_intercept(&obj(vec![("required", cfg_val!(true)), ("namespace", cfg_val!("tenant_a"))])).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  for (bad, expected) in [
    (ConfigValue::String(String::new()), "namespace must not be empty"),
    (cfg_val!("   \t\n "), "namespace must not be empty"),
    (cfg_val!("/tenant_a"), "invalid intercept.template:"),
    (cfg_val!("tenant_a\0evil"), "invalid intercept.template:"),
    (cfg_val!("tenant_a\\sub"), "invalid intercept.template:"),
    (cfg_val!("../tenant_b"), "invalid intercept.template:"),
    (cfg_val!("tenant_a/../tenant_b"), "invalid intercept.template:"),
    (cfg_val!("."), "invalid namespace path"),
    (obj(vec![]), "namespace must be a non-empty string"),
    (obj(vec![("namespace", cfg_val!(null))]), "namespace must be a non-empty string"),
    (obj(vec![("namespace", cfg_val!(42))]), "namespace must be a string, got number"),
    (cfg_val!(null), "expected string or object"),
    (cfg_val!(true), "expected string or object"),
    (cfg_val!(7), "expected string or object"),
    (cfg_val!(["tenant_a"]), "expected string or object"),
  ] {
    let err = parse_template_intercept(&bad).unwrap_err().to_string();
    assert!(err.contains(expected), "expected {expected:?} for {bad:?}, got: {err}");
  }
  let dir = TestProject::new("decl-tpl-wasm");
  for (f, tid) in [("ok.wasm", "pages/Home.cordis"), ("cross.wasm", "../tenant_b/Secret.cordis"), ("direct_b.wasm", "tenant_b/Secret.cordis"), ("leak.wasm", "pages/Leak.cordis")] {
    dir.write_file(f, build_render_template_wasm(&RenderTemplateRequest { template_id: tid.into(), props: vec![] }));
  }
  let configs = [
    (
      "intercept-obj",
      "- id: p-ok\n  name: ./ok.wasm\n  inject: [ssr, probe]\n  intercept:\n    std:template:\n      namespace: tenant_a\n- id: p-cross\n  name: ./cross.wasm\n  inject: [ssr, probe]\n  intercept:\n    std:template:\n      namespace: tenant_a\n- id: p-direct-b\n  name: ./direct_b.wasm\n  inject: [ssr, probe]\n  intercept:\n    std:template: tenant_a\n- id: p-leak\n  name: ./leak.wasm\n  inject: [ssr, probe]\n  intercept:\n    std:template: tenant_a\n",
    ),
    (
      "inject-obj",
      "- id: p-ok\n  name: ./ok.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template:\n      namespace: tenant_a\n- id: p-cross\n  name: ./cross.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template:\n      namespace: tenant_a\n- id: p-direct-b\n  name: ./direct_b.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template: tenant_a\n- id: p-leak\n  name: ./leak.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template: tenant_a\n",
    ),
  ];
  for (label, yml) in configs {
    let ctx = Context::new();
    let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
    tpl_svc.register_template("tenant_a/pages/Home.cordis", "<p>hello-tenant-a</p>").unwrap();
    tpl_svc.register_template("tenant_b/Secret.cordis", "<p>tenant-b-secret</p>").unwrap();
    tpl_svc.register_template("tenant_a/pages/Leak.cordis", "---\nimport Secret from \"../../tenant_b/Secret.cordis\";\n---\n<Secret />").unwrap();
    let _p_tpl = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
    let (_ssr_bridge, _p_ssr) = crate::common::provide_ssr_bridge(&ctx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let _p_probe = ctx.provide_named("probe", Arc::new(make_template_probe(Arc::clone(&recorded)))).unwrap();
    let yml_name = format!("{label}.yml");
    dir.write_file(&yml_name, yml);
    let (fs, _mount) = dir.local_fs();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
      .unwrap()
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_module_root(dir.path())
      .with_allowed_inject([SERVICE_SSR, "probe", "std:template"]);
    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: yml_name, ..Default::default() }, ComponentMap::new(), loader).await.unwrap();
    inc.settle().await.unwrap();
    let results = recorded.lock().unwrap().clone();
    let ok_htmls: Vec<&str> = results.iter().filter_map(|r| r.as_ref().ok().map(String::as_str)).collect();
    let errs: Vec<&str> = results.iter().filter_map(|r| r.as_ref().err().map(String::as_str)).collect();
    assert_eq!(ok_htmls, vec!["<p>hello-tenant-a</p>"]);
    assert_eq!(errs, vec!["TEMPLATE_NOT_FOUND"; 3]);
    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }
  assert_bad_decl_fails_closed(
    &dir,
    &[
      ("bad-template-intercept", "- id: c1\n  name: probe-comp\n  intercept:\n    std:template: ../escape\n", "namespace"),
      ("bad-template-inject-empty", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      namespace: \"\"\n", "namespace must not be empty"),
      ("bad-template-inject-type", "- id: c1\n  name: probe-comp\n  inject:\n    std:template: 123\n", "expected string or object"),
      ("bad-fs-inject-perm", "- id: c1\n  name: probe-comp\n  inject:\n    std:fs:\n      permissions: bogus_perm\n", "unknown permission"),
      ("bad-fs-inject-type", "- id: c1\n  name: probe-comp\n  inject:\n    std:fs: 123\n", "expected null, string, or object"),
    ],
  )
  .await;
}
#[test]
fn kv_zero_ttl_deletes_without_inserting_or_charging_quota_and_list_keys_matches_exact_postcard_varints() {
  let store = KvStore::new().with_max_keys_per_store(1).with_max_total_keys(1);
  store.set("s".into(), "k1".into(), b"41".to_vec(), None).unwrap();
  assert_eq!(store.total_keys(), 1);
  store.set("s".into(), "k2".into(), b"ignored".to_vec(), Some(0)).unwrap();
  assert_eq!((store.total_keys(), store.expiry_heap_len()), (1, 0));
  assert_eq!(store.increment("s".into(), "k1".into(), 1, Some(0)).unwrap(), 42);
  assert_eq!((store.get("s", "k1"), store.total_keys(), store.total_bytes(), store.expiry_heap_len()), (None, 0, 0, 0));
  store.set("s".into(), "k1".into(), b"hello".to_vec(), None).unwrap();
  store.set("s".into(), "k1".into(), b"new".to_vec(), Some(0)).unwrap();
  assert_eq!((store.get("s", "k1"), store.total_keys(), store.expiry_heap_len()), (None, 0, 0));
  assert_eq!(store.increment("missing".into(), "c".into(), 7, Some(0)).unwrap(), 7);
  assert_eq!(store.total_keys(), 0);
  let (big_store, long_key) = (KvStore::new(), "k".repeat(130));
  big_store.set("long".into(), long_key.clone(), b"1".to_vec(), None).unwrap();
  let exact_long = encode_postcard(&KvListKeysResponse { keys: vec![long_key.clone()] }).unwrap().len();
  assert_eq!(exact_long, 1 + 2 + 130);
  assert_eq!(big_store.list_keys_bounded("long", None, exact_long).unwrap(), vec![long_key]);
  assert!(big_store.list_keys_bounded("long", None, exact_long - 1).unwrap_err().contains("exceeds maximum allowed"));
  let (many_store, mut expected_many) = (KvStore::new(), Vec::new());
  for i in 0..130 {
    let k = format!("k{i:03}");
    many_store.set("many".into(), k.clone(), b"v".to_vec(), None).unwrap();
    expected_many.push(k);
  }
  let exact_many = encode_postcard(&KvListKeysResponse { keys: expected_many.clone() }).unwrap().len();
  assert_eq!(exact_many, 2 + 130 * (1 + 4));
  assert_eq!(many_store.list_keys_bounded("many", None, exact_many).unwrap(), expected_many);
  assert!(many_store.list_keys_bounded("many", None, exact_many - 1).unwrap_err().contains("exceeds maximum allowed"));
}
#[cfg(unix)]
#[tokio::test]
async fn wasm_fs_scope_confines_policy_rejects_symlink_fs_root_and_does_not_cache_uncanonicalized() {
  let dir = TestProject::new("wasm-fs-confinement");
  let (ws_dir, outside_dir) = (dir.path().join("ws"), dir.path().join("outside"));
  let inside_dir = ws_dir.join("real_sub");
  std::fs::create_dir_all(&inside_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  symlink(&inside_dir, ws_dir.join("link_inside")).unwrap();
  symlink(&outside_dir, ws_dir.join("link_outside")).unwrap();
  symlink(outside_dir.join("missing"), ws_dir.join("link_dangling")).unwrap();
  symlink(outside_dir.join("dangling_leaf.txt"), inside_dir.join("dangling_leaf")).unwrap();
  let ws_url = Url::from_directory_path(&ws_dir).unwrap();
  let fs = Fs::with_base_url(ws_url.clone()).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let base_scope = WasmFsScope::new(fs.clone(), ws_url).unwrap();
  assert!(base_scope.fs().policy().is_some());
  for bad_root in ["link_inside", "link_outside", "link_dangling"] {
    assert_err_contains(base_scope.sub_scope_async(bad_root).await, "symlink");
  }
  assert!(!base_scope.sub_scope_async("lazy_dir").await.unwrap().is_canonicalized());
  let rpc = fs_rpc_service(base_scope.clone());
  let limits = WasmResourceLimits::default();
  let lazy_caller = pcaller(1, &limits).with_fs_root(Some("swapped_lazy".into()));
  let missing_err = rpc_err(&rpc, &lazy_caller, "stat", &cordis_package_sdk::fs::StatRequest { path: "missing.txt".into() }).await;
  assert!(missing_err.contains("not found") || missing_err.contains("No such file") || missing_err.contains("missing"), "unexpected missing stat error: {missing_err}");
  symlink(&outside_dir, ws_dir.join("swapped_lazy")).unwrap();
  assert!(rpc_err(&rpc, &lazy_caller, "write_file", &FsWriteFileRequest { path: "pwn.txt".into(), data: b"x".to_vec() }).await.contains("symlink"));
  assert!(!outside_dir.join("pwn.txt").exists());
  let real_sub = base_scope.sub_scope_async("real_sub").await.unwrap();
  assert!(real_sub.is_canonicalized());
  let dangling_err = real_sub.resolve_canonical_for_write("dangling_leaf").await.unwrap_err();
  assert!(dangling_err.contains("escapes sandbox root") || dangling_err.contains("dangling symlink"), "unexpected error: {dangling_err}");
  let uncanon_scope = WasmFsScope::new(fs, Url::from_directory_path(dir.path().join("does_not_exist")).unwrap()).unwrap();
  assert!(uncanon_scope.resolve_canonical_for_write("a.txt").await.unwrap_err().contains("uncanonicalized"));
  let valid_caller = pcaller(2, &limits).with_fs_root(Some("real_sub".into()));
  rpc_unit(&rpc, &valid_caller, "mkdir", &FsMkdirRequest { path: "ok_dir".into(), recursive: true }).await;
  assert!(inside_dir.join("ok_dir").is_dir());
}
#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test(flavor = "current_thread")]
async fn ssr_render_template_offloads_to_blocking_pool_and_redacts_all_error_variants() {
  let ctx = Context::new();
  let mut cfg = TemplateConfig::default();
  cfg.limits.max_loop_iterations = 8;
  cfg.limits.max_fuel = 200;
  let tpl_svc = Arc::new(TemplateService::with_config(cfg));
  for (name, src) in [
    ("ok.cordis", "<p>{name}</p>"),
    ("unknown_fn.cordis", "<p>{secret_internal_host_fn(1)}</p>"),
    ("loop_limit.cordis", "{#each items as x}{x}{/each}"),
    ("type_err.cordis", "<p>{1 - \"bad\"}</p>"),
    ("arith_err.cordis", "<p>{1 / 0}</p>"),
  ] {
    tpl_svc.register_template(name, src).unwrap();
  }
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let rpc = ssr_rpc_service(SsrBridge::new());
  let caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "nope.cordis".into(), props: vec![] }).await, "TEMPLATE_NOT_FOUND");
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "unknown_fn.cordis".into(), props: vec![] }).await, "template eval error: host function not allowlisted");
  let loop_props = HashMap::from([("items".to_owned(), TemplateValue::List((0..20).map(TemplateValue::Int).collect()))]);
  let loop_err = rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "loop_limit.cordis".into(), props: encode_postcard(&loop_props).unwrap() }).await;
  assert!((loop_err == "template eval error: loop limit exceeded" || loop_err == "template eval error: fuel exhausted") && !loop_err.contains("limit:"));
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "type_err.cordis".into(), props: vec![] }).await, "template eval error: type mismatch");
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "arith_err.cordis".into(), props: vec![] }).await, "template eval error: arithmetic error");
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "ok.cordis".into(), props: vec![0xff, 0xff] }).await, "template props decode error");
  let mut valid_props = encode_postcard(&HashMap::<String, TemplateValue>::new()).unwrap();
  valid_props.push(0xAA);
  assert_eq!(rpc_err(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "ok.cordis".into(), props: valid_props }).await, "template props trailing bytes rejected");
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let (entered_tx, release_rx) = (Mutex::new(Some(entered_tx)), Mutex::new(release_rx));
  tpl_svc.register_host_fn("gate", move |_| {
    if let Some(tx) = entered_tx.lock().unwrap().take() {
      let _ = tx.send(());
    }
    release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4)).unwrap();
    Ok(TemplateValue::String("released".into()))
  });
  tpl_svc.register_template("gated.cordis", "res={gate()}").unwrap();
  let req_bytes = encode_postcard(&RenderTemplateRequest { template_id: "gated.cordis".into(), props: vec![] }).unwrap();
  let (render_res, sibling_res) = tokio::time::timeout(Duration::from_secs(4), async {
    tokio::join!(rpc.call_with_context(&caller, "render_template", req_bytes), async {
      entered_rx.await.unwrap();
      release_tx.send(()).unwrap();
      123u32
    })
  })
  .await
  .unwrap();
  assert_eq!(decode_postcard::<RenderTemplateResponse>(&render_res.unwrap()).unwrap().html, "res=released");
  assert_eq!(sibling_res, 123);
  ctx.fiber().dispose().await.unwrap();
}
#[cfg(all(feature = "ssr", feature = "template", feature = "hmr"))]
#[tokio::test]
async fn optional_template_inject_starts_when_absent_confines_wasm_when_present_and_fails_closed() {
  let dir = TestProject::new("opt-tpl-wasm");
  for (f, tid) in [("ok.wasm", "pages/Home.cordis"), ("cross.wasm", "../tenant_b/Secret.cordis"), ("direct_b.wasm", "tenant_b/Secret.cordis")] {
    dir.write_file(f, build_render_template_wasm(&RenderTemplateRequest { template_id: tid.into(), props: vec![] }));
  }
  dir.write_file("cordis.yml", "- id: p-ok\n  name: ./ok.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template:\n      required: false\n      namespace: tenant_a\n- id: p-cross\n  name: ./cross.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template:\n      required: false\n      namespace: tenant_a\n- id: p-direct-b\n  name: ./direct_b.wasm\n  inject:\n    ssr: true\n    probe: true\n    std:template:\n      required: false\n      namespace: tenant_a\n");
  let make_loader = || {
    WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
      .unwrap()
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_module_root(dir.path())
      .with_allowed_inject([SERVICE_SSR, "probe", "std:template"])
  };
  {
    let ctx = Context::new();
    let (_ssr_bridge, _p_ssr) = crate::common::provide_ssr_bridge(&ctx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let _p_probe = ctx.provide_named("probe", Arc::new(make_template_probe(Arc::clone(&recorded)))).unwrap();
    let (fs, _mount) = dir.local_fs();
    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), make_loader()).await.unwrap();
    inc.settle().await.unwrap();
    let results = recorded.lock().unwrap().clone();
    assert!(results.len() == 3 && results.iter().all(Result::is_err));
    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }
  {
    let ctx = Context::new();
    let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
    tpl_svc.register_template("tenant_a/pages/Home.cordis", "<p>opt-tenant-a</p>").unwrap();
    tpl_svc.register_template("tenant_b/Secret.cordis", "<p>opt-tenant-b-secret</p>").unwrap();
    let _p_tpl = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
    let (_ssr_bridge, _p_ssr) = crate::common::provide_ssr_bridge(&ctx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let _p_probe = ctx.provide_named("probe", Arc::new(make_template_probe(Arc::clone(&recorded)))).unwrap();
    let (fs, _mount) = dir.local_fs();
    let loader = make_loader();
    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader.clone()).await.unwrap();
    inc.settle().await.unwrap();
    let results = recorded.lock().unwrap().clone();
    assert_eq!(results.iter().filter_map(|r| r.as_ref().ok().map(String::as_str)).collect::<Vec<_>>(), vec!["<p>opt-tenant-a</p>"]);
    assert_eq!(results.iter().filter_map(|r| r.as_ref().err().map(String::as_str)).collect::<Vec<_>>(), vec!["TEMPLATE_NOT_FOUND", "TEMPLATE_NOT_FOUND"]);
    let direct_b_path = dir.path().join("direct_b.wasm");
    let active = inc.wasm_plugins().get(&direct_b_path).unwrap();
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader);
    hmr.register_with_reload_context(&active.path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), active.reload_context.clone()).unwrap();
    recorded.lock().unwrap().clear();
    std::fs::write(&direct_b_path, build_render_template_wasm(&RenderTemplateRequest { template_id: "tenant_b/Secret.cordis".into(), props: vec![0x00] })).unwrap();
    assert!(matches!(hmr.reload_path(&direct_b_path).await, ReloadEvent::Reloaded { .. }));
    assert_eq!(*recorded.lock().unwrap(), vec![Err("TEMPLATE_NOT_FOUND".to_owned())]);
    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }
  assert_bad_decl_fails_closed(
    &dir,
    &[
      ("bad-opt-tpl-escape", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      namespace: ../tenant_b\n", "namespace"),
      ("bad-opt-tpl-empty", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      namespace: \"\"\n", "namespace must not be empty"),
      ("bad-opt-tpl-missing-ns", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      typo: tenant_a\n", "unknown field"),
    ],
  )
  .await;
}
crate::common::mt_test!(native_runtime_fs_root_ceiling_confines_std_fs_and_denies_escapes_or_omitted_root, async {
  let build_fs_probe_wasm = |svc_name: &str| -> Vec<u8> {
    let impl_body = format!(
      "(data (i32.const 512) \"fs\") (data (i32.const 528) \"read_file\") (data (i32.const 560) \"{}\") (func (export \"apply\") (param i32 i32) (result i32) (call $provide (i32.const 560) (i32.const {}) (i32.const 256)) (i32.const 256)) (func (export \"on-event\") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export \"on-call\") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32) (call $call (i32.const 512) (i32.const 2) (i32.const 528) (i32.const 9) (local.get $p_ptr) (local.get $p_len) (i32.const 256)) (i32.const 256)) (func (export \"dispose\"))",
      crate::common::wasm_helpers::escape_wat_bytes(svc_name.as_bytes()),
      svc_name.len()
    );
    build_guest_component_wasm(HostImports { call: true, provide: true, emit: false, log: false }, 1, 4096, &impl_body)
  };
  let tmp = TestProject::new("native-rt-fs-ceiling");
  tmp.write_file("data/allowed.txt", b"confined-ok");
  tmp.write_file("secret.txt", b"outside-secret");
  tmp.write_file("fs_confined.wasm", build_fs_probe_wasm("fs_confined"));
  tmp.write_file("fs_unrooted.wasm", build_fs_probe_wasm("fs_unrooted"));
  let cfg_path = tmp.write_file("cordis.yml", "- id: fs-confined\n  name: ./fs_confined.wasm\n  inject: [\"fs\"]\n  fs_root: data\n  allowed_provides: [fs_confined]\n- id: fs-unrooted\n  name: ./fs_unrooted.wasm\n  inject: [\"fs\"]\n  allowed_provides: [fs_unrooted]\n");
  let mut default_cfg =
    WorkerConfig { base_url: Some(tmp.path().to_string_lossy().into()), path: cfg_path.to_string_lossy().into(), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() };
  let default_rt = boot_runtime(&default_cfg).await;
  assert_eq!(default_rt.wasm_loader().fs_root(), None);
  let default_err =
    default_rt.ctx().service_named::<WasmRpcService>("fs_confined").unwrap().call("read", encode_postcard(&FsReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.unwrap_err();
  assert!(default_err.contains("fs_root") || default_err.contains("denied"));
  default_rt.shutdown().await;
  let mut dot_cfg = default_cfg.clone();
  dot_cfg.wasm_fs_root = Some(".".into());
  assert_err_contains(crate::common::try_boot_runtime(&dot_cfg).await, "unconfined workspace root");
  default_cfg.wasm_fs_root = Some("data".into());
  let rt = boot_runtime(&default_cfg).await;
  assert_eq!(rt.wasm_loader().fs_root(), Some("data"));
  let (confined_svc, unrooted_svc) = (rt.ctx().service_named::<WasmRpcService>("fs_confined").unwrap(), rt.ctx().service_named::<WasmRpcService>("fs_unrooted").unwrap());
  let ok_resp: FsReadFileResponse = decode_postcard(&confined_svc.call("read", encode_postcard(&FsReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(ok_resp.data, b"confined-ok");
  assert!(!confined_svc.call("read", encode_postcard(&FsReadFileRequest { path: "../secret.txt".into() }).unwrap()).await.unwrap_err().contains("outside-secret"));
  let denied_err = unrooted_svc.call("read", encode_postcard(&FsReadFileRequest { path: "data/allowed.txt".into() }).unwrap()).await.unwrap_err();
  assert!(denied_err.contains("fs_root") || denied_err.contains("denied"));
  rt.shutdown().await;
});
#[cfg(all(feature = "ssr", feature = "template"))]
crate::common::mt_test!(ssr_render_template_redacts_cancelled_and_cancels_blocking_task_on_drop, async {
  assert_eq!(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()).redacted_message(), "template eval error: cancelled");
  let ctx = Context::new();
  let tpl = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let calls = Arc::new(AtomicUsize::new(0));
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let (entered_tx, release_rx, calls_fn) = (Mutex::new(Some(entered_tx)), Mutex::new(release_rx), Arc::clone(&calls));
  tpl.register_host_fn("step", move |_| {
    let idx = calls_fn.fetch_add(1, Ordering::AcqRel);
    if idx == 0 {
      if let Some(tx) = entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4)).unwrap();
    }
    Ok(TemplateValue::Int(idx as i64))
  });
  tpl.register_template("loop.cordis", "{#each items as a}{step(a)}{/each}").unwrap();
  tpl.register_template("ok.cordis", "hi {name}").unwrap();
  let _prov = ctx.provide(Arc::clone(&tpl)).unwrap();
  let rpc = ssr_rpc_service(SsrBridge::new());
  let caller = WasmRpcCallerContext::host().with_context(ctx);
  let loop_props = HashMap::from([("items".to_owned(), TemplateValue::List((0..500).map(TemplateValue::Int).collect()))]);
  let payload = encode_postcard(&RenderTemplateRequest { template_id: "loop.cordis".into(), props: encode_postcard(&loop_props).unwrap() }).unwrap();
  let (rpc_c, caller_c) = (rpc.clone(), caller.clone());
  let handle = tokio::spawn(async move { rpc_c.call_with_context(&caller_c, "render_template", payload).await });
  tokio::time::timeout(Duration::from_secs(4), entered_rx).await.unwrap().unwrap();
  handle.abort();
  assert!(handle.await.unwrap_err().is_cancelled());
  let _ = release_tx.send(());
  let ok_props = HashMap::from([("name".to_owned(), TemplateValue::String("cordis".into()))]);
  let resp: RenderTemplateResponse = rpc_ok(&rpc, &caller, "render_template", &RenderTemplateRequest { template_id: "ok.cordis".into(), props: encode_postcard(&ok_props).unwrap() }).await;
  assert_eq!(resp.html, "hi cordis");
  assert!((1..=2).contains(&calls.load(Ordering::Acquire)));
});
#[cfg(feature = "server")]
#[tokio::test]
async fn server_rpc_route_prefix_isolation_blocks_reserved_traversal_and_unscoped_paths() {
  let plugin = pcaller(10, &WasmResourceLimits { max_routes_per_plugin: 4, ..Default::default() });
  let host = WasmRpcCallerContext::host();
  let rpc = server_rpc_service(ServerRouteRegistry::new());
  let reg = |path: &str| RegisterRouteRequest { method: "GET".into(), path: path.into(), event_name: "on_req".into() };
  for bad_path in ["/hmr", "/hmr/events", "/hmr/client.js", "/HMR/reload", "/api/../hmr", "/api/%2e%2e/hmr", "api/no-leading-slash", "/api?q=1", "/api#frag", "/api\0null", ""] {
    let err = rpc_err(&rpc, &plugin, "register_route", &reg(bad_path)).await;
    assert!(err.contains("reserved") || err.contains("invalid") || err.contains("traversal") || err.contains("percent-encoded"));
  }
  let host_resp: RegisterRouteResponse = rpc_ok(&rpc, &host, "register_route", &RegisterRouteRequest { method: "GET".into(), path: "/hmr/custom".into(), event_name: "on_hmr".into() }).await;
  assert!(host_resp.route_id > 0);
  rpc_unit(&rpc, &host, "unregister_route", &UnregisterRouteRequest { route_id: host_resp.route_id }).await;
  let scoped = ServerRouteRegistry::new().with_allowed_route_prefixes(["/plugins/"]).with_reserved_route_prefixes(["/hmr", "/internal"]);
  let scoped_rpc = server_rpc_service(scoped.clone());
  for good in ["/plugins", "/plugins/hello", "/plugins/v1/status"] {
    let resp: RegisterRouteResponse = rpc_ok(&scoped_rpc, &plugin, "register_route", &reg(good)).await;
    rpc_unit(&scoped_rpc, &plugin, "unregister_route", &UnregisterRouteRequest { route_id: resp.route_id }).await;
  }
  for denied in ["/plugins-evil/foo", "/other", "/internal/health", "/hmr/events"] {
    let err = rpc_err(&scoped_rpc, &plugin, "register_route", &reg(denied)).await;
    assert!(err.contains("reserved") || err.contains("allowed route prefixes"));
  }
  let child_ctx = Context::new();
  let fcaller = pcaller(77, &WasmResourceLimits { max_routes_per_plugin: 1, ..Default::default() }).with_context(child_ctx.clone());
  rpc_unit(&scoped_rpc, &fcaller, "register_route", &reg("/plugins/owned")).await;
  assert_eq!(scoped.route_count(), 1);
  assert!(rpc_err(&scoped_rpc, &fcaller, "register_route", &reg("/plugins/second")).await.contains("route limit exceeded"));
  child_ctx.fiber().dispose().await.unwrap();
  assert_eq!(scoped.route_count(), 0);
}
#[cfg(feature = "http")]
crate::common::mt_test!(http_stream_upload_enforces_cumulative_byte_limit_and_releases_slot, async {
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf).await {
      if n == 0 {
        break;
      }
    }
  })
  .await;
  let http = Arc::new(Http::register(&Context::new(), HttpConfig::default()).unwrap());
  let policy = WasmHttpPolicy { block_private_ips: false, allow_loopback: true, max_redirects: 0, default_timeout_ms: 5_000, max_timeout_ms: 5_000 };
  let rpc = http_client_rpc_service_with_upload_limit(http, policy, 1024);
  let caller = plugin_caller(42, addr, &WasmResourceLimits { max_open_http_streams: 1, max_payload_bytes: 512, ..Default::default() });
  let open_req = HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr}/upload"), headers: vec![].into(), timeout_ms: Some(5_000) };
  let open_resp: HttpStreamRequestOpenResponse = rpc_ok(&rpc, &caller, "stream_request_open", &open_req).await;
  for _ in 0..2 {
    assert_eq!(rpc_ok::<_, HttpStreamWriteResponse>(&rpc, &caller, "stream_write", &HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'a'; 400] }).await.written, 400);
  }
  assert!(rpc_err(&rpc, &caller, "stream_write", &HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'b'; 300] }).await.contains("exceeds maximum cumulative upload size"));
  assert!(rpc_err(&rpc, &caller, "stream_write", &HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![1] }).await.contains("not found or already closed"));
  let open_resp2: HttpStreamRequestOpenResponse = rpc_ok(&rpc, &caller, "stream_request_open", &open_req).await;
  assert_ne!(open_resp2.stream_id, open_resp.stream_id);
  server_task.abort();
});
#[tokio::test]
async fn fs_read_dir_enforces_entry_count_and_payload_byte_caps() {
  let tmp = TestProject::new("fs-readdir-cap");
  for i in 0..10 {
    tmp.write_file(&format!("sub/entry_{i:02}.txt"), b"x");
  }
  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url.clone()).unwrap();
  let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let scope = WasmFsScope::new(fs, root_url).unwrap();
  let rpc_5 = fs_rpc_service_with_max_dir_entries(scope.clone(), 5);
  let wide = pcaller(1, &WasmResourceLimits { max_payload_bytes: 64 * 1024, ..Default::default() }).with_fs_root(Some("sub".into()));
  let req = FsReadDirRequest { path: "/".into() };
  assert!(rpc_err(&rpc_5, &wide, "read_dir", &req).await.contains("exceeds maximum allowed (5 entries)"));
  let rpc_10 = fs_rpc_service_with_max_dir_entries(scope, 10);
  let tight = pcaller(1, &WasmResourceLimits { max_payload_bytes: 32, ..Default::default() }).with_fs_root(Some("sub".into()));
  assert!(rpc_err(&rpc_10, &tight, "read_dir", &req).await.contains("exceeds maximum allowed"));
  assert_eq!(rpc_ok::<_, FsReadDirResponse>(&rpc_10, &wide, "read_dir", &req).await.entries.len(), 10);
}
#[tokio::test]
async fn wasm_fs_scope_invalid_url_and_native_runtime_boot_propagates_error() {
  let tmp = TestProject::new("fs-scope-err");
  let fs = Fs::with_base_url(Url::from_directory_path(tmp.path()).unwrap()).unwrap();
  let scope_err = WasmFsScope::new(fs, Url::parse("file:///tmp/invalid?query=1").unwrap()).err().unwrap().to_string();
  assert!(scope_err.contains("query") || scope_err.contains("fragment") || scope_err.contains("root"));
  let cfg_path = tmp.write_file("cordis.yml", "[]\n");
  let cfg = WorkerConfig { base_url: Some("not-a-valid-root:///%%%".into()), path: cfg_path.to_string_lossy().into(), env: no_env_opts(), ..Default::default() };
  let boot_err = crate::common::try_boot_runtime_with_env(&cfg, Some(&BTreeMap::new())).await.err().unwrap().to_string();
  assert!(boot_err.contains("base directory") || boot_err.contains("invalid"));
}
#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_indexed_head_and_slot_ordering_quotas_and_fiber_cleanup() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let (fiber1, fiber2) = (Context::new(), Context::new());
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..Default::default() };
  let (p1, p2) = (pcaller(1, &limits).with_context(fiber1.clone()), pcaller(2, &limits).with_context(fiber2.clone()));
  rpc_unit(&rpc, &p1, "register_head_hook", &RegisterHeadHookRequest { event_name: "h1".into(), priority: 20 }).await;
  rpc_unit(&rpc, &p2, "register_head_hook", &RegisterHeadHookRequest { event_name: "h2".into(), priority: 5 }).await;
  rpc_unit(&rpc, &p1, "register_head_hook", &RegisterHeadHookRequest { event_name: "h3".into(), priority: 5 }).await;
  assert!(rpc_err(&rpc, &p1, "register_head_hook", &RegisterHeadHookRequest { event_name: "h4".into(), priority: 1 }).await.contains("head hook limit exceeded"));
  rpc_unit(&rpc, &p1, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_late".into()), priority: 10 }).await;
  rpc_unit(&rpc, &p2, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_early".into()), priority: 1 }).await;
  rpc_unit(&rpc, &p2, "register_slot_provider", &RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("ft_only".into()), priority: 0 }).await;
  assert_eq!((bridge.render_slot("sidebar", &[]).await.as_deref(), bridge.render_slot("footer", &[]).await.as_deref()), (Some("sb_early"), Some("ft_only")));
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (3, 3));
  fiber1.fiber().dispose().await.unwrap();
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (1, 2));
  assert_eq!((bridge.render_slot("sidebar", &[]).await.as_deref(), bridge.render_slot("footer", &[]).await.as_deref()), (Some("sb_early"), Some("ft_only")));
  fiber2.fiber().dispose().await.unwrap();
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count(), bridge.render_slot("sidebar", &[]).await), (0, 0, None));
}
#[test]
fn config_direct_deserializer_handles_camel_case_and_nested_values() {
  let decl = ConfigValue::object(vec![
    ("id".into(), cfg_val!("direct-de")),
    ("name".into(), cfg_val!("./direct.wasm")),
    (
      "limits".into(),
      ConfigValue::object(vec![
        ("maxMemoryBytes".into(), ConfigValue::Int(2_097_152)),
        ("maxPayloadBytes".into(), cfg_val!(8192)),
        ("maxActiveTimers".into(), cfg_val!(4)),
        ("maxInstances".into(), cfg_val!(null)),
      ]),
    ),
    ("wasi".into(), ConfigValue::object(vec![("env".into(), ConfigValue::object(vec![("APP_MODE".into(), cfg_val!("prod"))]))])),
  ]);
  let manifest = parse_decl_wasm_manifest(&decl).unwrap();
  let limits = manifest.limits.unwrap();
  assert_eq!((limits.max_memory_bytes, limits.max_payload_bytes, limits.max_active_timers, limits.max_instances), (Some(2_097_152), Some(8192), Some(4), None));
  assert_eq!(manifest.wasi.unwrap().env.get("APP_MODE").map(String::as_str), Some("prod"));
  assert!(normalize_config_keys(&decl).as_object().is_some_and(|m| m.iter().any(|(k, _)| k == "limits")));
}
#[tokio::test]
async fn include_accepts_typed_wasm_manifests_and_enforces_signed_sidecar_immutability() {
  let tmp = TestProject::new("typed-manifest");
  let wasm_bytes = build_static_plugin_wasm(&[], b"ok");
  tmp.write_file("demo.wasm", &wasm_bytes);
  tmp.write_file("cordis.yml", "- id: p1\n  name: ./demo.wasm\n");
  let (fs, _guard) = tmp.local_fs();
  let loader = crate::common::allow_unsigned_wasm_loader().with_module_root(tmp.path());
  let mut manifest = WasmPluginManifest::new("demo");
  manifest.inject.insert("logger".into());
  manifest.allowed_events.insert("app:hello".into());
  let inc = Include::start_with_wasm_loader(
    Context::new(),
    fs.clone(),
    IncludeConfig { path: "cordis.yml".into(), wasm_manifests: HashMap::from([("./demo.wasm".into(), manifest)]), ..Default::default() },
    ComponentMap::new(),
    loader,
  )
  .await
  .unwrap();
  inc.settle().await.unwrap();
  assert_eq!(inc.wasm_plugins().all().len(), 1);
  inc.dispose().await.unwrap();
  let mut signed_sidecar = WasmPluginManifest::new("demo");
  signed_sidecar.allowed_events.insert("safe:event".into());
  let kp = MlDsa65Keypair::generate().unwrap();
  sign_manifest_in_place(&kp, &mut signed_sidecar, &wasm_bytes);
  tmp.write_file("demo.wasm.postcard", postcard::to_allocvec(&signed_sidecar).unwrap());
  tmp.write_file("cordis.yml", "- id: p1\n  name: ./demo.wasm\n  events:\n    - evil:event\n");
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")));
}
#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_sse_stream_encodes_reload_events_with_wire_envelope, async {
  let hmr = WasmHmr::with_defaults(Context::new(), crate::common::allow_unsigned_wasm_loader());
  let ctrl = HmrHttpControl::new(hmr.clone());
  let client = crate::common::HmrTestClient::new(&ctrl);
  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, ctrl.auth_token());
  let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}");
  let mut resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr)], &[]).await;
  assert_eq!(resp.status, 200);
  let _ = hmr.publish_custom_event("ui:refresh", "v2").unwrap();
  let mut sse = crate::common::SseBodyStream::from_response(&mut resp);
  let collected = format!("{}{}", sse.next_chunk().await, sse.next_chunk().await);
  for pat in ["event: connected\n", "\"type\":\"connected\"", "event: custom\n", "\"event\":\"ui:refresh\"", "\"payload\":\"v2\"", "\"seq\":"] {
    assert!(collected.contains(pat), "missing {pat}: {collected}");
  }
  hmr.dispose();
});
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_store_per_bucket_concurrency_lazy_ttl_and_cross_store_quota_purge() {
  let store = KvStore::new();
  for s in 0..8 {
    for k in 0..32 {
      store.set(format!("store_{s}"), format!("k_{k:02}"), format!("v_{s}_{k}").into_bytes(), None).unwrap();
    }
  }
  let handles: Vec<_> = (0..8)
    .map(|t| {
      let st = store.clone();
      std::thread::spawn(move || {
        let sname = format!("store_{t}");
        for _ in 0..200 {
          let keys = st.list_keys(&sname, Some("k_1"));
          assert!(keys.len() == 10 && keys.windows(2).all(|w| w[0] < w[1]));
          assert_eq!(st.get(&sname, "k_00").unwrap(), format!("v_{t}_0").into_bytes());
          assert!(st.exists(&sname, "k_31"));
        }
        st.set(sname.clone(), "k_extra".into(), b"ok".to_vec(), None).unwrap();
        assert_eq!(st.get(&sname, "k_extra").as_deref(), Some(b"ok".as_slice()));
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  let ttl_store = KvStore::new();
  ttl_store.set("ttl".into(), "zero".into(), b"gone".to_vec(), Some(0)).unwrap();
  assert!(ttl_store.get("ttl", "zero").is_none() && !ttl_store.exists("ttl", "zero") && ttl_store.list_keys("ttl", None).is_empty());
  ttl_store.set("ttl".into(), "counter".into(), b"10".to_vec(), Some(80)).unwrap();
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 5, None).unwrap(), 15);
  assert_eq!(ttl_store.get("ttl", "counter").as_deref(), Some(b"15".as_slice()));
  ttl_store.advance_clock(Duration::from_millis(110));
  assert!(ttl_store.get("ttl", "counter").is_none());
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 3, None).unwrap(), 3);
  let quota_store = KvStore::new().with_max_keys_per_store(2).with_max_total_keys(2).with_max_bytes_per_store(1024).with_max_total_bytes(1024);
  quota_store.set("store_a".into(), "a1".into(), b"1".to_vec(), Some(25)).unwrap();
  quota_store.set("store_a".into(), "a2".into(), b"2".to_vec(), Some(25)).unwrap();
  assert!(quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).unwrap_err().contains("global key limit exceeded"));
  quota_store.advance_clock(Duration::from_millis(50));
  quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).unwrap();
  assert_eq!(quota_store.get("store_b", "b1").as_deref(), Some(b"3".as_slice()));
  let rpc = kv_rpc_service(quota_store);
  let caller = pcaller(9, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["store_b"]));
  rpc_unit(&rpc, &caller, "set", &KvSetRequest { store: "store_b".into(), key: "b2".into(), value: b"10".to_vec() }).await;
  assert_eq!(rpc_ok::<_, KvIncrementResponse>(&rpc, &caller, "increment", &KvIncrementRequest { store: "store_b".into(), key: "b2".into(), delta: 7, ttl_ms: None }).await.value, 17);
  assert_eq!(rpc_ok::<_, KvListKeysResponse>(&rpc, &caller, "list_keys_prefix", &KvListKeysPrefixRequest { store: "store_b".into(), prefix: "b".into() }).await.keys, vec!["b1", "b2"]);
}
#[tokio::test]
async fn signed_wasm_boot_uses_prevalidated_manifests_and_async_loader_init() {
  let spawner = WasmSpawnerState::new(None, None, Arc::new(HashMap::new()));
  let (l1, l2) = tokio::join!(spawner.ensure_loader_async(), spawner.ensure_loader_async());
  let (l1, l2) = (l1.unwrap(), l2.unwrap());
  assert_eq!(l1.limits(), l2.limits());
  assert_eq!(spawner.loader().unwrap().limits(), l1.limits());
  let dir = TestProject::new("signed-single-pass-boot");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  dir.write_file("signed_plug.wasm", &wasm_bytes);
  let mut manifest = WasmPluginManifest::new("signed-boot-plug").with_profile(WasmResourceProfile::Standard);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("signed-boot-plug".into()), Some(&manifest)).unwrap();
  manifest = manifest.with_signature(env);
  dir.write_file("signed_plug.wasm.postcard", encode_postcard(&manifest).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "- id: signed-boot-plug\n  name: ./signed_plug.wasm\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), ..Default::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap();
  let active = rt.include().wasm_plugins().all();
  assert!(active.len() == 1 && active[0].manifest.name == "signed-boot-plug" && active[0].signer_key_id == Some(kp.public_key().key_id()));
  rt.shutdown().await;
}
#[test]
fn inline_allowed_events_alias_and_deep_config_recursion_guard() {
  let manifest = parse_decl_wasm_manifest(&cfg_val!({ "id": "camel-plug", "name": "./camel.wasm", "allowedEvents": ["user.created", "order.paid"] })).unwrap();
  assert!(manifest.allowed_events.contains("user.created") && manifest.allowed_events.contains("order.paid"));
  let valid_routes = parse_decl_wasi_http_routes(&ConfigValue::object(vec![(
    "routes".into(),
    ConfigValue::Array(vec![cfg_val!("/health"), cfg_val!("POST /items"), cfg_val!({ "method": "put", "path": "/items/1", "maxBodyBytes": 4096 })]),
  )]))
  .unwrap();
  assert_eq!(valid_routes.len(), 3);
  assert_eq!((valid_routes[0].method.as_str(), valid_routes[0].path.as_str()), ("GET", "/health"));
  assert_eq!((valid_routes[1].method.as_str(), valid_routes[1].path.as_str()), ("POST", "/items"));
  assert_eq!((valid_routes[2].method.as_str(), valid_routes[2].path.as_str(), valid_routes[2].max_body_bytes), ("PUT", "/items/1", 4096));
  assert_err_contains(parse_decl_wasi_http_routes(&cfg_val!({ "routes": "NOPE /bad" })), "NOPE");
  assert_err_contains(parse_decl_wasi_http_routes(&cfg_val!({ "routes": "GET relative/path" })), "/");
  let mut deep = cfg_val!("leaf");
  for _ in 0..80 {
    deep = ConfigValue::object(vec![("nested".into(), deep)]);
  }
  assert!(parse_fs_intercept(&deep).unwrap_err().to_string().contains("depth"));
  assert!(!dump_yaml(&deep).is_empty());
}
#[cfg(all(feature = "server", feature = "hmr"))]
#[tokio::test]
async fn declarative_wasi_http_routes_mount_at_startup_and_rebind_on_hmr_reload() {
  let dir = TestProject::new("decl-wasi-http-hmr");
  let wasm_path = dir.write_file("handler.wasm", build_wasi_http_responder_wasm(200, "wasi-hello-v1"));
  let cfg_path = dir.write_file(
    "cordis.yml", "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n  routes:\n    - \"GET /wasi-hello\"\n",
  );
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").unwrap().port();
  let resp_v1 = crate::common::send_raw_http_get(port, "/wasi-hello").await;
  assert!(resp_v1.starts_with("HTTP/1.1 200") && resp_v1.contains("wasi-hello-v1"));
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  for p in rt.include().wasm_plugins().all() {
    hmr.register_with_reload_context(p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context).unwrap();
  }
  std::fs::write(&wasm_path, build_wasi_http_responder_wasm(200, "wasi-hello-v2")).unwrap();
  assert!(matches!(hmr.reload_path(&wasm_path).await, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  let resp_v2 = crate::common::send_raw_http_get(port, "/wasi-hello").await;
  assert!(resp_v2.starts_with("HTTP/1.1 200") && resp_v2.contains("wasi-hello-v2"));
  rt.shutdown().await;
}
#[cfg(feature = "http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_std_http_bridge_is_isolated_from_host_http_credentials_and_interceptors() {
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = vec![0u8; 8192];
    let n = sock.read(&mut buf).await.unwrap_or(0);
    let body = String::from_utf8_lossy(&buf[..n]).into_owned();
    let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
    let _ = sock.shutdown().await;
  })
  .await;
  let dir = TestProject::new("wasm-http-bridge-isolation");
  let cfg_path = dir.write_file("cordis.yml", "- id: host-http\n  name: \"@cordisjs/http\"\n  config:\n    allow_loopback: true\n    block_private_ips: false\n    headers:\n      ops:\n        - - Authorization\n          - Set: \"Bearer host-secret-token\"\n        - - x-host-default\n          - Set: \"host-only-value\"\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), allow_loopback_http: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let intercepted_ctx = rt.ctx().intercept::<Http>(HttpConfig::new().header("x-host-intercept", "secret-interceptor-value"));
  let host_resp = rt.ctx().get_named::<Http>("std:http").unwrap().for_context(&intercepted_ctx).request(&format!("http://{addr}/host"), RequestConfig::new().method("GET")).await.unwrap();
  let host_echo = String::from_utf8_lossy(&host_resp.bytes().await.unwrap()).to_ascii_lowercase();
  assert!(host_echo.contains("authorization: bearer host-secret-token") && host_echo.contains("x-host-default: host-only-value") && host_echo.contains("x-host-intercept: secret-interceptor-value"));
  let wasm_rpc = rt.ctx().get_named::<WasmRpcService>(SERVICE_HTTP).unwrap();
  let caller = plugin_caller(42, addr, &WasmResourceLimits::default());
  let mut rpc_req = HttpRpcRequest::get(format!("http://{addr}/wasm"));
  rpc_req.headers.append("x-plugin-hdr", "from-wasm");
  let wasm_resp: HttpRpcResponse = rpc_ok(&wasm_rpc, &caller, "request", &rpc_req).await;
  assert_eq!(wasm_resp.status, 200);
  let wasm_echo = String::from_utf8_lossy(&wasm_resp.body).to_ascii_lowercase();
  assert!(wasm_echo.contains("x-plugin-hdr: from-wasm"));
  for forbidden in ["authorization", "host-secret-token", "x-host-default", "x-host-intercept", "secret-interceptor-value"] {
    assert!(!wasm_echo.contains(forbidden), "leaked {forbidden}:\n{wasm_echo}");
  }
  server_task.abort();
  rt.shutdown().await;
}
#[test]
fn parse_decl_wasi_http_routes_normalizes_star_to_all() {
  let decl = cfg_val!({ "routes": ["* /any-shorthand", "get /explicit-get", { "method": "*", "path": "/any-obj", "max_body_bytes": 4096 }, { "method": "all", "path": "/all-obj" }, { "method": "post", "path": "/post-obj" }] });
  let r = |m: &str, p: &str, max| cordis_cli::DeclarativeWasiHttpRoute { method: m.into(), path: p.into(), max_body_bytes: max };
  assert_eq!(
    parse_decl_wasi_http_routes(&decl).unwrap(),
    vec![r("ALL", "/any-shorthand", 0), r("GET", "/explicit-get", 0), r("ALL", "/any-obj", 4096), r("ALL", "/all-obj", 0), r("POST", "/post-obj", 0)]
  );
}
#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declarative_wasi_http_wildcard_route_matches_all_methods() {
  let dir = TestProject::new("decl-wasi-http-wildcard");
  dir.write_file("wildcard.wasm", build_wasi_http_responder_wasm(200, "wildcard-ok"));
  let cfg_path = dir
    .write_file("cordis.yml", "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-any\n  name: ./wildcard.wasm\n  routes:\n    - \"* /wasi-any\"\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").unwrap().port();
  for method in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
    let resp = crate::common::send_raw_http_request(port, &format!("{method} /wasi-any HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("wildcard-ok"), "{method}: {resp:?}");
  }
  rt.shutdown().await;
}
#[tokio::test]
async fn native_runtime_wires_wasi_cloud_with_shared_kv_env_allowlist_and_logging() {
  let mem_mod = crate::common::common_wat::mem_mod_wat(
    2,
    16384,
    r#"(data (i32.const 4096) "wasi-cloud-cli") (data (i32.const 4128) "boot-ok") (data (i32.const 4160) "ALLOWED_VAR") (data (i32.const 4192) "DENIED_VAR") (data (i32.const 4224) "app") (data (i32.const 4256) "allowed_val") (data (i32.const 4288) "denied_check") (data (i32.const 4320) "denied") (data (i32.const 4352) "unexpected")"#,
  );
  let guest_lifts = crate::common::common_wat::GUEST_LIFTS_AND_EXPORT_WAT;
  let wat = format!(
    r#"(component
  (import "wasi:config/store@0.2.0-rc.1" (instance $cfg (type $cfg-err-def (variant (case "upstream" string) (case "io" string))) (export "error" (type $cfg-err (eq $cfg-err-def))) (export "get" (func (param "key" string) (result (result (option string) (error $cfg-err)))))))
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string))) (export "error" (type $kv-err (eq $kv-err-def))) (export "bucket" (type $bucket (sub resource))) (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $kv-err))))) (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $kv-err)))))))
  (import "wasi:logging/logging@0.1.0-draft" (instance $log (type $lvl (enum "trace" "debug" "info" "warn" "error" "critical")) (export "level" (type $lvl-t (eq $lvl))) (export "log" (func (param "level" $lvl-t) (param "context" string) (param "message" string)))))
  (alias export $cfg "get" (func $cfg-get)) (alias export $kv "bucket" (type $bucket-t)) (alias export $kv "open" (func $kv-open)) (alias export $kv "[method]bucket.set" (func $kv-set)) (alias export $log "log" (func $wasi-log))
  {mem_mod}
  (core func $c-cfg-get (canon lower (func $cfg-get) (memory $memory) (realloc $realloc))) (core func $c-kv-open (canon lower (func $kv-open) (memory $memory) (realloc $realloc))) (core func $c-kv-set (canon lower (func $kv-set) (memory $memory) (realloc $realloc))) (core func $c-bdrop (canon resource.drop $bucket-t)) (core func $c-log (canon lower (func $wasi-log) (memory $memory)))
  (core module $impl (import "env" "memory" (memory 2)) (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32))) (import "env" "kv-open" (func $kv-open (param i32 i32 i32))) (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32))) (import "env" "bdrop" (func $bdrop (param i32))) (import "env" "wasi-log" (func $wasi-log (param i32 i32 i32 i32 i32)))
    (func (export "apply") (param i32 i32) (result i32) (local $b i32)
      (call $wasi-log (i32.const 2) (i32.const 4096) (i32.const 14) (i32.const 4128) (i32.const 7))
      (call $kv-open (i32.const 4224) (i32.const 3) (i32.const 512)) (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable))) (local.set $b (i32.load (i32.const 516)))
      (call $cfg-get (i32.const 4160) (i32.const 11) (i32.const 512)) (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1))) (then (unreachable)))
      (call $kv-set (local.get $b) (i32.const 4256) (i32.const 11) (i32.load (i32.const 520)) (i32.load (i32.const 524)) (i32.const 640)) (if (i32.ne (i32.load8_u (i32.const 640)) (i32.const 0)) (then (unreachable)))
      (call $cfg-get (i32.const 4192) (i32.const 10) (i32.const 512)) (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 1)) (then (call $kv-set (local.get $b) (i32.const 4288) (i32.const 12) (i32.const 4320) (i32.const 6) (i32.const 640))) (else (call $kv-set (local.get $b) (i32.const 4288) (i32.const 12) (i32.const 4352) (i32.const 10) (i32.const 640))))
      (call $bdrop (local.get $b)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose")))
  (core instance $impl_inst (instantiate $impl (with "env" (instance (export "memory" (memory $memory)) (export "cfg-get" (func $c-cfg-get)) (export "kv-open" (func $c-kv-open)) (export "kv-set" (func $c-kv-set)) (export "bdrop" (func $c-bdrop)) (export "wasi-log" (func $c-log))))))
  {guest_lifts}
)"#
  );
  let dir = TestProject::new("native-runtime-wasi-cloud");
  dir.write_file("cloud_plugin.wasm", wat::parse_str(&wat).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "- id: cloud-plug\n  name: ./cloud_plugin.wasm\n  allowed_kv_stores: [app]\n  allowed_variables: [ALLOWED_VAR]\n");
  let log_path = dir.path().join("runtime.log");
  let penv = BTreeMap::from([("ALLOWED_VAR".into(), "from-cli-env".into()), ("DENIED_VAR".into(), "top-secret".into())]);
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    env: no_env_opts(),
    env_allow: vec!["ALLOWED_VAR".into()],
    allow_unsigned_wasm: true,
    log_file: Some(log_path.to_string_lossy().into()),
    ..Default::default()
  };
  let log_svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.unwrap();
  let kv_rpc = rt.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["app"]));
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv_rpc, &caller, "get", &KvGetRequest { store: "app".into(), key: "allowed_val".into() }).await.value.as_deref(), Some(b"from-cli-env".as_slice()));
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv_rpc, &caller, "get", &KvGetRequest { store: "app".into(), key: "denied_check".into() }).await.value.as_deref(), Some(b"denied".as_slice()));
  rt.shutdown().await;
  log_svc.flush();
  assert!(std::fs::read_to_string(&log_path).unwrap().contains("[wasi-cloud-cli] boot-ok"));
}
#[cfg(feature = "server")]
#[tokio::test]
async fn live_config_reload_mounts_and_unmounts_declarative_wasi_http_routes() {
  let dir = TestProject::new("live-reload-wasi-http-routes");
  dir.write_file("handler.wasm", build_wasi_http_responder_wasm(200, "wasi-live-ok"));
  let base_yml = "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n";
  let cfg_path = dir.write_file("cordis.yml", base_yml);
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").unwrap().port();
  assert!(crate::common::send_raw_http_get(port, "/live-route").await.starts_with("HTTP/1.1 404"));
  std::fs::write(&cfg_path, format!("{base_yml}  routes:\n    - \"GET /live-route\"\n")).unwrap();
  rt.include().refresh().await.unwrap();
  rt.include().settle().await.unwrap();
  let mounted = crate::common::send_raw_http_get(port, "/live-route").await;
  assert!(mounted.starts_with("HTTP/1.1 200") && mounted.contains("wasi-live-ok"));
  std::fs::write(&cfg_path, base_yml).unwrap();
  rt.include().refresh().await.unwrap();
  rt.include().settle().await.unwrap();
  assert!(crate::common::send_raw_http_get(port, "/live-route").await.starts_with("HTTP/1.1 404"));
  rt.shutdown().await;
}
#[tokio::test]
async fn cli_variable_flags_populate_wasi_cloud_variables_store() {
  use cordis_package_wasm::wire::services::variables::{VariableGetRequest, VariableGetResponse};
  let dir = TestProject::new("cli-variables-runtime");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    env: no_env_opts(),
    variables: vec![("API_KEY".into(), "from-cli-flag".into()), ("APP_MODE".into(), "staging".into())],
    kv_store: Some(dir.path().join("kv.snapshot").to_string_lossy().into()),
    ..Default::default()
  };
  let rt = boot_runtime(&cfg).await;
  let var_rpc = rt.ctx().get_named::<WasmRpcService>(SERVICE_VARIABLES).unwrap();
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_variables(sset(&["API_KEY", "APP_MODE"]));
  assert_eq!(rpc_ok::<_, VariableGetResponse>(&var_rpc, &caller, "get", &VariableGetRequest { key: "API_KEY".into() }).await.value.as_deref(), Some("from-cli-flag"));
  assert_eq!(rpc_ok::<_, VariableGetResponse>(&var_rpc, &caller, "get", &VariableGetRequest { key: "APP_MODE".into() }).await.value.as_deref(), Some("staging"));
  rt.shutdown().await;
}
#[tokio::test]
async fn signed_wasm_sig_boot_preserves_capabilities_and_profile_with_blank_manifest_name() {
  let dir = TestProject::new("signed-sig-boot-blank-name");
  let (sk, pk) = (dir.path().join("plug.sk"), dir.path().join("plug.pk"));
  let kg = cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: sk.to_string_lossy().into(),
    out_public: pk.to_string_lossy().into(),
    role: cordis_cli::KeygenRole::WasmPlugin,
    out_trust_store: None,
    encrypt: false,
    password_stdin: false,
    force: true,
    json: false,
  })
  .unwrap();
  let ts = kg.trust_store_path.unwrap();
  let wasm_bytes = build_static_plugin_wasm(b"ok", b"ev");
  let policy_wasm = dir.write_file("policy_plug.wasm", &wasm_bytes);
  let mut policy_sidecar = WasmPluginManifest::new("policy-plug");
  policy_sidecar.profile = Some(WasmResourceProfile::Minimal);
  policy_sidecar.allowed_events = HashSet::from(["custom:evt".to_owned()]);
  let policy_sidecar_path = dir.write_file("policy_plug.wasm.postcard", encode_postcard(&policy_sidecar).unwrap());
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions {
    wasm_path: policy_wasm.to_string_lossy().into(),
    secret_key_path: sk.to_string_lossy().into(),
    plugin_name: Some("policy-plug".into()),
    manifest_path: Some(policy_sidecar_path.to_string_lossy().into()),
    ..Default::default()
  })
  .unwrap();
  let blank_wasm = dir.write_file("blank_plug.wasm", &wasm_bytes);
  dir.write_file("blank_plug.wasm.postcard", encode_postcard(&WasmPluginManifest::new("")).unwrap());
  let blank_env = sign_wasm_artifact(&cordis_cli::load_secret_key(&sk).unwrap(), &wasm_bytes, Some("explicit-decl-id".into()), None).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&blank_wasm), cordis_package_wasm::encode_wasm_envelope(&blank_env).unwrap()).unwrap();
  let cfg_path = dir.write_file("cordis.yml", "- id: policy-plug\n  name: ./policy_plug.wasm\n- id: explicit-decl-id\n  name: ./blank_plug.wasm\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: no_env_opts(), trust_keys: vec![ts.to_string_lossy().into()], allow_unsigned_wasm: false, ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let plugins = rt.include().wasm_plugins().all();
  assert_eq!(plugins.len(), 2);
  let policy = plugins.iter().find(|p| p.manifest.name == "policy-plug").unwrap();
  assert_eq!((policy.signer_key_id, policy.manifest.profile), (Some(kg.key_id), Some(WasmResourceProfile::Minimal)));
  assert!(policy.manifest.allowed_events.contains("custom:evt"));
  assert_eq!(plugins.iter().find(|p| p.manifest.name == "explicit-decl-id").unwrap().signer_key_id, Some(kg.key_id));
  rt.shutdown().await;
}
#[tokio::test]
async fn kv_store_persists_across_runtime_restarts_and_memory_mode_skips_disk() {
  let dir = TestProject::new("kv-restart-persistence");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let default_snapshot = dir.path().join(".cordis").join("kv.postcard");
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["app"]));
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), ..Default::default() };
  boot_runtime(&cfg).await.shutdown().await;
  assert!(!default_snapshot.exists());
  let rt1 = boot_runtime(&cfg).await;
  let kv1 = rt1.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  rpc_unit(&kv1, &caller, "set", &KvSetRequest { store: "app".into(), key: "counter".into(), value: b"42".to_vec() }).await;
  rt1.shutdown().await;
  assert!(default_snapshot.exists());
  let rt2 = boot_runtime(&cfg).await;
  let kv2 = rt2.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv2, &caller, "get", &KvGetRequest { store: "app".into(), key: "counter".into() }).await.value.as_deref(), Some(&b"42"[..]));
  rt2.shutdown().await;
  let mem_dir = TestProject::new("kv-memory-mode");
  let mem_cfg_path = mem_dir.write_file("cordis.yml", "[]\n");
  let cfg_mem =
    WorkerConfig { path: mem_cfg_path.to_string_lossy().into(), base_url: Some(mem_dir.path().to_string_lossy().into()), env: no_env_opts(), kv_store: Some("memory".into()), ..Default::default() };
  let rt_mem = boot_runtime(&cfg_mem).await;
  let kv_mem = rt_mem.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  rpc_unit(&kv_mem, &caller, "set", &KvSetRequest { store: "app".into(), key: "ephemeral".into(), value: b"yes".to_vec() }).await;
  rt_mem.shutdown().await;
  assert!(!mem_dir.path().join(".cordis").exists() && !mem_dir.path().join("memory").exists());
}
#[cfg(feature = "template")]
#[test]
fn parse_template_config_value_applies_render_options() {
  let cfg = parse_template_config_value(&cfg_val!({
    "dir": "pages", "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": { "nonce_policy": "disabled", "error_mode": "strict", "streaming_mode": "in_order", "boundary_timeout_ms": 2500, "render_timeout_ms": 0, "max_output_bytes": 65536, "max_suspense_boundaries": 16, "emit_link_headers": false }
  })).unwrap();
  assert_eq!(
    (cfg.render_options.nonce_policy, cfg.render_options.error_mode, cfg.render_options.streaming_mode),
    (cordis_ssr::NoncePolicy::Disabled, cordis_ssr::ErrorMode::Strict, cordis_ssr::StreamingMode::InOrder)
  );
  assert_eq!(
    (cfg.render_options.boundary_timeout, cfg.render_options.render_timeout, cfg.render_options.max_output_bytes, cfg.render_options.max_suspense_boundaries, cfg.render_options.emit_link_headers),
    (Some(Duration::from_millis(2500)), None, Some(65536), Some(16), false)
  );
  assert_err_contains(parse_template_config_value(&cfg_val!({ "render_options": { "error_mode": "bogus" } })), "error_mode");
  assert_err_contains(parse_template_config_value(&cfg_val!({ "dir": "../escape" })), "..");
  assert_err_contains(parse_template_config_value(&cfg_val!({ "routes": { "no-leading-slash": "index.cordis" } })), "/");
}
#[tokio::test]
async fn kv_store_empty_shutdown_overwrites_stale_snapshot_preventing_resurrection() {
  let dir = TestProject::new("kv-empty-shutdown-no-resurrect");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["app"]));
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), ..Default::default() };
  let rt1 = boot_runtime(&cfg).await;
  rpc_unit(
    &rt1.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap(),
    &caller,
    "set",
    &KvSetRequest { store: "app".into(), key: "ephemeral".into(), value: b"v1".to_vec() },
  )
  .await;
  rt1.shutdown().await;
  let rt2 = boot_runtime(&cfg).await;
  let kv2 = rt2.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv2, &caller, "get", &KvGetRequest { store: "app".into(), key: "ephemeral".into() }).await.value.as_deref(), Some(&b"v1"[..]));
  rpc_unit(&kv2, &caller, "delete", &cordis_package_wasm::wire::services::kv::KvDeleteRequest { store: "app".into(), key: "ephemeral".into() }).await;
  rt2.shutdown().await;
  let rt3 = boot_runtime(&cfg).await;
  let kv3 = rt3.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv3, &caller, "get", &KvGetRequest { store: "app".into(), key: "ephemeral".into() }).await.value, None);
  rt3.shutdown().await;
}
#[tokio::test]
async fn invalid_live_config_reload_prevalidates_and_preserves_active_wasm_plugin() {
  let dir = TestProject::new("live-reload-prevalidate");
  dir.write_file("plug.wasm", build_static_plugin_wasm(&[], &[]));
  let cfg_path = dir.write_file("cordis.yml", "- id: active-plug\n  name: \"./plug.wasm\"\n");
  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), allow_unsigned_wasm: true, watch: false, env: no_env_opts(), ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  assert_eq!(rt.include().effective_tree().len(), 1);
  let before_uid = rt.include().children().into_iter().find(|(id, _)| id == "active-plug").unwrap().1.id();
  std::fs::write(&cfg_path, "- id: active-plug\n  name: \"./plug.wasm\"\n  routes:\n    - path: \"invalid-no-slash\"\n").unwrap();
  let err = rt.include().refresh().await.unwrap_err().to_string();
  assert!(err.contains("WASI_HTTP_ROUTE_INVALID") || err.contains("must start with '/'"));
  assert_eq!(rt.include().children().into_iter().find(|(id, _)| id == "active-plug").unwrap().1.id(), before_uid);
  assert_eq!(rt.include().effective_tree().len(), 1);
  rt.shutdown().await;
}
#[test]
fn short_template_alias_normalizes_to_std_template_in_inject_spec() {
  assert!(parse_decl_wasm_manifest(&cfg_val!({ "inject": ["template"] })).unwrap().inject.contains("std:template"));
  assert!(parse_decl_wasm_manifest(&cfg_val!({ "inject": { "template": true } })).unwrap().inject.contains("std:template"));
}
#[tokio::test]
async fn include_prevalidated_wasm_cache_is_revision_scoped_and_cleared_on_dispose() {
  let dir = TestProject::new("preval-rev-scope");
  dir.write_file("plug.wasm", build_static_plugin_wasm(&[], &[]));
  let cfg_path = dir.write_file("cordis.yml", "- id: p1\n  name: \"./plug.wasm\"\n");
  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), allow_unsigned_wasm: true, watch: false, env: no_env_opts(), ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  assert_eq!(rt.include().children().len(), 1);
  std::fs::write(&cfg_path, "- id: p1\n  name: \"./plug.wasm\"\n  routes:\n    - path: \"no-leading-slash\"\n").unwrap();
  assert!(rt.include().refresh().await.unwrap_err().to_string().contains("WASI_HTTP_ROUTE_INVALID"));
  assert_eq!(rt.include().children().len(), 1);
  std::fs::write(&cfg_path, "- id: p1\n  name: \"./plug.wasm\"\n- id: p2\n  name: \"./plug.wasm\"\n").unwrap();
  rt.include().refresh().await.unwrap();
  for (_, fiber) in rt.include().children() {
    let _ = fiber.settle().await;
  }
  assert_eq!(rt.include().children().len(), 2);
  let inc = rt.include().clone();
  rt.shutdown().await;
  assert!(inc.children().is_empty());
}
#[tokio::test]
async fn wasi_dir_ceiling_enforces_ro_rw_isolation_warnings_and_manifestless_cli_plugins() {
  use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};
  let dir = TestProject::new("wasi-dir-ceiling");
  let data_canon = std::fs::canonicalize(dir.create_dir("data")).unwrap();
  dir.write_file("plug.wasm", build_static_plugin_wasm(&[], &[]));
  let make_cfg = |yaml: &str, dirs: Vec<WasmWasiPreopenDir>, cli_wasm: Vec<String>| WorkerConfig {
    path: dir.write_file("cordis.yml", yaml).to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    allow_unsigned_wasm: true,
    wasm_preopened_dirs: dirs,
    wasm_plugins: cli_wasm,
    env: no_env_opts(),
    ..Default::default()
  };
  let yaml_with_rw_and_none = format!(
    "- id: req-rw\n  name: \"./plug.wasm\"\n  wasi:\n    preopened_dirs:\n      - host_path: \"{}\"\n        guest_path: \"/data\"\n        mode: read_write\n- id: no-wasi\n  name: \"./plug.wasm\"\n",
    data_canon.display()
  );
  let boot_captured = |cfg: WorkerConfig| async move {
    let log_svc = cordis_logger::LoggerService::new();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    log_svc.register_exporter(Arc::new(CaptureExporter(Arc::clone(&captured))));
    let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
    (rt, captured.lock().unwrap().clone())
  };
  let (rt1, logs1) = boot_captured(make_cfg(&yaml_with_rw_and_none, vec![], vec![])).await;
  assert!(rt1.wasm_loader().wasi_policy().preopened_dirs.is_empty());
  let req_manifest = parse_decl_wasm_manifest(&rt1.include().effective_tree()[0]).unwrap();
  assert!(rt1.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap().preopened_dirs.is_empty());
  assert!(logs1.iter().any(|l| l.contains("dropped by host `--dir` ceiling")));
  rt1.shutdown().await;
  let (rt2, logs2) = boot_captured(make_cfg(&yaml_with_rw_and_none, vec![WasmWasiPreopenDir::read_only("./data", "/data")], vec![])).await;
  let eff_ro = rt2.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap();
  assert!(eff_ro.preopened_dirs.len() == 1 && eff_ro.preopened_dirs[0].mode == WasmWasiPreopenMode::ReadOnly);
  assert!(logs2.iter().any(|l| l.contains("downgraded to read-only")));
  rt2.shutdown().await;
  let rt3 = boot_runtime(&make_cfg(&yaml_with_rw_and_none, vec![WasmWasiPreopenDir::read_write("./data", "/data")], vec![])).await;
  let eff_rw = rt3.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap();
  assert!(eff_rw.preopened_dirs.len() == 1 && eff_rw.preopened_dirs[0].mode == WasmWasiPreopenMode::ReadWrite);
  assert!(!rt3.include().wasm_plugins().all().is_empty());
  assert!(parse_decl_wasm_manifest(&rt3.include().effective_tree()[1]).unwrap().wasi.is_none());
  rt3.shutdown().await;
  let rt4 = boot_runtime(&make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only("./data", "/data")], vec!["./plug.wasm".into()])).await;
  let cli_plugin = rt4.include().wasm_plugins().all().into_iter().next().unwrap();
  let cli_wasi = rt4.wasm_loader().resolve_manifest_wasi_policy(&cli_plugin.manifest).unwrap();
  assert!(cli_wasi.preopened_dirs.len() == 1 && cli_wasi.preopened_dirs[0].guest_path == "/data" && cli_wasi.preopened_dirs[0].mode == WasmWasiPreopenMode::ReadOnly);
  rt4.shutdown().await;
  assert_err_contains(crate::common::try_boot_runtime(&make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only("./does-not-exist", "/x")], vec![])).await, "WASI `--dir` host path");
  let regular_file = dir.write_file("not-a-dir.txt", "hi");
  assert_err_contains(crate::common::try_boot_runtime(&make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only(regular_file.to_string_lossy().into_owned(), "/x")], vec![])).await, "is not a directory");
}
#[tokio::test]
async fn signed_wasm_plugin_with_wasi_none_cannot_bypass_cli_dir_ceiling() {
  use cordis_package_wasm::{WasmPluginManifest, WasmWasiPolicy, WasmWasiPreopenDir, WasmWasiPreopenMode, sign_wasm_artifact};
  let build_fs_probe_wasm = |label: &str| -> Vec<u8> {
    let (label_len, fs_imports, mem_mod, guest_lifts) =
      (label.len(), crate::common::WASI_FS_OPEN_AT_IMPORTS_WAT, crate::common::common_wat::mem_mod_wat(2, 8192, ""), crate::common::common_wat::GUEST_LIFTS_AND_EXPORT_WAT);
    wat::parse_str(format!(r#"(component
  {fs_imports}
  (import "wasi:logging/logging@0.1.0-draft" (instance $log (type $lvl' (enum "trace" "debug" "info" "warn" "error" "critical")) (export "level" (type $lvl (eq $lvl'))) (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string)))))
  {mem_mod}
  (alias export $fp "get-directories" (func $get_dirs)) (alias export $ft "[method]descriptor.open-at" (func $open_at)) (alias export $log "log" (func $wasi_log))
  (core func $c_get_dirs (canon lower (func $get_dirs) (memory $memory) (realloc $realloc))) (core func $c_open_at (canon lower (func $open_at) (memory $memory) (realloc $realloc))) (core func $c_log (canon lower (func $wasi_log) (memory $memory)))
  (core module $m (import "env" "memory" (memory 2)) (import "env" "get_dirs" (func $get_dirs (param i32))) (import "env" "open_at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32))) (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))
    (data (i32.const 1024) "{label}") (data (i32.const 1100) "secret.txt") (data (i32.const 1120) "probe.txt") (data (i32.const 1152) "no-preopen") (data (i32.const 1168) "opened-rw") (data (i32.const 1184) "opened-ro") (data (i32.const 1200) "open-denied")
    (func (export "apply") (param i32 i32) (result i32) (local $dir i32)
      (call $get_dirs (i32.const 512)) (if (i32.eqz (i32.load (i32.const 516))) (then (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1152) (i32.const 10)) (i32.store (i32.const 256) (i32.const 0)) (return (i32.const 256))))
      (local.set $dir (i32.load (i32.load (i32.const 512))))
      (call $open_at (local.get $dir) (i32.const 0) (i32.const 1120) (i32.const 9) (i32.const 1) (i32.const 2) (i32.const 544))
      (if (i32.eqz (i32.load8_u (i32.const 544))) (then (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1168) (i32.const 9)) (i32.store (i32.const 256) (i32.const 0)) (return (i32.const 256))))
      (call $open_at (local.get $dir) (i32.const 1) (i32.const 1100) (i32.const 10) (i32.const 0) (i32.const 1) (i32.const 576))
      (if (i32.eqz (i32.load8_u (i32.const 576))) (then (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1184) (i32.const 9))) (else (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1200) (i32.const 11))))
      (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose")))
  (core instance $impl_inst (instantiate $m (with "env" (instance (export "memory" (memory $memory)) (export "get_dirs" (func $c_get_dirs)) (export "open_at" (func $c_open_at)) (export "log" (func $c_log))))))
  {guest_lifts}
)"#)).unwrap()
  };
  let dir = TestProject::new("signed-wasi-none-dir-ceiling");
  let data_dir = dir.create_dir("data");
  let data_canon = std::fs::canonicalize(&data_dir).unwrap();
  dir.write_file("data/secret.txt", "top-secret");
  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.write_file("trust.pk", kp.public_key().to_bytes());
  let detached_wasm = build_fs_probe_wasm("detached-none");
  dir.write_file("detached_none.wasm", &detached_wasm);
  let detached_sig = sign_wasm_artifact(kp.secret_key(), &detached_wasm, Some("detached-none".into()), Some(&WasmPluginManifest::new("detached-none"))).unwrap();
  dir.write_file("detached_none.wasm.sig", encode_postcard(&detached_sig).unwrap());
  let inline_wasm = build_fs_probe_wasm("inline-none");
  dir.write_file("inline_none.wasm", &inline_wasm);
  let inline_m = WasmPluginManifest::new("inline-none");
  let inline_sig = sign_wasm_artifact(kp.secret_key(), &inline_wasm, Some("inline-none".into()), Some(&inline_m)).unwrap();
  dir.write_file("inline_none.wasm.postcard", encode_postcard(&inline_m.with_signature(inline_sig)).unwrap());
  let explicit_wasm = build_fs_probe_wasm("explicit-rw");
  dir.write_file("explicit_rw.wasm", &explicit_wasm);
  let explicit_m = WasmPluginManifest::new("explicit-rw").with_wasi(WasmWasiPolicy::new().with_read_write_dir(data_canon.to_string_lossy().into_owned(), "/data"));
  let explicit_sig = sign_wasm_artifact(kp.secret_key(), &explicit_wasm, Some("explicit-rw".into()), Some(&explicit_m)).unwrap();
  dir.write_file("explicit_rw.wasm.postcard", encode_postcard(&explicit_m).unwrap());
  dir.write_file("explicit_rw.wasm.sig", encode_postcard(&explicit_sig).unwrap());
  let cfg_path =
    dir.write_file("cordis.yml", "- id: detached-none\n  name: \"./detached_none.wasm\"\n- id: inline-none\n  name: \"./inline_none.wasm\"\n- id: explicit-rw\n  name: \"./explicit_rw.wasm\"\n");
  let run_with_dir = |preopen: WasmWasiPreopenDir| {
    let cfg = WorkerConfig {
      path: cfg_path.to_string_lossy().into(),
      base_url: Some(dir.path().to_string_lossy().into()),
      allow_unsigned_wasm: false,
      trust_keys: vec![pk_path.to_string_lossy().into()],
      wasm_preopened_dirs: vec![preopen],
      env: no_env_opts(),
      ..Default::default()
    };
    async move {
      let log_svc = cordis_logger::LoggerService::new();
      let captured = Arc::new(Mutex::new(Vec::<String>::new()));
      log_svc.register_exporter(Arc::new(CaptureExporter(Arc::clone(&captured))));
      let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.unwrap();
      (rt, captured.lock().unwrap().clone())
    }
  };
  let (rt_rw, logs_rw) = run_with_dir(WasmWasiPreopenDir::read_write("./data", "/data")).await;
  for pat in ["[detached-none] no-preopen", "[inline-none] no-preopen", "[explicit-rw] opened-rw"] {
    assert!(logs_rw.iter().any(|l| l.contains(pat)), "{pat}: {logs_rw:?}");
  }
  for p in rt_rw.include().wasm_plugins().all() {
    let eff = rt_rw.wasm_loader().resolve_manifest_wasi_policy(&p.manifest).unwrap();
    if p.manifest.name == "explicit-rw" {
      assert!(eff.preopened_dirs.len() == 1 && eff.preopened_dirs[0].mode == WasmWasiPreopenMode::ReadWrite);
    } else {
      assert!(p.manifest.wasi.is_none() && eff.preopened_dirs.is_empty());
    }
  }
  rt_rw.shutdown().await;
  let _ = std::fs::remove_file(data_dir.join("probe.txt"));
  let (rt_ro, logs_ro) = run_with_dir(WasmWasiPreopenDir::read_only("./data", "/data")).await;
  for pat in ["[detached-none] no-preopen", "[inline-none] no-preopen", "[explicit-rw] opened-ro", "downgraded to read-only"] {
    assert!(logs_ro.iter().any(|l| l.contains(pat)), "{pat}: {logs_ro:?}");
  }
  rt_ro.shutdown().await;
}
#[tokio::test]
async fn nested_groups_same_plugin_id_and_wasm_path_keep_distinct_manifests() {
  let ws = TestProject::new("nested-group-preval-scope");
  ws.write_file("shared.wasm", minimal_component_wasm());
  ws.write_file("cordis.yml", "- id: group_a\n  name: \"@cordisjs/group\"\n  config:\n    - id: shared\n      name: ./shared.wasm\n      events: [evt:alpha]\n      config_schema:\n        strict: true\n        fields:\n          alpha_key: { type: string, required: true }\n      config: { alpha_key: ok-a }\n- id: group_b\n  name: \"@cordisjs/group\"\n  config:\n    - id: shared\n      name: ./shared.wasm\n      events: [evt:beta]\n      config_schema:\n        strict: true\n        fields:\n          beta_key: { type: integer, required: true }\n      config: { beta_key: 42 }\n");
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.unwrap();
  inc.settle().await.unwrap();
  inc.dispose().await.unwrap();
}
#[cfg(unix)]
#[tokio::test]
async fn native_runtime_wasm_fs_service_uses_root_confined_local_fs_and_blocks_symlinks() {
  let dir = TestProject::new("cli-wasm-fs-confined");
  let outside = TestProject::new("cli-wasm-fs-outside");
  let secret = outside.write_file("secret.txt", "host-secret");
  let sandbox = dir.create_dir("sandbox");
  std::fs::write(sandbox.join("inside.txt"), "inside-orig").unwrap();
  symlink(&secret, sandbox.join("leaf_escape.txt")).unwrap();
  symlink(sandbox.join("missing_target.txt"), sandbox.join("dangling_leaf.txt")).unwrap();
  symlink(outside.path(), sandbox.join("dir_escape")).unwrap();
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), wasm_fs_root: Some("sandbox".into()), env: no_env_opts(), ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let rpc = rt.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_FS).expect("std:fs service");
  let caller = WasmRpcCallerContext::host();

  // Normal write and nested mkdir inside sandbox succeed.
  rpc_unit(&rpc, &caller, "mkdir", &FsMkdirRequest { path: "sandbox/ok/sub".into(), recursive: true }).await;
  rpc_unit(&rpc, &caller, "write_file", &FsWriteFileRequest { path: "sandbox/ok/sub/data.txt".into(), data: b"ok-data".to_vec() }).await;
  assert_eq!(std::fs::read_to_string(sandbox.join("ok/sub/data.txt")).unwrap(), "ok-data");

  // Valid leaf symlink, dangling leaf symlink, directory symlink, and recursive/non-recursive mkdir through symlinks are blocked.
  for bad_file in ["sandbox/leaf_escape.txt", "sandbox/dangling_leaf.txt", "sandbox/dir_escape/pwn.txt"] {
    let wf_err = rpc.call_with_context(&caller, "write_file", encode_postcard(&FsWriteFileRequest { path: bad_file.into(), data: b"PWN".to_vec() }).unwrap()).await.unwrap_err();
    assert!(
      wf_err.contains("symlink") || wf_err.contains("escapes") || wf_err.contains("outside") || wf_err.contains("denied") || wf_err.contains("loop"),
      "write_file {bad_file} unexpected error: {wf_err}"
    );
    let stream_res = async {
      let open_raw = rpc.call_with_context(&caller, "write_stream_open", encode_postcard(&cordis_package_sdk::fs::WriteStreamOpenRequest { path: bad_file.into() }).unwrap()).await?;
      let open: cordis_package_sdk::fs::WriteStreamOpenResponse = postcard::from_bytes(&open_raw).map_err(|e| e.to_string())?;
      rpc.call_with_context(&caller, "write_stream_chunk", encode_postcard(&cordis_package_sdk::fs::WriteStreamChunkRequest { stream_id: open.stream_id, chunk: b"PWN".to_vec() }).unwrap()).await?;
      rpc.call_with_context(&caller, "write_stream_finish", encode_postcard(&cordis_package_sdk::fs::WriteStreamFinishRequest { stream_id: open.stream_id }).unwrap()).await
    }
    .await;
    let stream_err = stream_res.unwrap_err();
    assert!(
      stream_err.contains("symlink") || stream_err.contains("escapes") || stream_err.contains("outside") || stream_err.contains("denied") || stream_err.contains("loop"),
      "streaming write {bad_file} unexpected error: {stream_err}"
    );
  }
  for recursive in [false, true] {
    for bad_dir in ["sandbox/dir_escape/nested", "sandbox/dir_escape", "sandbox/dangling_leaf.txt"] {
      let mkdir_err = rpc.call_with_context(&caller, "mkdir", encode_postcard(&FsMkdirRequest { path: bad_dir.into(), recursive }).unwrap()).await.unwrap_err();
      assert!(
        mkdir_err.contains("symlink") || mkdir_err.contains("escapes") || mkdir_err.contains("outside") || mkdir_err.contains("denied") || mkdir_err.contains("exists") || mkdir_err.contains("loop"),
        "mkdir(recursive={recursive}) {bad_dir} unexpected error: {mkdir_err}"
      );
    }
  }
  assert_eq!(std::fs::read_to_string(&secret).unwrap(), "host-secret");
  assert!(!outside.path().join("pwn.txt").exists() && !outside.path().join("nested").exists() && !sandbox.join("missing_target.txt").exists());
  rt.shutdown().await;
}

#[tokio::test]
async fn native_runtime_wasm_fs_none_denies_all_and_confined_root_denies_sibling_paths() {
  use cordis_package_wasm::wire::fs::{ReadDirRequest, ReadFileRangeRequest, ReadFileRequest, RemoveRequest, RenameRequest, StatRequest};

  let dir = TestProject::new("cli-wasm-fs-policy-bounds");
  let sandbox = dir.create_dir("sandbox");
  std::fs::write(sandbox.join("inside.txt"), "inside-ok").unwrap();
  let sibling = dir.write_file("sibling.txt", "sibling-secret");
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let caller = WasmRpcCallerContext::host();

  // 1. wasm_fs_root = None: FsIntercept::deny_all() must block all host SERVICE_FS calls.
  let cfg_none = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), wasm_fs_root: None, env: no_env_opts(), ..Default::default() };
  let rt_none = boot_runtime(&cfg_none).await;
  let rpc_none = rt_none.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_FS).expect("std:fs service");
  assert_err_contains(rpc_none.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sandbox/inside.txt".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "write_file", encode_postcard(&FsWriteFileRequest { path: "sandbox/pwn.txt".into(), data: b"no".to_vec() }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "stat", encode_postcard(&StatRequest { path: "sandbox/inside.txt".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "read_dir", encode_postcard(&ReadDirRequest { path: "sandbox".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "mkdir", encode_postcard(&FsMkdirRequest { path: "sandbox/new".into(), recursive: false }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "sandbox/inside.txt".into(), recursive: false, force: false }).unwrap()).await, "denied");
  assert_err_contains(rpc_none.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: "sandbox/inside.txt".into(), to: "sandbox/m.txt".into() }).unwrap()).await, "denied");
  rt_none.shutdown().await;

  // 2. wasm_fs_root = Some("sandbox"): allows sandbox/ and blocks sibling workspace paths outside sandbox/.
  let cfg_sb =
    WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), wasm_fs_root: Some("sandbox".into()), env: no_env_opts(), ..Default::default() };
  let rt_sb = boot_runtime(&cfg_sb).await;
  let rpc_sb = rt_sb.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_FS).expect("std:fs service");
  let inside_raw = rpc_sb.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sandbox/inside.txt".into() }).unwrap()).await.unwrap();
  let inside_resp: cordis_package_wasm::wire::fs::ReadFileResponse = decode_postcard(&inside_raw).unwrap();
  assert_eq!(inside_resp.data, b"inside-ok");

  assert_err_contains(rpc_sb.call_with_context(&caller, "read_file", encode_postcard(&ReadFileRequest { path: "sibling.txt".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "read_file_range", encode_postcard(&ReadFileRangeRequest { path: "sibling.txt".into(), offset: 0, length: 4 }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "stat", encode_postcard(&StatRequest { path: "sibling.txt".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "read_dir", encode_postcard(&ReadDirRequest { path: ".".into() }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "write_file", encode_postcard(&FsWriteFileRequest { path: "sibling.txt".into(), data: b"pwn".to_vec() }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "mkdir", encode_postcard(&FsMkdirRequest { path: "outside_dir".into(), recursive: false }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "remove", encode_postcard(&RemoveRequest { path: "sibling.txt".into(), recursive: false, force: false }).unwrap()).await, "denied");
  assert_err_contains(rpc_sb.call_with_context(&caller, "rename", encode_postcard(&RenameRequest { from: "sibling.txt".into(), to: "sandbox/stolen.txt".into() }).unwrap()).await, "denied");
  assert_eq!(std::fs::read_to_string(&sibling).unwrap(), "sibling-secret");
  assert!(!dir.path().join("outside_dir").exists());
  rt_sb.shutdown().await;
}

#[cfg(all(feature = "ssr", feature = "template", feature = "server"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssr_template_routes_wire_real_wasm_head_hooks_slot_providers_and_restore_fast_path() {
  use cordis_server::{BodyLimit, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_template::{TemplateService, mount_template_route, mount_template_stream_route};
  use futures_util::StreamExt;
  use std::task::{Context as TaskContext, Poll, Waker};

  let get_req = |path: &str| Request::new("GET", path, Headers::new(), None, BodyLimit::default());

  fn build_ssr_register_plugin_wasm(reg_method: &str, reg_payload: &[u8], call_response: &[u8]) -> Vec<u8> {
    let esc = crate::common::wasm_helpers::escape_wat_bytes;
    let impl_body = format!(
      "(data (i32.const 512) \"ssr\") (data (i32.const 520) \"{reg_method}\") (data (i32.const 1024) \"{}\") (data (i32.const 2048) \"{}\") (func (export \"apply\") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const {}) (i32.const 1024) (i32.const {}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export \"on-event\") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export \"on-call\") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const {})) (i32.const 256)) (func (export \"dispose\"))",
      esc(reg_payload),
      esc(call_response),
      reg_method.len(),
      reg_payload.len(),
      call_response.len(),
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &impl_body)
  }

  async fn read_body(server: &Server, path: &str) -> (u16, String) {
    let resp = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
    let status = resp.status;
    let body = match resp.body {
      FinalizedBody::Empty | FinalizedBody::Head { .. } => String::new(),
      FinalizedBody::Bytes(b) => String::from_utf8(b.to_vec()).unwrap(),
      FinalizedBody::Stream { stream: mut s, .. } => {
        let mut out = Vec::new();
        while let Some(chunk) = s.next().await {
          out.extend_from_slice(&chunk.unwrap());
        }
        String::from_utf8(out).unwrap()
      }
      FinalizedBody::NativeStream { stream: mut s, .. } => {
        let mut out = Vec::new();
        while let Some(chunk) = s.next().await {
          out.extend_from_slice(&chunk.unwrap());
        }
        String::from_utf8(out).unwrap()
      }
    };
    (status, body)
  }

  let tmp = TestProject::new("ssr-template-routes").with_config("- id: ssr\n  name: \"@cordisjs/ssr\"\n- id: tpl\n  name: \"@cordisjs/template\"\n");
  let rt = boot_runtime(&tmp.worker_config_no_env()).await;
  let server = Server::new_in_memory(rt.ctx(), ServerConfig::default()).unwrap();
  let tpl_svc = rt.ctx().service::<TemplateService>().expect("TemplateService");
  let bridge = rt.ctx().service_named::<SsrBridge>("std:ssr-bridge").expect("SsrBridge");

  tpl_svc
    .register_template(
      "full.cordis", "<!DOCTYPE html><html><head><title>App</title></head><body><main><slot name=\"banner\">DEFAULT_BANNER</slot><slot name=\"missing\">FALLBACK_MISSING</slot></main></body></html>",
    )
    .unwrap();
  tpl_svc.register_template("frag.cordis", "<section><slot name=\"banner\">DEFAULT_BANNER</slot></section>").unwrap();

  mount_template_route(rt.ctx(), "/full", "full.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(rt.ctx(), "/full-stream", "full.cordis", |_| HashMap::new()).unwrap();
  mount_template_route(rt.ctx(), "/frag", "frag.cordis", |_| HashMap::new()).unwrap();
  mount_template_stream_route(rt.ctx(), "/frag-stream", "frag.cordis", |_| HashMap::new()).unwrap();

  // Warm the resolved template cache so the inline fast path is eligible.
  assert!(tpl_svc.render("full.cordis", &HashMap::new()).is_ok());
  assert!(tpl_svc.render("frag.cordis", &HashMap::new()).is_ok());

  // Phase 1: Zero head hooks & zero slot providers -> O(1) synchronous inline fast path.
  let mut tcx = TaskContext::from_waker(Waker::noop());
  let mut fast_fut = Box::pin(server.inject(get_req("/frag")));
  let Poll::Ready(fast_resp) = fast_fut.as_mut().poll(&mut tcx) else {
    panic!("expected /frag to take O(1) inline fast path when no SSR hooks or slot providers exist");
  };
  let FinalizedBody::Bytes(fast_bytes) = fast_resp.body else { panic!("expected buffered bytes") };
  assert_eq!((fast_resp.status, std::str::from_utf8(&fast_bytes).unwrap()), (200, "<section>DEFAULT_BANNER</section>"));

  for path in ["/full", "/full-stream"] {
    let (st, body) = read_body(&server, path).await;
    assert_eq!(st, 200, "{path}");
    assert!(body.contains("DEFAULT_BANNER") && body.contains("FALLBACK_MISSING"), "{path}: {body}");
    assert!(!body.contains("wasm-head"), "{path}: {body}");
  }

  // Phase 2: Mount real WASM head-hook & slot-provider plugins via std:ssr RPC bridge.
  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits::default()).with_allowed_inject([SERVICE_SSR]);
  let reg_head = encode_postcard(&RegisterHeadHookRequest { priority: 0, event_name: "head".into() }).unwrap();
  let head_resp = encode_postcard(&vec![
    SsrHeadElement::Meta { name: "description".into(), content: "wasm-head & <ok>".into() },
    SsrHeadElement::Link { rel: "canonical".into(), href: "https://example.com/p".into() },
    SsrHeadElement::Link { rel: "icon".into(), href: "javascript:alert(1)".into() },
  ])
  .unwrap();
  let reg_slot = encode_postcard(&RegisterSlotProviderRequest { slot_name: "banner".into(), priority: 0, source: SlotProviderSource::Event("render".into()) }).unwrap();
  let slot_resp = encode_postcard(&"WASM_BANNER_CONTENT".to_owned()).unwrap();

  let f_head = crate::common::mount_wasm_bytes(rt.ctx(), &loader, "ssr-head-plug", build_ssr_register_plugin_wasm("register_head_hook", &reg_head, &head_resp), &[SERVICE_SSR]).await;
  let f_slot = crate::common::mount_wasm_bytes(rt.ctx(), &loader, "ssr-slot-plug", build_ssr_register_plugin_wasm("register_slot_provider", &reg_slot, &slot_resp), &[SERVICE_SSR]).await;
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (1, 1));

  for path in ["/full", "/full-stream"] {
    let (st, body) = read_body(&server, path).await;
    assert_eq!(st, 200, "{path}");
    let head_close = body.find("</head>").unwrap_or_else(|| panic!("missing </head> in {path}: {body}"));
    let head_section = &body[..head_close];
    assert!(head_section.contains("<meta name=\"description\" content=\"wasm-head &amp; &lt;ok&gt;\">"), "{path}: {body}");
    assert!(head_section.contains("<link rel=\"canonical\" href=\"https://example.com/p\">"), "{path}: {body}");
    assert!(head_section.contains("href=\"about:blank\"") && !body.contains("javascript:"), "{path}: {body}");
    assert!(body.contains("WASM_BANNER_CONTENT"), "{path}: {body}");
    if path == "/full" {
      assert!(!body.contains("DEFAULT_BANNER"), "{path}: {body}");
    }
    assert!(body.contains("FALLBACK_MISSING"), "{path}: {body}");
  }
  for path in ["/frag", "/frag-stream"] {
    let (st, body) = read_body(&server, path).await;
    assert_eq!(st, 200, "{path}");
    assert!(!body.to_ascii_lowercase().starts_with("<!doctype html>"), "partial fragment must remain unwrapped under native Html::Head hoisting ({path}): {body}");
    assert!(body.contains("<meta name=\"description\" content=\"wasm-head &amp; &lt;ok&gt;\">"), "{path}: {body}");
    assert!(body.contains("<link rel=\"canonical\" href=\"https://example.com/p\">"), "{path}: {body}");
    assert!(body.contains("href=\"about:blank\"") && !body.contains("javascript:"), "{path}: {body}");
    assert!(body.contains("WASM_BANNER_CONTENT"), "{path}: {body}");
  }

  // Phase 3: Unload both WASM plugins -> hooks/slots removed and O(1) inline fast path restored.
  f_head.dispose().await.unwrap();
  f_slot.dispose().await.unwrap();
  assert_eq!((bridge.head_hook_count(), bridge.slot_provider_count()), (0, 0));

  let mut restored_fut = Box::pin(server.inject(get_req("/frag")));
  let Poll::Ready(restored_resp) = restored_fut.as_mut().poll(&mut tcx) else {
    panic!("expected /frag to restore O(1) inline fast path after WASM plugin unload");
  };
  let FinalizedBody::Bytes(restored_bytes) = restored_resp.body else { panic!("expected buffered bytes") };
  assert_eq!((restored_resp.status, std::str::from_utf8(&restored_bytes).unwrap()), (200, "<section>DEFAULT_BANNER</section>"));

  for path in ["/full", "/full-stream", "/frag", "/frag-stream"] {
    let (st, body) = read_body(&server, path).await;
    assert_eq!(st, 200, "{path}");
    assert!(!body.contains("wasm-head") && !body.contains("WASM_BANNER_CONTENT"), "stale SSR output after unload ({path}): {body}");
    assert!(body.contains("DEFAULT_BANNER"), "{path}: {body}");
  }

  rt.shutdown().await;
}

#[tokio::test]
async fn signed_cli_wasm_boot_dedupes_verification_and_preserves_profile_and_ceiling() {
  let dir = TestProject::new("signed-cli-wasm-dedupe-boot");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  dir.write_file("cli_plug.wasm", &wasm_bytes);
  let mut manifest = WasmPluginManifest::new("cli-plug").with_profile(WasmResourceProfile::Standard);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("cli-plug".into()), Some(&manifest)).unwrap();
  manifest = manifest.with_signature(env);
  dir.write_file("cli_plug.wasm.postcard", encode_postcard(&manifest).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    wasm_plugins: vec!["./cli_plug.wasm".into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let log_svc = build_logger(&cfg).unwrap();
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap();
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert_eq!(active[0].manifest.name, "cli-plug");
  assert_eq!(active[0].signer_key_id, Some(kp.public_key().key_id()));
  assert_eq!(rt.wasm_loader().limits(), &WasmResourceLimits::from_profile(WasmResourceProfile::Standard));
  rt.shutdown().await;
}

#[tokio::test]
async fn multi_instance_signed_wasm_boot_shares_verified_boot_cache() {
  let dir = TestProject::new("multi-instance-signed-wasm");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  dir.write_file("shared.wasm", &wasm_bytes);
  let mut manifest = WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Minimal);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("shared".into()), Some(&manifest)).unwrap();
  manifest = manifest.with_signature(env);
  dir.write_file("shared.wasm.postcard", encode_postcard(&manifest).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "- id: inst-a\n  name: ./shared.wasm\n- id: inst-b\n  name: ./shared.wasm\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), ..Default::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap();
  let children = rt.include().children();
  assert_eq!(children.len(), 2);
  assert!(children.iter().any(|(id, f)| id == "inst-a" && f.snapshot() == FiberSnapshot::Active));
  assert!(children.iter().any(|(id, f)| id == "inst-b" && f.snapshot() == FiberSnapshot::Active));
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert_eq!(active[0].signer_key_id, Some(kp.public_key().key_id()));
  rt.shutdown().await;
}

#[tokio::test]
async fn signed_cli_wasm_boot_with_non_stem_manifest_preserves_profile_and_ceiling() {
  let dir = TestProject::new("signed-cli-wasm-non-stem-manifest");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  dir.write_file("my_plugin.wasm", &wasm_bytes);
  let mut manifest = WasmPluginManifest::new("my-plugin").with_profile(WasmResourceProfile::Standard);
  manifest.allowed_env.insert("APP_KEY".into());
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("my-plugin".into()), Some(&manifest)).unwrap();
  manifest = manifest.with_signature(env);
  let manifest_path = dir.write_file("custom.manifest.postcard", encode_postcard(&manifest).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "[]\n");
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    wasm_plugins: vec!["./my_plugin.wasm".into()],
    wasm_manifests: vec![manifest_path.to_string_lossy().into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let log_svc = build_logger(&cfg).unwrap();
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .unwrap();
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert_eq!(active[0].manifest.name, "my-plugin");
  assert_eq!(active[0].signer_key_id, Some(kp.public_key().key_id()));
  assert_eq!(rt.wasm_loader().limits(), &WasmResourceLimits::from_profile(WasmResourceProfile::Standard));
  rt.shutdown().await;
}

#[tokio::test]
async fn multi_instance_signed_wasm_without_sidecar_fails_closed_with_plugin_name_mismatch() {
  let dir = TestProject::new("multi-instance-signed-wasm-no-sidecar");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  let wasm_path = dir.write_file("shared.wasm", &wasm_bytes);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("inst-a".into()), None).unwrap();
  dir.write_file(cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path).file_name().unwrap().to_str().unwrap(), cordis_package_wasm::encode_wasm_envelope(&env).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "- id: inst-a\n  name: ./shared.wasm\n- id: inst-b\n  name: ./shared.wasm\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), ..Default::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let err =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .err()
      .expect("second instance with differing id without sidecar must fail closed")
      .to_string();
  assert!(err.contains("plugin name mismatch") || err.contains("PluginNameMismatch") || (err.contains("inst-b") && err.contains("inst-a")), "expected PluginNameMismatch, got: {err}");
}

#[tokio::test]
async fn duplicate_path_signed_wasm_rejects_conflicting_preloaded_manifest() {
  let dir = TestProject::new("dup-path-signed-manifest-conflict");
  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  dir.write_file("shared.wasm", &wasm_bytes);
  let mut sidecar = WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Minimal);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("shared".into()), Some(&sidecar)).unwrap();
  sidecar = sidecar.with_signature(env);
  dir.write_file("shared.wasm.postcard", encode_postcard(&sidecar).unwrap());

  // 1. Conflicting CLI preloaded manifest against signed on-disk sidecar must fail boot.
  let mut conflict = WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Standard);
  let conflict_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("shared".into()), Some(&conflict)).unwrap();
  conflict = conflict.with_signature(conflict_env);
  let conflict_path = dir.write_file("conflict.manifest.postcard", encode_postcard(&conflict).unwrap());
  let cfg_path = dir.write_file("cordis.yml", "- id: inst-a\n  name: ./shared.wasm\n- id: shared\n  name: ./shared.wasm\n");
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    wasm_manifests: vec![conflict_path.to_string_lossy().into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let log_svc = build_logger(&cfg).unwrap();
  let err =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .err()
      .expect("conflicting preloaded manifest must fail boot")
      .to_string();
  assert!(err.contains("conflicts with signed sidecar"), "expected sidecar conflict error, got: {err}");

  // 2. Without on-disk sidecar, second declaration with conflicting preloaded manifest digest must fail boot.
  std::fs::remove_file(dir.join("shared.wasm.postcard")).unwrap();
  let wasm_path = dir.join("shared.wasm");
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("shared".into()), Some(&WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Minimal))).unwrap();
  dir.write_file(cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path).file_name().unwrap().to_str().unwrap(), cordis_package_wasm::encode_wasm_envelope(&sig_env).unwrap());
  let m1 = WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Minimal);
  let m1_path = dir.write_file("m1.manifest.postcard", encode_postcard(&m1).unwrap());
  let m2 = WasmPluginManifest::new("shared").with_profile(WasmResourceProfile::Standard);
  let m2_path = dir.write_file("m2.manifest.postcard", encode_postcard(&m2).unwrap());
  let cfg2_path = dir.write_file("cordis2.yml", "- id: shared\n  name: ./shared.wasm\n");
  let cfg2 = WorkerConfig {
    path: cfg2_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    wasm_plugins: vec!["./shared.wasm".into()],
    wasm_manifests: vec![m2_path.to_string_lossy().into()],
    env: no_env_opts(),
    ..Default::default()
  };
  let _ = m1_path;
  let log_svc2 = build_logger(&cfg2).unwrap();
  let err2 =
    NativeRuntime::boot(&cfg2, &log_svc2.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .err()
      .expect("mismatched preloaded manifest digest must fail boot")
      .to_string();
  assert!(err2.contains("manifest digest") || err2.contains("ManifestDigestMismatch") || err2.contains("digest"), "expected manifest digest mismatch, got: {err2}");
}

#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn wasm_template_bridge_slots_props_render_template_reentrancy_and_helpers() {
  use cordis_package_wasm::wire::services::ssr::{RegisterTemplateHelperRequest, TemplateValue as WireTemplateValue};

  // Builds a WASM slot provider that checks incoming `(slot_name, props)` payload length > expected minimum
  // (proving non-empty postcard-encoded slot props arrived) and returns structured `FragmentBody::Nodes`.
  fn build_props_checking_slot_wasm(reg_payload: &[u8], ok_body: &[u8], empty_body: &[u8], min_payload_len: usize) -> Vec<u8> {
    let esc = crate::common::wasm_helpers::escape_wat_bytes;
    let impl_body = format!(
      concat!(
        r#"(data (i32.const 512) "ssr") (data (i32.const 520) "register_slot_provider")"#,
        r#" (data (i32.const 1024) "{reg}") (data (i32.const 2048) "{ok}") (data (i32.const 3072) "{empty}")"#,
        r#" (func (export "apply") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const 22) (i32.const 1024) (i32.const {reg_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))"#,
        r#" (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))"#,
        r#" (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (if (i32.ge_u (local.get 5) (i32.const {min_len})) (then (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const {ok_len}))) (else (i32.store (i32.const 260) (i32.const 3072)) (i32.store (i32.const 264) (i32.const {empty_len})))) (i32.const 256))"#,
        r#" (func (export "dispose"))"#
      ),
      reg = esc(reg_payload),
      ok = esc(ok_body),
      empty = esc(empty_body),
      reg_len = reg_payload.len(),
      min_len = min_payload_len,
      ok_len = ok_body.len(),
      empty_len = empty_body.len(),
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &impl_body)
  }

  // Builds a WASM slot provider that attempts a nested `render_template` call inside `on-call`.
  fn build_reentrant_render_template_slot_wasm(reg_payload: &[u8], nested_req: &[u8], ok_rej: &[u8], ok_pass: &[u8]) -> Vec<u8> {
    let esc = crate::common::wasm_helpers::escape_wat_bytes;
    let impl_body = format!(
      concat!(
        r#"(data (i32.const 512) "ssr") (data (i32.const 520) "register_slot_provider") (data (i32.const 560) "render_template")"#,
        r#" (data (i32.const 1024) "{reg}") (data (i32.const 1536) "{nested}") (data (i32.const 2048) "{pass}") (data (i32.const 2560) "{rej}")"#,
        r#" (func (export "apply") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const 22) (i32.const 1024) (i32.const {reg_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))"#,
        r#" (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))"#,
        r#" (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 560) (i32.const 15) (i32.const 1536) (i32.const {nested_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0)) (then (i32.store (i32.const 260) (i32.const 2048)) (i32.store (i32.const 264) (i32.const {pass_len}))) (else (i32.store (i32.const 260) (i32.const 2560)) (i32.store (i32.const 264) (i32.const {rej_len})))) (i32.const 256))"#,
        r#" (func (export "dispose"))"#
      ),
      reg = esc(reg_payload),
      nested = esc(nested_req),
      pass = esc(ok_pass),
      rej = esc(ok_rej),
      reg_len = reg_payload.len(),
      nested_len = nested_req.len(),
      pass_len = ok_pass.len(),
      rej_len = ok_rej.len(),
    );
    build_guest_component_wasm(HostImports::CALL_ONLY, 1, 4096, &impl_body)
  }

  let ctx = Context::new();
  let bridge = SsrBridge::new();
  let rpc = ssr_rpc_service(bridge.clone());
  let mut head = cordis_ssr::RenderHead::new();
  head.register_fn(|page| vec![cordis_ssr::h("meta").attr("name", "x-tpl").attr("content", page.title.clone())]);
  let _hp = ctx.provide_named("std:ssr", Arc::new(head)).unwrap();

  struct CliSlotResolver(SsrBridge);
  impl cordis_template::TemplateSlotResolver for CliSlotResolver {
    fn has_providers(&self) -> bool {
      self.0.slot_provider_count() > 0
    }
    fn has_provider_for(&self, slot_name: &str) -> bool {
      self.0.has_slot_provider(slot_name)
    }
    fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> cordis_template::SlotFuture {
      let (br, name, props) = (self.0.clone(), slot_name.to_owned(), props.to_vec());
      Box::pin(async move { Ok(br.render_slot(&name, &props).await) })
    }
  }
  let _rp = ctx.provide_named(cordis_template::SERVICE_TEMPLATE_SLOT_RESOLVER, Arc::new(cordis_template::TemplateSlotResolverService::new(Arc::new(CliSlotResolver(bridge.clone()))))).unwrap();
  let _sp = ctx.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).unwrap();

  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig { max_concurrent_renders: 1, ..TemplateConfig::default() }));
  tpl_svc.bind_context(&ctx);
  tpl_svc
    .register_template(
      "cli/full.cordis",
      r#"<!doctype html><html><head><title>{title}</title></head><body><h1>{greet(user)}</h1><slot name="card">fb</slot><slot name="async_slot">afb</slot><slot name="reenter">rfb</slot></body></html>"#,
    )
    .unwrap();
  tpl_svc.register_template("cli/leaf.cordis", "<p>LEAF</p>").unwrap();
  tpl_svc.register_async_slot("async_slot", || async { Ok("<em>ASYNC_SLOT</em>".to_owned()) });
  let _tp = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
  let ctx = ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("cli".into()) });

  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits::default()).with_allowed_inject([SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME]);

  // 1. Mount WASM slot provider verifying non-empty props & returning validated HtmlNode with unsafe tags/attrs stripped.
  let reg_card = encode_postcard(&RegisterSlotProviderRequest { slot_name: "card".into(), priority: 0, source: SlotProviderSource::Event("render_card".into()) }).unwrap();
  let ok_body = encode_postcard(&SsrFragmentBody::Nodes(vec![
    SsrHtmlNode::element("div").attr("class", "card").attr("onclick", "xss()").child(SsrHtmlNode::element("strong").child("PROPS_OK")).child(SsrHtmlNode::element("script").child("bad()")),
  ]))
  .unwrap();
  let empty_body = encode_postcard(&SsrFragmentBody::Text("EMPTY_PROPS".into())).unwrap();
  // `("card", &[])` encodes to 6 bytes; with non-empty props it is > 10 bytes.
  let f_card = crate::common::mount_wasm_bytes(&ctx, &loader, "slot-card", build_props_checking_slot_wasm(&reg_card, &ok_body, &empty_body, 10), &[SERVICE_SSR]).await;

  // 2. Mount WASM slot provider that attempts nested `render_template` (must fail immediately with re-entrancy error even with max_concurrent_renders = 1).
  let reg_reenter = encode_postcard(&RegisterSlotProviderRequest { slot_name: "reenter".into(), priority: 0, source: SlotProviderSource::Event("reenter".into()) }).unwrap();
  let nested_req = encode_postcard(&RenderTemplateRequest { template_id: "leaf.cordis".into(), props: vec![] }).unwrap();
  let f_reenter = crate::common::mount_wasm_bytes(
    &ctx,
    &loader,
    "slot-reenter",
    build_reentrant_render_template_slot_wasm(
      &reg_reenter,
      &nested_req,
      &encode_postcard(&SsrFragmentBody::Text("REENTRY_BLOCKED".into())).unwrap(),
      &encode_postcard(&SsrFragmentBody::Text("REENTRY_ALLOWED".into())).unwrap(),
    ),
    &[SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME],
  )
  .await;

  // 3. Mount WASM plugin registering a postcard-framed template helper `greet`.
  let reg_helper = encode_postcard(&RegisterTemplateHelperRequest { helper_name: "greet".into(), event_name: "on_greet".into() }).unwrap();
  let helper_reply = encode_postcard(&WireTemplateValue::String("HELLO_WASM".into())).unwrap();
  let f_helper = crate::common::mount_wasm_bytes(
    &ctx,
    &loader,
    "tpl-helper",
    crate::common::build_apply_calls_wasm(&[(SERVICE_SSR, "register_template_helper", &reg_helper)], &helper_reply, false),
    &[SERVICE_SSR, cordis_template::TEMPLATE_SERVICE_NAME],
  )
  .await;
  assert!(tpl_svc.has_scoped_host_fn("cli", "greet"));

  // 4. Top-level render_template resolves helper, async_slot, WASM slot provider (with props + HtmlNode), RenderHead hook, and blocks nested render_template.
  let host_caller = WasmRpcCallerContext::host().with_context(ctx.clone());
  let props = encode_postcard(&HashMap::from([("title".to_owned(), TemplateValue::String("Dash".into())), ("user".to_owned(), TemplateValue::String("Ada".into()))])).unwrap();
  let resp: RenderTemplateResponse = rpc_ok(&rpc, &host_caller, "render_template", &RenderTemplateRequest { template_id: "full.cordis".into(), props }).await;
  assert!(resp.html.contains(r#"<meta name="x-tpl" content="Dash"></head>"#), "missing head hook: {}", resp.html);
  assert!(resp.html.contains("<h1>HELLO_WASM</h1>"), "missing helper output: {}", resp.html);
  assert!(resp.html.contains(r#"<div class="card"><strong>PROPS_OK</strong></div>"#), "missing validated HtmlNode slot with props: {}", resp.html);
  assert!(!resp.html.contains("onclick") && !resp.html.contains("<script"), "unsafe attr/tag leaked: {}", resp.html);
  assert!(resp.html.contains("<em>ASYNC_SLOT</em>"), "missing async_slot: {}", resp.html);
  assert!(resp.html.contains("REENTRY_BLOCKED"), "nested render_template was not blocked immediately: {}", resp.html);

  // 5. Unloading the helper plugin removes the helper from HostRegistry.
  f_helper.dispose().await.unwrap();
  assert!(!tpl_svc.has_scoped_host_fn("cli", "greet"));
  assert_eq!(bridge.template_helper_count(), 0);

  for f in [f_reenter, f_card] {
    f.dispose().await.unwrap();
  }
  ctx.fiber().dispose().await.unwrap();
}

crate::common::mt_test!(cli_wasm_signed_without_sidecar_colliding_stems_and_stem_manifest_hmr, async {
  use crate::common::{no_env_opts, ps};
  let dir = TestProject::new("cli-wasm-manifest-registry");
  let cfg_empty = dir.write_file("cordis.yml", "[]\n");
  let (sk_path, pk_path) = (dir.join("cli-wasm-signer.sk"), dir.join("cli-wasm-signer.pk"));
  crate::common::keygen(&sk_path, &pk_path, true).unwrap();
  let sk = cordis_cli::load_secret_key(&sk_path).unwrap();

  // 1. Real ML-DSA-65 signed `--wasm` boot without sidecar must succeed (synthetic cli-wasm-0 falls back to file stem).
  let alpha_bytes = build_static_plugin_wasm(b"alpha", b"ev");
  let alpha_path = dir.write_file("alpha.wasm", &alpha_bytes);
  let alpha_env = sign_wasm_artifact(&sk, &alpha_bytes, Some("alpha".into()), None).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&alpha_path), cordis_package_wasm::encode_wasm_envelope(&alpha_env).unwrap()).unwrap();

  let signed_cfg = WorkerConfig {
    base_url: Some(ps(dir.path())),
    path: ps(&cfg_empty),
    wasm_plugins: vec!["./alpha.wasm".into()],
    trust_keys: vec![ps(&pk_path)],
    allow_unsigned_wasm: false,
    env: no_env_opts(),
    ..Default::default()
  };
  let rt = boot_runtime(&signed_cfg).await;
  assert!(rt.include().wasm_plugins().get(&alpha_path).is_some(), "signed --wasm without sidecar should boot cleanly");
  rt.shutdown().await;

  // User-authored cordis.yml with mismatched explicit id must still fail closed with PluginNameMismatch.
  let bad_id_cfg_path = dir.write_file("bad_id.yml", "- id: wrong-id\n  name: ./alpha.wasm\n");
  let bad_id_cfg = WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&bad_id_cfg_path), trust_keys: vec![ps(&pk_path)], allow_unsigned_wasm: false, env: no_env_opts(), ..Default::default() };
  assert_err_contains(crate::common::try_boot_runtime(&bad_id_cfg).await, "wrong-id");

  // 2. Colliding-stem `--wasm` plugins bound via positional `--wasm-manifest` must stay isolated by declaration ID.
  let p_a = dir.write_file("dir_a/plugin.wasm", build_static_plugin_wasm(b"a", b"ev"));
  let p_b = dir.write_file("dir_b/plugin.wasm", build_static_plugin_wasm(b"b", b"ev"));
  let m_a = dir.write_file("m_a.yaml", "name: plug-alpha\nallowed_events:\n  - ev/alpha\n");
  let m_b = dir.write_file("m_b.yaml", "name: plug-beta\nallowed_events:\n  - ev/beta\n");
  let colliding_cfg = WorkerConfig {
    base_url: Some(ps(dir.path())),
    path: ps(&cfg_empty),
    wasm_plugins: vec!["./dir_a/plugin.wasm".into(), "./dir_b/plugin.wasm".into()],
    wasm_manifests: vec![ps(&m_a), ps(&m_b)],
    allow_unsigned_wasm: true,
    env: no_env_opts(),
    ..Default::default()
  };
  let rt_col = boot_runtime(&colliding_cfg).await;
  let act_a = rt_col.include().wasm_plugins().get(&p_a).expect("dir_a/plugin.wasm active");
  let act_b = rt_col.include().wasm_plugins().get(&p_b).expect("dir_b/plugin.wasm active");
  assert_eq!(act_a.manifest.name, "plug-alpha");
  assert!(act_a.manifest.allowed_events.contains("ev/alpha") && !act_a.manifest.allowed_events.contains("ev/beta"));
  assert_eq!(act_b.manifest.name, "plug-beta");
  assert!(act_b.manifest.allowed_events.contains("ev/beta") && !act_b.manifest.allowed_events.contains("ev/alpha"));
  rt_col.shutdown().await;

  // 3. `cordis.yml` plugin with custom id + stem-matched `--wasm-manifest` preserves manifest across boot, spawn, and HMR.
  let stem_wasm = dir.write_file("stem_plug.wasm", build_static_plugin_wasm(b"v1", b"ev"));
  let stem_manifest = dir.write_file("stem_manifest.yaml", "name: stem_plug\nallowed_events:\n  - stem/ok\n");
  let stem_cfg_path = dir.write_file("stem.yml", "- id: custom-decl-id\n  name: ./stem_plug.wasm\n");
  let stem_cfg =
    WorkerConfig { base_url: Some(ps(dir.path())), path: ps(&stem_cfg_path), wasm_manifests: vec![ps(&stem_manifest)], allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() };
  let rt_stem = boot_runtime(&stem_cfg).await;
  let active_stem = rt_stem.include().wasm_plugins().get(&stem_wasm).expect("stem_plug.wasm active");
  assert_eq!(active_stem.manifest.name, "stem_plug");
  assert!(active_stem.manifest.allowed_events.contains("stem/ok"));
  #[cfg(feature = "hmr")]
  {
    let hmr = WasmHmr::with_defaults(rt_stem.ctx().clone(), rt_stem.wasm_loader().clone());
    hmr
      .register_with_reload_context(&active_stem.path, active_stem.component.clone(), (*active_stem.manifest).clone(), Some(active_stem.observer.clone()), active_stem.reload_context.clone())
      .unwrap();
    std::fs::write(&stem_wasm, build_static_plugin_wasm(b"v2", b"ev")).unwrap();
    let ev = hmr.reload_path(&stem_wasm).await;
    assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected stem-matched manifest HMR reload, got: {ev:?}");
    let reloaded_manifest = hmr.manifest(&stem_wasm).expect("reloaded manifest");
    assert_eq!(reloaded_manifest.name, "stem_plug");
    assert!(reloaded_manifest.allowed_events.contains("stem/ok"));
    hmr.dispose();
  }
  rt_stem.shutdown().await;
});

#[cfg(feature = "json")]
crate::common::mt_test!(unnamed_cli_wasm_manifest_preserves_capabilities_under_file_stem_and_respects_verified_sidecar, async {
  use crate::common::{no_env_opts, ps};
  use cordis_cli::resolve_worker_wasm_capabilities;
  use cordis_package_wasm::{WasmCapabilitySet, WasmPluginManifest};

  // 1. Unit check: synthetic `cli-wasm-0` declaration with an unnamed manifest populates all 7 capability sets under `.wasm` file stem.
  let mut unnamed = WasmPluginManifest::new("");
  unnamed.inject.insert("std:http".into());
  unnamed.allowed_events.insert("demo:allowed".into());
  unnamed.allowed_outbound_hosts.insert("api.example.com".into());
  unnamed.allowed_env.insert("DEMO_KEY".into());
  unnamed.allowed_kv_stores.insert("demo-kv".into());
  unnamed.allowed_variables.insert("demo-var".into());
  unnamed.allowed_provides.insert("custom:demo".into());

  let tree = vec![cfg_val!({ "id": "cli-wasm-0", "name": "./plugins/demo.wasm" })];
  let manifests = HashMap::from([("cli-wasm-0".to_owned(), unnamed.clone())]);
  let policy = resolve_worker_wasm_capabilities(&["std:logger".into()], &["DEMO_KEY".into()], &tree, &manifests, &[]).unwrap();
  let stem_ceiling = policy.ceiling_for_plugin("demo");
  assert!(stem_ceiling.allowed_inject().contains("std:http"));
  assert!(stem_ceiling.allowed_inject().contains("std:logger"));
  assert!(stem_ceiling.allowed_events().contains("demo:allowed"));
  assert!(stem_ceiling.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
  assert!(!stem_ceiling.allowed_outbound_hosts().is_allowed(&Url::parse("https://evil.example.com/").unwrap()));
  assert!(stem_ceiling.allowed_env().contains("DEMO_KEY"));
  assert!(stem_ceiling.allowed_kv_stores().contains("demo-kv"));
  assert!(stem_ceiling.allowed_variables().contains("demo-var"));
  assert!(stem_ceiling.allowed_provides().contains("custom:demo"));

  // 2. Verified sidecar recorded in `verified_keys` blocks an unnamed CLI manifest from widening capabilities on that stem.
  let mut verified_sc = WasmPluginManifest::new("demo");
  verified_sc.allowed_events.insert("signed:only".into());
  let strict_policy = resolve_worker_wasm_capabilities(&["std:logger".into()], &["DEMO_KEY".into()], &tree, &manifests, &[(None, verified_sc)]).unwrap();
  let strict_ceiling = strict_policy.ceiling_for_plugin("demo");
  assert!(strict_ceiling.allowed_events().contains("signed:only"));
  assert!(!strict_ceiling.allowed_events().contains("demo:allowed"));
  assert!(!strict_ceiling.allowed_inject().contains("std:http"));
  assert!(!strict_ceiling.allowed_inject().contains("std:logger"));
  assert!(strict_ceiling.allowed_env().is_empty());
  assert!(strict_ceiling.allowed_kv_stores().is_empty());
  assert!(strict_ceiling.allowed_variables().is_empty());
  assert!(strict_ceiling.allowed_provides().is_empty());

  // 3. End-to-end runtime spawn: `--wasm ./plugins/demo.wasm` + unnamed `--wasm-manifest ./demo.json` retains declared capabilities after loader clamping and denies undeclared ones.
  let dir = TestProject::new("unnamed-cli-manifest-runtime").with_empty_config();
  let wasm_path = dir.write_file("plugins/demo.wasm", build_static_plugin_wasm(b"ok", b"demo:allowed"));
  let manifest_path = dir.write_file(
    "demo.json",
    r#"{
      "inject": ["std:http"],
      "allowed_events": ["demo:allowed"],
      "allowed_outbound_hosts": ["api.example.com"],
      "allowed_env": ["DEMO_KEY"],
      "allowed_kv_stores": ["demo-kv"],
      "allowed_variables": ["demo-var"],
      "allowed_provides": ["custom:demo"]
    }"#,
  );
  let cfg = WorkerConfig {
    base_url: Some(ps(dir.path())),
    path: ps(dir.cfg_path()),
    wasm_plugins: vec!["./plugins/demo.wasm".into()],
    wasm_manifests: vec![ps(&manifest_path)],
    env_allow: vec!["DEMO_KEY".into()],
    allow_unsigned_wasm: true,
    env: no_env_opts(),
    ..Default::default()
  };
  let rt = boot_runtime(&cfg).await;
  let active = rt.include().wasm_plugins().get(&wasm_path).expect("demo.wasm spawned");
  assert_eq!(active.manifest.name, "demo");
  let boot_ceiling = rt.wasm_loader().capability_ceiling();
  let clamped = WasmCapabilitySet::from_manifest(&active.manifest).unwrap().clamp_to_policy_for_plugin(boot_ceiling, &active.manifest.name, false);
  assert!(clamped.allowed_inject().contains("std:http") && !clamped.allowed_inject().contains("std:kv"));
  assert!(clamped.allowed_events().contains("demo:allowed") && !clamped.allowed_events().contains("demo:denied"));
  assert!(clamped.allowed_outbound_hosts().is_allowed(&Url::parse("https://api.example.com/").unwrap()));
  assert!(!clamped.allowed_outbound_hosts().is_allowed(&Url::parse("https://denied.example.com/").unwrap()));
  assert!(clamped.allowed_env().contains("DEMO_KEY") && !clamped.allowed_env().contains("OTHER_KEY"));
  assert!(clamped.allowed_kv_stores().contains("demo-kv") && !clamped.allowed_kv_stores().contains("other-kv"));
  assert!(clamped.allowed_variables().contains("demo-var") && !clamped.allowed_variables().contains("other-var"));
  assert!(clamped.allowed_provides().contains("custom:demo") && !clamped.allowed_provides().contains("custom:other"));
  rt.shutdown().await;
});

#[cfg(feature = "template")]
#[tokio::test]
async fn template_config_zero_render_timeout_maps_to_none_and_slot_resolver_propagates_errors() {
  // 1. render_options.render_timeout_ms = 0 maps to None (unlimited); positive value preserved.
  let cfg_zero = parse_template_config_value(&cfg_val!({ "render_options": { "render_timeout_ms": 0 } })).unwrap();
  assert_eq!(cfg_zero.render_options.render_timeout, None);
  let cfg_pos = parse_template_config_value(&cfg_val!({ "render_options": { "render_timeout_ms": 250 } })).unwrap();
  assert_eq!(cfg_pos.render_options.render_timeout, Some(Duration::from_millis(250)));

  // 2. SsrBridgeSlotResolver in NativeRuntime distinguishes unloaded/reloading providers (Ok(None) fallback)
  //    from failing/trapping WASM slot providers (Err propagated under ErrorMode::Strict).
  let trapping_reg = encode_postcard(&RegisterSlotProviderRequest { slot_name: "trapping_slot".into(), priority: 0, source: SlotProviderSource::Event("render_trap".into()) }).unwrap();
  let trapping_wasm = build_guest_component_wasm(
    HostImports::CALL_ONLY,
    1,
    2048,
    &format!(
      concat!(
        r#"(data (i32.const 512) "ssr") (data (i32.const 520) "register_slot_provider") (data (i32.const 1024) "{reg}")"#,
        r#" (func (export "apply") (param i32 i32) (result i32) (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const 22) (i32.const 1024) (i32.const {reg_len}) (i32.const 128)) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))"#,
        r#" (func (export "on-event") (param i32 i32 i32 i32) (result i32) (unreachable))"#,
        r#" (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (unreachable))"#,
        r#" (func (export "dispose"))"#
      ),
      reg = crate::common::wasm_helpers::escape_wat_bytes(&trapping_reg),
      reg_len = trapping_reg.len(),
    ),
  );
  let dir = TestProject::new("slot-resolver-error-prop").with_config("- id: tpl\n  name: \"@cordisjs/template\"\n  config:\n    render_options:\n      error_mode: strict\n");
  let cfg = WorkerConfig { base_url: Some(crate::common::ps(dir.path())), path: crate::common::ps(dir.cfg_path()), allow_unsigned_wasm: true, env: no_env_opts(), ..Default::default() };
  let rt = boot_runtime(&cfg).await;
  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits::default()).with_allowed_inject([SERVICE_SSR]);
  let _f_trap = crate::common::mount_wasm_bytes(rt.ctx(), &loader, "trap-provider", trapping_wasm, &[SERVICE_SSR]).await;
  let resolver = rt.ctx().get_named::<cordis_template::TemplateSlotResolverService>(cordis_template::SERVICE_TEMPLATE_SLOT_RESOLVER).expect("slot resolver registered");
  let ssr_rpc = rt.ctx().get_named::<WasmRpcService>(SERVICE_SSR).expect("ssr rpc registered");

  // Unregistered slot returns Ok(None) (falls back to template default slot content).
  assert_eq!(resolver.resolve_slot("missing_slot", &[]).await.unwrap(), None);

  // Provider without an active WASM handle (e.g. during reload/unload) returns Ok(None) so fallback works.
  let caller = pcaller(99, &WasmResourceLimits::default());
  let _reg: RegisterSlotProviderResponse = rpc_ok(
    &ssr_rpc,
    &caller,
    "register_slot_provider",
    &RegisterSlotProviderRequest { slot_name: "reloading_slot".into(), priority: 0, source: SlotProviderSource::Event("nonexistent:slot_ev".into()) },
  )
  .await;
  assert!(resolver.has_provider_for("reloading_slot"));
  assert_eq!(resolver.resolve_slot("reloading_slot", &[]).await.unwrap(), None);

  let tpl_svc = rt.ctx().get_service::<TemplateService>().expect("TemplateService provided");
  tpl_svc.register_template("fallback.cordis", r#"<div><slot name="reloading_slot">fallback</slot></div>"#).unwrap();
  use futures_util::TryStreamExt as _;
  let fb_chunks: Vec<String> = tpl_svc.render_stream("fallback.cordis", &HashMap::new()).unwrap().try_collect().await.unwrap();
  assert!(fb_chunks.concat().contains("fallback"), "reloading slot should render fallback content");

  // Real trapping WASM slot provider surfaces Err and ErrorMode::Strict propagates it.
  assert!(resolver.has_provider_for("trapping_slot"));
  let err = resolver.resolve_slot("trapping_slot", &[]).await.unwrap_err().to_string();
  assert!(err.contains("trapping_slot"), "expected slot name in error, got: {err}");

  tpl_svc.register_template("strict.cordis", r#"<div><slot name="trapping_slot">fallback</slot></div>"#).unwrap();
  let stream = tpl_svc.render_stream("strict.cordis", &HashMap::new()).unwrap();
  let render_err = stream.try_collect::<Vec<_>>().await.unwrap_err().to_string();
  assert!(render_err.contains("trapping_slot"), "ErrorMode::Strict must propagate slot provider error, got: {render_err}");

  rt.shutdown().await;
}

#[tokio::test]
async fn blob_container_manifest_parsing_signed_immutability_and_policy_ceiling() {
  let items = vec![
    cfg_val!({ "id": "snake-plug", "name": "./snake.wasm", "allowed_blob_containers": ["uploads", "cache"] }),
    cfg_val!({ "id": "camel-plug", "name": "./camel.wasm", "allowedBlobContainers": ["assets"] }),
  ];
  let snake_m = parse_decl_wasm_manifest(&items[0]).unwrap();
  assert!(snake_m.allowed_blob_containers.contains("uploads") && snake_m.allowed_blob_containers.contains("cache"));
  let camel_m = parse_decl_wasm_manifest(&items[1]).unwrap();
  assert!(camel_m.allowed_blob_containers.contains("assets"));

  // Policy ceiling propagates allowed_blob_containers for inline declarations and verified sidecars.
  let mut sidecar = WasmPluginManifest::new("signed-blob");
  sidecar.allowed_blob_containers.insert("signed-bucket".into());
  let policy = cordis_cli::resolve_worker_wasm_capabilities(&[], &[], &items, &HashMap::new(), &[(Some("signed-blob".into()), sidecar.clone())]).unwrap();
  assert!(policy.ceiling_for_plugin("snake-plug").allowed_blob_containers().contains("uploads"));
  assert!(policy.ceiling_for_plugin("camel-plug").allowed_blob_containers().contains("assets"));
  assert!(policy.ceiling_for_plugin("signed-blob").allowed_blob_containers().contains("signed-bucket"));
  assert!(!policy.ceiling_for_plugin("signed-blob").allowed_blob_containers().contains("uploads"));

  // Signed sidecar immutability: inline cordis.yml cannot widen or alter allowed_blob_containers on a signed plugin.
  let wasm_bytes = minimal_component_wasm();
  let ws = TestProject::new("blob-signed-immutability")
    .with_wasm("signed_blob.wasm", &wasm_bytes)
    .with_config("- id: signed-blob\n  name: ./signed_blob.wasm\n  allowed_blob_containers: [approved, escalated]\n");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut sc = WasmPluginManifest::new("signed-blob");
  sc.allowed_blob_containers.insert("approved".into());
  sign_manifest_in_place(&kp, &mut sc, &wasm_bytes);
  ws.write_file("signed_blob.wasm.postcard", postcard::to_allocvec(&sc).unwrap());
  let (fs, _mount) = ws.local_fs();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(
    matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar") && h.message.contains("allowed_blob_containers")),
    "unexpected error: {err:?}"
  );
}

#[tokio::test]
async fn native_runtime_wasi_blobstore_memory_and_fs_persistence_and_denial() {
  // Component that:
  // 1. Checks `container-exists("uploads")` -> records "1" or "0" in KV key "existed_before"
  // 2. If not existing, calls `create-container("uploads")` and checks `container-exists("uploads")` -> records "1" in KV key "exists_after"
  // 3. Calls `create-container("forbidden")` -> records the returned error string in KV key "denied_err"
  let mem_mod = crate::common::common_wat::mem_mod_wat(
    2,
    16384,
    r#"(data (i32.const 4096) "app") (data (i32.const 4128) "uploads") (data (i32.const 4160) "forbidden") (data (i32.const 4192) "existed_before") (data (i32.const 4224) "exists_after") (data (i32.const 4256) "denied_err") (data (i32.const 4288) "1") (data (i32.const 4296) "0")"#,
  );
  let guest_lifts = crate::common::common_wat::GUEST_LIFTS_AND_EXPORT_WAT;
  let wat = format!(
    r#"(component
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv
    (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $kv-err (eq $kv-err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $kv-err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $kv-err)))))
  ))
  (import "wasi:blobstore/container@0.2.0-draft" (instance $bs-cont
    (export "container" (type $cont (sub resource)))
  ))
  (alias export $bs-cont "container" (type $cont-ty))
  (import "wasi:blobstore/blobstore@0.2.0-draft" (instance $bs
    (alias outer 1 $cont-ty (type $cont-o))
    (export "container" (type $c (eq $cont-o)))
    (export "create-container" (func (param "name" string) (result (result (own $c) (error string)))))
    (export "container-exists" (func (param "name" string) (result (result bool (error string)))))
  ))
  (alias export $kv "bucket" (type $bucket-t))
  (alias export $kv "open" (func $kv-open))
  (alias export $kv "[method]bucket.set" (func $kv-set))
  (alias export $bs "create-container" (func $bs-create))
  (alias export $bs "container-exists" (func $bs-exists))
  {mem_mod}
  (core func $c-kv-open (canon lower (func $kv-open) (memory $memory) (realloc $realloc)))
  (core func $c-kv-set (canon lower (func $kv-set) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-t))
  (core func $c-bs-create (canon lower (func $bs-create) (memory $memory) (realloc $realloc)))
  (core func $c-bs-exists (canon lower (func $bs-exists) (memory $memory) (realloc $realloc)))
  (core func $c-cdrop (canon resource.drop $cont-ty))
  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "kv-open" (func $kv-open (param i32 i32 i32)))
    (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "bs-create" (func $bs-create (param i32 i32 i32)))
    (import "env" "bs-exists" (func $bs-exists (param i32 i32 i32)))
    (import "env" "cdrop" (func $cdrop (param i32)))
    (func (export "apply") (param i32 i32) (result i32) (local $b i32) (local $existed i32)
      (call $kv-open (i32.const 4096) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (local.set $b (i32.load (i32.const 516)))

      (call $bs-exists (i32.const 4128) (i32.const 7) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (local.set $existed (i32.load8_u (i32.const 516)))
      (if (local.get $existed)
        (then (call $kv-set (local.get $b) (i32.const 4192) (i32.const 14) (i32.const 4288) (i32.const 1) (i32.const 640)))
        (else
          (call $kv-set (local.get $b) (i32.const 4192) (i32.const 14) (i32.const 4296) (i32.const 1) (i32.const 640))
          (call $bs-create (i32.const 4128) (i32.const 7) (i32.const 512))
          (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
          (call $cdrop (i32.load (i32.const 516)))))

      (call $bs-exists (i32.const 4128) (i32.const 7) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then (unreachable)))
      (if (i32.load8_u (i32.const 516))
        (then (call $kv-set (local.get $b) (i32.const 4224) (i32.const 12) (i32.const 4288) (i32.const 1) (i32.const 640)))
        (else (call $kv-set (local.get $b) (i32.const 4224) (i32.const 12) (i32.const 4296) (i32.const 1) (i32.const 640))))

      (call $bs-create (i32.const 4160) (i32.const 9) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 1)) (then (unreachable)))
      (call $kv-set (local.get $b) (i32.const 4256) (i32.const 10) (i32.load (i32.const 516)) (i32.load (i32.const 520)) (i32.const 640))

      (call $bdrop (local.get $b))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose")))
  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "kv-open" (func $c-kv-open))
    (export "kv-set" (func $c-kv-set))
    (export "bdrop" (func $c-bdrop))
    (export "bs-create" (func $c-bs-create))
    (export "bs-exists" (func $c-bs-exists))
    (export "cdrop" (func $c-cdrop))))))
  {guest_lifts}
)"#
  );
  let wasm_bytes = wat::parse_str(&wat).expect("parse blobstore component WAT");
  let caller = pcaller(1, &WasmResourceLimits::default()).with_allowed_kv_stores(sset(&["app"]));

  // 1. Default in-memory mode (blob_store: None): succeeds, denies disallowed container, creates no blob dir on disk.
  let mem_dir = TestProject::new("blob-runtime-memory");
  mem_dir.write_file("blob_plugin.wasm", &wasm_bytes);
  let mem_cfg_path = mem_dir.write_file("cordis.yml", "- id: blob-plug\n  name: ./blob_plugin.wasm\n  allowed_kv_stores: [app]\n  allowed_blob_containers: [uploads]\n");
  let mem_cfg = WorkerConfig {
    path: mem_cfg_path.to_string_lossy().into(),
    base_url: Some(mem_dir.path().to_string_lossy().into()),
    env: no_env_opts(),
    kv_store: Some("memory".into()),
    blob_store: None,
    allow_unsigned_wasm: true,
    ..Default::default()
  };
  let rt_mem = boot_runtime(&mem_cfg).await;
  let kv_rpc = rt_mem.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv_rpc, &caller, "get", &KvGetRequest { store: "app".into(), key: "existed_before".into() }).await.value.as_deref(), Some(b"0".as_slice()));
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv_rpc, &caller, "get", &KvGetRequest { store: "app".into(), key: "exists_after".into() }).await.value.as_deref(), Some(b"1".as_slice()));
  let denied_err = String::from_utf8(rpc_ok::<_, KvGetResponse>(&kv_rpc, &caller, "get", &KvGetRequest { store: "app".into(), key: "denied_err".into() }).await.value.unwrap()).unwrap();
  assert!(!denied_err.contains("blob store is not attached"), "blob store must be attached, got: {denied_err}");
  assert!(denied_err.contains("forbidden") || denied_err.contains("denied") || denied_err.contains("not permitted"), "expected capability denial, got: {denied_err}");
  rt_mem.shutdown().await;
  assert!(!mem_dir.path().join(".cordis").exists(), "in-memory default must not create .cordis directory");

  // 2. Filesystem-backed `--blob-store <path>` persists containers across runtime restarts.
  let fs_dir = TestProject::new("blob-runtime-fs");
  fs_dir.write_file("blob_plugin.wasm", &wasm_bytes);
  let fs_cfg_path = fs_dir.write_file("cordis.yml", "- id: blob-plug\n  name: ./blob_plugin.wasm\n  allowed_kv_stores: [app]\n  allowed_blob_containers: [uploads]\n");
  let fs_cfg = WorkerConfig {
    path: fs_cfg_path.to_string_lossy().into(),
    base_url: Some(fs_dir.path().to_string_lossy().into()),
    env: no_env_opts(),
    kv_store: Some("memory".into()),
    blob_store: Some("./data/blobs".into()),
    allow_unsigned_wasm: true,
    ..Default::default()
  };
  let rt1 = boot_runtime(&fs_cfg).await;
  let kv1 = rt1.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv1, &caller, "get", &KvGetRequest { store: "app".into(), key: "existed_before".into() }).await.value.as_deref(), Some(b"0".as_slice()));
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv1, &caller, "get", &KvGetRequest { store: "app".into(), key: "exists_after".into() }).await.value.as_deref(), Some(b"1".as_slice()));
  rt1.shutdown().await;
  assert!(fs_dir.path().join("data/blobs").is_dir(), "fs blob store directory should be created");

  let rt2 = boot_runtime(&fs_cfg).await;
  let kv2 = rt2.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv2, &caller, "get", &KvGetRequest { store: "app".into(), key: "existed_before".into() }).await.value.as_deref(), Some(b"1".as_slice()));
  assert_eq!(rpc_ok::<_, KvGetResponse>(&kv2, &caller, "get", &KvGetRequest { store: "app".into(), key: "exists_after".into() }).await.value.as_deref(), Some(b"1".as_slice()));
  let denied_err2 = String::from_utf8(rpc_ok::<_, KvGetResponse>(&kv2, &caller, "get", &KvGetRequest { store: "app".into(), key: "denied_err".into() }).await.value.unwrap()).unwrap();
  assert!(!denied_err2.contains("blob store is not attached"), "blob store must be attached on restart, got: {denied_err2}");
  rt2.shutdown().await;
}

#[tokio::test]
async fn wasi_messaging_manifest_parsing_topic_validation_and_signed_sidecar_immutability() {
  // 1. Snake-case and camelCase `allowed_messaging_topics` + `messaging_topics` parsing.
  let decl_snake = cfg_val!({
    "id": "msg-snake",
    "name": "./msg.wasm",
    "allowed_messaging_topics": ["orders.*", "events.>", "rpc.echo"],
    "messaging_queue_group": "workers",
    "messaging_topics": [
      "orders.created",
      "events.*",
      { "topic": "rpc.echo", "queue_group": "rpc-pool" },
      "orders.created"
    ]
  });
  let m_snake = parse_decl_wasm_manifest(&decl_snake).unwrap();
  assert!(m_snake.allowed_messaging_topics.contains("orders.*") && m_snake.allowed_messaging_topics.contains("rpc.echo"));
  let topics_snake = cordis_cli::parse_decl_wasi_messaging_topics(&decl_snake).unwrap();
  let t = |topic: &str, queue_group: Option<&str>| cordis_cli::DeclarativeWasiMessagingTopic { topic: topic.to_owned(), queue_group: queue_group.map(str::to_owned) };
  assert_eq!(topics_snake, vec![t("orders.created", Some("workers")), t("events.*", Some("workers")), t("rpc.echo", Some("rpc-pool"))]);
  cordis_cli::validate_decl_wasi_messaging_topics(&topics_snake, &m_snake).unwrap();

  let decl_camel = cfg_val!({
    "id": "msg-camel",
    "name": "./msg.wasm",
    "allowedMessagingTopics": ["events.>"],
    "messagingQueueGroup": "camel-workers",
    "messagingTopics": [{ "topic": "events.us.>", "queueGroup": "us-pool" }, "events.signup"]
  });
  let m_camel = parse_decl_wasm_manifest(&decl_camel).unwrap();
  assert!(m_camel.allowed_messaging_topics.contains("events.>"));
  let topics_camel = cordis_cli::parse_decl_wasi_messaging_topics(&decl_camel).unwrap();
  assert_eq!(topics_camel, vec![t("events.us.>", Some("us-pool")), t("events.signup", Some("camel-workers"))]);
  cordis_cli::validate_decl_wasi_messaging_topics(&topics_camel, &m_camel).unwrap();

  // 2. Malformed topic patterns and invalid queue group names rejected with `WASI_MESSAGING_TOPIC_INVALID`.
  assert_err_contains(cordis_cli::parse_decl_wasi_messaging_topics(&cfg_val!({ "messaging_topics": ["orders.>.extra"] })), "WASI_MESSAGING_TOPIC_INVALID");
  assert_err_contains(cordis_cli::parse_decl_wasi_messaging_topics(&cfg_val!({ "messaging_topics": ["orders.a*"] })), "WASI_MESSAGING_TOPIC_INVALID");
  assert_err_contains(cordis_cli::parse_decl_wasi_messaging_topics(&cfg_val!({ "messaging_topics": ["   "] })), "WASI_MESSAGING_TOPIC_INVALID");
  assert_err_contains(cordis_cli::parse_decl_wasi_messaging_topics(&cfg_val!({ "messaging_queue_group": "bad group", "messaging_topics": ["orders.*"] })), "WASI_MESSAGING_TOPIC_INVALID");
  assert_err_contains(cordis_cli::parse_decl_wasi_messaging_topics(&cfg_val!({ "messaging_topics": [{ "topic": "orders.*", "queue_group": "" }] })), "WASI_MESSAGING_TOPIC_INVALID");

  // 3. Subscribed topic or broader wildcard not subsumed by `allowed_messaging_topics` is denied (fail-closed).
  let denied = cordis_cli::validate_decl_wasi_messaging_topics(&[t("secret.topic", None)], &m_snake);
  assert_err_contains(denied, "WASI_MESSAGING_TOPIC_DENIED");
  let denied_broader = cordis_cli::validate_decl_wasi_messaging_topics(&[t("orders.>", None)], &m_snake);
  assert_err_contains(denied_broader, "WASI_MESSAGING_TOPIC_DENIED");

  // 4. Signed sidecar tamper rejection when inline YAML overrides `allowed_messaging_topics`.
  let tmp = TestProject::new("signed-msg-sidecar-tamper");
  let wasm_bytes = build_static_plugin_wasm(&[], b"ok");
  tmp.write_file("signed.wasm", &wasm_bytes);
  let mut signed_sidecar = WasmPluginManifest::new("signed-msg");
  signed_sidecar.allowed_messaging_topics.insert("safe.topic".into());
  let kp = MlDsa65Keypair::generate().unwrap();
  sign_manifest_in_place(&kp, &mut signed_sidecar, &wasm_bytes);
  tmp.write_file("signed.wasm.postcard", postcard::to_allocvec(&signed_sidecar).unwrap());
  tmp.write_file("cordis.yml", "- id: signed-msg\n  name: ./signed.wasm\n  allowed_messaging_topics:\n    - evil.topic\n");
  let (fs, _guard) = tmp.local_fs();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().unwrap();
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "unexpected error: {err:?}");
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn native_runtime_wires_wasi_messaging_broker_pubsub_request_reply_denial_disposal_and_hmr() {
  let dir = TestProject::new("cli-wasi-messaging-e2e");
  let producer_wasm = crate::common::common_wat::build_wasi_messaging_client_wasm("text/plain", "cli-producer");
  let handler_v1_wasm = crate::common::common_wat::build_wasi_messaging_handler_wasm("echo:", false);
  let handler_v2_wasm = crate::common::common_wat::build_wasi_messaging_handler_wasm("v2__:", false);
  dir.write_file("producer.wasm", &producer_wasm);
  let handler_path = dir.write_file("handler.wasm", &handler_v1_wasm);
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: msg-handler\n  name: ./handler.wasm\n  allowed_messaging_topics:\n    - rpc.echo\n  messaging_topics:\n    - rpc.echo\n- id: msg-producer\n  name: ./producer.wasm\n  allowed_messaging_topics:\n    - orders.created\n    - rpc.echo\n",
  );
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;

  // 1. Messaging broker is attached to WasmPluginLoader and exposed on root Context.
  assert!(rt.wasm_loader().messaging_broker().is_some(), "loader must have messaging broker attached");
  let backend = rt.ctx().get_named::<cordis_package_wasm::MemoryMessagingBackend>(cordis_cli::WASM_MESSAGING_BROKER_SERVICE).expect("std:wasm-messaging-broker service registered");
  assert_eq!(backend.subscriber_count("rpc.echo"), 1);
  assert_eq!(backend.request_handler_count("rpc.echo"), 1);

  let (host_sub, mut host_rx) = backend.subscribe_channel("orders.created", 8);
  assert_eq!(backend.subscriber_count("orders.created"), 1);

  // Locate the mounted producer plugin's live WasmPluginHandle via its observer.
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 2);
  let producer_entry = active.iter().find(|p| p.manifest.name == "msg-producer").expect("producer active");
  let prod_handle = producer_entry.observer.latest_handle().expect("producer handle mounted");

  // 2. Pub/sub delivery from producer plugin to host subscriber on allowed topic.
  let pub_res = prod_handle.call_service_bytes("svc", "publish", &crate::common::common_wat::enc_wasi_messaging_publish_payload("orders.created", b"order-99")).await.unwrap();
  assert_eq!(pub_res, b"ok");
  let received = host_rx.recv().await.expect("host receives published message");
  assert_eq!(received.topic.as_deref(), Some("orders.created"));
  assert_eq!(received.data, b"order-99");
  assert_eq!(received.content_type.as_deref(), Some("text/plain"));
  drop(host_sub);

  // 3. Request-reply from producer plugin to declaratively mounted `wasi-messaging-handler` plugin (v1).
  let reply_v1 = prod_handle.call_service_bytes("svc", "request", &crate::common::common_wat::enc_wasi_messaging_request_payload("rpc.echo", 2_000, b"world")).await.unwrap();
  assert_eq!(reply_v1, b"echo:world");

  // 4. Unauthorized topic is denied by per-plugin capability set (deny-by-default).
  let denied_err = prod_handle.call_service_bytes("svc", "publish", &crate::common::common_wat::enc_wasi_messaging_publish_payload("secret.topic", b"nope")).await.unwrap_err();
  assert!(denied_err.to_string().contains("capability denied"), "expected capability denial for unlisted topic, got: {denied_err}");

  // 5. HMR reload of `handler.wasm` replaces v1 handler with v2 cleanly without duplicate subscriptions.
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  for p in rt.include().wasm_plugins().all() {
    hmr.register_with_reload_context(p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context).unwrap();
  }
  std::fs::write(&handler_path, &handler_v2_wasm).unwrap();
  assert!(matches!(hmr.reload_path(&handler_path).await, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  assert_eq!(backend.subscriber_count("rpc.echo"), 1, "HMR reload must not leak duplicate subscribers");
  assert_eq!(backend.request_handler_count("rpc.echo"), 1, "HMR reload must not leak duplicate request handlers");
  let reply_v2 = prod_handle.call_service_bytes("svc", "request", &crate::common::common_wat::enc_wasi_messaging_request_payload("rpc.echo", 2_000, b"world")).await.unwrap();
  assert_eq!(reply_v2, b"v2__:world");

  // 6. Runtime shutdown disposes fibers and drops RAII `MessagingSubscription` guards cleanly.
  rt.shutdown().await;
  assert_eq!(backend.subscriber_count("rpc.echo"), 0, "shutdown must drop all messaging subscriptions");
  assert_eq!(backend.request_handler_count("rpc.echo"), 0, "shutdown must drop all request handlers");
}

#[tokio::test]
async fn declarative_wasi_messaging_topics_fail_closed_when_not_in_allowed_messaging_topics() {
  let dir = TestProject::new("cli-wasi-messaging-denied-sub");
  dir.write_file("handler.wasm", crate::common::common_wat::build_wasi_messaging_handler_wasm("echo:", false));
  let cfg_path = dir.write_file("cordis.yml", "- id: bad-handler\n  name: ./handler.wasm\n  messaging_topics:\n    - rpc.echo\n");
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let err = crate::common::try_boot_runtime_with_env(&cfg, Some(&BTreeMap::new())).await.err().expect("boot must fail when messaging_topics is not allowlisted");
  assert!(err.to_string().contains("allowed_messaging_topics"), "expected allowed_messaging_topics error, got: {err}");

  // Broader wildcard pattern (`jobs.>`) under narrower allowlist (`jobs.*`) also fails closed at boot.
  let cfg_broader = dir.write_file("cordis-broader.yml", "- id: bad-wild\n  name: ./handler.wasm\n  allowed_messaging_topics:\n    - jobs.*\n  messaging_topics:\n    - jobs.>\n");
  let cfg2 = WorkerConfig { path: cfg_broader.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let err2 = crate::common::try_boot_runtime_with_env(&cfg2, Some(&BTreeMap::new())).await.err().expect("boot must fail when wildcard is broader than allowlist");
  assert!(err2.to_string().contains("WASI_MESSAGING_TOPIC_DENIED"), "expected WASI_MESSAGING_TOPIC_DENIED, got: {err2}");
}

#[cfg(feature = "hmr")]
#[tokio::test]
async fn native_runtime_wires_wasi_messaging_wildcards_queue_groups_round_robin_and_hmr() {
  let dir = TestProject::new("cli-wasi-messaging-wild-qgroup");
  let producer_wasm = crate::common::common_wat::build_wasi_messaging_client_wasm("text/plain", "cli-producer");
  let worker_a_v1 = crate::common::common_wat::build_wasi_messaging_handler_wasm("w1__:", false);
  let worker_a_v2 = crate::common::common_wat::build_wasi_messaging_handler_wasm("w1v2:", false);
  let worker_b_wasm = crate::common::common_wat::build_wasi_messaging_handler_wasm("w2__:", false);
  dir.write_file("producer.wasm", &producer_wasm);
  let worker_a_path = dir.write_file("worker_a.wasm", &worker_a_v1);
  dir.write_file("worker_b.wasm", &worker_b_wasm);
  let cfg_path = dir.write_file(
    "cordis.yml",
    "- id: worker-a\n  name: ./worker_a.wasm\n  allowed_messaging_topics:\n    - jobs.>\n  messaging_queue_group: workers\n  messaging_topics:\n    - jobs.*\n- id: worker-b\n  name: ./worker_b.wasm\n  allowed_messaging_topics:\n    - jobs.>\n  messaging_topics:\n    - topic: jobs.*\n      queue_group: workers\n- id: producer\n  name: ./producer.wasm\n  allowed_messaging_topics:\n    - jobs.>\n",
  );
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: no_env_opts(), allow_unsigned_wasm: true, ..Default::default() };
  let rt = boot_runtime(&cfg).await;

  let backend = rt.ctx().get_named::<cordis_package_wasm::MemoryMessagingBackend>(cordis_cli::WASM_MESSAGING_BROKER_SERVICE).expect("messaging broker registered");
  assert_eq!(backend.subscriber_count("jobs.*"), 2);
  assert_eq!(backend.request_handler_count("jobs.*"), 2);

  let active = rt.include().wasm_plugins().all();
  let prod_handle = active.iter().find(|p| p.manifest.name == "producer").expect("producer active").observer.latest_handle().expect("producer handle");

  // 1. Four requests across wildcard-matching concrete topics distribute round-robin across worker-a and worker-b.
  let mut replies = Vec::new();
  for (topic, body) in [("jobs.alpha", b"1"), ("jobs.beta", b"2"), ("jobs.gamma", b"3"), ("jobs.delta", b"4")] {
    let rep = prod_handle.call_service_bytes("svc", "request", &crate::common::common_wat::enc_wasi_messaging_request_payload(topic, 2_000, body)).await.unwrap();
    replies.push(String::from_utf8(rep).unwrap());
  }
  assert_eq!(replies.iter().filter(|r| r.starts_with("w1__:")).count(), 2, "worker-a must receive 2/4 round-robin requests: {replies:?}");
  assert_eq!(replies.iter().filter(|r| r.starts_with("w2__:")).count(), 2, "worker-b must receive 2/4 round-robin requests: {replies:?}");
  assert_ne!(&replies[0][..5], &replies[1][..5], "adjacent requests must alternate workers: {replies:?}");
  assert_ne!(&replies[1][..5], &replies[2][..5], "adjacent requests must alternate workers: {replies:?}");
  assert_ne!(&replies[2][..5], &replies[3][..5], "adjacent requests must alternate workers: {replies:?}");

  // 2. HMR reload of worker-a preserves both wildcard pattern and queue group binding.
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  for p in rt.include().wasm_plugins().all() {
    hmr.register_with_reload_context(p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context).unwrap();
  }
  std::fs::write(&worker_a_path, &worker_a_v2).unwrap();
  assert!(matches!(hmr.reload_path(&worker_a_path).await, ReloadEvent::Reloaded { replaced_fibers: 1, .. }));
  assert_eq!(backend.subscriber_count("jobs.*"), 2, "HMR reload must keep exactly 2 subscribers");
  assert_eq!(backend.request_handler_count("jobs.*"), 2, "HMR reload must keep exactly 2 request handlers");

  let mut after_hmr = Vec::new();
  for (topic, body) in [("jobs.one", b"a"), ("jobs.two", b"b")] {
    let rep = prod_handle.call_service_bytes("svc", "request", &crate::common::common_wat::enc_wasi_messaging_request_payload(topic, 2_000, body)).await.unwrap();
    after_hmr.push(String::from_utf8(rep).unwrap());
  }
  assert_eq!(after_hmr.iter().filter(|r| r.starts_with("w1v2:")).count(), 1, "reloaded worker-a v2 must participate in queue group: {after_hmr:?}");
  assert_eq!(after_hmr.iter().filter(|r| r.starts_with("w2__:")).count(), 1, "worker-b must remain in queue group: {after_hmr:?}");

  rt.shutdown().await;
  assert_eq!(backend.subscriber_count("jobs.*"), 0);
  assert_eq!(backend.request_handler_count("jobs.*"), 0);
}

#[tokio::test]
async fn in_memory_sql_backend_enforces_resource_caps_and_preserves_tx_semantics() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};
  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 2, max_transactions: 1, max_tables: 2, max_rows_per_table: 2, max_total_rows: 3, max_tx_ops: 2 });

  // 1. Connection cap.
  let c1 = store.open("default").await.unwrap();
  let c2 = store.open("default").await.unwrap();
  let err = store.open("default").await.expect_err("3rd connection must exceed cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");
  store.close_connection(&c2).await.unwrap();
  let c3 = store.open("default").await.unwrap();

  // 2. Table cap.
  store.execute(&c1, "CREATE TABLE t1 (id INTEGER, name TEXT)", &[]).await.unwrap();
  store.execute(&c1, "CREATE TABLE t2 (id INTEGER, name TEXT)", &[]).await.unwrap();
  let err = store.execute(&c1, "CREATE TABLE t3 (id INTEGER)", &[]).await.expect_err("3rd table must exceed cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");

  // 3. Per-table row cap and total row cap.
  store.execute(&c1, "INSERT INTO t1 VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("a".into())]).await.unwrap();
  store.execute(&c1, "INSERT INTO t1 VALUES (?, ?)", &[SqlValue::S64(2), SqlValue::Text("b".into())]).await.unwrap();
  let err = store.execute(&c1, "INSERT INTO t1 VALUES (?, ?)", &[SqlValue::S64(3), SqlValue::Text("c".into())]).await.expect_err("3rd row in t1 must exceed per-table cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");
  store.execute(&c1, "INSERT INTO t2 VALUES (?, ?)", &[SqlValue::S64(10), SqlValue::Text("x".into())]).await.unwrap();
  let err = store.execute(&c1, "INSERT INTO t2 VALUES (?, ?)", &[SqlValue::S64(11), SqlValue::Text("y".into())]).await.expect_err("4th total row must exceed total row cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");

  // 4. Transaction cap, tx ops cap, and Wave 6H transactional DELETE + WHERE + read-your-own-writes.
  let tx = store.begin(&c1).await.unwrap();
  let err = store.begin(&c3).await.expect_err("2nd active tx must exceed cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");

  let del = store.tx_execute(&tx, "DELETE FROM t1 WHERE id = ?", &[SqlValue::S64(1)]).await.unwrap();
  assert_eq!(del.rows_affected, 1);
  // Read-your-own-writes sees only row id=2.
  let seen = store.tx_query(&tx, "SELECT * FROM t1", &[]).await.unwrap();
  assert_eq!(seen.rows.len(), 1);
  assert_eq!(seen.rows[0][0], SqlValue::S64(2));
  // Deleting a row frees room for an insert within total/table caps.
  store.tx_execute(&tx, "INSERT INTO t1 VALUES (?, ?)", &[SqlValue::S64(3), SqlValue::Text("c".into())]).await.unwrap();
  // 3rd staged op exceeds max_tx_ops=2.
  let err = store.tx_execute(&tx, "DELETE FROM t1 WHERE id = ?", &[SqlValue::S64(2)]).await.expect_err("3rd tx op must exceed cap");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");
  store.commit(&tx).await.unwrap();

  let after = store.query(&c1, "SELECT * FROM t1 WHERE name = 'c'", &[]).await.unwrap();
  assert_eq!(after.rows.len(), 1);
  assert_eq!(after.rows[0][0], SqlValue::S64(3));
}

#[tokio::test]
async fn in_memory_sql_backend_rejects_trailing_clauses_and_preserves_if_not_exists_schema() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};
  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("default").await.unwrap();

  store.execute(&conn, "CREATE TABLE users (id INTEGER, name TEXT)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO users VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("alice".into())]).await.unwrap();
  store.execute(&conn, "INSERT INTO users VALUES (?, ?)", &[SqlValue::S64(2), SqlValue::Text("bob".into())]).await.unwrap();

  // Unsupported trailing clauses on DELETE and SELECT must return InvalidQuery without mutating rows.
  let err = store.execute(&conn, "DELETE FROM users LIMIT 1", &[]).await.expect_err("DELETE ... LIMIT 1 must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");
  let err = store.query(&conn, "SELECT * FROM users ORDER BY id LIMIT 1", &[]).await.expect_err("SELECT ... ORDER BY LIMIT must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");
  let err = store.query(&conn, "SELECT * FROM users OFFSET 1", &[]).await.expect_err("SELECT ... OFFSET must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");
  let err = store.query(&conn, "SELECT * FROM   ", &[]).await.expect_err("empty table name in SELECT must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");
  let err = store.execute(&conn, "DELETE FROM   ", &[]).await.expect_err("empty table name in DELETE must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");
  let err = store.execute(&conn, "CREATE TABLE   (id INTEGER)", &[]).await.expect_err("empty table name in CREATE TABLE must fail");
  assert!(matches!(err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {err:?}");

  // Rows must remain untouched after rejected DELETE ... LIMIT 1.
  let rows = store.query(&conn, "SELECT * FROM users", &[]).await.unwrap();
  assert_eq!(rows.rows.len(), 2);

  // CREATE TABLE IF NOT EXISTS must preserve existing columns and rows.
  store.execute(&conn, "CREATE TABLE IF NOT EXISTS users (other TEXT)", &[]).await.unwrap();
  let alice = store.query(&conn, "SELECT * FROM users WHERE name = 'alice'", &[]).await.unwrap();
  assert_eq!(alice.columns.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), vec!["id", "name"]);
  assert_eq!(alice.rows.len(), 1);
  assert_eq!(alice.rows[0][0], SqlValue::S64(1));

  // Duplicate CREATE TABLE without IF NOT EXISTS must return InvalidQuery and leave schema intact.
  let dup_err = store.execute(&conn, "CREATE TABLE users (other TEXT)", &[]).await.expect_err("duplicate CREATE TABLE must fail");
  assert!(matches!(dup_err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {dup_err:?}");
  let bob = store.query(&conn, "SELECT * FROM users WHERE name = 'bob'", &[]).await.unwrap();
  assert_eq!(bob.rows.len(), 1);
  assert_eq!(bob.rows[0][0], SqlValue::S64(2));

  // CREATE TABLE IF NOT EXISTS on a table that already has rows inserted before schema creation preserves data safely.
  store.execute(&conn, "INSERT INTO orphan VALUES (?)", &[SqlValue::S64(42)]).await.unwrap();
  store.execute(&conn, "CREATE TABLE IF NOT EXISTS orphan (a TEXT, b TEXT)", &[]).await.unwrap();
  let orphan = store.query(&conn, "SELECT * FROM orphan", &[]).await.unwrap();
  assert_eq!(orphan.rows, vec![vec![SqlValue::S64(42)]]);
  let orphan_dup = store.execute(&conn, "CREATE TABLE orphan (a TEXT)", &[]).await.expect_err("CREATE TABLE on existing row-populated table must fail");
  assert!(matches!(orphan_dup, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {orphan_dup:?}");
}

#[tokio::test]
async fn in_memory_sql_backend_scales_linearly_for_10k_tx_ops() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::SqlValue;
  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 4, max_tables: 8, max_rows_per_table: 10_000, max_total_rows: 10_000, max_tx_ops: 10_001 });
  let conn = store.open("scale").await.unwrap();
  let tx = store.begin(&conn).await.unwrap();
  store.tx_execute(&tx, "CREATE TABLE events (id INTEGER, label TEXT)", &[]).await.unwrap();
  for i in 0..10_000_i64 {
    store.tx_execute(&tx, "INSERT INTO events VALUES (?, ?)", &[SqlValue::S64(i), SqlValue::Text("ok".into())]).await.unwrap();
  }
  let mid = store.tx_query(&tx, "SELECT * FROM events WHERE id = ?", &[SqlValue::S64(9_999)]).await.unwrap();
  assert_eq!(mid.rows.len(), 1);
  assert_eq!(mid.rows[0][0], SqlValue::S64(9_999));
  store.commit(&tx).await.unwrap();

  let committed = store.query(&conn, "SELECT * FROM events", &[]).await.unwrap();
  assert_eq!(committed.rows.len(), 10_000);
}

#[tokio::test]
async fn in_memory_sql_backend_concurrent_tx_execute_enforces_limits() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};
  // 1. Concurrent tx_execute strictly enforces max_tx_ops.
  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 4, max_tables: 4, max_rows_per_table: 100, max_total_rows: 100, max_tx_ops: 16 });
  let conn = store.open("conc").await.unwrap();
  store.execute(&conn, "CREATE TABLE items (id INTEGER)", &[]).await.unwrap();
  let tx = store.begin(&conn).await.unwrap();
  let mut handles = Vec::new();
  for i in 0..64_i64 {
    let (s, tid) = (store.clone(), tx.clone());
    handles.push(tokio::spawn(async move { s.tx_execute(&tid, "INSERT INTO items VALUES (?)", &[SqlValue::S64(i)]).await }));
  }
  let (mut ok_count, mut limit_count) = (0usize, 0usize);
  for h in handles {
    match h.await.unwrap() {
      Ok(_) => ok_count += 1,
      Err(SqlError::LimitExceeded(_)) => limit_count += 1,
      Err(other) => panic!("unexpected error: {other:?}"),
    }
  }
  assert_eq!(ok_count, 16);
  assert_eq!(limit_count, 48);
  store.commit(&tx).await.unwrap();
  assert_eq!(store.query(&conn, "SELECT * FROM items", &[]).await.unwrap().rows.len(), 16);

  // 2. Concurrent tx_execute strictly enforces max_rows_per_table and max_total_rows.
  let store2 = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 4, max_tables: 4, max_rows_per_table: 10, max_total_rows: 12, max_tx_ops: 100 });
  let conn2 = store2.open("conc2").await.unwrap();
  store2.execute(&conn2, "CREATE TABLE a (id INTEGER)", &[]).await.unwrap();
  store2.execute(&conn2, "CREATE TABLE b (id INTEGER)", &[]).await.unwrap();
  let tx2 = store2.begin(&conn2).await.unwrap();
  let mut handles2 = Vec::new();
  for i in 0..30_i64 {
    let (s, tid) = (store2.clone(), tx2.clone());
    handles2.push(tokio::spawn(async move { s.tx_execute(&tid, "INSERT INTO a VALUES (?)", &[SqlValue::S64(i)]).await }));
  }
  let mut ok_a = 0usize;
  for h in handles2 {
    if h.await.unwrap().is_ok() {
      ok_a += 1;
    }
  }
  assert_eq!(ok_a, 10, "max_rows_per_table must cap concurrent inserts at 10");
  let mut handles3 = Vec::new();
  for i in 0..10_i64 {
    let (s, tid) = (store2.clone(), tx2.clone());
    handles3.push(tokio::spawn(async move { s.tx_execute(&tid, "INSERT INTO b VALUES (?)", &[SqlValue::S64(i)]).await }));
  }
  let mut ok_b = 0usize;
  for h in handles3 {
    if h.await.unwrap().is_ok() {
      ok_b += 1;
    }
  }
  assert_eq!(ok_b, 2, "max_total_rows=12 with 10 in `a` must cap concurrent inserts in `b` at 2");
  store2.commit(&tx2).await.unwrap();
}

#[tokio::test]
async fn in_memory_sql_backend_failed_commit_cleans_up_tx_and_if_not_exists_preserves_columns() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};
  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 1, max_tables: 4, max_rows_per_table: 10, max_total_rows: 2, max_tx_ops: 10 });
  let conn = store.open("atomic").await.unwrap();
  store.execute(&conn, "CREATE TABLE t1 (id INTEGER, name TEXT)", &[]).await.unwrap();
  store.execute(&conn, "CREATE TABLE t2 (id INTEGER)", &[]).await.unwrap();

  let tx = store.begin(&conn).await.unwrap();
  // CREATE TABLE IF NOT EXISTS inside a transaction must preserve existing schema and col_index.
  store.tx_execute(&tx, "CREATE TABLE IF NOT EXISTS t1 (other TEXT)", &[]).await.unwrap();
  store.tx_execute(&tx, "INSERT INTO t1 (id, name) VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("staged".into())]).await.unwrap();
  let staged = store.tx_query(&tx, "SELECT * FROM t1 WHERE name = 'staged'", &[]).await.expect("staged row must be readable before commit");
  assert_eq!(staged.rows.len(), 1);
  assert_eq!(staged.columns.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), vec!["id", "name"]);
  // Concurrent committed writes fill up max_total_rows=2 before tx commits.
  store.execute(&conn, "INSERT INTO t2 VALUES (?)", &[SqlValue::S64(10)]).await.unwrap();
  store.execute(&conn, "INSERT INTO t2 VALUES (?)", &[SqlValue::S64(20)]).await.unwrap();

  let err = store.commit(&tx).await.expect_err("commit exceeding max_total_rows must fail");
  assert!(matches!(err, SqlError::LimitExceeded(_)), "expected LimitExceeded, got {err:?}");
  // Failed commit must release the open transaction slot so transaction limits do not leak.
  let post_err = store.tx_query(&tx, "SELECT * FROM t1", &[]).await.expect_err("failed commit must clean up tx");
  assert!(matches!(post_err, SqlError::Connection(_)), "expected Connection error after tx cleanup, got {post_err:?}");
  assert!(store.query(&conn, "SELECT * FROM t1", &[]).await.unwrap().rows.is_empty(), "failed commit must not mutate t1");
  // With max_transactions=1, opening a new transaction proves the slot was freed.
  let tx2 = store.begin(&conn).await.expect("transaction slot must be released after failed commit");
  store.rollback(&tx2).await.unwrap();
}

#[tokio::test]
async fn manifest_bound_signed_wasm_dependencies_verify_and_reject_tampering() {
  use crate::common::{keygen, ps, wr};
  use cordis_cli::{SignWasmOptions, run_sign_wasm};
  use cordis_package_wasm::WasmManifestDependency;

  let leaf_wat = r#"(component
    (core module $m (func (export "base-val") (result i32) (i32.const 42)))
    (core instance $i (instantiate $m))
    (func $f (result u32) (canon lift (core func $i "base-val")))
    (instance $e (export "base-val" (func $f)))
    (export "acme:test/base@0.1.0" (instance $e))
  )"#;
  let root_wat = r#"(component
    (import "acme:test/base@0.1.0" (instance $base (export "base-val" (func (result u32)))))
    (alias export $base "base-val" (func $base_val_f))
    (core func $c_base_val (canon lower (func $base_val_f)))
    (core module $mem_mod
      (memory (export "memory") 1)
      (global $bump (mut i32) (i32.const 4096))
      (func (export "realloc") (param i32 i32 i32 i32) (result i32)
        (local $p i32)
        (local.set $p (global.get $bump))
        (global.set $bump (i32.add (local.get $p) (local.get 3)))
        (local.get $p)))
    (core instance $mem_inst (instantiate $mem_mod))
    (alias core export $mem_inst "memory" (core memory $mem))
    (alias core export $mem_inst "realloc" (core func $realloc))
    (core module $guest
      (import "m" "memory" (memory 1))
      (import "m" "realloc" (func $realloc (param i32 i32 i32 i32) (result i32)))
      (import "b" "base-val" (func $base_val (result i32)))
      (func (export "apply") (param i32 i32) (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.const 512))
      (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store8 (i32.const 512) (i32.const 0)) (i32.const 512))
      (func (export "dispose"))
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 2048) (call $base_val))
        (i32.store8 (i32.const 512) (i32.const 0))
        (i32.store (i32.const 516) (i32.const 2048))
        (i32.store (i32.const 520) (i32.const 4))
        (i32.const 512)))
    (core instance $impl_inst (instantiate $guest
      (with "m" (instance (export "memory" (memory $mem)) (export "realloc" (func $realloc))))
      (with "b" (instance (export "base-val" (func $c_base_val))))))
    (func $apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "apply") (memory $mem) (realloc $realloc)))
    (func $on_event (param "topic" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $impl_inst "on-event") (memory $mem) (realloc $realloc)))
    (func $dispose (canon lift (core func $impl_inst "dispose")))
    (func $on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "on-call") (memory $mem) (realloc $realloc)))
    (instance $lifecycle (export "apply" (func $apply)) (export "on-event" (func $on_event)) (export "dispose" (func $dispose)) (export "on-call" (func $on_call)))
    (export "cordis:plugin/guest@1.0.0" (instance $lifecycle))
  )"#;
  let (leaf_wasm, root_wasm) = (wat::parse_str(leaf_wat).unwrap(), wat::parse_str(root_wat).unwrap());
  let leaf_hex = cordis_integrity::blake3_hash(&leaf_wasm).to_hex();

  let proj = TestProject::new("manifest-bound-signed-dep");
  let deps_dir = proj.path().join("deps");
  std::fs::create_dir_all(&deps_dir).unwrap();
  let (sk, pk) = (proj.path().join("k.sk"), proj.path().join("k.pk"));
  keygen(&sk, &pk, true).unwrap();
  let trust = cordis_cli::build_runtime_trust_store(&[ps(&pk)], &[], Some(proj.path()), None).unwrap().unwrap();

  let leaf_path = deps_dir.join("leaf.wasm");
  let leaf_sidecar = deps_dir.join("leaf.wasm.postcard");
  wr(&leaf_path, &leaf_wasm);
  let mut leaf_man = WasmPluginManifest::new("leaf-pkg");
  leaf_man.expected_blake3 = Some(leaf_hex);
  wr(&leaf_sidecar, encode_postcard(&leaf_man).unwrap());
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&leaf_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&leaf_sidecar)), ..Default::default() }).unwrap();

  let root_path = proj.path().join("root.wasm");
  let root_sidecar = proj.path().join("root.wasm.postcard");
  wr(&root_path, &root_wasm);
  // First verify that declaring a mismatched dep name ("leaf" vs sidecar "leaf-pkg") is rejected to prevent identity substitution.
  let root_man_mismatch = WasmPluginManifest::new("root-plugin").with_dependency(WasmManifestDependency::new("leaf", "deps/leaf.wasm"));
  wr(&root_sidecar, encode_postcard(&root_man_mismatch).unwrap());
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&root_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&root_sidecar)), ..Default::default() }).unwrap();
  wr(proj.path().join("cordis.yml"), "- id: root-plugin\n  name: ./root.wasm\n");

  let run_with_policy = |policy: WasmTrustPolicy| {
    let dir = proj.path().to_path_buf();
    let trust = trust.clone();
    let root_path = root_path.clone();
    async move {
      let fs = Fs::with_base_url(Url::from_directory_path(&dir).unwrap()).unwrap();
      let _g = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
      let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust).with_trust_policy(policy).with_module_root(dir);
      let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await?;
      let settle_res = inc.settle().await;
      let out = match settle_res {
        Ok(()) => {
          let active = inc.wasm_plugins().get(&root_path).expect("root plugin active");
          let res = active.observer.latest_handle().unwrap().call_service("test", "val", Vec::new()).await.unwrap();
          Ok(res)
        }
        Err(e) => Err(e),
      };
      let _ = inc.dispose().await;
      out
    }
  };

  let mismatch_err = run_with_policy(WasmTrustPolicy::Strict).await.expect_err("mismatched dep identity must be rejected");
  assert!(mismatch_err.to_string().contains("leaf-pkg"), "unexpected mismatch error: {mismatch_err}");

  // Now declare the matching dep identity ("leaf-pkg") and omit expected_blake3.
  let root_man = WasmPluginManifest::new("root-plugin").with_dependency(WasmManifestDependency::new("leaf-pkg", "deps/leaf.wasm"));
  wr(&root_sidecar, encode_postcard(&root_man).unwrap());
  run_sign_wasm(&SignWasmOptions { wasm_path: ps(&root_path), secret_key_path: ps(&sk), manifest_path: Some(ps(&root_sidecar)), ..Default::default() }).unwrap();

  // 1. Valid manifest-bound signed dependency loads under both AllowUnsigned and Strict.
  assert_eq!(run_with_policy(WasmTrustPolicy::AllowUnsigned).await.expect("AllowUnsigned load"), 42u32.to_le_bytes().to_vec());
  assert_eq!(run_with_policy(WasmTrustPolicy::Strict).await.expect("Strict load"), 42u32.to_le_bytes().to_vec());

  // 2. Tampered dependency sidecar manifest must be rejected (digest mismatch).
  let mut tampered_man = leaf_man.clone();
  tampered_man.allowed_env.insert("TAMPERED_ENV".into());
  wr(&leaf_sidecar, encode_postcard(&tampered_man).unwrap());
  let tampered_err = run_with_policy(WasmTrustPolicy::Strict).await.expect_err("tampered dep sidecar must fail");
  assert!(tampered_err.to_string().to_ascii_lowercase().contains("manifest"), "unexpected tampered error: {tampered_err}");

  // 3. Missing dependency sidecar manifest when envelope binds manifest_digest must be rejected.
  std::fs::remove_file(&leaf_sidecar).unwrap();
  let missing_err = run_with_policy(WasmTrustPolicy::Strict).await.expect_err("missing dep sidecar must fail");
  assert!(missing_err.to_string().to_ascii_lowercase().contains("manifest"), "unexpected missing sidecar error: {missing_err}");
}

#[tokio::test]
async fn in_memory_sql_concurrent_tx_isolation_atomicity_and_slot_release() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};

  let store = sql_store_with_limits(InMemorySqlLimits { max_connections: 4, max_transactions: 2, max_tables: 4, max_rows_per_table: 10, max_total_rows: 10, max_tx_ops: 10 });
  let c1 = store.open("app").await.unwrap();
  let c2 = store.open("app").await.unwrap();
  store.execute(&c1, "CREATE TABLE items (id INTEGER, name TEXT)", &[]).await.unwrap();

  // 1. Concurrent transactions writing to the SAME table must NOT overwrite or drop each other's rows.
  let tx1 = store.begin(&c1).await.unwrap();
  let tx2 = store.begin(&c2).await.unwrap();
  store.tx_execute(&tx1, "INSERT INTO items VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("from-tx1".into())]).await.unwrap();
  store.tx_execute(&tx2, "INSERT INTO items VALUES (?, ?)", &[SqlValue::S64(2), SqlValue::Text("from-tx2".into())]).await.unwrap();
  store.commit(&tx1).await.unwrap();
  store.commit(&tx2).await.unwrap();

  let rows = store.query(&c1, "SELECT * FROM items", &[]).await.unwrap().rows;
  assert_eq!(rows.len(), 2, "both concurrent transactions' rows must survive commit: {rows:?}");
  assert_eq!(rows[0][0], SqlValue::S64(1));
  assert_eq!(rows[1][0], SqlValue::S64(2));

  // 2. Concurrent conflicting CREATE TABLE fails atomically without mutating other tables.
  let tx_a = store.begin(&c1).await.unwrap();
  let tx_b = store.begin(&c2).await.unwrap();
  store.tx_execute(&tx_a, "CREATE TABLE dup_tbl (id INTEGER)", &[]).await.unwrap();
  store.tx_execute(&tx_b, "INSERT INTO items VALUES (?, ?)", &[SqlValue::S64(3), SqlValue::Text("should-not-commit".into())]).await.unwrap();
  store.tx_execute(&tx_b, "CREATE TABLE dup_tbl (id INTEGER)", &[]).await.unwrap();
  store.commit(&tx_a).await.unwrap();
  let dup_err = store.commit(&tx_b).await.expect_err("concurrent duplicate CREATE TABLE must fail");
  assert!(matches!(dup_err, SqlError::InvalidQuery(_)), "expected InvalidQuery, got {dup_err:?}");
  assert_eq!(store.query(&c1, "SELECT * FROM items", &[]).await.unwrap().rows.len(), 2, "failed concurrent commit must not partially apply earlier INSERT");
  store.rollback(&tx_b).await.unwrap();

  // 3. Closing a connection deterministically releases its open transaction slots (no permanent exhaustion).
  let leaked_tx1 = store.begin(&c1).await.unwrap();
  let _leaked_tx2 = store.begin(&c2).await.unwrap();
  assert!(matches!(store.begin(&c1).await, Err(SqlError::LimitExceeded(_))));
  store.close_connection(&c1).await.unwrap();
  store.close_connection(&c2).await.unwrap();
  // Operations on transactions from closed connections fail cleanly.
  assert!(matches!(store.tx_query(&leaked_tx1, "SELECT * FROM items", &[]).await, Err(SqlError::Connection(_))));
  // Transaction slots are now free for new connections.
  let c3 = store.open("app").await.unwrap();
  let fresh_tx = store.begin(&c3).await.expect("tx slot must be released when owning connection closes");
  store.rollback(&fresh_tx).await.unwrap();
  store.close_connection(&c3).await.unwrap();
}

#[tokio::test]
async fn in_memory_sql_where_clause_quoted_values_and_fail_fast() {
  use cordis_cli::{InMemorySqlLimits, sql_store_with_limits};
  use cordis_package_wasm::{SqlError, SqlValue};

  let store = sql_store_with_limits(InMemorySqlLimits::default());
  let conn = store.open("where-test").await.unwrap();
  store.execute(&conn, "CREATE TABLE docs (id INTEGER, title TEXT)", &[]).await.unwrap();
  store.execute(&conn, "INSERT INTO docs VALUES (?, ?)", &[SqlValue::S64(1), SqlValue::Text("a = b AND c".into())]).await.unwrap();
  store.execute(&conn, "INSERT INTO docs VALUES (?, ?)", &[SqlValue::S64(2), SqlValue::Text("foo IS NULL".into())]).await.unwrap();
  store.execute(&conn, "INSERT INTO docs VALUES (?, ?)", &[SqlValue::S64(3), SqlValue::Text("it's ok".into())]).await.unwrap();

  // Quoted values containing `=`, `AND`, `IS NULL`, and escaped `''` must match accurately.
  let r1 = store.query(&conn, "SELECT * FROM docs WHERE title = 'a = b AND c'", &[]).await.unwrap();
  assert_eq!(r1.rows.len(), 1);
  assert_eq!(r1.rows[0][0], SqlValue::S64(1));

  let r2 = store.query(&conn, "SELECT * FROM docs WHERE title = 'foo IS NULL'", &[]).await.unwrap();
  assert_eq!(r2.rows.len(), 1);
  assert_eq!(r2.rows[0][0], SqlValue::S64(2));

  let r3 = store.query(&conn, "SELECT * FROM docs WHERE \"title\" = 'it''s ok'", &[]).await.unwrap();
  assert_eq!(r3.rows.len(), 1);
  assert_eq!(r3.rows[0][0], SqlValue::S64(3));

  // Unsupported/malformed WHERE clauses must fail fast with InvalidQuery instead of silently returning empty rows.
  for bad_sql in [
    "SELECT * FROM docs WHERE title = 'a' OR title = 'b'", "SELECT * FROM docs WHERE title = 'a' LIMIT 1", "SELECT * FROM docs WHERE title != 'a'", "SELECT * FROM docs WHERE id >= 1",
    "SELECT * FROM docs WHERE id <= 2", "SELECT * FROM docs WHERE", "SELECT * FROM docs WHERE title = 'unterminated", "DELETE FROM docs WHERE title = 'a' OR title = 'b'",
  ] {
    let res = if bad_sql.starts_with("SELECT") { store.query(&conn, bad_sql, &[]).await.map(|_| ()) } else { store.execute(&conn, bad_sql, &[]).await.map(|_| ()) };
    assert!(matches!(res, Err(SqlError::InvalidQuery(_))), "expected InvalidQuery for `{bad_sql}`, got {res:?}");
  }

  // Quoted DELETE matches exact row and leaves others intact.
  let del = store.execute(&conn, "DELETE FROM docs WHERE title = 'foo IS NULL'", &[]).await.unwrap();
  assert_eq!(del.rows_affected, 1);
  assert_eq!(store.query(&conn, "SELECT * FROM docs", &[]).await.unwrap().rows.len(), 2);
}
