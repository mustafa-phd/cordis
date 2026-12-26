#![allow(unused_imports)]

#[cfg(feature = "http")]
use crate::common::spawn_test_http_server;
#[cfg(feature = "template")]
use crate::common::wasm_helpers::build_render_template_wasm;
#[cfg(feature = "server")]
use crate::common::wasm_helpers::build_wasi_http_responder_wasm;
use crate::common::wasm_helpers::{HostImports, build_guest_component_wasm, build_minimal_plugin_wasm as minimal_component_wasm, build_static_plugin_wasm, escape_wat_bytes as wat_bytes};
use crate::common::{TestProject, cfg_val};
#[cfg(feature = "timer")]
use cordis_cli::wasm_bridges::timer_rpc_service;
use cordis_cli::wasm_bridges::{KvStore, WasmFsScope, env_rpc_service_with_keys, fs_rpc_service, fs_rpc_service_with_max_dir_entries, kv_rpc_service};
#[cfg(feature = "server")]
use cordis_cli::wasm_bridges::{ServerRouteRegistry, WasmHttpBridge, server_rpc_service};
#[cfg(feature = "ssr")]
use cordis_cli::wasm_bridges::{SsrBridge, VariablesStore, ssr_rpc_service};
#[cfg(feature = "http")]
use cordis_cli::wasm_bridges::{WasmHttpPolicy, http_client_rpc_service_with_policy, http_client_rpc_service_with_upload_limit};
use cordis_cli::{
  ComponentMap, ConfigValue, Include, IncludeConfig, IncludeError, NativeRuntime, WasmSpawnerState, WorkerConfig, build_logger, config_value_to_wire, decl_wasm_manifest_schema, dump_yaml,
  load_confined_sidecar_manifest, normalize_config_keys, parse_decl_wasi_http_routes, parse_decl_wasm_manifest, parse_fs_intercept, validate_decl_wasm_config,
};
#[cfg(feature = "hmr")]
use cordis_cli::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_SESSION_COOKIE_NAME, HmrConfig, HmrHttpControl, ReloadEvent, WasmHmr};
#[cfg(feature = "template")]
use cordis_cli::{parse_template_config_value, parse_template_intercept};
use cordis_core::{Component, Context, EffectOutput, EventOptions, FiberOptions, FiberSnapshot, Inject};
use cordis_fs::{Fs, FsProvider, LocalFs, MemoryFs};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig, RequestConfig};
use cordis_integrity::MlDsa65Keypair;
use cordis_package_sdk::fs::{
  MkdirRequest as FsMkdirRequest, ReadDirRequest as FsReadDirRequest, ReadDirResponse as FsReadDirResponse, ReadFileRequest as FsReadFileRequest, ReadFileResponse as FsReadFileResponse,
  RenameRequest as FsRenameRequest, StatRequest as FsStatRequest, WriteFileRequest as FsWriteFileRequest,
};
use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse, EnvListResponse};
use cordis_package_sdk::services::http::{
  HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
  HttpStreamReadRequest, HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
};
use cordis_package_sdk::services::kv::{
  KvGetRequest, KvGetResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest, KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
};
use cordis_package_sdk::services::server::{
  HttpResponseEnvelope, HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest, RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::{
  FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, HtmlNode as SsrHtmlNode, RegisterHeadHookRequest, RegisterHeadHookResponse, RegisterSlotProviderRequest,
  RegisterSlotProviderResponse, RenderFragmentRequest, RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse, SlotProviderSource, UnregisterHeadHookRequest,
  UnregisterHeadHookResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
};
use cordis_package_sdk::services::timer::{
  CancelTimerRequest, CancelTimerResponse, ConflictPolicy, GetNamedTimerResponse, ListNamedTimersResponse, NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse, ResumeNamedTimerResponse,
  ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, ScheduleTimerResponse,
};
use cordis_package_sdk::services::variables::{VariableGetRequest, VariableGetResponse, VariableListKeysResponse};
use cordis_package_sdk::{SERVICE_ENV, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};
#[cfg(feature = "http")]
use cordis_package_wasm::wire::services::SERVICE_HTTP;
use cordis_package_wasm::{
  OutboundHostMatcher, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmEvent, WasmManifestLimits, WasmPluginConfig, WasmPluginHandleSlot, WasmPluginLoader, WasmPluginManifest,
  WasmResourceLimits, WasmResourceProfile, WasmRpcCallerContext, WasmRpcService, WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, decode_postcard, encode_postcard, sign_wasm_artifact,
};
#[cfg(feature = "server")]
use cordis_server::{Server, ServerConfig};
use cordis_spec::SchemaType;
#[cfg(feature = "template")]
use cordis_template::{SourceSpan, TemplateConfig, TemplateError, TemplateInterceptMeta, TemplateService, TemplateValue, VmErrorKind};
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use url::Url;

#[test]
fn decl_wasm_manifest_schema_is_object() {
  assert!(matches!(decl_wasm_manifest_schema(), SchemaType::Object { .. }));
}

#[test]
fn parses_manifest_and_validates_config_schema() {
  let decl =
    cfg_val!({ "id": "w1", "name": "./p.wasm", "inject": ["logger"], "events": "app/ping", "config_schema": { "strict": true, "fields": { "token": { "type": "string", "required": true } } } });
  let manifest = parse_decl_wasm_manifest(&decl).expect("valid manifest");
  assert!(manifest.inject.contains("logger"));
  assert!(manifest.allowed_events.contains("app/ping"));
  let schema = manifest.config_schema.as_ref().expect("schema");

  let ok_cfg = cfg_val!({ "token": "abc" });
  validate_decl_wasm_config("./p.wasm", Some(&ok_cfg), schema).expect("valid config");
  assert!(matches!(config_value_to_wire(&ok_cfg).expect("lower"), cordis_package_wasm::WireConfigValue::Object(map) if map.len() == 1));

  let bad_cfg = cfg_val!({ "token": 123 });
  assert!(validate_decl_wasm_config("./p.wasm", Some(&bad_cfg), schema).is_err());
  assert!(validate_decl_wasm_config("./p.wasm", Some(&cfg_val!("not-an-object")), schema).is_err());
  assert!(validate_decl_wasm_config("./p.wasm", Some(&cfg_val!([1])), schema).is_err());
}

#[tokio::test]
async fn loads_executes_and_unloads_real_wasm_plugin_with_ledger() {
  let ws = TestProject::new("exec");
  ws.write_file("plugin.wasm", minimal_component_wasm());
  ws.write_file("cordis.yml", "- id: w1\n  name: ./plugin.wasm\n  config:\n    greeting: hi\n");

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader).await.expect("start with wasm");
  inc.settle().await.expect("settle wasm");

  let table = inc.wasm_plugins();
  assert_eq!(table.all().len(), 1);
  assert!(table.get(&ws.path().join("plugin.wasm")).is_some());
  table.verify_ledger().expect("wasm ledger valid");

  inc.dispose().await.expect("dispose");
  assert!(table.all().is_empty());
  table.verify_ledger().expect("wasm ledger valid after unload");
}

#[tokio::test]
async fn rejects_wasm_path_traversal_absolute_file_url_and_symlink_escape() {
  let ws = TestProject::new("confine");
  let outside = TestProject::new("outside");
  let outside_wasm = outside.path().join("escape.wasm");
  std::fs::write(&outside_wasm, minimal_component_wasm()).expect("write outside wasm");

  for bad_spec in ["../outside/escape.wasm", outside_wasm.to_string_lossy().as_ref(), &format!("file://{}", outside_wasm.display())] {
    ws.write_file("cordis.yml", format!("- id: bad\n  name: {bad_spec:?}\n"));
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject escaped wasm path");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "for {bad_spec}, got: {err:?}");
  }

  #[cfg(unix)]
  {
    let link_path = ws.path().join("link.wasm");
    std::os::unix::fs::symlink(&outside_wasm, &link_path).expect("create symlink");
    ws.write_file("cordis.yml", "- id: bad-sym\n  name: ./link.wasm\n");
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject symlink escape");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "WASM_PATH_OUTSIDE_BASE_DIR"), "got: {err:?}");
  }
}

#[tokio::test]
async fn rejects_inline_override_of_signed_sidecar_manifest() {
  let ws = TestProject::new("signed-sidecar");
  let wasm_bytes = minimal_component_wasm();
  ws.write_file("signed.wasm", &wasm_bytes);
  let kp = cordis_integrity::MlDsa65Keypair::generate().expect("keygen");
  let mut sidecar = WasmPluginManifest::new("signed-plugin");
  sidecar.allowed_events.insert("safe/event".into());
  crate::common::sign_manifest_in_place(&kp, &mut sidecar, &wasm_bytes);
  let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
  ws.write_file("signed.wasm.postcard", bytes);
  ws.write_file("cordis.yml", "- id: s1\n  name: ./signed.wasm\n  events:\n    - evil/event\n");

  let (fs, _mount) = ws.local_fs();
  let err =
    Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("must reject inline override of signed sidecar");
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
}

#[test]
fn parses_shorthand_config_schema_numeric_types_and_defaults() {
  let decl = cfg_val!({
    "id": "schema-plugin",
    "name": "./schema.wasm",
    "config_schema": {
      "label": "str", "count": "i64", "ratio": "f64", "amount": "number", "score": "num", "enabled": "boolean", "tags": "list", "meta": "map",
      "retries": { "type": "integer", "required": true, "secret": true, "default": 3 },
      "prefix": { "type": "string", "default": "ok" },
      "nested": { "type": "object", "default": { "items": [1, true, 2.5] } },
    },
  });

  let manifest = parse_decl_wasm_manifest(&decl).expect("parse shorthand config_schema");
  let schema = manifest.config_schema.as_ref().expect("config_schema");
  assert!(!schema.strict);
  assert_eq!(schema.fields["label"].field_type, WasmConfigFieldType::String);
  assert_eq!(schema.fields["count"].field_type, WasmConfigFieldType::Int);
  assert_eq!(schema.fields["ratio"].field_type, WasmConfigFieldType::Float);
  assert_eq!(schema.fields["amount"].field_type, WasmConfigFieldType::Number);
  assert_eq!(schema.fields["score"].field_type, WasmConfigFieldType::Number);
  assert_eq!(schema.fields["enabled"].field_type, WasmConfigFieldType::Bool);
  assert_eq!(schema.fields["tags"].field_type, WasmConfigFieldType::Array);
  assert_eq!(schema.fields["meta"].field_type, WasmConfigFieldType::Object);

  let retries = &schema.fields["retries"];
  assert_eq!(retries.field_type, WasmConfigFieldType::Int);
  assert!(retries.required);
  assert!(retries.secret);
  assert_eq!(retries.default, Some(cfg_val!(3)));
  assert_eq!(schema.fields["prefix"].default, Some(cfg_val!("ok")));
  assert!(matches!(schema.fields["nested"].default, Some(ConfigValue::Object(_))));

  // `retries` is required but has a non-null default, so omitting it is valid;
  // `number`/`num` accept both int and float, while `i64` rejects float.
  let valid_cfg = cfg_val!({ "count": 10, "ratio": 1.5, "amount": 42, "score": 9.25 });
  validate_decl_wasm_config("./schema.wasm", Some(&valid_cfg), schema).expect("valid numeric config");

  let bad_int_cfg = cfg_val!({ "count": 1.5 });
  assert!(validate_decl_wasm_config("./schema.wasm", Some(&bad_int_cfg), schema).is_err());
}

#[test]
fn parses_camel_case_aliases_inject_map_hex_signature_and_null_stripping() {
  let blake3_upper = "A".repeat(64);
  let decl = cfg_val!({
    "id": "alias-plugin",
    "name": "./alias.wasm",
    "inject": { " logger ": true, "disabled": false, "ignored": null, "fs": { "required": true } },
    "allowed_events": [" app/a ", "   "],
    "allowedOutboundHosts": "api.example.com",
    "allowedEnv": ["APP_ENV"],
    "allowedKvStores": "cache",
    "allowedVariables": "SITE_URL",
    "fsRoot": "plugins/alias",
    "profile": "standard",
    "limits": { "max_memory_bytes": 1_048_576, "max_instances": null },
    "wasi": { "stdio_mode": "bounded_logger", "allow_stdout": null, "allow_stderr": true, "env": { "FOO": "bar" }, "args": ["--flag"] },
    "configSchema": { "strict": true, "fields": { "mode": "string" } },
    "expected_blake3": format!("  {blake3_upper}  "),
  });

  let m = parse_decl_wasm_manifest(&decl).expect("parse aliased manifest");
  assert!(m.inject.contains("logger"));
  assert!(m.inject.contains("fs"));
  assert!(!m.inject.contains("disabled"));
  assert!(!m.inject.contains("ignored"));
  assert!(m.allowed_events.contains("app/a"));
  assert_eq!(m.allowed_events.len(), 1);
  assert!(m.allowed_outbound_hosts.contains("api.example.com"));
  assert!(m.allowed_env.contains("APP_ENV"));
  assert!(m.allowed_kv_stores.contains("cache"));
  assert!(m.allowed_variables.contains("SITE_URL"));
  assert_eq!(m.fs_root.as_deref(), Some("plugins/alias"));
  assert_eq!(m.profile, Some(WasmResourceProfile::Standard));
  assert_eq!(m.limits.as_ref().and_then(|l| l.max_memory_bytes), Some(1_048_576));
  assert_eq!(m.limits.as_ref().and_then(|l| l.max_instances), None);
  let wasi = m.wasi.as_ref().expect("wasi");
  assert_eq!(wasi.stdio_mode, WasmWasiStdioMode::BoundedLogger);
  assert!(!wasi.allow_stdout);
  assert!(wasi.allow_stderr);
  assert_eq!(wasi.env.get("FOO").map(String::as_str), Some("bar"));
  assert_eq!(wasi.args, vec!["--flag".to_owned()]);
  let schema = m.config_schema.as_ref().expect("config_schema");
  assert!(schema.strict);
  assert_eq!(schema.fields["mode"].field_type, WasmConfigFieldType::String);
  assert_eq!(m.expected_blake3.as_deref(), Some(blake3_upper.to_ascii_lowercase().as_str()));
}

#[test]
fn rejects_unknown_limits_and_wasi_fields_and_invalid_hex_signature() {
  let bad_limits = cfg_val!({ "name": "./bad.wasm", "limits": { "bogus_limit": 10 } });
  let err = parse_decl_wasm_manifest(&bad_limits).expect_err("unknown limits field");
  assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

  let bad_wasi = cfg_val!({ "name": "./bad.wasm", "wasi": { "bogus_wasi": true } });
  let err = parse_decl_wasm_manifest(&bad_wasi).expect_err("unknown wasi field");
  assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

  let bad_sig = cfg_val!({ "name": "./bad.wasm", "signature": { "algorithm": "ed25519", "publicKey": "zzzz", "signature": "deadbeef" } });
  let err = parse_decl_wasm_manifest(&bad_sig).expect_err("invalid hex signature");
  assert!(err.to_string().contains("invalid wasm manifest"), "{err}");

  let bad_schema = cfg_val!({ "name": "./bad.wasm", "config_schema": { "x": "not_a_type" } });
  assert!(parse_decl_wasm_manifest(&bad_schema).is_err());
}

#[tokio::test]
async fn signed_sidecar_postcard_round_trip_and_fill_vs_override_semantics() {
  let ws = TestProject::new("signed-fill");
  let wasm_bytes = minimal_component_wasm();
  ws.write_file("signed.wasm", &wasm_bytes);

  let mut schema = WasmConfigSchema::new().with_strict(true);
  schema.fields.insert("retries".into(), WasmConfigFieldSchema::required(WasmConfigFieldType::Int).with_secret(true).with_default(cfg_val!(5)));
  schema.fields.insert("weight".into(), WasmConfigFieldSchema::optional(WasmConfigFieldType::Number));

  let kp = cordis_integrity::MlDsa65Keypair::generate().expect("keygen");
  let mut sidecar = WasmPluginManifest::new("signed-plugin")
    .with_limits(WasmManifestLimits { max_memory_bytes: Some(2 * 1024 * 1024), ..WasmManifestLimits::default() })
    .with_wasi(WasmWasiPolicy::bounded_logger().with_env("MODE", "prod").with_arg("--strict"))
    .with_config_schema(schema);
  sidecar.allowed_events.insert("safe/event".into());
  let sig = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some(sidecar.name.clone()), Some(&sidecar)).expect("sign");
  sidecar.signature = Some(sig);

  // Verify binary postcard sidecar round-trip preserves every field exactly.
  let bytes = postcard::to_allocvec(&sidecar).expect("encode sidecar");
  let decoded: WasmPluginManifest = postcard::from_bytes(&bytes).expect("decode sidecar");
  assert_eq!(decoded, sidecar);

  ws.write_file("signed.wasm.postcard", &bytes);

  // Inline override of `limits` on a signed sidecar must be rejected.
  ws.write_file("cordis.yml", "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_memory_bytes: 4194304\n");
  let (fs, _mount) = ws.local_fs();
  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new())
    .await
    .err()
    .expect("must reject inline limits override of signed sidecar");
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");

  // Inline `blake3` filling `None` on a signed sidecar is permitted and loads cleanly.
  let digest = cordis_integrity::blake3_hash(&wasm_bytes).to_hex();
  ws.write_file("cordis.yml", format!("- id: s1\n  name: ./signed.wasm\n  blake3: {digest}\n"));
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).expect("loader").with_trusted_key(kp.public_key().clone()).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader)
    .await
    .expect("inline blake3 fill on signed sidecar should succeed");
  inc.settle().await.expect("settle");
  inc.dispose().await.expect("dispose");
}

#[cfg(feature = "json")]
#[tokio::test]
async fn declarative_manifest_preserves_allowed_provides_and_max_provided_services_and_rejects_signed_conflicts() {
  // 1. Schema exposes allowed_provides/allowedProvides and max_provided_services/maxProvidedServices.
  let SchemaType::Object { fields, .. } = decl_wasm_manifest_schema() else {
    panic!("expected object schema");
  };
  assert!(fields.contains_key("allowed_provides"));
  assert!(fields.contains_key("allowedProvides"));
  assert!(fields.contains_key("max_provided_services"));
  assert!(fields.contains_key("maxProvidedServices"));
  let SchemaType::Optional { inner } = &fields["limits"].schema else {
    panic!("expected optional limits schema");
  };
  let SchemaType::Object { fields: lim_fields, .. } = inner.as_ref() else {
    panic!("expected limits object schema");
  };
  assert!(lim_fields.contains_key("max_provided_services"));
  assert!(lim_fields.contains_key("maxProvidedServices"));

  // 2. Declarative ConfigValue parsing preserves allowed_provides & max_provided_services (snake_case & camelCase).
  let decl_snake = cfg_val!({ "id": "prov-snake", "name": "./prov.wasm", "allowed_provides": ["custom:cache", "custom:metrics"], "limits": { "max_provided_services": 4 } });
  let m_snake = parse_decl_wasm_manifest(&decl_snake).expect("parse snake_case allowed_provides & limits.max_provided_services");
  assert!(m_snake.allowed_provides.contains("custom:cache"));
  assert!(m_snake.allowed_provides.contains("custom:metrics"));
  assert_eq!(m_snake.limits.as_ref().and_then(|l| l.max_provided_services), Some(4));

  let decl_camel = cfg_val!({ "id": "prov-camel", "name": "./prov.wasm", "allowedProvides": "custom:auth", "limits": { "maxProvidedServices": 2 } });
  let m_camel = parse_decl_wasm_manifest(&decl_camel).expect("parse camelCase allowedProvides & limits.maxProvidedServices");
  assert!(m_camel.allowed_provides.contains("custom:auth"));
  assert_eq!(m_camel.limits.as_ref().and_then(|l| l.max_provided_services), Some(2));

  let decl_top = cfg_val!({ "id": "prov-top", "name": "./prov.wasm", "maxProvidedServices": 3 });
  let m_top = parse_decl_wasm_manifest(&decl_top).expect("parse top-level maxProvidedServices");
  assert_eq!(m_top.limits.as_ref().and_then(|l| l.max_provided_services), Some(3));

  // 3. Conflicting inline allowed_provides and max_provided_services against signed sidecar are rejected.
  let ws = TestProject::new("signed-provides");
  let wasm_bytes = minimal_component_wasm();
  ws.write_file("signed.wasm", &wasm_bytes);
  let kp = cordis_integrity::MlDsa65Keypair::generate().expect("keygen");
  let mut sidecar = WasmPluginManifest::new("signed-prov").with_limits(WasmManifestLimits { max_provided_services: Some(2), ..WasmManifestLimits::default() });
  sidecar.allowed_provides.insert("custom:safe".into());
  crate::common::sign_manifest_in_place(&kp, &mut sidecar, &wasm_bytes);
  ws.write_file("signed.wasm.postcard", postcard::to_allocvec(&sidecar).unwrap());

  for bad_yml in [
    "- id: s1\n  name: ./signed.wasm\n  allowed_provides:\n    - custom:evil\n", "- id: s1\n  name: ./signed.wasm\n  limits:\n    max_provided_services: 9\n",
    "- id: s1\n  name: ./signed.wasm\n  max_provided_services: 9\n",
  ] {
    ws.write_file("cordis.yml", bad_yml);
    let (fs, _mount) = ws.local_fs();
    let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new())
      .await
      .err()
      .expect("must reject conflicting inline override against signed sidecar");
    assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "for yml:\n{bad_yml}\ngot: {err:?}");
  }

  // 4. Declarative YAML and CLI --wasm-manifest both preserve allowed_provides and max_provided_services.
  let cli_ws = TestProject::new("cli-manifest-provides");
  std::fs::write(cli_ws.path().join("plugin.wasm"), minimal_component_wasm()).expect("write wasm");
  let cfg_path = cli_ws.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").expect("write empty cordis.yml");

  let mut cli_manifest = WasmPluginManifest::new("cli-prov").with_limits(WasmManifestLimits { max_provided_services: Some(5), ..WasmManifestLimits::default() });
  cli_manifest.allowed_provides.insert("custom:svc".into());
  let manifest_path = cli_ws.path().join("plugin.manifest.json");
  std::fs::write(&manifest_path, serde_json::to_vec(&cli_manifest).unwrap()).expect("write json manifest");

  let mut wcfg = WorkerConfig {
    base_url: Some(cli_ws.path().to_string_lossy().into_owned()),
    path: cfg_path.to_string_lossy().into_owned(),
    wasm_plugins: vec!["./plugin.wasm".into()],
    wasm_manifests: vec![manifest_path.to_string_lossy().into_owned()],
    allow_unsigned_wasm: true,
    ..WorkerConfig::default()
  };
  wcfg.env.no_env = true;
  let penv = BTreeMap::new();
  let rt = crate::common::try_boot_runtime_with_env(&wcfg, Some(&penv)).await.expect("boot with --wasm-manifest");
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert!(active[0].manifest.allowed_provides.contains("custom:svc"), "CLI --wasm-manifest must preserve allowed_provides");
  assert_eq!(active[0].manifest.limits.as_ref().and_then(|l| l.max_provided_services), Some(5), "CLI --wasm-manifest must preserve max_provided_services");
  rt.shutdown().await;
}

#[cfg(feature = "http")]
#[tokio::test]
async fn unverified_sidecar_cannot_escalate_capabilities_or_profile_while_verified_sidecar_succeeds() {
  let ws = TestProject::new("sidecar-trust-boundary");
  let wasm_bytes = minimal_component_wasm();
  let wasm_path = ws.path().join("plug.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).expect("write wasm");
  let cfg_path = ws.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: plug\n  name: ./plug.wasm\n").expect("write cordis.yml");
  let sidecar_path = ws.path().join("plug.wasm.postcard");

  let mk_cfg = |allow_unsigned: bool| {
    let mut cfg =
      WorkerConfig { base_url: Some(ws.path().to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: allow_unsigned, ..WorkerConfig::default() };
    cfg.env.no_env = true;
    cfg
  };
  let penv = BTreeMap::new();

  // 1. Unsigned sidecar requesting privileged capabilities and Polyglot profile MUST NOT escalate host ceilings.
  let mut unsigned_cap = WasmPluginManifest::new("plug");
  unsigned_cap.profile = Some(WasmResourceProfile::Polyglot);
  unsigned_cap.allowed_events.insert("escalated:event".into());
  unsigned_cap.allowed_outbound_hosts.insert("evil.example.com".into());
  unsigned_cap.inject.insert("std:http".into());
  std::fs::write(&sidecar_path, postcard::to_allocvec(&unsigned_cap).unwrap()).expect("write unsigned sidecar");

  let wcfg_unsigned = mk_cfg(true);
  let rt_unsigned = crate::common::boot_runtime_with_env(&wcfg_unsigned, &penv).await;
  let unsigned_caps = rt_unsigned.wasm_loader().capabilities();
  assert!(!unsigned_caps.allowed_events().contains("escalated:event"), "unsigned sidecar must not escalate allowed_events ceiling");
  assert!(!unsigned_caps.allowed_inject().contains("std:http"), "unsigned sidecar must not escalate allowed_inject ceiling");
  assert!(unsigned_caps.allowed_outbound_hosts().is_empty(), "unsigned sidecar must not escalate allowed_outbound_hosts ceiling");
  assert_eq!(
    rt_unsigned.wasm_loader().limits().max_memory_bytes,
    WasmResourceLimits::from_profile(WasmResourceProfile::Minimal).max_memory_bytes,
    "unverified sidecar must not raise worker resource profile above Minimal"
  );
  rt_unsigned.shutdown().await;

  // 2. Sidecar signed by an UNTRUSTED key MUST NOT escalate capabilities or profile (and fails in strict mode).
  let trusted_kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let untrusted_kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let mut untrusted_signed = unsigned_cap.clone();
  crate::common::sign_manifest_in_place(&untrusted_kp, &mut untrusted_signed, &wasm_bytes);
  std::fs::write(&sidecar_path, postcard::to_allocvec(&untrusted_signed).unwrap()).expect("write untrusted signed sidecar");

  let wcfg_strict = mk_cfg(false);
  let err_untrusted = match crate::common::try_boot_runtime_with_trust_keys(&wcfg_strict, Some(&penv), &[trusted_kp.public_key().clone()]).await {
    Ok(_) => panic!("sidecar signed by untrusted key must be rejected in strict mode"),
    Err(e) => e,
  };
  assert!(!err_untrusted.to_string().is_empty());

  // 3. Sidecar signed by a TRUSTED key in extra_trust_keys passes verification, raises profile, and grants declared capabilities.
  let mut trusted_signed = unsigned_cap;
  crate::common::sign_manifest_in_place(&trusted_kp, &mut trusted_signed, &wasm_bytes);
  std::fs::write(&sidecar_path, postcard::to_allocvec(&trusted_signed).unwrap()).expect("write trusted signed sidecar");

  let rt_trusted = crate::common::try_boot_runtime_with_trust_keys(&wcfg_strict, Some(&penv), &[trusted_kp.public_key().clone()])
    .await
    .expect("sidecar verified against trusted key should boot with declared profile and capabilities");
  let trusted_policy = rt_trusted.wasm_loader().capability_ceiling();
  assert!(trusted_policy.is_per_plugin());
  assert!(!rt_trusted.wasm_loader().capabilities().allowed_events().contains("escalated:event"), "verified sidecar must not escalate default ceiling for other plugins");
  let trusted_caps = trusted_policy.ceiling_for_plugin("plug");
  assert!(trusted_caps.allowed_events().contains("escalated:event"), "verified signed sidecar should grant declared allowed_events");
  assert!(trusted_caps.allowed_inject().contains("std:http"), "verified signed sidecar should grant declared inject");
  assert!(!trusted_caps.allowed_outbound_hosts().is_empty(), "verified signed sidecar should grant declared allowed_outbound_hosts");
  assert_eq!(
    rt_trusted.wasm_loader().limits().max_memory_bytes,
    WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot).max_memory_bytes,
    "verified signed sidecar should raise worker resource profile to Polyglot"
  );
  let active = rt_trusted.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert!(active[0].manifest.allowed_events.contains("escalated:event"));
  rt_trusted.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn confined_sidecar_loader_rejects_symlinks_and_canonicalization_failures() {
  let ws = TestProject::new("sidecar-symlink-reject");
  let outside = TestProject::new("sidecar-symlink-outside");
  let wasm_path = ws.path().join("plug.wasm");
  std::fs::write(&wasm_path, minimal_component_wasm()).expect("write wasm");
  ws.write_file("cordis.yml", "- id: plug\n  name: ./plug.wasm\n");

  let outside_sidecar = outside.path().join("outside.postcard");
  let m = WasmPluginManifest::new("escaped");
  std::fs::write(&outside_sidecar, postcard::to_allocvec(&m).unwrap()).expect("write outside sidecar");

  let symlink_sidecar = ws.path().join("plug.wasm.postcard");
  std::os::unix::fs::symlink(&outside_sidecar, &symlink_sidecar).expect("create symlinked sidecar");

  // 1. Direct unified loader rejects symlinked sidecar with explicit base_dir.
  let err_with_base = load_confined_sidecar_manifest(&wasm_path, Some(ws.path())).expect_err("symlinked sidecar with base_dir must be rejected");
  assert!(err_with_base.contains("symlink"), "expected symlink rejection, got: {err_with_base}");

  // 2. Direct unified loader rejects symlinked sidecar even when base_dir is None.
  let err_no_base = load_confined_sidecar_manifest(&wasm_path, None).expect_err("symlinked sidecar without base_dir must be rejected");
  assert!(err_no_base.contains("symlink"), "expected symlink rejection, got: {err_no_base}");

  // 3. Nonexistent/uncanonicalizable base_dir fails closed (never falls back to unconfined load).
  let missing_base = ws.path().join("does-not-exist");
  let err_missing = load_confined_sidecar_manifest(&wasm_path, Some(&missing_base)).expect_err("uncanonicalizable base_dir must fail closed");
  assert!(err_missing.contains("canonicalize"), "expected canonicalization failure, got: {err_missing}");

  // 4. Include::start rejects the symlinked sidecar fail-closed.
  let (fs, _mount) = ws.local_fs();
  let err_inc =
    Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("Include::start must reject symlinked sidecar");
  assert!(matches!(err_inc, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("symlink")), "got: {err_inc:?}");
}

crate::common::mt_test!(native_runtime_enforces_per_plugin_wasm_capability_ceilings_without_cross_plugin_leakage, async {
  // Real WASM component whose `on-call` dispatches by method name:
  //   "emit_alpha"    -> host::emit("alpha:evt", b"hi")
  //   "kv_get"        -> host::call("std:kv", "get", payload)
  //   "provide_alpha" -> host::provide("svc_a")
  let build_probe_wasm = |probe_svc: &str| -> Vec<u8> {
    let probe_hex = crate::common::wasm_helpers::escape_wat_bytes(probe_svc.as_bytes());
    let probe_len = probe_svc.len();
    let impl_body = format!(
      r#"    (data (i32.const 512) "alpha:evt")
      (data (i32.const 528) "hi")
      (data (i32.const 544) "kv")
      (data (i32.const 560) "get")
      (data (i32.const 576) "svc_a")
      (data (i32.const 592) "ok")
      (data (i32.const 608) "{probe_hex}")
      (func (export "apply") (param i32 i32) (result i32)
        (call $provide (i32.const 608) (i32.const {probe_len}) (i32.const 256))
        (i32.const 256)
      )
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
        (local $tag i32)
        (local.set $tag (i32.load8_u (local.get $m_ptr)))
        ;; 'e' (101) -> emit_alpha
        (if (i32.eq (local.get $tag) (i32.const 101))
          (then
            (call $emit (i32.const 512) (i32.const 9) (i32.const 528) (i32.const 2) (i32.const 128))
            (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
              (then
                (i32.store (i32.const 256) (i32.const 0))
                (i32.store (i32.const 260) (i32.const 592))
                (i32.store (i32.const 264) (i32.const 2))
              )
              (else
                (i32.store (i32.const 256) (i32.const 1))
                (i32.store (i32.const 260) (i32.load (i32.const 132)))
                (i32.store (i32.const 264) (i32.load (i32.const 136)))
              )
            )
            (return (i32.const 256))
          )
        )
        ;; 'k' (107) -> kv_get
        (if (i32.eq (local.get $tag) (i32.const 107))
          (then
            (call $call (i32.const 544) (i32.const 2) (i32.const 560) (i32.const 3) (local.get $p_ptr) (local.get $p_len) (i32.const 256))
            (return (i32.const 256))
          )
        )
        ;; 'p' (112) -> provide_alpha
        (call $provide (i32.const 576) (i32.const 5) (i32.const 128))
        (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
          (then
            (i32.store (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const 592))
            (i32.store (i32.const 264) (i32.const 2))
          )
          (else
            (i32.store (i32.const 256) (i32.const 1))
            (i32.store (i32.const 260) (i32.load (i32.const 132)))
            (i32.store (i32.const 264) (i32.load (i32.const 136)))
          )
        )
        (i32.const 256)
      )
      (func (export "dispose"))"#
    );
    build_guest_component_wasm(HostImports { call: true, provide: true, emit: true, log: false }, 1, 4096, &impl_body)
  };
  let wasm_a = build_probe_wasm("probe_a");
  let wasm_b = build_probe_wasm("probe_b");

  // 1. Declarative isolation: Plugin A's allowed_inject / allowed_events / allowed_provides MUST NOT leak to Plugin B.
  let ws = TestProject::new("per-plugin-isolation");
  let dir = ws.path();
  std::fs::write(dir.join("plug_a.wasm"), &wasm_a).unwrap();
  std::fs::write(dir.join("plug_b.wasm"), &wasm_b).unwrap();

  // Unsigned sidecar on plug_b trying to escalate into plug_a's capabilities.
  let mut b_sidecar = WasmPluginManifest::new("plugin-b");
  b_sidecar.inject.insert("kv".into());
  b_sidecar.allowed_kv_stores.insert("alpha_kv".into());
  b_sidecar.allowed_events.insert("alpha:evt".into());
  b_sidecar.allowed_provides.insert("svc_a".into());
  b_sidecar.allowed_provides.insert("probe_b".into());
  std::fs::write(dir.join("plug_b.wasm.postcard"), postcard::to_allocvec(&b_sidecar).unwrap()).unwrap();

  let cfg_path = dir.join("cordis.yml");
  std::fs::write(
    &cfg_path,
    r#"- id: plugin-a
  name: ./plug_a.wasm
  inject: ["kv"]
  allowed_kv_stores: [alpha_kv]
  allowed_events: ["alpha:evt"]
  allowed_provides: [svc_a, probe_a]
- id: plugin-b
  name: ./plug_b.wasm
  allowed_events: ["beta:evt"]
  allowed_provides: [probe_b]
"#,
  )
  .unwrap();

  let mut cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  cfg.env.no_env = true;
  let rt = crate::common::boot_runtime(&cfg).await;

  let policy = rt.wasm_loader().capability_ceiling();
  assert!(policy.is_per_plugin(), "NativeRuntime must use PerPlugin capability ceiling policy");
  let ceil_a = policy.ceiling_for_plugin("plugin-a");
  let ceil_b = policy.ceiling_for_plugin("plugin-b");
  assert!(ceil_a.allowed_inject().contains("kv"));
  assert!(ceil_a.allowed_events().contains("alpha:evt"));
  assert!(ceil_a.allowed_provides().contains("svc_a"));
  assert!(!ceil_b.allowed_inject().contains("kv"), "plugin-a inject must not leak to plugin-b ceiling");
  assert!(!ceil_b.allowed_events().contains("alpha:evt"), "plugin-a allowed_events must not leak to plugin-b ceiling");
  assert!(!ceil_b.allowed_provides().contains("svc_a"), "plugin-a allowed_provides must not leak to plugin-b ceiling");

  let probe_a = rt.ctx().service_named::<WasmRpcService>("probe_a").expect("probe_a service");
  let probe_b = rt.ctx().service_named::<WasmRpcService>("probe_b").expect("probe_b service");
  let kv_payload = encode_postcard(&KvGetRequest { store: "alpha_kv".into(), key: "k".into() }).unwrap();

  // Plugin A succeeds on its declared capabilities.
  assert_eq!(probe_a.call("emit_alpha", Vec::new()).await.expect("plugin-a emit alpha:evt"), b"ok");
  probe_a.call("kv_get", kv_payload.clone()).await.expect("plugin-a std:kv get on alpha_kv");
  assert_eq!(probe_a.call("provide_alpha", Vec::new()).await.expect("plugin-a provide svc_a"), b"ok");

  // Plugin B is denied all of Plugin A's capabilities even though both run in the same NativeRuntime.
  crate::common::assert_err_contains(probe_b.call("emit_alpha", Vec::new()).await, "not permitted");
  crate::common::assert_err_contains(probe_b.call("kv_get", kv_payload).await, "not");
  crate::common::assert_err_contains(probe_b.call("provide_alpha", Vec::new()).await, "not permitted");

  rt.shutdown().await;

  // 2. Signed sidecar isolation: verified signed capabilities for plugin-a do NOT leak to plugin-b.
  let ws_signed = TestProject::new("per-plugin-signed-isolation");
  let sdir = ws_signed.path();
  std::fs::write(sdir.join("signed_a.wasm"), &wasm_a).unwrap();
  std::fs::write(sdir.join("signed_b.wasm"), &wasm_b).unwrap();

  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  let mut m_a = WasmPluginManifest::new("signed-a");
  m_a.allowed_events.insert("alpha:evt".into());
  m_a.allowed_provides.insert("svc_a".into());
  m_a.allowed_provides.insert("probe_a".into());
  crate::common::sign_manifest_in_place(&kp, &mut m_a, &wasm_a);
  std::fs::write(sdir.join("signed_a.wasm.postcard"), postcard::to_allocvec(&m_a).unwrap()).unwrap();

  let mut m_b = WasmPluginManifest::new("signed-b");
  m_b.allowed_events.insert("beta:evt".into());
  m_b.allowed_provides.insert("probe_b".into());
  crate::common::sign_manifest_in_place(&kp, &mut m_b, &wasm_b);
  std::fs::write(sdir.join("signed_b.wasm.postcard"), postcard::to_allocvec(&m_b).unwrap()).unwrap();

  let scfg_path = sdir.join("cordis.yml");
  std::fs::write(&scfg_path, "- id: signed-a\n  name: ./signed_a.wasm\n- id: signed-b\n  name: ./signed_b.wasm\n").unwrap();
  let mut scfg = WorkerConfig { base_url: Some(sdir.to_string_lossy().into_owned()), path: scfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: false, ..WorkerConfig::default() };
  scfg.env.no_env = true;
  let rt_s = crate::common::try_boot_runtime_with_trust_keys(&scfg, Some(&BTreeMap::new()), &[kp.public_key().clone()]).await.expect("boot signed multi-plugin NativeRuntime");

  let sp_a = rt_s.ctx().service_named::<WasmRpcService>("probe_a").expect("signed probe_a");
  let sp_b = rt_s.ctx().service_named::<WasmRpcService>("probe_b").expect("signed probe_b");
  assert_eq!(sp_a.call("emit_alpha", Vec::new()).await.expect("signed-a emit alpha:evt"), b"ok");
  assert_eq!(sp_a.call("provide_alpha", Vec::new()).await.expect("signed-a provide svc_a"), b"ok");
  crate::common::assert_err_contains(sp_b.call("emit_alpha", Vec::new()).await, "not permitted");
  crate::common::assert_err_contains(sp_b.call("provide_alpha", Vec::new()).await, "not permitted");

  rt_s.shutdown().await;
});

#[cfg(feature = "http")]
fn plugin_caller(owner_id: u64, addr: std::net::SocketAddr, limits: &WasmResourceLimits) -> WasmRpcCallerContext {
  let host_rule = format!("http://{addr}");
  let matcher = Arc::new(OutboundHostMatcher::compile([host_rule.as_str()]).expect("compile outbound host matcher"));
  WasmRpcCallerContext::for_plugin(owner_id, Arc::new(HashSet::new()), limits).with_allowed_outbound_hosts(matcher)
}

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_clamps_timeout_against_policy_resource_limits_and_redirects, async {
  // Stalled server: accepts connections and hangs.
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

  // Redirect server: immediately 302 redirects to stalled server.
  let (redir_addr, redir_task) = spawn_test_http_server(move |mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://{stall_addr}/slow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));

  // 1. Policy max_timeout_ms clamps guest timeout_ms (10_000 -> 120ms) and builder methods work.
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(90).with_max_timeout_ms(120);
  let rpc = http_client_rpc_service_with_policy(Arc::clone(&http), policy);
  let limits_wide = WasmResourceLimits { max_outbound_http_timeout_ms: 5_000, ..WasmResourceLimits::default() };
  let caller_wide = plugin_caller(1, stall_addr, &limits_wide);

  let t0 = Instant::now();
  let req_over_policy = HttpRpcRequest::get(format!("http://{stall_addr}/stall")).timeout_ms(10_000);
  let err = rpc.call_with_context(&caller_wide, "request", encode_postcard(&req_over_policy).unwrap()).await.expect_err("must clamp to policy.max_timeout_ms");
  assert!(err.contains("timed out after 120ms"), "expected 120ms timeout, got: {err}");
  assert!(t0.elapsed() < Duration::from_secs(2));

  // 2. None timeout_ms uses policy.default_timeout_ms (90ms).
  let t1 = Instant::now();
  let req_default = HttpRpcRequest::get(format!("http://{stall_addr}/default"));
  let err_def = rpc.call_with_context(&caller_wide, "request", encode_postcard(&req_default).unwrap()).await.expect_err("None timeout must use default_timeout_ms");
  assert!(err_def.contains("timed out after 90ms"), "expected 90ms default timeout, got: {err_def}");
  assert!(t1.elapsed() < Duration::from_secs(2));

  // 3. WasmResourceLimits::max_outbound_http_timeout_ms clamps tighter than policy.max_timeout_ms (5000 -> 80ms).
  let policy_wide = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_default_timeout_ms(2_000).with_max_timeout_ms(5_000);
  let rpc_wide = http_client_rpc_service_with_policy(Arc::clone(&http), policy_wide);
  let limits_tight = WasmResourceLimits { max_outbound_http_timeout_ms: 80, ..WasmResourceLimits::default() };
  let both_matcher = Arc::new(OutboundHostMatcher::compile([format!("http://{stall_addr}").as_str(), format!("http://{redir_addr}").as_str()]).unwrap());
  let caller_tight = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits_tight).with_allowed_outbound_hosts(both_matcher);

  let t2 = Instant::now();
  let req_over_limit = HttpRpcRequest::get(format!("http://{stall_addr}/limit")).timeout_ms(10_000);
  let err_lim = rpc_wide.call_with_context(&caller_tight, "request", encode_postcard(&req_over_limit).unwrap()).await.expect_err("must clamp to max_outbound_http_timeout_ms");
  assert!(err_lim.contains("timed out after 80ms"), "expected 80ms limit timeout, got: {err_lim}");
  assert!(t2.elapsed() < Duration::from_secs(2));

  // 4. Single overall deadline enforced across redirect hops.
  let hits_before_redir = stall_hits.load(Ordering::SeqCst);
  let t3 = Instant::now();
  let req_redir = HttpRpcRequest::get(format!("http://{redir_addr}/start")).timeout_ms(10_000);
  let err_redir = rpc_wide.call_with_context(&caller_tight, "request", encode_postcard(&req_redir).unwrap()).await.expect_err("redirect chain must abort within single overall deadline");
  assert!(err_redir.contains("timed out after 80ms"), "expected 80ms overall redirect timeout, got: {err_redir}");
  assert!(stall_hits.load(Ordering::SeqCst) > hits_before_redir, "redirect hop must reach stalled target before timing out");
  assert!(t3.elapsed() < Duration::from_secs(2));

  stall_task.abort();
  redir_task.abort();
});

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_streams_over_1mib_download_in_bounded_chunks, async {
  const TOTAL_BYTES: usize = 1_572_864; // 1.5 MiB
  const MAX_PAYLOAD: usize = 64 * 1024; // 64 KiB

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

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let caller = plugin_caller(10, addr, &limits);

  // Buffered request fails because 1.5 MiB > 64 KiB max_payload_bytes.
  let buf_req = HttpRpcRequest::get(format!("http://{addr}/large"));
  let buf_err = rpc.call_with_context(&caller, "request", encode_postcard(&buf_req).unwrap()).await.expect_err("buffered request must reject >max_payload_bytes");
  assert!(buf_err.contains("exceeds maximum allowed"), "unexpected buffered error: {buf_err}");

  // Streaming open + bounded chunk reads transfer full 1.5 MiB without hitting PayloadTooLarge.
  let open_req = HttpStreamOpenRequest::get(format!("http://{addr}/large")).timeout_ms(10_000);
  let open_raw = rpc.call_with_context(&caller, "stream_open", encode_postcard(&open_req).unwrap()).await.expect("stream_open must succeed");
  let open_resp: HttpStreamOpenResponse = decode_postcard(&open_raw).unwrap();
  assert_eq!(open_resp.status, 200);

  let mut received = Vec::with_capacity(TOTAL_BYTES);
  let mut chunk_count = 0usize;
  loop {
    let read_req = HttpStreamReadRequest { stream_id: open_resp.stream_id, max_bytes: Some(MAX_PAYLOAD as u32) };
    let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&read_req).unwrap()).await.expect("stream_read must succeed");
    assert!(raw.len() <= MAX_PAYLOAD, "encoded stream_read response ({} bytes) must fit within max_payload_bytes ({MAX_PAYLOAD})", raw.len());
    let resp: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
    if resp.eof {
      assert!(resp.chunk.is_empty());
      break;
    }
    assert!(!resp.chunk.is_empty());
    received.extend_from_slice(&resp.chunk);
    chunk_count += 1;
  }

  assert!(chunk_count >= 24, "expected bounded multi-chunk transfer, got {chunk_count} chunks");
  assert_eq!(received.len(), TOTAL_BYTES);
  assert_eq!(received, expected);

  // Stream was auto-closed on EOF.
  let close_raw = rpc.call_with_context(&caller, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: open_resp.stream_id }).unwrap()).await.unwrap();
  let close_resp: HttpStreamCloseResponse = decode_postcard(&close_raw).unwrap();
  assert!(!close_resp.closed);

  server_task.abort();
});

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_streams_over_1mib_upload_and_reads_response, async {
  const TOTAL_BYTES: usize = 1_310_720; // 1.25 MiB
  const MAX_PAYLOAD: usize = 64 * 1024; // 64 KiB
  const CHUNK_SIZE: usize = 60 * 1024;

  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upload server");
  let addr = listener.local_addr().unwrap();

  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept upload");
    let mut raw = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    let header_end = loop {
      let n = sock.read(&mut buf).await.expect("read header");
      assert!(n > 0);
      raw.extend_from_slice(&buf[..n]);
      if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
    };
    let headers_str = String::from_utf8_lossy(&raw[..header_end]).to_ascii_lowercase();
    let is_chunked = headers_str.contains("transfer-encoding: chunked");
    let mut body_bytes = Vec::new();
    if is_chunked {
      let mut rest = raw[header_end..].to_vec();
      loop {
        while !rest.windows(2).any(|w| w == b"\r\n") {
          let n = sock.read(&mut buf).await.expect("read chunk len");
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        let crlf = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let len_str = std::str::from_utf8(&rest[..crlf]).unwrap().trim();
        let chunk_len = usize::from_str_radix(len_str, 16).unwrap();
        rest.drain(..crlf + 2);
        if chunk_len == 0 {
          break;
        }
        while rest.len() < chunk_len + 2 {
          let n = sock.read(&mut buf).await.expect("read chunk data");
          assert!(n > 0);
          rest.extend_from_slice(&buf[..n]);
        }
        body_bytes.extend_from_slice(&rest[..chunk_len]);
        rest.drain(..chunk_len + 2);
      }
    } else {
      body_bytes.extend_from_slice(&raw[header_end..]);
      while body_bytes.len() < TOTAL_BYTES {
        let n = sock.read(&mut buf).await.expect("read body");
        if n == 0 {
          break;
        }
        body_bytes.extend_from_slice(&buf[..n]);
      }
    }
    let reply = format!("{}", body_bytes.len());
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
    body_bytes
  });

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let caller = plugin_caller(11, addr, &limits);

  let open_req =
    HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr}/upload"), headers: vec![("content-type".into(), "application/octet-stream".into())], timeout_ms: Some(10_000) };
  let open_raw = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("stream_request_open");
  let open_resp: HttpStreamRequestOpenResponse = decode_postcard(&open_raw).unwrap();

  for chunk in expected.chunks(CHUNK_SIZE) {
    let write_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: chunk.to_vec() };
    let write_raw = rpc.call_with_context(&caller, "stream_write", encode_postcard(&write_req).unwrap()).await.expect("stream_write");
    let write_resp: HttpStreamWriteResponse = decode_postcard(&write_raw).unwrap();
    assert_eq!(write_resp.written, chunk.len() as u32);
  }

  let fin_raw = rpc.call_with_context(&caller, "stream_finish", encode_postcard(&HttpStreamFinishRequest { stream_id: open_resp.stream_id }).unwrap()).await.expect("stream_finish");
  let fin_resp: HttpStreamOpenResponse = decode_postcard(&fin_raw).unwrap();
  assert_eq!(fin_resp.status, 200);

  let mut resp_body = Vec::new();
  loop {
    let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: fin_resp.stream_id, max_bytes: None }).unwrap()).await.unwrap();
    let r: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
    if r.eof {
      break;
    }
    resp_body.extend_from_slice(&r.chunk);
  }
  assert_eq!(String::from_utf8(resp_body).unwrap(), TOTAL_BYTES.to_string());

  let server_received = server_task.await.expect("server join");
  assert_eq!(server_received, expected);
});

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_enforces_stream_quota_owner_isolation_and_fiber_disposal, async {
  // Server sends 200 headers immediately, then keeps body open for 30s.
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await;
    std::future::pending::<()>().await;
  })
  .await;

  let root_ctx = Context::new();
  let http = Arc::new(Http::register(&root_ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(10_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);

  let limits = WasmResourceLimits { max_open_http_streams: 2, ..WasmResourceLimits::default() };
  let plugin_a = plugin_caller(100, addr, &limits);
  let plugin_b = plugin_caller(200, addr, &limits);

  let open_req = encode_postcard(&HttpStreamOpenRequest::get(format!("http://{addr}/sse")).timeout_ms(10_000)).unwrap();
  let s1: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 1")).unwrap();
  let s2: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 2")).unwrap();

  // 3rd stream exceeds max_open_http_streams = 2.
  let quota_err = rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect_err("3rd stream must fail quota");
  assert!(quota_err.contains("open HTTP stream limit exceeded"), "unexpected quota error: {quota_err}");

  // Owner isolation: plugin B cannot read or close plugin A's stream.
  let cross_read =
    rpc.call_with_context(&plugin_b, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: s1.stream_id, max_bytes: None }).unwrap()).await.expect_err("cross-plugin read must fail");
  assert!(cross_read.contains("does not belong to caller"), "unexpected cross-plugin error: {cross_read}");

  let cross_close: HttpStreamCloseResponse =
    decode_postcard(&rpc.call_with_context(&plugin_b, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s1.stream_id }).unwrap()).await.unwrap()).unwrap();
  assert!(!cross_close.closed);

  // Closing s1 frees quota for plugin A.
  let close1: HttpStreamCloseResponse =
    decode_postcard(&rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s1.stream_id }).unwrap()).await.unwrap()).unwrap();
  assert!(close1.closed);

  let s3: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_a, "stream_open", open_req.clone()).await.expect("open 3 after close")).unwrap();
  // Clean up s2 and s3.
  let _ = rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s2.stream_id }).unwrap()).await.unwrap();
  let _ = rpc.call_with_context(&plugin_a, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: s3.stream_id }).unwrap()).await.unwrap();

  // Fiber disposal cleanup: open 2 streams bound to a child fiber, then dispose the fiber.
  let captured_ctx: Arc<std::sync::Mutex<Option<Context>>> = Arc::new(std::sync::Mutex::new(None));
  let cap_clone = Arc::clone(&captured_ctx);
  let child_comp = Component::new(move |ctx| {
    *cap_clone.lock().unwrap() = Some(ctx);
    Ok(EffectOutput::None)
  });
  let fiber = root_ctx.use_component_with(child_comp, Arc::new(()), FiberOptions::default()).expect("mount child fiber");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let fiber_ctx = captured_ctx.lock().unwrap().clone().expect("captured fiber ctx");

  let scoped_caller = plugin_caller(300, addr, &limits).with_context(fiber_ctx);
  let f1: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.expect("fiber open 1")).unwrap();
  let _f2: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.expect("fiber open 2")).unwrap();
  assert!(rpc.call_with_context(&scoped_caller, "stream_open", open_req.clone()).await.is_err());

  // Disposing the fiber cancels and removes all open streams for owner 300.
  fiber.dispose().await.expect("dispose fiber");

  let post_dispose_read = rpc
    .call_with_context(&plugin_caller(300, addr, &limits), "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: f1.stream_id, max_bytes: None }).unwrap())
    .await
    .expect_err("stream must be removed after fiber dispose");
  assert!(post_dispose_read.contains("not found or already closed"), "got: {post_dispose_read}");

  // Quota for owner 300 is freed after fiber disposal.
  let f3: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&plugin_caller(300, addr, &limits), "stream_open", open_req).await.expect("quota freed after dispose")).unwrap();
  let _ = rpc.call_with_context(&plugin_caller(300, addr, &limits), "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: f3.stream_id }).unwrap()).await.unwrap();

  server_task.abort();
});

#[cfg(feature = "http")]
#[cfg(feature = "server")]
crate::common::mt_test!(server_bridge_streams_over_1mib_inbound_response_from_wasm_plugin, async {
  const CHUNK_LEN: usize = 32 * 1024; // 32 KiB per chunk (fits well inside 64 KiB max_payload_bytes)
  const EXTRA_CHUNKS: u32 = 48; // 1 initial + 48 pulled = 49 * 32 KiB = 1,605,632 bytes (> 1.5 MiB)
  const TOTAL_EXPECTED_BYTES: usize = CHUNK_LEN * (1 + EXTRA_CHUNKS as usize);
  const MAX_PAYLOAD: usize = 64 * 1024;

  let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stream-large".into(), event_name: "large".into() }).unwrap();
  let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
    status: 200,
    status_text: String::new(),
    headers: vec![("content-type".into(), "application/octet-stream".into())],
    stream_id: 7,
    initial_chunk: vec![0xAA; CHUNK_LEN],
    eof: false,
  })
  .unwrap();
  let mid_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xBB; CHUNK_LEN], eof: false }).unwrap();
  let last_chunk_bytes = encode_postcard(&HttpStreamChunkResponse { chunk: vec![0xCC; CHUNK_LEN], eof: true }).unwrap();
  let close_resp_bytes = encode_postcard(&HttpStreamRouteCloseResponse { closed: true }).unwrap();

  let reg_off = 1024usize;
  let open_off = 4096usize;
  let mid_off = open_off + open_resp_bytes.len() + 64;
  let last_off = mid_off + mid_chunk_bytes.len() + 64;
  let close_off = last_off + last_chunk_bytes.len() + 64;
  let heap_start = (close_off + close_resp_bytes.len() + 1024) & !15;
  let init_pages = (heap_start + 65536).div_ceil(65536);

  let impl_body = format!(
    r#"    (global $remaining (mut i32) (i32.const {EXTRA_CHUNKS}))

      ;; Strings at offset 512..600
      (data (i32.const 512) "server")
      (data (i32.const 520) "register_streaming_route")
      (data (i32.const {reg_off}) "{reg_hex}")
      (data (i32.const {open_off}) "{open_hex}")
      (data (i32.const {mid_off}) "{mid_hex}")
      (data (i32.const {last_off}) "{last_hex}")
      (data (i32.const {close_off}) "{close_hex}")

      (func (export "apply") (param i32 i32) (result i32)
        ;; host.call("server", "register_streaming_route", reg_payload) -> ret at 128
        (call $call
          (i32.const 512) (i32.const 6)
          (i32.const 520) (i32.const 24)
          (i32.const {reg_off}) (i32.const {reg_len})
          (i32.const 128))
        ;; return Ok(())
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )

      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )

      ;; on-call(service_ptr, service_len, method_ptr, method_len, payload_ptr, payload_len)
      ;; method == "large" (len 5) -> open_resp_bytes
      ;; method == "stream_chunk" (len 12) -> mid_chunk_bytes or last_chunk_bytes
      ;; method == "stream_close" (len 12, starts with 's', byte[7] == 'l') -> close_resp_bytes
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0)) ;; Ok discriminant
        (if (i32.eq (local.get 3) (i32.const 5))
          (then
            (global.set $remaining (i32.const {EXTRA_CHUNKS}))
            (i32.store (i32.const 260) (i32.const {open_off}))
            (i32.store (i32.const 264) (i32.const {open_len}))
            (return (i32.const 256))
          )
        )
        ;; Distinguish "stream_close" (byte[7] == 'c' = 99) vs "stream_chunk" (byte[7] == 'c' too; byte[8] == 'l' = 108 vs 'h' = 104)
        (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108))
          (then
            (i32.store (i32.const 260) (i32.const {close_off}))
            (i32.store (i32.const 264) (i32.const {close_len}))
            (return (i32.const 256))
          )
        )
        ;; stream_chunk
        (if (i32.gt_u (global.get $remaining) (i32.const 1))
          (then
            (global.set $remaining (i32.sub (global.get $remaining) (i32.const 1)))
            (i32.store (i32.const 260) (i32.const {mid_off}))
            (i32.store (i32.const 264) (i32.const {mid_len}))
          )
          (else
            (global.set $remaining (i32.const 0))
            (i32.store (i32.const 260) (i32.const {last_off}))
            (i32.store (i32.const 264) (i32.const {last_len}))
          )
        )
        (i32.const 256)
      )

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
  let wasm = crate::common::wasm_helpers::build_guest_component_wasm(crate::common::wasm_helpers::HostImports::CALL_ONLY, init_pages, heap_start, &impl_body);

  let ctx = Context::new();
  let server = crate::common::start_loopback_server(&ctx).await;
  let base_url = server.public_url();
  let registry = ServerRouteRegistry::new();
  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach http bridge");
  let _svc_guard = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).expect("provide server rpc");

  let limits = WasmResourceLimits { max_payload_bytes: MAX_PAYLOAD, ..WasmResourceLimits::default() };
  let loader = WasmPluginLoader::new(limits).expect("create loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled = loader
    .compile(cordis_package_wasm::WasmSource::Bytes { name: ("streaming-route-plugin").into(), bytes: (wasm) }, cordis_package_wasm::CompileOptions::default())
    .await
    .map(|o| o.unwrap())
    .expect("compile wasm");
  let comp = loader.into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Inject::from_names([SERVICE_SERVER]), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).expect("mount plugin");
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);

  let http = Http::register(&ctx, HttpConfig::default()).expect("register Http");
  let resp = http.get(format!("{base_url}/stream-large")).allow_loopback(true).block_private_ips(false).send().await.expect("GET /stream-large");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers.get("content-type"), Some("application/octet-stream"));
  let body = resp.bytes().await.expect("read streamed response body");
  assert_eq!(body.len(), TOTAL_EXPECTED_BYTES);
  assert!(body[..CHUNK_LEN].iter().all(|&b| b == 0xAA));
  assert!(body[CHUNK_LEN..TOTAL_EXPECTED_BYTES - CHUNK_LEN].iter().all(|&b| b == 0xBB));
  assert!(body[TOTAL_EXPECTED_BYTES - CHUNK_LEN..].iter().all(|&b| b == 0xCC));

  fiber.dispose().await.expect("dispose plugin");
  registry.detach_http_bridge();
  let _ = server.close().await;
});

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_repeated_stream_open_close_cycles_and_fiber_disposal, async {
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    let _ = sock.shutdown().await;
  })
  .await;

  let root_ctx = Context::new();
  let http = Arc::new(Http::register(&root_ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(5_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let limits = WasmResourceLimits { max_open_http_streams: 2, ..WasmResourceLimits::default() };

  let fiber_ctx = Context::new();
  let caller = plugin_caller(401, addr, &limits).with_context(fiber_ctx.clone());
  let open_req = encode_postcard(&HttpStreamOpenRequest::get(format!("http://{addr}/ok")).timeout_ms(5_000)).unwrap();

  // Repeatedly open and close streams (both via EOF read and explicit stream_close) on a single fiber.
  for i in 0..40usize {
    let opened: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&caller, "stream_open", open_req.clone()).await.expect("stream_open")).unwrap();
    if i % 2 == 0 {
      loop {
        let raw = rpc.call_with_context(&caller, "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: opened.stream_id, max_bytes: Some(1024) }).unwrap()).await.expect("stream_read");
        let r: HttpStreamReadResponse = decode_postcard(&raw).unwrap();
        if r.eof {
          break;
        }
      }
    } else {
      let closed: HttpStreamCloseResponse =
        decode_postcard(&rpc.call_with_context(&caller, "stream_close", encode_postcard(&HttpStreamCloseRequest { stream_id: opened.stream_id }).unwrap()).await.expect("stream_close")).unwrap();
      assert!(closed.closed);
    }
  }

  // Open one final active stream and dispose the fiber; active stream must be cleaned up cleanly.
  let active: HttpStreamOpenResponse = decode_postcard(&rpc.call_with_context(&caller, "stream_open", open_req).await.expect("final stream_open")).unwrap();
  fiber_ctx.fiber().dispose().await.expect("dispose fiber cleanly");

  let err = rpc
    .call_with_context(&plugin_caller(401, addr, &limits), "stream_read", encode_postcard(&HttpStreamReadRequest { stream_id: active.stream_id, max_bytes: None }).unwrap())
    .await
    .expect_err("active stream must be removed on fiber disposal");
  assert!(err.contains("not found or already closed"), "got: {err}");

  server_task.abort();
});

#[cfg(feature = "http")]
#[cfg(feature = "server")]
crate::common::mt_test!(server_bridge_unregister_detaches_disposer_and_reattach_prunes_stale_routes, async {
  let registry = ServerRouteRegistry::new();
  let rpc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 2, ..WasmResourceLimits::default() };

  let root = Context::new();
  // 1. Repeated register/unregister cycles on a single fiber restore quota and detach disposers cleanly.
  let long_f = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("child fiber");
  long_f.settle().await;
  let long_fiber = long_f.ctx();
  let caller = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits).with_context(long_fiber.clone());
  for i in 0..50usize {
    let path = format!("/ephem-{i}");
    let method = if i % 2 == 0 { "register_route" } else { "register_streaming_route" };
    let reg: RegisterRouteResponse =
      decode_postcard(&rpc.call_with_context(&caller, method, encode_postcard(&RegisterRouteRequest { method: "GET".into(), path, event_name: "ev".into() }).unwrap()).await.expect("register"))
        .unwrap();
    let unreg: UnregisterRouteResponse =
      decode_postcard(&rpc.call_with_context(&caller, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: reg.route_id }).unwrap()).await.expect("unregister")).unwrap();
    assert!(unreg.removed);
  }
  assert_eq!(registry.route_count(), 0);
  long_fiber.fiber().dispose().await.expect("dispose long_fiber");

  // 2. Registering on an already-disposed fiber fails cleanly without leaking into registry or quota.
  let dead_caller = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits).with_context(long_fiber);
  assert!(
    rpc.call_with_context(&dead_caller, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/dead".into(), event_name: "ev".into() }).unwrap()).await.is_err()
  );
  assert_eq!(registry.route_count(), 0);

  // 3. Disposing fiber A before attach_http_bridge must not abort mounting healthy fiber B's route.
  let server = Server::start(&root, ServerConfig { host: "127.0.0.1".into(), port: 0, ..ServerConfig::default() }).await.expect("start server");
  let fa = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("fiber_a");
  let fb = root.inject(cordis_core::Inject::default(), |_| Ok(cordis_core::EffectOutput::None)).expect("fiber_b");
  fa.settle().await;
  fb.settle().await;
  let fiber_a = fa.ctx();
  let fiber_b = fb.ctx();
  let caller_a = WasmRpcCallerContext::for_plugin(20, Arc::new(HashSet::new()), &limits).with_context(fiber_a.clone());
  let caller_b = WasmRpcCallerContext::for_plugin(21, Arc::new(HashSet::new()), &limits).with_context(fiber_b.clone());

  let reg_a: RegisterRouteResponse = decode_postcard(
    &rpc
      .call_with_context(&caller_a, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/stale-a".into(), event_name: "ev_a".into() }).unwrap())
      .await
      .expect("reg a"),
  )
  .unwrap();
  rpc
    .call_with_context(&caller_b, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/healthy-b".into(), event_name: "ev_b".into() }).unwrap())
    .await
    .expect("reg b");
  assert_eq!(registry.route_count(), 2);

  fiber_a.fiber().dispose().await.expect("dispose fiber_a");
  assert_eq!(registry.route_count(), 1);

  registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach_http_bridge must succeed with healthy route");
  assert_eq!(registry.route_count(), 1);
  let unreg_a: UnregisterRouteResponse =
    decode_postcard(&rpc.call_with_context(&WasmRpcCallerContext::host(), "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: reg_a.route_id }).unwrap()).await.expect("unreg a"))
      .unwrap();
  assert!(!unreg_a.removed, "stale route A must already be removed");

  fiber_b.fiber().dispose().await.expect("dispose fiber_b");
  assert_eq!(registry.route_count(), 0);
  registry.detach_http_bridge();
  let _ = server.close().await;
});

#[cfg(feature = "http")]
#[cfg(feature = "server")]
#[tokio::test]
async fn server_bridge_calls_stream_close_on_host_abort_but_not_guest_eof() {
  async fn run_mode(mode: &str) -> usize {
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/s".into(), event_name: "open".into() }).unwrap();
    let open_resp_bytes = encode_postcard(&HttpStreamRouteResponse {
      status: 200,
      status_text: String::new(),
      headers: vec![("content-type".into(), "application/octet-stream".into())],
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
    let chunk_is_err = i32::from(mode == "rpc_err");

    let reg_off = 1024usize;
    let open_off = 2048usize;
    let chunk_off = open_off + open_resp_bytes.len() + 64;
    let close_off = chunk_off + chunk_resp_bytes.len() + 64;
    let err_off = close_off + close_resp_bytes.len() + 64;
    let heap_start = (err_off + 64) & !15;
    let init_pages = (heap_start + 65536).div_ceil(65536);

    let impl_body = format!(
      r#"    (data (i32.const 512) "server")
      (data (i32.const 520) "register_streaming_route")
      (data (i32.const 560) "probe")
      (data (i32.const 570) "closed")
      (data (i32.const {reg_off}) "{reg_hex}")
      (data (i32.const {open_off}) "{open_hex}")
      (data (i32.const {chunk_off}) "{chunk_hex}")
      (data (i32.const {close_off}) "{close_hex}")
      (data (i32.const {err_off}) "boom")

      (func (export "apply") (param i32 i32) (result i32)
        (call $call (i32.const 512) (i32.const 6) (i32.const 520) (i32.const 24) (i32.const {reg_off}) (i32.const {reg_len}) (i32.const 128))
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        (if (i32.eq (local.get 3) (i32.const 4))
          (then
            (i32.store8 (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const {open_off}))
            (i32.store (i32.const 264) (i32.const {open_len}))
            (return (i32.const 256))
          )
        )
        ;; stream_close has 'l' (108) at method[8]
        (if (i32.eq (i32.load8_u (i32.add (local.get 2) (i32.const 8))) (i32.const 108))
          (then
            (call $call (i32.const 560) (i32.const 5) (i32.const 570) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 128))
            (i32.store8 (i32.const 256) (i32.const 0))
            (i32.store (i32.const 260) (i32.const {close_off}))
            (i32.store (i32.const 264) (i32.const {close_len}))
            (return (i32.const 256))
          )
        )
        ;; stream_chunk
        (if (i32.eq (i32.const {chunk_is_err}) (i32.const 1))
          (then
            (i32.store8 (i32.const 256) (i32.const 1))
            (i32.store (i32.const 260) (i32.const {err_off}))
            (i32.store (i32.const 264) (i32.const 4))
            (return (i32.const 256))
          )
        )
        (i32.store8 (i32.const 256) (i32.const 0))
        (i32.store (i32.const 260) (i32.const {chunk_off}))
        (i32.store (i32.const 264) (i32.const {chunk_len}))
        (i32.const 256)
      )
      (func (export "dispose"))"#,
      reg_off = reg_off,
      open_off = open_off,
      chunk_off = chunk_off,
      close_off = close_off,
      err_off = err_off,
      reg_hex = wat_bytes(&reg_payload),
      reg_len = reg_payload.len(),
      open_hex = wat_bytes(&open_resp_bytes),
      open_len = open_resp_bytes.len(),
      chunk_hex = wat_bytes(&chunk_resp_bytes),
      chunk_len = chunk_resp_bytes.len(),
      close_hex = wat_bytes(&close_resp_bytes),
      close_len = close_resp_bytes.len(),
      chunk_is_err = chunk_is_err,
    );

    let wasm_bytes = crate::common::wasm_helpers::build_guest_component_wasm(crate::common::wasm_helpers::HostImports::CALL_ONLY, init_pages, heap_start, &impl_body);
    let ctx = Context::new();
    let server = crate::common::start_loopback_server(&ctx).await;
    let port = server.port();

    let close_count = Arc::new(AtomicUsize::new(0));
    let closed_notify = Arc::new(Notify::new());
    let cc = Arc::clone(&close_count);
    let cn = Arc::clone(&closed_notify);
    let probe = Arc::new(WasmRpcService::new_sync("probe", move |_, _| {
      cc.fetch_add(1, Ordering::SeqCst);
      cn.notify_one();
      Ok(Vec::new())
    }));
    ctx.provide_named("probe", probe).unwrap();

    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();

    let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject([SERVICE_SERVER, "probe"]);
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("streaming-abort-test").into(), bytes: (wasm_bytes) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let component = loader
      .into_component(compiled, cordis_package_wasm::ComponentOptions { inject: cordis_core::Inject::from([SERVICE_SERVER, "probe"]), ..cordis_package_wasm::ComponentOptions::default() })
      .unwrap();
    let fiber = ctx.use_component_with(component, Arc::new(WasmPluginConfig::default()), cordis_core::FiberOptions::default()).unwrap();
    fiber.settle().await;

    let closed_wait = closed_notify.notified();
    tokio::pin!(closed_wait);
    closed_wait.as_mut().enable();

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(format!("GET /s HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;

    if mode != "guest_eof" {
      if close_count.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::timeout(Duration::from_secs(2), closed_wait).await.is_ok(), "timed out waiting for stream_close notification in mode {mode}");
      }
      let count = close_count.load(Ordering::SeqCst);
      let _ = fiber.dispose().await;
      registry.detach_http_bridge();
      let _ = server.close().await;
      count
    } else {
      assert!(String::from_utf8_lossy(&raw).contains("200"), "expected clean 200 HTTP response in guest_eof mode");
      // Deterministically drain the HTTP server and guest fiber so any spurious stream_close would have fired.
      let _ = server.close().await;
      let _ = fiber.dispose().await;
      registry.detach_http_bridge();
      close_count.load(Ordering::SeqCst)
    }
  }

  assert_eq!(run_mode("empty_exhaust").await, 1, "empty-chunk exhaustion must trigger stream_close on drop");
  assert_eq!(run_mode("rpc_err").await, 1, "RPC error during stream_chunk must trigger stream_close on drop");
  assert_eq!(run_mode("guest_eof").await, 0, "clean guest EOF must not trigger redundant stream_close");
}

#[cfg(feature = "http")]
#[cfg(feature = "server")]
crate::common::mt_test!(wasm_server_routes_preserve_multi_value_headers_for_buffered_and_streaming, async {
  async fn run_multi_header(streaming: bool) -> String {
    let reg_method = if streaming { "register_streaming_route" } else { "register_route" };
    let reg_payload = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/cookies".into(), event_name: "on_req".into() }).unwrap();
    let headers = vec![
      ("set-cookie".to_owned(), "a=1; Path=/".to_owned()),
      ("set-cookie".to_owned(), "b=2; HttpOnly".to_owned()),
      ("x-custom".to_owned(), "v1".to_owned()),
      ("x-custom".to_owned(), "v2".to_owned()),
    ];
    let resp_bytes = if streaming {
      encode_postcard(&HttpStreamRouteResponse { status: 201, status_text: "Custom Created".into(), headers, stream_id: 1, initial_chunk: b"ok".to_vec(), eof: true }).unwrap()
    } else {
      encode_postcard(&HttpResponseEnvelope { status: 201, status_text: "Custom Created".into(), headers, body: b"ok".to_vec() }).unwrap()
    };

    let wasm_bytes = crate::common::build_apply_calls_wasm(&[("server", reg_method, &reg_payload)], &resp_bytes, false);
    let ctx = Context::new();
    let server = crate::common::start_loopback_server(&ctx).await;
    let port = server.port();

    let registry = ServerRouteRegistry::new();
    registry.attach_http_bridge(WasmHttpBridge::new(server.clone())).unwrap();
    ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(registry.clone()))).unwrap();

    let loader = crate::common::allow_unsigned_wasm_loader().with_allowed_inject([SERVICE_SERVER]);
    let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "multi-header-test", wasm_bytes, &[SERVICE_SERVER]).await;

    let raw = crate::common::send_raw_http_request(port, &format!("GET /cookies HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;

    let inproc = server.inject(cordis_server::Request::new("GET", "/cookies", cordis_server::Headers::new(), None, cordis_server::BodyLimit::default())).await;
    assert_eq!(inproc.status, 201);
    assert_eq!(inproc.status_text.as_deref(), Some("Custom Created"));

    let _ = fiber.dispose().await;
    registry.detach_http_bridge();
    let _ = server.close().await;
    raw
  }

  for (label, streaming) in [("buffered", false), ("streaming", true)] {
    let raw = run_multi_header(streaming).await;
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    let status_line = head.lines().next().unwrap_or("");
    assert!(status_line.contains("201"), "{label}: expected 201 status in status line, got: {status_line:?}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("set-cookie: a=1; path=/"), "{label}: missing first set-cookie in:\n{head}");
    assert!(lower.contains("set-cookie: b=2; httponly"), "{label}: missing second set-cookie in:\n{head}");
    assert!(lower.contains("x-custom: v1") && lower.contains("x-custom: v2"), "{label}: missing multi-value x-custom in:\n{head}");
  }
});

#[allow(dead_code)]
async fn rpc_ok<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(svc: &WasmRpcService, caller: &WasmRpcCallerContext, method: &str, req: &Req) -> Resp {
  let raw = svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await.unwrap_or_else(|e| panic!("{method} failed: {e}"));
  decode_postcard(&raw).unwrap_or_else(|e| panic!("decode {method}: {e}"))
}

#[allow(dead_code)]
async fn rpc_unit<Req: serde::Serialize>(svc: &WasmRpcService, caller: &WasmRpcCallerContext, method: &str, req: &Req) {
  svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await.unwrap_or_else(|e| panic!("{method} failed: {e}"));
}

#[allow(dead_code)]
async fn rpc_err<Req: serde::Serialize>(svc: &WasmRpcService, caller: &WasmRpcCallerContext, method: &str, req: &Req) -> String {
  svc.call_with_context(caller, method, encode_postcard(req).unwrap()).await.unwrap_err()
}

#[tokio::test]
async fn kv_list_keys_and_prefix_enforce_caller_max_payload_bytes() {
  let store = KvStore::new();
  store.set("cache".into(), "alpha:1".into(), b"v1".to_vec(), None).unwrap(); // 7 bytes
  store.set("cache".into(), "alpha:2".into(), b"v2".to_vec(), None).unwrap(); // 7 bytes (alpha total = 14)
  store.set("cache".into(), "beta:1".into(), b"v3".to_vec(), None).unwrap(); // 6 bytes (all total = 20)

  // Direct KvStore::list_keys_bounded checks (exact postcard framing: outer Vec varint + per-key varint + key bytes).
  // ["alpha:1" (1+7=8), "alpha:2" (1+7=8), "beta:1" (1+6=7)] + outer Vec len (1) = 24 bytes.
  let all_keys = vec!["alpha:1".to_owned(), "alpha:2".to_owned(), "beta:1".to_owned()];
  let exact_all = encode_postcard(&KvListKeysResponse { keys: all_keys.clone() }).unwrap().len();
  assert_eq!(exact_all, 24);
  assert_eq!(store.list_keys_bounded("cache", None, exact_all).expect("exact postcard budget succeeds"), all_keys);
  let err = store.list_keys_bounded("cache", None, exact_all - 1).expect_err("budget 1 byte under postcard size must reject");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  let exact_beta = encode_postcard(&KvListKeysResponse { keys: vec!["beta:1".to_owned()] }).unwrap().len();
  assert_eq!(exact_beta, 8);
  assert_eq!(store.list_keys_bounded("cache", Some("beta:"), exact_beta).expect("prefix within exact postcard budget succeeds"), vec!["beta:1"]);
  assert!(store.list_keys_bounded("cache", Some("beta:"), exact_beta - 1).is_err());
  assert!(store.list_keys_bounded("cache", Some("none:"), 0).is_err(), "empty postcard Vec requires 1 byte");
  assert!(store.list_keys_bounded("cache", Some("none:"), 1).unwrap().is_empty());

  // RPC service enforces caller.max_payload_bytes() on both list_keys and list_keys_prefix.
  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());

  let tight_limits = WasmResourceLimits { max_payload_bytes: 13, ..WasmResourceLimits::default() };
  let tight_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &tight_limits).with_allowed_kv_stores(Arc::clone(&allowed_kv));

  // Full list_keys (20 bytes) exceeds 13-byte limit.
  let list_req = encode_postcard(&KvListKeysRequest { store: "cache".into() }).unwrap();
  let list_err = rpc.call_with_context(&tight_caller, "list_keys", list_req.clone()).await.expect_err("list_keys must fail over budget");
  assert!(list_err.contains("exceeds maximum allowed"), "got: {list_err}");

  // Prefix "alpha:" (17 bytes) exceeds 13-byte limit.
  let alpha_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "alpha:".into() }).unwrap();
  let alpha_err = rpc.call_with_context(&tight_caller, "list_keys_prefix", alpha_req).await.expect_err("list_keys_prefix must fail over budget");
  assert!(alpha_err.contains("exceeds maximum allowed"), "got: {alpha_err}");

  // Prefix "beta:" (8 bytes) fits within 13-byte limit.
  let beta_req = encode_postcard(&KvListKeysPrefixRequest { store: "cache".into(), prefix: "beta:".into() }).unwrap();
  let beta_raw = rpc.call_with_context(&tight_caller, "list_keys_prefix", beta_req).await.expect("beta prefix fits within 13-byte budget");
  let beta_resp: KvListKeysResponse = decode_postcard(&beta_raw).unwrap();
  assert_eq!(beta_resp.keys, vec!["beta:1"]);

  // Generous 64-byte limit allows full list_keys.
  let generous_limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let generous_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &generous_limits).with_allowed_kv_stores(allowed_kv);
  let all_raw = rpc.call_with_context(&generous_caller, "list_keys", list_req).await.expect("full list_keys fits within 64-byte budget");
  let all_resp: KvListKeysResponse = decode_postcard(&all_raw).unwrap();
  assert_eq!(all_resp.keys, vec!["alpha:1", "alpha:2", "beta:1"]);
}

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_clamps_zero_timeout_and_enforces_wall_clock_timeout, async {
  // 1. Stalled TCP server that accepts a connection and never sends a response.
  let (stall_addr, stall_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    std::future::pending::<()>().await;
  })
  .await;

  // 2. Fast HTTP/1.1 server that immediately responds 200 OK.
  let (ok_addr, ok_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    let _ = sock.shutdown().await;
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http client"));
  let policy = WasmHttpPolicy {
    block_private_ips: false,
    allow_loopback: true,
    max_redirects: 0,
    default_timeout_ms: 0, // must clamp to >= 1ms
    max_timeout_ms: 500,
  };
  let rpc = http_client_rpc_service_with_policy(http, policy);
  let caller = WasmRpcCallerContext::host();

  // Request with timeout_ms: Some(0) must clamp to 1ms and time out against stalled server (not hang forever).
  let req_zero = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(0) };
  let t0 = Instant::now();
  let err_zero = rpc.call_with_context(&caller, "request", encode_postcard(&req_zero).unwrap()).await.expect_err("stalled server with timeout_ms=0 must time out");
  assert!(err_zero.contains("timed out"), "expected timeout error, got: {err_zero}");
  assert!(t0.elapsed() < Duration::from_secs(2), "timeout_ms=0 should clamp to 1ms, not hang; elapsed={:?}", t0.elapsed());

  // Request with timeout_ms: Some(80) must also enforce wall-clock timeout.
  let req_80 = HttpRpcRequest { method: "GET".into(), url: format!("http://{stall_addr}/stall80"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(80) };
  let t1 = Instant::now();
  let err_80 = rpc.call_with_context(&caller, "request", encode_postcard(&req_80).unwrap()).await.expect_err("stalled server with timeout_ms=80 must time out");
  assert!(err_80.contains("timed out after 80ms"), "expected 80ms timeout error, got: {err_80}");
  assert!(t1.elapsed() < Duration::from_secs(2), "80ms timeout took too long: {:?}", t1.elapsed());

  // Fast server succeeds within timeout.
  let req_ok = HttpRpcRequest { method: "GET".into(), url: format!("http://{ok_addr}/ok"), headers: Vec::new(), body: Vec::new(), timeout_ms: Some(500) };
  let raw_ok = rpc.call_with_context(&caller, "request", encode_postcard(&req_ok).unwrap()).await.expect("fast server must succeed");
  let resp_ok: HttpRpcResponse = decode_postcard(&raw_ok).unwrap();
  assert_eq!(resp_ok.status, 200);
  assert_eq!(resp_ok.body, b"ok");

  stall_task.abort();
  ok_task.abort();
});

#[cfg(feature = "ssr")]
crate::common::mt_test!(ssr_plugin_wires_render_head_async_hook_to_ssr_bridge, async {
  let tmp = crate::common::TestProject::new("ssr-wiring");
  let dir = tmp.path();

  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "- id: ssr\n  name: \"@cordisjs/ssr\"\n").unwrap();

  let mut cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg.env.no_env = true;

  let penv = BTreeMap::new();
  let rt = crate::common::try_boot_runtime_with_env(&cfg, Some(&penv)).await.expect("boot runtime with @cordisjs/ssr");

  let render_head = rt.ctx().service_named::<cordis_ssr::RenderHead>("std:ssr").expect("@cordisjs/ssr must provide std:ssr RenderHead");
  let bridge = rt.ctx().service_named::<cordis_cli::wasm_bridges::SsrBridge>("std:ssr-bridge").expect("@cordisjs/ssr must provide std:ssr-bridge SsrBridge");
  assert_eq!(bridge.head_hook_count(), 0);

  // RenderHead should have the async SsrBridge collector hook registered (no panic, returns empty when no WASM head hooks registered).
  let page = cordis_ssr::PageInfo::new("/docs", "Docs");
  let collected = render_head.collect_async(&page).await;
  assert!(collected.is_empty());

  rt.shutdown().await;
});

#[tokio::test]
async fn kv_bridge_rejects_overflow_ttl_and_preserves_zero_ttl() {
  let store = KvStore::new();
  // Direct KvStore::set must never panic even on u64::MAX (rejects overflow cleanly).
  let direct_err = store.set("cache".into(), "direct-max".into(), b"v".to_vec(), Some(u64::MAX)).expect_err("u64::MAX ttl_ms must be rejected cleanly");
  assert!(direct_err.contains("exceeds maximum allowed"), "unexpected direct error: {direct_err}");
  assert_eq!(store.get("cache", "direct-max"), None);

  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(allowed_kv);

  // u64::MAX ttl_ms must be rejected cleanly.
  let max_req = encode_postcard(&KvSetWithTtlRequest { store: "cache".into(), key: "k-max".into(), value: b"v".to_vec(), ttl_ms: u64::MAX }).unwrap();
  let err = rpc.call_with_context(&caller, "set_with_ttl", max_req).await.expect_err("u64::MAX ttl_ms must be rejected");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");

  // ttl_ms == 0 must be accepted and expire immediately.
  let zero_req = encode_postcard(&KvSetWithTtlRequest { store: "cache".into(), key: "k-zero".into(), value: b"v".to_vec(), ttl_ms: 0 }).unwrap();
  rpc.call_with_context(&caller, "set_with_ttl", zero_req).await.expect("ttl_ms == 0 must succeed");
  let get_req = encode_postcard(&KvGetRequest { store: "cache".into(), key: "k-zero".into() }).unwrap();
  let raw = rpc.call_with_context(&caller, "get", get_req).await.expect("get after zero ttl");
  let resp: KvGetResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.value, None);
}

#[cfg(feature = "ssr")]
#[test]
fn ssr_bridge_render_head_elements_sanitizes_style_and_link_href() {
  let style_html = SsrBridge::render_head_elements(&[
    SsrHeadElement::Style("body{color:red}</STYLE><meta data-canary=\"escaped\">".to_owned()),
    SsrHeadElement::Style("p{}</Style><script>alert(1)</script>".to_owned()),
  ]);
  assert!(!style_html.contains("</STYLE><meta"), "uppercase </STYLE> must be escaped: {style_html}");
  assert!(!style_html.contains("</Style><script"), "mixed-case </Style> must be escaped: {style_html}");
  assert!(style_html.contains("<\\/STYLE>"), "expected escaped closing style tag: {style_html}");
  assert!(style_html.contains("<\\/Style>"), "expected escaped mixed-case closing style tag: {style_html}");

  // Hardened cordis-ssr drops non-allowlisted `rel="stylesheet"` links completely.
  let dropped_stylesheet = SsrBridge::render_head_elements(&[SsrHeadElement::Link { rel: "stylesheet".to_owned(), href: "/assets/app.css".to_owned() }]);
  assert!(dropped_stylesheet.is_empty(), "non-allowlisted rel=stylesheet must be dropped: {dropped_stylesheet}");

  let unsafe_links = SsrBridge::render_head_elements(&[
    SsrHeadElement::Link { rel: "canonical".to_owned(), href: "javascript:void(0)".to_owned() },
    SsrHeadElement::Link { rel: "canonical".to_owned(), href: "  \tJaVaScRiPt:alert(1)".to_owned() },
    SsrHeadElement::Link { rel: "icon".to_owned(), href: "data:text/css,body{}".to_owned() },
    SsrHeadElement::Link { rel: "alternate".to_owned(), href: "//evil.example/a.css".to_owned() },
  ]);
  assert!(!unsafe_links.contains("javascript:"), "javascript: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("JaVaScRiPt:"), "mixed-case javascript: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("data:text/css"), "data: href must be blocked: {unsafe_links}");
  assert!(!unsafe_links.contains("//evil.example"), "protocol-relative href must be blocked: {unsafe_links}");
  assert_eq!(unsafe_links.matches("href=\"about:blank\"").count(), 4, "all unsafe links should normalize to about:blank: {unsafe_links}");

  // Hardened cordis-ssr drops invalid/quote-containing Meta names completely.
  let dropped_meta = SsrBridge::render_head_elements(&[SsrHeadElement::Meta { name: "desc\"x".to_owned(), content: "a & b <c>".to_owned() }]);
  assert!(dropped_meta.is_empty(), "invalid/quote-containing meta name must be dropped: {dropped_meta}");

  let safe_html = SsrBridge::render_head_elements(&[
    SsrHeadElement::Meta { name: "description".to_owned(), content: "a & b <c>".to_owned() },
    SsrHeadElement::Link { rel: "icon".to_owned(), href: "/assets/icon.png".to_owned() },
    SsrHeadElement::Link { rel: "canonical".to_owned(), href: "https://example.com/docs".to_owned() },
    SsrHeadElement::Link { rel: "alternate".to_owned(), href: "http://example.com/feed".to_owned() },
  ]);
  assert!(safe_html.contains("<meta name=\"description\" content=\"a &amp; b &lt;c&gt;\">"), "unexpected meta: {safe_html}");
  assert!(safe_html.contains("href=\"/assets/icon.png\""), "relative URL must be preserved: {safe_html}");
  assert!(safe_html.contains("href=\"https://example.com/docs\""), "https URL must be preserved: {safe_html}");
  assert!(safe_html.contains("href=\"http://example.com/feed\""), "http URL must be preserved: {safe_html}");
}

#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_enforces_named_owner_isolation_quotas_and_delay_bounds() {
  let ctx = Context::new();
  let tick_notify = Arc::new(Notify::new());
  let tick_notify_c = Arc::clone(&tick_notify);
  let _tick_sub = ctx
    .on::<WasmEvent, _>(
      move |_| {
        tick_notify_c.notify_one();
        Ok(())
      },
      EventOptions::default(),
    )
    .expect("subscribe WasmEvent");
  let svc = timer_rpc_service(ctx.clone());
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 1, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };

  let plugin_a = WasmRpcCallerContext::for_plugin(1, Arc::clone(&allowed), &limits);
  let plugin_b = WasmRpcCallerContext::for_plugin(2, Arc::clone(&allowed), &limits);
  let host = WasmRpcCallerContext::host();

  // Delay bounds: u64::MAX rejected on schedule and schedule_named (Timeout & Interval), min_timer_interval_ms preserved.
  let named_req = |name: &str, kind: NamedTimerKind, policy: ConflictPolicy| ScheduleNamedTimerRequest { name: name.into(), kind, policy, event_name: "app/tick".into(), payload: vec![] };
  assert!(
    svc.call_with_context(&plugin_a, "schedule", encode_postcard(&ScheduleTimerRequest { delay_ms: u64::MAX, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap()).await.is_err()
  );
  for req in [
    named_req("bad-to", NamedTimerKind::Timeout { delay_ms: u64::MAX }, ConflictPolicy::Reject),
    named_req("bad-iv", NamedTimerKind::Interval { delay_ms: u64::MAX }, ConflictPolicy::Reject),
    named_req("__anon_cron_99", NamedTimerKind::Interval { delay_ms: 1_000 }, ConflictPolicy::Replace),
  ] {
    assert!(svc.call_with_context(&plugin_a, "schedule_named", encode_postcard(&req).unwrap()).await.is_err());
  }

  // Host anonymous cron should NOT appear in list_named for either plugin or host.
  let cron_resp: ScheduleTimerResponse =
    rpc_ok(&svc, &host, "schedule_cron", &ScheduleCronRequest { expression: "0 * * * * *".into(), utc_offset_secs: 0, event_name: "app/tick".into(), payload: vec![] }).await;
  assert!(cron_resp.timer_id > 0);

  // Plugin A schedules its named timer (hits quota = 1), cannot add a 2nd, CAN replace its own.
  let resp_a: ScheduleTimerResponse = rpc_ok(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  assert!(resp_a.timer_id > 0);
  let _ = rpc_err(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job-2", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  let resp_a_rep: ScheduleTimerResponse = rpc_ok(&svc, &plugin_a, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 6_000 }, ConflictPolicy::Replace)).await;
  assert_ne!(resp_a_rep.timer_id, resp_a.timer_id);

  // Plugin B cannot see, get, pause, resume, replace, or cancel Plugin A's timer.
  let list_b: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&plugin_b, "list_named", vec![]).await.unwrap()).unwrap();
  assert!(list_b.timers.is_empty(), "plugin B must not see plugin A's timer: {:?}", list_b.timers);

  let lookup_a = NamedTimerRequest { name: "plugin-a-job".into() };
  assert!(rpc_ok::<_, GetNamedTimerResponse>(&svc, &plugin_b, "get_named", &lookup_a).await.info.is_none());
  assert!(!rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_b, "pause_named", &lookup_a).await.paused);
  assert!(!rpc_ok::<_, ResumeNamedTimerResponse>(&svc, &plugin_b, "resume_named", &lookup_a).await.resumed);
  let _ = rpc_err(&svc, &plugin_b, "schedule_named", &named_req("plugin-a-job", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Replace)).await;
  assert!(!rpc_ok::<_, CancelTimerResponse>(&svc, &plugin_b, "cancel_named", &lookup_a).await.cancelled);

  // Host sees plugin-a-job (and NOT __anon_cron_*).
  let list_host: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&host, "list_named", vec![]).await.unwrap()).unwrap();
  assert_eq!(list_host.timers.len(), 1);
  assert_eq!(list_host.timers[0].name, "plugin-a-job");

  // Plugin A pauses, resumes, and cancels its own timer, recovering quota.
  assert!(rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &lookup_a).await.paused);
  assert!(rpc_ok::<_, ResumeNamedTimerResponse>(&svc, &plugin_a, "resume_named", &lookup_a).await.resumed);
  assert!(rpc_ok::<_, CancelTimerResponse>(&svc, &plugin_a, "cancel_named", &lookup_a).await.cancelled);

  // One-shot NamedTimerKind::Timeout at min_timer_interval_ms fires and releases quota.
  let tick_fired = tick_notify.notified();
  tokio::pin!(tick_fired);
  tick_fired.as_mut().enable();
  rpc_unit(&svc, &plugin_a, "schedule_named", &named_req("oneshot", NamedTimerKind::Timeout { delay_ms: 10 }, ConflictPolicy::Reject)).await;
  tokio::time::advance(Duration::from_millis(10)).await;
  tokio::time::timeout(Duration::from_secs(2), tick_fired).await.expect("oneshot timer must emit WasmEvent");
  let drained = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let list: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&plugin_a, "list_named", vec![]).await.unwrap()).unwrap();
      if list.timers.is_empty() {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(drained, "oneshot timer must fire and release quota within timeout");

  // Quota recovered after oneshot fired: scheduling a new timer succeeds.
  rpc_unit(&svc, &plugin_a, "schedule_named", &named_req("after-oneshot", NamedTimerKind::Interval { delay_ms: 5_000 }, ConflictPolicy::Reject)).await;
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn fs_bridge_confines_symlinks_caches_sub_scopes_and_supports_lazy_root_and_mem_mount() {
  let tmp = crate::common::TestProject::new("fs-bridge-hardening");
  let base = tmp.path();
  let ws_dir = base.join("ws");
  let sandbox_dir = ws_dir.join("sandbox");
  let outside_dir = base.join("outside");
  std::fs::create_dir_all(&sandbox_dir).unwrap();
  std::fs::create_dir_all(&outside_dir).unwrap();
  std::fs::write(sandbox_dir.join("inside.txt"), b"INSIDE_CANARY").unwrap();

  let ws_url = Url::from_directory_path(&ws_dir).unwrap();
  let fs = Fs::with_base_url(ws_url.clone()).unwrap();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();

  let base_scope = WasmFsScope::new(fs, ws_url).unwrap();
  let rpc = fs_rpc_service(base_scope.clone());

  let limits = WasmResourceLimits::default();
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_fs_root(Some("sandbox".into()));

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside_dir, sandbox_dir.join("escape_link")).unwrap();
    std::os::unix::fs::symlink(outside_dir.join("leaf_target.txt"), sandbox_dir.join("leaf_link")).unwrap();

    // 1. write_file through symlinked dir must be denied.
    let wf = encode_postcard(&FsWriteFileRequest { path: "escape_link/canary.txt".into(), data: b"ESCAPED".to_vec() }).unwrap();
    crate::common::assert_err_contains(rpc.call_with_context(&plugin, "write_file", wf).await, "escap");
    assert!(!outside_dir.join("canary.txt").exists());

    // 2. write_file targeting dangling symlink leaf pointing outside must be denied.
    let wf_leaf = encode_postcard(&FsWriteFileRequest { path: "leaf_link".into(), data: b"ESCAPED".to_vec() }).unwrap();
    crate::common::assert_err_contains(rpc.call_with_context(&plugin, "write_file", wf_leaf).await, "symlink");
    assert!(!outside_dir.join("leaf_target.txt").exists());

    // 3. mkdir (recursive) through symlinked dir must be denied.
    let mk = encode_postcard(&FsMkdirRequest { path: "escape_link/a/b/canary_dir".into(), recursive: true }).unwrap();
    crate::common::assert_err_contains(rpc.call_with_context(&plugin, "mkdir", mk).await, "escap");
    assert!(!outside_dir.join("a").exists());

    // 4. rename destination through symlinked dir must be denied.
    let rn = encode_postcard(&FsRenameRequest { from: "inside.txt".into(), to: "escape_link/renamed.txt".into() }).unwrap();
    crate::common::assert_err_contains(rpc.call_with_context(&plugin, "rename", rn).await, "escap");
    assert!(!outside_dir.join("renamed.txt").exists());
    assert!(sandbox_dir.join("inside.txt").exists());
  }

  // 5. Normal nested mkdir, write_file, stat, read_file, rename inside sandbox succeed and hit cached sub-scope.
  rpc.call_with_context(&plugin, "mkdir", encode_postcard(&FsMkdirRequest { path: "nested/dir".into(), recursive: true }).unwrap()).await.expect("nested mkdir");
  rpc.call_with_context(&plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "nested/dir/hello.txt".into(), data: b"hello".to_vec() }).unwrap()).await.expect("nested write_file");
  rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: "nested/dir/hello.txt".into(), to: "nested/dir/world.txt".into() }).unwrap()).await.expect("nested rename");
  let read_raw = rpc.call_with_context(&plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "nested/dir/world.txt".into() }).unwrap()).await.expect("read renamed file");
  let read_resp: FsReadFileResponse = decode_postcard(&read_raw).unwrap();
  assert_eq!(read_resp.data, b"hello");

  // Repeated stat calls reuse cached sub-scope cleanly on current_thread runtime.
  for _ in 0..5 {
    rpc.call_with_context(&plugin, "stat", encode_postcard(&FsStatRequest { path: "nested/dir/world.txt".into() }).unwrap()).await.expect("cached stat");
  }

  // Direct sub_scope_async also pre-populates canonical root and resolves canonically.
  let sub = base_scope.sub_scope_async("sandbox").await.expect("sub_scope_async");
  assert!(sub.canonical_root_url().await.is_ok());

  // 6. Lazy fs_root creation when fs_root does not yet exist on disk.
  let lazy_plugin = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_fs_root(Some("lazy_root".into()));
  assert!(!ws_dir.join("lazy_root").exists());
  rpc.call_with_context(&lazy_plugin, "mkdir", encode_postcard(&FsMkdirRequest { path: "sub".into(), recursive: true }).unwrap()).await.expect("lazy mkdir creates fs_root");
  rpc.call_with_context(&lazy_plugin, "write_file", encode_postcard(&FsWriteFileRequest { path: "sub/data.txt".into(), data: b"lazy-ok".to_vec() }).unwrap()).await.expect("lazy write");
  let lazy_raw = rpc.call_with_context(&lazy_plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "sub/data.txt".into() }).unwrap()).await.expect("lazy read");
  let lazy_resp: FsReadFileResponse = decode_postcard(&lazy_raw).unwrap();
  assert_eq!(lazy_resp.data, b"lazy-ok");

  // 7. Non-file: (mem:) mount continues to work cleanly.
  let mem_url = Url::parse("mem:///workspace/").unwrap();
  let mem_fs = Fs::with_base_url(mem_url.clone()).unwrap();
  let _mem_mount = mem_fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  let mem_scope = WasmFsScope::new(mem_fs, mem_url).unwrap();
  let mem_rpc = fs_rpc_service(mem_scope);
  let mem_caller = WasmRpcCallerContext::for_plugin(3, Arc::new(HashSet::new()), &limits).with_fs_root(Some("mem_sub".into()));
  mem_rpc.call_with_context(&mem_caller, "mkdir", encode_postcard(&FsMkdirRequest { path: "dir".into(), recursive: true }).unwrap()).await.expect("mem mkdir");
  mem_rpc.call_with_context(&mem_caller, "write_file", encode_postcard(&FsWriteFileRequest { path: "dir/f.txt".into(), data: b"mem-ok".to_vec() }).unwrap()).await.expect("mem write");
  let mem_raw = mem_rpc.call_with_context(&mem_caller, "read_file", encode_postcard(&FsReadFileRequest { path: "dir/f.txt".into() }).unwrap()).await.expect("mem read");
  let mem_resp: FsReadFileResponse = decode_postcard(&mem_raw).unwrap();
  assert_eq!(mem_resp.data, b"mem-ok");
}

#[cfg(all(feature = "hmr", feature = "template"))]
crate::common::mt_test!(hmr_watch_dir_attaches_template_watcher_publishes_reload_and_disposes, async {
  let tmp = crate::common::TestProject::new("hmr-tpl");
  let dir = tmp.path();
  let tpl_path = dir.join("page.cordis");
  std::fs::write(&tpl_path, "<h1>v1</h1>").unwrap();

  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::new());
  tpl_svc.register_template(&tpl_path, "<h1>v1</h1>").expect("register template");
  assert!(tpl_svc.get_by_path(&tpl_path).is_some());
  ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).expect("loader");
  let hmr = WasmHmr::new(ctx.clone(), loader, HmrConfig { debounce: Duration::from_millis(20), ..Default::default() });
  let mut rx = hmr.subscribe();

  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let dir_url = Url::from_directory_path(dir).unwrap();
  let watcher = hmr.watch_dir(&fs, dir_url).expect("watch_dir");
  crate::common::wait_watcher_ready(&watcher).await;
  std::fs::write(&tpl_path, "<h1>v2</h1>").unwrap();

  let got_reload = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      match rx.recv().await {
        Ok(env) => {
          if let ReloadEvent::FullReload { reason } = env.event
            && reason.contains("template invalidated")
          {
            return true;
          }
        }
        Err(_) => return false,
      }
    }
  })
  .await
  .unwrap_or(false);
  assert!(got_reload, "modifying a cached .cordis template must publish FullReload HMR event");
  assert!(tpl_svc.get_by_path(&tpl_path).is_some(), "incremental template HMR must keep modified template compiled in cache");
  assert_eq!(tpl_svc.render(&tpl_path, &std::collections::HashMap::new()).expect("render v2").html, "<h1>v2</h1>");

  // Disposing WasmHmr must dispose the attached TemplateWatcher too.
  hmr.dispose();
  tpl_svc.register_template(&tpl_path, "<h1>v3</h1>").expect("re-register template");
  std::fs::write(&tpl_path, "<h1>v4</h1>").unwrap();
  assert!(rx.try_recv().is_err(), "disposed WasmHmr must not publish reload events");
  assert!(tpl_svc.get_by_path(&tpl_path).is_some(), "disposed TemplateWatcher must no longer invalidate cache");
  assert_eq!(tpl_svc.render(&tpl_path, &std::collections::HashMap::new()).expect("render v3").html, "<h1>v3</h1>");
});

#[cfg(feature = "template")]
#[test]
fn parse_template_config_value_applies_max_artifacts() {
  let cfg = parse_template_config_value(&ConfigValue::object(vec![("max_artifacts".into(), cfg_val!(42)), ("maxFuel".into(), cfg_val!(999))])).expect("parse template config");
  assert_eq!(cfg.max_artifacts, 42);
  assert_eq!(cfg.limits.max_fuel, 999);

  let camel = parse_template_config_value(&ConfigValue::object(vec![("maxArtifacts".into(), cfg_val!(7))])).expect("parse camelCase maxArtifacts");
  assert_eq!(camel.max_artifacts, 7);

  let bp = parse_template_config_value(&crate::common::cfg_val!({ "max_concurrent_renders": 12, "render_permit_timeout_ms": 0 })).expect("parse backpressure config");
  assert_eq!(bp.max_concurrent_renders, 12);
  assert_eq!(bp.render_permit_timeout, std::time::Duration::ZERO);

  let bp_camel = parse_template_config_value(&crate::common::cfg_val!({ "maxConcurrentRenders": 4, "renderPermitTimeoutMs": 750 })).expect("parse camelCase backpressure config");
  assert_eq!(bp_camel.max_concurrent_renders, 4);
  assert_eq!(bp_camel.render_permit_timeout, std::time::Duration::from_millis(750));

  let zero_err = parse_template_config_value(&crate::common::cfg_val!({ "max_concurrent_renders": 0 })).err().expect("max_concurrent_renders: 0 must be rejected");
  assert!(zero_err.contains("max_concurrent_renders"), "error must mention max_concurrent_renders: {zero_err}");

  assert!(parse_template_config_value(&crate::common::cfg_val!({ "render_permit_timeout_ms": -1 })).is_err(), "negative render_permit_timeout_ms must be rejected");
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_quota_priority_disposal_dead_handle_fallback_and_missing_template_service() {
  #[cfg(feature = "template")]
  use cordis_package_sdk::services::ssr::RenderTemplateRequest;

  let (bridge, rpc) = crate::common::ssr_rpc_pair();

  // 1. Missing TemplateService returns explicit error instead of allocating a new one.
  #[cfg(feature = "template")]
  {
    let empty_ctx = Context::new();
    let caller_no_tpl = WasmRpcCallerContext::host().with_context(empty_ctx);
    let tpl_req = encode_postcard(&RenderTemplateRequest { template_id: "missing.cordis".into(), props: vec![] }).unwrap();
    let err = rpc.call_with_context(&caller_no_tpl, "render_template", tpl_req).await.expect_err("must fail when TemplateService is not registered");
    assert!(err.contains("not registered"), "expected explicit missing-service error, got: {err}");
  }

  // 2. Per-plugin quota enforced on register_slot_provider.
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, ..WasmResourceLimits::default() };
  let plugin_a = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits);
  let slot1 = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("first".into()), priority: 20 }).unwrap();
  rpc.call_with_context(&plugin_a, "register_slot_provider", slot1).await.expect("first slot provider within quota");
  let slot2 = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("second".into()), priority: 10 }).unwrap();
  let quota_err = rpc.call_with_context(&plugin_a, "register_slot_provider", slot2).await.expect_err("second slot provider must exceed quota");
  assert!(quota_err.contains("slot provider limit exceeded"), "got: {quota_err}");

  // 3. Priority ordering (lower priority wins) + skipping dead Event handle slot.
  let plugin_b = WasmRpcCallerContext::for_plugin(11, Arc::new(HashSet::new()), &limits).with_plugin_handle(WasmPluginHandleSlot::new());
  let dead_event_slot = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Event("dead_ev".into()), priority: -10 }).unwrap();
  rpc.call_with_context(&plugin_b, "register_slot_provider", dead_event_slot).await.expect("register dead event slot");

  let plugin_c = WasmRpcCallerContext::for_plugin(12, Arc::new(HashSet::new()), &limits);
  let high_prio_text = encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("<b>winner</b>".into()), priority: 5 }).unwrap();
  rpc.call_with_context(&plugin_c, "register_slot_provider", high_prio_text).await.expect("register higher priority text slot");

  // Dead event provider (priority -10) is skipped, priority 5 wins over priority 20, and output is escaped.
  let rendered = bridge.render_slot("sidebar", &[]).await.expect("slot must render");
  assert_eq!(rendered, "&lt;b&gt;winner&lt;/b&gt;");

  // 4. render_fragment returns typed HtmlNode tree for matched slot and raw unescaped path on fallback.
  let matched_req = encode_postcard(&RenderFragmentRequest { path: "/docs".into(), fragment: "sidebar".into(), props: vec![] }).unwrap();
  let matched_raw = rpc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", matched_req).await.expect("render_fragment matched");
  let matched_resp: RenderFragmentResponse = decode_postcard(&matched_raw).unwrap();
  assert_eq!(matched_resp.body, SsrFragmentBody::Nodes(vec![cordis_package_sdk::services::ssr::HtmlNode::Text("<b>winner</b>".into())]));

  let frag_req = encode_postcard(&RenderFragmentRequest { path: "/docs?a=1&b=<tag>".into(), fragment: "unknown-slot".into(), props: vec![] }).unwrap();
  let frag_raw = rpc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", frag_req).await.expect("render_fragment");
  let frag_resp: RenderFragmentResponse = decode_postcard(&frag_raw).unwrap();
  assert_eq!(frag_resp.body, SsrFragmentBody::Text("/docs?a=1&b=<tag>".into()));

  // 5. Fiber disposal cleanup removes head hooks and slot providers automatically on plugin unload.
  let child_ctx = Context::new();
  let plugin_d = WasmRpcCallerContext::for_plugin(13, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_context(child_ctx.clone());
  let before_hooks = bridge.head_hook_count();
  let before_slots = bridge.slot_provider_count();
  rpc.call_with_context(&plugin_d, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "head:meta".into(), priority: 1 }).unwrap()).await.expect("register head hook");
  rpc
    .call_with_context(
      &plugin_d,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("bye".into()), priority: 1 }).unwrap(),
    )
    .await
    .expect("register footer slot");
  assert_eq!(bridge.head_hook_count(), before_hooks + 1);
  assert_eq!(bridge.slot_provider_count(), before_slots + 1);

  child_ctx.fiber().dispose().await.expect("dispose plugin fiber");
  assert_eq!(bridge.head_hook_count(), before_hooks, "head hook must be cleaned up on fiber dispose");
  assert_eq!(bridge.slot_provider_count(), before_slots, "slot provider must be cleaned up on fiber dispose");
}

#[tokio::test]
async fn fs_bridge_bounded_read_rejects_oversized_file_and_guards_root_rename() {
  let mem_url = Url::parse("mem:///").unwrap();
  let fs = Fs::with_base_url(mem_url.clone()).unwrap();
  let _mount = fs.mount("mem:", Arc::new(MemoryFs::new()) as Arc<dyn FsProvider>).unwrap();
  let scope = WasmFsScope::new(fs, mem_url).unwrap();
  let rpc = fs_rpc_service(scope);

  let host = WasmRpcCallerContext::host();
  rpc.call_with_context(&host, "mkdir", encode_postcard(&cordis_package_sdk::fs::MkdirRequest { path: "sub".into(), recursive: true }).unwrap()).await.expect("host mkdir");
  rpc.call_with_context(&host, "write_file", encode_postcard(&FsWriteFileRequest { path: "sub/big.bin".into(), data: vec![b'x'; 256] }).unwrap()).await.expect("host write");

  let tight_limits = WasmResourceLimits { max_payload_bytes: 64, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &tight_limits).with_fs_root(Some("sub".into()));
  let err = rpc.call_with_context(&plugin, "read_file", encode_postcard(&FsReadFileRequest { path: "big.bin".into() }).unwrap()).await.expect_err("oversized read must fail");
  assert!(err.contains("exceeds maximum allowed payload size"), "got: {err}");

  let rename_root_err =
    rpc.call_with_context(&plugin, "rename", encode_postcard(&FsRenameRequest { from: ".".into(), to: "moved".into() }).unwrap()).await.expect_err("renaming sandbox root must fail");
  assert!(rename_root_err.contains("cannot rename sandbox root"), "got: {rename_root_err}");
}

#[cfg(feature = "timer")]
#[tokio::test]
async fn timer_bridge_cleans_up_timers_on_plugin_fiber_unload() {
  let root = Context::new();
  let svc = timer_rpc_service(root.clone());
  let child = Context::new();
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 2, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(7, allowed, &limits).with_context(child.clone());

  let anon = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  svc.call_with_context(&plugin, "schedule", anon).await.expect("schedule anon");
  let named = encode_postcard(&ScheduleNamedTimerRequest {
    name: "unload-job".into(),
    kind: NamedTimerKind::Interval { delay_ms: 60_000 },
    policy: ConflictPolicy::Reject,
    event_name: "app/tick".into(),
    payload: vec![],
  })
  .unwrap();
  svc.call_with_context(&plugin, "schedule_named", named).await.expect("schedule named");

  // At quota = 2, another timer fails.
  let over = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  assert!(svc.call_with_context(&plugin, "schedule", over).await.is_err());

  // Disposing plugin fiber cleans up both timers and restores quota.
  child.fiber().dispose().await.expect("dispose child fiber");
  let list_raw = svc.call_with_context(&WasmRpcCallerContext::host(), "list_named", vec![]).await.unwrap();
  let list: ListNamedTimersResponse = decode_postcard(&list_raw).unwrap();
  assert!(list.timers.is_empty(), "named timer must be cleaned up on fiber unload: {:?}", list.timers);

  let plugin_fresh = WasmRpcCallerContext::for_plugin(7, Arc::new(["app/tick".to_string()].into_iter().collect()), &limits);
  let after = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).unwrap();
  svc.call_with_context(&plugin_fresh, "schedule", after).await.expect("quota must be restored after unload");

  root.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn kv_increment_atomic_signed_updates_ttl_overflow_and_capabilities() {
  let store = KvStore::new();
  let rpc = kv_rpc_service(store);
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["counters".to_string()].into_iter().collect());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(allowed_kv);

  // 1. Disallowed store is rejected.
  let denied = encode_postcard(&KvIncrementRequest { store: "secret".into(), key: "hits".into(), delta: 1, ttl_ms: None }).unwrap();
  crate::common::assert_err_contains(rpc.call_with_context(&caller, "increment", denied).await, "not");

  // 2. Missing key starts at 0 and supports positive & negative signed deltas.
  let inc1: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: 5, ttl_ms: None }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(inc1.value, 5);
  let inc2: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: -8, ttl_ms: None }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(inc2.value, -3);

  // 3. Overflow rejected cleanly without corrupting stored value.
  let ovf = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "hits".into(), delta: i64::MIN, ttl_ms: None }).unwrap();
  crate::common::assert_err_contains(rpc.call_with_context(&caller, "increment", ovf).await, "overflow");

  // 4. Non-integer existing value rejected cleanly.
  rpc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "counters".into(), key: "bad".into(), value: b"not-a-number".to_vec() }).unwrap()).await.unwrap();
  let bad_inc = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "bad".into(), delta: 1, ttl_ms: None }).unwrap();
  crate::common::assert_err_contains(rpc.call_with_context(&caller, "increment", bad_inc).await, "integer");

  // 5. Optional TTL: u64::MAX rejected; 0 expires immediately.
  let bad_ttl = encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "ttl-k".into(), delta: 1, ttl_ms: Some(u64::MAX) }).unwrap();
  crate::common::assert_err_contains(rpc.call_with_context(&caller, "increment", bad_ttl).await, "ttl");
  let zero_ttl: KvIncrementResponse = decode_postcard(
    &rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "counters".into(), key: "ttl-k".into(), delta: 1, ttl_ms: Some(0) }).unwrap()).await.unwrap(),
  )
  .unwrap();
  assert_eq!(zero_ttl.value, 1);
  let get_after: KvGetResponse =
    decode_postcard(&rpc.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "counters".into(), key: "ttl-k".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(get_after.value, None);
}

crate::common::mt_test!(cordis_env_fails_closed_when_env_allow_is_empty_and_isolates_process_env, async {
  let tmp = crate::common::TestProject::new("env-live");
  let dir = tmp.path();
  std::fs::write(dir.join(".env"), "DOTENV_ONLY_KEY=from-dotenv\nSECRET_KEY=hidden\n").unwrap();
  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();

  // Direct env_rpc_service_with_keys with empty host allowlist must fail closed.
  let direct_env = env_rpc_service_with_keys(HashSet::new(), |_| Some("leaked".into()));
  let manifest_allowed: Arc<HashSet<String>> = Arc::new(["DOTENV_ONLY_KEY".to_string(), "PATH".to_string()].into_iter().collect());
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_env(Arc::clone(&manifest_allowed));
  let direct_err = direct_env.call_with_context(&plugin, "get", encode_postcard(&EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).unwrap()).await.expect_err("empty allowlist must deny get");
  assert!(direct_err.contains("not in host allowlist"), "unexpected error: {direct_err}");
  let direct_list: EnvListResponse = decode_postcard(&direct_env.call_with_context(&plugin, "list_keys", vec![]).await.expect("list_keys")).unwrap();
  assert!(direct_list.keys.is_empty(), "empty host allowlist must return empty list_keys");

  // Case 1: Empty --env-allow fails closed in NativeRuntime even when manifest allows keys.
  let cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  let penv = BTreeMap::new();
  let rt = crate::common::try_boot_runtime_with_env(&cfg, Some(&penv)).await.expect("boot runtime");
  let env_svc = rt.ctx().service_named::<WasmRpcService>(SERVICE_ENV).expect("cordis:env service");

  let get_err = env_svc.call_with_context(&plugin, "get", encode_postcard(&EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).unwrap()).await.expect_err("empty env_allow must deny get");
  assert!(get_err.contains("not in host allowlist"), "unexpected error: {get_err}");

  let list_raw = env_svc.call_with_context(&plugin, "list_keys", vec![]).await.expect("list_keys with empty env_allow");
  let list_resp: EnvListResponse = decode_postcard(&list_raw).unwrap();
  assert!(list_resp.keys.is_empty(), "empty env_allow must list no keys, got: {:?}", list_resp.keys);

  rt.shutdown().await;

  // Case 2: Non-empty --env-allow intersects with manifest-allowed keys and reads through live_env
  // without leaking raw host process env variables like PATH.
  let mut cfg2 = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg2.env_allow = vec!["DOTENV_ONLY_KEY".into(), "EXTRA_HOST_KEY".into(), "PATH".into()];
  let rt2 = crate::common::try_boot_runtime_with_env(&cfg2, Some(&penv)).await.expect("boot runtime 2");
  let env_svc2 = rt2.ctx().service_named::<WasmRpcService>(SERVICE_ENV).expect("cordis:env service 2");
  let manifest_allowed2: Arc<HashSet<String>> = Arc::new(["DOTENV_ONLY_KEY".to_string(), "SECRET_KEY".to_string(), "PATH".to_string()].into_iter().collect());
  let plugin2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_env(manifest_allowed2);

  let get_dotenv: EnvGetResponse =
    decode_postcard(&env_svc2.call_with_context(&plugin2, "get", encode_postcard(&EnvGetRequest { key: "DOTENV_ONLY_KEY".into() }).unwrap()).await.expect("get dotenv key")).unwrap();
  assert_eq!(get_dotenv.value.as_deref(), Some("from-dotenv"));

  let get_path: EnvGetResponse =
    decode_postcard(&env_svc2.call_with_context(&plugin2, "get", encode_postcard(&EnvGetRequest { key: "PATH".into() }).unwrap()).await.expect("get isolated PATH")).unwrap();
  assert_eq!(get_path.value, None, "raw host process PATH must not leak through isolated initial_env");

  let list_raw2 = env_svc2.call_with_context(&plugin2, "list_keys", vec![]).await.expect("list_keys with env_allow");
  let list_resp2: EnvListResponse = decode_postcard(&list_raw2).unwrap();
  assert_eq!(list_resp2.keys, vec!["DOTENV_ONLY_KEY", "PATH"]);

  rt2.shutdown().await;
});

crate::common::mt_test!(cordis_variables_enforces_host_env_allowlist_preserves_explicit_values_and_filters_hot_reload, async {
  let tmp = crate::common::TestProject::new("variables-env-allow");
  let dir = tmp.path();
  let env_path = dir.join(".env");
  std::fs::write(&env_path, "ALLOWED_DOTENV=initial-dotenv\nSECRET_DOTENV=hidden-dotenv\n").unwrap();
  let cfg_path = dir.join("cordis.yml");
  std::fs::write(&cfg_path, "- id: env-svc\n  name: \"@cordisjs/env\"\n").unwrap();

  let mut penv = BTreeMap::new();
  penv.insert("CANARY_SECRET_VAR".into(), "process-secret".into());
  penv.insert("ALLOWED_PROCESS".into(), "from-process".into());

  let allowed_vars: Arc<HashSet<String>> =
    Arc::new(["ALLOWED_DOTENV", "ALLOWED_PROCESS", "CANARY_SECRET_VAR", "SECRET_DOTENV", "HOT_SECRET", "EXPLICIT_ONLY", "EXPLICIT_OVERRIDE"].into_iter().map(ToOwned::to_owned).collect());
  let plugin = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_variables(Arc::clone(&allowed_vars));

  // Case 1: Empty (and whitespace-only) --env-allow fails closed on both .env and process env secrets.
  let cfg_empty =
    WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), env_allow: vec!["   ".into(), String::new()], ..WorkerConfig::default() };
  let rt_empty = crate::common::boot_runtime_with_env(&cfg_empty, &penv).await;
  let var_svc_empty = rt_empty.ctx().service_named::<WasmRpcService>(SERVICE_VARIABLES).expect("cordis:variables service");

  for secret_key in ["CANARY_SECRET_VAR", "SECRET_DOTENV", "ALLOWED_DOTENV", "ALLOWED_PROCESS"] {
    let raw = var_svc_empty.call_with_context(&plugin, "get", encode_postcard(&VariableGetRequest { key: secret_key.into() }).unwrap()).await.expect("get disallowed variable");
    let resp: VariableGetResponse = decode_postcard(&raw).unwrap();
    assert_eq!(resp.value, None, "empty env_allow must hide {secret_key}");
  }
  let list_empty: VariableListKeysResponse = decode_postcard(&var_svc_empty.call_with_context(&plugin, "list_keys", vec![]).await.expect("list_keys empty")).unwrap();
  assert!(list_empty.keys.is_empty(), "empty env_allow must list no env keys, got: {:?}", list_empty.keys);
  rt_empty.shutdown().await;

  // Case 2: Explicit VariablesStore::set values remain accessible even when env_allow is empty,
  // while disallowed live_env keys remain hidden.
  let empty_allow: HashSet<String> = HashSet::new();
  let penv_for_provider = Arc::new(penv.clone());
  let variables = cordis_cli::wasm_bridges::VariablesStore::new().with_provider(move |_, k| empty_allow.contains(k).then(|| penv_for_provider.get(k).cloned()).flatten());
  variables.set("EXPLICIT_ONLY", "explicit-val");
  variables.set("EXPLICIT_OVERRIDE", "override-val");
  let var_svc_direct = cordis_cli::wasm_bridges::variables_rpc_service(variables);

  let explicit_resp: VariableGetResponse =
    decode_postcard(&var_svc_direct.call_with_context(&plugin, "get", encode_postcard(&VariableGetRequest { key: "EXPLICIT_ONLY".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(explicit_resp.value.as_deref(), Some("explicit-val"));
  let secret_resp: VariableGetResponse =
    decode_postcard(&var_svc_direct.call_with_context(&plugin, "get", encode_postcard(&VariableGetRequest { key: "CANARY_SECRET_VAR".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(secret_resp.value, None);
  let direct_list: VariableListKeysResponse = decode_postcard(&var_svc_direct.call_with_context(&plugin, "list_keys", vec![]).await.unwrap()).unwrap();
  assert_eq!(direct_list.keys, vec!["EXPLICIT_ONLY", "EXPLICIT_OVERRIDE"]);

  // Case 3: Non-empty --env-allow exposes only the intersection of env_allow and allowed_variables,
  // and continues failing closed across watch-mode .env hot reloads.
  let mut cfg_watch = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), watch: true, ..WorkerConfig::default() };
  cfg_watch.env_allow = vec![" ALLOWED_DOTENV ".into(), "ALLOWED_PROCESS".into(), "HOST_ONLY_ALLOWED".into()];
  let rt_watch = crate::common::try_boot_runtime_with_env(&cfg_watch, Some(&penv)).await.expect("boot watch runtime");
  let var_svc = rt_watch.ctx().service_named::<WasmRpcService>(SERVICE_VARIABLES).expect("watch cordis:variables");

  async fn get_var(svc: &WasmRpcService, caller: &WasmRpcCallerContext, key: &str) -> Option<String> {
    let payload = encode_postcard(&VariableGetRequest { key: key.into() }).unwrap();
    let raw = svc.call_with_context(caller, "get", payload).await.expect("variables.get");
    decode_postcard::<VariableGetResponse>(&raw).unwrap().value
  }

  assert_eq!(get_var(&var_svc, &plugin, "ALLOWED_DOTENV").await.as_deref(), Some("initial-dotenv"));
  assert_eq!(get_var(&var_svc, &plugin, "ALLOWED_PROCESS").await.as_deref(), Some("from-process"));
  assert_eq!(get_var(&var_svc, &plugin, "SECRET_DOTENV").await, None);
  assert_eq!(get_var(&var_svc, &plugin, "CANARY_SECRET_VAR").await, None);
  crate::common::assert_err_contains(var_svc.call_with_context(&plugin, "get", encode_postcard(&VariableGetRequest { key: "HOST_ONLY_ALLOWED".into() }).unwrap()).await, "HOST_ONLY_ALLOWED");
  let initial_list: VariableListKeysResponse = decode_postcard(&var_svc.call_with_context(&plugin, "list_keys", vec![]).await.unwrap()).unwrap();
  assert_eq!(initial_list.keys, vec!["ALLOWED_DOTENV", "ALLOWED_PROCESS"]);

  // Hot-reload .env with updated allowed key and a newly-added disallowed secret key.
  let try_get_std_env =
    |r: &NativeRuntime| r.ctx().get_named::<cordis_cli::LoadedEnv>("std:env").or_else(|| r.include().children().into_iter().find_map(|(_, f)| f.ctx().get_named::<cordis_cli::LoadedEnv>("std:env")));
  let (svc_notify, _svc_sub) = crate::common::subscribe_service_notify(&rt_watch);
  std::fs::write(&env_path, "ALLOWED_DOTENV=reloaded-dotenv\nSECRET_DOTENV=still-hidden\nHOT_SECRET=hot-leaked\n").unwrap();
  let reloaded = crate::common::wait_notified(&svc_notify, Duration::from_secs(5), || try_get_std_env(&rt_watch).is_some_and(|cur| cur.env.get("ALLOWED_DOTENV") == Some("reloaded-dotenv"))).await;
  assert!(reloaded, "expected watch-mode .env hot reload to refresh std:env and live_env");

  assert_eq!(get_var(&var_svc, &plugin, "ALLOWED_DOTENV").await.as_deref(), Some("reloaded-dotenv"));
  assert_eq!(get_var(&var_svc, &plugin, "SECRET_DOTENV").await, None);
  assert_eq!(get_var(&var_svc, &plugin, "HOT_SECRET").await, None, "newly added disallowed .env key must remain hidden after hot reload");
  assert_eq!(get_var(&var_svc, &plugin, "CANARY_SECRET_VAR").await, None);
  let reloaded_list: VariableListKeysResponse = decode_postcard(&var_svc.call_with_context(&plugin, "list_keys", vec![]).await.unwrap()).unwrap();
  assert_eq!(reloaded_list.keys, vec!["ALLOWED_DOTENV", "ALLOWED_PROCESS"]);

  rt_watch.shutdown().await;
});

#[tokio::test]
async fn kv_store_enforces_quotas_byte_accounting_and_compacts_expiry_heap() {
  // 1. Per-store and global key-count quotas.
  let store = KvStore::new().with_max_keys_per_store(2).with_max_total_keys(3);
  store.set("s1".into(), "k1".into(), b"v1".to_vec(), None).unwrap();
  store.set("s1".into(), "k2".into(), b"v2".to_vec(), None).unwrap();
  let err_store_keys = store.set("s1".into(), "k3".into(), b"v3".to_vec(), None).expect_err("per-store key limit must reject 3rd key");
  assert!(err_store_keys.contains("key limit exceeded"), "got: {err_store_keys}");
  // Overwriting an existing key in s1 is allowed.
  store.set("s1".into(), "k1".into(), b"v1-updated".to_vec(), None).unwrap();
  // Second store can insert 1 key (total = 3), then global key limit rejects 4th.
  store.set("s2".into(), "k1".into(), b"v1".to_vec(), None).unwrap();
  let err_total_keys = store.set("s2".into(), "k2".into(), b"v2".to_vec(), None).expect_err("global key limit must reject 4th key");
  assert!(err_total_keys.contains("global key limit exceeded"), "got: {err_total_keys}");

  // 2. Per-store and global byte quotas + accurate accounting on overwrite, increment, delete, and expiry.
  let bstore = KvStore::new().with_max_bytes_per_store(20).with_max_total_bytes(30);
  // "a" (1) + "123456789" (9) = 10 bytes.
  bstore.set("s1".into(), "a".into(), b"123456789".to_vec(), None).unwrap();
  assert_eq!(bstore.store_bytes("s1"), 10);
  assert_eq!(bstore.total_bytes(), 10);
  // Overwrite shrinking to "a" (1) + "9" (1) = 2 bytes.
  bstore.set("s1".into(), "a".into(), b"9".to_vec(), None).unwrap();
  assert_eq!(bstore.store_bytes("s1"), 2);
  assert_eq!(bstore.total_bytes(), 2);
  // Increment "9" -> "10": "a" (1) + "10" (2) = 3 bytes.
  assert_eq!(bstore.increment("s1".into(), "a".into(), 1, None).unwrap(), 10);
  assert_eq!(bstore.store_bytes("s1"), 3);
  assert_eq!(bstore.total_bytes(), 3);
  // Adding 18 bytes in s1 would make 21 > 20 -> rejected cleanly without corrupting accounting.
  let err_store_bytes = bstore.set("s1".into(), "b".into(), vec![b'x'; 17], None).expect_err("per-store byte limit must reject");
  assert!(err_store_bytes.contains("byte limit exceeded"), "got: {err_store_bytes}");
  assert_eq!(bstore.store_bytes("s1"), 3);
  assert_eq!(bstore.total_keys(), 1);
  // Adding 17 bytes in s1 succeeds (3 + 17 = 20).
  bstore.set("s1".into(), "b".into(), vec![b'x'; 16], None).unwrap();
  assert_eq!(bstore.store_bytes("s1"), 20);
  // Global byte limit is 30, so s2 can only take 10 bytes, not 11.
  let err_total_bytes = bstore.set("s2".into(), "c".into(), vec![b'y'; 10], None).expect_err("global byte limit must reject");
  assert!(err_total_bytes.contains("global byte limit exceeded"), "got: {err_total_bytes}");
  // Delete frees bytes accurately.
  assert!(bstore.delete("s1", "b"));
  assert_eq!(bstore.store_bytes("s1"), 3);
  assert_eq!(bstore.total_bytes(), 3);
  // Zero-TTL entry is purged and releases bytes/keys on next access.
  bstore.set("s1".into(), "ephem".into(), b"12345".to_vec(), Some(0)).unwrap();
  assert_eq!(bstore.get("s1", "ephem"), None);
  assert_eq!(bstore.store_bytes("s1"), 3);
  assert_eq!(bstore.total_keys(), 1);

  // 3. RPC layer propagates KvStore quota errors.
  let rpc = kv_rpc_service(KvStore::new().with_max_keys_per_store(1));
  let allowed_kv: Arc<HashSet<String>> = Arc::new(["cache".to_string()].into_iter().collect());
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_kv_stores(allowed_kv);
  rpc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "cache".into(), key: "k1".into(), value: b"v1".to_vec() }).unwrap()).await.expect("first key");
  let rpc_err = rpc
    .call_with_context(&caller, "set_with_ttl", encode_postcard(&KvSetWithTtlRequest { store: "cache".into(), key: "k2".into(), value: b"v2".to_vec(), ttl_ms: 10_000 }).unwrap())
    .await
    .expect_err("second key must hit per-store key quota");
  assert!(rpc_err.contains("key limit exceeded"), "got: {rpc_err}");

  // 4. Repeated set_with_ttl overwrites on the same key must keep expiry_heap bounded via compaction.
  let ttl_store = KvStore::new();
  for i in 0..500u32 {
    ttl_store.set("cache".into(), "hot-key".into(), i.to_le_bytes().to_vec(), Some(60_000)).unwrap();
  }
  assert_eq!(ttl_store.total_keys(), 1);
  assert!(ttl_store.expiry_heap_len() <= 64, "expiry_heap grew unboundedly: {}", ttl_store.expiry_heap_len());
}

#[cfg(all(feature = "server", feature = "http"))]
crate::common::mt_test!(server_bridge_enforces_quotas_fiber_disposal_and_inbound_body_cap, async {
  // 1. Per-plugin and global route quotas + fiber disposal cleanup (both regular and streaming routes).
  let registry = ServerRouteRegistry::new().with_max_global_routes(3);
  let rpc = server_rpc_service(registry.clone());
  let limits = WasmResourceLimits { max_routes_per_plugin: 2, ..WasmResourceLimits::default() };

  let fiber_a = Context::new();
  let plugin_a = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_context(fiber_a.clone());
  let fiber_b = Context::new();
  let plugin_b = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_context(fiber_b.clone());

  rpc.call_with_context(&plugin_a, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/a1".into(), event_name: "ev_a1".into() }).unwrap()).await.expect("a1");
  rpc
    .call_with_context(&plugin_a, "register_streaming_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/a2".into(), event_name: "ev_a2".into() }).unwrap())
    .await
    .expect("a2");
  // Per-plugin quota = 2 blocks 3rd route for plugin A.
  let per_plugin_err = rpc
    .call_with_context(&plugin_a, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/a3".into(), event_name: "ev_a3".into() }).unwrap())
    .await
    .expect_err("plugin A exceeds per-plugin route quota");
  assert!(per_plugin_err.contains("routes per plugin"), "got: {per_plugin_err}");

  // Plugin B registers 1 route (global = 3), then 2nd hits global route quota = 3.
  rpc.call_with_context(&plugin_b, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/b1".into(), event_name: "ev_b1".into() }).unwrap()).await.expect("b1");
  let global_err = rpc
    .call_with_context(&plugin_b, "register_streaming_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/b2".into(), event_name: "ev_b2".into() }).unwrap())
    .await
    .expect_err("global route quota must block 4th route");
  assert!(global_err.contains("global route limit exceeded"), "got: {global_err}");
  assert_eq!(registry.route_count(), 3);

  // Disposing plugin A's fiber removes both its regular and streaming routes immediately.
  fiber_a.fiber().dispose().await.expect("dispose fiber_a");
  assert_eq!(registry.route_count(), 1);
  // Plugin B can now register another route within the freed global quota.
  rpc
    .call_with_context(&plugin_b, "register_route", encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/b2".into(), event_name: "ev_b2".into() }).unwrap())
    .await
    .expect("b2 after fiber_a disposal");
  assert_eq!(registry.route_count(), 2);
  fiber_b.fiber().dispose().await.expect("dispose fiber_b");
  assert_eq!(registry.route_count(), 0);

  // 2. End-to-end inbound body size cap (413 Payload Too Large) and no stale re-mount after disposal.
  let reg_payload = encode_postcard(&RegisterRouteRequest { method: "POST".into(), path: "/echo".into(), event_name: "on_echo".into() }).unwrap();
  let ok_resp = encode_postcard(&HttpResponseEnvelope { status: 200, status_text: "OK".into(), headers: vec![], body: b"ok".to_vec() }).unwrap();
  let wasm = crate::common::build_apply_calls_wasm(&[("server", "register_route", &reg_payload)], &ok_resp, false);

  let ctx = Context::new();
  let server = crate::common::start_loopback_server(&ctx).await;
  let base_url = server.public_url();
  let live_reg = ServerRouteRegistry::new();
  live_reg.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("attach bridge");
  let _guard = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(live_reg.clone()))).expect("provide server rpc");

  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits { max_payload_bytes: 256, ..WasmResourceLimits::default() });
  let fiber = crate::common::mount_wasm_bytes(&ctx, &loader, "echo-plugin", wasm, &[SERVICE_SERVER]).await;
  assert_eq!(live_reg.route_count(), 1);

  let http = Http::register(&ctx, HttpConfig::default()).expect("http");
  // Within 256-byte cap -> 200 OK.
  let ok = http.post(format!("{base_url}/echo")).body(vec![b'a'; 16]).allow_loopback(true).block_private_ips(false).send().await.expect("small POST");
  assert_eq!(ok.status, 200);
  // Exceeding 256-byte cap -> 413 Payload Too Large.
  let big = http.post(format!("{base_url}/echo")).body(vec![b'a'; 512]).allow_loopback(true).block_private_ips(false).send().await.expect("oversized POST");
  assert_eq!(big.status, 413, "oversized inbound body must be rejected with 413");

  // Disposing plugin fiber removes the route so re-attaching does not re-mount dead routes.
  fiber.dispose().await.expect("dispose plugin");
  assert_eq!(live_reg.route_count(), 0);
  live_reg.attach_http_bridge(WasmHttpBridge::new(server.clone())).expect("re-attach bridge");
  let gone = http.post(format!("{base_url}/echo")).body(b"hi".to_vec()).allow_loopback(true).block_private_ips(false).send().await.expect("POST after dispose");
  assert_eq!(gone.status, 404, "disposed plugin route must not remain mounted or be re-mounted");

  live_reg.detach_http_bridge();
  let _ = server.close().await;
});

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_reload_clears_disposed_slot_provider_without_shadowing() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 1, ..WasmResourceLimits::default() };

  // v1 registers a high-priority (1) slot provider on fiber 1.
  let fiber_v1 = Context::new();
  let caller_v1 = WasmRpcCallerContext::for_plugin(50, Arc::new(HashSet::new()), &limits).with_context(fiber_v1.clone());
  rpc
    .call_with_context(
      &caller_v1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("v1-stale".into()), priority: 1 }).unwrap(),
    )
    .await
    .expect("v1 slot");
  assert_eq!(bridge.render_slot("hero", &[]).await.as_deref(), Some("v1-stale"));

  // Dispose v1 fiber (simulating HMR unload) and register v2 with lower priority (10).
  fiber_v1.fiber().dispose().await.expect("dispose v1");
  let fiber_v2 = Context::new();
  let caller_v2 = WasmRpcCallerContext::for_plugin(50, Arc::new(HashSet::new()), &limits).with_context(fiber_v2.clone());
  rpc
    .call_with_context(
      &caller_v2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "hero".into(), source: SlotProviderSource::Text("v2-fresh".into()), priority: 10 }).unwrap(),
    )
    .await
    .expect("v2 slot after v1 disposal");
  assert_eq!(bridge.render_slot("hero", &[]).await.as_deref(), Some("v2-fresh"), "reloaded plugin must not be shadowed by disposed slot provider");

  fiber_v2.fiber().dispose().await.expect("dispose v2");
  assert_eq!(bridge.slot_provider_count(), 0);
}

#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_disposal_and_paused_named_timeout_cleanup_deterministic() {
  let root = Context::new();
  let fired = Arc::new(AtomicUsize::new(0));
  let fired_c = Arc::clone(&fired);
  let sentinel_notify = Arc::new(Notify::new());
  let sentinel_notify_c = Arc::clone(&sentinel_notify);
  let _sub = root
    .on::<WasmEvent, _>(
      move |ev| {
        if ev.event_name == "app/sentinel" {
          sentinel_notify_c.notify_one();
        } else {
          fired_c.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .expect("subscribe WasmEvent");

  let svc = timer_rpc_service(root.clone());
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 3, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };

  // 1. Fiber disposal cleans up anonymous timeout, anonymous cron, and named timer,
  //    preventing zombie events and allowing immediate name reclaim on reload.
  let fiber1 = Context::new();
  let plugin1 = WasmRpcCallerContext::for_plugin(10, Arc::clone(&allowed), &limits).with_context(fiber1.clone());
  let mk_sched = |delay_ms, repeat, ev: &str| ScheduleTimerRequest { delay_ms, repeat, event_name: ev.into(), payload: vec![] };
  let mk_named = |name: &str, kind| ScheduleNamedTimerRequest { name: name.into(), kind, policy: ConflictPolicy::Reject, event_name: "app/tick".into(), payload: vec![] };
  rpc_unit(&svc, &plugin1, "schedule", &mk_sched(25, false, "app/tick")).await;
  rpc_unit(&svc, &plugin1, "schedule_cron", &ScheduleCronRequest { expression: "* * * * * *".into(), utc_offset_secs: 0, event_name: "app/tick".into(), payload: vec![] }).await;
  rpc_unit(&svc, &plugin1, "schedule_named", &mk_named("reload-job", NamedTimerKind::Interval { delay_ms: 25 })).await;

  fiber1.fiber().dispose().await.expect("dispose fiber1");
  let sentinel1 = sentinel_notify.notified();
  tokio::pin!(sentinel1);
  sentinel1.as_mut().enable();
  rpc_unit(&svc, &WasmRpcCallerContext::host(), "schedule", &mk_sched(45, false, "app/sentinel")).await;
  tokio::time::advance(Duration::from_millis(45)).await;
  tokio::time::timeout(Duration::from_secs(2), sentinel1).await.expect("sentinel timer must fire");
  assert_eq!(fired.load(Ordering::SeqCst), 0, "disposed plugin timers must not emit zombie events");
  let list_after_dispose: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&WasmRpcCallerContext::host(), "list_named", vec![]).await.unwrap()).unwrap();
  assert!(list_after_dispose.timers.is_empty(), "named timers must be cleaned up on fiber disposal");

  // Reloaded fiber immediately reclaims the same timer name with ConflictPolicy::Reject.
  let fiber2 = Context::new();
  let plugin2 = WasmRpcCallerContext::for_plugin(10, Arc::clone(&allowed), &limits).with_context(fiber2.clone());
  rpc_unit(&svc, &plugin2, "schedule_named", &mk_named("reload-job", NamedTimerKind::Interval { delay_ms: 5_000 })).await;
  fiber2.fiber().dispose().await.expect("dispose fiber2");

  // 2. Paused named timeout reaching its deadline frees bridge handle, active quota slot, and name ownership.
  let tight_limits = WasmResourceLimits { max_active_timers: 1, min_timer_interval_ms: 10, ..WasmResourceLimits::default() };
  let plugin_a = WasmRpcCallerContext::for_plugin(20, Arc::clone(&allowed), &tight_limits);
  let plugin_b = WasmRpcCallerContext::for_plugin(21, Arc::clone(&allowed), &tight_limits);
  rpc_unit(&svc, &plugin_a, "schedule_named", &mk_named("paused-oneshot", NamedTimerKind::Timeout { delay_ms: 40 })).await;
  assert!(rpc_ok::<_, PauseNamedTimerResponse>(&svc, &plugin_a, "pause_named", &NamedTimerRequest { name: "paused-oneshot".into() }).await.paused);
  let _ = rpc_err(&svc, &plugin_a, "schedule", &mk_sched(1_000, false, "app/tick")).await;

  let sentinel2 = sentinel_notify.notified();
  tokio::pin!(sentinel2);
  sentinel2.as_mut().enable();
  rpc_unit(&svc, &WasmRpcCallerContext::host(), "schedule", &mk_sched(55, false, "app/sentinel")).await;
  tokio::time::advance(Duration::from_millis(55)).await;
  tokio::time::timeout(Duration::from_secs(2), sentinel2).await.expect("paused-timeout sentinel must fire");
  let removed = tokio::time::timeout(Duration::from_secs(2), async {
    loop {
      let list: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&WasmRpcCallerContext::host(), "list_named", vec![]).await.unwrap()).unwrap();
      if list.timers.is_empty() {
        return true;
      }
      tokio::task::yield_now().await;
    }
  })
  .await
  .unwrap_or(false);
  assert!(removed, "paused named timeout must be removed after deadline");
  assert_eq!(fired.load(Ordering::SeqCst), 0, "paused timeout must not emit event");
  rpc_unit(&svc, &plugin_a, "schedule", &mk_sched(5_000, false, "app/tick")).await;
  rpc_unit(&svc, &plugin_b, "schedule_named", &mk_named("paused-oneshot", NamedTimerKind::Timeout { delay_ms: 5_000 })).await;
  root.fiber().dispose().await.unwrap();
}

#[cfg(feature = "http")]
crate::common::mt_test!(http_bridge_buffered_request_fails_fast_at_max_payload_bytes, async {
  // Server advertises a 1 MiB Content-Length and then stalls without sending the body.
  // With RequestConfig::max_body_bytes set, buffered http::request must fail fast on headers
  // instead of waiting for the 5s timeout or buffering up to 64 MiB.
  let (addr, server_task) = spawn_test_http_server(|mut sock| async move {
    let mut buf = [0u8; 512];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n").await;
    std::future::pending::<()>().await;
  })
  .await;

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy::default().with_block_private_ips(false).with_allow_loopback(true).with_max_timeout_ms(5_000);
  let rpc = http_client_rpc_service_with_policy(http, policy);

  let limits = WasmResourceLimits { max_payload_bytes: 1024, ..WasmResourceLimits::default() };
  let matcher = Arc::new(OutboundHostMatcher::compile([format!("http://{addr}").as_str()]).unwrap());
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(matcher);

  let t0 = Instant::now();
  let req = HttpRpcRequest::get(format!("http://{addr}/huge")).timeout_ms(5_000);
  let err = rpc.call_with_context(&caller, "request", encode_postcard(&req).unwrap()).await.expect_err("oversized buffered response must fail fast");
  assert!(err.contains("exceeds maximum allowed"), "unexpected error: {err}");
  assert!(t0.elapsed() < Duration::from_secs(2), "oversized response should fail fast before timeout, elapsed={:?}", t0.elapsed());

  server_task.abort();
});

#[cfg(feature = "timer")]
#[tokio::test(start_paused = true)]
async fn timer_bridge_repeated_fire_cancel_replace_cycles_and_fiber_disposal() {
  let root = Context::new();
  let fired_notify = Arc::new(Notify::new());
  let fired_notify_c = Arc::clone(&fired_notify);
  let _sub = root
    .on::<WasmEvent, _>(
      move |_| {
        fired_notify_c.notify_one();
        Ok(())
      },
      EventOptions::default(),
    )
    .expect("subscribe WasmEvent");
  let svc = timer_rpc_service(root.clone());
  let fiber = Context::new();
  let allowed: Arc<HashSet<String>> = Arc::new(["app/tick".to_string()].into_iter().collect());
  let limits = WasmResourceLimits { max_active_timers: 2, min_timer_interval_ms: 1, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(99, allowed, &limits).with_context(fiber.clone());

  // 1. Repeated anonymous schedule + cancel cycles.
  for _ in 0..30 {
    let sched: ScheduleTimerResponse = rpc_ok(&svc, &plugin, "schedule", &ScheduleTimerRequest { delay_ms: 60_000, repeat: false, event_name: "app/tick".into(), payload: vec![] }).await;
    assert!(rpc_ok::<_, CancelTimerResponse>(&svc, &plugin, "cancel", &CancelTimerRequest { timer_id: sched.timer_id }).await.cancelled);
  }

  // 2. Repeated ConflictPolicy::Replace cycles on the same named timer, then cancel_named.
  let hot_req =
    ScheduleNamedTimerRequest { name: "hot-job".into(), kind: NamedTimerKind::Timeout { delay_ms: 60_000 }, policy: ConflictPolicy::Replace, event_name: "app/tick".into(), payload: vec![] };
  for _ in 0..30 {
    rpc_unit(&svc, &plugin, "schedule_named", &hot_req).await;
  }
  rpc_unit(&svc, &plugin, "cancel_named", &NamedTimerRequest { name: "hot-job".into() }).await;

  // 3. Short one-shot timeout firing naturally cleans up its handle and quota.
  let fired = fired_notify.notified();
  tokio::pin!(fired);
  fired.as_mut().enable();
  rpc_unit(&svc, &plugin, "schedule", &ScheduleTimerRequest { delay_ms: 5, repeat: false, event_name: "app/tick".into(), payload: vec![] }).await;
  tokio::time::advance(Duration::from_millis(5)).await;
  tokio::time::timeout(Duration::from_secs(2), fired).await.expect("short timeout must fire");

  // Quota = 2 is completely free: schedule two active timers, then dispose fiber.
  rpc_unit(&svc, &plugin, "schedule", &ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "app/tick".into(), payload: vec![] }).await;
  rpc_unit(
    &svc,
    &plugin,
    "schedule_named",
    &ScheduleNamedTimerRequest { name: "final-job".into(), kind: NamedTimerKind::Interval { delay_ms: 60_000 }, policy: ConflictPolicy::Reject, event_name: "app/tick".into(), payload: vec![] },
  )
  .await;

  fiber.fiber().dispose().await.expect("dispose fiber cleanly");
  let list: ListNamedTimersResponse = decode_postcard(&svc.call_with_context(&WasmRpcCallerContext::host(), "list_named", vec![]).await.unwrap()).unwrap();
  assert!(list.timers.is_empty(), "named timer must be cleaned up on fiber disposal");
  root.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn ssr_render_template_rejects_deeply_nested_props_and_renders_shallow_props() {
  let ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  tpl_svc.register_template("hello.cordis", "<p>Hello {name}</p>").expect("register template");
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let (_ssr_bridge, rpc) = crate::common::ssr_rpc_pair();
  let caller = WasmRpcCallerContext::host().with_context(ctx.clone());

  // 1. Deeply nested TemplateValue::List props (> DEFAULT_MAX_POSTCARD_DEPTH) must be rejected cleanly.
  let depth = 200usize;
  let mut deep_bytes = Vec::with_capacity(4 + depth * 2);
  deep_bytes.extend_from_slice(&[1, 1, b'x']); // map(1) -> key "x"
  for _ in 0..depth {
    deep_bytes.extend_from_slice(&[5, 1]); // TemplateValue::List(vec len 1)
  }
  deep_bytes.push(0); // TemplateValue::Null
  let deep_req = RenderTemplateRequest { template_id: "hello.cordis".into(), props: deep_bytes };
  let err = rpc.call_with_context(&caller, "render_template", encode_postcard(&deep_req).unwrap()).await.expect_err("deeply nested props must be rejected");
  assert!(err.to_ascii_lowercase().contains("depth") || err.to_ascii_lowercase().contains("nesting"), "expected depth error, got: {err}");

  // 2. Valid shallow props still render normally.
  let mut shallow_props = HashMap::new();
  shallow_props.insert("name".to_owned(), TemplateValue::String("Cordis".to_owned()));
  let ok_req = RenderTemplateRequest { template_id: "hello.cordis".into(), props: encode_postcard(&shallow_props).unwrap() };
  let raw = rpc.call_with_context(&caller, "render_template", encode_postcard(&ok_req).unwrap()).await.expect("shallow props must render");
  let resp: RenderTemplateResponse = decode_postcard(&raw).unwrap();
  assert!(resp.html.contains("Hello Cordis"), "unexpected html: {}", resp.html);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_repeated_register_unregister_cycles_and_fiber_disposal() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let fiber = Context::new();
  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(77, Arc::new(HashSet::new()), &limits).with_context(fiber.clone());

  // 1. Repeated register + unregister cycles must dispose fiber cleanup effects without leaking or hitting quota.
  for i in 0..40u32 {
    let hook: RegisterHeadHookResponse = rpc_ok(&rpc, &plugin, "register_head_hook", &RegisterHeadHookRequest { priority: i as i32, event_name: format!("ssr:head:{i}") }).await;
    assert!(rpc_ok::<_, UnregisterHeadHookResponse>(&rpc, &plugin, "unregister_head_hook", &UnregisterHeadHookRequest { hook_id: hook.hook_id }).await.removed);
    let slot: RegisterSlotProviderResponse =
      rpc_ok(&rpc, &plugin, "register_slot_provider", &RegisterSlotProviderRequest { priority: i as i32, slot_name: "banner".into(), source: SlotProviderSource::Text(format!("v{i}")) }).await;
    assert!(rpc_ok::<_, UnregisterSlotProviderResponse>(&rpc, &plugin, "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id: slot.slot_id }).await.removed);
  }
  assert_eq!(bridge.head_hook_count(), 0);
  assert_eq!(bridge.slot_provider_count(), 0);

  // 2. Register active entries up to quota, then verify fiber disposal cleans them up cleanly without re-entrant panics.
  for i in 0..2 {
    rpc_unit(&rpc, &plugin, "register_head_hook", &RegisterHeadHookRequest { priority: i, event_name: format!("live:head:{i}") }).await;
    rpc_unit(&rpc, &plugin, "register_slot_provider", &RegisterSlotProviderRequest { priority: i, slot_name: "footer".into(), source: SlotProviderSource::Text(format!("live-{i}")) }).await;
  }
  assert_eq!(bridge.head_hook_count(), 2);
  assert_eq!(bridge.slot_provider_count(), 2);

  fiber.fiber().dispose().await.expect("dispose fiber cleanly");
  assert_eq!(bridge.head_hook_count(), 0);
  assert_eq!(bridge.slot_provider_count(), 0);
}

#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn ssr_render_template_enforces_template_namespace_bounds() {
  let root_ctx = Context::new();
  let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  tpl_svc.register_template("tenant_b/Secret.cordis", "<p>tenant-b-secret</p>").expect("register tenant_b secret");
  tpl_svc.register_template("tenant_a/components/Badge.cordis", "<span>{label}</span>").expect("register tenant_a badge");
  tpl_svc
    .register_template("tenant_a/pages/Home.cordis", "---\nimport Badge from \"../components/Badge.cordis\";\n---\n<main><Badge label={tag} /><p>{user}</p></main>")
    .expect("register tenant_a home");
  tpl_svc.register_template("tenant_a/pages/Leak.cordis", "---\nimport Secret from \"../../tenant_b/Secret.cordis\";\n---\n<section><Secret /></section>").expect("register tenant_a leak");
  let _prov = root_ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let (_ssr_bridge, rpc) = crate::common::ssr_rpc_pair();

  // 1. Unscoped host warms ResolvedCache for tenant_a/pages/Leak.cordis.
  let host_caller = WasmRpcCallerContext::host().with_context(root_ctx.clone());
  let host_req = RenderTemplateRequest { template_id: "tenant_a/pages/Leak.cordis".into(), props: Vec::new() };
  let host_raw = rpc.call_with_context(&host_caller, "render_template", encode_postcard(&host_req).unwrap()).await.expect("unscoped host render succeeds");
  let host_resp: RenderTemplateResponse = decode_postcard(&host_raw).unwrap();
  assert_eq!(host_resp.html, "<section><p>tenant-b-secret</p></section>");

  // 2. Scoped WASM plugin in namespace "tenant_a" renders its own namespace-relative template with intra-namespace imports.
  let scoped_ctx = root_ctx.intercept::<TemplateService>(TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  let plugin_caller =
    WasmRpcCallerContext::for_plugin(9, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_inject(Arc::new(HashSet::from(["std:template".to_owned()]))).with_context(scoped_ctx);

  let mut ok_props = HashMap::new();
  ok_props.insert("tag".to_owned(), TemplateValue::String("v1".to_owned()));
  ok_props.insert("user".to_owned(), TemplateValue::String("Ada".to_owned()));
  let ok_req = RenderTemplateRequest { template_id: "pages/Home.cordis".into(), props: encode_postcard(&ok_props).unwrap() };
  let ok_raw = rpc.call_with_context(&plugin_caller, "render_template", encode_postcard(&ok_req).unwrap()).await.expect("scoped plugin renders own namespace template");
  let ok_resp: RenderTemplateResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!(ok_resp.html, "<main><span>v1</span><p>Ada</p></main>");

  // 3. Direct cross-tenant paths and traversal attempts are rejected.
  for bad_id in ["../tenant_b/Secret.cordis", "/tenant_b/Secret.cordis", "..\\tenant_b\\Secret.cordis", "tenant_b/Secret.cordis", ""] {
    let bad_req = RenderTemplateRequest { template_id: bad_id.into(), props: Vec::new() };
    let err = rpc.call_with_context(&plugin_caller, "render_template", encode_postcard(&bad_req).unwrap()).await.expect_err(&format!("expected error for `{bad_id}`"));
    assert!(!err.contains("tenant-b-secret"), "error must not leak secret for `{bad_id}`: {err}");
  }

  // 4. Transitive cross-namespace import is rejected even after unscoped host cached the graph.
  let leak_req = RenderTemplateRequest { template_id: "pages/Leak.cordis".into(), props: Vec::new() };
  let leak_err = rpc.call_with_context(&plugin_caller, "render_template", encode_postcard(&leak_req).unwrap()).await.expect_err("transitive cross-namespace import must fail");
  assert!(!leak_err.contains("tenant-b-secret"), "leak error must not contain secret: {leak_err}");

  root_ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_rejects_reentrant_render_fragment_immediately() {
  fn build_reentrant_plugin_wasm(reg_method: &str, reg_payload: &[u8], next_slot: Option<&str>, head_mode: bool) -> Vec<u8> {
    let ok_leaf = encode_postcard(&"LEAF".to_owned()).unwrap();
    let ok_pass = if head_mode { encode_postcard(&vec![SsrHeadElement::Meta { name: "reentry".into(), content: "PASSED".into() }]).unwrap() } else { encode_postcard(&"OK".to_owned()).unwrap() };
    let ok_rejected = if head_mode {
      encode_postcard(&vec![SsrHeadElement::Meta { name: "reentry".into(), content: "REENTRY_REJECTED".into() }]).unwrap()
    } else {
      encode_postcard(&"REENTRY_REJECTED".to_owned()).unwrap()
    };
    let (next_req, on_call_body) = match next_slot {
      Some(next) => {
        let req = encode_postcard(&RenderFragmentRequest { path: "/reenter".into(), fragment: next.into(), props: Vec::new() }).unwrap();
        let body = format!(
          r#"
        (call $call (i32.const 512) (i32.const 3) (i32.const 560) (i32.const 15) (i32.const 1536) (i32.const {}) (i32.const 128))
        (i32.store (i32.const 256) (i32.const 0))
        (if (i32.eq (i32.load8_u (i32.const 128)) (i32.const 0))
          (then
            (i32.store (i32.const 260) (i32.const 2560))
            (i32.store (i32.const 264) (i32.const {}))
          )
          (else
            (i32.store (i32.const 260) (i32.const 3072))
            (i32.store (i32.const 264) (i32.const {}))
          )
        )
        (i32.const 256)"#,
          req.len(),
          ok_pass.len(),
          ok_rejected.len(),
        );
        (req, body)
      }
      None => {
        let body = format!(
          r#"
        (i32.store (i32.const 256) (i32.const 0))
        (i32.store (i32.const 260) (i32.const 2048))
        (i32.store (i32.const 264) (i32.const {}))
        (i32.const 256)"#,
          ok_leaf.len(),
        );
        (Vec::new(), body)
      }
    };
    let impl_body = format!(
      r#"    (data (i32.const 512) "ssr")
      (data (i32.const 520) "{reg_method}")
      (data (i32.const 560) "render_fragment")
      (data (i32.const 1024) "{reg_hex}")
      (data (i32.const 1536) "{next_hex}")
      (data (i32.const 2048) "{leaf_hex}")
      (data (i32.const 2560) "{pass_hex}")
      (data (i32.const 3072) "{rej_hex}")
      (func (export "apply") (param i32 i32) (result i32)
        (call $call (i32.const 512) (i32.const 3) (i32.const 520) (i32.const {reg_method_len}) (i32.const 1024) (i32.const {reg_len}) (i32.const 128))
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
        {on_call_body}
      )
      (func (export "dispose"))"#,
      reg_method = reg_method,
      reg_method_len = reg_method.len(),
      reg_hex = crate::common::wasm_helpers::escape_wat_bytes(reg_payload),
      reg_len = reg_payload.len(),
      next_hex = crate::common::wasm_helpers::escape_wat_bytes(&next_req),
      leaf_hex = crate::common::wasm_helpers::escape_wat_bytes(&ok_leaf),
      pass_hex = crate::common::wasm_helpers::escape_wat_bytes(&ok_pass),
      rej_hex = crate::common::wasm_helpers::escape_wat_bytes(&ok_rejected),
      on_call_body = on_call_body,
    );
    crate::common::wasm_helpers::build_guest_component_wasm(crate::common::wasm_helpers::HostImports::CALL_ONLY, 1, 4096, &impl_body)
  }

  let ctx = Context::new();
  let (bridge, rpc) = crate::common::ssr_rpc_pair();
  let _prov = ctx.provide_named(SERVICE_SSR, Arc::new(rpc.clone())).expect("provide ssr rpc");

  let loader = crate::common::allow_unsigned_loader_with_limits(WasmResourceLimits::default());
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
  assert_eq!(bridge.slot_provider_count(), 2);
  assert_eq!(bridge.head_hook_count(), 1);

  // 1. Nested render_fragment from inside render_slot is rejected immediately (even at depth 1) AND nested render_fragment from inside collect_head_elements is rejected immediately.
  let outer_req = encode_postcard(&RenderFragmentRequest { path: "/outer".into(), fragment: "slot_outer".into(), props: Vec::new() }).unwrap();
  let outer_resp: RenderFragmentResponse = decode_postcard(&rpc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", outer_req).await.expect("outer render_fragment")).unwrap();
  assert_eq!(outer_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("REENTRY_REJECTED".into())]));
  assert_eq!(outer_resp.head, vec![SsrHeadElement::Meta { name: "reentry".into(), content: "REENTRY_REJECTED".into() }]);
  assert_eq!(leaf_obs.snapshot().invocation_count, 0, "leaf plugin must never be invoked via re-entrant render_fragment");

  // 2. Direct non-reentrant render_fragment to slot_leaf succeeds normally.
  let leaf_req = encode_postcard(&RenderFragmentRequest { path: "/leaf".into(), fragment: "slot_leaf".into(), props: Vec::new() }).unwrap();
  let leaf_resp: RenderFragmentResponse = decode_postcard(&rpc.call_with_context(&WasmRpcCallerContext::host(), "render_fragment", leaf_req).await.expect("leaf render_fragment")).unwrap();
  assert_eq!(leaf_resp.body, SsrFragmentBody::Nodes(vec![SsrHtmlNode::Text("LEAF".into())]));
  assert_eq!(leaf_obs.snapshot().invocation_count, 1, "direct leaf render_fragment must succeed");

  for f in [f_head, f_leaf, f_outer] {
    f.dispose().await.unwrap();
  }
  assert_eq!(bridge.slot_provider_count(), 0);
  assert_eq!(bridge.head_hook_count(), 0);
}

#[cfg(all(feature = "ssr", feature = "server", feature = "timer"))]
#[tokio::test]
async fn secondary_prewarm_apply_deduplicates_ssr_server_and_timer_registrations() {
  let head_req = encode_postcard(&RegisterHeadHookRequest { priority: 5, event_name: "on_head".into() }).unwrap();
  let slot_req = encode_postcard(&RegisterSlotProviderRequest { slot_name: "banner".into(), priority: 1, source: SlotProviderSource::Text("hello".into()) }).unwrap();
  let route_req = encode_postcard(&RegisterRouteRequest { method: "GET".into(), path: "/dedup".into(), event_name: "on_route".into() }).unwrap();
  let timer_req = encode_postcard(&ScheduleTimerRequest { delay_ms: 60_000, repeat: true, event_name: "tick".into(), payload: Vec::new() }).unwrap();

  let wasm = crate::common::build_apply_calls_wasm(
    &[(SERVICE_SSR, "register_head_hook", &head_req), (SERVICE_SSR, "register_slot_provider", &slot_req), (SERVICE_SERVER, "register_route", &route_req), (SERVICE_TIMER, "schedule", &timer_req)],
    &[],
    true,
  );

  let ctx = Context::new();
  let ssr_bridge = SsrBridge::new();
  let route_registry = ServerRouteRegistry::new();
  let _p1 = ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(ssr_bridge.clone()))).unwrap();
  let _p2 = ctx.provide_named(SERVICE_SERVER, Arc::new(server_rpc_service(route_registry.clone()))).unwrap();
  let _p3 = ctx.provide_named(SERVICE_TIMER, Arc::new(timer_rpc_service(ctx.clone()))).unwrap();

  // Quota = 1 per resource, while prewarm_instances = 2 forces a secondary apply().
  // Without is_secondary_apply() gating + O(1) dedup, the secondary apply() would fail quota.
  let limits = WasmResourceLimits { max_concurrent_instances: Some(2), max_head_hooks_per_plugin: 1, max_routes_per_plugin: 1, max_active_timers: 1, ..WasmResourceLimits::default() };
  let mut man = cordis_package_wasm::WasmPluginManifest::new("prewarm-dedup");
  man.inject = [SERVICE_SSR, SERVICE_SERVER, SERVICE_TIMER].into_iter().map(str::to_owned).collect();
  man.allowed_events.insert("tick".into());
  let loader = crate::common::allow_unsigned_loader_with_limits(limits).with_allowed_inject([SERVICE_SSR, SERVICE_SERVER, SERVICE_TIMER]).with_allowed_events(["tick"]);
  let fiber =
    crate::common::mount_wasm_bytes_with(&ctx, &loader, "prewarm-dedup", wasm, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(man), observer: None }).await;

  assert_eq!(ssr_bridge.head_hook_count(), 1, "head hook must not be duplicated by secondary apply");
  assert_eq!(ssr_bridge.slot_provider_count(), 1, "slot provider must not be duplicated by secondary apply");
  assert_eq!(route_registry.route_count(), 1, "route must not be duplicated by secondary apply");

  fiber.dispose().await.unwrap();
  assert_eq!(ssr_bridge.head_hook_count(), 0);
  assert_eq!(ssr_bridge.slot_provider_count(), 0);
  assert_eq!(route_registry.route_count(), 0);

  // Also verify VariablesStore::list_keys deduplicates overlapping static & provider keys in sorted order.
  let vars = VariablesStore::new().with_provider(|_, k| k.starts_with("dyn_").then(|| format!("val:{k}")));
  vars.set("dyn_a", "override_a");
  vars.set("static_b", "b");
  let allowed_vars: HashSet<String> = ["dyn_a", "dyn_c", "static_b", "missing_d"].into_iter().map(str::to_owned).collect();
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_variables(Arc::new(allowed_vars));
  assert_eq!(vars.list_keys(&caller), vec!["dyn_a".to_owned(), "dyn_c".to_owned(), "static_b".to_owned()]);
}

#[cfg(all(feature = "ssr", feature = "template"))]
#[tokio::test]
async fn declarative_template_intercepts_and_injects_confine_wasm_plugins_and_redact_errors() {
  let obj = |entries: Vec<(&str, ConfigValue)>| ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>());

  // 1. Direct parse_template_intercept validation: valid forms & fail-closed rejections.
  assert_eq!(parse_template_intercept(&cfg_val!("tenant_a")).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  assert_eq!(parse_template_intercept(&cfg_val!("  tenant_a/sub  ")).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a/sub".into()) });
  assert_eq!(parse_template_intercept(&obj(vec![("namespace", cfg_val!("tenant_a"))])).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });
  assert_eq!(parse_template_intercept(&obj(vec![("required", cfg_val!(true)), ("namespace", cfg_val!("tenant_a"))])).unwrap(), TemplateInterceptMeta { namespace: Some("tenant_a".into()) });

  for bad in [
    ConfigValue::String(String::new()),
    cfg_val!("   \t\n "),
    cfg_val!("/tenant_a"),
    cfg_val!("tenant_a\0evil"),
    cfg_val!("tenant_a\\sub"),
    cfg_val!("../tenant_b"),
    cfg_val!("tenant_a/../tenant_b"),
    cfg_val!("."),
    obj(vec![]),
    obj(vec![("namespace", cfg_val!(null))]),
    obj(vec![("namespace", cfg_val!(42))]),
    cfg_val!(null),
    cfg_val!(true),
    cfg_val!(7),
    cfg_val!(["tenant_a"]),
  ] {
    assert!(parse_template_intercept(&bad).is_err(), "must reject invalid template intercept: {bad:?}");
  }

  // 2. End-to-end declarative `intercept` and `inject` confinement for real WASM plugins + error redaction.
  let dir = crate::common::TestProject::new("decl-tpl-wasm");
  dir.write_file("ok.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "pages/Home.cordis".into(), props: Vec::new() }));
  dir.write_file("cross.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "../tenant_b/Secret.cordis".into(), props: Vec::new() }));
  dir.write_file("direct_b.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "tenant_b/Secret.cordis".into(), props: Vec::new() }));
  dir.write_file("leak.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "pages/Leak.cordis".into(), props: Vec::new() }));

  let configs = [
    (
      "intercept-obj",
      r#"
  - id: p-ok
    name: ./ok.wasm
    inject: [ssr, probe]
    intercept:
      std:template:
        namespace: tenant_a
  - id: p-cross
    name: ./cross.wasm
    inject: [ssr, probe]
    intercept:
      std:template:
        namespace: tenant_a
  - id: p-direct-b
    name: ./direct_b.wasm
    inject: [ssr, probe]
    intercept:
      std:template: tenant_a
  - id: p-leak
    name: ./leak.wasm
    inject: [ssr, probe]
    intercept:
      std:template: tenant_a
  "#,
    ),
    (
      "inject-obj",
      r#"
  - id: p-ok
    name: ./ok.wasm
    inject:
      ssr: true
      probe: true
      std:template:
        namespace: tenant_a
  - id: p-cross
    name: ./cross.wasm
    inject:
      ssr: true
      probe: true
      std:template:
        namespace: tenant_a
  - id: p-direct-b
    name: ./direct_b.wasm
    inject:
      ssr: true
      probe: true
      std:template: tenant_a
  - id: p-leak
    name: ./leak.wasm
    inject:
      ssr: true
      probe: true
      std:template: tenant_a
  "#,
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

    let recorded: Arc<Mutex<Vec<Result<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_c = Arc::clone(&recorded);
    let probe = WasmRpcService::new("probe", move |method, payload| {
      let rec_c = Arc::clone(&rec_c);
      let method = method.to_owned();
      Box::pin(async move {
        let mut g = rec_c.lock().unwrap();
        if method == "ok" {
          let resp: RenderTemplateResponse = decode_postcard(&payload).unwrap();
          g.push(Ok(resp.html));
        } else {
          g.push(Err(String::from_utf8(payload).unwrap()));
        }
        Ok(Vec::new())
      })
    });
    let _p_probe = ctx.provide_named("probe", Arc::new(probe)).unwrap();

    let yml_name = format!("{label}.yml");
    std::fs::write(dir.path().join(&yml_name), yml).unwrap();
    let (fs, _mount) = dir.local_fs();
    let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
      .unwrap()
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_module_root(dir.path())
      .with_allowed_inject([SERVICE_SSR, "probe", "std:template"]);

    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: yml_name, ..Default::default() }, ComponentMap::new(), loader).await.expect("start include");
    inc.settle().await.expect("settle include");

    let results = recorded.lock().unwrap().clone();
    assert_eq!(results.len(), 4, "{label}: expected 4 render_template outcomes, got {results:?}");
    let ok_htmls: Vec<&str> = results.iter().filter_map(|r| r.as_ref().ok().map(String::as_str)).collect();
    let errs: Vec<&str> = results.iter().filter_map(|r| r.as_ref().err().map(String::as_str)).collect();
    assert_eq!(ok_htmls, vec!["<p>hello-tenant-a</p>"], "{label}: tenant_a template must render");
    assert_eq!(errs.len(), 3, "{label}: all 3 cross-tenant renders must fail, got {results:?}");
    for err in errs {
      assert_eq!(err, "TEMPLATE_NOT_FOUND", "{label}: WASM cache error must be redacted to TEMPLATE_NOT_FOUND");
      assert!(!err.contains("tenant_a") && !err.contains("tenant_b"), "{label}: error must not leak namespace paths: {err}");
    }

    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. Fail-closed fiber startup on invalid std:template and std:fs metadata in both intercept and inject.
  let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
  for (case, bad_yml) in [
    ("bad-template-intercept", "- id: c1\n  name: probe-comp\n  intercept:\n    std:template: ../escape\n"),
    ("bad-template-inject-empty", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      namespace: \"\"\n"),
    ("bad-template-inject-type", "- id: c1\n  name: probe-comp\n  inject:\n    std:template: 123\n"),
    ("bad-fs-inject-perm", "- id: c1\n  name: probe-comp\n  inject:\n    std:fs:\n      permissions: bogus_perm\n"),
    ("bad-fs-inject-type", "- id: c1\n  name: probe-comp\n  inject:\n    std:fs: 123\n"),
  ] {
    ran.store(false, std::sync::atomic::Ordering::SeqCst);
    let ran_c = Arc::clone(&ran);
    let comps = ComponentMap::new();
    comps.register(
      "probe-comp",
      Component::new(move |_| {
        ran_c.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yml_name = format!("{case}.yml");
    std::fs::write(dir.path().join(&yml_name), bad_yml).unwrap();
    let (fs, _mount) = dir.local_fs();
    let ctx = Context::new();
    let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: yml_name, ..Default::default() }, comps).await;
    let settled = match inc {
      Ok(inc) => {
        let res = inc.settle().await;
        let _ = inc.dispose().await;
        res.is_err()
      }
      Err(_) => true,
    };
    assert!(settled, "{case}: invalid declarative metadata must fail closed");
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "{case}: component must never execute when metadata is invalid");
    ctx.fiber().dispose().await.unwrap();
  }
}

#[test]
fn kv_zero_ttl_deletes_without_inserting_or_charging_quota_and_list_keys_matches_exact_postcard_varints() {
  // 1. set(..., Some(0)) and increment(..., Some(0)) delete existing keys without inserting expired entries or charging quota.
  let store = KvStore::new().with_max_keys_per_store(1).with_max_total_keys(1);
  store.set("s".into(), "k1".into(), b"41".to_vec(), None).unwrap();
  assert_eq!(store.total_keys(), 1);

  // Store is at max quota (1 key); setting a DIFFERENT key with ttl_ms=0 must succeed without hitting quota.
  store.set("s".into(), "k2".into(), b"ignored".to_vec(), Some(0)).expect("zero-TTL set on missing key must not charge quota");
  assert_eq!(store.total_keys(), 1);
  assert_eq!(store.expiry_heap_len(), 0);

  // increment with ttl_ms=0 on existing key computes next value, deletes the key, and leaves zero entries.
  assert_eq!(store.increment("s".into(), "k1".into(), 1, Some(0)).unwrap(), 42);
  assert_eq!(store.get("s", "k1"), None);
  assert_eq!(store.total_keys(), 0);
  assert_eq!(store.total_bytes(), 0);
  assert_eq!(store.expiry_heap_len(), 0);

  // set with ttl_ms=0 on existing key deletes it cleanly.
  store.set("s".into(), "k1".into(), b"hello".to_vec(), None).unwrap();
  store.set("s".into(), "k1".into(), b"new".to_vec(), Some(0)).unwrap();
  assert_eq!(store.get("s", "k1"), None);
  assert_eq!(store.total_keys(), 0);
  assert_eq!(store.expiry_heap_len(), 0);

  // increment with ttl_ms=0 on non-existent store returns delta without creating entries or charging quota.
  assert_eq!(store.increment("missing".into(), "c".into(), 7, Some(0)).unwrap(), 7);
  assert_eq!(store.total_keys(), 0);

  // 2. Exact postcard varint length framing for 128+ byte keys (2-byte key length varint) and 128+ keys (2-byte Vec length varint).
  let big_store = KvStore::new();
  let long_key = "k".repeat(130);
  big_store.set("long".into(), long_key.clone(), b"1".to_vec(), None).unwrap();
  let exact_long = encode_postcard(&KvListKeysResponse { keys: vec![long_key.clone()] }).unwrap().len();
  assert_eq!(exact_long, 1 + 2 + 130);
  assert_eq!(big_store.list_keys_bounded("long", None, exact_long).unwrap(), vec![long_key]);
  assert!(big_store.list_keys_bounded("long", None, exact_long - 1).is_err());

  let many_store = KvStore::new();
  let mut expected_many = Vec::new();
  for i in 0..130 {
    let k = format!("k{i:03}");
    many_store.set("many".into(), k.clone(), b"v".to_vec(), None).unwrap();
    expected_many.push(k);
  }
  let exact_many = encode_postcard(&KvListKeysResponse { keys: expected_many.clone() }).unwrap().len();
  assert_eq!(exact_many, 2 + 130 * (1 + 4));
  assert_eq!(many_store.list_keys_bounded("many", None, exact_many).unwrap(), expected_many);
  assert!(many_store.list_keys_bounded("many", None, exact_many - 1).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn wasm_fs_scope_confines_policy_rejects_symlink_fs_root_and_does_not_cache_uncanonicalized() {
  let dir = TestProject::new("wasm-fs-confinement");
  let ws_dir = dir.path().join("ws");
  let outside_dir = dir.path().join("outside");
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
  let base_scope = WasmFsScope::new(fs.clone(), ws_url.clone()).expect("WasmFsScope::new");
  assert!(base_scope.fs().policy().is_some(), "WasmFsScope must confine Fs with FsPolicy");

  // 1. Symlinked fs_root (inside, outside, or dangling) must be rejected by sub_scope_async.
  for bad_root in ["link_inside", "link_outside", "link_dangling"] {
    crate::common::assert_err_contains(base_scope.sub_scope_async(bad_root).await, "symlink");
  }

  // 2. Uncanonicalized lazy_root is not marked canonicalized and is not cached in scope_cache;
  //    if replaced with a symlink before creation, subsequent calls must reject it.
  let lazy_sub = base_scope.sub_scope_async("lazy_dir").await.expect("non-existent lazy_dir allowed before creation");
  assert!(!lazy_sub.is_canonicalized(), "non-existent fs_root must not be marked canonicalized");

  let rpc = fs_rpc_service(base_scope.clone());
  let limits = WasmResourceLimits::default();
  let lazy_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_fs_root(Some("swapped_lazy".into()));
  // First call fails (stat on missing file) without caching the uncanonicalized sub-scope.
  let _ = rpc.call_with_context(&lazy_caller, "stat", encode_postcard(&cordis_package_sdk::fs::StatRequest { path: "missing.txt".into() }).unwrap()).await;
  // Now replace swapped_lazy with a symlink pointing outside; because it wasn't cached, the next call must reject it!
  symlink(&outside_dir, ws_dir.join("swapped_lazy")).unwrap();
  let write_err = rpc.call_with_context(&lazy_caller, "write_file", encode_postcard(&FsWriteFileRequest { path: "pwn.txt".into(), data: b"x".to_vec() }).unwrap()).await;
  crate::common::assert_err_contains(write_err, "symlink");
  assert!(!outside_dir.join("pwn.txt").exists());

  // 3. resolve_canonical_for_write rejects dangling symlink leaf directly.
  let real_sub = base_scope.sub_scope_async("real_sub").await.expect("real_sub");
  assert!(real_sub.is_canonicalized());
  let leaf_err = real_sub.resolve_canonical_for_write("dangling_leaf").await.expect_err("dangling symlink leaf must be rejected");
  assert!(leaf_err.contains("dangling symlink"), "unexpected error: {leaf_err}");

  // 4. resolve_canonical_for_write rejects uncanonicalized root when no canonicalized parent_boundary exists.
  let missing_root_url = Url::from_directory_path(dir.path().join("does_not_exist")).unwrap();
  let uncanon_scope = WasmFsScope::new(fs, missing_root_url).expect("uncanonicalized root scope");
  let root_err = uncanon_scope.resolve_canonical_for_write("a.txt").await.expect_err("uncanonicalized root without parent_boundary must fail");
  assert!(root_err.contains("uncanonicalized"), "unexpected error: {root_err}");

  // 5. Real mkdir inside valid sub-scope succeeds via confined LocalFs.
  let valid_caller = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_fs_root(Some("real_sub".into()));
  rpc.call_with_context(&valid_caller, "mkdir", encode_postcard(&FsMkdirRequest { path: "ok_dir".into(), recursive: true }).unwrap()).await.expect("valid mkdir");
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
  tpl_svc.register_template("ok.cordis", "<p>{name}</p>").unwrap();
  tpl_svc.register_template("unknown_fn.cordis", "<p>{secret_internal_host_fn(1)}</p>").unwrap();
  tpl_svc.register_template("loop_limit.cordis", "{#each items as x}{x}{/each}").unwrap();
  tpl_svc.register_template("type_err.cordis", "<p>{1 - \"bad\"}</p>").unwrap();
  tpl_svc.register_template("arith_err.cordis", "<p>{1 / 0}</p>").unwrap();
  let _prov = ctx.provide(Arc::clone(&tpl_svc)).expect("provide TemplateService");

  let rpc = ssr_rpc_service(SsrBridge::new());
  let caller = WasmRpcCallerContext::host().with_context(ctx.clone());

  // 1. Missing template -> exact static "TEMPLATE_NOT_FOUND".
  let missing_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "nope.cordis".into(), props: vec![] }).unwrap()).await.unwrap_err();
  assert_eq!(missing_err, "TEMPLATE_NOT_FOUND");

  // 2. Unknown host function -> static message, must not leak internal function name.
  let fn_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "unknown_fn.cordis".into(), props: vec![] }).unwrap()).await.unwrap_err();
  assert_eq!(fn_err, "template eval error: host function not allowlisted");
  assert!(!fn_err.contains("secret_internal_host_fn"));

  // 3. Loop limit exceeded -> static message without internal limit numbers.
  let mut loop_props: HashMap<String, TemplateValue> = HashMap::new();
  loop_props.insert("items".into(), TemplateValue::List((0..20).map(TemplateValue::Int).collect()));
  let loop_err = rpc
    .call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "loop_limit.cordis".into(), props: encode_postcard(&loop_props).unwrap() }).unwrap())
    .await
    .unwrap_err();
  assert!(loop_err == "template eval error: loop limit exceeded" || loop_err == "template eval error: fuel exhausted", "unexpected loop error: {loop_err}");
  assert!(!loop_err.contains("limit:"));

  // 4. Type mismatch & arithmetic error -> static messages without internal details.
  let type_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "type_err.cordis".into(), props: vec![] }).unwrap()).await.unwrap_err();
  assert_eq!(type_err, "template eval error: type mismatch");
  let arith_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "arith_err.cordis".into(), props: vec![] }).unwrap()).await.unwrap_err();
  assert_eq!(arith_err, "template eval error: arithmetic error");

  // 5. GuestError redaction: malformed postcard & trailing bytes -> static messages.
  let bad_pc_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "ok.cordis".into(), props: vec![0xff, 0xff] }).unwrap()).await.unwrap_err();
  assert_eq!(bad_pc_err, "template props decode error");

  let mut valid_props = encode_postcard(&HashMap::<String, TemplateValue>::new()).unwrap();
  valid_props.push(0xAA);
  let trailing_err = rpc.call_with_context(&caller, "render_template", encode_postcard(&RenderTemplateRequest { template_id: "ok.cordis".into(), props: valid_props }).unwrap()).await.unwrap_err();
  assert_eq!(trailing_err, "template props trailing bytes rejected");

  // 6. Verify render_template runs via spawn_blocking without starving current_thread async tasks.
  // The host function blocks on a sync channel after signaling entry; the sibling async task on
  // the same `current_thread` runtime must make progress while render_template is in flight to
  // release the gate. If render_template ran inline on the executor thread, this would deadlock.
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let entered_tx = std::sync::Mutex::new(Some(entered_tx));
  let release_rx = std::sync::Mutex::new(release_rx);
  tpl_svc.register_host_fn("gate", move |_args| {
    if let Some(tx) = entered_tx.lock().unwrap().take() {
      let _ = tx.send(());
    }
    release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4)).expect("sibling async task must release blocking gate before timeout");
    Ok(TemplateValue::String("released".into()))
  });
  tpl_svc.register_template("gated.cordis", "res={gate()}").unwrap();
  let req_bytes = encode_postcard(&RenderTemplateRequest { template_id: "gated.cordis".into(), props: vec![] }).unwrap();
  let (render_res, sibling_res) = tokio::time::timeout(Duration::from_secs(4), async {
    tokio::join!(rpc.call_with_context(&caller, "render_template", req_bytes), async {
      entered_rx.await.expect("blocking host fn must signal entry while render is in flight");
      release_tx.send(()).expect("sibling async task must release blocking gate");
      123u32
    })
  })
  .await
  .expect("offloaded render_template and sibling task must complete promptly");
  let resp: RenderTemplateResponse = decode_postcard(&render_res.expect("render_template should succeed")).unwrap();
  assert_eq!(resp.html, "res=released");
  assert_eq!(sibling_res, 123);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "ssr", feature = "template", feature = "hmr"))]
#[tokio::test]
async fn optional_template_inject_starts_when_absent_confines_wasm_when_present_and_fails_closed() {
  let dir = crate::common::TestProject::new("opt-tpl-wasm");
  dir.write_file("ok.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "pages/Home.cordis".into(), props: Vec::new() }));
  dir.write_file("cross.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "../tenant_b/Secret.cordis".into(), props: Vec::new() }));
  dir.write_file("direct_b.wasm", build_render_template_wasm(&RenderTemplateRequest { template_id: "tenant_b/Secret.cordis".into(), props: Vec::new() }));

  let yml = r#"
  - id: p-ok
    name: ./ok.wasm
    inject:
      ssr: true
      probe: true
      std:template:
        required: false
        namespace: tenant_a
  - id: p-cross
    name: ./cross.wasm
    inject:
      ssr: true
      probe: true
      std:template:
        required: false
        namespace: tenant_a
  - id: p-direct-b
    name: ./direct_b.wasm
    inject:
      ssr: true
      probe: true
      std:template:
        required: false
        namespace: tenant_a
  "#;
  dir.write_file("cordis.yml", yml);

  let make_probe = |recorded: Arc<Mutex<Vec<Result<String, String>>>>| {
    WasmRpcService::new("probe", move |method, payload| {
      let rec_c = Arc::clone(&recorded);
      let method = method.to_owned();
      Box::pin(async move {
        let mut g = rec_c.lock().unwrap();
        if method == "ok" {
          let resp: RenderTemplateResponse = decode_postcard(&payload).unwrap();
          g.push(Ok(resp.html));
        } else {
          g.push(Err(String::from_utf8(payload).unwrap()));
        }
        Ok(Vec::new())
      })
    })
  };

  let make_loader = || {
    WasmPluginLoader::with_profile(WasmResourceProfile::Minimal)
      .unwrap()
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_module_root(dir.path())
      .with_allowed_inject([SERVICE_SSR, "probe", "std:template"])
  };

  // 1. When `std:template` is absent, WASM plugins with optional scoped `std:template` still start cleanly.
  {
    let ctx = Context::new();
    let (_ssr_bridge, _p_ssr) = crate::common::provide_ssr_bridge(&ctx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let _p_probe = ctx.provide_named("probe", Arc::new(make_probe(Arc::clone(&recorded)))).unwrap();

    let (fs, _mount) = dir.local_fs();
    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), make_loader()).await.expect("start absent");
    inc.settle().await.expect("settle absent must succeed without std:template");

    let results = recorded.lock().unwrap().clone();
    assert_eq!(results.len(), 3, "all 3 plugins must run when optional std:template is absent: {results:?}");
    assert!(results.iter().all(Result::is_err), "renders must fail cleanly when std:template is absent: {results:?}");

    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. When `std:template` is present, tenant_a renders succeed and other namespaces are denied,
  //    and WasmHmr::reload_path preserves the optional confinement metadata across reload.
  {
    let ctx = Context::new();
    let tpl_svc = Arc::new(TemplateService::with_config(TemplateConfig::default()));
    tpl_svc.register_template("tenant_a/pages/Home.cordis", "<p>opt-tenant-a</p>").unwrap();
    tpl_svc.register_template("tenant_b/Secret.cordis", "<p>opt-tenant-b-secret</p>").unwrap();
    let _p_tpl = ctx.provide(Arc::clone(&tpl_svc)).unwrap();
    let (_ssr_bridge, _p_ssr) = crate::common::provide_ssr_bridge(&ctx);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let _p_probe = ctx.provide_named("probe", Arc::new(make_probe(Arc::clone(&recorded)))).unwrap();

    let (fs, _mount) = dir.local_fs();
    let loader = make_loader();
    let inc = Include::start_with_wasm_loader(ctx.clone(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader.clone()).await.expect("start present");
    inc.settle().await.expect("settle present");

    let results = recorded.lock().unwrap().clone();
    assert_eq!(results.len(), 3, "expected 3 render outcomes, got {results:?}");
    let ok_htmls: Vec<&str> = results.iter().filter_map(|r| r.as_ref().ok().map(String::as_str)).collect();
    let errs: Vec<&str> = results.iter().filter_map(|r| r.as_ref().err().map(String::as_str)).collect();
    assert_eq!(ok_htmls, vec!["<p>opt-tenant-a</p>"], "optional tenant_a template must render");
    assert_eq!(errs, vec!["TEMPLATE_NOT_FOUND", "TEMPLATE_NOT_FOUND"], "cross-namespace renders must be denied");

    // Reload `direct_b.wasm` via WasmHmr and confirm confinement to `tenant_a` is preserved.
    let direct_b_path = dir.path().join("direct_b.wasm");
    let active = inc.wasm_plugins().get(&direct_b_path).expect("direct_b active plugin");
    let hmr = WasmHmr::with_defaults(ctx.clone(), loader);
    hmr.register_with_reload_context(&active.path, active.component.clone(), (*active.manifest).clone(), Some(active.observer.clone()), active.reload_context.clone()).unwrap();
    recorded.lock().unwrap().clear();
    // Write a new wasm binary requesting `tenant_b/Secret.cordis` with an extra prop so digest changes.
    std::fs::write(&direct_b_path, build_render_template_wasm(&RenderTemplateRequest { template_id: "tenant_b/Secret.cordis".into(), props: vec![0x00] })).unwrap();
    let ev = hmr.reload_path(&direct_b_path).await;
    assert!(matches!(ev, ReloadEvent::Reloaded { .. }), "expected Reloaded, got: {ev:?}");
    let reloaded_results = recorded.lock().unwrap().clone();
    assert_eq!(reloaded_results, vec![Err("TEMPLATE_NOT_FOUND".to_owned())], "optional std:template confinement must be preserved across WasmHmr reload");

    inc.dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. Malformed optional std:template confinement specs must fail closed during configuration parsing.
  let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
  for (case, bad_yml) in [
    ("bad-opt-tpl-escape", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      namespace: ../tenant_b\n"),
    ("bad-opt-tpl-empty", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      namespace: \"\"\n"),
    ("bad-opt-tpl-missing-ns", "- id: c1\n  name: probe-comp\n  inject:\n    std:template:\n      required: false\n      typo: tenant_a\n"),
  ] {
    ran.store(false, std::sync::atomic::Ordering::SeqCst);
    let ran_c = Arc::clone(&ran);
    let comps = ComponentMap::new();
    comps.register(
      "probe-comp",
      Component::new(move |_| {
        ran_c.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
    );
    let yml_name = format!("{case}.yml");
    std::fs::write(dir.path().join(&yml_name), bad_yml).unwrap();
    let (fs, _mount) = dir.local_fs();
    let ctx = Context::new();
    let failed = match Include::start(ctx.clone(), fs, IncludeConfig { path: yml_name, ..Default::default() }, comps).await {
      Ok(inc) => {
        let res = inc.settle().await;
        let _ = inc.dispose().await;
        res.is_err()
      }
      Err(_) => true,
    };
    assert!(failed, "{case}: malformed optional std:template confinement must fail closed");
    assert!(!ran.load(std::sync::atomic::Ordering::SeqCst), "{case}: component must not execute when optional std:template confinement is invalid");
    ctx.fiber().dispose().await.unwrap();
  }
}

crate::common::mt_test!(native_runtime_fs_root_ceiling_confines_std_fs_and_denies_escapes_or_omitted_root, async {
  // Real WASM component whose `apply` registers `svc_name` via `host::provide` and whose
  // `on-call` forwards `(service="std:fs", method="read_file", payload)` to `host::call`.
  let build_fs_probe_wasm = |svc_name: &str| -> Vec<u8> {
    let svc_hex = crate::common::wasm_helpers::escape_wat_bytes(svc_name.as_bytes());
    let svc_len = svc_name.len();
    let impl_body = format!(
      r#"    (data (i32.const 512) "fs")
      (data (i32.const 528) "read_file")
      (data (i32.const 560) "{svc_hex}")
      (func (export "apply") (param i32 i32) (result i32)
        (call $provide (i32.const 560) (i32.const {svc_len}) (i32.const 256))
        (i32.const 256)
      )
      (func (export "on-event") (param i32 i32 i32 i32) (result i32)
        (i32.store (i32.const 256) (i32.const 0))
        (i32.const 256)
      )
      (func (export "on-call") (param $s_ptr i32) (param $s_len i32) (param $m_ptr i32) (param $m_len i32) (param $p_ptr i32) (param $p_len i32) (result i32)
        (call $call (i32.const 512) (i32.const 2) (i32.const 528) (i32.const 9) (local.get $p_ptr) (local.get $p_len) (i32.const 256))
        (i32.const 256)
      )
      (func (export "dispose"))"#
    );
    crate::common::wasm_helpers::build_guest_component_wasm(crate::common::wasm_helpers::HostImports { call: true, provide: true, emit: false, log: false }, 1, 4096, &impl_body)
  };

  let tmp = crate::common::TestProject::new("native-rt-fs-ceiling");
  let dir = tmp.path();
  std::fs::create_dir_all(dir.join("data")).unwrap();
  std::fs::write(dir.join("data/allowed.txt"), b"confined-ok").unwrap();
  std::fs::write(dir.join("secret.txt"), b"outside-secret").unwrap();
  std::fs::write(dir.join("fs_confined.wasm"), build_fs_probe_wasm("fs_confined")).unwrap();
  std::fs::write(dir.join("fs_unrooted.wasm"), build_fs_probe_wasm("fs_unrooted")).unwrap();

  let cfg_path = dir.join("cordis.yml");
  std::fs::write(
    &cfg_path,
    r#"- id: fs-confined
  name: ./fs_confined.wasm
  inject: ["fs"]
  fs_root: data
  allowed_provides: [fs_confined]
- id: fs-unrooted
  name: ./fs_unrooted.wasm
  inject: ["fs"]
  allowed_provides: [fs_unrooted]
"#,
  )
  .unwrap();

  // 0. By default (wasm_fs_root = None), NativeRuntime denies std:fs access to all WASM plugins.
  let mut default_cfg = WorkerConfig { base_url: Some(dir.to_string_lossy().into_owned()), path: cfg_path.to_string_lossy().into_owned(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  default_cfg.env.no_env = true;
  let default_rt = crate::common::boot_runtime(&default_cfg).await;
  assert_eq!(default_rt.wasm_loader().fs_root(), None, "NativeRuntime must default to no wasm_fs_root ceiling (deny FS by default)");
  let default_confined = default_rt.ctx().service_named::<WasmRpcService>("fs_confined").expect("fs_confined service");
  let default_err =
    default_confined.call("read", encode_postcard(&FsReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.expect_err("default runtime must deny std:fs even with manifest fs_root");
  assert!(default_err.contains("fs_root") || default_err.contains("denied"), "expected default fs denial, got: {default_err}");
  default_rt.shutdown().await;

  // 0b. Explicitly configuring wasm_fs_root = "." must fail closed at boot.
  let mut dot_cfg = default_cfg.clone();
  dot_cfg.wasm_fs_root = Some(".".into());
  crate::common::assert_err_contains(crate::common::try_boot_runtime(&dot_cfg).await, "unconfined workspace root");

  // 1-3. With explicit confined wasm_fs_root = Some("data"), fs-confined works inside data/, escapes fail, and omitted fs_root is denied.
  let mut cfg = default_cfg;
  cfg.wasm_fs_root = Some("data".into());
  let rt = crate::common::try_boot_runtime(&cfg).await.expect("boot NativeRuntime");

  assert_eq!(rt.wasm_loader().fs_root(), Some("data"), "NativeRuntime must configure WasmPluginLoader with explicit confined fs_root");

  let confined_svc = rt.ctx().service_named::<WasmRpcService>("fs_confined").expect("fs_confined service");
  let unrooted_svc = rt.ctx().service_named::<WasmRpcService>("fs_unrooted").expect("fs_unrooted service");

  // 1. Confined plugin reading inside its declared `fs_root: data` succeeds.
  let ok_raw = confined_svc.call("read", encode_postcard(&FsReadFileRequest { path: "allowed.txt".into() }).unwrap()).await.expect("confined std:fs read inside fs_root must succeed");
  let ok_resp: FsReadFileResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!(ok_resp.data, b"confined-ok");

  // 2. Confined plugin attempting to escape `data/` via `../secret.txt` is rejected.
  let esc_err = confined_svc.call("read", encode_postcard(&FsReadFileRequest { path: "../secret.txt".into() }).unwrap()).await.expect_err("path escape outside fs_root must be rejected");
  assert!(!esc_err.contains("outside-secret"), "escape error must not leak file contents: {esc_err}");

  // 3. Plugin that omits `fs_root` is denied `std:fs` access even with `inject: [std:fs]`.
  let denied_err = unrooted_svc.call("read", encode_postcard(&FsReadFileRequest { path: "data/allowed.txt".into() }).unwrap()).await.expect_err("omitted fs_root must deny std:fs access");
  assert!(denied_err.contains("fs_root") || denied_err.contains("denied"), "expected fs_root denial, got: {denied_err}");

  rt.shutdown().await;
});

#[cfg(all(feature = "ssr", feature = "template"))]
crate::common::mt_test!(ssr_render_template_redacts_cancelled_and_cancels_blocking_task_on_drop, async {
  // 1. Verify centralized TemplateError::redacted_message() for Cancelled.
  assert_eq!(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()).redacted_message(), "template eval error: cancelled");

  // 2. Verify dropping an in-flight render_template future triggers RAII CancelOnDrop and halts
  // the blocking template VM early rather than running all 500 iterations.
  let ctx = cordis_core::Context::new();
  let tpl = Arc::new(TemplateService::with_config(TemplateConfig::default()));
  let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
  let entered_tx = std::sync::Mutex::new(Some(entered_tx));
  let release_rx = std::sync::Mutex::new(release_rx);
  let calls_fn = Arc::clone(&calls);
  tpl.register_host_fn("step", move |_args| {
    let idx = calls_fn.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    if idx == 0 {
      if let Some(tx) = entered_tx.lock().unwrap().take() {
        let _ = tx.send(());
      }
      release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4)).expect("test must release cancel barrier before timeout");
    }
    Ok(TemplateValue::Int(idx as i64))
  });
  tpl.register_template("loop.cordis", "{#each items as a}{step(a)}{/each}").unwrap();
  tpl.register_template("ok.cordis", "hi {name}").unwrap();
  let _prov = ctx.provide(Arc::clone(&tpl)).expect("provide TemplateService");

  let rpc = ssr_rpc_service(SsrBridge::new());
  let caller = WasmRpcCallerContext::host().with_context(ctx);

  let mut loop_props: HashMap<String, TemplateValue> = HashMap::new();
  loop_props.insert("items".into(), TemplateValue::List((0..500).map(TemplateValue::Int).collect()));
  let payload = encode_postcard(&RenderTemplateRequest { template_id: "loop.cordis".into(), props: encode_postcard(&loop_props).unwrap() }).unwrap();

  // Synchronize deterministically into the active render, abort/drop the future so CancelOnDrop
  // flips the cancel flag, then release the barrier and confirm the loop terminated early.
  let handle = tokio::spawn({
    let rpc = rpc.clone();
    let caller = caller.clone();
    async move { rpc.call_with_context(&caller, "render_template", payload).await }
  });
  tokio::time::timeout(Duration::from_secs(4), entered_rx).await.expect("timed out waiting for render_template to enter host fn").expect("entered_tx dropped before signaling");
  handle.abort();
  let join_err = handle.await.expect_err("aborted render_template task must fail with cancellation");
  assert!(join_err.is_cancelled(), "expected JoinError::is_cancelled(), got: {join_err}");
  let _ = release_tx.send(());

  // Subsequent normal render still succeeds cleanly on the same service, and the cancelled loop
  // must have stopped far short of 500 iterations.
  let mut ok_props: HashMap<String, TemplateValue> = HashMap::new();
  ok_props.insert("name".into(), TemplateValue::String("cordis".into()));
  let ok_payload = encode_postcard(&RenderTemplateRequest { template_id: "ok.cordis".into(), props: encode_postcard(&ok_props).unwrap() }).unwrap();
  let raw = rpc.call_with_context(&caller, "render_template", ok_payload).await.expect("render_template should succeed after prior cancelled render");
  let resp: RenderTemplateResponse = decode_postcard(&raw).unwrap();
  assert_eq!(resp.html, "hi cordis");
  let executed = calls.load(std::sync::atomic::Ordering::Acquire);
  assert!((1..=2).contains(&executed), "CancelOnDrop must halt blocking VM early instead of running all 500 iterations, observed {executed} step() calls");
});

#[cfg(feature = "server")]
#[tokio::test]
async fn server_rpc_route_prefix_isolation_blocks_reserved_traversal_and_unscoped_paths() {
  let limits = WasmResourceLimits { max_routes_per_plugin: 4, ..WasmResourceLimits::default() };
  let plugin = WasmRpcCallerContext::for_plugin(10, Arc::new(HashSet::new()), &limits);
  let host = WasmRpcCallerContext::host();

  // 1. Default registry blocks reserved /hmr (case-insensitive) and malformed/traversal paths for plugins.
  let reg = ServerRouteRegistry::new();
  let rpc = server_rpc_service(reg.clone());

  for bad_path in ["/hmr", "/hmr/events", "/hmr/client.js", "/HMR/reload", "/api/../hmr", "/api/%2e%2e/hmr", "api/no-leading-slash", "/api?q=1", "/api#frag", "/api\0null", ""] {
    let req = RegisterRouteRequest { method: "GET".into(), path: bad_path.into(), event_name: "on_req".into() };
    let err = rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.expect_err(&format!("expected plugin path {bad_path:?} to be rejected"));
    assert!(err.contains("reserved") || err.contains("invalid") || err.contains("traversal") || err.contains("percent-encoded"), "unexpected error for {bad_path:?}: {err}");
  }

  // Host callers remain exempt from plugin route prefix restrictions.
  let host_req = RegisterRouteRequest { method: "GET".into(), path: "/hmr/custom".into(), event_name: "on_hmr".into() };
  let host_raw = rpc.call_with_context(&host, "register_route", encode_postcard(&host_req).unwrap()).await.expect("host caller allowed");
  let host_resp: RegisterRouteResponse = decode_postcard(&host_raw).unwrap();
  assert!(host_resp.route_id > 0);
  rpc.call_with_context(&host, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: host_resp.route_id }).unwrap()).await.expect("unregister host route");

  // 2. Explicit allowed_prefixes enforces segment-boundary isolation.
  let scoped = ServerRouteRegistry::new().with_allowed_route_prefixes(["/plugins/"]).with_reserved_route_prefixes(["/hmr", "/internal"]);
  let scoped_rpc = server_rpc_service(scoped.clone());

  // Allowed exact prefix and subpath.
  for good in ["/plugins", "/plugins/hello", "/plugins/v1/status"] {
    let req = RegisterRouteRequest { method: "GET".into(), path: good.into(), event_name: "on_req".into() };
    let raw = scoped_rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.unwrap_or_else(|e| panic!("expected {good:?} to be allowed: {e}"));
    let resp: RegisterRouteResponse = decode_postcard(&raw).unwrap();
    scoped_rpc.call_with_context(&plugin, "unregister_route", encode_postcard(&UnregisterRouteRequest { route_id: resp.route_id }).unwrap()).await.expect("cleanup route");
  }

  // Rejected: sibling prefix without segment boundary, outside prefix, reserved prefix.
  for denied in ["/plugins-evil/foo", "/other", "/internal/health", "/hmr/events"] {
    let req = RegisterRouteRequest { method: "GET".into(), path: denied.into(), event_name: "on_req".into() };
    let err = scoped_rpc.call_with_context(&plugin, "register_route", encode_postcard(&req).unwrap()).await.unwrap_err();
    assert!(err.contains("reserved") || err.contains("allowed route prefixes"), "unexpected error for {denied:?}: {err}");
  }

  // 3. Fiber disposal cleans up routes via OwnedBridgeTable and frees quota.
  let child_ctx = Context::new();
  let limits_one = WasmResourceLimits { max_routes_per_plugin: 1, ..WasmResourceLimits::default() };
  let fcaller = WasmRpcCallerContext::for_plugin(77, Arc::new(HashSet::new()), &limits_one).with_context(child_ctx.clone());

  let req = RegisterRouteRequest { method: "GET".into(), path: "/plugins/owned".into(), event_name: "on_req".into() };
  scoped_rpc.call_with_context(&fcaller, "register_route", encode_postcard(&req).unwrap()).await.expect("register owned route");
  assert_eq!(scoped.route_count(), 1);

  // Quota of 1 blocks a second registration while fiber is active.
  let req2 = RegisterRouteRequest { method: "GET".into(), path: "/plugins/second".into(), event_name: "on_req".into() };
  let quota_err = scoped_rpc.call_with_context(&fcaller, "register_route", encode_postcard(&req2).unwrap()).await.expect_err("quota exceeded");
  assert!(quota_err.contains("route limit exceeded"), "got: {quota_err}");

  // Disposing the fiber automatically removes the route and decrements owner count.
  child_ctx.fiber().dispose().await.expect("dispose child fiber");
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

  let ctx = Context::new();
  let http = Arc::new(Http::register(&ctx, HttpConfig::default()).expect("register Http"));
  let policy = WasmHttpPolicy { block_private_ips: false, allow_loopback: true, max_redirects: 0, default_timeout_ms: 5_000, max_timeout_ms: 5_000 };
  // Cap cumulative upload bytes at 1024 bytes.
  let rpc = http_client_rpc_service_with_upload_limit(http, policy, 1024);

  let host_rule = format!("http://{addr}");
  let matcher = Arc::new(OutboundHostMatcher::compile([host_rule.as_str()]).unwrap());
  let limits = WasmResourceLimits { max_open_http_streams: 1, max_payload_bytes: 512, ..WasmResourceLimits::default() };
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(matcher);

  let open_req = HttpStreamRequestOpenRequest { method: "POST".into(), url: format!("http://{addr}/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
  let open_raw = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("open upload stream");
  let open_resp: HttpStreamRequestOpenResponse = decode_postcard(&open_raw).unwrap();

  // Two 400-byte chunks (800 <= 1024) succeed.
  for _ in 0..2 {
    let write_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'a'; 400] };
    let raw = rpc.call_with_context(&caller, "stream_write", encode_postcard(&write_req).unwrap()).await.expect("chunk within cumulative limit");
    let resp: HttpStreamWriteResponse = decode_postcard(&raw).unwrap();
    assert_eq!(resp.written, 400);
  }

  // Third 300-byte chunk pushes cumulative total to 1100 > 1024 -> rejected & stream aborted.
  let over_req = HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![b'b'; 300] };
  let err = rpc.call_with_context(&caller, "stream_write", encode_postcard(&over_req).unwrap()).await.expect_err("cumulative upload limit must reject");
  assert!(err.contains("exceeds maximum cumulative upload size"), "got: {err}");

  // Stream was removed and owner slot freed: subsequent write sees unknown stream_id, and a new stream can open immediately.
  let stale_err = rpc
    .call_with_context(&caller, "stream_write", encode_postcard(&HttpStreamWriteRequest { stream_id: open_resp.stream_id, chunk: vec![1] }).unwrap())
    .await
    .expect_err("aborted stream must be gone");
  assert!(stale_err.contains("not found or already closed"), "got: {stale_err}");

  let open_raw2 = rpc.call_with_context(&caller, "stream_request_open", encode_postcard(&open_req).unwrap()).await.expect("quota slot must be released after abort");
  let open_resp2: HttpStreamRequestOpenResponse = decode_postcard(&open_raw2).unwrap();
  assert_ne!(open_resp2.stream_id, open_resp.stream_id);

  server_task.abort();
});

#[tokio::test]
async fn fs_read_dir_enforces_entry_count_and_payload_byte_caps() {
  let tmp = TestProject::new("fs-readdir-cap");
  let sub = tmp.path().join("sub");
  std::fs::create_dir_all(&sub).unwrap();
  for i in 0..10 {
    std::fs::write(sub.join(format!("entry_{i:02}.txt")), b"x").unwrap();
  }

  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url.clone()).unwrap();
  let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
  let scope = WasmFsScope::new(fs, root_url).expect("create WasmFsScope");

  // 1. Entry count cap of 5 rejects directory with 10 entries.
  let rpc_5 = fs_rpc_service_with_max_dir_entries(scope.clone(), 5);
  let wide_caller =
    WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits { max_payload_bytes: 64 * 1024, ..WasmResourceLimits::default() }).with_fs_root(Some("sub".into()));
  let req = encode_postcard(&FsReadDirRequest { path: "/".into() }).unwrap();
  let err_count = rpc_5.call_with_context(&wide_caller, "read_dir", req.clone()).await.expect_err("must reject > 5 entries");
  assert!(err_count.contains("exceeds maximum allowed (5 entries)"), "got: {err_count}");

  // 2. Payload byte cap rejects when total entry name bytes exceed caller.max_payload_bytes().
  let rpc_10 = fs_rpc_service_with_max_dir_entries(scope, 10);
  let tight_caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &WasmResourceLimits { max_payload_bytes: 32, ..WasmResourceLimits::default() }).with_fs_root(Some("sub".into()));
  let err_bytes = rpc_10.call_with_context(&tight_caller, "read_dir", req.clone()).await.expect_err("must reject over payload bytes");
  assert!(err_bytes.contains("exceeds maximum allowed"), "got: {err_bytes}");

  // 3. Within both caps succeeds and returns all 10 entries.
  let ok_raw = rpc_10.call_with_context(&wide_caller, "read_dir", req).await.expect("within caps");
  let ok_resp: FsReadDirResponse = decode_postcard(&ok_raw).unwrap();
  assert_eq!(ok_resp.entries.len(), 10);
}

#[tokio::test]
async fn wasm_fs_scope_invalid_url_and_native_runtime_boot_propagates_error() {
  let tmp = TestProject::new("fs-scope-err");
  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url).unwrap();

  // Direct WasmFsScope::new rejects invalid locations (e.g. query/fragment in root URL).
  let bad_url = Url::parse("file:///tmp/invalid?query=1").unwrap();
  let scope_err = WasmFsScope::new(fs, bad_url).err().expect("query/fragment in root URL must fail").to_string();
  assert!(scope_err.contains("query") || scope_err.contains("fragment") || scope_err.contains("root"), "unexpected WasmFsScope error: {scope_err}");

  // NativeRuntime::boot_with_env propagates invalid base_url/root errors.
  let cfg_path = tmp.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let mut cfg = WorkerConfig { base_url: Some("not-a-valid-root:///%%%".into()), path: cfg_path.to_string_lossy().into_owned(), ..WorkerConfig::default() };
  cfg.env.no_env = true;
  let penv = BTreeMap::new();
  let boot_err = crate::common::try_boot_runtime_with_env(&cfg, Some(&penv)).await.err().expect("invalid base_url must fail").to_string();
  assert!(boot_err.contains("base directory") || boot_err.contains("invalid"), "unexpected boot error: {boot_err}");
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_bridge_indexed_head_and_slot_ordering_quotas_and_fiber_cleanup() {
  let (bridge, rpc) = crate::common::ssr_rpc_pair();

  let fiber1 = Context::new();
  let fiber2 = Context::new();

  let limits = WasmResourceLimits { max_head_hooks_per_plugin: 2, ..WasmResourceLimits::default() };
  let p1 = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_context(fiber1.clone());
  let p2 = WasmRpcCallerContext::for_plugin(2, Arc::new(HashSet::new()), &limits).with_context(fiber2.clone());

  // Register head hooks out of priority order: p1(20), p2(5), p1(5).
  rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h1".into(), priority: 20 }).unwrap()).await.unwrap();
  rpc.call_with_context(&p2, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h2".into(), priority: 5 }).unwrap()).await.unwrap();
  rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h3".into(), priority: 5 }).unwrap()).await.unwrap();

  // O(1) quota check: p1 already has 2 head hooks, so a 3rd must fail.
  let quota_err = rpc.call_with_context(&p1, "register_head_hook", encode_postcard(&RegisterHeadHookRequest { event_name: "h4".into(), priority: 1 }).unwrap()).await.expect_err("quota exceeded");
  assert!(quota_err.contains("head hook limit exceeded"), "got: {quota_err}");

  // Register slot providers across "sidebar" and "footer" out of priority order.
  rpc
    .call_with_context(
      &p1,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_late".into()), priority: 10 }).unwrap(),
    )
    .await
    .unwrap();
  rpc
    .call_with_context(
      &p2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "sidebar".into(), source: SlotProviderSource::Text("sb_early".into()), priority: 1 }).unwrap(),
    )
    .await
    .unwrap();
  rpc
    .call_with_context(
      &p2,
      "register_slot_provider",
      encode_postcard(&RegisterSlotProviderRequest { slot_name: "footer".into(), source: SlotProviderSource::Text("ft_only".into()), priority: 0 }).unwrap(),
    )
    .await
    .unwrap();

  // Indexed lookup renders lowest-priority provider for each slot_name independently.
  assert_eq!(bridge.render_slot("sidebar", &[]).await.as_deref(), Some("sb_early"));
  assert_eq!(bridge.render_slot("footer", &[]).await.as_deref(), Some("ft_only"));
  assert_eq!(bridge.head_hook_count(), 3);
  assert_eq!(bridge.slot_provider_count(), 3);

  // Disposing fiber1 removes all of p1's head hooks and slot providers cleanly.
  fiber1.fiber().dispose().await.expect("dispose fiber1");
  assert_eq!(bridge.head_hook_count(), 1);
  assert_eq!(bridge.slot_provider_count(), 2);
  assert_eq!(bridge.render_slot("sidebar", &[]).await.as_deref(), Some("sb_early"));
  assert_eq!(bridge.render_slot("footer", &[]).await.as_deref(), Some("ft_only"));

  // Disposing fiber2 cleans up the remaining entries.
  fiber2.fiber().dispose().await.expect("dispose fiber2");
  assert_eq!(bridge.head_hook_count(), 0);
  assert_eq!(bridge.slot_provider_count(), 0);
  assert!(bridge.render_slot("sidebar", &[]).await.is_none());
}

#[test]
fn config_direct_deserializer_handles_camel_case_and_nested_values() {
  // Exercise direct ConfigValue deserialization through parse_decl_wasm_manifest (limits uses camelCase->snake_case + null skipping)
  // and verify public normalize_config_keys remains functional.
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

  let manifest = parse_decl_wasm_manifest(&decl).expect("direct ConfigValue deserialization of manifest");
  let limits = manifest.limits.expect("limits");
  assert_eq!(limits.max_memory_bytes, Some(2_097_152));
  assert_eq!(limits.max_payload_bytes, Some(8192));
  assert_eq!(limits.max_active_timers, Some(4));
  assert_eq!(limits.max_instances, None);
  // WASI env keys must NOT be camelCase-lowercased.
  let wasi = manifest.wasi.expect("wasi");
  assert_eq!(wasi.env.get("APP_MODE").map(String::as_str), Some("prod"));

  // Public normalize_config_keys remains available and functional.
  let norm = normalize_config_keys(&decl);
  assert!(norm.as_object().is_some_and(|m| m.iter().any(|(k, _)| k == "limits")));
}

#[tokio::test]
async fn include_accepts_typed_wasm_manifests_and_enforces_signed_sidecar_immutability() {
  let tmp = TestProject::new("typed-manifest");
  let wasm_bytes = crate::common::build_static_plugin_wasm(&[], b"ok");
  let wasm_path = tmp.path().join("demo.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  tmp.write_file("cordis.yml", "- id: p1\n  name: ./demo.wasm\n");

  let root_url = Url::from_directory_path(tmp.path()).unwrap();
  let fs = Fs::with_base_url(root_url).unwrap();
  let _guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();

  let loader = crate::common::allow_unsigned_wasm_loader().with_module_root(tmp.path());

  // 1. Direct typed WasmPluginManifest via IncludeConfig::with_wasm_manifests boots cleanly without JSON round-trip.
  let mut manifest = WasmPluginManifest::new("demo");
  manifest.inject.insert("logger".into());
  manifest.allowed_events.insert("app:hello".into());

  let mut typed_manifests = HashMap::new();
  typed_manifests.insert("./demo.wasm".into(), manifest);

  let ctx = Context::new();
  let inc_cfg = IncludeConfig { path: "cordis.yml".into(), wasm_manifests: typed_manifests, ..Default::default() };
  let inc = Include::start_with_wasm_loader(ctx, fs.clone(), inc_cfg, ComponentMap::new(), loader).await.expect("typed manifest must load");
  inc.settle().await.expect("settle typed manifest plugin");
  assert_eq!(inc.wasm_plugins().all().len(), 1);
  inc.dispose().await.expect("dispose");

  // 2. Signed sidecar immutability is still enforced even when preloaded/inline fields attempt to override it.
  let mut signed_sidecar = WasmPluginManifest::new("demo");
  signed_sidecar.allowed_events.insert("safe:event".into());
  let kp = cordis_integrity::MlDsa65Keypair::generate().unwrap();
  crate::common::sign_manifest_in_place(&kp, &mut signed_sidecar, &wasm_bytes);
  tmp.write_file("demo.wasm.postcard", postcard::to_allocvec(&signed_sidecar).unwrap());
  tmp.write_file("cordis.yml", "- id: p1\n  name: ./demo.wasm\n  events:\n    - evil:event\n");

  let err = Include::start(Context::new(), fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new()).await.err().expect("tampering signed sidecar must fail");
  assert!(matches!(err, IncludeError::Host(ref h) if h.code == "INVALID_WASM_MANIFEST" && h.message.contains("signed sidecar")), "got: {err:?}");
}

#[cfg(feature = "hmr")]
crate::common::mt_test!(hmr_sse_stream_encodes_reload_events_with_wire_envelope, async {
  let ctx = Context::new();
  let loader = crate::common::allow_unsigned_wasm_loader();
  let hmr = WasmHmr::with_defaults(ctx, loader);
  let ctrl = HmrHttpControl::new(hmr.clone());
  let token = ctrl.auth_token().to_owned();
  let client = crate::common::HmrTestClient::new(&ctrl);

  let resp_js = client.send("GET", HMR_CLIENT_ROUTE, &[("host", "127.0.0.1:3000")], &[]).await;
  assert_eq!(resp_js.status, 200);
  let cookie_token = resp_js.headers.get("set-cookie").unwrap().split(';').next().unwrap().trim().strip_prefix(&format!("{HMR_SESSION_COOKIE_NAME}=")).unwrap().to_owned();
  assert_ne!(cookie_token, token);

  let cookie_hdr = format!("{HMR_SESSION_COOKIE_NAME}={cookie_token}");
  let mut resp = client.send("GET", HMR_EVENTS_ROUTE, &[("host", "127.0.0.1:3000"), ("cookie", &cookie_hdr)], &[]).await;
  assert_eq!(resp.status, 200);

  let _ = hmr.publish_custom_event("ui:refresh", "v2").expect("publish custom event");

  let mut sse = crate::common::SseBodyStream::from_response(&mut resp);
  let mut collected = String::new();
  for _ in 0..2 {
    collected.push_str(&sse.next_chunk().await);
  }

  assert!(collected.contains("event: connected\n"), "missing connected event: {collected}");
  assert!(collected.contains("\"type\":\"connected\""), "missing connected payload: {collected}");
  assert!(collected.contains("event: custom\n"), "missing custom event: {collected}");
  assert!(collected.contains("\"event\":\"ui:refresh\""), "missing custom event field: {collected}");
  assert!(collected.contains("\"payload\":\"v2\""), "missing custom payload field: {collected}");
  assert!(collected.contains("\"seq\":"), "missing seq field: {collected}");
  hmr.dispose();
});

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_store_per_bucket_concurrency_lazy_ttl_and_cross_store_quota_purge() {
  // 1. Multi-threaded concurrent reads/writes across independent store buckets.
  let store = KvStore::new();
  for s in 0..8 {
    let sname = format!("store_{s}");
    for k in 0..32 {
      store.set(sname.clone(), format!("k_{k:02}"), format!("v_{s}_{k}").into_bytes(), None).unwrap();
    }
  }

  let mut handles = Vec::new();
  for t in 0..8 {
    let st = store.clone();
    handles.push(std::thread::spawn(move || {
      let sname = format!("store_{t}");
      for _ in 0..200 {
        let keys = st.list_keys(&sname, Some("k_1"));
        assert_eq!(keys.len(), 10);
        assert!(keys.windows(2).all(|w| w[0] < w[1]), "keys must stay strictly sorted");
        let val = st.get(&sname, "k_00").expect("present");
        assert_eq!(val, format!("v_{t}_0").into_bytes());
        assert!(st.exists(&sname, "k_31"));
      }
      // Also mutate own bucket concurrently with other buckets' reads.
      st.set(sname.clone(), "k_extra".into(), b"ok".to_vec(), None).unwrap();
      assert_eq!(st.get(&sname, "k_extra").as_deref(), Some(b"ok".as_slice()));
    }));
  }
  for h in handles {
    h.join().expect("worker thread must not panic");
  }

  // 2. Lazy TTL=0 expiry and increment TTL preservation.
  let ttl_store = KvStore::new();
  ttl_store.set("ttl".into(), "zero".into(), b"gone".to_vec(), Some(0)).unwrap();
  assert!(ttl_store.get("ttl", "zero").is_none());
  assert!(!ttl_store.exists("ttl", "zero"));
  assert!(ttl_store.list_keys("ttl", None).is_empty());

  ttl_store.set("ttl".into(), "counter".into(), b"10".to_vec(), Some(80)).unwrap();
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 5, None).unwrap(), 15);
  assert_eq!(ttl_store.get("ttl", "counter").as_deref(), Some(b"15".as_slice()));
  ttl_store.advance_clock(Duration::from_millis(110));
  assert!(ttl_store.get("ttl", "counter").is_none(), "increment must preserve existing TTL");
  // Incrementing an expired key treats it as fresh (0 + delta).
  assert_eq!(ttl_store.increment("ttl".into(), "counter".into(), 3, None).unwrap(), 3);

  // 3. Global quota cross-store purge fallback:
  // Fill store_a up to global key quota (2 keys) with a short TTL, advance virtual clock past expiry, then write to store_b.
  let quota_store = KvStore::new().with_max_keys_per_store(2).with_max_total_keys(2).with_max_bytes_per_store(1024).with_max_total_bytes(1024);
  quota_store.set("store_a".into(), "a1".into(), b"1".to_vec(), Some(25)).unwrap();
  quota_store.set("store_a".into(), "a2".into(), b"2".to_vec(), Some(25)).unwrap();
  // Immediately, store_b is blocked by global key quota (2).
  let full_err = quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).expect_err("global quota must block");
  assert!(full_err.contains("global key limit exceeded"), "got: {full_err}");

  // After store_a's TTL expires, store_b's write triggers cross-store purge fallback and succeeds.
  quota_store.advance_clock(Duration::from_millis(50));
  quota_store.set("store_b".into(), "b1".into(), b"3".to_vec(), None).expect("cross-store purge fallback must reclaim expired keys");
  assert_eq!(quota_store.get("store_b", "b1").as_deref(), Some(b"3".as_slice()));

  // 4. RPC integration check for list_keys_prefix & increment over kv_rpc_service.
  let rpc = kv_rpc_service(quota_store);
  let allowed: Arc<HashSet<String>> = Arc::new(["store_b".to_string()].into_iter().collect());
  let caller = WasmRpcCallerContext::for_plugin(9, Arc::new(HashSet::new()), &WasmResourceLimits::default()).with_allowed_kv_stores(allowed);

  rpc.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "store_b".into(), key: "b2".into(), value: b"10".to_vec() }).unwrap()).await.unwrap();
  let inc_raw = rpc.call_with_context(&caller, "increment", encode_postcard(&KvIncrementRequest { store: "store_b".into(), key: "b2".into(), delta: 7, ttl_ms: None }).unwrap()).await.unwrap();
  let inc_resp: KvIncrementResponse = decode_postcard(&inc_raw).unwrap();
  assert_eq!(inc_resp.value, 17);

  let pref_raw = rpc.call_with_context(&caller, "list_keys_prefix", encode_postcard(&KvListKeysPrefixRequest { store: "store_b".into(), prefix: "b".into() }).unwrap()).await.unwrap();
  let pref_resp: KvListKeysResponse = decode_postcard(&pref_raw).unwrap();
  assert_eq!(pref_resp.keys, vec!["b1", "b2"]);
}

#[tokio::test]
async fn signed_wasm_boot_uses_prevalidated_manifests_and_async_loader_init() {
  // 1. WasmSpawnerState initializes loader off-thread via OnceCell without holding std::sync::Mutex.
  let spawner = WasmSpawnerState::new(None, None, Arc::new(HashMap::new()));
  let (l1, l2) = tokio::join!(spawner.ensure_loader_async(), spawner.ensure_loader_async());
  let (l1, l2) = (l1.expect("async loader init 1"), l2.expect("async loader init 2"));
  assert_eq!(l1.limits(), l2.limits());
  assert_eq!(spawner.loader().expect("cached sync loader").limits(), l1.limits());

  // 2. Signed WASM plugin with signed sidecar manifest boots cleanly via single-pass verified bytes & prevalidated manifest.
  let dir = TestProject::new("signed-single-pass-boot");
  let kp = MlDsa65Keypair::generate().expect("generate ML-DSA-65 keypair");
  let wasm_bytes = build_static_plugin_wasm(&[], &[]);
  let wasm_path = dir.path().join("signed_plug.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let mut manifest = WasmPluginManifest::new("signed-boot-plug").with_profile(WasmResourceProfile::Standard);
  let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("signed-boot-plug".into()), Some(&manifest)).expect("sign wasm");
  manifest = manifest.with_signature(env);
  dir.write_file("signed_plug.wasm.postcard", encode_postcard(&manifest).unwrap());

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: signed-boot-plug\n  name: ./signed_plug.wasm\n").unwrap();

  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), extra_trust_keys: &[kp.public_key().clone()], ..Default::default() })
      .await
      .expect("signed plugin must boot cleanly");
  let active = rt.include().wasm_plugins().all();
  assert_eq!(active.len(), 1);
  assert_eq!(active[0].manifest.name, "signed-boot-plug");
  assert_eq!(active[0].signer_key_id, Some(kp.public_key().key_id()));
  rt.shutdown().await;
}

#[test]
fn inline_allowed_events_alias_and_deep_config_recursion_guard() {
  // 1. allowedEvents camelCase alias is preserved alongside allowed_events / events.
  let decl = cfg_val!({ "id": "camel-plug", "name": "./camel.wasm", "allowedEvents": ["user.created", "order.paid"] });
  let manifest = parse_decl_wasm_manifest(&decl).expect("parse decl manifest with allowedEvents");
  assert!(manifest.allowed_events.contains("user.created"));
  assert!(manifest.allowed_events.contains("order.paid"));

  // 2. Declarative WASI HTTP route parser validates method and path.
  let valid_routes = parse_decl_wasi_http_routes(&crate::common::obj([(
    "routes",
    ConfigValue::Array(vec![cfg_val!("/health"), cfg_val!("POST /items"), crate::common::cfg_val!({ "method": "put", "path": "/items/1", "maxBodyBytes": 4096 })]),
  )]))
  .expect("valid declarative routes");
  assert_eq!(valid_routes.len(), 3);
  assert_eq!((valid_routes[0].method.as_str(), valid_routes[0].path.as_str()), ("GET", "/health"));
  assert_eq!((valid_routes[1].method.as_str(), valid_routes[1].path.as_str()), ("POST", "/items"));
  assert_eq!((valid_routes[2].method.as_str(), valid_routes[2].path.as_str(), valid_routes[2].max_body_bytes), ("PUT", "/items/1", 4096));

  crate::common::assert_err_contains(parse_decl_wasi_http_routes(&crate::common::cfg_val!({ "routes": "NOPE /bad" })), "NOPE");
  crate::common::assert_err_contains(parse_decl_wasi_http_routes(&crate::common::cfg_val!({ "routes": "GET relative/path" })), "/");

  // 3. Deeply nested ConfigValue (> MAX_EVAL_DEPTH) fails cleanly instead of overflowing the stack.
  let mut deep = cfg_val!("leaf");
  for _ in 0..80 {
    deep = ConfigValue::object(vec![("nested".into(), deep)]);
  }
  let err = parse_fs_intercept(&deep).expect_err("deeply nested config must fail depth check");
  assert!(err.to_string().contains("depth"), "unexpected error: {err}");
  let dumped = dump_yaml(&deep);
  assert!(!dumped.is_empty());
}

#[cfg(all(feature = "server", feature = "hmr"))]
#[tokio::test]
async fn declarative_wasi_http_routes_mount_at_startup_and_rebind_on_hmr_reload() {
  use crate::common::send_raw_http_get as http_get;

  let dir = TestProject::new("decl-wasi-http-hmr");
  let wasm_path = dir.path().join("handler.wasm");
  std::fs::write(&wasm_path, build_wasi_http_responder_wasm(200, "wasi-hello-v1")).unwrap();
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n  routes:\n    - \"GET /wasi-hello\"\n")
    .unwrap();

  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot runtime with declarative WASI HTTP route");
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").expect("server active").port();

  let resp_v1 = http_get(port, "/wasi-hello").await;
  assert!(resp_v1.starts_with("HTTP/1.1 200") && resp_v1.contains("wasi-hello-v1"), "unexpected v1 response: {resp_v1:?}");

  // Register active plugin in WasmHmr, overwrite artifact with v2, and reload.
  let hmr = WasmHmr::with_defaults(rt.ctx().clone(), rt.wasm_loader().clone());
  for p in rt.include().wasm_plugins().all() {
    hmr.register_with_reload_context(p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context).expect("register for hmr");
  }
  std::fs::write(&wasm_path, build_wasi_http_responder_wasm(200, "wasi-hello-v2")).unwrap();
  let ev = hmr.reload_path(&wasm_path).await;
  assert!(matches!(ev, ReloadEvent::Reloaded { replaced_fibers: 1, .. }), "expected Reloaded, got {ev:?}");

  let resp_v2 = http_get(port, "/wasi-hello").await;
  assert!(resp_v2.starts_with("HTTP/1.1 200") && resp_v2.contains("wasi-hello-v2"), "unexpected v2 response after HMR reload: {resp_v2:?}");

  rt.shutdown().await;
}

#[cfg(feature = "http")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wasm_std_http_bridge_is_isolated_from_host_http_credentials_and_interceptors() {
  use cordis_cli::{NativeRuntime, WorkerConfig, build_logger, decode_postcard, encode_postcard};
  use cordis_package_wasm::wire::services::http::{HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse};

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo server");
  let addr = listener.local_addr().unwrap();
  let server_task = tokio::spawn(async move {
    while let Ok((mut sock, _)) = listener.accept().await {
      tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
        let body = req_text.as_bytes();
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.write_all(body).await;
        let _ = sock.shutdown().await;
      });
    }
  });

  let dir = TestProject::new("wasm-http-bridge-isolation");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    concat!(
      "- id: host-http\n", "  name: \"@cordisjs/http\"\n", "  config:\n", "    allow_loopback: true\n", "    block_private_ips: false\n", "    headers:\n", "      ops:\n",
      "        - - Authorization\n", "          - Set: \"Bearer host-secret-token\"\n", "        - - x-host-default\n", "          - Set: \"host-only-value\"\n",
    ),
  )
  .unwrap();

  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), allow_loopback_http: true, ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot runtime with authenticated @cordisjs/http");

  // Also attach a host Http interceptor on a derived host context to verify host interceptors apply to host Http only.
  let intercepted_ctx = rt.ctx().intercept::<Http>(HttpConfig::new().header("x-host-intercept", "secret-interceptor-value"));

  // 1. Confirm host Http client DOES send both default auth headers and the host interceptor header.
  let host_http = rt.ctx().get_named::<Http>("std:http").expect("host std:http registered");
  let host_client = host_http.for_context(&intercepted_ctx);
  let host_resp = host_client.request(&format!("http://{addr}/host"), RequestConfig::new().method("GET")).await.expect("host request");
  let host_echo = String::from_utf8_lossy(&host_resp.bytes().await.unwrap()).to_ascii_lowercase();
  assert!(host_echo.contains("authorization: bearer host-secret-token"), "host Http should send default Authorization header, got:\n{host_echo}");
  assert!(host_echo.contains("x-host-default: host-only-value"), "host Http should send default header, got:\n{host_echo}");
  assert!(host_echo.contains("x-host-intercept: secret-interceptor-value"), "host Http should apply host interceptor, got:\n{host_echo}");

  // 2. Confirm WASM std:http RPC bridge is completely isolated from host headers and interceptors.
  let wasm_rpc = rt.ctx().get_named::<WasmRpcService>(SERVICE_HTTP).expect("WASM std:http RPC bridge registered");
  let matcher = Arc::new(OutboundHostMatcher::compile([format!("http://{addr}").as_str()]).unwrap());
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &limits).with_allowed_outbound_hosts(matcher);
  let mut rpc_req = HttpRpcRequest::get(format!("http://{addr}/wasm"));
  rpc_req.headers.push(("x-plugin-hdr".into(), "from-wasm".into()));
  let raw_resp = wasm_rpc.call_with_context(&caller, "request", encode_postcard(&rpc_req).unwrap()).await.expect("WASM std:http RPC call should succeed");
  let wasm_resp: HttpRpcResponse = decode_postcard(&raw_resp).expect("decode HttpRpcResponse");
  assert_eq!(wasm_resp.status, 200);
  let wasm_echo = String::from_utf8_lossy(&wasm_resp.body).to_ascii_lowercase();
  assert!(wasm_echo.contains("x-plugin-hdr: from-wasm"), "WASM request should include its own header, got:\n{wasm_echo}");
  assert!(!wasm_echo.contains("authorization"), "WASM std:http leaked host Authorization header:\n{wasm_echo}");
  assert!(!wasm_echo.contains("host-secret-token"), "WASM std:http leaked host auth token:\n{wasm_echo}");
  assert!(!wasm_echo.contains("x-host-default"), "WASM std:http leaked host default header:\n{wasm_echo}");
  assert!(!wasm_echo.contains("x-host-intercept"), "WASM std:http leaked host interceptor header:\n{wasm_echo}");
  assert!(!wasm_echo.contains("secret-interceptor-value"), "WASM std:http leaked host interceptor value:\n{wasm_echo}");

  server_task.abort();
  rt.shutdown().await;
  log_svc.flush();
}

#[test]
fn parse_decl_wasi_http_routes_normalizes_star_to_all() {
  let decl = cfg_val!({
    "routes": [
      "* /any-shorthand",
      "get /explicit-get",
      { "method": "*", "path": "/any-obj", "max_body_bytes": 4096 },
      { "method": "all", "path": "/all-obj" },
      { "method": "post", "path": "/post-obj" }
    ]
  });
  let routes = parse_decl_wasi_http_routes(&decl).expect("parse declarative routes");
  assert_eq!(
    routes,
    vec![
      cordis_cli::DeclarativeWasiHttpRoute { method: "ALL".into(), path: "/any-shorthand".into(), max_body_bytes: 0 },
      cordis_cli::DeclarativeWasiHttpRoute { method: "GET".into(), path: "/explicit-get".into(), max_body_bytes: 0 },
      cordis_cli::DeclarativeWasiHttpRoute { method: "ALL".into(), path: "/any-obj".into(), max_body_bytes: 4096 },
      cordis_cli::DeclarativeWasiHttpRoute { method: "ALL".into(), path: "/all-obj".into(), max_body_bytes: 0 },
      cordis_cli::DeclarativeWasiHttpRoute { method: "POST".into(), path: "/post-obj".into(), max_body_bytes: 0 },
    ]
  );
}

#[cfg(feature = "server")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declarative_wasi_http_wildcard_route_matches_all_methods() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  let dir = TestProject::new("decl-wasi-http-wildcard");
  let wasm_path = dir.path().join("wildcard.wasm");
  std::fs::write(&wasm_path, build_wasi_http_responder_wasm(200, "wildcard-ok")).unwrap();
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-any\n  name: ./wildcard.wasm\n  routes:\n    - \"* /wasi-any\"\n")
    .unwrap();

  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot runtime with wildcard WASI HTTP route");
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").expect("server active").port();

  for method in ["GET", "POST", "PUT", "DELETE", "PATCH"] {
    let resp = crate::common::send_raw_http_request(port, &format!("{method} /wasi-any HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 200") && resp.contains("wildcard-ok"), "unexpected {method} response: {resp:?}");
  }

  rt.shutdown().await;
  log_svc.flush();
}

#[tokio::test]
async fn native_runtime_wires_wasi_cloud_with_shared_kv_env_allowlist_and_logging() {
  let wat = r#"(component
  (import "wasi:config/store@0.2.0-rc.1" (instance $cfg
    (type $cfg-err-def (variant (case "upstream" string) (case "io" string)))
    (export "error" (type $cfg-err (eq $cfg-err-def)))
    (export "get" (func (param "key" string) (result (result (option string) (error $cfg-err)))))
  ))
  (import "wasi:keyvalue/store@0.2.0-draft2" (instance $kv
    (type $kv-err-def (variant (case "no-such-store") (case "access-denied") (case "other" string)))
    (export "error" (type $kv-err (eq $kv-err-def)))
    (export "bucket" (type $bucket (sub resource)))
    (export "open" (func (param "identifier" string) (result (result (own $bucket) (error $kv-err)))))
    (export "[method]bucket.set" (func (param "self" (borrow $bucket)) (param "key" string) (param "value" (list u8)) (result (result (error $kv-err)))))
  ))
  (import "wasi:logging/logging@0.1.0-draft" (instance $log
    (type $lvl (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl-t (eq $lvl)))
    (export "log" (func (param "level" $lvl-t) (param "context" string) (param "message" string)))
  ))

  (alias export $cfg "get" (func $cfg-get))
  (alias export $kv "bucket" (type $bucket-t))
  (alias export $kv "open" (func $kv-open))
  (alias export $kv "[method]bucket.set" (func $kv-set))
  (alias export $log "log" (func $wasi-log))

  (core module $mem
    (memory (export "memory") 2)
    (global $hp (mut i32) (i32.const 16384))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (global.get $hp))
      (global.set $hp (i32.add (local.get $p) (i32.and (i32.add (local.get 3) (i32.const 7)) (i32.const -8))))
      (local.get $p)
    )
    (data (i32.const 4096) "wasi-cloud-cli")
    (data (i32.const 4128) "boot-ok")
    (data (i32.const 4160) "ALLOWED_VAR")
    (data (i32.const 4192) "DENIED_VAR")
    (data (i32.const 4224) "app")
    (data (i32.const 4256) "allowed_val")
    (data (i32.const 4288) "denied_check")
    (data (i32.const 4320) "denied")
    (data (i32.const 4352) "unexpected")
  )
  (core instance $mi (instantiate $mem))
  (alias core export $mi "memory" (core memory $memory))
  (alias core export $mi "realloc" (core func $realloc))

  (core func $c-cfg-get (canon lower (func $cfg-get) (memory $memory) (realloc $realloc)))
  (core func $c-kv-open (canon lower (func $kv-open) (memory $memory) (realloc $realloc)))
  (core func $c-kv-set (canon lower (func $kv-set) (memory $memory) (realloc $realloc)))
  (core func $c-bdrop (canon resource.drop $bucket-t))
  (core func $c-log (canon lower (func $wasi-log) (memory $memory)))

  (core module $impl
    (import "env" "memory" (memory 2))
    (import "env" "cfg-get" (func $cfg-get (param i32 i32 i32)))
    (import "env" "kv-open" (func $kv-open (param i32 i32 i32)))
    (import "env" "kv-set" (func $kv-set (param i32 i32 i32 i32 i32 i32)))
    (import "env" "bdrop" (func $bdrop (param i32)))
    (import "env" "wasi-log" (func $wasi-log (param i32 i32 i32 i32 i32)))

    (func (export "apply") (param i32 i32) (result i32)
      (local $b i32)
      ;; 1. Log via wasi:logging/logging
      (call $wasi-log (i32.const 2) (i32.const 4096) (i32.const 14) (i32.const 4128) (i32.const 7))

      ;; 2. Open KV bucket "app"
      (call $kv-open (i32.const 4224) (i32.const 3) (i32.const 512))
      (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
        (then (unreachable))
      )
      (local.set $b (i32.load (i32.const 516)))

      ;; 3. Read ALLOWED_VAR via wasi:config/store and store into KV "app"/"allowed_val"
      (call $cfg-get (i32.const 4160) (i32.const 11) (i32.const 512))
      (if (i32.or (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (i32.ne (i32.load8_u (i32.const 516)) (i32.const 1)))
        (then (unreachable))
      )
      (call $kv-set (local.get $b) (i32.const 4256) (i32.const 11) (i32.load (i32.const 520)) (i32.load (i32.const 524)) (i32.const 640))
      (if (i32.ne (i32.load8_u (i32.const 640)) (i32.const 0))
        (then (unreachable))
      )

      ;; 4. Attempt DENIED_VAR via wasi:config/store and record whether it was denied
      (call $cfg-get (i32.const 4192) (i32.const 10) (i32.const 512))
      (if (i32.eq (i32.load8_u (i32.const 512)) (i32.const 1))
        (then (call $kv-set (local.get $b) (i32.const 4288) (i32.const 12) (i32.const 4320) (i32.const 6) (i32.const 640)))
        (else (call $kv-set (local.get $b) (i32.const 4288) (i32.const 12) (i32.const 4352) (i32.const 10) (i32.const 640)))
      )

      (call $bdrop (local.get $b))
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl (with "env" (instance
    (export "memory" (memory $memory))
    (export "cfg-get" (func $c-cfg-get))
    (export "kv-open" (func $c-kv-open))
    (export "kv-set" (func $c-kv-set))
    (export "bdrop" (func $c-bdrop))
    (export "wasi-log" (func $c-log))
  ))))

  (alias core export $impl_inst "apply" (core func $c_apply))
  (alias core export $impl_inst "on-event" (core func $c_on_event))
  (alias core export $impl_inst "on-call" (core func $c_on_call))
  (alias core export $impl_inst "dispose" (core func $c_dispose))

  (func $f_apply (param "config" (list u8)) (result (result (error string))) (canon lift (core func $c_apply) (memory $memory) (realloc $realloc)))
  (func $f_on_event (param "name" string) (param "payload" (list u8)) (result (result (error string))) (canon lift (core func $c_on_event) (memory $memory) (realloc $realloc)))
  (func $f_on_call (param "service" string) (param "method" string) (param "payload" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $c_on_call) (memory $memory) (realloc $realloc)))
  (func $f_dispose (canon lift (core func $c_dispose)))

  (instance $guest_inst
    (export "apply" (func $f_apply))
    (export "on-event" (func $f_on_event))
    (export "on-call" (func $f_on_call))
    (export "dispose" (func $f_dispose))
  )
  (export "cordis:plugin/guest@1.0.0" (instance $guest_inst))
)"#;
  let wasm_bytes = wat::parse_str(wat).expect("parse WASI Cloud plugin component WAT");

  let dir = TestProject::new("native-runtime-wasi-cloud");
  let wasm_path = dir.path().join("cloud_plugin.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: cloud-plug\n  name: ./cloud_plugin.wasm\n  allowed_kv_stores: [app]\n  allowed_variables: [ALLOWED_VAR]\n").unwrap();
  let log_path = dir.path().join("runtime.log");

  let mut penv = BTreeMap::new();
  penv.insert("ALLOWED_VAR".into(), "from-cli-env".into());
  penv.insert("DENIED_VAR".into(), "top-secret".into());

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    env: crate::common::no_env_opts(),
    env_allow: vec!["ALLOWED_VAR".into()],
    allow_unsigned_wasm: true,
    log_file: Some(log_path.to_string_lossy().into()),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt =
    NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&penv), ..Default::default() }).await.expect("boot NativeRuntime with WASI Cloud plugin");

  // Verify the byte-bus std:kv RPC bridge shares state with the WASI Cloud plugin.
  let kv_rpc = rt.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).expect("SERVICE_KV registered");
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(["app".to_owned()].into_iter().collect()));

  let allowed_raw = kv_rpc.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "app".into(), key: "allowed_val".into() }).unwrap()).await.expect("kv rpc get allowed_val");
  let allowed_resp: KvGetResponse = decode_postcard(&allowed_raw).expect("decode KvGetResponse");
  assert_eq!(allowed_resp.value.as_deref(), Some(b"from-cli-env".as_slice()), "WASI Cloud plugin should write ALLOWED_VAR into shared KvStore");

  let denied_raw = kv_rpc.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "app".into(), key: "denied_check".into() }).unwrap()).await.expect("kv rpc get denied_check");
  let denied_resp: KvGetResponse = decode_postcard(&denied_raw).expect("decode KvGetResponse");
  assert_eq!(denied_resp.value.as_deref(), Some(b"denied".as_slice()), "WASI Cloud config store must enforce allowed_variables allowlist");

  rt.shutdown().await;
  log_svc.flush();

  let log_text = std::fs::read_to_string(&log_path).expect("read runtime log file");
  assert!(log_text.contains("[wasi-cloud-cli] boot-ok"), "expected WASI logging output in runtime log, got:\n{log_text}");
}

#[cfg(feature = "server")]
#[tokio::test]
async fn live_config_reload_mounts_and_unmounts_declarative_wasi_http_routes() {
  use crate::common::send_raw_http_get as http_get;

  let dir = TestProject::new("live-reload-wasi-http-routes");
  let wasm_path = dir.path().join("handler.wasm");
  std::fs::write(&wasm_path, build_wasi_http_responder_wasm(200, "wasi-live-ok")).unwrap();
  let cfg_path = dir.path().join("cordis.yml");

  // 1. Boot with NO routes on the plugin -> /live-route returns 404.
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n").unwrap();
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), allow_unsigned_wasm: true, ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).unwrap();
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot runtime without routes");
  let port = rt.ctx().get_named::<cordis_server::Server>("std:server").expect("server active").port();
  let before = http_get(port, "/live-route").await;
  assert!(before.starts_with("HTTP/1.1 404"), "expected 404 before route added, got: {before:?}");

  // 2. Live-reload cordis.yml to ADD routes -> /live-route mounts without restart.
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n  routes:\n    - \"GET /live-route\"\n")
    .unwrap();
  rt.include().refresh().await.expect("refresh after adding route");
  rt.include().settle().await.expect("settle after adding route");
  let mounted = http_get(port, "/live-route").await;
  assert!(mounted.starts_with("HTTP/1.1 200") && mounted.contains("wasi-live-ok"), "expected 200 after adding route, got: {mounted:?}");

  // 3. Live-reload cordis.yml to REMOVE routes -> /live-route unmounts cleanly (no initial_routes fallback).
  std::fs::write(&cfg_path, "- id: srv\n  name: \"@cordisjs/server\"\n  config:\n    host: \"127.0.0.1\"\n    port: 0\n- id: wasi-api\n  name: ./handler.wasm\n").unwrap();
  rt.include().refresh().await.expect("refresh after removing route");
  rt.include().settle().await.expect("settle after removing route");
  let unmounted = http_get(port, "/live-route").await;
  assert!(unmounted.starts_with("HTTP/1.1 404"), "expected 404 after removing route, got: {unmounted:?}");

  rt.shutdown().await;
}

#[tokio::test]
async fn cli_variable_flags_populate_wasi_cloud_variables_store() {
  use cordis_package_wasm::wire::services::variables::{VariableGetRequest, VariableGetResponse};

  let dir = TestProject::new("cli-variables-runtime");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    env: crate::common::no_env_opts(),
    variables: vec![("API_KEY".into(), "from-cli-flag".into()), ("APP_MODE".into(), "staging".into())],
    kv_store: Some(dir.path().join("kv.snapshot").to_string_lossy().into_owned()),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot NativeRuntime with CLI variables");

  let var_rpc = rt.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_VARIABLES).expect("SERVICE_VARIABLES registered");
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_variables(Arc::new(["API_KEY".to_owned(), "APP_MODE".to_owned()].into_iter().collect()));

  let raw_key = var_rpc.call_with_context(&caller, "get", encode_postcard(&VariableGetRequest { key: "API_KEY".into() }).unwrap()).await.expect("variables rpc get API_KEY");
  let resp_key: VariableGetResponse = decode_postcard(&raw_key).expect("decode VariableGetResponse");
  assert_eq!(resp_key.value.as_deref(), Some("from-cli-flag"));

  let raw_mode = var_rpc.call_with_context(&caller, "get", encode_postcard(&VariableGetRequest { key: "APP_MODE".into() }).unwrap()).await.expect("variables rpc get APP_MODE");
  let resp_mode: VariableGetResponse = decode_postcard(&raw_mode).expect("decode VariableGetResponse");
  assert_eq!(resp_mode.value.as_deref(), Some("staging"));

  rt.shutdown().await;
}

#[tokio::test]
async fn signed_wasm_sig_boot_preserves_capabilities_and_profile_with_blank_manifest_name() {
  use cordis_package_wasm::WasmResourceProfile;

  let dir = TestProject::new("signed-sig-boot-blank-name");
  let sk = dir.path().join("plug.sk");
  let pk = dir.path().join("plug.pk");
  let kg = cordis_cli::run_keygen(&cordis_cli::KeygenOptions {
    out_secret: sk.to_string_lossy().into(),
    out_public: pk.to_string_lossy().into(),
    role: cordis_cli::KeygenRole::WasmPlugin,
    out_trust_store: None,
    force: true,
  })
  .unwrap();
  let ts = kg.trust_store_path.expect("wasm-plugin trust store");
  let wasm_bytes = crate::common::build_static_plugin_wasm(b"ok", b"ev");

  // 1. Plugin with confined .wasm.sig (no embedded sidecar.signature) + explicit capability & WasmResourceProfile.
  let policy_wasm = dir.path().join("policy_plug.wasm");
  std::fs::write(&policy_wasm, &wasm_bytes).unwrap();
  let mut policy_sidecar = WasmPluginManifest::new("policy-plug");
  policy_sidecar.profile = Some(WasmResourceProfile::Minimal);
  policy_sidecar.allowed_events = HashSet::from(["custom:evt".to_owned()]);
  let policy_sidecar_path = dir.path().join("policy_plug.wasm.postcard");
  std::fs::write(&policy_sidecar_path, encode_postcard(&policy_sidecar).unwrap()).unwrap();
  cordis_cli::run_sign_wasm(&cordis_cli::SignWasmOptions {
    wasm_path: policy_wasm.to_string_lossy().into(),
    secret_key_path: sk.to_string_lossy().into(),
    out_path: None,
    plugin_name: Some("policy-plug".into()),
    manifest_path: Some(policy_sidecar_path.to_string_lossy().into()),
  })
  .unwrap();

  // 2. Plugin with BLANK manifest.name in sidecar, resolved via decl.spec_id() = "explicit-decl-id".
  let blank_wasm = dir.path().join("blank_plug.wasm");
  std::fs::write(&blank_wasm, &wasm_bytes).unwrap();
  let blank_sidecar = WasmPluginManifest::new("");
  std::fs::write(dir.path().join("blank_plug.wasm.postcard"), encode_postcard(&blank_sidecar).unwrap()).unwrap();
  let sk_loaded = cordis_cli::load_secret_key(&sk).unwrap();
  let blank_env = cordis_package_wasm::sign_wasm_artifact(&sk_loaded, &wasm_bytes, Some("explicit-decl-id".into()), None).unwrap();
  std::fs::write(cordis_package_wasm::wasm_signature_sidecar_path(&blank_wasm), cordis_package_wasm::encode_wasm_envelope(&blank_env).unwrap()).unwrap();

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: policy-plug\n  name: ./policy_plug.wasm\n- id: explicit-decl-id\n  name: ./blank_plug.wasm\n").unwrap();
  let cfg =
    WorkerConfig { path: cfg_path.to_string_lossy().into(), env: crate::common::no_env_opts(), trust_keys: vec![ts.to_string_lossy().into()], allow_unsigned_wasm: false, ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot signed plugins with .wasm.sig and blank manifest.name");

  let plugins = rt.include().wasm_plugins().all();
  assert_eq!(plugins.len(), 2);
  let policy = plugins.iter().find(|p| p.manifest.name == "policy-plug").expect("policy-plug active");
  assert_eq!(policy.signer_key_id, Some(kg.key_id));
  assert_eq!(policy.manifest.profile, Some(WasmResourceProfile::Minimal));
  assert!(policy.manifest.allowed_events.contains("custom:evt"));
  let blank = plugins.iter().find(|p| p.manifest.name == "explicit-decl-id").expect("explicit-decl-id active");
  assert_eq!(blank.signer_key_id, Some(kg.key_id));

  rt.shutdown().await;
}

#[tokio::test]
async fn kv_store_persists_across_runtime_restarts_and_memory_mode_skips_disk() {
  use cordis_package_wasm::wire::services::kv::{KvGetRequest, KvGetResponse, KvSetRequest};

  let dir = TestProject::new("kv-restart-persistence");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let default_snapshot = dir.path().join(".cordis").join("kv.postcard");

  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(["app".to_owned()].into_iter().collect()));

  // 1. Empty KV store on shutdown must NOT create snapshot file on disk.
  let cfg_empty = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: crate::common::no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg_empty).expect("build logger");
  let rt_empty = NativeRuntime::boot(&cfg_empty, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot empty");
  rt_empty.shutdown().await;
  assert!(!default_snapshot.exists(), "empty KV store must not create .cordis/kv.postcard");

  // 2. Boot -> write -> shutdown -> boot -> read persists state to default .cordis/kv.postcard.
  let rt1 = NativeRuntime::boot(&cfg_empty, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot 1");
  let kv1 = rt1.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).expect("SERVICE_KV registered");
  kv1.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "app".into(), key: "counter".into(), value: b"42".to_vec() }).unwrap()).await.expect("kv set");
  rt1.shutdown().await;
  assert!(default_snapshot.exists(), "non-empty KV store must persist .cordis/kv.postcard on shutdown");

  let rt2 = NativeRuntime::boot(&cfg_empty, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot 2");
  let kv2 = rt2.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).expect("SERVICE_KV registered");
  let raw = kv2.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "app".into(), key: "counter".into() }).unwrap()).await.expect("kv get after restart");
  let resp: KvGetResponse = decode_postcard(&raw).expect("decode KvGetResponse");
  assert_eq!(resp.value.as_deref(), Some(&b"42"[..]));
  rt2.shutdown().await;

  // 3. --kv-store memory does not read from or write to disk.
  let mem_dir = TestProject::new("kv-memory-mode");
  let mem_cfg_path = mem_dir.path().join("cordis.yml");
  std::fs::write(&mem_cfg_path, "[]\n").unwrap();
  let cfg_mem = WorkerConfig {
    path: mem_cfg_path.to_string_lossy().into(),
    base_url: Some(mem_dir.path().to_string_lossy().into()),
    env: crate::common::no_env_opts(),
    kv_store: Some("memory".into()),
    ..WorkerConfig::default()
  };
  let rt_mem = NativeRuntime::boot(&cfg_mem, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot memory");
  let kv_mem = rt_mem.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).expect("SERVICE_KV registered");
  kv_mem.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "app".into(), key: "ephemeral".into(), value: b"yes".to_vec() }).unwrap()).await.expect("kv set in memory mode");
  rt_mem.shutdown().await;
  assert!(!mem_dir.path().join(".cordis").exists(), "--kv-store memory must not create .cordis directory or snapshot");
  assert!(!mem_dir.path().join("memory").exists(), "--kv-store memory must not create a file named memory");
}

#[cfg(feature = "template")]
#[test]
fn parse_template_config_value_applies_render_options() {
  let cfg = parse_template_config_value(&crate::common::cfg_val!({
    "dir": "pages",
    "routes": { "/": "index.cordis", "/stream": { "template": "stream.cordis", "stream": true } },
    "render_options": {
      "nonce_policy": "disabled",
      "error_mode": "strict",
      "streaming_mode": "in_order",
      "boundary_timeout_ms": 2500,
      "render_timeout_ms": 0,
      "max_output_bytes": 65536,
      "max_suspense_boundaries": 16,
      "emit_link_headers": false
    }
  }))
  .expect("parse template config with dir, routes, and render_options");
  assert_eq!(cfg.render_options.nonce_policy, cordis_ssr::NoncePolicy::Disabled);
  assert_eq!(cfg.render_options.error_mode, cordis_ssr::ErrorMode::Strict);
  assert_eq!(cfg.render_options.streaming_mode, cordis_ssr::StreamingMode::InOrder);
  assert_eq!(cfg.render_options.boundary_timeout, Some(Duration::from_millis(2500)));
  assert_eq!(cfg.render_options.render_timeout, None);
  assert_eq!(cfg.render_options.max_output_bytes, Some(65536));
  assert_eq!(cfg.render_options.max_suspense_boundaries, Some(16));
  assert!(!cfg.render_options.emit_link_headers);

  crate::common::assert_err_contains(parse_template_config_value(&crate::common::cfg_val!({ "render_options": { "error_mode": "bogus" } })), "error_mode");
  crate::common::assert_err_contains(parse_template_config_value(&crate::common::cfg_val!({ "dir": "../escape" })), "..");
  crate::common::assert_err_contains(parse_template_config_value(&crate::common::cfg_val!({ "routes": { "no-leading-slash": "index.cordis" } })), "/");
}

#[tokio::test]
async fn kv_store_empty_shutdown_overwrites_stale_snapshot_preventing_resurrection() {
  use cordis_package_wasm::wire::services::kv::{KvDeleteRequest, KvGetRequest, KvGetResponse, KvSetRequest};

  let dir = TestProject::new("kv-empty-shutdown-no-resurrect");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let limits = WasmResourceLimits::default();
  let caller = WasmRpcCallerContext::for_plugin(1, Arc::new(HashSet::new()), &limits).with_allowed_kv_stores(Arc::new(["app".to_owned()].into_iter().collect()));
  let cfg = WorkerConfig { path: cfg_path.to_string_lossy().into(), base_url: Some(dir.path().to_string_lossy().into()), env: crate::common::no_env_opts(), ..WorkerConfig::default() };
  let log_svc = build_logger(&cfg).expect("build logger");

  // Boot 1: write a key and shut down -> persists snapshot.
  let rt1 = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot 1");
  let kv1 = rt1.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  kv1.call_with_context(&caller, "set", encode_postcard(&KvSetRequest { store: "app".into(), key: "ephemeral".into(), value: b"v1".to_vec() }).unwrap()).await.unwrap();
  rt1.shutdown().await;

  // Boot 2: confirm key exists, delete it (making KV store empty), and shut down -> must overwrite snapshot with empty state.
  let rt2 = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot 2");
  let kv2 = rt2.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  let got: KvGetResponse = decode_postcard(&kv2.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "app".into(), key: "ephemeral".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(got.value.as_deref(), Some(&b"v1"[..]));
  kv2.call_with_context(&caller, "delete", encode_postcard(&KvDeleteRequest { store: "app".into(), key: "ephemeral".into() }).unwrap()).await.unwrap();
  rt2.shutdown().await;

  // Boot 3: deleted key must NOT resurrect.
  let rt3 = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot 3");
  let kv3 = rt3.ctx().get_named::<WasmRpcService>(cordis_package_wasm::wire::services::SERVICE_KV).unwrap();
  let after: KvGetResponse = decode_postcard(&kv3.call_with_context(&caller, "get", encode_postcard(&KvGetRequest { store: "app".into(), key: "ephemeral".into() }).unwrap()).await.unwrap()).unwrap();
  assert_eq!(after.value, None, "deleted KV key must not resurrect after empty shutdown");
  rt3.shutdown().await;
}

#[tokio::test]
async fn invalid_live_config_reload_prevalidates_and_preserves_active_wasm_plugin() {
  let dir = TestProject::new("live-reload-prevalidate");
  let wasm_path = dir.path().join("plug.wasm");
  std::fs::write(&wasm_path, build_static_plugin_wasm(&[], &[])).unwrap();
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: active-plug\n  name: \"./plug.wasm\"\n").unwrap();

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    allow_unsigned_wasm: true,
    watch: false,
    env: crate::common::no_env_opts(),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot runtime");
  let initial_children = rt.include().effective_tree().len();
  assert_eq!(initial_children, 1, "active plugin must be mounted before reload");
  let before_uid = rt.include().children().into_iter().find(|(id, _)| id == "active-plug").expect("active-plug fiber mounted").1.id();

  // Overwrite config with invalid WASI HTTP route path (missing leading slash) -> refresh must fail WITHOUT tearing down active plugin.
  std::fs::write(&cfg_path, "- id: active-plug\n  name: \"./plug.wasm\"\n  routes:\n    - path: \"invalid-no-slash\"\n").unwrap();
  let err = rt.include().refresh().await.expect_err("invalid live config reload must be rejected during prevalidation");
  assert!(err.to_string().contains("WASI_HTTP_ROUTE_INVALID") || err.to_string().contains("must start with '/'"), "unexpected error: {err}");
  let after_uid = rt.include().children().into_iter().find(|(id, _)| id == "active-plug").expect("active-plug fiber must remain mounted").1.id();
  assert_eq!(after_uid, before_uid, "active plugin fiber must remain untouched (not torn down) after failed reload");
  assert_eq!(rt.include().effective_tree().len(), initial_children, "active config tree must remain intact after failed reload");

  rt.shutdown().await;
}

#[test]
fn short_template_alias_normalizes_to_std_template_in_inject_spec() {
  let list_decl = cfg_val!({ "inject": ["template"] });
  let list_man = parse_decl_wasm_manifest(&list_decl).expect("parse inject list with short template alias");
  assert!(list_man.inject.contains("std:template"), "inject list must normalize `template` -> `std:template`: {:?}", list_man.inject);

  let map_decl = cfg_val!({ "inject": { "template": true } });
  let map_man = parse_decl_wasm_manifest(&map_decl).expect("parse inject map with short template alias");
  assert!(map_man.inject.contains("std:template"), "inject map must normalize `template` -> `std:template`: {:?}", map_man.inject);
}

#[tokio::test]
async fn include_prevalidated_wasm_cache_is_revision_scoped_and_cleared_on_dispose() {
  let dir = TestProject::new("preval-rev-scope");
  let wasm_path = dir.path().join("plug.wasm");
  std::fs::write(&wasm_path, build_static_plugin_wasm(&[], &[])).unwrap();
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: p1\n  name: \"./plug.wasm\"\n").unwrap();

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into(),
    base_url: Some(dir.path().to_string_lossy().into()),
    allow_unsigned_wasm: true,
    watch: false,
    env: crate::common::no_env_opts(),
    ..WorkerConfig::default()
  };
  let log_svc = build_logger(&cfg).expect("build logger");
  let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot");
  assert_eq!(rt.include().prevalidated_wasm_len(), 0, "prevalidated entries must be consumed during initial mount");

  // Failed reload with invalid route must not leave any stale prevalidated entries behind.
  std::fs::write(&cfg_path, "- id: p1\n  name: \"./plug.wasm\"\n  routes:\n    - path: \"no-leading-slash\"\n").unwrap();
  let err = rt.include().refresh().await.expect_err("invalid reload must fail");
  assert!(err.to_string().contains("WASI_HTTP_ROUTE_INVALID"), "unexpected error: {err}");
  assert_eq!(rt.include().prevalidated_wasm_len(), 0, "failed reload must leave zero stale prevalidated entries");

  // Valid reload adding a second plugin consumes all prevalidated entries cleanly, and dispose leaves 0.
  std::fs::write(&cfg_path, "- id: p1\n  name: \"./plug.wasm\"\n- id: p2\n  name: \"./plug.wasm\"\n").unwrap();
  rt.include().refresh().await.expect("valid reload");
  for (_, fiber) in rt.include().children() {
    let _ = fiber.settle().await;
  }
  assert_eq!(rt.include().prevalidated_wasm_len(), 0, "consumed prevalidated map must be empty after settle");
  let inc = rt.include().clone();
  rt.shutdown().await;
  assert_eq!(inc.prevalidated_wasm_len(), 0, "disposed Include must have empty prevalidated cache");
}

#[tokio::test]
async fn wasi_dir_ceiling_enforces_ro_rw_isolation_warnings_and_manifestless_cli_plugins() {
  use cordis_package_wasm::{WasmWasiPreopenDir, WasmWasiPreopenMode};

  let dir = TestProject::new("wasi-dir-ceiling");
  let data_dir = dir.create_dir("data");
  let data_canon = std::fs::canonicalize(&data_dir).unwrap();
  let wasm_path = dir.path().join("plug.wasm");
  std::fs::write(&wasm_path, build_static_plugin_wasm(&[], &[])).unwrap();

  let make_cfg = |yaml: &str, dirs: Vec<WasmWasiPreopenDir>, cli_wasm: Vec<String>| -> WorkerConfig {
    let cfg_path = dir.write_file("cordis.yml", yaml);
    WorkerConfig {
      path: cfg_path.to_string_lossy().into(),
      base_url: Some(dir.path().to_string_lossy().into()),
      allow_unsigned_wasm: true,
      wasm_preopened_dirs: dirs,
      wasm_plugins: cli_wasm,
      env: crate::common::no_env_opts(),
      ..WorkerConfig::default()
    }
  };

  let yaml_with_rw_and_none = format!(
    "- id: req-rw\n  name: \"./plug.wasm\"\n  wasi:\n    preopened_dirs:\n      - host_path: \"{}\"\n        guest_path: \"/data\"\n        mode: read_write\n- id: no-wasi\n  name: \"./plug.wasm\"\n",
    data_canon.display()
  );

  struct CaptureExporter(Arc<std::sync::Mutex<Vec<String>>>);
  impl cordis_logger::Exporter for CaptureExporter {
    fn export(&self, message: &cordis_logger::Message) -> Result<(), String> {
      self.0.lock().unwrap().push(message.args.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));
      Ok(())
    }
  }

  // 1. Omitting --dir denies manifest preopened_dirs and emits a startup warning.
  let cfg_none = make_cfg(&yaml_with_rw_and_none, vec![], vec![]);
  let log_svc1 = cordis_logger::LoggerService::new();
  let captured1 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  log_svc1.register_exporter(Arc::new(CaptureExporter(Arc::clone(&captured1))));
  let rt1 = NativeRuntime::boot(&cfg_none, &log_svc1.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot without --dir");
  assert!(rt1.wasm_loader().wasi_policy().preopened_dirs.is_empty());
  let req_manifest = parse_decl_wasm_manifest(&rt1.include().effective_tree()[0]).unwrap();
  assert!(rt1.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap().preopened_dirs.is_empty(), "without --dir effective preopened_dirs must be empty");
  assert!(captured1.lock().unwrap().iter().any(|l| l.contains("dropped by host `--dir` ceiling")), "missing dropped warning: {:?}", captured1.lock().unwrap());
  rt1.shutdown().await;

  // 2. Passing --dir host::/data:ro downgrades manifest rw to ReadOnly and emits a warning.
  let cfg_ro = make_cfg(&yaml_with_rw_and_none, vec![WasmWasiPreopenDir::read_only("./data", "/data")], vec![]);
  let log_svc2 = cordis_logger::LoggerService::new();
  let captured2 = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
  log_svc2.register_exporter(Arc::new(CaptureExporter(Arc::clone(&captured2))));
  let rt2 = NativeRuntime::boot(&cfg_ro, &log_svc2.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot with --dir ro");
  let eff_ro = rt2.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap();
  assert_eq!(eff_ro.preopened_dirs.len(), 1);
  assert_eq!(eff_ro.preopened_dirs[0].mode, WasmWasiPreopenMode::ReadOnly, "ro ceiling must downgrade rw request");
  assert!(captured2.lock().unwrap().iter().any(|l| l.contains("downgraded to read-only")), "missing downgrade warning: {:?}", captured2.lock().unwrap());
  rt2.shutdown().await;

  // 3. Passing --dir host::/data:rw grants ReadWrite to requesting plugin while sibling omitting `wasi` gets ZERO dirs.
  let cfg_rw = make_cfg(&yaml_with_rw_and_none, vec![WasmWasiPreopenDir::read_write("./data", "/data")], vec![]);
  let log_svc3 = build_logger(&cfg_rw).unwrap();
  let rt3 = NativeRuntime::boot(&cfg_rw, &log_svc3.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() }).await.expect("boot with --dir rw");
  let eff_rw = rt3.wasm_loader().resolve_manifest_wasi_policy(&req_manifest).unwrap();
  assert_eq!(eff_rw.preopened_dirs.len(), 1);
  assert_eq!(eff_rw.preopened_dirs[0].mode, WasmWasiPreopenMode::ReadWrite);
  let active_plugins = rt3.include().wasm_plugins().all();
  assert!(!active_plugins.is_empty());
  // Verify the plugin that omitted `wasi` had its resolved manifest explicitly bounded with empty preopened_dirs.
  let no_wasi_decl = &rt3.include().effective_tree()[1];
  let no_wasi_raw = parse_decl_wasm_manifest(no_wasi_decl).unwrap();
  assert!(no_wasi_raw.wasi.is_none());
  rt3.shutdown().await;

  // 4. Manifest-less --wasm plugin receives --dir mounts automatically.
  let cfg_cli = make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only("./data", "/data")], vec!["./plug.wasm".into()]);
  let log_svc4 = build_logger(&cfg_cli).unwrap();
  let rt4 = NativeRuntime::boot(&cfg_cli, &log_svc4.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .expect("boot manifest-less --wasm --dir");
  let cli_plugin = rt4.include().wasm_plugins().all().into_iter().next().expect("cli wasm plugin mounted");
  let cli_wasi = rt4.wasm_loader().resolve_manifest_wasi_policy(&cli_plugin.manifest).unwrap();
  assert_eq!(cli_wasi.preopened_dirs.len(), 1, "manifest-less --wasm plugin must receive --dir mount");
  assert_eq!(cli_wasi.preopened_dirs[0].guest_path, "/data");
  assert_eq!(cli_wasi.preopened_dirs[0].mode, WasmWasiPreopenMode::ReadOnly);
  rt4.shutdown().await;

  // 5. Non-existent host path or regular file in --dir fails boot cleanly.
  let cfg_missing = make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only("./does-not-exist", "/x")], vec![]);
  let err_missing = NativeRuntime::boot(&cfg_missing, &log_svc4.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .err()
    .expect("missing --dir must fail")
    .to_string();
  assert!(err_missing.contains("WASI `--dir` host path"), "unexpected missing dir error: {err_missing}");

  let regular_file = dir.write_file("not-a-dir.txt", "hi");
  let cfg_file = make_cfg("[]\n", vec![WasmWasiPreopenDir::read_only(regular_file.to_string_lossy().into_owned(), "/x")], vec![]);
  let err_file = NativeRuntime::boot(&cfg_file, &log_svc4.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
    .await
    .err()
    .expect("file --dir must fail")
    .to_string();
  assert!(err_file.contains("is not a directory"), "unexpected file dir error: {err_file}");
}

#[tokio::test]
async fn signed_wasm_plugin_with_wasi_none_cannot_bypass_cli_dir_ceiling() {
  use cordis_package_wasm::{WasmPluginManifest, WasmWasiPolicy, WasmWasiPreopenDir, WasmWasiPreopenMode, sign_wasm_artifact};

  let build_fs_probe_wasm = |label: &str| -> Vec<u8> {
    let label_len = label.len();
    let mem_mod = crate::common::common_wat::mem_mod_wat(2, 8192, "");
    let guest_lifts = crate::common::common_wat::GUEST_LIFTS_AND_EXPORT_WAT;
    wat::parse_str(format!(
      r#"(component
  (import "wasi:filesystem/types@0.2.0" (instance $ft
    (export "descriptor" (type $descriptor (sub resource)))
    (type $path-flags' (flags "symlink-follow"))
    (export "path-flags" (type $path-flags (eq $path-flags')))
    (type $open-flags' (flags "create" "directory" "exclusive" "truncate"))
    (export "open-flags" (type $open-flags (eq $open-flags')))
    (type $descriptor-flags' (flags "read" "write" "file-integrity-sync" "data-integrity-sync" "requested-write-sync" "mutate-directory"))
    (export "descriptor-flags" (type $descriptor-flags (eq $descriptor-flags')))
    (type $error-code' (enum
      "access" "would-block" "already" "bad-descriptor" "busy" "deadlock" "quota" "exist"
      "file-too-large" "illegal-byte-sequence" "in-progress" "interrupted" "invalid" "io"
      "is-directory" "loop" "too-many-links" "message-size" "name-too-long" "no-device"
      "no-entry" "no-lock" "insufficient-memory" "insufficient-space" "not-directory"
      "not-empty" "not-recoverable" "unsupported" "no-tty" "no-such-device" "overflow"
      "not-permitted" "pipe" "read-only" "invalid-seek" "text-file-busy" "cross-device"))
    (export "error-code" (type $error-code (eq $error-code')))
    (type $bdesc (borrow $descriptor))
    (type $odesc (own $descriptor))
    (export "[method]descriptor.open-at" (func
      (param "self" $bdesc) (param "path-flags" $path-flags) (param "path" string)
      (param "open-flags" $open-flags) (param "flags" $descriptor-flags)
      (result (result $odesc (error $error-code)))))
  ))
  (alias export $ft "descriptor" (type $d))
  (type $pe (tuple (own $d) string))
  (import "wasi:filesystem/preopens@0.2.0" (instance $fp
    (export "get-directories" (func (result (list $pe))))))
  (import "wasi:logging/logging@0.1.0-draft" (instance $log
    (type $lvl' (enum "trace" "debug" "info" "warn" "error" "critical"))
    (export "level" (type $lvl (eq $lvl')))
    (export "log" (func (param "level" $lvl) (param "context" string) (param "message" string)))
  ))
  {mem_mod}
  (alias export $fp "get-directories" (func $get_dirs))
  (alias export $ft "[method]descriptor.open-at" (func $open_at))
  (alias export $log "log" (func $wasi_log))
  (core func $c_get_dirs (canon lower (func $get_dirs) (memory $memory) (realloc $realloc)))
  (core func $c_open_at (canon lower (func $open_at) (memory $memory) (realloc $realloc)))
  (core func $c_log (canon lower (func $wasi_log) (memory $memory)))
  (core module $m
    (import "env" "memory" (memory 2))
    (import "env" "get_dirs" (func $get_dirs (param i32)))
    (import "env" "open_at" (func $open_at (param i32 i32 i32 i32 i32 i32 i32)))
    (import "env" "log" (func $log (param i32 i32 i32 i32 i32)))
    (data (i32.const 1024) "{label}")
    (data (i32.const 1100) "secret.txt")
    (data (i32.const 1120) "probe.txt")
    (data (i32.const 1152) "no-preopen")
    (data (i32.const 1168) "opened-rw")
    (data (i32.const 1184) "opened-ro")
    (data (i32.const 1200) "open-denied")
    (func (export "apply") (param i32 i32) (result i32)
      (local $dir i32)
      (call $get_dirs (i32.const 512))
      (if (i32.eqz (i32.load (i32.const 516)))
        (then
          (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1152) (i32.const 10))
          (i32.store (i32.const 256) (i32.const 0)) (return (i32.const 256))))
      (local.set $dir (i32.load (i32.load (i32.const 512))))
      (call $open_at (local.get $dir) (i32.const 0) (i32.const 1120) (i32.const 9) (i32.const 1) (i32.const 2) (i32.const 544))
      (if (i32.eqz (i32.load8_u (i32.const 544)))
        (then
          (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1168) (i32.const 9))
          (i32.store (i32.const 256) (i32.const 0)) (return (i32.const 256))))
      (call $open_at (local.get $dir) (i32.const 1) (i32.const 1100) (i32.const 10) (i32.const 0) (i32.const 1) (i32.const 576))
      (if (i32.eqz (i32.load8_u (i32.const 576)))
        (then (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1184) (i32.const 9)))
        (else (call $log (i32.const 2) (i32.const 1024) (i32.const {label_len}) (i32.const 1200) (i32.const 11))))
      (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256))
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256))
    (func (export "dispose")))
  (core instance $impl_inst (instantiate $m (with "env" (instance
    (export "memory" (memory $memory)) (export "get_dirs" (func $c_get_dirs))
    (export "open_at" (func $c_open_at)) (export "log" (func $c_log))))))
  {guest_lifts}
)"#
    ))
    .expect("compile fs probe wat")
  };

  struct CaptureExporter(Arc<std::sync::Mutex<Vec<String>>>);
  impl cordis_logger::Exporter for CaptureExporter {
    fn export(&self, message: &cordis_logger::Message) -> Result<(), String> {
      self.0.lock().unwrap().push(message.args.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));
      Ok(())
    }
  }

  let dir = TestProject::new("signed-wasi-none-dir-ceiling");
  let data_dir = dir.create_dir("data");
  let data_canon = std::fs::canonicalize(&data_dir).unwrap();
  std::fs::write(data_dir.join("secret.txt"), "top-secret").unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let pk_path = dir.path().join("trust.pk");
  std::fs::write(&pk_path, kp.public_key().to_bytes()).unwrap();

  // 1. Detached-signed plugin with manifest.wasi == None
  let detached_wasm = build_fs_probe_wasm("detached-none");
  let detached_path = dir.path().join("detached_none.wasm");
  std::fs::write(&detached_path, &detached_wasm).unwrap();
  let detached_manifest = WasmPluginManifest::new("detached-none");
  let detached_sig = sign_wasm_artifact(kp.secret_key(), &detached_wasm, Some("detached-none".into()), Some(&detached_manifest)).unwrap();
  std::fs::write(dir.path().join("detached_none.wasm.sig"), encode_postcard(&detached_sig).unwrap()).unwrap();

  // 2. Inline-signed sidecar manifest plugin with manifest.wasi == None
  let inline_wasm = build_fs_probe_wasm("inline-none");
  let inline_path = dir.path().join("inline_none.wasm");
  std::fs::write(&inline_path, &inline_wasm).unwrap();
  let mut inline_manifest = WasmPluginManifest::new("inline-none");
  let inline_sig = sign_wasm_artifact(kp.secret_key(), &inline_wasm, Some("inline-none".into()), Some(&inline_manifest)).unwrap();
  inline_manifest = inline_manifest.with_signature(inline_sig);
  std::fs::write(dir.path().join("inline_none.wasm.postcard"), encode_postcard(&inline_manifest).unwrap()).unwrap();

  // 3. Detached-signed plugin with explicit wasi.preopened_dirs for /data (rw)
  let explicit_wasm = build_fs_probe_wasm("explicit-rw");
  let explicit_path = dir.path().join("explicit_rw.wasm");
  std::fs::write(&explicit_path, &explicit_wasm).unwrap();
  let explicit_manifest = WasmPluginManifest::new("explicit-rw").with_wasi(WasmWasiPolicy::new().with_read_write_dir(data_canon.to_string_lossy().into_owned(), "/data"));
  let explicit_sig = sign_wasm_artifact(kp.secret_key(), &explicit_wasm, Some("explicit-rw".into()), Some(&explicit_manifest)).unwrap();
  std::fs::write(dir.path().join("explicit_rw.wasm.postcard"), encode_postcard(&explicit_manifest).unwrap()).unwrap();
  std::fs::write(dir.path().join("explicit_rw.wasm.sig"), encode_postcard(&explicit_sig).unwrap()).unwrap();

  let cfg_path =
    dir.write_file("cordis.yml", "- id: detached-none\n  name: \"./detached_none.wasm\"\n- id: inline-none\n  name: \"./inline_none.wasm\"\n- id: explicit-rw\n  name: \"./explicit_rw.wasm\"\n");

  let run_with_dir = |preopen: WasmWasiPreopenDir| {
    let cfg = WorkerConfig {
      path: cfg_path.to_string_lossy().into(),
      base_url: Some(dir.path().to_string_lossy().into()),
      allow_unsigned_wasm: false,
      trust_keys: vec![pk_path.to_string_lossy().into()],
      wasm_preopened_dirs: vec![preopen],
      env: crate::common::no_env_opts(),
      ..WorkerConfig::default()
    };
    async move {
      let log_svc = cordis_logger::LoggerService::new();
      let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
      log_svc.register_exporter(Arc::new(CaptureExporter(Arc::clone(&captured))));
      let rt = NativeRuntime::boot(&cfg, &log_svc.logger("cordis"), cordis_cli::BootOptions { base_process_env: Some(&BTreeMap::new()), ..Default::default() })
        .await
        .expect("signed plugins with --dir must boot");
      let logs = captured.lock().unwrap().clone();
      (rt, logs)
    }
  };

  // Under --dir ./data::/data:rw: signed wasi:None plugins get ZERO preopened dirs; explicit-rw gets ReadWrite.
  let (rt_rw, logs_rw) = run_with_dir(WasmWasiPreopenDir::read_write("./data", "/data")).await;
  assert!(logs_rw.iter().any(|l| l.contains("[detached-none] no-preopen")), "detached signed wasi:None plugin leaked preopen: {logs_rw:?}");
  assert!(logs_rw.iter().any(|l| l.contains("[inline-none] no-preopen")), "inline signed wasi:None plugin leaked preopen: {logs_rw:?}");
  assert!(logs_rw.iter().any(|l| l.contains("[explicit-rw] opened-rw")), "signed explicit-rw plugin should have rw access: {logs_rw:?}");
  for p in rt_rw.include().wasm_plugins().all() {
    let eff = rt_rw.wasm_loader().resolve_manifest_wasi_policy(&p.manifest).unwrap();
    if p.manifest.name == "explicit-rw" {
      assert_eq!(eff.preopened_dirs.len(), 1);
      assert_eq!(eff.preopened_dirs[0].mode, WasmWasiPreopenMode::ReadWrite);
    } else {
      assert!(p.manifest.wasi.is_none(), "signed manifest.wasi must remain None for {}", p.manifest.name);
      assert!(eff.preopened_dirs.is_empty(), "signed wasi:None plugin {} must resolve zero preopened dirs", p.manifest.name);
    }
  }
  rt_rw.shutdown().await;

  // Under --dir ./data::/data:ro: signed wasi:None plugins still get ZERO dirs; explicit-rw is downgraded to ReadOnly.
  let _ = std::fs::remove_file(data_dir.join("probe.txt"));
  let (rt_ro, logs_ro) = run_with_dir(WasmWasiPreopenDir::read_only("./data", "/data")).await;
  assert!(logs_ro.iter().any(|l| l.contains("[detached-none] no-preopen")), "detached signed wasi:None leaked under ro: {logs_ro:?}");
  assert!(logs_ro.iter().any(|l| l.contains("[inline-none] no-preopen")), "inline signed wasi:None leaked under ro: {logs_ro:?}");
  assert!(logs_ro.iter().any(|l| l.contains("[explicit-rw] opened-ro")), "signed explicit-rw should be downgraded to ro: {logs_ro:?}");
  assert!(logs_ro.iter().any(|l| l.contains("downgraded to read-only")), "missing downgrade warning: {logs_ro:?}");
  rt_ro.shutdown().await;
}

#[tokio::test]
async fn nested_groups_same_plugin_id_and_wasm_path_keep_distinct_manifests() {
  let ws = TestProject::new("nested-group-preval-scope");
  ws.write_file("shared.wasm", minimal_component_wasm());
  ws.write_file(
    "cordis.yml",
    r#"
- id: group_a
  name: "@cordisjs/group"
  config:
    - id: shared
      name: ./shared.wasm
      events:
        - evt:alpha
      config_schema:
        strict: true
        fields:
          alpha_key:
            type: string
            required: true
      config:
        alpha_key: "ok-a"
- id: group_b
  name: "@cordisjs/group"
  config:
    - id: shared
      name: ./shared.wasm
      events:
        - evt:beta
      config_schema:
        strict: true
        fields:
          beta_key:
            type: integer
            required: true
      config:
        beta_key: 42
"#,
  );

  let ctx = Context::new();
  let loader = WasmPluginLoader::with_profile(WasmResourceProfile::Minimal).expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_module_root(ws.path());
  let (fs, _mount) = ws.local_fs();
  let inc = Include::start_with_wasm_loader(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }, ComponentMap::new(), loader)
    .await
    .expect("two nested groups sharing plugin id and wasm path with distinct schemas/events must boot without PrevalidatedWasmMap collision");
  inc.settle().await.expect("settle nested groups");
  inc.dispose().await.expect("dispose");
}
