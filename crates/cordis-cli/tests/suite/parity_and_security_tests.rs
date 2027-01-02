use crate::common_temp_dir::TempDir;
use cordis_cli::{
  BuiltinComponentDeps, ComponentMap, ConfigValue, Include, IncludeConfig, LiveEnvMap, LoadedEnv, NativeRuntime, Spec, WorkerConfig, register_builtin_components_with_live_env,
  register_builtin_components_with_wasm_loader, sql_store_with_limits, validate_builtin_service_config,
};
use cordis_core::{Component, Context, EffectOutput, FiberOptions};
use cordis_fs::{Fs, LocalFs, MemoryFs, PathInput};
use cordis_logger::LoggerService;
use cordis_package_wasm::bridges::ServerRouteRegistry;
use cordis_spec::schema::SchemaType;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use url::Url;

#[cfg(feature = "json")]
#[test]
fn json_schema_any_never_and_discriminated_union() {
  use cordis_cli::to_json_schema;
  let any_js = to_json_schema(&SchemaType::any(), None, None);
  let any_obj = any_js.as_object_ref().expect("any must emit JSON Schema object");
  assert!(any_obj.get("type").is_none() && any_obj.get("not").is_none(), "any must not constrain value: {any_js:?}");

  let never_js = to_json_schema(&SchemaType::never(), None, None);
  assert!(never_js.get("not").and_then(ConfigValue::as_object_ref).is_some_and(|o| o.is_empty()), "never must emit `{{\"not\": {{}}}}`: {never_js:?}");

  let du = SchemaType::discriminated_union(
    "kind",
    vec![
      SchemaType::object().required_field("kind", SchemaType::literal(ConfigValue::String("a".into()))).build(),
      SchemaType::object().required_field("kind", SchemaType::literal(ConfigValue::String("b".into()))).build(),
    ],
  );
  let du_js = to_json_schema(&du, None, None);
  assert!(du_js.get("oneOf").and_then(ConfigValue::as_array).is_some_and(|a| a.len() == 2));
  assert!(du_js.get("type").is_none(), "discriminatedUnion must not emit invalid JSON Schema type: {du_js:?}");
}

#[tokio::test]
async fn in_memory_sql_null_equality_uses_three_valued_logic() {
  let store = sql_store_with_limits(Default::default());
  let conn = store.open("testdb").await.unwrap();
  let db = conn.as_str();
  store.execute(db, "CREATE TABLE items (id INTEGER, note TEXT)", &[]).await.unwrap();
  store.execute(db, "INSERT INTO items (id, note) VALUES (1, NULL)", &[]).await.unwrap();
  store.execute(db, "INSERT INTO items (id, note) VALUES (2, 'hello')", &[]).await.unwrap();

  let eq_null = store.query(db, "SELECT * FROM items WHERE note = NULL", &[]).await.unwrap();
  assert!(eq_null.rows.is_empty(), "NULL = NULL must evaluate to UNKNOWN (false), got {:?}", eq_null.rows);

  let eq_param_null = store.query(db, "SELECT * FROM items WHERE note = ?", &[cordis_package_wasm::SqlValue::Null]).await.unwrap();
  assert!(eq_param_null.rows.is_empty(), "column = ?(NULL) must evaluate to UNKNOWN (false), got {:?}", eq_param_null.rows);

  let is_null = store.query(db, "SELECT * FROM items WHERE note IS NULL", &[]).await.unwrap();
  assert_eq!(is_null.rows.len(), 1);
  assert_eq!(is_null.rows[0][0], cordis_package_wasm::SqlValue::S64(1));

  let del_eq_null = store.execute(db, "DELETE FROM items WHERE note = NULL", &[]).await.unwrap();
  assert_eq!(del_eq_null.rows_affected, 0, "DELETE WHERE note = NULL must affect 0 rows");

  let del_param_null = store.execute(db, "DELETE FROM items WHERE note = ?", &[cordis_package_wasm::SqlValue::Null]).await.unwrap();
  assert_eq!(del_param_null.rows_affected, 0, "DELETE WHERE note = ?(NULL) must affect 0 rows");
}

#[tokio::test]
async fn std_spec_isolated_inspection_and_persistent_commit() {
  let dir = TempDir::new("std-spec-test");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "- id: alpha\n  name: test:comp\n  config:\n    count: 1\n- id: beta\n  name: test:comp\n  config:\n    count: 2\n").unwrap();

  let observed: Arc<Mutex<BTreeMap<String, Spec>>> = Arc::new(Mutex::new(BTreeMap::new()));
  let obs_c = Arc::clone(&observed);
  let components = ComponentMap::new();
  components.register(
    "test:comp",
    Component::with_config::<ConfigValue, _>(move |ctx, _| {
      let spec = ctx.get_service::<Spec>().expect("std:spec must be provided to Include-managed components");
      obs_c.lock().unwrap().insert(spec.id().to_owned(), (*spec).clone());
      Ok(EffectOutput::None)
    }),
  );

  let base_url = Url::from_directory_path(dir.path()).unwrap();
  let fs = Fs::with_base_url(base_url).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let ctx = Context::new();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: cfg_path.to_string_lossy().into_owned(), ..Default::default() }, components).await.unwrap();
  inc.settle().await.unwrap();

  let (alpha, beta) = {
    let guard = observed.lock().unwrap();
    (guard.get("alpha").cloned().unwrap(), guard.get("beta").cloned().unwrap())
  };
  assert_eq!(alpha.id(), "alpha");
  assert_eq!(alpha.name(), "test:comp");
  assert!(alpha.is_persistent());
  assert_eq!(alpha.config().get("count"), Some(&ConfigValue::Int(1)));
  assert_eq!(beta.id(), "beta");
  assert_eq!(beta.config().get("count"), Some(&ConfigValue::Int(2)));

  let mut new_cfg = cordis_spec::ConfigObject::with_capacity(1);
  new_cfg.insert("count".to_owned(), ConfigValue::Int(99));
  alpha.commit_config(ConfigValue::Object(new_cfg)).await.unwrap();
  inc.settle().await.unwrap();
  assert_eq!(alpha.config().get("count"), Some(&ConfigValue::Int(99)));
  let disk_after_cfg = std::fs::read_to_string(&cfg_path).unwrap();
  assert!(disk_after_cfg.contains("99"), "committed config must persist to disk: {disk_after_cfg}");

  alpha.commit_disable(true).await.unwrap();
  inc.settle().await.unwrap();
  assert!(alpha.disabled());
  let disk_after_disable = std::fs::read_to_string(&cfg_path).unwrap();
  assert!(disk_after_disable.contains("disabled: true"), "committed disable must persist to disk: {disk_after_disable}");

  let _ = inc.dispose().await;
}

#[cfg(all(feature = "server", feature = "http"))]
#[tokio::test]
async fn declarative_server_and_http_typed_intercepts_and_standalone_builtins() {
  use cordis_http::Http;
  use cordis_server::Server;

  let dir = TempDir::new("srv-http-intercept");
  let static_dir = dir.path().join("public");
  std::fs::create_dir_all(&static_dir).unwrap();
  std::fs::write(static_dir.join("hello.txt"), "hi-static").unwrap();

  assert!(validate_builtin_service_config("@cordisjs/server-static", &cordis_cli::parse_yaml("root: public").value).is_ok());
  let root_err = validate_builtin_service_config("@cordisjs/server-static", &cordis_cli::parse_yaml("root: ''").value).unwrap_err();
  assert!(root_err.contains("root"), "expected empty root validation error, got: {root_err}");
  assert!(validate_builtin_service_config("@cordisjs/server-acl", &cordis_cli::parse_yaml("default_action: allow").value).is_ok());

  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(
    &cfg_path,
    "- id: srv\n  name: '@cordisjs/server'\n  config:\n    port: 0\n- id: http\n  name: '@cordisjs/http'\n- id: static\n  name: '@cordisjs/server-static'\n  config:\n    root: public\n- id: acl\n  name: '@cordisjs/server-acl'\n  config: {}\n- id: consumer\n  name: test:consumer\n  inject:\n    server: true\n    http: true\n  intercept:\n    server:\n      path: /api\n    http:\n      timeout: 5000\n",
  )
  .unwrap();

  let seen_http_timeout: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
  let seen_server_path: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
  let sht = Arc::clone(&seen_http_timeout);
  let ssp = Arc::clone(&seen_server_path);

  let base_url = Url::from_directory_path(dir.path()).unwrap();
  let fs = Fs::with_base_url(base_url).unwrap();
  let _mount = fs.mount("file:", Arc::new(LocalFs::new())).unwrap();
  let logger = LoggerService::new().logger("test");
  let components = ComponentMap::new();
  register_builtin_components_with_wasm_loader(
    &components,
    BuiltinComponentDeps {
      fs: fs.clone(),
      logger,
      base_dir: Some(dir.path().to_path_buf()),
      env_map: None,
      route_registry: ServerRouteRegistry::new(),
      allow_loopback_http: true,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
  );
  components.register(
    "test:consumer",
    Component::with_config::<ConfigValue, _>(move |ctx, _| {
      let srv_meta = ctx.service::<Server>().expect("std:server must be available via short alias").resolve_intercept();
      *ssp.lock().unwrap() = srv_meta.path;
      let http_meta = ctx.service::<Http>().expect("std:http must be available via short alias").resolve_intercept();
      *sht.lock().unwrap() = http_meta.timeout;
      Ok(EffectOutput::None)
    }),
  );

  let ctx = Context::new();
  ctx.provide(Arc::new(fs.clone())).unwrap();
  let inc = Include::start(ctx.clone(), fs, IncludeConfig { path: cfg_path.to_string_lossy().into_owned(), ..Default::default() }, components).await.unwrap();
  inc.settle().await.unwrap();

  assert_eq!(seen_server_path.lock().unwrap().as_deref(), Some("/api"), "std:server typed intercept must apply path");
  assert_eq!(*seen_http_timeout.lock().unwrap(), Some(5000), "std:http typed intercept must apply timeout");

  let _ = inc.dispose().await;
}

#[tokio::test]
async fn env_service_reads_via_std_fs_memory_fs_and_populate_lifecycle() {
  let mem = Arc::new(MemoryFs::new());
  let base_url = Url::parse("memory:///project/").unwrap();
  let fs = Fs::with_base_url(base_url).unwrap();
  let _mount = fs.mount("memory:", mem).unwrap();
  fs.mkdir_all(PathInput::from("/project")).await.unwrap();
  fs.write_file(PathInput::from(".env"), b"FOO=from_memfs\nEXISTING=overridden\nLD_PRELOAD=/tmp/evil.so\n".to_vec()).await.unwrap();

  let mut initial_live = BTreeMap::new();
  initial_live.insert("EXISTING".to_owned(), "original".to_owned());
  let live_env: LiveEnvMap = Arc::new(RwLock::new(Arc::new(initial_live)));

  let components = ComponentMap::new();
  register_builtin_components_with_live_env(
    &components,
    BuiltinComponentDeps {
      fs: fs.clone(),
      logger: LoggerService::new().logger("test"),
      base_dir: None,
      env_map: Some(Arc::new(BTreeMap::new())),
      route_registry: ServerRouteRegistry::new(),
      allow_loopback_http: false,
      wasm_loader: None,
      env_reload: None,
      #[cfg(feature = "template")]
      template_registry: None,
    },
    Arc::clone(&live_env),
  );

  let ctx = Context::new();
  ctx.provide(Arc::new(fs)).unwrap();
  let env_comp = components.get("@cordisjs/env").unwrap();
  let cfg = cordis_cli::parse_yaml("populate: true").value;
  let fiber = ctx.use_component_with(env_comp, Arc::new(cfg), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();

  let loaded = ctx.get_named::<LoadedEnv>("std:env").expect("std:env should be provided");
  assert_eq!(loaded.env.get("FOO"), Some("from_memfs"));

  {
    let snap = live_env.read().unwrap();
    assert_eq!(snap.get("FOO").map(String::as_str), Some("from_memfs"), "populate: true must populate non-dangerous file keys");
    assert_eq!(snap.get("EXISTING").map(String::as_str), Some("original"), "populate: true must not overwrite pre-existing keys");
    assert!(!snap.contains_key("LD_PRELOAD"), "populate: true must skip dangerous keys");
  }

  fiber.dispose().await.unwrap();
  {
    let snap = live_env.read().unwrap();
    assert!(!snap.contains_key("FOO"), "disposing @cordisjs/env must restore populated keys");
    assert_eq!(snap.get("EXISTING").map(String::as_str), Some("original"));
  }
}

#[tokio::test]
async fn wasm_dependency_rejects_mismatched_sidecar_name() {
  let dir = TempDir::new("dep-name-mismatch");
  let cfg_path = dir.path().join("cordis.yml");
  std::fs::write(&cfg_path, "[]\n").unwrap();
  let dep_wasm = dir.path().join("expected-dep.wasm");
  let wasm_bytes = wat::parse_str("(module)").unwrap();
  std::fs::write(&dep_wasm, &wasm_bytes).unwrap();
  let manifest = cordis_package_wasm::WasmPluginManifest { name: "impostor-dep".to_owned(), ..Default::default() };
  let sidecar_bytes = cordis_cli::encode_postcard(&manifest).unwrap();
  std::fs::write(dir.path().join("expected-dep.wasm.postcard"), &sidecar_bytes).unwrap();

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    allow_unsigned_wasm: true,
    wasm_deps: vec!["expected-dep.wasm".to_owned()],
    ..Default::default()
  };

  let logger = LoggerService::new().logger("test");
  let err = match NativeRuntime::boot(&cfg, &logger, Default::default()).await {
    Ok(rt) => {
      rt.shutdown().await;
      panic!("mismatched sidecar name must be rejected");
    }
    Err(err) => err,
  };
  assert!(err.to_string().contains("impostor-dep") && err.to_string().contains("expected-dep"), "unexpected error: {err}");
}

#[tokio::test]
async fn worker_mode_secret_flag_grants_secret_capability_ceiling() {
  let dir = TempDir::new("worker-secret-ceiling");
  let cfg_path = dir.path().join("cordis.yml");
  let wasm_path = dir.path().join("demo.wasm");
  std::fs::write(&wasm_path, crate::common::build_static_plugin_wasm(b"ok", b"secret-demo")).unwrap();
  std::fs::write(&cfg_path, "- id: demo\n  name: ./demo.wasm\n").unwrap();

  let cfg = WorkerConfig {
    path: cfg_path.to_string_lossy().into_owned(),
    base_url: Some(dir.path().to_string_lossy().into_owned()),
    allow_unsigned_wasm: true,
    secrets: vec![("API_KEY".to_owned(), cordis_cli::CliSecretValue::string("super-secret-value"))],
    ..Default::default()
  };

  let logger = LoggerService::new().logger("test");
  let rt = NativeRuntime::boot(&cfg, &logger, Default::default()).await.unwrap();
  let plugin_caps = match rt.wasm_loader().capability_ceiling() {
    cordis_package_wasm::WasmCapabilityCeilingPolicy::PerPlugin { ceilings, .. } => ceilings.get("demo").expect("demo ceiling must exist"),
    other => panic!("expected PerPlugin ceiling, got {other:?}"),
  };
  assert!(plugin_caps.allowed_secrets().contains("API_KEY"), "worker --secret must grant allowed_secrets for unsigned plugin");
  assert!(plugin_caps.allowed_secret_reveals().contains("API_KEY"), "worker --secret must grant allowed_secret_reveals for unsigned plugin");
  assert!(!plugin_caps.allowed_secrets().contains("OTHER_KEY"));
  rt.shutdown().await;
}

#[cfg(all(feature = "http", feature = "json"))]
#[test]
fn oci_auth_key_normalization_and_identity_token_fallback() {
  assert_eq!(cordis_cli::normalize_registry_server(Some("HTTPS://Registry.Hub.Docker.com/v2/")).unwrap(), "registry-1.docker.io");
  assert_eq!(cordis_cli::normalize_registry_server(Some("HTTP://Localhost:5000/")).unwrap(), "localhost:5000");

  let dir = TempDir::new("oci-auth-norm");
  let cfg_path = dir.path().join("config.json");
  std::fs::write(&cfg_path, r#"{"auths":{"HTTPS://Registry.Hub.Docker.com/v1/":{"identitytoken":"tok-from-identity"}}}"#).unwrap();
  let map = cordis_cli::load_docker_auth_map(Some(&cfg_path));
  let cred = map.get("registry-1.docker.io").expect("docker hub alias must normalize");
  assert_eq!(cred.password, "tok-from-identity");
}
