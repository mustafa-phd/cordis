#![cfg(feature = "runtime")]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cordis_cli::include::{
  ComponentMap, ConfigValue, DEFAULT_ENV_SEPARATOR, Include, IncludeConfig, PRECEDENCE_BASE, PRECEDENCE_CLI_OVERRIDE, PRECEDENCE_ENV_INTERPOLATION, PRECEDENCE_ENV_PREFIXED, PRECEDENCE_OVERLAY_BASE,
  PRECEDENCE_PATCH, PatchOptions, ProvenanceSnapshot, ProvenanceSource, apply_patches, bind_cli_overrides, bind_prefixed_env, coerce_env_scalar,
};
use cordis_core::{Component, Context, EffectOutput};
use cordis_fs::{Fs, FsProvider, LocalFs, MountGuard};
use url::Url;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
  dir: PathBuf,
}

impl TempWorkspace {
  fn new(prefix: &str) -> Self {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cordis-include-prov-{prefix}-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    Self { dir }
  }

  fn write(&self, rel: &str, content: &str) {
    let p = self.dir.join(rel);
    if let Some(parent) = p.parent() {
      std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(p, content).expect("write file");
  }

  fn remove(&self, rel: &str) {
    let _ = std::fs::remove_file(self.dir.join(rel));
  }

  fn fs(&self) -> (Fs, MountGuard) {
    let url = Url::from_directory_path(&self.dir).expect("dir url");
    let fs = Fs::with_base_url(url).expect("fs with base");
    let guard = fs.mount("file:///", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).expect("mount local fs");
    (fs, guard)
  }
}

impl Drop for TempWorkspace {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.dir);
  }
}

fn obj(entries: impl IntoIterator<Item = (&'static str, ConfigValue)>) -> ConfigValue {
  ConfigValue::object(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect::<Vec<_>>())
}

#[test]
fn empty_patches_fast_path_preserves_data_and_has_no_warnings() {
  let base = vec![obj([("id", ConfigValue::String("svc".into())), ("name", ConfigValue::String("echo".into())), ("config", obj([("port", ConfigValue::Int(8080))]))])];
  let res = apply_patches(&base, &[]);
  assert_eq!(res.data, base);
  assert!(res.warnings.is_empty());
}

#[test]
fn coerce_env_scalar_handles_types_and_edge_cases() {
  assert_eq!(coerce_env_scalar(""), ConfigValue::String(String::new()));
  assert_eq!(coerce_env_scalar("null"), ConfigValue::Null);
  assert_eq!(coerce_env_scalar("NULL"), ConfigValue::Null);
  assert_eq!(coerce_env_scalar("~"), ConfigValue::Null);
  assert_eq!(coerce_env_scalar("true"), ConfigValue::Bool(true));
  assert_eq!(coerce_env_scalar("FALSE"), ConfigValue::Bool(false));
  assert_eq!(coerce_env_scalar("8080"), ConfigValue::Int(8080));
  assert_eq!(coerce_env_scalar("-42"), ConfigValue::Int(-42));
  // i64 overflow falls back safely to String
  assert_eq!(coerce_env_scalar("99999999999999999999999999999"), ConfigValue::String("99999999999999999999999999999".into()));
  assert_eq!(coerce_env_scalar("12.5"), ConfigValue::Float(12.5));
  assert_eq!(coerce_env_scalar("1e3"), ConfigValue::Float(1000.0));
  // Non-finite floats remain strings
  assert_eq!(coerce_env_scalar("NaN"), ConfigValue::String("NaN".into()));
  assert_eq!(coerce_env_scalar("inf"), ConfigValue::String("inf".into()));
  assert_eq!(coerce_env_scalar("-inf"), ConfigValue::String("-inf".into()));
  assert_eq!(coerce_env_scalar("hello-world"), ConfigValue::String("hello-world".into()));
}

#[test]
fn bind_prefixed_env_handles_nesting_shorthand_custom_sep_and_malformed_paths() {
  let mut items = vec![obj([
    ("id", ConfigValue::String("http".into())),
    ("name", ConfigValue::String("server".into())),
    ("config", obj([("port", ConfigValue::Int(8080)), ("host", ConfigValue::String("127.0.0.1".into()))])),
  ])];

  let mut env = HashMap::new();
  // Explicit config path
  env.insert("CORDIS__HTTP__CONFIG__PORT".into(), "9090".into());
  // Nested new object path
  env.insert("CORDIS__HTTP__CONFIG__TLS__ENABLED".into(), "true".into());
  // Shorthand into existing config object
  env.insert("CORDIS__HTTP__HOST".into(), "0.0.0.0".into());
  // Malformed / invalid paths that must be ignored gracefully
  env.insert("CORDIS".into(), "1".into());
  env.insert("CORDIS__HTTP".into(), "1".into());
  env.insert("CORDIS____HTTP__CONFIG__PORT".into(), "1111".into());
  env.insert("CORDIS__HTTP__CONFIG__".into(), "1111".into());
  env.insert("CORDIS__HTTP__ID".into(), "hijacked".into());
  env.insert("CORDIS__UNKNOWN__CONFIG__PORT".into(), "1234".into());
  // Traversing through scalar `port` (now Int(9090)) must not panic or corrupt `port`
  env.insert("CORDIS__HTTP__CONFIG__PORT__SUB".into(), "bad".into());
  env.insert("UNRELATED__HTTP__CONFIG__PORT".into(), "7777".into());

  let bound = bind_prefixed_env(&mut items, &env, "CORDIS", DEFAULT_ENV_SEPARATOR);
  assert_eq!(bound.len(), 3);

  let cfg = items[0].get("config").expect("config object");
  assert_eq!(items[0].spec_id(), Some("http"));
  assert_eq!(cfg.get("port"), Some(&ConfigValue::Int(9090)));
  assert_eq!(cfg.get("host"), Some(&ConfigValue::String("0.0.0.0".into())));
  assert_eq!(cfg.get("tls").and_then(|t| t.get("enabled")), Some(&ConfigValue::Bool(true)));

  // Custom separator and trailing separator in prefix
  let mut custom_env = HashMap::new();
  custom_env.insert("APP_DOT_HTTP_DOT_CONFIG_DOT_PORT".into(), "443".into());
  let bound_custom = bind_prefixed_env(&mut items, &custom_env, "APP_DOT_", "_DOT_");
  assert_eq!(bound_custom, vec![("http.config.port".to_owned(), "APP_DOT_HTTP_DOT_CONFIG_DOT_PORT".to_owned())]);
  assert_eq!(items[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(443)));
}

#[tokio::test]
async fn precedence_provenance_postcard_reload_invalidation_and_secret_redaction() {
  let ws = TempWorkspace::new("prec-prov");
  ws.write(
    "cordis.yml",
    r#"
- id: app
  name: echo
  config:
    baseOnly: "from-base"
    localKey: "from-base"
    modeKey: "from-base"
    modeLocalKey: "from-base"
    patchKey: "from-base"
    interpKey: "token=${SECRET_TOKEN}"
    literalKey: "$${NOT_A_VAR}"
    overrideInterpKey: "${INTERP_VAL:-fallback}"
    secretKey: "placeholder"
"#,
  );
  ws.write(
    "cordis.local.yml", r#"
- id: app
  config:
    localKey: "from-local"
    modeKey: "from-local"
    modeLocalKey: "from-local"
"#,
  );
  ws.write(
    "cordis.dev.yml", r#"
- id: app
  config:
    modeKey: "from-dev"
    modeLocalKey: "from-dev"
"#,
  );
  ws.write(
    "cordis.dev.local.yml", r#"
- id: app
  config:
    modeLocalKey: "from-dev-local"
"#,
  );

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));

  let secret_interp = "s3cr3t-interp-DO-NOT-LEAK-11111";
  let secret_prefixed = "s3cr3t-prefixed-DO-NOT-LEAK-22222";

  let mut env = HashMap::new();
  env.insert("SECRET_TOKEN".into(), secret_interp.into());
  env.insert("INTERP_VAL".into(), "from-interp".into());
  env.insert("CORDIS__APP__CONFIG__OVERRIDEINTERPKEY".into(), "from-prefixed-env".into());
  env.insert("CORDIS__APP__CONFIG__SECRETKEY".into(), secret_prefixed.into());

  let mut patch = PatchOptions { id: Some("app".into()), ..Default::default() };
  patch.set_override("disabled".into(), ConfigValue::Bool(false));

  let (fs, _mount) = ws.fs();
  let config = IncludeConfig { path: "cordis.yml".into(), mode: Some("dev".into()), patches: vec![patch], ..Default::default() }.with_env(Arc::new(env)).with_env_prefix("CORDIS");

  let inc = Include::start(ctx, fs, config, comps).await.expect("start include");
  inc.settle().await.expect("settle");
  assert_eq!(inc.revision(), 1);

  let tree = inc.effective_tree();
  let app_cfg = tree[0].get("config").expect("app config");
  assert_eq!(app_cfg.get("baseOnly"), Some(&ConfigValue::String("from-base".into())));
  assert_eq!(app_cfg.get("localKey"), Some(&ConfigValue::String("from-local".into())));
  assert_eq!(app_cfg.get("modeKey"), Some(&ConfigValue::String("from-dev".into())));
  assert_eq!(app_cfg.get("modeLocalKey"), Some(&ConfigValue::String("from-dev-local".into())));
  assert_eq!(app_cfg.get("interpKey"), Some(&ConfigValue::String(format!("token={secret_interp}"))));
  // $${NOT_A_VAR} stays literal and preserves base provenance (not EnvInterpolation)
  assert_eq!(app_cfg.get("literalKey"), Some(&ConfigValue::String("${NOT_A_VAR}".into())));
  // Prefixed env wins over ${VAR} interpolation
  assert_eq!(app_cfg.get("overrideInterpKey"), Some(&ConfigValue::String("from-prefixed-env".into())));
  assert_eq!(app_cfg.get("secretKey"), Some(&ConfigValue::String(secret_prefixed.into())));

  // Verify O(1) per-key provenance for every layer
  let p_base = inc.provenance("app.config.baseOnly").expect("base prov");
  assert_eq!(p_base.precedence, PRECEDENCE_BASE);
  assert!(matches!(p_base.source, ProvenanceSource::BaseFile { .. }));

  let p_literal = inc.provenance("app.config.literalKey").expect("literal prov");
  assert_eq!(p_literal.precedence, PRECEDENCE_BASE);

  let p_local = inc.provenance("app.config.localKey").expect("local prov");
  assert_eq!(p_local.precedence, PRECEDENCE_OVERLAY_BASE);
  assert!(matches!(
      p_local.source,
      ProvenanceSource::OverlayFile { layer: 0, ref path } if path.ends_with("cordis.local.yml")
  ));

  let p_mode = inc.provenance("app.config.modeKey").expect("mode prov");
  assert_eq!(p_mode.precedence, PRECEDENCE_OVERLAY_BASE + 1);
  assert!(matches!(
      p_mode.source,
      ProvenanceSource::OverlayFile { layer: 1, ref path } if path.ends_with("cordis.dev.yml")
  ));

  let p_mode_local = inc.provenance("app.config.modeLocalKey").expect("mode local prov");
  assert_eq!(p_mode_local.precedence, PRECEDENCE_OVERLAY_BASE + 2);
  assert!(matches!(
      p_mode_local.source,
      ProvenanceSource::OverlayFile { layer: 2, ref path } if path.ends_with("cordis.dev.local.yml")
  ));

  let p_patch = inc.provenance("app.disabled").expect("patch prov");
  assert_eq!(p_patch.precedence, PRECEDENCE_PATCH);
  assert_eq!(p_patch.source, ProvenanceSource::Patch { index: 0 });

  let p_interp = inc.provenance("app.config.interpKey").expect("interp prov");
  assert_eq!(p_interp.precedence, PRECEDENCE_ENV_INTERPOLATION);
  assert_eq!(p_interp.source, ProvenanceSource::EnvInterpolation { vars: vec!["SECRET_TOKEN".into()] });

  let p_prefixed = inc.provenance("app.config.overrideInterpKey").expect("prefixed prov");
  assert_eq!(p_prefixed.precedence, PRECEDENCE_ENV_PREFIXED);
  assert_eq!(p_prefixed.source, ProvenanceSource::EnvPrefixed { var: "CORDIS__APP__CONFIG__OVERRIDEINTERPKEY".into() });

  // Postcard round-trip + secret redaction check
  let snap = inc.provenance_snapshot();
  let encoded = postcard::to_allocvec(&snap).expect("encode postcard");
  let decoded: ProvenanceSnapshot = postcard::from_bytes(&encoded).expect("decode postcard");
  assert_eq!(snap, decoded);

  let debug_str = format!("{snap:?}");
  assert!(!debug_str.contains(secret_interp));
  assert!(!debug_str.contains(secret_prefixed));
  assert!(!encoded.windows(secret_interp.len()).any(|w| w == secret_interp.as_bytes()));
  assert!(!encoded.windows(secret_prefixed.len()).any(|w| w == secret_prefixed.as_bytes()));

  // Reload invalidation: remove cordis.dev.local.yml and remove prefixed env override
  ws.remove("cordis.dev.local.yml");
  let mut env2 = HashMap::new();
  env2.insert("SECRET_TOKEN".into(), secret_interp.into());
  inc.refresh_with_env(Arc::new(env2)).await.expect("refresh after overlay removal and env change");
  inc.settle().await.expect("settle after refresh");
  assert!(inc.revision() > 1);

  let tree2 = inc.effective_tree();
  let app_cfg2 = tree2[0].get("config").expect("app config 2");
  assert_eq!(app_cfg2.get("modeLocalKey"), Some(&ConfigValue::String("from-dev".into())));
  assert_eq!(app_cfg2.get("overrideInterpKey"), Some(&ConfigValue::String("fallback".into())));
  assert_eq!(app_cfg2.get("secretKey"), Some(&ConfigValue::String("placeholder".into())));

  // Provenance updated atomically with effective_tree
  let p_mode_local_after = inc.provenance("app.config.modeLocalKey").expect("modeLocalKey prov after removal");
  assert!(matches!(p_mode_local_after.source, ProvenanceSource::OverlayFile { layer: 1, .. }));
  let p_secret_after = inc.provenance("app.config.secretKey").expect("secretKey prov after env removal");
  assert_eq!(p_secret_after.precedence, PRECEDENCE_BASE);

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn concurrent_env_and_patch_mutations_during_reload_never_lose_updates() {
  let ws = TempWorkspace::new("concurrent-rev");
  ws.write(
    "cordis.yml", r#"
- id: app
  name: echo
  config:
    port: 8000
    tag: "${TAG:-init}"
"#,
  );

  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<(i64, String)>::new()));
  let seen_c = Arc::clone(&seen);
  let comps = ComponentMap::new();
  comps.register(
    "echo",
    Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
      let record = |c: &ConfigValue, s: &Arc<Mutex<Vec<(i64, String)>>>| {
        let port = match c.get("port") {
          Some(ConfigValue::Int(n)) => *n,
          _ => 0,
        };
        let tag = c.get("tag").and_then(ConfigValue::as_str).unwrap_or("").to_owned();
        s.lock().unwrap().push((port, tag));
      };
      record(&cfg, &seen_c);
      let sc = Arc::clone(&seen_c);
      let _ = ctx.fiber().on_update(move |next, _| {
        let sc = Arc::clone(&sc);
        Box::pin(async move {
          if let Ok(c) = next.downcast::<ConfigValue>() {
            record(&c, &sc);
          }
          Ok(())
        })
      });
      Ok(EffectOutput::None)
    }),
  );

  let (fs, _mount) = ws.fs();
  let inc = Include::start(ctx, fs, IncludeConfig { path: "cordis.yml".into(), ..Default::default() }.with_env(Arc::new(HashMap::new())).with_env_prefix("CORDIS"), comps).await.expect("start");
  inc.settle().await.expect("settle initial");
  let rev0 = inc.revision();

  // Concurrently update env, programmatic patches, and file refresh
  let inc1 = inc.clone();
  let inc2 = inc.clone();
  let inc3 = inc.clone();

  let t1 = tokio::spawn(async move {
    let mut env = HashMap::new();
    env.insert("TAG".into(), "v2".into());
    env.insert("CORDIS__APP__CONFIG__PORT".into(), "9999".into());
    inc1.refresh_with_env(Arc::new(env)).await
  });
  let t2 = tokio::spawn(async move {
    let mut p = PatchOptions { id: Some("app".into()), ..Default::default() };
    p.set_override("disabled".into(), ConfigValue::Bool(false));
    inc2.refresh_with_patches(vec![p]).await
  });
  let t3 = tokio::spawn(async move { inc3.refresh().await });

  t1.await.expect("join t1").expect("env refresh");
  t2.await.expect("join t2").expect("patch refresh");
  t3.await.expect("join t3").expect("plain refresh");
  inc.settle().await.expect("settle final");

  assert!(inc.revision() > rev0);
  let tree = inc.effective_tree();
  let cfg = tree[0].get("config").expect("config");
  assert_eq!(cfg.get("port"), Some(&ConfigValue::Int(9999)));
  assert_eq!(cfg.get("tag"), Some(&ConfigValue::String("v2".into())));
  assert_eq!(tree[0].get("disabled"), Some(&ConfigValue::Bool(false)));
  assert_eq!(inc.provenance("app.config.port").map(|p| p.source), Some(ProvenanceSource::EnvPrefixed { var: "CORDIS__APP__CONFIG__PORT".into() }));
  assert_eq!(inc.provenance("app.disabled").map(|p| p.source), Some(ProvenanceSource::Patch { index: 0 }));

  inc.dispose().await.expect("dispose");
}

#[tokio::test]
async fn cli_override_stage_beats_prefixed_env_records_rank_400_and_redacts_secrets() {
  assert_eq!(PRECEDENCE_CLI_OVERRIDE, 400);
  const { assert!(PRECEDENCE_CLI_OVERRIDE > PRECEDENCE_ENV_PREFIXED) };

  // Unit-check bind_cli_overrides rules: index lookup, case-insensitive ID, id mutation blocked.
  let mut items = vec![obj([
    ("id", ConfigValue::String("AppSvc".into())),
    ("name", ConfigValue::String("echo".into())),
    ("config", obj([("mode", ConfigValue::String("base".into())), ("port", ConfigValue::Int(3000))])),
  ])];
  let bound = bind_cli_overrides(&mut items, &[("appsvc.mode".into(), "debug".into()), ("0.port".into(), "8080".into()), ("appsvc.id".into(), "hijacked".into())]);
  assert_eq!(bound, vec![("AppSvc.config.mode".into(), "appsvc.mode".into()), ("AppSvc.config.port".into(), "0.port".into())]);
  assert_eq!(items[0].spec_id(), Some("AppSvc"), "id mutation must be blocked");
  assert_eq!(items[0].get("config").and_then(|c| c.get("mode")), Some(&ConfigValue::String("debug".into())));
  assert_eq!(items[0].get("config").and_then(|c| c.get("port")), Some(&ConfigValue::Int(8080)));

  // Full Include provenance + watch-mode sibling key preservation.
  let ws = TempWorkspace::new("cli-ovr-prov");
  ws.write(
    "cordis.yml", r#"
- id: app
  name: echo
  config:
    mode: "base"
    sibling: "v1"
    pattern: "default"
    api_token: "placeholder"
"#,
  );

  let ctx = Context::new();
  let comps = ComponentMap::new();
  comps.register("echo", Component::new(|_| Ok(EffectOutput::None)));

  let cli_secret = "cli-s3cr3t-DO-NOT-LEAK-99999";
  let mut env = HashMap::new();
  env.insert("CORDIS__APP__MODE".into(), "from-prefixed-env".into());

  let (fs, _mount) = ws.fs();
  let config = IncludeConfig { path: "cordis.yml".into(), ..Default::default() }.with_env(Arc::new(env)).with_env_prefix("CORDIS").with_cli_overrides(vec![
    ("app.mode".into(), "from-cli".into()),
    ("app.pattern".into(), "${UNSET_VAR}".into()),
    ("app.api_token".into(), cli_secret.into()),
  ]);

  let inc = Include::start(ctx, fs, config, comps).await.expect("start include with cli_overrides");
  inc.settle().await.expect("settle");

  let tree = inc.effective_tree();
  let cfg = tree[0].get("config").expect("app config");
  assert_eq!(cfg.get("mode"), Some(&ConfigValue::String("from-cli".into())));
  assert_eq!(cfg.get("pattern"), Some(&ConfigValue::String("${UNSET_VAR}".into())));
  assert_eq!(cfg.get("sibling"), Some(&ConfigValue::String("v1".into())));

  let p_mode = inc.provenance("app.config.mode").expect("cli mode provenance");
  assert_eq!(p_mode.precedence, PRECEDENCE_CLI_OVERRIDE);
  assert_eq!(p_mode.source, ProvenanceSource::CliOverride { key: "app.mode".into() });

  // Secret hygiene: raw CLI value must never appear in provenance snapshot or postcard encoding.
  let snap = inc.provenance_snapshot();
  let encoded = postcard::to_allocvec(&snap).expect("encode provenance snapshot");
  let decoded: ProvenanceSnapshot = postcard::from_bytes(&encoded).expect("decode provenance snapshot");
  assert_eq!(snap, decoded);
  assert!(!format!("{snap:?}").contains(cli_secret));
  assert!(!encoded.windows(cli_secret.len()).any(|w| w == cli_secret.as_bytes()));

  // Sibling key edit in cordis.yml survives refresh while CLI override remains pinned.
  ws.write(
    "cordis.yml", r#"
- id: app
  name: echo
  config:
    mode: "edited-base"
    sibling: "v2"
    pattern: "edited-pattern"
    api_token: "placeholder"
"#,
  );
  inc.refresh().await.expect("refresh after sibling edit");
  let tree2 = inc.effective_tree();
  let cfg2 = tree2[0].get("config").expect("app config 2");
  assert_eq!(cfg2.get("sibling"), Some(&ConfigValue::String("v2".into())));
  assert_eq!(cfg2.get("mode"), Some(&ConfigValue::String("from-cli".into())));
  assert_eq!(cfg2.get("pattern"), Some(&ConfigValue::String("${UNSET_VAR}".into())));

  inc.dispose().await.expect("dispose");
}
