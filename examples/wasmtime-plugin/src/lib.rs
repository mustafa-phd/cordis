#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
pub use cordis_example_wasm_plugin::{PluginConfig, PluginRequest, PluginResponse};
use cordis_integrity::{MlDsa65Keypair, MlDsa65PublicKey};
use cordis_package_wasm::wire::config::WireConfigValue;
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceProfile, WasmRpcService, WasmSource, decode_postcard, encode_postcard, encode_wasm_envelope,
  sign_wasm_artifact, wasm_signature_sidecar_path,
};

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static SIGN_LOCK: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());
static COMPILED_COMPONENT_PATH: OnceLock<PathBuf> = OnceLock::new();
static EPHEMERAL_KEYPAIR: OnceLock<MlDsa65Keypair> = OnceLock::new();
static SIDECAR_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Configuration framing mode passed to `guest.apply` by the demo CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoConfigMode {
  /// Raw positional postcard `PluginConfig` string.
  Raw,
  /// Recursive `WireConfigValue::Object` matching `cordis.yml` host config framing.
  Wire,
  /// Empty `list<u8>` bytes exercising the plugin's default `"Hello"` greeting.
  Empty,
}

impl DemoConfigMode {
  /// Parses `<raw|wire|empty>`.
  pub fn parse(raw: &str) -> Option<Self> {
    match raw {
      "raw" => Some(Self::Raw),
      "wire" => Some(Self::Wire),
      "empty" => Some(Self::Empty),
      _ => None,
    }
  }
}

/// Parsed CLI options for `cordis-example-wasmtime-plugin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemoCliArgs {
  pub profile: WasmResourceProfile,
  pub config_mode: DemoConfigMode,
}

/// Parses optional `--profile <minimal|standard|polyglot>` and `--config-mode <raw|wire|empty>` CLI arguments.
///
/// Defaults to [`WasmResourceProfile::Standard`] and [`DemoConfigMode::Wire`].
pub fn parse_demo_args<I, S>(args: I) -> Result<DemoCliArgs, String>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
  let mut profile = WasmResourceProfile::Standard;
  let mut config_mode = DemoConfigMode::Wire;
  let mut iter = args.into_iter();
  while let Some(raw) = iter.next() {
    let arg = raw.as_ref();
    if let Some(value) = arg.strip_prefix("--profile=") {
      profile = WasmResourceProfile::parse(value).ok_or_else(|| format!("unknown --profile value {value:?} (expected one of: minimal, standard, polyglot)"))?;
    } else if arg == "--profile" {
      let value = iter.next().ok_or_else(|| "missing value for --profile (expected one of: minimal, standard, polyglot)".to_owned())?;
      profile = WasmResourceProfile::parse(value.as_ref()).ok_or_else(|| format!("unknown --profile value {:?} (expected one of: minimal, standard, polyglot)", value.as_ref()))?;
    } else if let Some(value) = arg.strip_prefix("--config-mode=") {
      config_mode = DemoConfigMode::parse(value).ok_or_else(|| format!("unknown --config-mode value {value:?} (expected one of: raw, wire, empty)"))?;
    } else if arg == "--config-mode" {
      let value = iter.next().ok_or_else(|| "missing value for --config-mode (expected one of: raw, wire, empty)".to_owned())?;
      config_mode = DemoConfigMode::parse(value.as_ref()).ok_or_else(|| format!("unknown --config-mode value {:?} (expected one of: raw, wire, empty)", value.as_ref()))?;
    } else {
      return Err(format!("unknown argument {arg:?} (usage: cordis-example-wasmtime-plugin [--profile <minimal|standard|polyglot>] [--config-mode <raw|wire|empty>])"));
    }
  }
  Ok(DemoCliArgs { profile, config_mode })
}

/// Parses optional `--profile <minimal|standard|polyglot>` CLI arguments.
///
/// Defaults to [`WasmResourceProfile::Standard`] when `--profile` is omitted.
pub fn parse_profile_args<I, S>(args: I) -> Result<WasmResourceProfile, String>
where
  I: IntoIterator<Item = S>,
  S: AsRef<str>,
{
  let mut profile = WasmResourceProfile::Standard;
  let mut iter = args.into_iter();
  while let Some(raw) = iter.next() {
    let arg = raw.as_ref();
    if let Some(value) = arg.strip_prefix("--profile=") {
      profile = WasmResourceProfile::parse(value).ok_or_else(|| format!("unknown --profile value {value:?} (expected one of: minimal, standard, polyglot)"))?;
    } else if arg == "--profile" {
      let value = iter.next().ok_or_else(|| "missing value for --profile (expected one of: minimal, standard, polyglot)".to_owned())?;
      profile = WasmResourceProfile::parse(value.as_ref()).ok_or_else(|| format!("unknown --profile value {:?} (expected one of: minimal, standard, polyglot)", value.as_ref()))?;
    } else {
      return Err(format!("unknown argument {arg:?} (usage: cordis-example-wasmtime-plugin [--profile <minimal|standard|polyglot>])"));
    }
  }
  Ok(profile)
}

/// Resolves the Cargo target directory for `examples/wasm-plugin`.
pub fn resolve_guest_target_dir(guest_dir: &Path, cargo_target_dir: Option<&OsStr>) -> PathBuf {
  match cargo_target_dir {
    Some(dir) if !dir.is_empty() => PathBuf::from(dir),
    _ => guest_dir.join("target"),
  }
}

/// Resolves (and compiles if needed) the `wasm32-wasip2` Component Model binary
/// from `examples/wasm-plugin` (`cordis:plugin@1.0.0`, `cordis-package-sdk`, zero inline WAT).
pub fn resolve_compiled_plugin_wasm() -> Result<PathBuf, Box<dyn std::error::Error>> {
  if let Ok(explicit) = std::env::var("CORDIS_WASM_PLUGIN_PATH") {
    let path = PathBuf::from(explicit);
    if path.exists() {
      return Ok(path);
    }
    return Err(format!("CORDIS_WASM_PLUGIN_PATH does not exist: {}", path.display()).into());
  }

  if let Some(cached) = COMPILED_COMPONENT_PATH.get() {
    return Ok(cached.clone());
  }
  let _guard = BUILD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
  if let Some(cached) = COMPILED_COMPONENT_PATH.get() {
    return Ok(cached.clone());
  }

  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let guest_dir = manifest_dir.parent().ok_or("missing examples/ parent directory")?.join("wasm-plugin");
  let guest_manifest = guest_dir.join("Cargo.toml");
  let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR");
  let target_dir = resolve_guest_target_dir(&guest_dir, cargo_target_dir.as_deref());
  let wasm_path = target_dir.join("wasm32-wasip2").join("debug").join("cordis_example_wasm_plugin.wasm");

  let status = Command::new("cargo").arg("build").arg("--manifest-path").arg(&guest_manifest).arg("--target").arg("wasm32-wasip2").arg("--target-dir").arg(&target_dir).status()?;
  if !status.success() {
    return Err(format!("failed to compile examples/wasm-plugin for wasm32-wasip2 (exit status: {status})").into());
  }
  if !wasm_path.exists() {
    return Err(format!("compiled wasm32-wasip2 component not found at {}", wasm_path.display()).into());
  }

  let _ = COMPILED_COMPONENT_PATH.set(wasm_path.clone());
  Ok(wasm_path)
}

fn write_sidecar_atomically(sidecar_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
  let parent = sidecar_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
  let file_name = sidecar_path.file_name().and_then(|name| name.to_str()).unwrap_or("plugin.wasm.sig");
  let seq = SIDECAR_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
  let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

  if let Err(err) = std::fs::write(&temp_path, bytes) {
    let _ = std::fs::remove_file(&temp_path);
    return Err(err);
  }
  if let Err(err) = std::fs::rename(&temp_path, sidecar_path) {
    let _ = std::fs::remove_file(&temp_path);
    return Err(err);
  }
  Ok(())
}

/// Generates (once per process) an ephemeral FIPS 204 ML-DSA-65 keypair, signs
/// `wasm_path` into a detached `<wasm>.sig` postcard sidecar, and returns the
/// public key to register with `WasmPluginLoader::with_profile(profile)?.with_trusted_key(...)`.
pub fn sign_plugin_with_ephemeral_key(wasm_path: &Path) -> Result<MlDsa65PublicKey, Box<dyn std::error::Error>> {
  let mut signed_paths = SIGN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
  let keypair = if let Some(existing) = EPHEMERAL_KEYPAIR.get() {
    existing
  } else {
    let generated = MlDsa65Keypair::generate()?;
    let _ = EPHEMERAL_KEYPAIR.set(generated);
    EPHEMERAL_KEYPAIR.get().ok_or("failed to store ephemeral ML-DSA-65 keypair")?
  };

  let sidecar_path = wasm_signature_sidecar_path(wasm_path);
  let tracked_path = std::fs::canonicalize(wasm_path).unwrap_or_else(|_| wasm_path.to_path_buf());
  if signed_paths.contains(&tracked_path) && sidecar_path.exists() {
    return Ok(keypair.public_key().clone());
  }

  let wasm_bytes = std::fs::read(wasm_path)?;
  let plugin_name = wasm_path.file_stem().map(|s| s.to_string_lossy().into_owned());
  let envelope = sign_wasm_artifact(keypair.secret_key(), &wasm_bytes, plugin_name, None)?;
  let encoded = encode_wasm_envelope(&envelope)?;
  write_sidecar_atomically(&sidecar_path, &encoded)?;
  signed_paths.insert(tracked_path);

  Ok(keypair.public_key().clone())
}

/// Builds a strict ML-DSA-65 [`WasmPluginLoader`] configured with `profile`.
pub fn create_demo_loader(profile: WasmResourceProfile, trusted_key: MlDsa65PublicKey) -> Result<WasmPluginLoader, Box<dyn std::error::Error>> {
  Ok(WasmPluginLoader::with_profile(profile)?.with_trusted_key(trusted_key).with_allowed_inject(["greeter"]).with_allowed_events(["lifecycle:disposed"]).with_allowed_provides(["example"]))
}

/// Builds binary `postcard` configuration for the demo plugin (`cordis:plugin@1.0.0`).
pub fn build_demo_config(greeting: &str) -> WasmPluginConfig {
  WasmPluginConfig::from_value(&PluginConfig { greeting: greeting.to_owned() }).expect("encode demo config")
}

/// Builds a recursive [`WireConfigValue::Object`] configuration payload exercising all 7
/// discriminants (`Null`, `Bool`, `Int`, `Float`, `String`, `Array`, `Object`) alongside `"greeting"`.
pub fn build_demo_wire_config(greeting: &str) -> WasmPluginConfig {
  let wire = WireConfigValue::Object(vec![
    ("flag".to_owned(), WireConfigValue::Bool(true)),
    ("count".to_owned(), WireConfigValue::Int(-42)),
    ("ratio".to_owned(), WireConfigValue::Float(3.5)),
    ("empty".to_owned(), WireConfigValue::Null),
    ("nested".to_owned(), WireConfigValue::Array(vec![WireConfigValue::Int(1), WireConfigValue::Object(vec![("inner".to_owned(), WireConfigValue::String("ignored".to_owned()))])])),
    ("greeting".to_owned(), WireConfigValue::String(greeting.to_owned())),
  ]);
  WasmPluginConfig::from_value(&wire).expect("encode demo WireConfigValue")
}

/// Runs the end-to-end `cordis:plugin@1.0.0` host demo under `profile` with `WireConfigValue` framing.
pub async fn run_plugin_demo(profile: WasmResourceProfile) -> Result<(PluginResponse, PluginResponse), Box<dyn std::error::Error>> {
  run_plugin_demo_with_config(profile, build_demo_wire_config("Welcome")).await
}

/// Runs the end-to-end `cordis:plugin@1.0.0` host demo under `profile` with an explicit [`WasmPluginConfig`].
pub async fn run_plugin_demo_with_config(profile: WasmResourceProfile, plugin_config: WasmPluginConfig) -> Result<(PluginResponse, PluginResponse), Box<dyn std::error::Error>> {
  let ctx = Context::new();

  // 1. Provide a capability-scoped host RPC service speaking binary postcard.
  let greeter = Arc::new(WasmRpcService::new_sync("greeter", |method, payload| {
    if method != "greet" {
      return Err(format!("unknown method: {method}"));
    }
    let req: PluginRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
    let reply = PluginResponse { greeting: format!("Hello from Wasmtime host, {}!", req.name), count: req.count.saturating_add(1), plugin: "host-greeter-rpc".to_owned() };
    encode_postcard(&reply).map_err(|err| err.to_string())
  }));
  ctx.provide_named("greeter", greeter)?;

  // 2. Resolve, sign with an ephemeral ML-DSA-65 keypair, and load under `WasmTrustPolicy::Strict`.
  let wasm_path = resolve_compiled_plugin_wasm()?;
  let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path)?;
  let loader = create_demo_loader(profile, trusted_key)?;
  let compiled = loader.compile(WasmSource::File(wasm_path), CompileOptions::default()).await?.ok_or("unexpected cache skip")?;
  let observer = WasmPluginObserver::new();
  let component = loader.into_component(compiled, ComponentOptions { inject: Inject::from(["greeter"]), manifest: None, observer: Some(observer.clone()) })?;

  // 3. Pass binary `postcard` configuration and activate the plugin fiber.
  let fiber = ctx.use_component_with(component, Arc::new(plugin_config), FiberOptions::default())?;

  let snapshot = fiber.settle().await;
  if snapshot != FiberSnapshot::Active || fiber.state() != FiberState::Active {
    return Err(format!("plugin fiber failed to activate: {snapshot:?}").into());
  }

  let handle = observer.latest_handle().ok_or("expected plugin handle to be recorded")?;

  // 4. Invoke guest-provided `example::request` over binary postcard.
  let local_req = PluginRequest { name: "Cordis".to_owned(), count: 41 };
  let local_reply: PluginResponse = handle.call_service_typed("example", "request", &local_req).await?;

  // 5. Invoke `example::host_greet`, which calls back into the host's `greeter` RPC service.
  let rpc_req = PluginRequest { name: "Wasmtime".to_owned(), count: 9 };
  let rpc_reply: PluginResponse = handle.call_service_typed("example", "host_greet", &rpc_req).await?;

  // 6. Dispose the plugin fiber.
  fiber.dispose().await?;

  Ok((local_reply, rpc_reply))
}
