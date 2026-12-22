#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::integrity::{MlDsa65Keypair, MlDsa65PublicKey};
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{
    WasmConfigEntry, WasmConfigValue, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver,
    WasmResourceProfile, WasmRpcService, WasmSignatureEnvelope, decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};

/// Matches `PluginRequest` in `examples/wasm-plugin/src/lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

/// Matches `PluginResponse` in `examples/wasm-plugin/src/lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static SIGN_LOCK: Mutex<()> = Mutex::new(());
static COMPILED_COMPONENT_PATH: OnceLock<PathBuf> = OnceLock::new();
static EPHEMERAL_KEYPAIR: OnceLock<MlDsa65Keypair> = OnceLock::new();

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
            profile = WasmResourceProfile::parse(value).ok_or_else(|| {
                format!(
                    "unknown --profile value {value:?} (expected one of: minimal, standard, polyglot)"
                )
            })?;
        } else if arg == "--profile" {
            let value = iter.next().ok_or_else(|| {
                "missing value for --profile (expected one of: minimal, standard, polyglot)"
                    .to_owned()
            })?;
            profile = WasmResourceProfile::parse(value.as_ref()).ok_or_else(|| {
                format!(
                    "unknown --profile value {:?} (expected one of: minimal, standard, polyglot)",
                    value.as_ref()
                )
            })?;
        } else {
            return Err(format!(
                "unknown argument {arg:?} (usage: cordis-example-wasmtime-plugin [--profile <minimal|standard|polyglot>])"
            ));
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
/// from `examples/wasm-plugin` (`cordis:plugin@0.2.0`, `cordis-package-sdk`, zero inline WAT).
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
    let guest_dir = manifest_dir
        .parent()
        .ok_or("missing examples/ parent directory")?
        .join("wasm-plugin");
    let guest_manifest = guest_dir.join("Cargo.toml");
    let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR");
    let target_dir = resolve_guest_target_dir(&guest_dir, cargo_target_dir.as_deref());
    let wasm_path = target_dir
        .join("wasm32-wasip2")
        .join("debug")
        .join("cordis_example_wasm_plugin.wasm");

    let status = Command::new("cargo")
        .arg("build")
        .arg("--locked")
        .arg("--manifest-path")
        .arg(&guest_manifest)
        .arg("--target")
        .arg("wasm32-wasip2")
        .arg("--target-dir")
        .arg(&target_dir)
        .status()?;
    if !status.success() {
        return Err(format!(
            "failed to compile examples/wasm-plugin for wasm32-wasip2 (exit status: {status})"
        )
        .into());
    }
    if !wasm_path.exists() {
        return Err(format!(
            "compiled wasm32-wasip2 component not found at {}",
            wasm_path.display()
        )
        .into());
    }

    let _ = COMPILED_COMPONENT_PATH.set(wasm_path.clone());
    Ok(wasm_path)
}

/// Generates (once per process) an ephemeral FIPS 204 ML-DSA-65 keypair, signs
/// `wasm_path` into a detached `<wasm>.sig` postcard sidecar, and returns the
/// public key to register with `WasmPluginLoader::with_profile(profile)?.with_trusted_key(...)`.
pub fn sign_plugin_with_ephemeral_key(
    wasm_path: &Path,
) -> Result<MlDsa65PublicKey, Box<dyn std::error::Error>> {
    let _guard = SIGN_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let keypair = if let Some(existing) = EPHEMERAL_KEYPAIR.get() {
        existing
    } else {
        let generated = MlDsa65Keypair::generate()?;
        let _ = EPHEMERAL_KEYPAIR.set(generated);
        EPHEMERAL_KEYPAIR
            .get()
            .ok_or("failed to store ephemeral ML-DSA-65 keypair")?
    };

    let wasm_bytes = std::fs::read(wasm_path)?;
    let plugin_name = wasm_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned());
    let envelope = WasmSignatureEnvelope::sign(keypair.secret_key(), &wasm_bytes, plugin_name)?;
    let sidecar_path = WasmSignatureEnvelope::sidecar_path_for(wasm_path);
    std::fs::write(&sidecar_path, envelope.to_postcard()?)?;

    Ok(keypair.public_key().clone())
}

/// Builds a strict ML-DSA-65 [`WasmPluginLoader`] configured with `profile`.
pub fn create_demo_loader(
    profile: WasmResourceProfile,
    trusted_key: MlDsa65PublicKey,
) -> Result<WasmPluginLoader, Box<dyn std::error::Error>> {
    Ok(WasmPluginLoader::with_profile(profile)?
        .with_trusted_key(trusted_key)
        .with_allowed_events(["request", "host_greet", "lifecycle:disposed"]))
}

/// Builds typed `cordis:plugin@0.2.0` configuration entries for the demo plugin.
pub fn build_demo_config(greeting: &str) -> WasmPluginConfig {
    WasmPluginConfig::from_entries(vec![WasmConfigEntry::scalar(
        "greeting",
        WasmConfigValue::String(greeting.to_owned()),
    )])
}

/// Runs the end-to-end `cordis:plugin@0.2.0` host demo under `profile`.
pub async fn run_plugin_demo(
    profile: WasmResourceProfile,
) -> Result<(PluginResponse, PluginResponse), Box<dyn std::error::Error>> {
    let ctx = Context::new();

    // 1. Provide a capability-scoped host RPC service speaking binary postcard.
    let greeter = Arc::new(WasmRpcService::new_sync("greeter", |method, payload| {
        if method != "greet" {
            return Err(format!("unknown method: {method}"));
        }
        let req: PluginRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
        let reply = PluginResponse {
            greeting: format!("Hello from Wasmtime host, {}!", req.name),
            count: req.count.saturating_add(1),
            plugin: "host-greeter-rpc".to_owned(),
        };
        encode_postcard(&reply).map_err(|err| err.to_string())
    }));
    ctx.provide_named("greeter", greeter)?;

    // 2. Resolve, sign with an ephemeral ML-DSA-65 keypair, and load under `WasmTrustPolicy::Strict`.
    let wasm_path = resolve_compiled_plugin_wasm()?;
    let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path)?;
    let loader = create_demo_loader(profile, trusted_key)?;
    let compiled = loader.compile_file_async(&wasm_path).await?;
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["greeter"]),
        Some(observer.clone()),
    );

    // 3. Pass typed `cordis:plugin@0.2.0` configuration entries and activate the plugin fiber.
    let plugin_config = build_demo_config("Welcome");
    let fiber = ctx.components().use_component_with(
        component,
        Arc::new(plugin_config),
        FiberOptions::default(),
    )?;

    let snapshot = fiber.settle().await;
    if snapshot != FiberSnapshot::Active || fiber.state() != FiberState::Active {
        return Err(format!("plugin fiber failed to activate: {snapshot:?}").into());
    }

    let handle = observer
        .latest_handle()
        .ok_or("expected plugin handle to be recorded")?;

    // 4. Invoke guest-handled `request` event over binary postcard.
    let local_req = PluginRequest {
        name: "Cordis".to_owned(),
        count: 41,
    };
    let local_reply_bytes = handle
        .call_event("request", encode_postcard(&local_req)?)
        .await?;
    let local_reply: PluginResponse = decode_postcard(&local_reply_bytes)?;

    // 5. Invoke `host_greet` event, which calls back into the host's `greeter` RPC service.
    let rpc_req = PluginRequest {
        name: "Wasmtime".to_owned(),
        count: 9,
    };
    let rpc_reply_bytes = handle
        .call_event("host_greet", encode_postcard(&rpc_req)?)
        .await?;
    let rpc_reply: PluginResponse = decode_postcard(&rpc_reply_bytes)?;

    // 6. Dispose the plugin fiber and verify the Wasmtime store is deterministically dropped.
    fiber.dispose().await?;
    if !observer.drop_tracker().all_dropped() {
        return Err("expected Wasmtime store to drop on fiber disposal".into());
    }

    Ok((local_reply, rpc_reply))
}
