#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use cordis_core::integrity::{MlDsa65Keypair, MlDsa65PublicKey};
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
use cordis_package_wasm::{
    WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmRpcService, WasmSignatureEnvelope,
    decode_postcard, encode_postcard,
};
use serde::{Deserialize, Serialize};

/// Matches `PluginConfig` in `examples/wasm-plugin/src/lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginConfig {
    greeting: String,
}

/// Matches `PluginRequest` in `examples/wasm-plugin/src/lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginRequest {
    name: String,
    count: u32,
}

/// Matches `PluginResponse` in `examples/wasm-plugin/src/lib.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PluginResponse {
    greeting: String,
    count: u32,
    plugin: String,
}

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static SIGN_LOCK: Mutex<()> = Mutex::new(());
static COMPILED_COMPONENT_PATH: OnceLock<PathBuf> = OnceLock::new();
static EPHEMERAL_KEYPAIR: OnceLock<MlDsa65Keypair> = OnceLock::new();

fn resolve_guest_target_dir(guest_dir: &Path, cargo_target_dir: Option<&OsStr>) -> PathBuf {
    match cargo_target_dir {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => guest_dir.join("target"),
    }
}

/// Resolves (and compiles if needed) the `wasm32-wasip2` Component Model binary
/// from `examples/wasm-plugin` (`cordis-package-sdk`, zero inline WAT).
fn resolve_compiled_plugin_wasm() -> Result<PathBuf, Box<dyn std::error::Error>> {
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
/// public key to register with `WasmPluginLoader::with_defaults()?.with_trusted_key(...)`.
fn sign_plugin_with_ephemeral_key(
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

fn create_demo_loader(
    trusted_key: MlDsa65PublicKey,
) -> Result<WasmPluginLoader, Box<dyn std::error::Error>> {
    Ok(WasmPluginLoader::with_defaults()?
        .with_trusted_key(trusted_key)
        .with_allowed_events(["request", "host_greet", "lifecycle:disposed"]))
}

async fn run_plugin_demo() -> Result<(PluginResponse, PluginResponse), Box<dyn std::error::Error>> {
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
    let loader = create_demo_loader(trusted_key)?;
    let compiled = loader.compile_file_async(&wasm_path).await?;
    let observer = WasmPluginObserver::new();
    let component = loader.into_component_with_observer(
        compiled,
        Inject::from(["greeter"]),
        Some(observer.clone()),
    );

    // 3. Pass postcard-encoded configuration and activate the plugin fiber.
    let plugin_config = WasmPluginConfig::from_value(&PluginConfig {
        greeting: "Welcome".to_owned(),
    })?;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (local_reply, rpc_reply) = run_plugin_demo().await?;
    println!("Plugin local reply: {local_reply:?}");
    println!("Plugin host RPC reply: {rpc_reply:?}");
    println!("Plugin fiber disposed and Wasmtime store dropped cleanly.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runs_compiled_wasm32_wasip2_guest_with_postcard_rpc() {
        let (local_reply, rpc_reply) = run_plugin_demo()
            .await
            .expect("wasmtime plugin demo succeeds");

        assert_eq!(
            local_reply,
            PluginResponse {
                greeting: "Welcome, Cordis!".to_owned(),
                count: 42,
                plugin: "cordis-example-wasm-plugin".to_owned(),
            }
        );
        assert_eq!(
            rpc_reply,
            PluginResponse {
                greeting: "Hello from Wasmtime host, Wasmtime!".to_owned(),
                count: 10,
                plugin: "host-greeter-rpc".to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn enforces_inject_capability_scoping_on_compiled_guest() {
        let ctx = Context::new();
        let greeter = Arc::new(WasmRpcService::new_sync("greeter", |_method, _payload| {
            encode_postcard(&"ok").map_err(|err| err.to_string())
        }));
        ctx.provide_named("greeter", greeter).unwrap();

        let wasm_path = resolve_compiled_plugin_wasm().unwrap();
        let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();
        let loader = create_demo_loader(trusted_key).unwrap();
        let compiled = loader.compile_file_async(&wasm_path).await.unwrap();
        let observer = WasmPluginObserver::new();
        // Omit "greeter" from Inject to verify the host denies the capability call.
        let component =
            loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));

        let plugin_config = WasmPluginConfig::from_value(&PluginConfig {
            greeting: "Hello".to_owned(),
        })
        .unwrap();
        let fiber = ctx
            .components()
            .use_component_with(component, Arc::new(plugin_config), FiberOptions::default())
            .unwrap();

        assert_eq!(fiber.settle().await, FiberSnapshot::Active);
        let handle = observer.latest_handle().expect("plugin handle");

        let req = PluginRequest {
            name: "Blocked".to_owned(),
            count: 1,
        };
        let err = handle
            .call_event("host_greet", encode_postcard(&req).unwrap())
            .await
            .expect_err("host_greet must be denied without Inject(\"greeter\")");
        assert!(
            err.to_string().contains("capability denied"),
            "expected capability denied error, got: {err}"
        );

        fiber.dispose().await.unwrap();
        assert!(observer.drop_tracker().all_dropped());
    }

    #[test]
    fn resolve_guest_target_dir_falls_back_when_unset_or_empty() {
        let guest_dir = Path::new("/workspace/examples/wasm-plugin");
        let expected = guest_dir.join("target");

        assert_eq!(resolve_guest_target_dir(guest_dir, None), expected);
        assert_eq!(
            resolve_guest_target_dir(guest_dir, Some(OsStr::new(""))),
            expected
        );
    }

    #[test]
    fn resolve_guest_target_dir_preserves_relative_and_absolute_paths() {
        let guest_dir = Path::new("/workspace/examples/wasm-plugin");

        assert_eq!(
            resolve_guest_target_dir(guest_dir, Some(OsStr::new("custom-target"))),
            PathBuf::from("custom-target")
        );
        assert_eq!(
            resolve_guest_target_dir(guest_dir, Some(OsStr::new("/tmp/cordis-custom-target"))),
            PathBuf::from("/tmp/cordis-custom-target")
        );
    }

    #[tokio::test]
    async fn enforces_strict_ml_dsa_65_verification_policy() {
        use cordis_package_wasm::{WasmHostError, WasmTrustPolicy};

        let wasm_path = resolve_compiled_plugin_wasm().unwrap();
        let trusted_key = sign_plugin_with_ephemeral_key(&wasm_path).unwrap();
        let loader = create_demo_loader(trusted_key).unwrap();
        assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

        // A strict loader without the trusted key must reject the signed artifact.
        let untrusted_loader = WasmPluginLoader::with_defaults().unwrap();
        assert_eq!(untrusted_loader.trust_policy(), WasmTrustPolicy::Strict);
        match untrusted_loader.compile_file_async(&wasm_path).await {
            Err(WasmHostError::UntrustedKey { .. }) => {}
            Err(other) => panic!("expected UntrustedKey, got: {other}"),
            Ok(_) => panic!("strict loader without trusted key must reject signed artifact"),
        }

        // A strict loader must reject an unsigned copy with MissingSignature.
        let unsigned_copy =
            std::env::temp_dir().join(format!("cordis-unsigned-test-{}.wasm", std::process::id()));
        let _ = std::fs::remove_file(WasmSignatureEnvelope::sidecar_path_for(&unsigned_copy));
        std::fs::copy(&wasm_path, &unsigned_copy).unwrap();
        let missing_res = loader.compile_file_async(&unsigned_copy).await;
        let _ = std::fs::remove_file(&unsigned_copy);
        match missing_res {
            Err(WasmHostError::MissingSignature { .. }) => {}
            Err(other) => panic!("expected MissingSignature, got: {other}"),
            Ok(_) => panic!("strict loader must reject unsigned .wasm without .wasm.sig"),
        }
    }
}
