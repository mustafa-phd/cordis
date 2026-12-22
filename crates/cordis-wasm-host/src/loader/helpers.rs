use crate::abi::{WasmConfigEntry, WasmPluginConfig};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::limits::WasmResourceLimits;
use crate::manifest::{
    WasmManifestSignature, WasmPluginManifest, constant_time_eq_32, format_sha256_hex,
    parse_blake3_hex, parse_sha256_hex,
};
use crate::signature::{
    VerifiedWasmArtifact, WasmTrustStore, verify_manifest_ml_dsa_65_signature_with_digest,
};
use cordis_core::{
    Blake3Hash, Blake3Hasher, Context, CoreError, ErrorEvent, EventKey, FiberErrorReport,
    IntegrityLedger, MlDsa65PublicKey, blake3_hash,
};
use std::any::Any;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncReadExt as _;
use wasmtime::{Engine, Trap};

/// File extensions forbidden across all Cordis plugin loaders (native addons).
pub use crate::wasm_policy::FORBIDDEN_NATIVE_EXTENSION_STEMS as FORBIDDEN_NATIVE_EXTENSIONS;

/// Callback invoked whenever a subscribed event frame is dropped due to a full or closed queue.
pub type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;

/// Callback invoked whenever asynchronous event delivery fails with a [`WasmHostError`].
pub type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;

/// Pluggable verifier for post-quantum manifest signatures (such as ML-DSA) over `.wasm` bytes
/// and bound [`WasmPluginManifest`] metadata.
pub type WasmSignatureVerifier = Arc<
    dyn Fn(&[u8], &WasmPluginManifest, &WasmManifestSignature) -> Result<(), String>
        + Send
        + Sync
        + 'static,
>;

/// Rejects forbidden native addon file paths.
pub(super) fn reject_native_addon_path(path: &Path) -> Result<(), WasmHostError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if FORBIDDEN_NATIVE_EXTENSIONS.contains(&lower.as_str()) {
            return Err(WasmHostError::NativeAddonForbidden {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

/// Validates that `path` is not a forbidden native addon and ends with `.wasm` (ASCII case-insensitive).
pub(super) fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
    reject_native_addon_path(path)?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    if ext.as_deref() != Some("wasm") {
        return Err(WasmHostError::InvalidArtifact {
            message: format!("expected a .wasm component file, got {}", path.display()),
        });
    }
    Ok(())
}

const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";

/// Validates the 8-byte WebAssembly binary header in O(1) time without regex or unsafe code.
///
/// - Rejects non-`\0asm` or truncated (`< 8` bytes) inputs with [`WasmHostError::InvalidArtifact`].
/// - Rejects core WebAssembly 1.0 modules (`\0asm\x01\x00\x00\x00`) with
///   [`WasmHostError::UnsupportedCoreModule`].
/// - Accepts Component Model binaries (`\0asm\x0d\x00\x01\x00`).
/// - Rejects any other 4-byte version/layer header with [`WasmHostError::InvalidArtifact`].
pub(super) fn validate_wasm_component_header(
    path: Option<&Path>,
    bytes: &[u8],
) -> Result<(), WasmHostError> {
    if !bytes.starts_with(WASM_MAGIC) {
        let message = match path {
            Some(path) => format!(
                "file {} does not start with WebAssembly magic header",
                path.display()
            ),
            None => "binary does not start with WebAssembly magic header".to_owned(),
        };
        return Err(WasmHostError::InvalidArtifact { message });
    }
    if bytes.len() < 8 {
        let message = match path {
            Some(path) => format!(
                "file {} is truncated ({} bytes; expected at least 8-byte WebAssembly header)",
                path.display(),
                bytes.len()
            ),
            None => format!(
                "binary is truncated ({} bytes; expected at least 8-byte WebAssembly header)",
                bytes.len()
            ),
        };
        return Err(WasmHostError::InvalidArtifact { message });
    }
    match &bytes[4..8] {
        WASM_COMPONENT_MODEL_VERSION => Ok(()),
        WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule {
            path: path.map(Path::to_path_buf),
        }),
        version => {
            let message = match path {
                Some(path) => format!(
                    "file {} has unsupported WebAssembly binary header version {:02x?}; expected Component Model header {:02x?}",
                    path.display(),
                    version,
                    WASM_COMPONENT_MODEL_VERSION
                ),
                None => format!(
                    "binary has unsupported WebAssembly header version {:02x?}; expected Component Model header {:02x?}",
                    version, WASM_COMPONENT_MODEL_VERSION
                ),
            };
            Err(WasmHostError::InvalidArtifact { message })
        }
    }
}

/// Derives a default plugin name from `path`'s UTF-8 file stem, falling back to `"wasm-plugin"`.
pub(super) fn default_plugin_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("wasm-plugin")
        .to_owned()
}

/// Resolves the logical plugin name from `manifest.name` when non-blank, otherwise falling back
/// to the file stem (if a path is provided) or `"wasm-plugin"`.
pub(super) fn resolve_manifest_plugin_name(
    manifest: &WasmPluginManifest,
    path: Option<&Path>,
) -> String {
    if manifest.name.trim().is_empty() {
        path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path)
    } else {
        manifest.name.clone()
    }
}

/// Extracts the ML-DSA-65 signer key ID from `manifest.signature`, if present and valid.
pub(super) fn extract_manifest_signer_key_id(manifest: &WasmPluginManifest) -> Option<Blake3Hash> {
    manifest
        .signature
        .as_ref()
        .and_then(|sig| MlDsa65PublicKey::try_from_slice(&sig.public_key).ok())
        .map(|pk| pk.key_id())
}

/// Maps a sidecar `.wasm.sig` read error to [`WasmHostError::MissingSignature`] or [`WasmHostError::Io`].
pub(super) fn map_sidecar_read_error(sig_path: PathBuf, err: std::io::Error) -> WasmHostError {
    if err.kind() == std::io::ErrorKind::NotFound {
        WasmHostError::MissingSignature { path: sig_path }
    } else {
        WasmHostError::Io {
            path: sig_path,
            source: err,
        }
    }
}

/// Reads at most `max_bytes` from `path`, pre-checking file metadata length and capping the
/// reader with `Read::take(max_bytes + 1)` to prevent TOCTOU file growth.
pub(super) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, WasmHostError> {
    let file = std::fs::File::open(path).map_err(|source| WasmHostError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let meta_len = file
        .metadata()
        .map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if meta_len > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: meta_len,
            max_bytes,
        });
    }
    let take_limit = (max_bytes as u64).saturating_add(1);
    let capacity = usize::try_from(meta_len)
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(capacity);
    file.take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > max_bytes {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

/// Async version of [`read_file_bounded`] using `tokio::fs::File` and `AsyncReadExt::take`.
pub(super) async fn read_file_bounded_async(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, WasmHostError> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let meta_len = file
        .metadata()
        .await
        .map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if meta_len > max_bytes as u64 {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: meta_len,
            max_bytes,
        });
    }
    let take_limit = (max_bytes as u64).saturating_add(1);
    let capacity = usize::try_from(meta_len)
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(capacity);
    file.take(take_limit)
        .read_to_end(&mut buf)
        .await
        .map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > max_bytes {
        return Err(WasmHostError::FileTooLarge {
            path: path.to_path_buf(),
            actual_bytes: buf.len() as u64,
            max_bytes,
        });
    }
    Ok(buf)
}

const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";

pub(super) async fn hash_bytes_async(
    name: &str,
    bytes: Vec<u8>,
) -> Result<(Vec<u8>, Blake3Hash), WasmHostError> {
    tokio::task::spawn_blocking(move || {
        let digest = blake3_hash(&bytes);
        (bytes, digest)
    })
    .await
    .map_err(|err| {
        WasmHostError::from(err)
            .with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile))
    })
}

pub(super) fn verify_manifest_integrity_with_digest(
    manifest: &WasmPluginManifest,
    wasm_bytes: &[u8],
    signature_verifier: Option<&WasmSignatureVerifier>,
    trust_store: &WasmTrustStore,
    ledger: &Mutex<IntegrityLedger>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    let digest = blake3_hash(wasm_bytes);
    if let Some(ref expected_hex) = manifest.expected_blake3 {
        let expected = parse_blake3_hex(expected_hex)?;
        if !constant_time_eq_32(digest.as_bytes(), expected.as_bytes()) {
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
            return Err(WasmHostError::DigestMismatch {
                expected,
                actual: digest,
            });
        }
    }
    if let Some(ref expected_hex) = manifest.expected_sha256 {
        let expected = parse_sha256_hex(expected_hex)?;
        let actual = sha256_bytes(wasm_bytes);
        if !constant_time_eq_32(&actual, &expected) {
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
            return Err(WasmHostError::IntegrityMismatch {
                plugin_name: manifest.name.clone(),
                reason: format!(
                    "sha256 mismatch: expected {}, got {}",
                    format_sha256_hex(&expected),
                    format_sha256_hex(&actual)
                ),
            });
        }
    }
    let mut signer_key_id = None;
    if let Some(ref sig) = manifest.signature {
        if let Some(verifier) = signature_verifier {
            verifier(wasm_bytes, manifest, sig).map_err(|reason| {
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
            signer_key_id = extract_manifest_signer_key_id(manifest);
        } else if sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
            let key_id = verify_manifest_ml_dsa_65_signature_with_digest(
                digest,
                manifest,
                sig,
                Some(trust_store),
            )
            .map_err(|reason| {
                record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
                WasmHostError::IntegrityMismatch {
                    plugin_name: manifest.name.clone(),
                    reason,
                }
            })?;
            signer_key_id = Some(key_id);
        } else {
            record_wasm_ledger_event(ledger, "wasm.rejected", &manifest.name, digest, None);
            return Err(WasmHostError::IntegrityMismatch {
                plugin_name: manifest.name.clone(),
                reason: format!(
                    "manifest requires {} signature verification but no signature verifier is configured",
                    sig.algorithm
                ),
            });
        }
    }
    Ok(VerifiedWasmArtifact {
        digest,
        signer_key_id,
    })
}

pub(super) fn record_wasm_ledger_event(
    ledger: &Mutex<IntegrityLedger>,
    kind: &str,
    plugin_name: &str,
    digest: Blake3Hash,
    signer_key_id: Option<Blake3Hash>,
) {
    let mut hasher = Blake3Hasher::new();
    hasher
        .update(WASM_LEDGER_PAYLOAD_DOMAIN)
        .update_len_prefixed(kind.as_bytes())
        .update_len_prefixed(plugin_name.as_bytes())
        .update(digest.as_bytes());
    match signer_key_id {
        Some(key_id) => {
            hasher.update(&[1u8]).update(key_id.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    let payload_hash = hasher.finalize();
    ledger
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .append(kind, payload_hash);
}

pub(super) fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
    let report = FiberErrorReport {
        fiber: ctx.fiber().clone(),
        error: CoreError::custom(err.to_string()),
    };
    let events = ctx.components().events();
    if !events.has_hooks(ErrorEvent::NAME) {
        eprintln!(
            "[cordis-wasm-host] unhandled event delivery error on fiber #{}: {}",
            ctx.fiber().id(),
            err
        );
        return;
    }
    if let Err(listener_err) = events.emit::<ErrorEvent>(&report) {
        eprintln!(
            "[cordis-wasm-host] error listener failed while reporting fiber #{} error ({}): {}",
            ctx.fiber().id(),
            err,
            listener_err
        );
    }
}

pub(super) fn classify_wasmtime_error(
    err: &wasmtime::Error,
    limits: &WasmResourceLimits,
    stage: WasmLifecycleStage,
) -> WasmTrapKind {
    let trap = err.downcast_ref::<Trap>().copied().or_else(|| {
        err.chain()
            .find_map(|cause| cause.downcast_ref::<Trap>().copied())
    });

    if let Some(trap) = trap {
        return match trap {
            Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
                budget: match stage {
                    WasmLifecycleStage::Instantiate | WasmLifecycleStage::Init => {
                        limits.effective_init_fuel()
                    }
                    WasmLifecycleStage::Dispose => limits.dispose_fuel,
                    _ => limits.initial_fuel,
                },
            },
            Trap::Interrupt => WasmTrapKind::EpochInterrupted {
                deadline_ticks: limits.epoch_deadline,
            },
            Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
            other => WasmTrapKind::Other {
                detail: other.to_string(),
            },
        };
    }

    for cause in err.chain() {
        let msg = cause.to_string();
        if msg.contains("growing memory")
            || msg.contains("memory growth")
            || msg.contains("memory minimum size")
            || msg.contains("memory limit")
            || msg.contains("maximum memory size")
            || msg.contains("exceeds the maximum")
        {
            return WasmTrapKind::MemoryLimitExceeded {
                max_memory_bytes: limits.max_memory_bytes,
            };
        }
    }

    WasmTrapKind::Other {
        detail: err.root_cause().to_string(),
    }
}

pub(super) fn contextualize_wasmtime_error(
    plugin_name: &str,
    stage: WasmLifecycleStage,
    event_name: Option<&str>,
    limits: &WasmResourceLimits,
    err: wasmtime::Error,
    stderr_excerpt: Option<String>,
) -> WasmHostError {
    let trap = classify_wasmtime_error(&err, limits, stage);
    let mut context = WasmErrorContext::new(plugin_name, stage).with_trap(trap);
    if let Some(event_name) = event_name {
        context = context.with_event(event_name);
    }
    if let Some(stderr_excerpt) = stderr_excerpt {
        context = context.with_stderr_excerpt(stderr_excerpt);
    }
    WasmHostError::Wasmtime(err).with_context(context)
}

pub(super) fn spawn_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) {
    let interval = interval.max(Duration::from_nanos(1));
    let engine_weak = engine.weak();
    let _ = std::thread::Builder::new()
        .name("cordis-wasm-epoch-ticker".to_owned())
        .spawn(move || {
            loop {
                std::thread::sleep(interval);
                let Some(engine) = engine_weak.upgrade() else {
                    break;
                };
                tick_epoch.fetch_add(1, Ordering::Release);
                engine.increment_epoch();
            }
        });
}

pub(super) fn extract_postcard_config(
    raw: &Arc<dyn Any + Send + Sync>,
) -> Result<Vec<u8>, CoreError> {
    if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        return Ok(cfg.as_bytes().to_vec());
    }
    if let Some(bytes) = raw.downcast_ref::<Vec<u8>>() {
        return Ok(bytes.clone());
    }
    if raw.downcast_ref::<()>().is_some() {
        return Ok(Vec::new());
    }
    Err(CoreError::custom(
        "WASM plugin config must be WasmPluginConfig, Vec<u8>, or () (postcard binary only)",
    ))
}

pub(super) fn extract_typed_config(
    raw: &Arc<dyn Any + Send + Sync>,
    max_payload_bytes: usize,
) -> Result<Vec<WasmConfigEntry>, CoreError> {
    let entries = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
        cfg.entries()
            .map(<[WasmConfigEntry]>::to_vec)
            .unwrap_or_default()
    } else if let Some(entries) = raw.downcast_ref::<Vec<WasmConfigEntry>>() {
        entries.clone()
    } else if raw.downcast_ref::<()>().is_some() {
        Vec::new()
    } else {
        return Err(CoreError::custom(
            "WASM 0.2.0 plugin config must be WasmPluginConfig, Vec<WasmConfigEntry>, or ()",
        ));
    };

    let estimated: usize = entries.iter().fold(0usize, |acc, entry| {
        acc.saturating_add(entry.estimated_bytes())
    });
    if estimated > max_payload_bytes {
        return Err(CoreError::custom(format!(
            "typed config size {estimated} exceeds maximum allowed {max_payload_bytes} bytes"
        )));
    }
    Ok(entries)
}

/// Re-exported zero-dependency FIPS 180-4 SHA-256 helpers from `cordis-core`.
pub use cordis_core::{sha256_bytes, sha256_hex};
