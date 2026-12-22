//! Post-Quantum (ML-DSA-65) key generation, WASM artifact signing, and signature verification
//! commands for `cordis-cli`.
//!
//! All binary artifacts (keys, detached `.wasm.sig` envelopes, and trust bundles) use compact
//! `postcard` encoding with zero JSON on the signing/verification path.

use std::path::{Path, PathBuf};

use cordis_core::integrity::{
    Blake3Hash, IntegrityLedger, LedgerCheckpoint, MlDsa65Keypair, MlDsa65PublicKey,
    MlDsa65SecretKey,
};
use cordis_package_wasm::{WasmSignatureEnvelope, WasmTrustStore};
use serde::{Deserialize, Serialize};

use crate::cli::{KeygenOptions, SignLedgerOptions, SignWasmOptions, VerifyWasmOptions};
use crate::config::validate_wasm_plugin_path;

const SECRET_KEY_FILE_VERSION: u16 = 1;

#[derive(Serialize, Deserialize)]
struct SecretKeyFileEnvelope {
    version: u16,
    secret_key_bytes: Vec<u8>,
}

/// Result returned by [`run_keygen`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOutput {
    pub secret_key_path: PathBuf,
    pub public_key_path: PathBuf,
    pub key_id: Blake3Hash,
}

/// Result returned by [`run_sign_wasm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: Blake3Hash,
    pub signer_key_id: Blake3Hash,
    pub plugin_name: String,
}

/// Result returned by [`run_sign_ledger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignLedgerOutput {
    pub ledger_path: PathBuf,
    pub signature_path: PathBuf,
    pub entry_count: u64,
    pub head_hash: Blake3Hash,
    pub signer_key_id: Blake3Hash,
}

/// Result returned by [`run_verify_wasm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyWasmOutput {
    pub wasm_path: PathBuf,
    pub signature_path: PathBuf,
    pub digest: Blake3Hash,
    pub signer_key_id: Blake3Hash,
    pub plugin_name: Option<String>,
}

/// Loads one or more ML-DSA-65 public keys or `postcard` [`WasmTrustStore`] bundles from disk.
pub fn load_trust_store_from_paths(
    paths: &[String],
    base_dir: Option<&Path>,
) -> Result<WasmTrustStore, String> {
    let mut store = WasmTrustStore::new();
    for raw in paths {
        let p = Path::new(raw);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(dir) = base_dir {
            dir.join(p)
        } else {
            p.to_path_buf()
        };
        let loaded = WasmTrustStore::load_from_path(&resolved).map_err(|err| {
            format!(
                "failed to load trusted public key {}: {err}",
                resolved.display()
            )
        })?;
        store.extend_from(loaded);
    }
    Ok(store)
}

/// Decodes a `postcard`-encoded (or raw 4,032-byte FIPS 204) [`MlDsa65SecretKey`] from disk.
pub fn load_secret_key(path: &Path) -> Result<MlDsa65SecretKey, String> {
    let bytes = std::fs::read(path).map_err(|err| {
        format!(
            "failed to read ML-DSA-65 secret key {}: {err}",
            path.display()
        )
    })?;
    decode_secret_key_bytes(path, &bytes)
}

/// Asynchronously reads and decodes a `postcard`-encoded (or raw 4,032-byte FIPS 204)
/// [`MlDsa65SecretKey`] from disk without blocking Tokio worker threads.
pub(crate) async fn load_secret_key_async(path: &Path) -> Result<MlDsa65SecretKey, String> {
    let bytes = tokio::fs::read(path).await.map_err(|err| {
        format!(
            "failed to read ML-DSA-65 secret key {}: {err}",
            path.display()
        )
    })?;
    decode_secret_key_bytes(path, &bytes)
}

fn decode_secret_key_bytes(path: &Path, bytes: &[u8]) -> Result<MlDsa65SecretKey, String> {
    if let Ok((env, trailing)) = postcard::take_from_bytes::<SecretKeyFileEnvelope>(bytes)
        && trailing.is_empty()
        && env.version == SECRET_KEY_FILE_VERSION
    {
        return MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|err| {
            format!(
                "failed to decode ML-DSA-65 secret key {}: {err}",
                path.display()
            )
        });
    }
    MlDsa65SecretKey::try_from_slice(bytes).map_err(|err| {
        format!(
            "failed to decode ML-DSA-65 secret key {}: {err}",
            path.display()
        )
    })
}

/// Decodes a `postcard`-encoded (or raw 1,952-byte FIPS 204) [`MlDsa65PublicKey`] from disk.
pub fn load_public_key(path: &Path) -> Result<MlDsa65PublicKey, String> {
    let bytes = std::fs::read(path).map_err(|err| {
        format!(
            "failed to read ML-DSA-65 public key {}: {err}",
            path.display()
        )
    })?;
    if let Ok((pk, trailing)) = postcard::take_from_bytes::<MlDsa65PublicKey>(&bytes)
        && trailing.is_empty()
    {
        return Ok(pk);
    }
    MlDsa65PublicKey::try_from_slice(&bytes).map_err(|err| {
        format!(
            "failed to decode ML-DSA-65 public key {}: {err}",
            path.display()
        )
    })
}

/// Generates a fresh FIPS 204 ML-DSA-65 signing keypair and writes `postcard`-encoded secret and
/// public key files to disk (applying restrictive `0o600` permissions to the secret key on Unix).
pub fn run_keygen(options: &KeygenOptions) -> Result<KeygenOutput, String> {
    let secret_path = PathBuf::from(&options.out_secret);
    let public_path = PathBuf::from(&options.out_public);

    if !options.force {
        if secret_path.exists() {
            return Err(format!(
                "refusing to overwrite existing secret key {} (pass --force to overwrite)",
                secret_path.display()
            ));
        }
        if public_path.exists() {
            return Err(format!(
                "refusing to overwrite existing public key {} (pass --force to overwrite)",
                public_path.display()
            ));
        }
    }

    let keypair = MlDsa65Keypair::generate()
        .map_err(|err| format!("failed to generate ML-DSA-65 keypair: {err}"))?;
    let key_id = keypair.public_key().key_id();

    let sk_env = SecretKeyFileEnvelope {
        version: SECRET_KEY_FILE_VERSION,
        secret_key_bytes: keypair.secret_key().to_bytes().to_vec(),
    };
    let sk_bytes = postcard::to_allocvec(&sk_env)
        .map_err(|err| format!("failed to encode ML-DSA-65 secret key: {err}"))?;
    let pk_bytes = postcard::to_allocvec(keypair.public_key())
        .map_err(|err| format!("failed to encode ML-DSA-65 public key: {err}"))?;

    if let Some(parent) = secret_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }
    if let Some(parent) = public_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }

    write_secret_file(&secret_path, &sk_bytes)?;
    std::fs::write(&public_path, &pk_bytes).map_err(|err| {
        format!(
            "failed to write ML-DSA-65 public key {}: {err}",
            public_path.display()
        )
    })?;

    Ok(KeygenOutput {
        secret_key_path: secret_path,
        public_key_path: public_path,
        key_id,
    })
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| {
                format!(
                    "failed to create ML-DSA-65 secret key {}: {err}",
                    path.display()
                )
            })?;
        file.write_all(bytes).map_err(|err| {
            format!(
                "failed to write ML-DSA-65 secret key {}: {err}",
                path.display()
            )
        })?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                format!(
                    "failed to set 0600 permissions on {}: {err}",
                    path.display()
                )
            })?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes).map_err(|err| {
            format!(
                "failed to write ML-DSA-65 secret key {}: {err}",
                path.display()
            )
        })
    }
}

/// Resolves the logical plugin name to bind in a `.wasm.sig` envelope in O(1) time.
///
/// Resolution order:
/// 1. Explicit `--plugin-name` (must be non-empty after trimming).
/// 2. Non-empty `manifest.name` from an adjacent `.wasm.postcard` or `<stem>.manifest.postcard`
///    sidecar manifest (malformed or unreadable manifests fall back cleanly).
/// 3. Non-empty UTF-8 `wasm_path.file_stem()`.
fn resolve_sign_plugin_name(
    wasm_path: &Path,
    explicit_name: Option<&str>,
) -> Result<String, String> {
    if let Some(raw) = explicit_name {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(
                "plugin name cannot be empty or whitespace-only (omit --plugin-name to use the sidecar manifest name or .wasm file stem)"
                    .to_string(),
            );
        }
        return Ok(trimmed.to_string());
    }

    if let Some(manifest_name) = crate::config::find_wasm_sidecar_manifest(wasm_path)
        .and_then(|manifest_path| crate::config::load_wasm_manifest_file(&manifest_path).ok())
        .map(|manifest| manifest.name.trim().to_string())
        .filter(|name| !name.is_empty())
    {
        return Ok(manifest_name);
    }

    wasm_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(str::trim)
        .filter(|stem| !stem.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            format!(
                "cannot infer default plugin name from {} (pass --plugin-name <name> explicitly)",
                wasm_path.display()
            )
        })
}

/// Signs a `.wasm` plugin artifact with an ML-DSA-65 secret key and writes a detached
/// `postcard`-encoded [`WasmSignatureEnvelope`] sidecar (`.wasm.sig`).
pub fn run_sign_wasm(options: &SignWasmOptions) -> Result<SignWasmOutput, String> {
    validate_wasm_plugin_path(&options.wasm_path).map_err(|err| err.to_string())?;

    let wasm_path = PathBuf::from(&options.wasm_path);
    let resolved_plugin_name =
        resolve_sign_plugin_name(&wasm_path, options.plugin_name.as_deref())?;
    let wasm_bytes = std::fs::read(&wasm_path).map_err(|err| {
        format!(
            "failed to read wasm artifact {}: {err}",
            wasm_path.display()
        )
    })?;

    let secret_key = load_secret_key(Path::new(&options.secret_key_path))?;
    let envelope =
        WasmSignatureEnvelope::sign(&secret_key, &wasm_bytes, Some(resolved_plugin_name.clone()))
            .map_err(|err| format!("failed to sign {}: {err}", wasm_path.display()))?;
    let sig_bytes = envelope
        .to_postcard()
        .map_err(|err| format!("failed to encode signature envelope: {err}"))?;

    let signature_path = match options.out_path {
        Some(ref custom) => PathBuf::from(custom),
        None => WasmSignatureEnvelope::sidecar_path_for(&wasm_path),
    };
    if let Some(parent) = signature_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }
    std::fs::write(&signature_path, &sig_bytes).map_err(|err| {
        format!(
            "failed to write signature sidecar {}: {err}",
            signature_path.display()
        )
    })?;

    Ok(SignWasmOutput {
        wasm_path,
        signature_path,
        digest: envelope.artifact_digest,
        signer_key_id: envelope.key_id,
        plugin_name: resolved_plugin_name,
    })
}

/// Validates a `postcard`-encoded [`IntegrityLedger`], signs its head checkpoint with an
/// ML-DSA-65 secret key, and writes a detached `postcard`-encoded [`LedgerCheckpoint`] sidecar
/// (`<ledger>.sig`).
pub fn run_sign_ledger(options: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
    let ledger_path = PathBuf::from(&options.ledger_path);
    let ledger_bytes = std::fs::read(&ledger_path).map_err(|err| {
        format!(
            "failed to read integrity ledger {}: {err}",
            ledger_path.display()
        )
    })?;
    let ledger = IntegrityLedger::from_postcard_verified(&ledger_bytes).map_err(|err| {
        format!(
            "failed to verify integrity ledger {}: {err}",
            ledger_path.display()
        )
    })?;

    let secret_key = load_secret_key(Path::new(&options.secret_key_path))?;
    let checkpoint = ledger.sign_checkpoint(&secret_key).map_err(|err| {
        format!(
            "failed to sign ledger checkpoint {}: {err}",
            ledger_path.display()
        )
    })?;
    let sig_bytes = checkpoint
        .to_postcard()
        .map_err(|err| format!("failed to encode ledger checkpoint: {err}"))?;

    let signature_path = match options.out_path {
        Some(ref custom) => PathBuf::from(custom),
        None => LedgerCheckpoint::sidecar_path_for(&ledger_path),
    };
    if let Some(parent) = signature_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }
    std::fs::write(&signature_path, &sig_bytes).map_err(|err| {
        format!(
            "failed to write ledger checkpoint sidecar {}: {err}",
            signature_path.display()
        )
    })?;

    Ok(SignLedgerOutput {
        ledger_path,
        signature_path,
        entry_count: checkpoint.entry_count,
        head_hash: checkpoint.head_hash,
        signer_key_id: checkpoint.key_id,
    })
}

/// Verifies a `.wasm` plugin artifact against its detached `.wasm.sig` ML-DSA-65 signature
/// envelope and one or more trusted public key files.
pub fn run_verify_wasm(options: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
    validate_wasm_plugin_path(&options.wasm_path).map_err(|err| err.to_string())?;
    if options.trust_keys.is_empty() {
        return Err(
            "at least one --trust-key <public-key.pk> file is required to verify a WASM signature"
                .to_string(),
        );
    }

    let wasm_path = PathBuf::from(&options.wasm_path);
    let signature_path = match options.sig_path {
        Some(ref custom) => PathBuf::from(custom),
        None => WasmSignatureEnvelope::sidecar_path_for(&wasm_path),
    };

    let wasm_bytes = std::fs::read(&wasm_path).map_err(|err| {
        format!(
            "failed to read wasm artifact {}: {err}",
            wasm_path.display()
        )
    })?;
    let sig_bytes = std::fs::read(&signature_path).map_err(|err| {
        format!(
            "failed to read signature sidecar {}: {err}",
            signature_path.display()
        )
    })?;

    let envelope = WasmSignatureEnvelope::from_postcard(&sig_bytes).map_err(|err| {
        format!(
            "invalid signature sidecar {}: {err}",
            signature_path.display()
        )
    })?;
    let trust_store = load_trust_store_from_paths(&options.trust_keys, None)?;
    let verified = trust_store
        .verify_envelope(&wasm_bytes, &envelope, options.plugin_name.as_deref())
        .map_err(|err| format!("verification failed for {}: {err}", wasm_path.display()))?;

    Ok(VerifyWasmOutput {
        wasm_path,
        signature_path,
        digest: verified.digest,
        signer_key_id: verified.signer_key_id.unwrap_or(envelope.key_id),
        plugin_name: envelope.plugin_name,
    })
}

/// Formats [`KeygenOutput`] for stdout.
pub fn format_keygen_output(out: &KeygenOutput) -> String {
    format!(
        "Generated ML-DSA-65 signing keypair\n\
         Key ID (BLAKE3) : {}\n\
         Secret Key      : {}\n\
         Public Key      : {}",
        out.key_id.to_hex(),
        out.secret_key_path.display(),
        out.public_key_path.display(),
    )
}

/// Formats [`SignWasmOutput`] for stdout.
pub fn format_sign_wasm_output(out: &SignWasmOutput) -> String {
    format!(
        "Signed WASM artifact with ML-DSA-65\n\
         WASM Path       : {}\n\
         Signature Path  : {}\n\
         BLAKE3 Digest   : {}\n\
         Signer Key ID   : {}\n\
         Plugin Name     : {}",
        out.wasm_path.display(),
        out.signature_path.display(),
        out.digest.to_hex(),
        out.signer_key_id.to_hex(),
        out.plugin_name,
    )
}

/// Formats [`SignLedgerOutput`] for stdout.
pub fn format_sign_ledger_output(out: &SignLedgerOutput) -> String {
    format!(
        "Signed IntegrityLedger checkpoint with ML-DSA-65\n\
         Ledger Path     : {}\n\
         Signature Path  : {}\n\
         Entries         : {}\n\
         Head Hash       : {}\n\
         Signer Key ID   : {}",
        out.ledger_path.display(),
        out.signature_path.display(),
        out.entry_count,
        out.head_hash.to_hex(),
        out.signer_key_id.to_hex(),
    )
}

/// Formats [`VerifyWasmOutput`] for stdout.
pub fn format_verify_wasm_output(out: &VerifyWasmOutput) -> String {
    let mut text = format!(
        "OK: ML-DSA-65 signature verified\n\
         WASM Path       : {}\n\
         Signature Path  : {}\n\
         BLAKE3 Digest   : {}\n\
         Signer Key ID   : {}",
        out.wasm_path.display(),
        out.signature_path.display(),
        out.digest.to_hex(),
        out.signer_key_id.to_hex(),
    );
    if let Some(ref name) = out.plugin_name {
        text.push_str(&format!("\nPlugin Name     : {name}"));
    }
    text
}
