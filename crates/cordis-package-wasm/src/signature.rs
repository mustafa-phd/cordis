//! FIPS 204 ML-DSA-65 detached `.wasm.sig` signature envelopes, O(1) trust store,
//! and strict-by-default [`WasmTrustPolicy`] for Cordis WASM plugins.
//!
//! Compiles cleanly on both native targets and `wasm32-unknown-unknown` with zero
//! `unsafe` code, zero JSON, and binary `postcard` framing.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use cordis_core::integrity::{
    Blake3Hash, Blake3Hasher, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, blake3_hash,
};
use serde::{Deserialize, Serialize};

use crate::error::WasmHostError;
use crate::manifest::{WasmManifestLimits, WasmManifestSignature, WasmPluginManifest};

/// Current binary format version of [`WasmSignatureEnvelope`].
pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;

/// FIPS 204 ML-DSA-65 domain-separation context for WASM plugin signatures.
pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";

/// Detached signature sidecar extension appended to `.wasm` paths (`<plugin>.wasm.sig`).
pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";

const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
const MANIFEST_SIGNING_PAYLOAD_DOMAIN_V1: &[u8] = b"cordis:wasm:manifest-sig:v1\0";
const MANIFEST_SIGNING_PAYLOAD_DOMAIN_V2: &[u8] = b"cordis:wasm:manifest-sig:v2\0";

/// Enforcement policy governing whether unsigned `.wasm` plugins are permitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WasmTrustPolicy {
    /// Strict post-quantum signature enforcement (default): every `.wasm` plugin
    /// must carry a valid ML-DSA-65 signature from a key in [`WasmTrustStore`]
    /// (or an explicitly configured signature verifier).
    #[default]
    Strict,
    /// Explicit development opt-out (`--allow-unsigned-wasm`): permits loading
    /// unsigned `.wasm` plugins while recording unsigned-load events in the ledger.
    AllowUnsigned,
}

/// Cryptographic provenance returned after verifying a `.wasm` artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedWasmArtifact {
    /// 32-byte BLAKE3 digest of the `.wasm` bytes.
    pub digest: Blake3Hash,
    /// BLAKE3 key ID of the trusted ML-DSA-65 publisher key, or `None` when loaded
    /// under [`WasmTrustPolicy::AllowUnsigned`].
    pub signer_key_id: Option<Blake3Hash>,
}

/// Detached `postcard`-encoded ML-DSA-65 signature envelope stored alongside a plugin
/// as `<plugin>.wasm.sig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmSignatureEnvelope {
    /// Format version (must equal [`WASM_SIGNATURE_ENVELOPE_VERSION`]).
    pub version: u16,
    /// 32-byte BLAKE3 fingerprint (`MlDsa65PublicKey::key_id`) of the signing key.
    pub key_id: Blake3Hash,
    /// 32-byte BLAKE3 digest of the signed `.wasm` binary bytes.
    pub artifact_digest: Blake3Hash,
    /// Optional logical plugin name bound into the signed payload.
    pub plugin_name: Option<String>,
    /// FIPS 204 ML-DSA-65 signature (3,309 bytes) over the canonical signing payload.
    pub signature: MlDsa65Signature,
}

impl WasmSignatureEnvelope {
    /// Computes the canonical domain-separated byte payload signed by ML-DSA-65.
    pub fn signing_payload(
        version: u16,
        key_id: &Blake3Hash,
        artifact_digest: &Blake3Hash,
        plugin_name: Option<&str>,
    ) -> Blake3Hash {
        let mut hasher = Blake3Hasher::new();
        hasher
            .update(SIGNING_PAYLOAD_DOMAIN)
            .update(&version.to_le_bytes())
            .update(key_id.as_bytes())
            .update(artifact_digest.as_bytes());
        match plugin_name {
            Some(name) => {
                hasher.update(&[1u8]).update_len_prefixed(name.as_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        hasher.finalize()
    }

    /// Signs `wasm_bytes` with `secret_key` using the OS CSPRNG (hedged FIPS 204 ML-DSA-65).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        plugin_name: Option<String>,
    ) -> Result<Self, WasmHostError> {
        let key_id = secret_key.public_key().key_id();
        let artifact_digest = blake3_hash(wasm_bytes);
        let payload = Self::signing_payload(
            WASM_SIGNATURE_ENVELOPE_VERSION,
            &key_id,
            &artifact_digest,
            plugin_name.as_deref(),
        );
        let signature = secret_key
            .sign(payload.as_bytes(), WASM_SIGNATURE_CONTEXT)
            .map_err(|err| WasmHostError::InvalidSignatureEnvelope {
                reason: err.to_string(),
            })?;
        Ok(Self {
            version: WASM_SIGNATURE_ENVELOPE_VERSION,
            key_id,
            artifact_digest,
            plugin_name,
            signature,
        })
    }

    /// Signs `wasm_bytes` with `secret_key` using deterministic FIPS 204 ML-DSA-65.
    ///
    /// Works identically on both native targets and `wasm32-unknown-unknown`.
    pub fn sign_deterministic(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        plugin_name: Option<String>,
    ) -> Result<Self, WasmHostError> {
        let key_id = secret_key.public_key().key_id();
        let artifact_digest = blake3_hash(wasm_bytes);
        let payload = Self::signing_payload(
            WASM_SIGNATURE_ENVELOPE_VERSION,
            &key_id,
            &artifact_digest,
            plugin_name.as_deref(),
        );
        let signature = secret_key
            .sign_deterministic(payload.as_bytes(), WASM_SIGNATURE_CONTEXT)
            .map_err(|err| WasmHostError::InvalidSignatureEnvelope {
                reason: err.to_string(),
            })?;
        Ok(Self {
            version: WASM_SIGNATURE_ENVELOPE_VERSION,
            key_id,
            artifact_digest,
            plugin_name,
            signature,
        })
    }

    /// Serializes this envelope to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
        postcard::to_allocvec(self).map_err(WasmHostError::Postcard)
    }

    /// Deserializes a [`WasmSignatureEnvelope`] from binary `postcard` bytes,
    /// rejecting trailing bytes and unsupported format versions.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
        let (envelope, trailing): (Self, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(|err| {
                WasmHostError::InvalidSignatureEnvelope {
                    reason: format!("failed to decode postcard signature envelope: {err}"),
                }
            })?;
        if !trailing.is_empty() {
            return Err(WasmHostError::InvalidSignatureEnvelope {
                reason: format!(
                    "unexpected {} trailing byte(s) after signature envelope",
                    trailing.len()
                ),
            });
        }
        if envelope.version != WASM_SIGNATURE_ENVELOPE_VERSION {
            return Err(WasmHostError::InvalidSignatureEnvelope {
                reason: format!(
                    "unsupported signature envelope version {} (expected {})",
                    envelope.version, WASM_SIGNATURE_ENVELOPE_VERSION
                ),
            });
        }
        Ok(envelope)
    }

    /// Returns the detached sidecar path `<wasm_path>.sig` for a `.wasm` plugin file.
    pub fn sidecar_path_for(wasm_path: &Path) -> PathBuf {
        let mut os = wasm_path.as_os_str().to_os_string();
        os.push(".");
        os.push(WASM_SIGNATURE_SIDECAR_EXT);
        PathBuf::from(os)
    }
}

/// Binary `postcard` bundle of trusted ML-DSA-65 public keys for persisting or
/// distributing a trust store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTrustBundle {
    pub keys: Vec<MlDsa65PublicKey>,
}

/// O(1) trust store mapping 32-byte BLAKE3 key IDs to trusted FIPS 204 ML-DSA-65
/// verifying keys.
#[derive(Debug, Clone, Default)]
pub struct WasmTrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
}

impl WasmTrustStore {
    /// Creates an empty [`WasmTrustStore`].
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    /// Inserts a trusted [`MlDsa65PublicKey`] and returns its BLAKE3 [`Blake3Hash`] key ID.
    pub fn insert(&mut self, public_key: MlDsa65PublicKey) -> Blake3Hash {
        let key_id = public_key.key_id();
        self.keys.insert(key_id, public_key);
        key_id
    }

    /// Builder helper adding a trusted [`MlDsa65PublicKey`] to this store.
    pub fn with_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        self.insert(public_key);
        self
    }

    /// Merges all keys from `other` into this trust store.
    pub fn extend_from(&mut self, other: WasmTrustStore) {
        self.keys.extend(other.keys);
    }

    /// Looks up a trusted [`MlDsa65PublicKey`] by its 32-byte BLAKE3 key ID in O(1) time.
    #[inline]
    pub fn get(&self, key_id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
        self.keys.get(key_id)
    }

    /// Returns `true` if `key_id` is trusted in O(1) time.
    #[inline]
    pub fn contains(&self, key_id: &Blake3Hash) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Removes a key by its BLAKE3 key ID.
    pub fn remove(&mut self, key_id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
        self.keys.remove(key_id)
    }

    /// Returns the number of trusted public keys in this store.
    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` if the trust store contains no keys.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Iterates over all trusted key IDs.
    pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.keys.keys()
    }

    /// Serializes this trust store as a `postcard`-encoded [`WasmTrustBundle`].
    pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
        let mut pairs: Vec<(Blake3Hash, &MlDsa65PublicKey)> =
            self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
        pairs.sort_by_key(|(id, _)| *id);
        let bundle = WasmTrustBundle {
            keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
        };
        postcard::to_allocvec(&bundle).map_err(WasmHostError::Postcard)
    }

    /// Deserializes either a single `postcard`-encoded [`MlDsa65PublicKey`], a
    /// [`WasmTrustBundle`], or raw 1,952-byte FIPS 204 public key bytes into a [`WasmTrustStore`].
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
        if let Ok((pk, trailing)) = postcard::take_from_bytes::<MlDsa65PublicKey>(bytes)
            && trailing.is_empty()
        {
            return Ok(Self::new().with_key(pk));
        }
        if let Ok((bundle, trailing)) = postcard::take_from_bytes::<WasmTrustBundle>(bytes)
            && trailing.is_empty()
        {
            let mut store = Self::new();
            for pk in bundle.keys {
                store.insert(pk);
            }
            return Ok(store);
        }
        if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
            return Ok(Self::new().with_key(pk));
        }
        Err(WasmHostError::InvalidSignatureEnvelope {
            reason: "failed to decode ML-DSA-65 public key or trust bundle".to_owned(),
        })
    }

    /// Loads trusted ML-DSA-65 public key(s) from a single key/bundle file or a directory
    /// containing `.pk`, `.pub`, or `.trust.postcard` files.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
        let meta = std::fs::metadata(path).map_err(|source| WasmHostError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if meta.is_file() {
            let bytes = std::fs::read(path).map_err(|source| WasmHostError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            return Self::from_postcard(&bytes);
        }
        if meta.is_dir() {
            let mut store = Self::new();
            let entries = std::fs::read_dir(path).map_err(|source| WasmHostError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let mut paths = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|source| WasmHostError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
                let child = entry.path();
                if child.is_file() && is_trusted_key_dir_entry(&child) {
                    paths.push(child);
                }
            }
            paths.sort();
            for child in paths {
                let bytes = std::fs::read(&child).map_err(|source| WasmHostError::Io {
                    path: child.clone(),
                    source,
                })?;
                let loaded = Self::from_postcard(&bytes)?;
                store.extend_from(loaded);
            }
            return Ok(store);
        }
        Err(WasmHostError::InvalidSignatureEnvelope {
            reason: format!(
                "trust key path {} is neither a regular file nor a directory",
                path.display()
            ),
        })
    }

    /// Verifies `envelope` against `wasm_bytes` using a single BLAKE3 hash pass and
    /// O(1) key lookup.
    ///
    /// When `expected_plugin_name` is `Some(expected)`, the envelope's signed `plugin_name`
    /// must be `Some(expected)`; missing or mismatched plugin names fail with
    /// [`WasmHostError::PluginNameMismatch`].
    pub fn verify_envelope(
        &self,
        wasm_bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
        expected_plugin_name: Option<&str>,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        let actual_digest = blake3_hash(wasm_bytes);
        self.verify_envelope_with_digest(actual_digest, envelope, expected_plugin_name)
    }

    /// Verifies `envelope` against a precomputed `actual_digest` in O(1) key lookup time.
    ///
    /// When `expected_plugin_name` is `Some(expected)`, the envelope's signed `plugin_name`
    /// must be `Some(expected)`; missing or mismatched plugin names fail with
    /// [`WasmHostError::PluginNameMismatch`].
    pub fn verify_envelope_with_digest(
        &self,
        actual_digest: Blake3Hash,
        envelope: &WasmSignatureEnvelope,
        expected_plugin_name: Option<&str>,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        if envelope.version != WASM_SIGNATURE_ENVELOPE_VERSION {
            return Err(WasmHostError::InvalidSignatureEnvelope {
                reason: format!(
                    "unsupported signature envelope version {} (expected {})",
                    envelope.version, WASM_SIGNATURE_ENVELOPE_VERSION
                ),
            });
        }
        if actual_digest != envelope.artifact_digest {
            return Err(WasmHostError::DigestMismatch {
                expected: envelope.artifact_digest,
                actual: actual_digest,
            });
        }
        let public_key = self
            .get(&envelope.key_id)
            .ok_or(WasmHostError::UntrustedKey {
                key_id: envelope.key_id,
            })?;
        let payload = WasmSignatureEnvelope::signing_payload(
            envelope.version,
            &envelope.key_id,
            &envelope.artifact_digest,
            envelope.plugin_name.as_deref(),
        );
        if !public_key.verify(
            payload.as_bytes(),
            &envelope.signature,
            WASM_SIGNATURE_CONTEXT,
        ) {
            return Err(WasmHostError::InvalidSignature {
                key_id: envelope.key_id,
            });
        }
        if let Some(expected) = expected_plugin_name {
            match envelope.plugin_name.as_deref() {
                Some(actual) if actual == expected => {}
                actual => {
                    return Err(WasmHostError::PluginNameMismatch {
                        expected: expected.to_owned(),
                        actual: actual.map(ToOwned::to_owned),
                    });
                }
            }
        }
        Ok(VerifiedWasmArtifact {
            digest: actual_digest,
            signer_key_id: Some(envelope.key_id),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn is_trusted_key_dir_entry(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".pk") || lower.ends_with(".pub") || lower.ends_with(".trust.postcard")
}

fn hash_sorted_set(hasher: &mut Blake3Hasher, set: &HashSet<String>) {
    let mut items: Vec<&str> = set.iter().map(String::as_str).collect();
    items.sort_unstable();
    hasher.update(&(items.len() as u64).to_le_bytes());
    for item in items {
        hasher.update_len_prefixed(item.as_bytes());
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1u8]).update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

fn hash_manifest_signing_fields(
    hasher: &mut Blake3Hasher,
    domain: &[u8],
    key_id: &Blake3Hash,
    artifact_digest: &Blake3Hash,
    manifest: &WasmPluginManifest,
) {
    hasher
        .update(domain)
        .update(key_id.as_bytes())
        .update(artifact_digest.as_bytes())
        .update_len_prefixed(manifest.name.as_bytes());
    hash_sorted_set(hasher, &manifest.inject);
    hash_sorted_set(hasher, &manifest.allowed_events);
    hash_sorted_set(hasher, &manifest.allowed_outbound_hosts);
    hash_sorted_set(hasher, &manifest.allowed_env);
    hash_sorted_set(hasher, &manifest.allowed_kv_stores);
    hash_sorted_set(hasher, &manifest.allowed_variables);
    match manifest.fs_root.as_deref() {
        Some(root) => {
            hasher.update(&[1u8]).update_len_prefixed(root.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    match manifest.profile {
        Some(profile) => {
            hasher
                .update(&[1u8])
                .update_len_prefixed(profile.as_str().as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    match manifest.limits.as_ref() {
        Some(WasmManifestLimits {
            max_memory_bytes,
            max_payload_bytes,
            max_stdio_line_bytes,
            max_stdio_buffer_bytes,
            max_subscriptions,
            max_event_hops,
            max_routes_per_plugin,
            max_head_hooks_per_plugin,
            max_active_timers,
            min_timer_interval_ms,
            event_queue_capacity,
            max_concurrent_instances,
            max_table_elements,
            max_instances,
            max_tables,
            max_memories,
            init_fuel,
            initial_fuel,
            dispose_fuel,
            epoch_deadline,
        }) => {
            hasher.update(&[1u8]);
            hash_opt_u64(hasher, max_memory_bytes.map(|v| v as u64));
            hash_opt_u64(hasher, max_payload_bytes.map(|v| v as u64));
            hash_opt_u64(hasher, max_stdio_line_bytes.map(|v| v as u64));
            hash_opt_u64(hasher, max_stdio_buffer_bytes.map(|v| v as u64));
            hash_opt_u64(hasher, max_subscriptions.map(|v| v as u64));
            hash_opt_u64(hasher, max_event_hops.map(u64::from));
            hash_opt_u64(hasher, max_routes_per_plugin.map(|v| v as u64));
            hash_opt_u64(hasher, max_head_hooks_per_plugin.map(|v| v as u64));
            hash_opt_u64(hasher, max_active_timers.map(|v| v as u64));
            hash_opt_u64(hasher, *min_timer_interval_ms);
            hash_opt_u64(hasher, event_queue_capacity.map(|v| v as u64));
            hash_opt_u64(hasher, max_concurrent_instances.map(|v| v as u64));
            hash_opt_u64(hasher, max_table_elements.map(u64::from));
            hash_opt_u64(hasher, max_instances.map(|v| v as u64));
            hash_opt_u64(hasher, max_tables.map(|v| v as u64));
            hash_opt_u64(hasher, max_memories.map(|v| v as u64));
            hash_opt_u64(hasher, *init_fuel);
            hash_opt_u64(hasher, *initial_fuel);
            hash_opt_u64(hasher, *dispose_fuel);
            hash_opt_u64(hasher, *epoch_deadline);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    match manifest.wasi.as_ref() {
        Some(wasi) => {
            let mode_byte = match wasi.stdio_mode {
                crate::manifest::WasmWasiStdioMode::Drop => 0u8,
                crate::manifest::WasmWasiStdioMode::BoundedLogger => 1u8,
            };
            hasher.update(&[
                1u8,
                mode_byte,
                u8::from(wasi.allow_stdout),
                u8::from(wasi.allow_stderr),
                u8::from(wasi.allow_wall_clock),
                u8::from(wasi.allow_monotonic_clock),
            ]);
            hash_opt_u64(hasher, wasi.max_stdio_line_bytes.map(|v| v as u64));
            hash_opt_u64(hasher, wasi.max_stdio_buffer_bytes.map(|v| v as u64));
            let mut sorted_env: Vec<(&str, &str)> = wasi
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            sorted_env.sort_unstable_by_key(|(k, _)| *k);
            hasher.update(&(sorted_env.len() as u64).to_le_bytes());
            for (k, v) in sorted_env {
                hasher
                    .update_len_prefixed(k.as_bytes())
                    .update_len_prefixed(v.as_bytes());
            }
            hasher.update(&(wasi.args.len() as u64).to_le_bytes());
            for arg in &wasi.args {
                hasher.update_len_prefixed(arg.as_bytes());
            }
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

fn manifest_signing_payload_v1(
    key_id: &Blake3Hash,
    artifact_digest: &Blake3Hash,
    manifest: &WasmPluginManifest,
) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    hash_manifest_signing_fields(
        &mut hasher,
        MANIFEST_SIGNING_PAYLOAD_DOMAIN_V1,
        key_id,
        artifact_digest,
        manifest,
    );
    hasher.finalize()
}

/// Computes the canonical v2 domain-separated BLAKE3 payload signed by ML-DSA-65 for an inline
/// [`WasmManifestSignature`], binding `key_id`, `artifact_digest`, `manifest.name`, all
/// sorted capability and resource limit grants, WASI policy, and canonical sorted `config_schema`.
pub fn manifest_signing_payload(
    key_id: &Blake3Hash,
    artifact_digest: &Blake3Hash,
    manifest: &WasmPluginManifest,
) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    hash_manifest_signing_fields(
        &mut hasher,
        MANIFEST_SIGNING_PAYLOAD_DOMAIN_V2,
        key_id,
        artifact_digest,
        manifest,
    );
    match manifest.config_schema.as_ref() {
        Some(schema) => {
            hasher.update(&[1u8, u8::from(schema.strict)]);
            let mut sorted_fields: Vec<(&str, &crate::manifest::WasmConfigFieldSchema)> =
                schema.fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted_fields.sort_unstable_by_key(|(k, _)| *k);
            hasher.update(&(sorted_fields.len() as u64).to_le_bytes());
            for (key, field_schema) in sorted_fields {
                hasher
                    .update_len_prefixed(key.as_bytes())
                    .update_len_prefixed(field_schema.field_type.as_str().as_bytes())
                    .update(&[u8::from(field_schema.required)]);
            }
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    hasher.finalize()
}

/// Signs `wasm_bytes` and `manifest` metadata into an inline [`WasmManifestSignature`]
/// using hedged FIPS 204 ML-DSA-65 and [`WASM_SIGNATURE_CONTEXT`].
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_manifest_ml_dsa_65_signature(
    secret_key: &MlDsa65SecretKey,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
) -> Result<WasmManifestSignature, WasmHostError> {
    let public_key = secret_key.public_key();
    let key_id = public_key.key_id();
    let artifact_digest = blake3_hash(wasm_bytes);
    let payload = manifest_signing_payload(&key_id, &artifact_digest, manifest);
    let signature = secret_key
        .sign(payload.as_bytes(), WASM_SIGNATURE_CONTEXT)
        .map_err(|err| WasmHostError::InvalidSignatureEnvelope {
            reason: err.to_string(),
        })?;
    Ok(WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: public_key.to_bytes().to_vec(),
        signature: signature.as_bytes().to_vec(),
    })
}

/// Signs `wasm_bytes` and `manifest` metadata into an inline [`WasmManifestSignature`]
/// using deterministic FIPS 204 ML-DSA-65 and [`WASM_SIGNATURE_CONTEXT`].
pub fn sign_manifest_ml_dsa_65_signature_deterministic(
    secret_key: &MlDsa65SecretKey,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
) -> Result<WasmManifestSignature, WasmHostError> {
    let public_key = secret_key.public_key();
    let key_id = public_key.key_id();
    let artifact_digest = blake3_hash(wasm_bytes);
    let payload = manifest_signing_payload(&key_id, &artifact_digest, manifest);
    let signature = secret_key
        .sign_deterministic(payload.as_bytes(), WASM_SIGNATURE_CONTEXT)
        .map_err(|err| WasmHostError::InvalidSignatureEnvelope {
            reason: err.to_string(),
        })?;
    Ok(WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: public_key.to_bytes().to_vec(),
        signature: signature.as_bytes().to_vec(),
    })
}

/// Builds a [`crate::WasmSignatureVerifier`] backed by FIPS 204 ML-DSA-65 and an O(1)
/// [`WasmTrustStore`] for verifying [`crate::WasmManifestSignature`] pins.
#[cfg(not(target_arch = "wasm32"))]
pub fn ml_dsa_65_signature_verifier(
    trust_store: Arc<WasmTrustStore>,
) -> crate::loader::WasmSignatureVerifier {
    Arc::new(move |wasm_bytes, manifest, manifest_sig| {
        verify_manifest_ml_dsa_65_signature(wasm_bytes, manifest, manifest_sig, Some(&trust_store))
    })
}

/// Verifies a [`crate::WasmManifestSignature`] using FIPS 204 ML-DSA-65 over the canonical
/// [`manifest_signing_payload`] binding `wasm_bytes` and `manifest`.
///
/// When `trust_store` is `Some(store)`, the public key's BLAKE3 `key_id` must be present
/// in `store` (O(1) lookup).
pub fn verify_manifest_ml_dsa_65_signature(
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
    manifest_sig: &WasmManifestSignature,
    trust_store: Option<&WasmTrustStore>,
) -> Result<(), String> {
    let artifact_digest = blake3_hash(wasm_bytes);
    verify_manifest_ml_dsa_65_signature_with_digest(
        artifact_digest,
        manifest,
        manifest_sig,
        trust_store,
    )
    .map(|_| ())
}

/// Verifies a [`crate::WasmManifestSignature`] using a precomputed BLAKE3 `artifact_digest`
/// so callers never hash `.wasm` bytes twice, returning the verified signer's BLAKE3 `key_id`.
pub fn verify_manifest_ml_dsa_65_signature_with_digest(
    artifact_digest: Blake3Hash,
    manifest: &WasmPluginManifest,
    manifest_sig: &WasmManifestSignature,
    trust_store: Option<&WasmTrustStore>,
) -> Result<Blake3Hash, String> {
    if !manifest_sig.algorithm.eq_ignore_ascii_case("ml-dsa-65") {
        return Err(format!(
            "unsupported signature algorithm {:?} (expected \"ml-dsa-65\")",
            manifest_sig.algorithm
        ));
    }
    let pk = MlDsa65PublicKey::try_from_slice(&manifest_sig.public_key)
        .map_err(|err| format!("invalid ML-DSA-65 public key: {err}"))?;
    let key_id = pk.key_id();
    if let Some(store) = trust_store
        && !store.contains(&key_id)
    {
        return Err(format!("untrusted ML-DSA-65 signing key {key_id}"));
    }
    let sig = MlDsa65Signature::try_from_slice(&manifest_sig.signature)
        .map_err(|err| format!("invalid ML-DSA-65 signature: {err}"))?;
    let payload_v2 = manifest_signing_payload(&key_id, &artifact_digest, manifest);
    if pk.verify(payload_v2.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
        return Ok(key_id);
    }
    if manifest.config_schema.is_none() {
        let payload_v1 = manifest_signing_payload_v1(&key_id, &artifact_digest, manifest);
        if pk.verify(payload_v1.as_bytes(), &sig, WASM_SIGNATURE_CONTEXT) {
            return Ok(key_id);
        }
    }
    Err(format!(
        "ML-DSA-65 signature verification failed for key {key_id}"
    ))
}

/// Computes the 32-byte BLAKE3 digest of `data`.
#[inline]
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    *blake3_hash(data).as_bytes()
}

/// Computes the 64-character lowercase hexadecimal BLAKE3 digest of `data`.
#[inline]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3_hash(data).to_hex()
}
