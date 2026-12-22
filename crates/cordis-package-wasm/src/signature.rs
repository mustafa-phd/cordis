//! FIPS 204 ML-DSA-65 detached `.wasm.sig` signature envelopes, O(1) trust store,
//! and strict-by-default [`WasmTrustPolicy`] for Cordis WASM plugins.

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

pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";

const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
const MANIFEST_SIGNING_PAYLOAD_DOMAIN_V1: &[u8] = b"cordis:wasm:manifest-sig:v1\0";
const MANIFEST_SIGNING_PAYLOAD_DOMAIN_V2: &[u8] = b"cordis:wasm:manifest-sig:v2\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WasmTrustPolicy {
    #[default]
    Strict,
    AllowUnsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedWasmArtifact {
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmSignatureEnvelope {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub artifact_digest: Blake3Hash,
    pub plugin_name: Option<String>,
    pub signature: MlDsa65Signature,
}

impl WasmSignatureEnvelope {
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
        hash_opt_str(&mut hasher, plugin_name);
        hasher.finalize()
    }

    fn sign_with(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        plugin_name: Option<String>,
        sign_fn: impl FnOnce(&MlDsa65SecretKey, &[u8]) -> Result<MlDsa65Signature, String>,
    ) -> Result<Self, WasmHostError> {
        let key_id = secret_key.public_key().key_id();
        let artifact_digest = blake3_hash(wasm_bytes);
        let payload = Self::signing_payload(
            WASM_SIGNATURE_ENVELOPE_VERSION,
            &key_id,
            &artifact_digest,
            plugin_name.as_deref(),
        );
        let signature = sign_fn(secret_key, payload.as_bytes())
            .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })?;
        Ok(Self {
            version: WASM_SIGNATURE_ENVELOPE_VERSION,
            key_id,
            artifact_digest,
            plugin_name,
            signature,
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        plugin_name: Option<String>,
    ) -> Result<Self, WasmHostError> {
        Self::sign_with(secret_key, wasm_bytes, plugin_name, |sk, msg| {
            sk.sign(msg, WASM_SIGNATURE_CONTEXT)
                .map_err(|e| e.to_string())
        })
    }

    pub fn sign_deterministic(
        secret_key: &MlDsa65SecretKey,
        wasm_bytes: &[u8],
        plugin_name: Option<String>,
    ) -> Result<Self, WasmHostError> {
        Self::sign_with(secret_key, wasm_bytes, plugin_name, |sk, msg| {
            sk.sign_deterministic(msg, WASM_SIGNATURE_CONTEXT)
                .map_err(|e| e.to_string())
        })
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
        postcard::to_allocvec(self).map_err(WasmHostError::Postcard)
    }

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

    pub fn sidecar_path_for(wasm_path: &Path) -> PathBuf {
        let mut os = wasm_path.as_os_str().to_os_string();
        os.push(".");
        os.push(WASM_SIGNATURE_SIDECAR_EXT);
        PathBuf::from(os)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTrustBundle {
    pub keys: Vec<MlDsa65PublicKey>,
}

#[derive(Debug, Clone, Default)]
pub struct WasmTrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
}

impl WasmTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, public_key: MlDsa65PublicKey) -> Blake3Hash {
        let key_id = public_key.key_id();
        self.keys.insert(key_id, public_key);
        key_id
    }

    pub fn with_key(mut self, public_key: MlDsa65PublicKey) -> Self {
        self.insert(public_key);
        self
    }

    pub fn extend_from(&mut self, other: WasmTrustStore) {
        self.keys.extend(other.keys);
    }

    #[inline]
    pub fn get(&self, key_id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
        self.keys.get(key_id)
    }

    #[inline]
    pub fn contains(&self, key_id: &Blake3Hash) -> bool {
        self.keys.contains_key(key_id)
    }

    pub fn remove(&mut self, key_id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
        self.keys.remove(key_id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn key_ids(&self) -> impl Iterator<Item = &Blake3Hash> {
        self.keys.keys()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, WasmHostError> {
        let mut pairs: Vec<(Blake3Hash, &MlDsa65PublicKey)> =
            self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
        pairs.sort_by_key(|(id, _)| *id);
        let bundle = WasmTrustBundle {
            keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(),
        };
        postcard::to_allocvec(&bundle).map_err(WasmHostError::Postcard)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, WasmHostError> {
        if let Ok((pk, [])) = postcard::take_from_bytes::<MlDsa65PublicKey>(bytes) {
            return Ok(Self::new().with_key(pk));
        }
        if let Ok((bundle, [])) = postcard::take_from_bytes::<WasmTrustBundle>(bytes) {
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

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &Path) -> Result<Self, WasmHostError> {
        let io_err = |p: &Path, source| WasmHostError::Io {
            path: p.to_path_buf(),
            source,
        };
        let meta = std::fs::metadata(path).map_err(|e| io_err(path, e))?;
        if meta.is_file() {
            return Self::from_postcard(&std::fs::read(path).map_err(|e| io_err(path, e))?);
        }
        if meta.is_dir() {
            let mut paths: Vec<PathBuf> = std::fs::read_dir(path)
                .map_err(|e| io_err(path, e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| io_err(path, e))?
                .into_iter()
                .map(|e| e.path())
                .filter(|p| p.is_file() && is_trusted_key_dir_entry(p))
                .collect();
            paths.sort();
            let mut store = Self::new();
            for child in paths {
                let bytes = std::fs::read(&child).map_err(|e| io_err(&child, e))?;
                store.extend_from(Self::from_postcard(&bytes)?);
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

    pub fn verify_envelope(
        &self,
        wasm_bytes: &[u8],
        envelope: &WasmSignatureEnvelope,
        expected_plugin_name: Option<&str>,
    ) -> Result<VerifiedWasmArtifact, WasmHostError> {
        self.verify_envelope_with_digest(blake3_hash(wasm_bytes), envelope, expected_plugin_name)
    }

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
        if let Some(expected) = expected_plugin_name
            && envelope.plugin_name.as_deref() != Some(expected)
        {
            return Err(WasmHostError::PluginNameMismatch {
                expected: expected.to_owned(),
                actual: envelope.plugin_name.clone(),
            });
        }
        Ok(VerifiedWasmArtifact {
            digest: actual_digest,
            signer_key_id: Some(envelope.key_id),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn is_trusted_key_dir_entry(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        let l = n.to_ascii_lowercase();
        l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
    })
}

fn hash_sorted_set(hasher: &mut Blake3Hasher, set: &HashSet<String>) {
    let mut items: Vec<&str> = set.iter().map(String::as_str).collect();
    items.sort_unstable();
    hasher.update(&(items.len() as u64).to_le_bytes());
    for item in items {
        hasher.update_len_prefixed(item.as_bytes());
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1u8]).update_len_prefixed(s.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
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
    for set in [
        &manifest.inject,
        &manifest.allowed_events,
        &manifest.allowed_outbound_hosts,
        &manifest.allowed_env,
        &manifest.allowed_kv_stores,
        &manifest.allowed_variables,
    ] {
        hash_sorted_set(hasher, set);
    }
    hash_opt_str(hasher, manifest.fs_root.as_deref());
    hash_opt_str(hasher, manifest.profile.map(|p| p.as_str()));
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
            for val in [
                max_memory_bytes.map(|v| v as u64),
                max_payload_bytes.map(|v| v as u64),
                max_stdio_line_bytes.map(|v| v as u64),
                max_stdio_buffer_bytes.map(|v| v as u64),
                max_subscriptions.map(|v| v as u64),
                max_event_hops.map(u64::from),
                max_routes_per_plugin.map(|v| v as u64),
                max_head_hooks_per_plugin.map(|v| v as u64),
                max_active_timers.map(|v| v as u64),
                *min_timer_interval_ms,
                event_queue_capacity.map(|v| v as u64),
                max_concurrent_instances.map(|v| v as u64),
                max_table_elements.map(u64::from),
                max_instances.map(|v| v as u64),
                max_tables.map(|v| v as u64),
                max_memories.map(|v| v as u64),
                *init_fuel,
                *initial_fuel,
                *dispose_fuel,
                *epoch_deadline,
            ] {
                hash_opt_u64(hasher, val);
            }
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

fn sign_manifest_with(
    secret_key: &MlDsa65SecretKey,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
    sign_fn: impl FnOnce(&MlDsa65SecretKey, &[u8]) -> Result<MlDsa65Signature, String>,
) -> Result<WasmManifestSignature, WasmHostError> {
    let public_key = secret_key.public_key();
    let payload =
        manifest_signing_payload(&public_key.key_id(), &blake3_hash(wasm_bytes), manifest);
    let signature = sign_fn(secret_key, payload.as_bytes())
        .map_err(|reason| WasmHostError::InvalidSignatureEnvelope { reason })?;
    Ok(WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: public_key.to_bytes().to_vec(),
        signature: signature.as_bytes().to_vec(),
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_manifest_ml_dsa_65_signature(
    secret_key: &MlDsa65SecretKey,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
) -> Result<WasmManifestSignature, WasmHostError> {
    sign_manifest_with(secret_key, wasm_bytes, manifest, |sk, msg| {
        sk.sign(msg, WASM_SIGNATURE_CONTEXT)
            .map_err(|e| e.to_string())
    })
}

pub fn sign_manifest_ml_dsa_65_signature_deterministic(
    secret_key: &MlDsa65SecretKey,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
) -> Result<WasmManifestSignature, WasmHostError> {
    sign_manifest_with(secret_key, wasm_bytes, manifest, |sk, msg| {
        sk.sign_deterministic(msg, WASM_SIGNATURE_CONTEXT)
            .map_err(|e| e.to_string())
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn ml_dsa_65_signature_verifier(
    trust_store: Arc<WasmTrustStore>,
) -> crate::loader::WasmSignatureVerifier {
    Arc::new(move |wasm_bytes, manifest, manifest_sig| {
        verify_manifest_ml_dsa_65_signature(wasm_bytes, manifest, manifest_sig, Some(&trust_store))
    })
}

pub fn verify_manifest_ml_dsa_65_signature(
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
    manifest_sig: &WasmManifestSignature,
    trust_store: Option<&WasmTrustStore>,
) -> Result<(), String> {
    verify_manifest_ml_dsa_65_signature_with_digest(
        blake3_hash(wasm_bytes),
        manifest,
        manifest_sig,
        trust_store,
    )
    .map(|_| ())
}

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

#[inline]
pub fn blake3_bytes(data: &[u8]) -> [u8; 32] {
    *blake3_hash(data).as_bytes()
}

#[inline]
pub fn blake3_hex(data: &[u8]) -> String {
    blake3_hash(data).to_hex()
}
