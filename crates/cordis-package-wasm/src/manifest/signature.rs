use super::{WasmManifestDependency, WasmManifestLimits, WasmPluginManifest, WasmWasiPolicy};
use crate::error::WasmHostError;
pub use cordis_integrity::{
  AttestationValue, DsseEnvelope, DsseSignature, InTotoStatement, KeyRoles, MAX_DSSE_ENVELOPE_BYTES, ResourceDescriptor, SignedEnvelope, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder,
  SlsaProvenancePolicy, SlsaProvenanceV1, SlsaRunDetails, TrustStore,
};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, MlDsa65PublicKey, blake3_hash, sidecar_path_for};
#[cfg(not(target_arch = "wasm32"))]
use cordis_integrity::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65SecretKey, PostcardCodec};
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashSet},
  path::{Path, PathBuf},
};
pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1;
pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1";
pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";
pub const WASM_PROVENANCE_SIDECAR_EXT: &str = "intoto.json";
pub const DEFAULT_SLSA_BUILD_TYPE: &str = "https://cordis.dev/slsa/wasm-plugin-build/v1";
pub const DEFAULT_SLSA_BUILDER_ID: &str = "https://cordis.dev/builders/cordis-cli/v1";
const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0";
const MANIFEST_DIGEST_DOMAIN: &[u8] = b"cordis:wasm:manifest-digest:v1\0";
fn sig_err(e: impl std::fmt::Display) -> WasmHostError {
  WasmHostError::InvalidSignatureEnvelope { reason: e.to_string() }
}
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
/// Unified signed envelope body binding the WASM artifact BLAKE3 digest, optional plugin name,
/// optional canonical manifest digest, and optional `[not_before, expires_at]` UNIX-second validity window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmArtifactSignatureBody {
  pub artifact_digest: Blake3Hash,
  pub plugin_name: Option<String>,
  pub manifest_digest: Option<Blake3Hash>,
  #[serde(default)]
  pub not_before: Option<u64>,
  #[serde(default)]
  pub expires_at: Option<u64>,
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
/// Verified WASM artifact bundle produced by [`verify_confined_wasm_artifact`].
#[derive(Debug, Clone)]
pub struct VerifiedWasmBundle {
  pub wasm_path: PathBuf,
  pub wasm_bytes: Vec<u8>,
  pub digest: Blake3Hash,
  pub signer_key_id: Blake3Hash,
  pub envelope: WasmSignedEnvelope,
  pub manifest_path: Option<PathBuf>,
  pub manifest: Option<WasmPluginManifest>,
  pub manifest_digest: Option<Blake3Hash>,
}
pub type WasmSignedEnvelope = SignedEnvelope<WasmArtifactSignatureBody>;
fn hash_canonical_postcard<T: Serialize>(domain: &[u8], value: &T) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(domain);
  let _ = h.update_postcard(value);
  h.finalize()
}
#[derive(Serialize)]
enum CanonicalConfigValue<'a> {
  Null,
  Bool(bool),
  Int(i64),
  Float(u64),
  String(&'a str),
  Array(Vec<CanonicalConfigValue<'a>>),
  Object(BTreeMap<&'a str, CanonicalConfigValue<'a>>),
}
impl<'a> CanonicalConfigValue<'a> {
  fn from_value(v: &'a ConfigValue) -> Self {
    match v {
      ConfigValue::Null => Self::Null,
      ConfigValue::Bool(b) => Self::Bool(*b),
      ConfigValue::Int(i) => Self::Int(*i),
      ConfigValue::Float(f) => Self::Float(if *f == 0.0 {
        0.0f64.to_bits()
      } else if f.is_nan() {
        f64::NAN.to_bits()
      } else {
        f.to_bits()
      }),
      ConfigValue::String(s) => Self::String(s),
      ConfigValue::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
      ConfigValue::Object(obj) => Self::Object(obj.iter().map(|(k, v)| (k.as_str(), Self::from_value(v))).collect()),
    }
  }
}
struct CanonicalSchemaFields<'a>(&'a BTreeMap<String, super::WasmConfigFieldSchema>);
impl Serialize for CanonicalSchemaFields<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_map(self.0.iter().map(|(k, f)| (k.as_str(), (f.field_type.as_str(), f.required, f.secret, f.default.as_ref().map(CanonicalConfigValue::from_value)))))
  }
}
struct SortedSet<'a>(&'a HashSet<String>);
impl Serialize for SortedSet<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    let mut out: Vec<&str> = self.0.iter().map(String::as_str).collect();
    out.sort_unstable();
    serializer.collect_seq(out)
  }
}
#[derive(Serialize)]
struct CanonicalManifest<'a> {
  name: &'a str,
  sets: [SortedSet<'a>; 12],
  dependencies: &'a [WasmManifestDependency],
  fs_root: Option<&'a str>,
  profile: Option<&'a str>,
  limits: Option<&'a WasmManifestLimits>,
  wasi: Option<&'a WasmWasiPolicy>,
  config_schema: Option<(bool, CanonicalSchemaFields<'a>)>,
}
/// Computes a deterministic canonical BLAKE3 digest of all policy-bearing fields in `m`
/// (excluding `signature` and `expected_blake3`).
pub fn manifest_canonical_digest(m: &WasmPluginManifest) -> Blake3Hash {
  hash_canonical_postcard(
    MANIFEST_DIGEST_DOMAIN,
    &CanonicalManifest {
      name: &m.name,
      sets: [
        SortedSet(&m.inject),
        SortedSet(&m.allowed_events),
        SortedSet(&m.allowed_outbound_hosts),
        SortedSet(&m.allowed_env),
        SortedSet(&m.allowed_kv_stores),
        SortedSet(&m.allowed_variables),
        SortedSet(&m.allowed_provides),
        SortedSet(&m.allowed_blob_containers),
        SortedSet(&m.allowed_messaging_topics),
        SortedSet(&m.allowed_sql_databases),
        SortedSet(&m.allowed_secrets),
        SortedSet(&m.allowed_secret_reveals),
      ],
      dependencies: &m.dependencies,
      fs_root: m.fs_root.as_deref(),
      profile: m.profile.map(crate::limits::WasmResourceProfile::as_str),
      limits: m.limits.as_ref(),
      wasi: m.wasi.as_ref(),
      config_schema: m.config_schema.as_ref().map(|s| (s.strict, CanonicalSchemaFields(&s.fields))),
    },
  )
}
pub fn wasm_envelope_signing_payload(v: u16, key_id: &Blake3Hash, body: &WasmArtifactSignatureBody) -> Blake3Hash {
  hash_canonical_postcard(
    SIGNING_PAYLOAD_DOMAIN,
    &(v, key_id.as_bytes(), body.artifact_digest.as_bytes(), body.plugin_name.as_deref(), body.manifest_digest.as_ref().map(Blake3Hash::as_bytes), body.not_before, body.expires_at),
  )
}
fn validate_validity_window(not_before: Option<u64>, expires_at: Option<u64>) -> Result<(), WasmHostError> {
  if let (Some(nb), Some(exp)) = (not_before, expires_at)
    && nb > exp
  {
    return Err(sig_err(format!("inverted signature validity window: not_before ({nb}) > expires_at ({exp})")));
  }
  Ok(())
}
pub fn encode_wasm_envelope(env: &WasmSignedEnvelope) -> Result<Vec<u8>, WasmHostError> {
  env.to_postcard().map_err(sig_err)
}
pub fn decode_wasm_envelope(bytes: &[u8]) -> Result<WasmSignedEnvelope, WasmHostError> {
  let env = WasmSignedEnvelope::from_postcard(bytes, WASM_SIGNATURE_ENVELOPE_VERSION, "signature envelope").map_err(sig_err)?;
  validate_validity_window(env.body.not_before, env.body.expires_at)?;
  Ok(env)
}
pub fn wasm_signature_sidecar_path(wasm_path: &Path) -> PathBuf {
  sidecar_path_for(wasm_path, WASM_SIGNATURE_SIDECAR_EXT)
}
pub fn wasm_provenance_sidecar_path(wasm_path: &Path) -> PathBuf {
  sidecar_path_for(wasm_path, WASM_PROVENANCE_SIDECAR_EXT)
}
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn sign_wasm_slsa_provenance_at(
  sk: &MlDsa65SecretKey, wasm: &[u8], subject_name: impl Into<String>, builder_id: impl Into<String>, build_type: impl Into<String>, external_parameters: BTreeMap<String, AttestationValue>,
  resolved_dependencies: Vec<ResourceDescriptor>, finished_on_unix_secs: Option<u64>,
) -> Result<DsseEnvelope, WasmHostError> {
  let subject = ResourceDescriptor::with_blake3(subject_name, blake3_hash(wasm));
  let metadata = finished_on_unix_secs.map(|ts| SlsaBuildMetadata { invocation_id: None, started_on: None, finished_on: Some(cordis_integrity::format_rfc3339_utc(ts)) });
  let provenance = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition { build_type: build_type.into(), external_parameters, internal_parameters: None, resolved_dependencies },
    run_details: SlsaRunDetails { builder: SlsaBuilder { id: builder_id.into(), version: BTreeMap::new(), builder_dependencies: Vec::new() }, metadata, byproducts: Vec::new() },
  };
  let statement = InTotoStatement::slsa_v1(vec![subject], provenance);
  DsseEnvelope::sign_statement(sk, &statement).map_err(sig_err)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_wasm_slsa_provenance(
  sk: &MlDsa65SecretKey, wasm: &[u8], subject_name: impl Into<String>, builder_id: impl Into<String>, build_type: impl Into<String>, external_parameters: BTreeMap<String, AttestationValue>,
  resolved_dependencies: Vec<ResourceDescriptor>,
) -> Result<DsseEnvelope, WasmHostError> {
  sign_wasm_slsa_provenance_at(sk, wasm, subject_name, builder_id, build_type, external_parameters, resolved_dependencies, Some(now_unix_secs()?))
}
fn map_common_integrity_err(err: IntegrityError) -> Result<WasmHostError, IntegrityError> {
  match err {
    IntegrityError::RevokedKey(key_id) => Ok(WasmHostError::RevokedKey { key_id }),
    IntegrityError::UntrustedKey(key_id) => Ok(WasmHostError::UntrustedKey { key_id }),
    IntegrityError::UnauthorizedRole { key_id, required, actual } => Ok(WasmHostError::UnauthorizedKeyRole { key_id, required, actual }),
    IntegrityError::NotYetValid { key_id, not_before, now } => Ok(WasmHostError::SignatureNotYetValid { key_id, not_before, now }),
    IntegrityError::Expired { key_id, expires_at, now } => Ok(WasmHostError::SignatureExpired { key_id, expires_at, now }),
    other => Err(other),
  }
}
pub(crate) fn map_provenance_err(err: IntegrityError, subject_name: Option<&str>) -> WasmHostError {
  map_common_integrity_err(err).unwrap_or_else(|other| {
    let plugin_name = subject_name.unwrap_or("<unknown>").to_owned();
    let reason = match other {
      IntegrityError::VerificationFailed => "SLSA provenance signature or subject verification failed".into(),
      other => format!("SLSA provenance verification failed: {other}"),
    };
    WasmHostError::IntegrityMismatch { plugin_name, reason }
  })
}
pub fn verify_wasm_slsa_provenance(
  store: &TrustStore, wasm: &[u8], envelope: &DsseEnvelope, subject_name: Option<&str>, policy: &SlsaProvenancePolicy,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), WasmHostError> {
  verify_wasm_slsa_provenance_at(store, wasm, envelope, subject_name, policy, now_unix_secs()?)
}
pub fn verify_wasm_slsa_provenance_at(
  store: &TrustStore, wasm: &[u8], envelope: &DsseEnvelope, subject_name: Option<&str>, policy: &SlsaProvenancePolicy, now_unix_secs: u64,
) -> Result<(Blake3Hash, InTotoStatement<SlsaProvenanceV1>), WasmHostError> {
  if subject_name.is_none_or(|s| s.trim().is_empty()) && store.delegations().iter().any(|d| d.roles.contains(KeyRoles::WASM_PLUGIN)) {
    return Err(WasmHostError::IntegrityMismatch {
      plugin_name: "<unknown>".into(),
      reason: "SLSA provenance verification requires a non-empty subject_name when WASM_PLUGIN path delegations are configured".into(),
    });
  }
  cordis_integrity::verify_slsa_provenance_v1_at(envelope, store, KeyRoles::WASM_PLUGIN, now_unix_secs, subject_name, wasm, policy).map_err(|err| map_provenance_err(err, subject_name))
}
fn now_unix_secs() -> Result<u64, WasmHostError> {
  cordis_integrity::current_unix_secs("verify_wasm_envelope_with_digest_at").map_err(sig_err)
}
pub fn verify_wasm_envelope(
  store: &TrustStore, wasm: &[u8], env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_digest_at(store, blake3_hash(wasm), env, expected_name, expected_manifest, now_unix_secs()?)
}
pub fn verify_wasm_envelope_with_digest_at(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>, now_unix_secs: u64,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_precomputed_digest_at(
    store,
    env,
    ExpectedWasmArtifact { digest: actual, name: expected_name, manifest_name: expected_manifest.map(|m| m.name.as_str()), manifest_digest: expected_manifest.map(manifest_canonical_digest) },
    now_unix_secs,
    None,
  )
}
fn map_trust_store_err(err: IntegrityError, key_id: Blake3Hash) -> WasmHostError {
  map_common_integrity_err(err).unwrap_or_else(|other| match other {
    IntegrityError::VerificationFailed => WasmHostError::InvalidSignature { key_id },
    other => sig_err(other),
  })
}
fn resolve_wasm_plugin_key<'a>(store: &'a TrustStore, key_id: &Blake3Hash, target_path: Option<&str>, now_unix_secs: u64) -> Result<&'a MlDsa65PublicKey, IntegrityError> {
  store.resolve_key_for_role_opt_path_at(key_id, KeyRoles::WASM_PLUGIN, target_path.filter(|s| !s.is_empty()), now_unix_secs)
}
fn check_validity_window_at(key_id: Blake3Hash, not_before: Option<u64>, expires_at: Option<u64>, now_unix_secs: u64) -> Result<(), WasmHostError> {
  if let Some(nb) = not_before
    && now_unix_secs < nb
  {
    return Err(WasmHostError::SignatureNotYetValid { key_id, not_before: nb, now: now_unix_secs });
  }
  if let Some(exp) = expires_at
    && now_unix_secs > exp
  {
    return Err(WasmHostError::SignatureExpired { key_id, expires_at: exp, now: now_unix_secs });
  }
  Ok(())
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type VerifiedSigCacheKey = (Blake3Hash, Blake3Hash, Blake3Hash);
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type VerifiedProvenanceCacheKey = (Blake3Hash, Blake3Hash, u64, u64);
#[cfg(not(target_arch = "wasm32"))]
fn verified_provenance_cache_key(envelope: &DsseEnvelope, artifact_digest: Blake3Hash, trust_store_gen: u64, subject_name: Option<&str>) -> VerifiedProvenanceCacheKey {
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:wasm:prov-cache:v1\0").update_len_prefixed(envelope.payload_type.as_bytes()).update_len_prefixed(envelope.payload.as_bytes());
  for sig in &envelope.signatures {
    h.update_len_prefixed(sig.keyid.as_bytes()).update_len_prefixed(sig.sig.as_bytes());
  }
  let subject_hash = match subject_name {
    Some(name) => {
      let digest = blake3_hash(name.as_bytes());
      let b = digest.as_bytes();
      u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
    None => 0,
  };
  (h.finalize(), artifact_digest, trust_store_gen, subject_hash)
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CachedProvenance {
  pub(crate) signer_key_id: Blake3Hash,
  pub(crate) finished_on_unix_secs: Option<u64>,
}
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_wasm_provenance_cached_at(
  store: &TrustStore, trust_store_gen: u64, wasm: &[u8], artifact_digest: Blake3Hash, envelope: &DsseEnvelope, subject_name: Option<&str>, policy: &SlsaProvenancePolicy, now_unix_secs: u64,
  prov_cache: &std::sync::Mutex<cordis_core::LruCache<VerifiedProvenanceCacheKey, CachedProvenance>>,
) -> Result<CachedProvenance, WasmHostError> {
  let key = verified_provenance_cache_key(envelope, artifact_digest, trust_store_gen, subject_name);
  let cached = cordis_core::lock::lock(prov_cache).get(&key).copied();
  if let Some(cached) = cached {
    if let Err(err) = revalidate_cached_signer_at(store, cached.signer_key_id, (None, None), subject_name, now_unix_secs) {
      cordis_core::lock::lock(prov_cache).remove(&key);
      return Err(err);
    }
    if let Err(err) = policy.verify_finished_on_freshness(cached.finished_on_unix_secs, Some(now_unix_secs)) {
      cordis_core::lock::lock(prov_cache).remove(&key);
      return Err(map_provenance_err(err, subject_name));
    }
    return Ok(cached);
  }
  let (signer_key_id, stmt) = verify_wasm_slsa_provenance_at(store, wasm, envelope, subject_name, policy, now_unix_secs)?;
  let cached = CachedProvenance { signer_key_id, finished_on_unix_secs: stmt.predicate.finished_on_unix_secs() };
  cordis_core::lock::lock(prov_cache).insert(key, cached);
  Ok(cached)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_wasm_artifact_with_window(
  sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, manifest: Option<&WasmPluginManifest>, not_before: Option<u64>, expires_at: Option<u64>,
) -> Result<WasmSignedEnvelope, WasmHostError> {
  validate_validity_window(not_before, expires_at)?;
  SignedEnvelope::sign_with(
    sk,
    WASM_SIGNATURE_ENVELOPE_VERSION,
    WasmArtifactSignatureBody { artifact_digest: blake3_hash(wasm), plugin_name, manifest_digest: manifest.map(manifest_canonical_digest), not_before, expires_at },
    wasm_envelope_signing_payload,
    WASM_SIGNATURE_CONTEXT,
    false,
  )
  .map_err(sig_err)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_wasm_artifact(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, manifest: Option<&WasmPluginManifest>) -> Result<WasmSignedEnvelope, WasmHostError> {
  sign_wasm_artifact_with_window(sk, wasm, plugin_name, manifest, None, None)
}
pub fn verify_wasm_envelope_with_digest(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_digest_at(store, actual, env, expected_name, expected_manifest, now_unix_secs()?)
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn verified_sig_cache_key(env: &WasmSignedEnvelope) -> VerifiedSigCacheKey {
  (env.key_id, wasm_envelope_signing_payload(env.version, &env.key_id, &env.body), blake3_hash(env.signature.as_bytes()))
}
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_wasm_envelope_cached_with_precomputed_digest_at(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest_name: Option<&str>, expected_manifest_digest: Option<Blake3Hash>,
  now_unix_secs: u64, sig_cache: &std::sync::Mutex<cordis_core::LruCache<VerifiedSigCacheKey, ()>>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_precomputed_digest_at(
    store,
    env,
    ExpectedWasmArtifact { digest: actual, name: expected_name, manifest_name: expected_manifest_name, manifest_digest: expected_manifest_digest },
    now_unix_secs,
    Some(sig_cache),
  )
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn revalidate_cached_signer_at(store: &TrustStore, key_id: Blake3Hash, window: (Option<u64>, Option<u64>), target_path: Option<&str>, now: u64) -> Result<(), WasmHostError> {
  let (not_before, expires_at) = window;
  validate_validity_window(not_before, expires_at)?;
  resolve_wasm_plugin_key(store, &key_id, target_path, now).map_err(|err| map_trust_store_err(err, key_id))?;
  check_validity_window_at(key_id, not_before, expires_at, now)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reject_unbound_policy_overrides(manifest: Option<&WasmPluginManifest>, env: &WasmSignedEnvelope, plugin_name: &str) -> Result<(), WasmHostError> {
  if manifest.is_some_and(WasmPluginManifest::has_policy_overrides) && env.body.manifest_digest.is_none() {
    return Err(WasmHostError::UnsignedPluginRejected { plugin_name: plugin_name.to_owned() });
  }
  Ok(())
}
#[cfg(not(target_arch = "wasm32"))]
fn has_ext_ci(name: &str, exts: &[&str]) -> bool {
  exts.iter().any(|ext| crate::wasm_policy::ends_with_ascii_ci(name, ext))
}
#[cfg(not(target_arch = "wasm32"))]
fn trust_path_io_err(path: &Path, msg: impl std::fmt::Display) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: msg.to_string() }
}
#[derive(Clone, Copy)]
struct ExpectedWasmArtifact<'a> {
  digest: Blake3Hash,
  name: Option<&'a str>,
  manifest_name: Option<&'a str>,
  manifest_digest: Option<Blake3Hash>,
}
fn verify_wasm_envelope_with_precomputed_digest_at(
  store: &TrustStore, env: &WasmSignedEnvelope, expected: ExpectedWasmArtifact<'_>, now_unix_secs: u64,
  #[cfg(not(target_arch = "wasm32"))] sig_cache: Option<&std::sync::Mutex<cordis_core::LruCache<VerifiedSigCacheKey, ()>>>, #[cfg(target_arch = "wasm32")] _sig_cache: Option<&()>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  if env.version != WASM_SIGNATURE_ENVELOPE_VERSION {
    return Err(sig_err(format!("unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})", env.version)));
  }
  validate_validity_window(env.body.not_before, env.body.expires_at)?;
  if expected.digest != env.body.artifact_digest {
    return Err(WasmHostError::DigestMismatch { expected: env.body.artifact_digest, actual: expected.digest });
  }
  let expected_name = expected.name.map(str::trim).filter(|s| !s.is_empty());
  let manifest_name = expected.manifest_name.map(str::trim).filter(|s| !s.is_empty());
  let signed_plugin_name = env.body.plugin_name.as_deref().map(str::trim).filter(|s| !s.is_empty());
  let target_path = expected_name.or(manifest_name);
  let pk = resolve_wasm_plugin_key(store, &env.key_id, target_path, now_unix_secs).map_err(|err| map_trust_store_err(err, env.key_id))?;
  if let Some(signed_name) = signed_plugin_name
    && Some(signed_name) != target_path
  {
    resolve_wasm_plugin_key(store, &env.key_id, Some(signed_name), now_unix_secs).map_err(|err| map_trust_store_err(err, env.key_id))?;
  }
  if expected.manifest_digest.is_some()
    && let Some(m_name) = manifest_name
    && Some(m_name) != target_path
  {
    resolve_wasm_plugin_key(store, &env.key_id, Some(m_name), now_unix_secs).map_err(|err| map_trust_store_err(err, env.key_id))?;
  }
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(cache) = sig_cache {
    let key = verified_sig_cache_key(env);
    if cordis_core::lock::lock(cache).get(&key).is_none() {
      pk.verify_strict(key.1.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT).map_err(|err| map_trust_store_err(err, env.key_id))?;
      cordis_core::lock::lock(cache).insert(key, ());
    }
  } else {
    let payload = wasm_envelope_signing_payload(env.version, &env.key_id, &env.body);
    pk.verify_strict(payload.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT).map_err(|err| map_trust_store_err(err, env.key_id))?;
  }
  #[cfg(target_arch = "wasm32")]
  {
    let payload = wasm_envelope_signing_payload(env.version, &env.key_id, &env.body);
    pk.verify_strict(payload.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT).map_err(|err| map_trust_store_err(err, env.key_id))?;
  }
  check_validity_window_at(env.key_id, env.body.not_before, env.body.expires_at, now_unix_secs)?;
  if let Some(exp) = expected.name.filter(|&e| env.body.plugin_name.as_deref() != Some(e)) {
    return Err(WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: env.body.plugin_name.clone() });
  }
  if expected.name.is_none()
    && let Some(m_name) = manifest_name
    && let Some(signed_name) = signed_plugin_name
    && signed_name != m_name
  {
    return Err(WasmHostError::PluginNameMismatch { expected: m_name.to_owned(), actual: env.body.plugin_name.clone() });
  }
  match (env.body.manifest_digest, expected.manifest_digest) {
    (Some(expected_md), Some(actual_md)) if expected_md == actual_md => {}
    (Some(_) | None, Some(_)) => {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: target_path.unwrap_or("<unknown>").to_owned(),
        reason: "signature envelope manifest_digest does not match canonical manifest".into(),
      });
    }
    (Some(_), None) => {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: expected.name.or(env.body.plugin_name.as_deref()).unwrap_or("<unknown>").to_owned(),
        reason: "signature envelope binds a manifest_digest but no manifest was provided".into(),
      });
    }
    (None, None) => {}
  }
  Ok(VerifiedWasmArtifact { digest: expected.digest, signer_key_id: Some(env.key_id) })
}
/// Reads a WASM artifact and its sidecars under optional `CapDir` confinement and verifies its
/// ML-DSA-65 signature against `trust_store`.
///
/// Detached `.wasm.sig` envelopes take precedence over an embedded `manifest.signature`.
/// Any sidecar manifest declaring policy overrides (`has_policy_overrides()`) must be
/// cryptographically bound by `envelope.body.manifest_digest`.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub fn verify_confined_wasm_artifact(
  wasm_path: &Path, base_dir: Option<&Path>, trust_store: &TrustStore, expected_name: Option<&str>, max_wasm_bytes: usize, max_sig_bytes: usize, max_manifest_bytes: usize,
) -> Result<VerifiedWasmBundle, WasmHostError> {
  let bundle = super::read_confined_wasm_bundle(wasm_path, base_dir, max_wasm_bytes, max_sig_bytes, max_manifest_bytes)?;
  let digest = blake3_hash(&bundle.wasm_bytes);
  let manifest = match (&bundle.manifest_path, &bundle.manifest_bytes) {
    (Some(path), Some(bytes)) => {
      let m = super::decode_and_validate_sidecar(bytes, path)?;
      if let Some(ref hex) = m.expected_blake3 {
        let expected = super::parse_blake3_hex(hex)?;
        if digest != expected {
          return Err(WasmHostError::DigestMismatch { expected, actual: digest });
        }
      }
      Some(m)
    }
    _ => None,
  };
  let manifest_digest = manifest.as_ref().map(manifest_canonical_digest);
  let envelope = if let Some(ref sig_bytes) = bundle.sig_bytes {
    decode_wasm_envelope(sig_bytes)?
  } else if let Some(env) = manifest.as_ref().and_then(|m| m.signature.clone()) {
    env
  } else {
    return Err(WasmHostError::MissingSignature { path: wasm_signature_sidecar_path(&bundle.wasm_path) });
  };
  let manifest_name = manifest.as_ref().map(|m| m.name.trim()).filter(|s| !s.is_empty());
  let stem_name = bundle.wasm_path.file_stem().and_then(|s| s.to_str()).map(str::trim).filter(|s| !s.is_empty());
  let fallback_name = expected_name.map(str::trim).filter(|s| !s.is_empty()).or(manifest_name).or(stem_name).unwrap_or("<unknown>");
  reject_unbound_policy_overrides(manifest.as_ref(), &envelope, fallback_name)?;
  let check_md = manifest_digest.filter(|_| envelope.body.manifest_digest.is_some());
  let trusted_manifest_name = manifest_name.filter(|_| check_md.is_some()).or(stem_name);
  let verified = verify_wasm_envelope_with_precomputed_digest_at(
    trust_store,
    &envelope,
    ExpectedWasmArtifact { digest, name: expected_name, manifest_name: trusted_manifest_name, manifest_digest: check_md },
    now_unix_secs()?,
    None,
  )?;
  Ok(VerifiedWasmBundle {
    wasm_path: bundle.wasm_path,
    wasm_bytes: bundle.wasm_bytes,
    digest,
    signer_key_id: verified.signer_key_id.unwrap_or(envelope.key_id),
    envelope,
    manifest_path: bundle.manifest_path,
    manifest,
    manifest_digest,
  })
}
#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_trust_file(file: std::fs::File, err_path: impl Fn() -> PathBuf, max: usize, buf: &mut Vec<u8>) -> Result<(), IntegrityError> {
  cordis_fs::local::safe_open::read_bounded_file_into(file, max, buf).map_err(|e| match e {
    cordis_fs::local::safe_open::BoundedReadError::Io(io) => trust_path_io_err(&err_path(), io),
    cordis_fs::local::safe_open::BoundedReadError::TooLarge(actual) => IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual },
  })
}
#[cfg(not(target_arch = "wasm32"))]
fn merge_trust_bytes(store: &mut TrustStore, name: Option<&str>, bytes: &[u8], roles: KeyRoles) -> Result<(), IntegrityError> {
  if name.is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) {
    let pk_opt = if bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN { Some(MlDsa65PublicKey::try_from_slice(bytes)?) } else { MlDsa65PublicKey::from_postcard(bytes).ok() };
    if let Some(pk) = pk_opt {
      if !store.is_revoked(&pk.key_id()) {
        store.insert_with_roles(pk, roles)?;
      }
      return Ok(());
    }
  }
  store.try_extend_from(TrustStore::from_postcard(bytes)?)
}
/// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
/// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds,
/// assigning `roles` to raw/postcard `.pk`/`.pub` public keys while preserving roles and
/// revocations embedded in `.trust.postcard` files.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_trust_store_from_path_with_roles(path: &Path, roles: KeyRoles) -> Result<TrustStore, IntegrityError> {
  use cordis_fs::local::safe_open::{PathTarget, open_path_nofollow, open_regular_file_in_dir};
  let (mut scratch, mut store) = (Vec::new(), TrustStore::new());
  match open_path_nofollow(path).map_err(|e| if e.kind() == std::io::ErrorKind::InvalidData { IntegrityError::Serialization(e.to_string()) } else { trust_path_io_err(path, e) })? {
    PathTarget::File(file) => {
      read_bounded_trust_file(file, || path.to_path_buf(), TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
      merge_trust_bytes(&mut store, path.file_name().and_then(|n| n.to_str()), &scratch, roles)?;
    }
    PathTarget::Dir(dir) => {
      let mut names = Vec::new();
      for (seen, entry) in dir.entries().map_err(|e| trust_path_io_err(path, e))?.enumerate() {
        if seen >= TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
          return Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 });
        }
        let entry = entry.map_err(|e| trust_path_io_err(path, e))?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub", ".trust.postcard"])) {
          continue;
        }
        let ft = entry.file_type().map_err(|e| trust_path_io_err(&path.join(&name), e))?;
        if ft.is_symlink() {
          let p = path.join(&name);
          return Err(trust_path_io_err(&p, format!("trust key path {} must be a regular file, not a symlink", p.display())));
        } else if ft.is_file() {
          names.push(name);
        } else if !ft.is_dir() {
          let p = path.join(&name);
          return Err(trust_path_io_err(&p, format!("path {} is not a regular file", p.display())));
        }
      }
      names.sort_unstable();
      for name in names {
        let file = open_regular_file_in_dir(&dir, &name, false).map_err(|e| trust_path_io_err(&path.join(&name), e))?;
        read_bounded_trust_file(file, || path.join(&name), TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
        merge_trust_bytes(&mut store, name.to_str(), &scratch, roles)?;
      }
    }
  }
  Ok(store)
}
/// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
/// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_trust_store_from_path(path: &Path) -> Result<TrustStore, IntegrityError> {
  load_trust_store_from_path_with_roles(path, KeyRoles::OPERATIONAL)
}

pub use cordis_integrity::{
  SignedSnapshotMeta, SignedTargetsMeta, SignedTimestampMeta, SnapshotEntry, SnapshotMeta, TargetEntry, TargetsMeta, TimestampMeta, TufMetadataState, VerifiedSnapshot, VerifiedTargets,
};

/// Maximum size in bytes for a single postcard-encoded TUF metadata file (Timestamp, Snapshot, or Targets).
pub const MAX_TUF_METADATA_BYTES: usize = 512 * 1024;
/// Maximum size in bytes for a persisted postcard-encoded [`TufMetadataState`] file.
pub const MAX_TUF_STATE_BYTES: usize = 256 * 1024;
/// Default filename for signed TUF Timestamp metadata sidecars.
pub const TUF_TIMESTAMP_FILENAME: &str = "timestamp.postcard";
/// Default filename for signed TUF Snapshot metadata sidecars.
pub const TUF_SNAPSHOT_FILENAME: &str = "snapshot.postcard";
/// Default filename for signed TUF Targets metadata sidecars.
pub const TUF_TARGETS_FILENAME: &str = "targets.postcard";

/// Raw postcard-encoded TUF metadata bundle (Timestamp + Snapshot + Targets) for freshness verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufMetadataBundle {
  pub timestamp_bytes: Vec<u8>,
  pub snapshot_bytes: Vec<u8>,
  pub targets_bytes: Vec<u8>,
  pub target_path: Option<String>,
}

impl TufMetadataBundle {
  pub fn new(timestamp_bytes: impl Into<Vec<u8>>, snapshot_bytes: impl Into<Vec<u8>>, targets_bytes: impl Into<Vec<u8>>) -> Self {
    Self { timestamp_bytes: timestamp_bytes.into(), snapshot_bytes: snapshot_bytes.into(), targets_bytes: targets_bytes.into(), target_path: None }
  }
  pub fn with_target_path(mut self, target_path: impl Into<String>) -> Self {
    self.target_path = Some(target_path.into());
    self
  }
}

/// Policy enabling TUF Timestamp -> Snapshot -> Targets freshness and rollback verification in [`crate::WasmPluginLoader`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TufFreshnessPolicy {
  pub state_path: Option<PathBuf>,
  pub targets_threshold: usize,
  pub metadata_dir: Option<PathBuf>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for TufFreshnessPolicy {
  fn default() -> Self {
    Self::new()
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl TufFreshnessPolicy {
  pub fn new() -> Self {
    Self { state_path: None, targets_threshold: 1, metadata_dir: None }
  }
  pub fn with_state_path(mut self, path: impl Into<PathBuf>) -> Self {
    self.state_path = Some(path.into());
    self
  }
  pub fn with_targets_threshold(mut self, threshold: usize) -> Self {
    self.targets_threshold = threshold.max(1);
    self
  }
  pub fn with_metadata_dir(mut self, dir: impl Into<PathBuf>) -> Self {
    self.metadata_dir = Some(dir.into());
    self
  }
}

/// Loads persisted [`TufMetadataState`] from `path` (returning default empty state if the file does not exist).
#[cfg(not(target_arch = "wasm32"))]
pub fn load_tuf_state(path: &Path) -> Result<TufMetadataState, IntegrityError> {
  let bytes = match cordis_fs::read_bounded_bytes(path, MAX_TUF_STATE_BYTES) {
    Ok(b) => b,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TufMetadataState::new()),
    Err(e) => return Err(IntegrityError::Io { path: path.display().to_string(), message: e.to_string() }),
  };
  TufMetadataState::from_postcard(&bytes)
}

/// Atomically persists [`TufMetadataState`] to `path` with symlink-safe write semantics.
#[cfg(not(target_arch = "wasm32"))]
pub fn save_tuf_state_atomic(path: &Path, state: &TufMetadataState) -> Result<(), IntegrityError> {
  let bytes = state.to_postcard()?;
  if let Some(parent) = cordis_fs::non_empty_parent(path) {
    cordis_fs::create_dir_all_nofollow(parent, None).map_err(|e| IntegrityError::Io { path: parent.display().to_string(), message: e.to_string() })?;
  }
  cordis_fs::write_file_atomic_nofollow(path, &bytes, 0o644, "TUF metadata state", true).map_err(|e| IntegrityError::Io { path: path.display().to_string(), message: e })
}

#[cfg(not(target_arch = "wasm32"))]
fn merge_monotonic_tuf_version(label: &str, a_ver: u64, a_hash: Option<Blake3Hash>, b_ver: u64, b_hash: Option<Blake3Hash>) -> Result<(u64, Option<Blake3Hash>), IntegrityError> {
  match a_ver.cmp(&b_ver) {
    std::cmp::Ordering::Greater => Ok((a_ver, a_hash)),
    std::cmp::Ordering::Less => Ok((b_ver, b_hash)),
    std::cmp::Ordering::Equal => match (a_hash, b_hash) {
      (Some(ah), Some(bh)) if ah != bh => Err(IntegrityError::DigestMismatch { label: label.to_owned(), expected: ah, actual: bh }),
      (Some(ah), _) => Ok((a_ver, Some(ah))),
      (None, bh) => Ok((b_ver, bh)),
    },
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn merge_tuf_states(a: &TufMetadataState, b: &TufMetadataState) -> Result<TufMetadataState, IntegrityError> {
  let (timestamp_version, timestamp_blake3) = merge_monotonic_tuf_version("TUF timestamp metadata", a.timestamp_version, a.timestamp_blake3, b.timestamp_version, b.timestamp_blake3)?;
  let (snapshot_version, snapshot_blake3) = merge_monotonic_tuf_version("TUF snapshot metadata", a.snapshot_version, a.snapshot_blake3, b.snapshot_version, b.snapshot_blake3)?;
  let mut target_role_versions = a.target_role_versions.clone();
  for (role, &ver) in &b.target_role_versions {
    target_role_versions.entry(role.clone()).and_modify(|cur| *cur = (*cur).max(ver)).or_insert(ver);
  }
  Ok(TufMetadataState { timestamp_version, snapshot_version, timestamp_blake3, snapshot_blake3, target_role_versions })
}

/// Serializes cross-process TUF rollback state updates using an OS exclusive file lock on a
/// symlink-safe sibling `.lock` file. Reloads the persisted state under the lock, merges
/// monotonic versions with `in_memory_state`, invokes `verify_fn` on the merged candidate,
/// and atomically persists the updated state on success.
#[cfg(not(target_arch = "wasm32"))]
pub fn update_tuf_state_locked<T, F>(state_path: &Path, in_memory_state: &mut TufMetadataState, verify_fn: F) -> Result<T, IntegrityError>
where
  F: FnOnce(&mut TufMetadataState) -> Result<T, IntegrityError>,
{
  use cordis_fs::local::safe_open::{SafeOpenOptions, open_file_nofollow};
  if let Some(parent) = cordis_fs::non_empty_parent(state_path) {
    cordis_fs::create_dir_all_nofollow(parent, None).map_err(|e| trust_path_io_err(parent, e))?;
  }
  let lock_path = sidecar_path_for(state_path, "lock");
  let lock_opts = SafeOpenOptions { read: true, write: true, create: true, mode: Some(0o644), ..SafeOpenOptions::default() };
  let lock_file = open_file_nofollow(&lock_path, lock_opts).map_err(|e| trust_path_io_err(&lock_path, e))?;
  lock_file.lock().map_err(|e| trust_path_io_err(&lock_path, e))?;
  let disk_state = load_tuf_state(state_path)?;
  let mut candidate = merge_tuf_states(in_memory_state, &disk_state)?;
  let result = verify_fn(&mut candidate)?;
  save_tuf_state_atomic(state_path, &candidate)?;
  *in_memory_state = candidate;
  drop(lock_file);
  Ok(result)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn discover_tuf_bundle_in_cap_dir(dir: &cordis_fs::local::safe_open::CapDir, rel_dir: Option<&Path>, display_dir: &Path) -> Result<Option<TufMetadataBundle>, WasmHostError> {
  use cordis_fs::local::safe_open::{BoundedReadError, SafeOpenOptions, is_symlink_io_error, open_file_nofollow_in_dir, read_bounded_file_into};
  let read_opt = |filename: &str| -> Result<Option<Vec<u8>>, WasmHostError> {
    let rel_path = match rel_dir {
      Some(sub) if !sub.as_os_str().is_empty() => sub.join(filename),
      _ => PathBuf::from(filename),
    };
    let display = display_dir.join(filename);
    let file = match open_file_nofollow_in_dir(dir, &rel_path, SafeOpenOptions::read_only()) {
      Ok(f) => f,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
      Err(e) => {
        let reason = if is_symlink_io_error(&e, dir, &rel_path) {
          format!("refusing symlinked TUF metadata file {}", display.display())
        } else {
          format!("failed to open TUF metadata {}: {e}", display.display())
        };
        return Err(WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason });
      }
    };
    let meta =
      file.metadata().map_err(|e| WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("failed to inspect TUF metadata {}: {e}", display.display()) })?;
    if !meta.is_file() {
      return Err(WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason: format!("TUF metadata path {} is not a regular file", display.display()) });
    }
    let mut buf = Vec::new();
    read_bounded_file_into(file, MAX_TUF_METADATA_BYTES, &mut buf).map_err(|e| {
      let reason = match e {
        BoundedReadError::Io(io) => format!("failed to read TUF metadata {}: {io}", display.display()),
        BoundedReadError::TooLarge(actual) => format!("TUF metadata {} size ({actual} bytes) exceeds maximum ({MAX_TUF_METADATA_BYTES} bytes)", display.display()),
      };
      WasmHostError::IntegrityMismatch { plugin_name: display.display().to_string(), reason }
    })?;
    Ok(Some(buf))
  };
  let ts = read_opt(TUF_TIMESTAMP_FILENAME)?;
  let snap = read_opt(TUF_SNAPSHOT_FILENAME)?;
  let tgt = read_opt(TUF_TARGETS_FILENAME)?;
  match (ts, snap, tgt) {
    (None, None, None) => Ok(None),
    (Some(ts), Some(snap), Some(tgt)) => Ok(Some(TufMetadataBundle::new(ts, snap, tgt))),
    _ => Err(WasmHostError::IntegrityMismatch {
      plugin_name: display_dir.display().to_string(),
      reason: format!("incomplete TUF metadata bundle in {}: expected {TUF_TIMESTAMP_FILENAME}, {TUF_SNAPSHOT_FILENAME}, and {TUF_TARGETS_FILENAME}", display_dir.display()),
    }),
  }
}

/// Discovers and reads `timestamp.postcard`, `snapshot.postcard`, and `targets.postcard` from `dir`
/// using symlink-safe `open_dir_nofollow` / `open_file_nofollow_in_dir`.
/// Returns `Ok(None)` if none of the three files exist; returns an error if only a partial set exists.
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_tuf_bundle_in_dir(dir: &Path) -> Result<Option<TufMetadataBundle>, WasmHostError> {
  let cap_dir = match cordis_fs::local::safe_open::open_dir_nofollow(dir) {
    Ok(d) => d,
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(e) => {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: dir.display().to_string(),
        reason: format!("failed to open TUF metadata directory {} without following symlinks: {e}", dir.display()),
      });
    }
  };
  discover_tuf_bundle_in_cap_dir(&cap_dir, None, dir)
}

/// Verifies a [`TufMetadataBundle`] against `store`, `state`, and `wasm_bytes` at `now_unix_secs`,
/// advancing `state` only if the entire chain (Timestamp -> Snapshot -> Targets -> artifact digest) succeeds.
pub fn verify_tuf_bundle_for_wasm_at(
  store: &TrustStore, state: &mut TufMetadataState, bundle: &TufMetadataBundle, target_path: &str, wasm_bytes: &[u8], targets_threshold: usize, now_unix_secs: u64,
) -> Result<(VerifiedSnapshot, VerifiedTargets), IntegrityError> {
  let mut candidate = state.clone();
  let (verified_snap, verified_targets) =
    candidate.verify_and_advance_with_targets_at(store, &bundle.timestamp_bytes, &bundle.snapshot_bytes, &bundle.targets_bytes, targets_threshold.max(1), now_unix_secs)?;
  verified_targets.verify_target_bytes(target_path, wasm_bytes)?;
  *state = candidate;
  Ok((verified_snap, verified_targets))
}
