use super::{WasmManifestLimits, WasmPluginManifest, WasmWasiPolicy};
use crate::error::WasmHostError;
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, sidecar_path_for};
pub use cordis_integrity::{KeyRoles, SignedEnvelope, TrustStore};
#[cfg(not(target_arch = "wasm32"))]
use cordis_integrity::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, MlDsa65SecretKey};
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashSet},
  path::{Path, PathBuf},
};
consts! {
  pub const WASM_SIGNATURE_ENVELOPE_VERSION: u16 = 1; pub const WASM_SIGNATURE_CONTEXT: &[u8] = b"cordis:wasm:plugin:v1"; pub const WASM_SIGNATURE_SIDECAR_EXT: &str = "sig";
  const SIGNING_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:sig-envelope:v1\0"; const MANIFEST_DIGEST_DOMAIN: &[u8] = b"cordis:wasm:manifest-digest:v1\0";
}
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
/// Verified WASM artifact bundle produced by [`verify_confined_wasm_artifact`].
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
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
def_struct! {
  /// Unified signed envelope body binding the WASM artifact BLAKE3 digest, optional plugin name,
  /// optional canonical manifest digest, and optional `[not_before, expires_at]` UNIX-second validity window.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct WasmArtifactSignatureBody {
    pub artifact_digest: Blake3Hash, pub plugin_name: Option<String>, pub manifest_digest: Option<Blake3Hash>, #[serde(default)] pub not_before: Option<u64>,
    #[serde(default)] pub expires_at: Option<u64>,
  }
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
      ConfigValue::Float(f) => {
        let bits = if *f == 0.0 {
          0.0f64.to_bits()
        } else if f.is_nan() {
          f64::NAN.to_bits()
        } else {
          f.to_bits()
        };
        Self::Float(bits)
      }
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
    let len = self.0.len();
    bail_if!(len == 0, serializer.collect_seq(std::iter::empty::<&str>()));
    bail_if!(len == 1, serializer.collect_seq(self.0.iter().map(String::as_str)));
    const STACK_CAP: usize = 16;
    if len <= STACK_CAP {
      let mut arr = [""; STACK_CAP];
      for (slot, s) in arr.iter_mut().zip(self.0.iter()) {
        *slot = s.as_str();
      }
      arr[..len].sort_unstable();
      return serializer.collect_seq(&arr[..len]);
    }
    let mut out: Vec<&str> = self.0.iter().map(String::as_str).collect();
    out.sort_unstable();
    serializer.collect_seq(out)
  }
}
def_struct! {
  #[derive(Serialize)] struct CanonicalManifest<'a> {
    name: &'a str, sets: [SortedSet<'a>; 7], fs_root: Option<&'a str>, profile: Option<&'a str>, limits: Option<&'a WasmManifestLimits>, wasi: Option<&'a WasmWasiPolicy>,
    config_schema: Option<(bool, CanonicalSchemaFields<'a>)>,
  }
}
/// Computes a deterministic canonical BLAKE3 digest of all policy-bearing fields in `m`
/// (excluding `signature` and `expected_blake3`).
pub fn manifest_canonical_digest(m: &WasmPluginManifest) -> Blake3Hash {
  let canonical = CanonicalManifest {
    name: &m.name,
    sets: [
      SortedSet(&m.inject),
      SortedSet(&m.allowed_events),
      SortedSet(&m.allowed_outbound_hosts),
      SortedSet(&m.allowed_env),
      SortedSet(&m.allowed_kv_stores),
      SortedSet(&m.allowed_variables),
      SortedSet(&m.allowed_provides),
    ],
    fs_root: m.fs_root.as_deref(),
    profile: m.profile.map(|p| p.as_str()),
    limits: m.limits.as_ref(),
    wasi: m.wasi.as_ref(),
    config_schema: m.config_schema.as_ref().map(|s| (s.strict, CanonicalSchemaFields(&s.fields))),
  };
  hash_canonical_postcard(MANIFEST_DIGEST_DOMAIN, &canonical)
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
fn current_unix_secs() -> Result<u64, WasmHostError> {
  #[cfg(not(target_arch = "wasm32"))]
  {
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|d| d.as_secs())
      .map_err(|e| sig_err(format!("system clock is before UNIX epoch; cannot verify signature validity window: {e}")))
  }
  #[cfg(target_arch = "wasm32")]
  {
    Err(sig_err("system clock is unavailable on wasm32; pass an explicit timestamp via verify_wasm_envelope_with_digest_at"))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_wasm_artifact(sk: &MlDsa65SecretKey, wasm: &[u8], plugin_name: Option<String>, manifest: Option<&WasmPluginManifest>) -> Result<WasmSignedEnvelope, WasmHostError> {
  let body = WasmArtifactSignatureBody { artifact_digest: blake3_hash(wasm), plugin_name, manifest_digest: manifest.map(manifest_canonical_digest), not_before: None, expires_at: None };
  SignedEnvelope::sign_with(sk, WASM_SIGNATURE_ENVELOPE_VERSION, body, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT, false).map_err(sig_err)
}
methods! { pub fn encode_wasm_envelope(env: &WasmSignedEnvelope) -> Result<Vec<u8>, WasmHostError> => env.to_postcard().map_err(sig_err); }
pub fn decode_wasm_envelope(bytes: &[u8]) -> Result<WasmSignedEnvelope, WasmHostError> {
  let env = WasmSignedEnvelope::from_postcard(bytes, WASM_SIGNATURE_ENVELOPE_VERSION, "signature envelope").map_err(sig_err)?;
  validate_validity_window(env.body.not_before, env.body.expires_at)?;
  Ok(env)
}
methods! { pub fn wasm_signature_sidecar_path(wasm_path: &Path) -> PathBuf => sidecar_path_for(wasm_path, WASM_SIGNATURE_SIDECAR_EXT); }
pub fn verify_wasm_envelope(
  store: &TrustStore, wasm: &[u8], env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_digest_at(store, blake3_hash(wasm), env, expected_name, expected_manifest, current_unix_secs()?)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_wasm_envelope_with_digest(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_digest_at(store, actual, env, expected_name, expected_manifest, current_unix_secs()?)
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) type VerifiedSigCacheKey = (Blake3Hash, Blake3Hash, Blake3Hash);
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn verified_sig_cache_key(env: &WasmSignedEnvelope) -> VerifiedSigCacheKey {
  (env.key_id, wasm_envelope_signing_payload(env.version, &env.key_id, &env.body), blake3_hash(env.signature.as_bytes()))
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn verify_wasm_envelope_with_precomputed_digest(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest_name: Option<&str>, expected_manifest_digest: Option<Blake3Hash>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_precomputed_digest_at(store, actual, env, expected_name, expected_manifest_name, expected_manifest_digest, current_unix_secs()?, None)
}
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_wasm_envelope_cached_with_precomputed_digest(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest_name: Option<&str>, expected_manifest_digest: Option<Blake3Hash>,
  sig_cache: &std::sync::Mutex<cordis_core::LruCache<VerifiedSigCacheKey, ()>>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  verify_wasm_envelope_with_precomputed_digest_at(store, actual, env, expected_name, expected_manifest_name, expected_manifest_digest, current_unix_secs()?, Some(sig_cache))
}
pub fn verify_wasm_envelope_with_digest_at(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest: Option<&WasmPluginManifest>, now_unix_secs: u64,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  let expected_manifest_digest = expected_manifest.map(manifest_canonical_digest);
  verify_wasm_envelope_with_precomputed_digest_at(store, actual, env, expected_name, expected_manifest.map(|m| m.name.as_str()), expected_manifest_digest, now_unix_secs, None)
}
fn map_trust_store_err(err: IntegrityError, key_id: Blake3Hash) -> WasmHostError {
  match err {
    IntegrityError::RevokedKey(key_id) => WasmHostError::RevokedKey { key_id },
    IntegrityError::UntrustedKey(key_id) => WasmHostError::UntrustedKey { key_id },
    IntegrityError::UnauthorizedRole { key_id, required, actual } => WasmHostError::UnauthorizedKeyRole { key_id, required, actual },
    IntegrityError::NotYetValid { key_id, not_before, now } => WasmHostError::SignatureNotYetValid { key_id, not_before, now },
    IntegrityError::Expired { key_id, expires_at, now } => WasmHostError::SignatureExpired { key_id, expires_at, now },
    IntegrityError::VerificationFailed => WasmHostError::InvalidSignature { key_id },
    other => sig_err(other),
  }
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
pub(crate) fn revalidate_cached_signer(store: &TrustStore, key_id: Blake3Hash, (not_before, expires_at): (Option<u64>, Option<u64>)) -> Result<(), WasmHostError> {
  let now_unix_secs = current_unix_secs()?;
  validate_validity_window(not_before, expires_at)?;
  store.resolve_key_for_role_at(&key_id, KeyRoles::WASM_PLUGIN, now_unix_secs).map_err(|err| map_trust_store_err(err, key_id))?;
  check_validity_window_at(key_id, not_before, expires_at, now_unix_secs)
}
#[allow(clippy::too_many_arguments)]
fn verify_wasm_envelope_with_precomputed_digest_at(
  store: &TrustStore, actual: Blake3Hash, env: &WasmSignedEnvelope, expected_name: Option<&str>, expected_manifest_name: Option<&str>, expected_manifest_digest: Option<Blake3Hash>,
  now_unix_secs: u64, #[cfg(not(target_arch = "wasm32"))] sig_cache: Option<&std::sync::Mutex<cordis_core::LruCache<VerifiedSigCacheKey, ()>>>, #[cfg(target_arch = "wasm32")] _sig_cache: Option<&()>,
) -> Result<VerifiedWasmArtifact, WasmHostError> {
  bail_if!(env.version != WASM_SIGNATURE_ENVELOPE_VERSION, Err(sig_err(format!("unsupported signature envelope version {} (expected {WASM_SIGNATURE_ENVELOPE_VERSION})", env.version))));
  validate_validity_window(env.body.not_before, env.body.expires_at)?;
  bail_if!(actual != env.body.artifact_digest, Err(WasmHostError::DigestMismatch { expected: env.body.artifact_digest, actual }));
  #[cfg(not(target_arch = "wasm32"))]
  if let Some(cache) = sig_cache {
    let key = verified_sig_cache_key(env);
    let pk = store.resolve_key_for_role_at(&env.key_id, KeyRoles::WASM_PLUGIN, now_unix_secs).map_err(|err| map_trust_store_err(err, env.key_id))?;
    if cordis_core::lock::lock(cache).get(&key).is_none() {
      pk.verify_strict(key.1.as_bytes(), &env.signature, WASM_SIGNATURE_CONTEXT).map_err(|err| map_trust_store_err(err, env.key_id))?;
      cordis_core::lock::lock(cache).insert(key, ());
    }
  } else {
    env
      .verify_with_trust_store_for_role_at(WASM_SIGNATURE_ENVELOPE_VERSION, store, KeyRoles::WASM_PLUGIN, now_unix_secs, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT, "signature envelope")
      .map_err(|err| map_trust_store_err(err, env.key_id))?;
  }
  #[cfg(target_arch = "wasm32")]
  env
    .verify_with_trust_store_for_role_at(WASM_SIGNATURE_ENVELOPE_VERSION, store, KeyRoles::WASM_PLUGIN, now_unix_secs, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT, "signature envelope")
    .map_err(|err| map_trust_store_err(err, env.key_id))?;
  check_validity_window_at(env.key_id, env.body.not_before, env.body.expires_at, now_unix_secs)?;
  if let Some(exp) = expected_name
    && env.body.plugin_name.as_deref() != Some(exp)
  {
    return Err(WasmHostError::PluginNameMismatch { expected: exp.to_owned(), actual: env.body.plugin_name.clone() });
  }
  match (env.body.manifest_digest, expected_manifest_digest) {
    (Some(expected_md), Some(actual_md)) if expected_md == actual_md => {}
    (Some(_), Some(_)) | (None, Some(_)) => {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: expected_name.or(expected_manifest_name).unwrap_or("<unknown>").to_owned(),
        reason: "signature envelope manifest_digest does not match canonical manifest".into(),
      });
    }
    (Some(_), None) => {
      return Err(WasmHostError::IntegrityMismatch {
        plugin_name: expected_name.or(env.body.plugin_name.as_deref()).unwrap_or("<unknown>").to_owned(),
        reason: "signature envelope binds a manifest_digest but no manifest was provided".into(),
      });
    }
    (None, None) => {}
  }
  Ok(VerifiedWasmArtifact { digest: actual, signer_key_id: Some(env.key_id) })
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reject_unbound_policy_overrides(manifest: Option<&WasmPluginManifest>, env: &WasmSignedEnvelope, plugin_name: &str) -> Result<(), WasmHostError> {
  bail_if!(manifest.is_some_and(WasmPluginManifest::has_policy_overrides) && env.body.manifest_digest.is_none(), Err(WasmHostError::UnsignedPluginRejected { plugin_name: plugin_name.to_owned() }));
  Ok(())
}
/// Reads a WASM artifact and its sidecars under optional `CapDir` confinement and verifies its
/// ML-DSA-65 signature against `trust_store`.
///
/// Detached `.wasm.sig` envelopes take precedence over an embedded `manifest.signature`.
/// Any sidecar manifest declaring policy overrides (`has_policy_overrides()`) must be
/// cryptographically bound by `envelope.body.manifest_digest`.
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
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
        bail_if!(digest != expected, Err(WasmHostError::DigestMismatch { expected, actual: digest }));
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
  let fallback_name =
    expected_name.or_else(|| manifest.as_ref().map(|m| m.name.trim()).filter(|s| !s.is_empty())).or_else(|| bundle.wasm_path.file_stem().and_then(|s| s.to_str())).unwrap_or("<unknown>");
  reject_unbound_policy_overrides(manifest.as_ref(), &envelope, fallback_name)?;
  let check_md = manifest_digest.filter(|_| envelope.body.manifest_digest.is_some());
  let verified = verify_wasm_envelope_with_precomputed_digest(trust_store, digest, &envelope, expected_name, manifest.as_ref().map(|m| m.name.as_str()), check_md)?;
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
fn has_ext_ci(name: &str, exts: &[&str]) -> bool {
  exts.iter().any(|ext| name.len() >= ext.len() && name.as_bytes()[name.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes()))
}
#[cfg(not(target_arch = "wasm32"))]
fn trust_path_io_err(path: &Path, msg: impl std::fmt::Display) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: msg.to_string() }
}
#[cfg(not(target_arch = "wasm32"))]
fn read_bounded_trust_file(file: std::fs::File, err_path: impl Fn() -> PathBuf, max: usize, buf: &mut Vec<u8>) -> Result<(), IntegrityError> {
  cordis_fs::local::safe_open::read_bounded_file_into(file, max, buf).map_err(|e| match e {
    cordis_fs::local::safe_open::BoundedReadError::Io(io) => trust_path_io_err(&err_path(), io),
    cordis_fs::local::safe_open::BoundedReadError::TooLarge(actual) => IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual },
  })
}
/// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
/// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
#[cfg(not(target_arch = "wasm32"))]
pub fn load_trust_store_from_path(path: &Path) -> Result<TrustStore, IntegrityError> {
  use cordis_fs::local::safe_open::{PathTarget, open_path_nofollow, open_regular_file_in_dir};
  let mut scratch = Vec::new();
  match open_path_nofollow(path).map_err(|e| if e.kind() == std::io::ErrorKind::InvalidData { IntegrityError::Serialization(e.to_string()) } else { trust_path_io_err(path, e) })? {
    PathTarget::File(file) => {
      read_bounded_trust_file(file, || path.to_path_buf(), TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
      bail_if!(
        path.file_name().and_then(|n| n.to_str()).is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && scratch.len() == ML_DSA_65_PUBLIC_KEY_LEN,
        Ok(TrustStore::new().with_key(MlDsa65PublicKey::try_from_slice(&scratch)?))
      );
      TrustStore::from_postcard(&scratch)
    }
    PathTarget::Dir(dir) => {
      let mut names = Vec::new();
      for (seen, entry) in dir.entries().map_err(|e| trust_path_io_err(path, e))?.enumerate() {
        bail_if!(
          seen >= TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES,
          Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 })
        );
        let entry = entry.map_err(|e| trust_path_io_err(path, e))?;
        let name = entry.file_name();
        when!(!name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub", ".trust.postcard"])) => continue);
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
      let mut store = TrustStore::new();
      for name in names {
        let file = open_regular_file_in_dir(&dir, &name, false).map_err(|e| trust_path_io_err(&path.join(&name), e))?;
        read_bounded_trust_file(file, || path.join(&name), TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, &mut scratch)?;
        if name.to_str().is_some_and(|n| has_ext_ci(n, &[".pk", ".pub"])) && scratch.len() == ML_DSA_65_PUBLIC_KEY_LEN {
          let pk = MlDsa65PublicKey::try_from_slice(&scratch)?;
          when!(!store.is_revoked(&pk.key_id()) => store.insert(pk)?);
        } else {
          store.try_extend_from(TrustStore::from_postcard(&scratch)?)?;
        }
      }
      Ok(store)
    }
  }
}
