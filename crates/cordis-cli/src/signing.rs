use crate::cli::{KeyAction, KeyInspectOptions, KeyPasswdOptions, KeyPublicKeyOptions, KeygenOptions, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
use crate::wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file};
use crate::{
  DEFAULT_KEY_PASSWORD_ENV, DEFAULT_WASM_BUILD_TARGET, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, NEW_KEY_PASSWORD_ENV,
  SECRET_KEY_FILE_VERSION, SECRET_KEY_FILE_VERSION_V2, SUPPORTED_WIT_WORLDS, decode_postcard, encode_postcard, ensure, read_bounded_bytes,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use cordis_fs::{SafeOpenOptions, open_file_leaf_nofollow};
use cordis_integrity::{
  Blake3Hash, DEFAULT_LEDGER_ORIGIN, IntegrityLedger, KeyRoles, LedgerCheckpoint, LedgerLimits, ML_DSA_65_SECRET_KEY_LEN, MerkleTileStore, MlDsa65Keypair, MlDsa65SecretKey, PosixTileStore,
  PostcardCodec as _, TrustStore, VerifyPolicy, Zeroizing, ser_blake3_hex, ser_opt_blake3_hex, tile_inclusion_proof,
  witness::{AddCheckpointRequest, AddCheckpointResponse, MemoryWitnessStore, PosixWitnessStore, TlogWitness, WitnessLogConfig, WitnessStateStore},
};
use cordis_package_wasm::{
  AttestationValue, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, DsseEnvelope, MAX_DSSE_ENVELOPE_BYTES, WasmHostError, WasmPluginManifest, encode_wasm_envelope, find_forbidden_native_extension,
  is_wasm_path, manifest_canonical_digest, sign_wasm_artifact_with_window, sign_wasm_slsa_provenance, validate_wasm_component_header, verify_wasm_slsa_provenance, wasm_provenance_sidecar_path,
  wasm_signature_sidecar_path,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SECRET_KEY_V2_AAD_DOMAIN: &[u8] = b"cordis:cli:secret-key:v2";
const ARGON2_DEFAULT_MEM_KIB: u32 = 19_456;
const ARGON2_DEFAULT_TIME_COST: u32 = 2;
const ARGON2_DEFAULT_PARALLELISM: u32 = 1;
const ARGON2_MIN_MEM_KIB: u32 = 8;
const ARGON2_MAX_MEM_KIB: u32 = 262_144;
const ARGON2_MAX_TIME_COST: u32 = 16;
const ARGON2_MAX_PARALLELISM: u32 = 16;
const MAX_PASSPHRASE_BYTES: usize = 4096;
#[derive(Debug, Clone, Serialize)]
pub struct KeygenOutput {
  pub secret_key_path: PathBuf,
  pub public_key_path: PathBuf,
  pub trust_store_path: Option<PathBuf>,
  pub role: KeygenRole,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub key_id: Blake3Hash,
  pub encrypted: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyInspectOutput {
  pub source: String,
  pub format: String,
  pub version: Option<u16>,
  pub encrypted: bool,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub key_id: Option<Blake3Hash>,
  pub kdf_mem_kib: Option<u32>,
  pub kdf_time_cost: Option<u32>,
  pub kdf_parallelism: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyPublicKeyOutput {
  pub source: String,
  pub out_path: Option<PathBuf>,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub key_id: Blake3Hash,
  pub public_key_base64: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyPasswdOutput {
  pub source: String,
  pub out_path: PathBuf,
  pub in_place: bool,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub key_id: Blake3Hash,
  pub previous_version: Option<u16>,
  pub version: u16,
  pub encrypted: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum KeyCommandOutput {
  Inspect(KeyInspectOutput),
  PublicKey(KeyPublicKeyOutput),
  Passwd(KeyPasswdOutput),
}
impl std::fmt::Display for KeyCommandOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::Inspect(v) => std::fmt::Display::fmt(v, f),
      Self::PublicKey(v) => std::fmt::Display::fmt(v, f),
      Self::Passwd(v) => std::fmt::Display::fmt(v, f),
    }
  }
}
#[derive(Debug, Clone, Serialize)]
pub struct SignWasmOutput {
  pub wasm_path: PathBuf,
  pub signature_path: PathBuf,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub digest: Blake3Hash,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub signer_key_id: Blake3Hash,
  pub plugin_name: String,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub not_before: Option<u64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub expires_at: Option<u64>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provenance_path: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize)]
pub struct SignLedgerOutput {
  pub ledger_path: PathBuf,
  pub signature_path: PathBuf,
  pub origin: String,
  pub entry_count: u64,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub head_hash: Blake3Hash,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub signer_key_id: Blake3Hash,
  pub witness_count: usize,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub tile_dir: Option<PathBuf>,
}
#[derive(Debug, Clone, Serialize)]
pub struct VerifyLedgerOutput {
  pub ledger_path: PathBuf,
  pub signature_path: Option<PathBuf>,
  pub origin: String,
  pub entry_count: u64,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub head_hash: Blake3Hash,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub signer_key_id: Option<Blake3Hash>,
  pub verified_witnesses: usize,
  pub tiles_verified: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct VerifyWasmOutput {
  pub wasm_path: PathBuf,
  pub signature_path: PathBuf,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub digest: Blake3Hash,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub signer_key_id: Blake3Hash,
  pub plugin_name: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provenance_path: Option<PathBuf>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provenance_builder_id: Option<String>,
  #[serde(skip_serializing_if = "Option::is_none")]
  pub provenance_build_type: Option<String>,
}
#[derive(Serialize, Deserialize)]
pub struct SecretKeyFileEnvelope {
  pub version: u16,
  pub secret_key_bytes: Zeroizing<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
pub struct EncryptedSecretKeyFileEnvelope {
  pub version: u16,
  pub kdf_mem_kib: u32,
  pub kdf_time_cost: u32,
  pub kdf_parallelism: u32,
  pub salt: [u8; 16],
  pub nonce: [u8; 12],
  pub ciphertext: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretKeySource {
  File(PathBuf),
  Env(String),
  Stdin,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPolicyError {
  pub path: String,
  pub reason: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRunOptions {
  pub target: String,
  pub world: Option<String>,
  pub release: bool,
  pub jobs: Option<usize>,
  pub sign_key: Option<String>,
  pub provenance: bool,
  pub builder_id: Option<String>,
  pub build_type: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedRustCratePolicy {
  pub name: String,
  pub version: String,
  pub checksum: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBuildConfig {
  #[serde(default)]
  pub id: Option<String>,
  pub source: String,
  #[serde(default)]
  pub toolchain: Option<PluginToolchain>,
  #[serde(default)]
  pub world: Option<String>,
  #[serde(default)]
  pub wit_dir: Option<String>,
  #[serde(default)]
  pub sign_key: Option<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch_ignore: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub ignore_dirs: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub watch_extensions: Vec<String>,
  #[serde(default, deserialize_with = "de_str_or_vec")]
  pub build: Vec<String>,
  #[serde(alias = "name")]
  pub output: String,
  #[serde(default)]
  pub artifact: Option<String>,
  #[serde(default)]
  pub allowed_crates: Vec<AllowedRustCratePolicy>,
}
macro_rules! impl_kv_display {
  (@row $f:expr, $w:expr, ? $k:expr => $v:expr) => {
    if let Some(v) = $v {
      write!($f, "\n{:<width$}: {v}", $k, width = $w)?;
    }
  };
  (@row $f:expr, $w:expr, $k:expr => $v:expr) => {
    write!($f, "\n{:<width$}: {}", $k, $v, width = $w)?;
  };
  ($($ty:ty, $w:expr, |$s:ident| $title:expr => [$(($($row:tt)+)),+ $(,)?];)+) => {
    $(impl std::fmt::Display for $ty {
      fn fmt(&$s, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str($title)?;
        $(impl_kv_display!(@row f, $w, $($row)+);)+
        Ok(())
      }
    })+
  };
}
impl_kv_display!(
  KeygenOutput, 11, |self| "Generated ML-DSA-65 keypair" => [
    ("Secret key" => self.secret_key_path.display()), ("Public key" => self.public_key_path.display()),
    (? "Trust store" => self.trust_store_path.as_ref().map(|p| p.display())), ("Role" => self.role), ("Key ID" => self.key_id.to_hex()),
    (? "Encrypted" => self.encrypted.then_some("yes (v2 argon2id+chacha20poly1305)")),
  ];
  SignWasmOutput, 10, |self| "Signed WASM component" => [
    ("WASM" => self.wasm_path.display()), ("Signature" => self.signature_path.display()),
    (? "Provenance" => self.provenance_path.as_ref().map(|p| p.display())),
    ("Plugin" => self.plugin_name), ("Digest" => self.digest.to_hex()), ("Signer ID" => self.signer_key_id.to_hex()),
    (? "Not before" => self.not_before), (? "Expires at" => self.expires_at),
  ];
  SignLedgerOutput, 10, |self| "Signed integrity ledger" => [
    ("Ledger" => self.ledger_path.display()), ("Signature" => self.signature_path.display()),
    ("Origin" => self.origin), ("Entries" => self.entry_count), ("Head Hash" => self.head_hash.to_hex()), ("Signer ID" => self.signer_key_id.to_hex()),
    (? "Witnesses" => (self.witness_count > 0).then_some(self.witness_count)),
    (? "Tile dir" => self.tile_dir.as_ref().map(|p| p.display())),
  ];
  VerifyLedgerOutput, 10, |self| if self.signature_path.is_some() && self.signer_key_id.is_some() { "Verified integrity ledger and checkpoint" } else { "Verified integrity ledger" } => [
    ("Ledger" => self.ledger_path.display()), (? "Signature" => self.signature_path.as_ref().filter(|_| self.signer_key_id.is_some()).map(|p| p.display())),
    ("Origin" => self.origin), ("Entries" => self.entry_count), ("Head Hash" => self.head_hash.to_hex()), (? "Signer ID" => self.signer_key_id.as_ref().filter(|_| self.signature_path.is_some()).map(Blake3Hash::to_hex)),
    (? "Witnesses" => (self.verified_witnesses > 0).then_some(self.verified_witnesses)),
    (? "Tiles" => self.tiles_verified.then_some("verified")),
  ];
  VerifyWasmOutput, 10, |self| "Verified WASM signature" => [
    ("WASM" => self.wasm_path.display()), ("Signature" => self.signature_path.display()),
    (? "Provenance" => self.provenance_path.as_ref().map(|p| p.display())),
    (? "Builder ID" => self.provenance_builder_id.as_deref()),
    (? "Build type" => self.provenance_build_type.as_deref()),
    ("Plugin" => self.plugin_name.as_deref().unwrap_or("<unspecified>")), ("Digest" => self.digest.to_hex()), ("Signer ID" => self.signer_key_id.to_hex()),
  ];
  KeyInspectOutput, 11, |self| "ML-DSA-65 secret key" => [
    ("Source" => self.source), ("Format" => self.format),
    (? "Version" => self.version),
    ("Encrypted" => if self.encrypted { "yes (v2 argon2id+chacha20poly1305)" } else { "no" }),
    (? "Key ID" => self.key_id.as_ref().map(Blake3Hash::to_hex)),
    (? "KDF mem" => self.kdf_mem_kib.map(|m| format!("{m} KiB"))),
    (? "KDF time" => self.kdf_time_cost),
    (? "KDF par" => self.kdf_parallelism),
  ];
  KeyPublicKeyOutput, 11, |self| "Derived ML-DSA-65 public key" => [
    ("Source" => self.source),
    (? "Public key" => self.out_path.as_ref().map(|p| p.display())),
    ("Key ID" => self.key_id.to_hex()),
    (? "Base64" => self.out_path.is_none().then_some(self.public_key_base64.as_str())),
  ];
  KeyPasswdOutput, 11, |self| if self.in_place { "Updated ML-DSA-65 secret key passphrase" } else { "Wrote encrypted ML-DSA-65 secret key" } => [
    ("Source" => self.source), ("Secret key" => self.out_path.display()),
    ("Key ID" => self.key_id.to_hex()),
    ("Version" => format!("{} -> v{}", self.previous_version.map_or_else(|| "raw".to_owned(), |v| format!("v{v}")), self.version)),
    ("Encrypted" => "yes (v2 argon2id+chacha20poly1305)"),
  ];
);
pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
  &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];
impl std::fmt::Display for PluginPolicyError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "plugin policy violation for {:?}: {}", self.path, self.reason)
  }
}
impl std::error::Error for PluginPolicyError {}
impl Default for BuildRunOptions {
  fn default() -> Self {
    Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None, provenance: false, builder_id: None, build_type: None }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
  Auto,
  Rust,
  C,
  Cpp,
  Go,
  Js,
  Ts,
  Python,
}
impl PluginToolchain {
  pub fn parse(raw: &str) -> Result<Self, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
      "auto" => Ok(Self::Auto),
      "cargo" => Ok(Self::Rust),
      "tinygo" => Ok(Self::Go),
      _ => match crate::scaffold::PluginLang::from_name(&norm) {
        Some(crate::scaffold::PluginLang::Rust) => Ok(Self::Rust),
        Some(crate::scaffold::PluginLang::C) => Ok(Self::C),
        Some(crate::scaffold::PluginLang::Cpp) => Ok(Self::Cpp),
        Some(crate::scaffold::PluginLang::Go) => Ok(Self::Go),
        Some(crate::scaffold::PluginLang::Js) => Ok(Self::Js),
        Some(crate::scaffold::PluginLang::Ts) => Ok(Self::Ts),
        Some(crate::scaffold::PluginLang::Python) => Ok(Self::Python),
        None => Err(format!(
          "unsupported plugin toolchain \"{norm}\" (built-in presets: auto, rust, c, cpp, go, js, ts, python; for other languages, configure an explicit `build: [...]` command in cordis.yml)"
        )),
      },
    }
  }
  pub const fn as_str(self) -> &'static str {
    ["auto", "rust", "c", "cpp", "go", "js", "ts", "python"][self as usize]
  }
}
impl KeygenRole {
  pub const fn to_key_roles(self) -> KeyRoles {
    [KeyRoles::OPERATIONAL, KeyRoles::WASM_PLUGIN, KeyRoles::CHECKPOINT, KeyRoles::ROOT, KeyRoles::WITNESS, KeyRoles::TIMESTAMP, KeyRoles::SNAPSHOT, KeyRoles::TARGETS][self as usize]
  }
}
pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
  let t = raw.trim();
  SUPPORTED_WIT_WORLDS.iter().copied().find(|&w| w == t).ok_or_else(|| format!("unsupported WIT world \"{t}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", ")))
}
pub(crate) fn resolve_wasm_plugin_name_with_manifest(wasm_path: &Path, explicit_override: Option<&str>, manifest: Option<&WasmPluginManifest>, explicit_id: Option<&str>) -> Option<String> {
  [explicit_override, manifest.map(|m| m.name.as_str()), explicit_id, wasm_path.file_stem().and_then(|s| s.to_str())].into_iter().flatten().map(str::trim).find(|s| !s.is_empty()).map(String::from)
}
pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
  open_secret_key_checked(path).map(|_| ())
}
fn build_v2_aad(version: u16, kdf_mem_kib: u32, kdf_time_cost: u32, kdf_parallelism: u32, salt: &[u8; 16], nonce: &[u8; 12]) -> Vec<u8> {
  let mut aad = Vec::with_capacity(SECRET_KEY_V2_AAD_DOMAIN.len() + 2 + 12 + 16 + 12);
  aad.extend_from_slice(SECRET_KEY_V2_AAD_DOMAIN);
  aad.extend_from_slice(&version.to_le_bytes());
  aad.extend_from_slice(&kdf_mem_kib.to_le_bytes());
  aad.extend_from_slice(&kdf_time_cost.to_le_bytes());
  aad.extend_from_slice(&kdf_parallelism.to_le_bytes());
  aad.extend_from_slice(salt);
  aad.extend_from_slice(nonce);
  aad
}
fn derive_v2_key(passphrase: &[u8], kdf_mem_kib: u32, kdf_time_cost: u32, kdf_parallelism: u32, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, String> {
  ensure(!passphrase.is_empty(), || "secret key passphrase cannot be empty".to_owned())?;
  ensure((ARGON2_MIN_MEM_KIB..=ARGON2_MAX_MEM_KIB).contains(&kdf_mem_kib) && (1..=ARGON2_MAX_TIME_COST).contains(&kdf_time_cost) && (1..=ARGON2_MAX_PARALLELISM).contains(&kdf_parallelism), || {
    "invalid Argon2id KDF parameters in encrypted secret key envelope".to_owned()
  })?;
  let params = Params::new(kdf_mem_kib, kdf_time_cost, kdf_parallelism, Some(32)).map_err(|_| "invalid Argon2id KDF parameters".to_owned())?;
  let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
  let mut key = Zeroizing::new([0u8; 32]);
  argon2.hash_password_into(passphrase, salt, key.as_mut()).map_err(|_| "Argon2id key derivation failed".to_owned())?;
  Ok(key)
}
pub fn encrypt_secret_key_envelope(secret_key_bytes: &[u8], passphrase: &[u8]) -> Result<EncryptedSecretKeyFileEnvelope, String> {
  ensure(!passphrase.is_empty(), || "secret key passphrase cannot be empty".to_owned())?;
  let (mut salt, mut nonce_bytes) = ([0u8; 16], [0u8; 12]);
  getrandom::fill(&mut salt).map_err(|e| format!("generate KDF salt: {e}"))?;
  getrandom::fill(&mut nonce_bytes).map_err(|e| format!("generate AEAD nonce: {e}"))?;
  let key = derive_v2_key(passphrase, ARGON2_DEFAULT_MEM_KIB, ARGON2_DEFAULT_TIME_COST, ARGON2_DEFAULT_PARALLELISM, &salt)?;
  let cipher = ChaCha20Poly1305::new(key.as_ref().into());
  let aad = build_v2_aad(SECRET_KEY_FILE_VERSION_V2, ARGON2_DEFAULT_MEM_KIB, ARGON2_DEFAULT_TIME_COST, ARGON2_DEFAULT_PARALLELISM, &salt, &nonce_bytes);
  let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: secret_key_bytes, aad: &aad }).map_err(|_| "failed to encrypt secret key envelope".to_owned())?;
  Ok(EncryptedSecretKeyFileEnvelope {
    version: SECRET_KEY_FILE_VERSION_V2,
    kdf_mem_kib: ARGON2_DEFAULT_MEM_KIB,
    kdf_time_cost: ARGON2_DEFAULT_TIME_COST,
    kdf_parallelism: ARGON2_DEFAULT_PARALLELISM,
    salt,
    nonce: nonce_bytes,
    ciphertext,
  })
}
pub fn decrypt_secret_key_envelope(env: &EncryptedSecretKeyFileEnvelope, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
  ensure(env.version == SECRET_KEY_FILE_VERSION_V2, || format!("unsupported encrypted secret key version {}", env.version))?;
  let key = derive_v2_key(passphrase, env.kdf_mem_kib, env.kdf_time_cost, env.kdf_parallelism, &env.salt)?;
  let cipher = ChaCha20Poly1305::new(key.as_ref().into());
  let aad = build_v2_aad(env.version, env.kdf_mem_kib, env.kdf_time_cost, env.kdf_parallelism, &env.salt, &env.nonce);
  let pt =
    cipher.decrypt(Nonce::from_slice(&env.nonce), Payload { msg: &env.ciphertext, aad: &aad }).map_err(|_| "failed to decrypt secret key envelope (wrong passphrase or corrupted key)".to_owned())?;
  Ok(Zeroizing::new(pt))
}
fn is_interactive_tty() -> bool {
  std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}
#[cfg(unix)]
struct SttyEchoGuard {
  saved_mode: Option<String>,
}
#[cfg(unix)]
impl SttyEchoGuard {
  fn disable_echo() -> Result<Self, String> {
    let saved_mode = std::process::Command::new("stty")
      .arg("-g")
      .stdin(std::process::Stdio::inherit())
      .stderr(std::process::Stdio::null())
      .output()
      .ok()
      .filter(|o| o.status.success())
      .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
      .filter(|s| !s.is_empty());
    let status = std::process::Command::new("stty")
      .arg("-echo")
      .stdin(std::process::Stdio::inherit())
      .stdout(std::process::Stdio::null())
      .stderr(std::process::Stdio::null())
      .status()
      .map_err(|e| format!("failed to disable terminal echo via `stty`: {e}"))?;
    ensure(status.success(), || "failed to disable terminal echo via `stty`".to_owned())?;
    Ok(Self { saved_mode })
  }
}
#[cfg(unix)]
impl Drop for SttyEchoGuard {
  fn drop(&mut self) {
    let mut cmd = std::process::Command::new("stty");
    if let Some(ref mode) = self.saved_mode {
      cmd.arg(mode);
    } else {
      cmd.arg("echo");
    }
    let _ = cmd.stdin(std::process::Stdio::inherit()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
  }
}
fn read_passphrase_bounded(read_fn: impl FnOnce(&mut Vec<u8>) -> std::io::Result<usize>, trim_before_len_check: bool) -> Result<Zeroizing<Vec<u8>>, String> {
  let mut buf = Zeroizing::new(Vec::new());
  read_fn(&mut buf).map_err(|e| format!("read key passphrase: {e}"))?;
  let trim_eol = |b: &mut Vec<u8>| {
    while matches!(b.last(), Some(b'\n' | b'\r')) {
      b.pop();
    }
  };
  if trim_before_len_check {
    trim_eol(&mut buf);
  }
  ensure(buf.len() <= MAX_PASSPHRASE_BYTES, || format!("key passphrase exceeds maximum allowed length ({MAX_PASSPHRASE_BYTES} bytes)"))?;
  if !trim_before_len_check {
    trim_eol(&mut buf);
  }
  ensure(!buf.is_empty(), || "key passphrase cannot be empty".to_owned())?;
  Ok(buf)
}
fn read_passphrase_line_from_reader(reader: impl std::io::BufRead) -> Result<Zeroizing<Vec<u8>>, String> {
  read_passphrase_bounded(|buf| reader.take((MAX_PASSPHRASE_BYTES + 2) as u64).read_until(b'\n', buf), true)
}
fn prompt_passphrase_tty_line(prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
  #[cfg(unix)]
  {
    let mut stderr = std::io::stderr().lock();
    stderr.write_all(prompt.as_bytes()).map_err(|e| format!("write passphrase prompt: {e}"))?;
    stderr.flush().map_err(|e| format!("flush passphrase prompt: {e}"))?;
    let _guard = SttyEchoGuard::disable_echo()?;
    let res = read_passphrase_line_from_reader(std::io::stdin().lock());
    let _ = stderr.write_all(b"\n");
    let _ = stderr.flush();
    res
  }
  #[cfg(not(unix))]
  {
    let _ = prompt;
    Err(format!("interactive hidden passphrase prompt is unsupported on this platform; provide passphrase via {DEFAULT_KEY_PASSWORD_ENV} or `--password-stdin`"))
  }
}
fn prompt_passphrase_tty_confirmed_with(enter_prompt: &str, confirm_prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
  let first = prompt_passphrase_tty_line(enter_prompt)?;
  let second = prompt_passphrase_tty_line(confirm_prompt)?;
  ensure(first.as_slice() == second.as_slice(), || "key passphrases do not match".to_owned())?;
  Ok(first)
}
fn prompt_passphrase_tty_confirmed() -> Result<Zeroizing<Vec<u8>>, String> {
  prompt_passphrase_tty_confirmed_with("Enter key passphrase: ", "Confirm key passphrase: ")
}
fn read_passphrase_from_reader(reader: impl std::io::Read) -> Result<Zeroizing<Vec<u8>>, String> {
  read_passphrase_bounded(|buf| reader.take((MAX_PASSPHRASE_BYTES + 1) as u64).read_to_end(buf), false)
}
fn read_passphrase_stdin() -> Result<Zeroizing<Vec<u8>>, String> {
  read_passphrase_from_reader(std::io::stdin().lock())
}
pub(crate) fn resolve_passphrase(password_stdin: bool, explicit: Option<&[u8]>) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
  if let Some(pw) = explicit {
    ensure(!pw.is_empty(), || "secret key passphrase cannot be empty".to_owned())?;
    return Ok(Some(Zeroizing::new(pw.to_vec())));
  }
  if password_stdin {
    return read_passphrase_stdin().map(Some);
  }
  Ok(std::env::var(DEFAULT_KEY_PASSWORD_ENV).ok().filter(|s| !s.is_empty()).map(|s| Zeroizing::new(s.into_bytes())))
}
fn decode_base64_secret_key(raw: &str) -> Option<Zeroizing<Vec<u8>>> {
  let compact: Zeroizing<String> = Zeroizing::new(raw.chars().filter(|c| !c.is_ascii_whitespace()).collect());
  if compact.is_empty() {
    return None;
  }
  for engine in
    [base64::engine::general_purpose::STANDARD, base64::engine::general_purpose::STANDARD_NO_PAD, base64::engine::general_purpose::URL_SAFE, base64::engine::general_purpose::URL_SAFE_NO_PAD]
  {
    if let Ok(decoded) = engine.decode(compact.as_bytes()) {
      return Some(Zeroizing::new(decoded));
    }
  }
  None
}
fn decode_secret_key_bytes_with_meta(buf: &[u8], source: &str, passphrase: Option<&[u8]>, require_key: bool) -> Result<(Option<MlDsa65SecretKey>, KeyInspectOutput), String> {
  ensure(buf.len() <= MAX_KEY_FILE_BYTES, || format!("secret key {source} exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)"))?;
  let mut meta = KeyInspectOutput { source: source.to_owned(), format: String::new(), version: None, encrypted: false, key_id: None, kdf_mem_kib: None, kdf_time_cost: None, kdf_parallelism: None };
  if buf.len() == ML_DSA_65_SECRET_KEY_LEN {
    let sk = MlDsa65SecretKey::try_from_slice(buf).map_err(|e| format!("invalid raw secret key: {e}"))?;
    meta.format = "raw".into();
    meta.key_id = Some(sk.key_id());
    return Ok((Some(sk), meta));
  }
  let (version, _) = cordis_integrity::codec::decode_postcard_prefix_with_limits::<u16>(buf, 1).map_err(|e| format!("invalid secret key envelope: {e}"))?;
  match version {
    SECRET_KEY_FILE_VERSION => {
      let env: SecretKeyFileEnvelope = decode_postcard(buf).map_err(|e| format!("invalid secret key envelope: {e}"))?;
      let sk = MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))?;
      meta.format = "v1".into();
      meta.version = Some(SECRET_KEY_FILE_VERSION);
      meta.key_id = Some(sk.key_id());
      Ok((Some(sk), meta))
    }
    SECRET_KEY_FILE_VERSION_V2 => {
      let env: EncryptedSecretKeyFileEnvelope = decode_postcard(buf).map_err(|e| format!("invalid encrypted secret key envelope: {e}"))?;
      let sk = match passphrase {
        Some(pw) => {
          let pt = decrypt_secret_key_envelope(&env, pw)?;
          Some(MlDsa65SecretKey::try_from_slice(&pt).map_err(|e| format!("invalid decrypted secret key: {e}"))?)
        }
        None if require_key => return Err(format!("secret key {source} is encrypted; provide passphrase via {DEFAULT_KEY_PASSWORD_ENV} or `--password-stdin`")),
        None => None,
      };
      meta.format = "v2".into();
      meta.version = Some(SECRET_KEY_FILE_VERSION_V2);
      meta.encrypted = true;
      meta.key_id = sk.as_ref().map(MlDsa65SecretKey::key_id);
      meta.kdf_mem_kib = Some(env.kdf_mem_kib);
      meta.kdf_time_cost = Some(env.kdf_time_cost);
      meta.kdf_parallelism = Some(env.kdf_parallelism);
      Ok((sk, meta))
    }
    other => Err(format!("unsupported secret key version {other} in {source}")),
  }
}
fn decode_secret_key_bytes_inner(buf: &[u8], source: &str, passphrase: Option<&[u8]>) -> Result<MlDsa65SecretKey, String> {
  decode_secret_key_bytes_with_meta(buf, source, passphrase, true)?.0.ok_or_else(|| "internal error: missing decoded secret key".to_owned())
}
fn with_base64_fallback<T>(buf: &[u8], try_base64: bool, mut f: impl FnMut(&[u8]) -> Result<T, String>) -> Result<T, String> {
  match f(buf) {
    Ok(val) => Ok(val),
    Err(primary_err) if try_base64 => {
      if let Ok(text) = std::str::from_utf8(buf)
        && let Some(decoded) = decode_base64_secret_key(text)
      {
        return f(&decoded);
      }
      Err(primary_err)
    }
    Err(primary_err) => Err(primary_err),
  }
}
fn inspect_secret_key_bytes(buf: &[u8], source: &str, passphrase: Option<&[u8]>, try_base64: bool) -> Result<KeyInspectOutput, String> {
  with_base64_fallback(buf, try_base64, |b| decode_secret_key_bytes_with_meta(b, source, passphrase, false).map(|(_, meta)| meta))
}
fn read_secret_key_source_bytes(source: &SecretKeySource) -> Result<(Zeroizing<Vec<u8>>, String, bool), String> {
  let label = secret_key_source_label(source);
  match source {
    SecretKeySource::File(p) => {
      let mut buf = Zeroizing::new(Vec::new());
      open_secret_key_checked(p)?.take((MAX_KEY_FILE_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|e| format!("read secret key {label}: {e}"))?;
      ensure(buf.len() <= MAX_KEY_FILE_BYTES, || format!("secret key {label} exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)"))?;
      Ok((buf, label, false))
    }
    SecretKeySource::Env(var) => {
      let raw = Zeroizing::new(std::env::var(var).map_err(|_| format!("signing key environment variable `{var}` is not set"))?);
      ensure(!raw.trim().is_empty(), || format!("signing key environment variable `{var}` is empty"))?;
      let bytes = decode_base64_secret_key(&raw).unwrap_or_else(|| Zeroizing::new(raw.as_bytes().to_vec()));
      Ok((bytes, label, false))
    }
    SecretKeySource::Stdin => {
      let mut buf = Zeroizing::new(Vec::new());
      std::io::stdin().lock().take((MAX_KEY_FILE_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|e| format!("read secret key from stdin: {e}"))?;
      ensure(!buf.is_empty(), || "stdin did not provide a secret key".to_owned())?;
      Ok((buf, label, true))
    }
  }
}
pub fn load_secret_key_from_bytes(buf: &[u8], source: &str, passphrase: Option<&[u8]>) -> Result<MlDsa65SecretKey, String> {
  with_base64_fallback(buf, true, |b| decode_secret_key_bytes_inner(b, source, passphrase))
}
pub fn resolve_secret_key_source(key_path: Option<&str>, key_env: Option<&str>) -> Result<SecretKeySource, String> {
  match (key_path.filter(|s| !s.is_empty()), key_env) {
    (Some(_), Some(_)) => Err("cannot specify both `--key` and `--key-env`".to_owned()),
    (Some("-"), None) => Ok(SecretKeySource::Stdin),
    (Some(p), None) => Ok(SecretKeySource::File(PathBuf::from(p))),
    (None, Some(var)) => {
      let trimmed = var.trim();
      ensure(!trimmed.is_empty(), || "`--key-env` variable name cannot be empty".to_owned())?;
      Ok(SecretKeySource::Env(trimmed.to_owned()))
    }
    (None, None) => Err("missing required secret key (pass `--key <path>`, `--key -`, or `--key-env [VAR]`)".to_owned()),
  }
}
fn load_secret_key_from_source_with_label(source: &SecretKeySource, passphrase: Option<&[u8]>) -> Result<(MlDsa65SecretKey, String), String> {
  let (bytes, label, try_b64) = read_secret_key_source_bytes(source)?;
  let sk = with_base64_fallback(&bytes, try_b64, |b| decode_secret_key_bytes_inner(b, &label, passphrase))?;
  Ok((sk, label))
}
pub fn load_secret_key_from_source(source: &SecretKeySource, passphrase: Option<&[u8]>) -> Result<MlDsa65SecretKey, String> {
  load_secret_key_from_source_with_label(source, passphrase).map(|(sk, _)| sk)
}
fn load_secret_key_interactive_with_label(source: &SecretKeySource, passphrase: Option<&[u8]>, allow_tty_prompt: bool, prompt: &str, env_hint: &str) -> Result<(MlDsa65SecretKey, String), String> {
  let (bytes, label, try_b64) = read_secret_key_source_bytes(source)?;
  let decode = |pw: Option<&[u8]>| with_base64_fallback(&bytes, try_b64, |b| decode_secret_key_bytes_inner(b, &label, pw));
  let sk = match decode(passphrase) {
    Ok(sk) => sk,
    Err(err) if passphrase.is_none() && err.contains("is encrypted") => {
      if allow_tty_prompt && !matches!(source, SecretKeySource::Stdin) && is_interactive_tty() {
        let tty_pw = prompt_passphrase_tty_line(prompt)?;
        decode(Some(tty_pw.as_slice()))?
      } else if env_hint != DEFAULT_KEY_PASSWORD_ENV {
        return Err(format!("secret key {label} is encrypted; provide passphrase via {env_hint}"));
      } else {
        return Err(err);
      }
    }
    Err(err) => return Err(err),
  };
  Ok((sk, label))
}
pub(crate) fn load_secret_key_interactive(source: &SecretKeySource, passphrase: Option<&[u8]>, allow_tty_prompt: bool, prompt: &str, env_hint: &str) -> Result<MlDsa65SecretKey, String> {
  load_secret_key_interactive_with_label(source, passphrase, allow_tty_prompt, prompt, env_hint).map(|(sk, _)| sk)
}
fn ensure_no_stdin_conflict(source: &SecretKeySource, password_stdin: bool) -> Result<(), String> {
  ensure(!(matches!(source, SecretKeySource::Stdin) && password_stdin), || "cannot read both secret key (`--key -`) and passphrase (`--password-stdin`) from stdin".to_owned())
}
fn encode_encrypted_secret_key(sk: &MlDsa65SecretKey, passphrase: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
  let raw_sk = Zeroizing::new(sk.try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec());
  let env = encrypt_secret_key_envelope(&raw_sk, passphrase)?;
  Ok(Zeroizing::new(encode_postcard(&env).map_err(|e| format!("encode encrypted secret key: {e}"))?))
}
fn load_secret_key_with_password_stdin_with_label(source: &SecretKeySource, password_stdin: bool) -> Result<(MlDsa65SecretKey, String), String> {
  ensure_no_stdin_conflict(source, password_stdin)?;
  let pw = resolve_passphrase(password_stdin, None)?;
  load_secret_key_interactive_with_label(source, pw.as_deref().map(Vec::as_slice), !password_stdin, "Enter key passphrase: ", DEFAULT_KEY_PASSWORD_ENV)
}
pub fn load_secret_key_with_password_stdin(source: &SecretKeySource, password_stdin: bool) -> Result<MlDsa65SecretKey, String> {
  load_secret_key_with_password_stdin_with_label(source, password_stdin).map(|(sk, _)| sk)
}
pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
  load_secret_key_with_password_stdin(&SecretKeySource::File(p.to_path_buf()), false)
}
pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
  let owned = p.to_path_buf();
  crate::blocking(move || load_secret_key(&owned), |e| format!("read secret key task failed: {e}")).await
}
pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
  cordis_fs::write_file_atomic_nofollow(p, b, 0o644, lbl, true)
}
pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<TrustStore, String> {
  load_trust_store_from_paths_with_fallback(paths, base, None)
}
fn load_sign_or_verify_manifest(wasm_path: &Path, explicit_manifest: Option<&str>) -> Result<Option<WasmPluginManifest>, String> {
  explicit_manifest.map_or_else(
    || load_confined_sidecar_manifest(wasm_path, None).map_err(|e| format!("load sidecar manifest: {e}")).map(|opt| opt.map(|(_, m)| m)),
    |mp| load_wasm_manifest_file(Path::new(mp)).map(Some),
  )
}
fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
  let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| format!("read wasm: {e}"))?;
  validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
  Ok(b)
}
fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
  #[derive(Deserialize)]
  #[serde(untagged)]
  enum OneOrMany {
    One(String),
    Many(Vec<String>),
    Null,
  }
  Ok(match OneOrMany::deserialize(d)? {
    OneOrMany::One(s) => vec![s],
    OneOrMany::Many(v) => v,
    OneOrMany::Null => Vec::new(),
  })
}
impl std::fmt::Display for PluginToolchain {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}
pub(crate) fn is_oci_plugin_ref(path: &str) -> bool {
  path.trim().starts_with("oci://")
}
pub(crate) fn validate_oci_plugin_ref(path: &str) -> Result<(), String> {
  let raw = path.trim().strip_prefix("oci://").ok_or_else(|| format!("expected `oci://` plugin reference, got `{path}`"))?.trim();
  if raw.is_empty() {
    return Err("empty OCI plugin reference after `oci://`".into());
  }
  #[cfg(all(feature = "http", feature = "json"))]
  {
    crate::oci::OciReference::parse(raw).map(|_| ())
  }
  #[cfg(not(all(feature = "http", feature = "json")))]
  {
    if raw.len() > 1024 || raw.bytes().any(|b| b <= b' ' || b == 0x7f) || raw.contains("..") {
      return Err(format!("invalid OCI reference `{raw}`"));
    }
    Ok(())
  }
}
pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
  let (t, perr) = (path.trim(), |r: String| PluginPolicyError { path: path.into(), reason: r });
  ensure(!t.is_empty(), || perr("plugin path cannot be empty".into()))?;
  if is_oci_plugin_ref(t) {
    return validate_oci_plugin_ref(t).map_err(perr);
  }
  let clean = t.split(['?', '#']).next().unwrap_or(t);
  ensure(!cordis_fs::has_traversal_or_abs(Path::new(clean)), || perr("plugin path must be relative without `..` traversal or absolute prefix".into()))?;
  if let Some(ext) = find_forbidden_native_extension(t) {
    return Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")));
  }
  ensure(is_wasm_path(t), || perr("only .wasm plugin modules are supported".into()))
}
fn read_verified_ledger(path: &Path) -> Result<IntegrityLedger, String> {
  IntegrityLedger::from_postcard_verified(&read_bounded_bytes(path, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?).map_err(|e| format!("invalid ledger: {e}"))
}
fn default_trust_store_path(pk_path: &Path) -> PathBuf {
  let (raw, lower) = (pk_path.as_os_str().to_string_lossy(), pk_path.as_os_str().to_string_lossy().to_ascii_lowercase());
  let false = lower.ends_with(".trust.postcard") else { return pk_path.to_path_buf() };
  let trim = if lower.ends_with(".pk") { 3 } else { usize::from(lower.ends_with(".pub")) * 4 };
  PathBuf::from(format!("{}.trust.postcard", &raw[..raw.len() - trim]))
}
fn cosign_checkpoint_with_witness<S: WitnessStateStore>(
  witness: &TlogWitness<S>, ledger: &IntegrityLedger, cp: &LedgerCheckpoint, origin: &str,
) -> Result<cordis_integrity::WitnessCosignature, String> {
  let old_size = witness.store().load_origin(origin).map_err(|e| format!("load witness state for `{}`: {e}", witness.signer_name()))?.map_or(0, |s| s.tree_size);
  ensure(old_size <= ledger.total_count(), || format!("witness `{}` already recorded tree size {old_size}, which exceeds ledger size {}", witness.signer_name(), ledger.total_count()))?;
  let proof_hashes = if old_size == 0 || old_size == ledger.total_count() {
    Vec::new()
  } else {
    ledger.merkle_consistency_proof(old_size).map_err(|e| format!("build consistency proof for witness `{}`: {e}", witness.signer_name()))?.hashes
  };
  let req = AddCheckpointRequest::new(old_size, proof_hashes, cp.clone()).map_err(|e| format!("build add-checkpoint request: {e}"))?;
  let req_body = req.format(origin).map_err(|e| format!("format C2SP add-checkpoint request: {e}"))?;
  match witness.handle_add_checkpoint(&req_body).map_err(|e| format!("witness `{}` cosign failed: {e}", witness.signer_name()))? {
    AddCheckpointResponse::Cosigned { cosignature, .. } => Ok(cosignature),
    AddCheckpointResponse::Conflict { known_size } => Err(format!("witness `{}` rejected checkpoint with conflict (known tree size: {known_size})", witness.signer_name())),
    AddCheckpointResponse::Forbidden { message } => Err(format!("witness `{}` rejected checkpoint (forbidden): {message}", witness.signer_name())),
    AddCheckpointResponse::Unprocessable { message } => Err(format!("witness `{}` rejected checkpoint (inconsistent): {message}", witness.signer_name())),
    AddCheckpointResponse::BadRequest { message } => Err(format!("witness `{}` rejected checkpoint (bad request): {message}", witness.signer_name())),
    AddCheckpointResponse::UnknownLog { origin } => Err(format!("witness `{}` rejected unknown log origin `{origin}`", witness.signer_name())),
  }
}
fn export_ledger_tiles(ledger: &IntegrityLedger, tile_dir: &Path) -> Result<(), String> {
  ensure(ledger.evicted_count() == 0, || format!("cannot export tiles from a ledger with {} evicted entries", ledger.evicted_count()))?;
  let tile_store = Arc::new(PosixTileStore::new(tile_dir).map_err(|e| format!("open tile store {}: {e}", tile_dir.display()))?);
  let mut tiled = IntegrityLedger::with_tile_store(LedgerLimits::default(), tile_store);
  let batch: Vec<(&str, Blake3Hash)> = ledger.iter().map(|e| (e.kind.as_str(), e.payload_hash)).collect();
  if !batch.is_empty() {
    tiled.append_batch(batch).map_err(|e| format!("export ledger tiles to {}: {e}", tile_dir.display()))?;
  }
  ensure(tiled.merkle_root() == ledger.merkle_root() && tiled.head() == ledger.head(), || format!("exported tile store at {} does not match ledger root/head", tile_dir.display()))
}
fn verify_ledger_tiles(ledger: &mut IntegrityLedger, tile_dir: &Path, cp: Option<&LedgerCheckpoint>) -> Result<(), String> {
  let tile_store = Arc::new(PosixTileStore::new(tile_dir).map_err(|e| format!("open tile store {}: {e}", tile_dir.display()))?);
  ledger.attach_tile_store(Arc::clone(&tile_store) as Arc<dyn MerkleTileStore>).map_err(|e| format!("verify tile store root failed: {e}"))?;
  let total = ledger.total_count();
  let mut checked_data_tiles = std::collections::HashSet::<u64>::new();
  for entry in ledger.iter() {
    let tile_idx = entry.seq >> 8;
    if checked_data_tiles.insert(tile_idx) {
      let tile_start = tile_idx << 8;
      let width = (total - tile_start).min(256) as usize;
      let tile_entries =
        tile_store.read_data_tile(tile_idx, width).map_err(|e| format!("read data tile {tile_idx}: {e}"))?.ok_or_else(|| format!("missing data tile {tile_idx} in {}", tile_dir.display()))?;
      ensure(tile_entries.len() == width, || format!("data tile {tile_idx} width mismatch: expected {width}, got {}", tile_entries.len()))?;
      for (off, tile_entry) in tile_entries.iter().enumerate() {
        let seq = tile_start + off as u64;
        if let Some(expected) = ledger.get(seq) {
          ensure(tile_entry == expected, || format!("data tile {tile_idx} entry mismatch at seq {seq}"))?;
        }
      }
    }
    let proof = tile_inclusion_proof(&*tile_store, total, entry.seq).map_err(|e| format!("tile inclusion proof failed at seq {}: {e}", entry.seq))?;
    if let Some(checkpoint) = cp {
      checkpoint.verify_inclusion(&proof, &entry.entry_hash).map_err(|e| format!("checkpoint tile inclusion verification failed at seq {}: {e}", entry.seq))?;
    } else {
      proof.verify_inclusion(&entry.entry_hash, &ledger.merkle_root()).map_err(|e| format!("tile inclusion verification failed at seq {}: {e}", entry.seq))?;
    }
  }
  Ok(())
}
fn merge_trust_stores_from_paths<F, M>(paths: &[String], mut load: F, merge_err: M) -> Result<TrustStore, String>
where
  F: FnMut(&str) -> Result<(PathBuf, TrustStore), String>,
  M: Fn(&Path, cordis_integrity::IntegrityError) -> String,
{
  let mut store = TrustStore::new();
  for raw in paths {
    let (resolved, loaded) = load(raw)?;
    store.try_extend_from(loaded).map_err(|e| merge_err(&resolved, e))?;
  }
  Ok(store)
}
fn sign_and_write_ledger_checkpoint(
  ledger_path: &Path, sk: &MlDsa65SecretKey, origin: &str, out_path: Option<&Path>, tile_dir: Option<PathBuf>, decorate: impl FnOnce(&IntegrityLedger, &mut LedgerCheckpoint) -> Result<(), String>,
) -> Result<SignLedgerOutput, String> {
  let ledger = read_verified_ledger(ledger_path)?;
  let mut cp = ledger.sign_checkpoint_for_origin(sk, origin).map_err(|e| format!("sign checkpoint: {e}"))?;
  decorate(&ledger, &mut cp)?;
  if let Some(ref td) = tile_dir {
    export_ledger_tiles(&ledger, td)?;
  }
  let sp = out_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
  write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
  let witness_count = cp.cosignatures().len();
  Ok(SignLedgerOutput {
    ledger_path: ledger_path.to_path_buf(),
    signature_path: sp,
    origin: cp.origin,
    entry_count: cp.entry_count,
    head_hash: cp.head_hash,
    signer_key_id: cp.key_id,
    witness_count,
    tile_dir,
  })
}
fn cosign_with_witness_store<S: WitnessStateStore>(
  wsk: MlDsa65SecretKey, w_name: String, log_cfg: WitnessLogConfig, store: S, ledger: &IntegrityLedger, base_cp: &LedgerCheckpoint, origin: &str,
) -> Result<cordis_integrity::WitnessCosignature, String> {
  let witness = TlogWitness::from_logs(wsk, w_name, [log_cfg], store).map_err(|e| format!("init witness: {e}"))?;
  cosign_checkpoint_with_witness(&witness, ledger, base_cp, origin)
}
pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
  ensure(o.witness_names.is_empty() || o.witness_names.len() == o.witness_keys.len(), || "`--witness-name` count must match `--witness-key` count".to_owned())?;
  ensure(o.witness_store.is_none() || !o.witness_keys.is_empty(), || "`--witness-store` requires at least one `--witness-key <path>`".to_owned())?;
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  let origin = o.origin.as_deref().unwrap_or(DEFAULT_LEDGER_ORIGIN);
  sign_and_write_ledger_checkpoint(Path::new(&o.ledger_path), &sk, origin, o.out_path.as_deref().map(Path::new), o.tile_dir.as_deref().map(PathBuf::from), |ledger, cp| {
    let base_cp = cp.clone();
    for (idx, wk_path) in o.witness_keys.iter().enumerate() {
      let wsk = load_secret_key(Path::new(wk_path))?;
      let w_name = o.witness_names.get(idx).cloned().unwrap_or_else(|| format!("witness-{}", &wsk.key_id().to_hex()[..16]));
      let log_cfg = WitnessLogConfig::with_public_key(origin, sk.public_key()).map_err(|e| format!("configure witness log origin: {e}"))?;
      let cosig = if let Some(ref store_dir) = o.witness_store {
        let dir = if o.witness_keys.len() == 1 { PathBuf::from(store_dir) } else { Path::new(store_dir).join(wsk.key_id().to_hex()) };
        let store = PosixWitnessStore::new(&dir).map_err(|e| format!("open witness store {}: {e}", dir.display()))?;
        cosign_with_witness_store(wsk, w_name, log_cfg, store, ledger, &base_cp, origin)?
      } else {
        cosign_with_witness_store(wsk, w_name, log_cfg, MemoryWitnessStore::new(), ledger, &base_cp, origin)?
      };
      cp.add_cosignature(cosig).map_err(|e| format!("attach witness cosignature: {e}"))?;
    }
    Ok(())
  })
}
fn load_witness_trust_store_from_paths(paths: &[String]) -> Result<TrustStore, String> {
  merge_trust_stores_from_paths(
    paths,
    |raw| {
      let p = PathBuf::from(raw);
      let loaded = cordis_package_wasm::load_trust_store_from_path_with_roles(&p, KeyRoles::WITNESS).map_err(|e| format!("load witness trust store {}: {e}", p.display()))?;
      Ok((p, loaded))
    },
    |p, e| format!("merge witness trust store {}: {e}", p.display()),
  )
}
pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  run_verify_ledger_inner(Path::new(&o.ledger_path), o.sig_path.as_deref().map(Path::new), o)
}
fn run_verify_ledger_inner(ledger_path: &Path, explicit_sig_path: Option<&Path>, o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  let mut ledger = read_verified_ledger(ledger_path)?;
  let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
  let origin = o.origin.as_deref().unwrap_or(DEFAULT_LEDGER_ORIGIN);
  let verify_cp = explicit_sig_path.is_some() || !o.trust_keys.is_empty() || o.min_witnesses > 0 || !o.witness_trust_keys.is_empty();
  let (signature_path, out_origin, cp_opt, verified_witnesses) = if !verify_cp {
    (None, origin.to_owned(), None, 0)
  } else {
    ensure(!o.trust_keys.is_empty(), || "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned())?;
    let sp = explicit_sig_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
    let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
    let (store, now) = (load_trust_store_from_paths(&o.trust_keys, None)?, crate::trust::now_unix_secs("VerifyPolicy::at")?);
    let witness_store = (!o.witness_trust_keys.is_empty()).then(|| load_witness_trust_store_from_paths(&o.witness_trust_keys)).transpose()?;
    let mut policy = VerifyPolicy::with_trust_store(&store).with_origin(origin).at(now);
    if o.min_witnesses > 0 {
      policy = policy.with_min_witnesses(o.min_witnesses);
    }
    if let Some(ref ws) = witness_store {
      policy = policy.with_witness_store(ws);
    }
    if let Some(skew) = o.max_witness_skew {
      policy = policy.with_max_witness_skew_secs(skew);
    }
    let map_cp_err = |e| match e {
      cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
      other => format!("verify checkpoint failed: {other}"),
    };
    let verified_witnesses = if o.min_witnesses > 0 || witness_store.is_some() {
      ledger.verify_checkpoint_with_witness_timestamps(&cp, &policy).map_err(map_cp_err)?.len()
    } else {
      ledger.verify_checkpoint(&cp, &policy).map_err(map_cp_err)?;
      0
    };
    let out_origin = cp.origin.clone();
    (Some(sp), out_origin, Some(cp), verified_witnesses)
  };
  let tiles_verified = if let Some(ref td) = o.tile_dir {
    verify_ledger_tiles(&mut ledger, Path::new(td), cp_opt.as_ref())?;
    true
  } else {
    false
  };
  Ok(VerifyLedgerOutput {
    ledger_path: ledger_path.to_path_buf(),
    signature_path,
    origin: out_origin,
    entry_count,
    head_hash,
    signer_key_id: cp_opt.map(|cp| cp.key_id),
    verified_witnesses,
    tiles_verified,
  })
}
impl PluginBuildConfig {
  pub fn validate(&self) -> Result<(), PluginPolicyError> {
    let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
    ensure(!self.source.trim().is_empty(), || perr("plugin build `source` path cannot be empty"))?;
    validate_wasm_plugin_path(&self.output)?;
    self.artifact.as_deref().map_or(Ok(()), validate_wasm_plugin_path)?;
    self.world.as_deref().map_or(Ok(()), |w| validate_wit_world(w).map(|_| ()).map_err(|r| perr(&r)))?;
    if let Some(wit_dir) = self.wit_dir.as_deref() {
      let trimmed = wit_dir.trim();
      ensure(!trimmed.is_empty(), || perr("plugin build `wit_dir` path cannot be empty"))?;
      ensure(!wit_dir.contains('\0'), || perr("plugin build `wit_dir` path cannot contain NUL bytes"))?;
      ensure(!trimmed.starts_with('-'), || perr("plugin build `wit_dir` path cannot start with `-`"))?;
      let p = Path::new(trimmed);
      let is_abs_or_prefixed = p.is_absolute()
        || trimmed.starts_with(['/', '\\'])
        || (trimmed.len() >= 2 && trimmed.as_bytes()[0].is_ascii_alphabetic() && trimmed.as_bytes()[1] == b':')
        || p.components().any(|c| matches!(c, std::path::Component::RootDir | std::path::Component::Prefix(_)));
      ensure(!is_abs_or_prefixed, || perr("plugin build `wit_dir` path must be relative"))?;
    }
    ensure(!self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()), || perr("plugin build `sign_key` path cannot be empty"))?;
    ensure(!self.watch.iter().any(|p| p.trim().is_empty()), || perr("plugin build `watch` pattern cannot be empty"))?;
    ensure(!self.build.first().is_some_and(|p| p.trim().is_empty()), || perr("plugin build command program (argv[0]) cannot be empty"))?;
    for entry in &self.allowed_crates {
      let (n, v, c) = (entry.name.trim(), entry.version.trim(), entry.checksum.trim());
      ensure(!n.is_empty() && !v.is_empty(), || perr("plugin build `allowed_crates` entry requires non-empty `name` and `version`"))?;
      ensure(c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()), || perr("plugin build `allowed_crates` entry requires a 64-character hex `checksum`"))?;
    }
    Ok(())
  }
}
fn open_secret_key_checked(path: &Path) -> Result<std::fs::File, String> {
  let file = open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|e| format!("open secret key {}: {e}", path.display()))?;
  let meta = file.metadata().map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
  ensure(meta.is_file(), || format!("refusing to load secret key {}: not a regular file", path.display()))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    ensure(mode & 0o077 == 0, || format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode))?;
  }
  Ok(file)
}
pub fn load_trust_store_from_paths_with_fallback(paths: &[String], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<TrustStore, String> {
  merge_trust_stores_from_paths(
    paths,
    |raw| {
      let res = if Path::new(raw).is_absolute() {
        PathBuf::from(raw)
      } else {
        let primary = primary_base.map_or_else(|| PathBuf::from(raw), |b| cordis_fs::resolve_relative_path(b, raw));
        if primary.exists() { primary } else { fallback_base.map(|fb| cordis_fs::resolve_relative_path(fb, raw)).filter(|s| s.exists()).unwrap_or(primary) }
      };
      let loaded = cordis_package_wasm::load_trust_store_from_path(&res).map_err(|e| format!("load trust key: {e}"))?;
      Ok((res, loaded))
    },
    |_, e| format!("merge trust store: {e}"),
  )
}
pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
  let pw = if o.encrypt || o.password_stdin {
    let resolved = resolve_passphrase(o.password_stdin, None)?;
    if let Some(pw) = resolved {
      Some(pw)
    } else if !o.password_stdin && is_interactive_tty() {
      Some(prompt_passphrase_tty_confirmed()?)
    } else {
      return Err(format!("`--encrypt` requires a passphrase via {DEFAULT_KEY_PASSWORD_ENV} or `--password-stdin`"));
    }
  } else {
    None
  };
  run_keygen_with_passphrase(o, pw.as_deref().map(Vec::as_slice))
}
pub fn run_keygen_with_passphrase(o: &KeygenOptions, passphrase: Option<&[u8]>) -> Result<KeygenOutput, String> {
  let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
  let ts_p = o.out_trust_store.as_deref().map(PathBuf::from).or_else(|| (o.role != KeygenRole::Operational).then(|| default_trust_store_path(&pk_p)));
  let encrypt = o.encrypt || passphrase.is_some();
  if encrypt && passphrase.is_none() {
    return Err(format!("`--encrypt` requires a passphrase via {DEFAULT_KEY_PASSWORD_ENV} or `--password-stdin`"));
  }
  let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
  let sk_b = if let Some(pw) = passphrase.filter(|_| encrypt) {
    encode_encrypted_secret_key(kp.secret_key(), pw)?
  } else {
    let raw_sk = Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec());
    let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: raw_sk };
    Zeroizing::new(encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?)
  };
  let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
  let ts_b = ts_p
    .as_ref()
    .map(|_| {
      let mut s = TrustStore::new();
      s.insert_with_roles(kp.public_key().clone(), o.role.to_key_roles()).map_err(|e| format!("build trust store: {e}"))?;
      s.to_postcard().map_err(|e| format!("encode trust store: {e}"))
    })
    .transpose()?;
  let mut written = Vec::with_capacity(3);
  let mut write_checked = |p: &'static str, path: &Path, bytes: &[u8], mode: u32| -> Result<(), String> {
    cordis_fs::write_file_atomic_nofollow(path, bytes, mode, p, o.force).inspect_err(|_| _ = (!o.force).then(|| written.iter().for_each(|w| _ = std::fs::remove_file(w))))?;
    written.push(path.to_path_buf());
    Ok(())
  };
  write_checked("secret key", &sk_p, &sk_b, 0o600)?;
  if ts_p.as_deref() == Some(pk_p.as_path()) {
    write_checked("trust store", &pk_p, ts_b.as_deref().unwrap_or(&pk_b), 0o644)?;
  } else {
    write_checked("public key", &pk_p, &pk_b, 0o644)?;
    ts_p.as_deref().zip(ts_b.as_deref()).map_or(Ok(()), |(tp, b)| write_checked("trust store", tp, b, 0o644))?;
  }
  Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, trust_store_path: ts_p, role: o.role, key_id: kp.public_key().key_id(), encrypted: encrypt })
}
pub fn run_sign_wasm_with_key(o: &SignWasmOptions, sk: &MlDsa65SecretKey) -> Result<SignWasmOutput, String> {
  if let (Some(nb), Some(exp)) = (o.not_before, o.expires_at) {
    ensure(nb <= exp, || format!("invalid validity window: `--not-before` ({nb}) cannot exceed `--expires-at` ({exp})"))?;
  }
  let wp = PathBuf::from(&o.wasm_path);
  let bytes = read_valid_wasm(&wp)?;
  let manifest = load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?;
  let pname = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
  let env = sign_wasm_artifact_with_window(sk, &bytes, Some(pname.clone()), manifest.as_ref(), o.not_before, o.expires_at).map_err(|e| format!("sign failed: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  write_file_atomic(&sp, &encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
  let provenance_path = if o.provenance || o.provenance_out.is_some() {
    let builder_id = o.builder_id.as_deref().unwrap_or(DEFAULT_SLSA_BUILDER_ID);
    let build_type = o.build_type.as_deref().unwrap_or(DEFAULT_SLSA_BUILD_TYPE);
    let mut external_parameters = BTreeMap::new();
    external_parameters.insert("pluginName".into(), AttestationValue::String(pname.clone()));
    if let Some(ref m) = manifest {
      external_parameters.insert("manifestDigest".into(), AttestationValue::String(manifest_canonical_digest(m).to_hex()));
    }
    let prov_env = sign_wasm_slsa_provenance(sk, &bytes, pname.clone(), builder_id, build_type, external_parameters, Vec::new()).map_err(|e| format!("sign provenance failed: {e}"))?;
    let prov_json = prov_env.to_json().map_err(|e| format!("encode provenance: {e}"))?;
    let pp = o.provenance_out.as_deref().map_or_else(|| wasm_provenance_sidecar_path(&wp), PathBuf::from);
    write_file_atomic(&pp, prov_json.as_bytes(), "provenance")?;
    Some(pp)
  } else {
    None
  };
  Ok(SignWasmOutput {
    wasm_path: wp,
    signature_path: sp,
    digest: env.body.artifact_digest,
    signer_key_id: env.key_id,
    plugin_name: pname,
    not_before: env.body.not_before,
    expires_at: env.body.expires_at,
    provenance_path,
  })
}
pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  run_sign_wasm_with_key(o, &sk)
}
pub fn run_sign_ledger_with_key(ledger_path: &Path, sk: &MlDsa65SecretKey, out_path: Option<&Path>) -> Result<SignLedgerOutput, String> {
  sign_and_write_ledger_checkpoint(ledger_path, sk, DEFAULT_LEDGER_ORIGIN, out_path, None, |_, _| Ok(()))
}
pub fn run_sign_ledger_at(ledger_path: &Path, secret_key_path: &Path, out_path: Option<&Path>) -> Result<SignLedgerOutput, String> {
  let sk = load_secret_key(secret_key_path)?;
  run_sign_ledger_with_key(ledger_path, &sk, out_path)
}
pub fn run_verify_ledger_at(ledger_path: &Path, sig_path: Option<&Path>, trust_keys: &[String]) -> Result<VerifyLedgerOutput, String> {
  run_verify_ledger_inner(ledger_path, sig_path, &VerifyLedgerOptions { trust_keys: trust_keys.to_vec(), ..Default::default() })
}
pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
  ensure(!o.trust_keys.is_empty(), || "missing required `--trust-key <path>` to verify WASM signature".to_owned())?;
  let (wp, store) = (PathBuf::from(&o.wasm_path), load_trust_store_from_paths(&o.trust_keys, None)?);
  let sp = o.sig_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  let (bytes, manifest, sig_bytes, missing_err) = if o.sig_path.is_none() && o.manifest_path.is_none() {
    let b = cordis_package_wasm::read_confined_wasm_bundle(&wp, None, MAX_WASM_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read wasm bundle: {e}"))?;
    validate_wasm_component_header(Some(&wp), &b.wasm_bytes).map_err(|e| format!("invalid WASM component: {e}"))?;
    let m = cordis_package_wasm::manifest::sidecar_io::decode_optional_sidecar(b.manifest_path.as_deref(), b.manifest_bytes.as_deref()).map_err(|e| format!("verify failed: {e}"))?.map(|(_, m)| m);
    (b.wasm_bytes, m, b.sig_bytes, format!("read sig: {}", WasmHostError::MissingSignature { path: sp.clone() }))
  } else {
    let (sig_bytes, missing_err) = match read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES) {
      Ok(sb) => (Some(sb), String::new()),
      Err(e) if e.kind() == std::io::ErrorKind::NotFound && o.sig_path.is_none() => (None, format!("read sig: {e}")),
      Err(e) => return Err(format!("read sig: {e}")),
    };
    (read_valid_wasm(&wp)?, load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?, sig_bytes, missing_err)
  };
  let env = cordis_package_wasm::manifest::sidecar_io::decode_bundle_envelope(sig_bytes.as_deref(), manifest.as_ref()).map_err(|e| format!("invalid sig: {e}"))?.ok_or(missing_err)?;
  let expected_name = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None);
  let mode = if o.manifest_path.is_some() { crate::wasm_host::ManifestCheckMode::Explicit } else { crate::wasm_host::ManifestCheckMode::Strict };
  crate::wasm_host::verify_wasm_bundle_envelope(&store, &wp, &bytes, &env, manifest.as_ref(), expected_name.as_deref(), mode).map_err(|e| format!("verify failed: {e}"))?;
  let (provenance_path, provenance_builder_id, provenance_build_type) = {
    let builders: Vec<String> = o.builder_id.iter().cloned().collect();
    let build_types: Vec<String> = o.build_type.iter().cloned().collect();
    if let Some(policy) = crate::runtime::build_slsa_provenance_policy(o.provenance_path.is_some(), &builders, &build_types, o.provenance_max_age_secs, o.provenance_min_finished_on_unix_secs)? {
      let pp = o.provenance_path.as_deref().map_or_else(|| wasm_provenance_sidecar_path(&wp), PathBuf::from);
      let prov_bytes = read_bounded_bytes(&pp, MAX_DSSE_ENVELOPE_BYTES).map_err(|e| format!("read provenance {}: {e}", pp.display()))?;
      let prov_json = std::str::from_utf8(&prov_bytes).map_err(|e| format!("invalid provenance UTF-8: {e}"))?;
      let prov_env = DsseEnvelope::from_json(prov_json).map_err(|e| format!("invalid provenance envelope: {e}"))?;
      let subject_name = expected_name.as_deref();
      let (_, stmt) = verify_wasm_slsa_provenance(&store, &bytes, &prov_env, subject_name, &policy).map_err(|e| format!("verify provenance failed: {e}"))?;
      (Some(pp), Some(stmt.predicate.run_details.builder.id), Some(stmt.predicate.build_definition.build_type))
    } else {
      (None, None, None)
    }
  };
  Ok(VerifyWasmOutput {
    wasm_path: wp,
    signature_path: sp,
    digest: env.body.artifact_digest,
    signer_key_id: env.key_id,
    plugin_name: env.body.plugin_name,
    provenance_path,
    provenance_builder_id,
    provenance_build_type,
  })
}
fn secret_key_source_label(source: &SecretKeySource) -> String {
  match source {
    SecretKeySource::File(p) => p.display().to_string(),
    SecretKeySource::Env(var) => format!("env:{var}"),
    SecretKeySource::Stdin => "stdin".to_owned(),
  }
}
pub fn run_key_inspect_with_passphrase(o: &KeyInspectOptions, passphrase: Option<&[u8]>) -> Result<KeyInspectOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let (bytes, label, try_b64) = read_secret_key_source_bytes(&src)?;
  inspect_secret_key_bytes(&bytes, &label, passphrase, try_b64)
}
pub fn run_key_inspect(o: &KeyInspectOptions) -> Result<KeyInspectOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  ensure_no_stdin_conflict(&src, o.password_stdin)?;
  let pw = resolve_passphrase(o.password_stdin, None)?;
  run_key_inspect_with_passphrase(o, pw.as_deref().map(Vec::as_slice))
}
fn export_public_key_output(source: String, sk: &MlDsa65SecretKey, out_path: Option<&str>, force: bool) -> Result<KeyPublicKeyOutput, String> {
  let pk = sk.public_key();
  let pk_b = pk.to_postcard().map_err(|e| format!("encode public key: {e}"))?;
  let out = out_path.map(PathBuf::from);
  if let Some(ref path) = out {
    cordis_fs::write_file_atomic_nofollow(path, &pk_b, 0o644, "public key", force)?;
  }
  Ok(KeyPublicKeyOutput { source, out_path: out, key_id: pk.key_id(), public_key_base64: base64::engine::general_purpose::STANDARD.encode(&pk_b) })
}
pub fn run_key_public_key_with_passphrase(o: &KeyPublicKeyOptions, passphrase: Option<&[u8]>) -> Result<KeyPublicKeyOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let (sk, label) = load_secret_key_from_source_with_label(&src, passphrase)?;
  export_public_key_output(label, &sk, o.out_path.as_deref(), o.force)
}
pub fn run_key_public_key(o: &KeyPublicKeyOptions) -> Result<KeyPublicKeyOutput, String> {
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  let (sk, label) = load_secret_key_with_password_stdin_with_label(&src, o.password_stdin)?;
  export_public_key_output(label, &sk, o.out_path.as_deref(), o.force)
}
fn resolve_key_passwd_target(o: &KeyPasswdOptions, src: &SecretKeySource) -> Result<(PathBuf, bool), String> {
  match (o.out_path.as_deref(), src) {
    (Some(out), SecretKeySource::File(p)) => {
      let out_p = PathBuf::from(out);
      let in_place = out_p == *p || std::fs::canonicalize(&out_p).ok().zip(std::fs::canonicalize(p).ok()).is_some_and(|(a, b)| a == b);
      Ok((out_p, in_place))
    }
    (Some(out), _) => Ok((PathBuf::from(out), false)),
    (None, SecretKeySource::File(p)) => Ok((p.clone(), true)),
    (None, _) => Err("`key passwd` requires `--out <path>` when reading key from stdin or `--key-env`".to_owned()),
  }
}
struct PreparedKeyPasswd {
  src: SecretKeySource,
  target: (PathBuf, bool),
  bytes: Zeroizing<Vec<u8>>,
  label: String,
  try_b64: bool,
}
fn prepare_key_passwd(o: &KeyPasswdOptions) -> Result<PreparedKeyPasswd, String> {
  ensure(!(o.password_stdin && o.new_password_stdin), || "cannot use `--password-stdin` and `--new-password-stdin` together".to_owned())?;
  let src = resolve_secret_key_source(Some(o.secret_key_path.as_str()), o.key_env.as_deref())?;
  ensure_no_stdin_conflict(&src, o.password_stdin || o.new_password_stdin)?;
  let target = resolve_key_passwd_target(o, &src)?;
  let (bytes, label, try_b64) = read_secret_key_source_bytes(&src)?;
  Ok(PreparedKeyPasswd { src, target, bytes, label, try_b64 })
}
fn rewrite_secret_key_v2(prep: PreparedKeyPasswd, current_passphrase: Option<&[u8]>, new_passphrase: &[u8], force: bool) -> Result<KeyPasswdOutput, String> {
  ensure(!new_passphrase.is_empty(), || "secret key passphrase cannot be empty".to_owned())?;
  let (sk, meta) = with_base64_fallback(&prep.bytes, prep.try_b64, |b| decode_secret_key_bytes_with_meta(b, &prep.label, current_passphrase, true))?;
  let sk = sk.ok_or_else(|| "internal error: missing decoded secret key".to_owned())?;
  let encoded = encode_encrypted_secret_key(&sk, new_passphrase)?;
  let (out_path, in_place) = prep.target;
  cordis_fs::write_file_atomic_nofollow(&out_path, &encoded, 0o600, "secret key", force || in_place)?;
  Ok(KeyPasswdOutput { source: prep.label, out_path, in_place, key_id: sk.key_id(), previous_version: meta.version, version: SECRET_KEY_FILE_VERSION_V2, encrypted: true })
}
pub fn run_key_passwd_with_passphrases(o: &KeyPasswdOptions, current_passphrase: Option<&[u8]>, new_passphrase: &[u8]) -> Result<KeyPasswdOutput, String> {
  let prep = prepare_key_passwd(o)?;
  rewrite_secret_key_v2(prep, current_passphrase, new_passphrase, o.force)
}
pub fn run_key_passwd(o: &KeyPasswdOptions) -> Result<KeyPasswdOutput, String> {
  let prep = prepare_key_passwd(o)?;
  let meta = inspect_secret_key_bytes(&prep.bytes, &prep.label, None, prep.try_b64)?;
  let mut current_pw = resolve_passphrase(o.password_stdin, None)?;
  if meta.encrypted && current_pw.is_none() && !o.password_stdin && !o.new_password_stdin && !matches!(prep.src, SecretKeySource::Stdin) && is_interactive_tty() {
    current_pw = Some(prompt_passphrase_tty_line("Enter current key passphrase: ")?);
  }
  let new_pw = if o.new_password_stdin {
    read_passphrase_stdin()?
  } else if let Some(env_pw) = std::env::var(NEW_KEY_PASSWORD_ENV).ok().filter(|s| !s.is_empty()) {
    Zeroizing::new(env_pw.into_bytes())
  } else if !o.password_stdin && !matches!(prep.src, SecretKeySource::Stdin) && is_interactive_tty() {
    prompt_passphrase_tty_confirmed_with("Enter new key passphrase: ", "Confirm new key passphrase: ")?
  } else {
    return Err(format!("`key passwd` requires a new passphrase via {NEW_KEY_PASSWORD_ENV} or `--new-password-stdin`"));
  };
  rewrite_secret_key_v2(prep, current_pw.as_deref().map(Vec::as_slice), new_pw.as_slice(), o.force)
}
pub fn run_key(action: &KeyAction) -> Result<KeyCommandOutput, String> {
  match action {
    KeyAction::Inspect(o) => run_key_inspect(o).map(KeyCommandOutput::Inspect),
    KeyAction::PublicKey(o) => run_key_public_key(o).map(KeyCommandOutput::PublicKey),
    KeyAction::Passwd(o) => run_key_passwd(o).map(KeyCommandOutput::Passwd),
  }
}
