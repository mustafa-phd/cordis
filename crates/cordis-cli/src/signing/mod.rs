mod envelope;
mod ledger;
mod policy;
mod wasm;

pub use envelope::{
  EncryptedSecretKeyFileEnvelope, SecretKeyFileEnvelope, SecretKeySource, decrypt_secret_key_envelope, encrypt_secret_key_envelope, load_secret_key, load_secret_key_async, load_secret_key_from_bytes,
  load_secret_key_from_source, load_secret_key_with_password_stdin, resolve_secret_key_source, run_key, run_key_inspect, run_key_inspect_with_passphrase, run_key_passwd,
  run_key_passwd_with_passphrases, run_key_public_key, run_key_public_key_with_passphrase, run_keygen, run_keygen_with_passphrase, validate_secret_key_permissions,
};
pub(crate) use envelope::{load_secret_key_interactive, resolve_passphrase};
pub use ledger::{run_sign_ledger, run_sign_ledger_at, run_sign_ledger_with_key, run_verify_ledger, run_verify_ledger_at};
pub use policy::{
  AllowedRustCratePolicy, BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS, PluginBuildConfig, PluginPolicyError, PluginToolchain, load_trust_store_from_paths, load_trust_store_from_paths_with_fallback,
  validate_wasm_plugin_path, validate_wit_world,
};
pub(crate) use policy::{is_oci_plugin_ref, validate_oci_plugin_ref};
pub(crate) use wasm::resolve_wasm_plugin_name_with_manifest;
pub use wasm::{run_sign_wasm, run_sign_wasm_with_key, run_verify_wasm};

use crate::cli::KeygenRole;
use cordis_integrity::{Blake3Hash, KeyRoles, ser_blake3_hex, ser_opt_blake3_hex};
use serde::Serialize;
use std::path::{Path, PathBuf};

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

impl KeygenRole {
  pub const fn to_key_roles(self) -> KeyRoles {
    [KeyRoles::OPERATIONAL, KeyRoles::WASM_PLUGIN, KeyRoles::CHECKPOINT, KeyRoles::ROOT, KeyRoles::WITNESS, KeyRoles::TIMESTAMP, KeyRoles::SNAPSHOT, KeyRoles::TARGETS][self as usize]
  }
}

pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
  cordis_fs::write_file_atomic_nofollow(p, b, 0o644, lbl, true)
}
