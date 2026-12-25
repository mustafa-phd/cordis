use crate::cli::{KeygenOptions, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions};
use crate::wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file};
use crate::{
  DEFAULT_WASM_BUILD_TARGET, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, SECRET_KEY_FILE_VERSION, SUPPORTED_WIT_WORLDS, decode_postcard, encode_postcard,
  ensure, read_bounded_bytes,
};
use cordis_fs::{SafeOpenOptions, ensure_parent, non_empty_parent, open_file_leaf_nofollow, parent_dir_or_dot};
use cordis_integrity::{Blake3Hash, IntegrityLedger, KeyRoles, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey, PostcardCodec as _, TrustStore, Zeroizing};
use cordis_package_wasm::{
  WasmPluginManifest, decode_wasm_envelope, encode_wasm_envelope, find_forbidden_native_extension, is_wasm_path, sign_wasm_artifact, validate_wasm_component_header, verify_wasm_envelope,
  wasm_signature_sidecar_path,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub_structs! {
  #[derive(Debug, Clone)] pub struct KeygenOutput { secret_key_path: PathBuf, public_key_path: PathBuf, trust_store_path: Option<PathBuf>, role: KeygenRole, key_id: Blake3Hash }
  #[derive(Debug, Clone)] pub struct SignWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: String }
  #[derive(Debug, Clone)] pub struct SignLedgerOutput { ledger_path: PathBuf, signature_path: PathBuf, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Blake3Hash }
  #[derive(Debug, Clone)] pub struct VerifyLedgerOutput { ledger_path: PathBuf, signature_path: Option<PathBuf>, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Option<Blake3Hash> }
  #[derive(Debug, Clone)] pub struct VerifyWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: Option<String> }
  #[derive(Serialize, Deserialize)] pub struct SecretKeyFileEnvelope { version: u16, secret_key_bytes: Zeroizing<Vec<u8>> }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct PluginPolicyError { path: String, reason: String }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct BuildRunOptions { target: String, world: Option<String>, release: bool, jobs: Option<usize>, sign_key: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PluginBuildConfig {
    #[serde(default)] id: Option<String>, source: String, #[serde(default)] toolchain: Option<PluginToolchain>, #[serde(default)] world: Option<String>,
    #[serde(default)] sign_key: Option<String>, #[serde(default, deserialize_with = "de_str_or_vec")] watch: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")] watch_ignore: Vec<String>, #[serde(default, deserialize_with = "de_str_or_vec")] ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "de_str_or_vec")] watch_extensions: Vec<String>, #[serde(default, deserialize_with = "de_str_or_vec")] build: Vec<String>,
    #[serde(alias = "name")] output: String, #[serde(default)] artifact: Option<String>,
  }
}
impl_disp! {
  KeygenOutput => |self, f| match &self.trust_store_path {
    Some(ts) => write!(
      f,
      "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nTrust store: {}\nRole       : {}\nKey ID     : {}",
      self.secret_key_path.display(),
      self.public_key_path.display(),
      ts.display(),
      self.role,
      self.key_id.to_hex()
    ),
    None => write!(
      f,
      "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nRole       : {}\nKey ID     : {}",
      self.secret_key_path.display(),
      self.public_key_path.display(),
      self.role,
      self.key_id.to_hex()
    ),
  };
  SignWasmOutput => |self, f| write!(f, "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name, self.digest.to_hex(), self.signer_key_id.to_hex());
  SignLedgerOutput => |self, f| write!(f, "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), self.signature_path.display(), self.entry_count, self.head_hash.to_hex(), self.signer_key_id.to_hex());
  VerifyLedgerOutput => |self, f| match (&self.signature_path, &self.signer_key_id) {
    (Some(sig), Some(kid)) => write!(f, "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), sig.display(), self.entry_count, self.head_hash.to_hex(), kid.to_hex()),
    _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
  };
  VerifyWasmOutput => |self, f| write!(f, "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name.as_deref().unwrap_or("<unspecified>"), self.digest.to_hex(), self.signer_key_id.to_hex());
}
pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
  &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];
impl_err!(PluginPolicyError, |s, f| write!(f, "plugin policy violation for {:?}: {}", s.path, s.reason));
impl Default for BuildRunOptions {
  fn default() -> Self {
    Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
  Auto,
  Rust,
}
impl PluginToolchain {
  pub fn parse(raw: &str) -> Result<Self, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "auto" => Ok(Self::Auto),
      "rust" | "rs" | "cargo" => Ok(Self::Rust),
      o => Err(format!(
        "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; \
       for other languages, configure an explicit `build: [...]` command in cordis.yml)"
      )),
    }
  }
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Rust => "rust",
    }
  }
}
impl_disp! { PluginToolchain => |self, f| f.write_str(self.as_str()); }
pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
  match raw.trim() {
    "plugin" => Ok("plugin"),
    "wasi-http" => Ok("wasi-http"),
    "wasi-cloud" => Ok("wasi-cloud"),
    o => Err(format!("unsupported WIT world \"{o}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
  }
}
pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
  let t = path.trim();
  let perr = |r: String| PluginPolicyError { path: path.into(), reason: r };
  if t.is_empty() {
    Err(perr("plugin path cannot be empty".into()))
  } else if let Some(ext) = find_forbidden_native_extension(t) {
    Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")))
  } else if !is_wasm_path(t) {
    Err(perr("only .wasm plugin modules are supported".into()))
  } else {
    Ok(())
  }
}
impl PluginBuildConfig {
  pub fn validate(&self) -> Result<(), PluginPolicyError> {
    let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
    ensure(!(self.source.trim().is_empty()), || perr("plugin build `source` path cannot be empty"))?;
    validate_wasm_plugin_path(&self.output)?;
    if let Some(ref a) = self.artifact {
      validate_wasm_plugin_path(a)?;
    }
    if let Some(ref w) = self.world {
      validate_wit_world(w).map_err(|r| perr(&r))?;
    }
    ensure(!(self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty())), || perr("plugin build `sign_key` path cannot be empty"))?;
    ensure(!(self.build.first().is_some_and(|p| p.trim().is_empty())), || perr("plugin build command program (argv[0]) cannot be empty"))?;
    Ok(())
  }
}
impl KeygenRole {
  pub const fn to_key_roles(self) -> KeyRoles {
    match self {
      Self::Operational => KeyRoles::OPERATIONAL,
      Self::WasmPlugin => KeyRoles::WASM_PLUGIN,
      Self::Checkpoint => KeyRoles::CHECKPOINT,
      Self::Root => KeyRoles::ROOT,
    }
  }
}
pub(crate) fn resolve_wasm_plugin_name_with_manifest(wasm_path: &Path, explicit_override: Option<&str>, manifest: Option<&WasmPluginManifest>, explicit_id: Option<&str>) -> Option<String> {
  explicit_override
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(String::from)
    .or_else(|| manifest.map(|m| m.name.trim()).filter(|s| !s.is_empty()).map(String::from))
    .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
    .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
}
pub fn resolve_wasm_signing_plugin_name(wasm_path: &Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
  let manifest = if explicit_override.map(str::trim).is_some_and(|s| !s.is_empty()) { None } else { load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m) };
  resolve_wasm_plugin_name_with_manifest(wasm_path, explicit_override, manifest.as_ref(), explicit_id)
}
fn open_secret_key_checked(path: &Path) -> Result<std::fs::File, String> {
  let file = open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|e| format!("open secret key {}: {e}", path.display()))?;
  let meta = file.metadata().map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
  ensure(meta.is_file(), || format!("refusing to load secret key {}: not a regular file", path.display()))?;
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    ensure(!(mode & 0o077 != 0), || format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode))?;
  }
  Ok(file)
}
fn read_secret_key_bytes_safe(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
  use std::io::Read as _;
  let file = open_secret_key_checked(path)?;
  let mut buf = Zeroizing::new(Vec::new());
  file.take((MAX_KEY_FILE_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|e| format!("read secret key {}: {e}", path.display()))?;
  ensure(buf.len() <= MAX_KEY_FILE_BYTES, || format!("secret key {} exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)", path.display()))?;
  Ok(buf)
}
pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
  open_secret_key_checked(path).map(|_| ())
}
pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
  decode_secret_key(&read_secret_key_bytes_safe(p)?, p)
}
pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
  let owned = p.to_path_buf();
  tokio::task::spawn_blocking(move || load_secret_key(&owned)).await.map_err(|e| format!("read secret key task failed: {e}"))?
}
pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
  write_file_atomic_with_mode(p, b, 0o644, lbl, true)
}
pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
  load_trust_store_from_paths_with_fallback(paths, base, None)
}
pub fn load_trust_store_from_paths_with_fallback(paths: &[String], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
  let mut store = cordis_package_wasm::TrustStore::new();
  for raw in paths {
    let res = if Path::new(raw).is_absolute() {
      PathBuf::from(raw)
    } else {
      let primary = primary_base.map_or_else(|| PathBuf::from(raw), |b| cordis_fs::resolve_relative_path(b, raw));
      if primary.exists() {
        primary
      } else if let Some(fb) = fallback_base {
        let secondary = cordis_fs::resolve_relative_path(fb, raw);
        if secondary.exists() { secondary } else { primary }
      } else {
        primary
      }
    };
    store.try_extend_from(cordis_package_wasm::load_trust_store_from_path(&res).map_err(|e| format!("load trust key: {e}"))?).map_err(|e| format!("merge trust store: {e}"))?;
  }
  Ok(store)
}
fn default_trust_store_path(pk_path: &Path) -> PathBuf {
  let raw = pk_path.as_os_str().to_string_lossy();
  let lower = raw.to_ascii_lowercase();
  if lower.ends_with(".trust.postcard") {
    pk_path.to_path_buf()
  } else if lower.ends_with(".pk") {
    PathBuf::from(format!("{}.trust.postcard", &raw[..raw.len() - 3]))
  } else if lower.ends_with(".pub") {
    PathBuf::from(format!("{}.trust.postcard", &raw[..raw.len() - 4]))
  } else {
    PathBuf::from(format!("{raw}.trust.postcard"))
  }
}
pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
  let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
  let ts_p = o.out_trust_store.as_deref().map(PathBuf::from).or_else(|| (o.role != KeygenRole::Operational).then(|| default_trust_store_path(&pk_p)));
  let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
  let key_id = kp.public_key().key_id();
  let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec()) };
  let sk_b = Zeroizing::new(encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?);
  let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
  let ts_b = ts_p
    .as_ref()
    .map(|_| {
      let mut store = TrustStore::new();
      store.insert_with_roles(kp.public_key().clone(), o.role.to_key_roles()).map_err(|e| format!("build trust store: {e}"))?;
      store.to_postcard().map_err(|e| format!("encode trust store: {e}"))
    })
    .transpose()?;
  write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
  let same_pk_and_ts = ts_p.as_deref() == Some(pk_p.as_path());
  if same_pk_and_ts {
    if let Err(err) = write_file_atomic_with_mode(&pk_p, ts_b.as_deref().unwrap_or(&pk_b), 0o644, "trust store", o.force) {
      if !o.force {
        let _ = std::fs::remove_file(&sk_p);
      }
      return Err(err);
    }
  } else {
    if let Err(err) = write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", o.force) {
      if !o.force {
        let _ = std::fs::remove_file(&sk_p);
      }
      return Err(err);
    }
    if let (Some(trust_path), Some(bytes)) = (&ts_p, &ts_b)
      && let Err(err) = write_file_atomic_with_mode(trust_path, bytes, 0o644, "trust store", o.force)
    {
      if !o.force {
        let _ = std::fs::remove_file(&sk_p);
        let _ = std::fs::remove_file(&pk_p);
      }
      return Err(err);
    }
  }
  Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, trust_store_path: ts_p, role: o.role, key_id })
}
fn load_sign_or_verify_manifest(wasm_path: &Path, explicit_manifest: Option<&str>) -> Result<Option<WasmPluginManifest>, String> {
  match explicit_manifest {
    Some(mp) => Ok(Some(load_wasm_manifest_file(Path::new(mp))?)),
    None => load_confined_sidecar_manifest(wasm_path, None).map_err(|e| format!("load sidecar manifest: {e}")).map(|opt| opt.map(|(_, m)| m)),
  }
}
pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
  let (wp, sk_path) = (PathBuf::from(&o.wasm_path), Path::new(&o.secret_key_path));
  validate_secret_key_permissions(sk_path)?;
  let (bytes, sk) = (read_valid_wasm(&wp)?, load_secret_key(sk_path)?);
  let manifest = load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?;
  let pname = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
  let env = sign_wasm_artifact(&sk, &bytes, Some(pname.clone()), manifest.as_ref()).map_err(|e| format!("sign failed: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  write_file_atomic(&sp, &encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
  Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: pname })
}
pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
  let (lp, sk_path) = (PathBuf::from(&o.ledger_path), Path::new(&o.secret_key_path));
  validate_secret_key_permissions(sk_path)?;
  let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
  let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
  let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
  write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
  Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
}
pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  let lp = PathBuf::from(&o.ledger_path);
  let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
  let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
  let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
  if o.sig_path.is_none() && o.trust_keys.is_empty() {
    return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
  }
  ensure(!(o.trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned())?;
  let sp = o.sig_path.as_deref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
  let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
  let store = load_trust_store_from_paths(&o.trust_keys, None)?;
  let now_unix_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock precedes UNIX epoch".to_owned())?.as_secs();
  let policy = cordis_integrity::VerifyPolicy::with_trust_store(&store).at(now_unix_secs);
  ledger.verify_checkpoint(&cp, &policy).map_err(|e| match e {
    cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
    other => format!("verify checkpoint failed: {other}"),
  })?;
  Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
}
#[derive(Debug)]
pub(crate) enum WasmSigVerifyError {
  MissingSignature(String),
  InvalidSignatureEnvelope(String),
  SignatureIo(String),
  VerificationFailed(String),
}
impl WasmSigVerifyError {
  pub(crate) fn message(&self) -> &str {
    match self {
      Self::MissingSignature(m) | Self::InvalidSignatureEnvelope(m) | Self::SignatureIo(m) | Self::VerificationFailed(m) => m,
    }
  }
}
pub(crate) struct VerifiedWasmSig {
  pub(crate) signature_path: PathBuf,
  pub(crate) envelope: cordis_package_wasm::WasmSignedEnvelope,
}
pub(crate) fn verify_wasm_embedded_signature(
  store: &cordis_package_wasm::TrustStore, bytes: &[u8], env: &cordis_package_wasm::WasmSignedEnvelope, expected_name: Option<&str>, manifest: Option<&WasmPluginManifest>,
) -> Result<(), WasmSigVerifyError> {
  verify_wasm_envelope(store, bytes, env, expected_name, manifest).map(|_| ()).map_err(|e| WasmSigVerifyError::VerificationFailed(e.to_string()))
}
pub(crate) fn verify_wasm_bytes_signature(
  store: &cordis_package_wasm::TrustStore, wasm_path: &Path, bytes: &[u8], explicit_sig_path: Option<&Path>, manifest: Option<&WasmPluginManifest>, expected_name: Option<&str>,
) -> Result<VerifiedWasmSig, WasmSigVerifyError> {
  let sp = explicit_sig_path.map_or_else(|| wasm_signature_sidecar_path(wasm_path), Path::to_path_buf);
  let env = match read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES) {
    Ok(sb) => decode_wasm_envelope(&sb).map_err(|e| WasmSigVerifyError::InvalidSignatureEnvelope(e.to_string()))?,
    Err(err) if err.kind() == std::io::ErrorKind::NotFound && explicit_sig_path.is_none() => match manifest.and_then(|m| m.signature.clone()) {
      Some(embedded) => embedded,
      None => return Err(WasmSigVerifyError::MissingSignature(err.to_string())),
    },
    Err(err) => return Err(WasmSigVerifyError::SignatureIo(err.to_string())),
  };
  verify_wasm_envelope(store, bytes, &env, expected_name, manifest).map_err(|e| WasmSigVerifyError::VerificationFailed(e.to_string()))?;
  Ok(VerifiedWasmSig { signature_path: sp, envelope: env })
}
pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
  ensure(!(o.trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify WASM signature".to_owned())?;
  let wp = PathBuf::from(&o.wasm_path);
  let bytes = read_valid_wasm(&wp)?;
  let manifest = load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?;
  let store = load_trust_store_from_paths(&o.trust_keys, None)?;
  let expected_name = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None);
  let verified = verify_wasm_bytes_signature(&store, &wp, &bytes, o.sig_path.as_deref().map(Path::new), manifest.as_ref(), expected_name.as_deref()).map_err(|e| match e {
    WasmSigVerifyError::MissingSignature(m) | WasmSigVerifyError::SignatureIo(m) => format!("read sig: {m}"),
    WasmSigVerifyError::InvalidSignatureEnvelope(m) => format!("invalid sig: {m}"),
    WasmSigVerifyError::VerificationFailed(m) => format!("verify failed: {m}"),
  })?;
  Ok(VerifyWasmOutput {
    wasm_path: wp,
    signature_path: verified.signature_path,
    digest: verified.envelope.body.artifact_digest,
    signer_key_id: verified.envelope.key_id,
    plugin_name: verified.envelope.body.plugin_name,
  })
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

fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
  if b.len() == ML_DSA_65_SECRET_KEY_LEN {
    return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
  }
  let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
  ensure(!(env.version != SECRET_KEY_FILE_VERSION), || format!("unsupported secret key version {} in {}", env.version, p.display()))?;
  MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
}

fn random_temp_sibling(p: &Path) -> std::result::Result<PathBuf, String> {
  let mut r = [0u8; 16];
  getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
  let hex = cordis_integrity::codec::encode_hex_lower(&r);
  let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
  Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
}

fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> std::result::Result<(), String> {
  use std::io::Write;
  let parent = parent_dir_or_dot(p);
  let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
  let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
  let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
  if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
    drop(f);
    let _ = std::fs::remove_file(p);
    return Err(format!("write {lbl}: {e}"));
  }
  Ok(())
}

fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
  use std::io::ErrorKind;
  ensure_parent(p)?;
  match std::fs::symlink_metadata(p) {
    Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
    Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
    Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
    Ok(_) => {}
    Err(e) if e.kind() == ErrorKind::NotFound => {}
    Err(e) => return Err(format!("inspect {lbl}: {e}")),
  }
  let tmp = random_temp_sibling(p)?;
  create_and_write_file(&tmp, b, mode, "temp key")?;
  std::fs::rename(&tmp, p).map_err(|e| {
    let _ = std::fs::remove_file(&tmp);
    format!("replace {lbl}: {e}")
  })
}
