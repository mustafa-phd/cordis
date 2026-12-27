use crate::{
  DEFAULT_WASM_BUILD_TARGET, MAX_KEY_FILE_BYTES, MAX_LEDGER_FILE_BYTES, MAX_MANIFEST_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_WASM_FILE_BYTES, SECRET_KEY_FILE_VERSION, SUPPORTED_WIT_WORLDS,
  cli::{KeygenOptions, KeygenRole, SignLedgerOptions, SignWasmOptions, VerifyLedgerOptions, VerifyWasmOptions},
  decode_postcard, encode_postcard, ensure, read_bounded_bytes,
  wasm_host::{load_confined_sidecar_manifest, load_wasm_manifest_file},
};
use cordis_fs::{SafeOpenOptions, open_file_leaf_nofollow};
use cordis_integrity::{Blake3Hash, IntegrityLedger, KeyRoles, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey, PostcardCodec as _, TrustStore, Zeroizing};
use cordis_package_wasm::{
  WasmHostError, WasmPluginManifest, decode_wasm_envelope, encode_wasm_envelope, find_forbidden_native_extension, is_wasm_path, sign_wasm_artifact, validate_wasm_component_header,
  wasm_signature_sidecar_path,
};
use serde::{Deserialize, Serialize};
use std::{
  path::{Path, PathBuf},
  time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone)]
pub struct KeygenOutput {
  pub secret_key_path: PathBuf,
  pub public_key_path: PathBuf,
  pub trust_store_path: Option<PathBuf>,
  pub role: KeygenRole,
  pub key_id: Blake3Hash,
}
#[derive(Debug, Clone)]
pub struct SignWasmOutput {
  pub wasm_path: PathBuf,
  pub signature_path: PathBuf,
  pub digest: Blake3Hash,
  pub signer_key_id: Blake3Hash,
  pub plugin_name: String,
}
#[derive(Debug, Clone)]
pub struct SignLedgerOutput {
  pub ledger_path: PathBuf,
  pub signature_path: PathBuf,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
  pub signer_key_id: Blake3Hash,
}
#[derive(Debug, Clone)]
pub struct VerifyLedgerOutput {
  pub ledger_path: PathBuf,
  pub signature_path: Option<PathBuf>,
  pub entry_count: u64,
  pub head_hash: Blake3Hash,
  pub signer_key_id: Option<Blake3Hash>,
}
#[derive(Debug, Clone)]
pub struct VerifyWasmOutput {
  pub wasm_path: PathBuf,
  pub signature_path: PathBuf,
  pub digest: Blake3Hash,
  pub signer_key_id: Blake3Hash,
  pub plugin_name: Option<String>,
}
#[derive(Serialize, Deserialize)]
pub struct SecretKeyFileEnvelope {
  pub version: u16,
  pub secret_key_bytes: Zeroizing<Vec<u8>>,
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
}

impl std::fmt::Display for KeygenOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    let ts = self.trust_store_path.as_ref().map_or_else(String::new, |p| format!("\nTrust store: {}", p.display()));
    write!(
      f,
      "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}{ts}\nRole       : {}\nKey ID     : {}",
      self.secret_key_path.display(),
      self.public_key_path.display(),
      self.role,
      self.key_id.to_hex()
    )
  }
}
impl std::fmt::Display for SignWasmOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
      self.wasm_path.display(),
      self.signature_path.display(),
      self.plugin_name,
      self.digest.to_hex(),
      self.signer_key_id.to_hex()
    )
  }
}
impl std::fmt::Display for SignLedgerOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
      self.ledger_path.display(),
      self.signature_path.display(),
      self.entry_count,
      self.head_hash.to_hex(),
      self.signer_key_id.to_hex()
    )
  }
}
impl std::fmt::Display for VerifyLedgerOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match (&self.signature_path, &self.signer_key_id) {
      (Some(sig), Some(kid)) => write!(
        f,
        "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}",
        self.ledger_path.display(),
        sig.display(),
        self.entry_count,
        self.head_hash.to_hex(),
        kid.to_hex()
      ),
      _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
    }
  }
}
impl std::fmt::Display for VerifyWasmOutput {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(
      f,
      "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}",
      self.wasm_path.display(),
      self.signature_path.display(),
      self.plugin_name.as_deref().unwrap_or("<unspecified>"),
      self.digest.to_hex(),
      self.signer_key_id.to_hex()
    )
  }
}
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
      o => Err(format!("unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; for other languages, configure an explicit `build: [...]` command in cordis.yml)")),
    }
  }
  pub const fn as_str(self) -> &'static str {
    [("auto"), ("rust")][self as usize]
  }
}
impl KeygenRole {
  pub const fn to_key_roles(self) -> KeyRoles {
    [KeyRoles::OPERATIONAL, KeyRoles::WASM_PLUGIN, KeyRoles::CHECKPOINT, KeyRoles::ROOT][self as usize]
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
pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
  decode_secret_key(&read_secret_key_bytes_safe(p)?, p)
}
pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
  let owned = p.to_path_buf();
  crate::blocking(move || load_secret_key(&owned), |e| format!("read secret key task failed: {e}")).await
}
pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
  write_file_atomic_with_mode(p, b, 0o644, lbl, true)
}
pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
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
fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
  if b.len() == ML_DSA_65_SECRET_KEY_LEN {
    return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
  }
  let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
  ensure(env.version == SECRET_KEY_FILE_VERSION, || format!("unsupported secret key version {} in {}", env.version, p.display()))?;
  MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
}

impl std::fmt::Display for PluginToolchain {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}
pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
  let (t, perr) = (path.trim(), |r: String| PluginPolicyError { path: path.into(), reason: r });
  ensure(!t.is_empty(), || perr("plugin path cannot be empty".into()))?;
  if let Some(ext) = find_forbidden_native_extension(t) {
    return Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")));
  }
  ensure(is_wasm_path(t), || perr("only .wasm plugin modules are supported".into()))
}
fn read_verified_ledger(path: &Path) -> Result<IntegrityLedger, String> {
  let raw = read_bounded_bytes(path, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
  IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))
}
fn read_secret_key_bytes_safe(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
  use std::io::Read as _;
  let mut buf = Zeroizing::new(Vec::new());
  open_secret_key_checked(path)?.take((MAX_KEY_FILE_BYTES + 1) as u64).read_to_end(&mut buf).map_err(|e| format!("read secret key {}: {e}", path.display()))?;
  ensure(buf.len() <= MAX_KEY_FILE_BYTES, || format!("secret key {} exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)", path.display()))?;
  Ok(buf)
}
fn default_trust_store_path(pk_path: &Path) -> PathBuf {
  let raw = pk_path.as_os_str().to_string_lossy();
  let lower = raw.to_ascii_lowercase();
  if lower.ends_with(".trust.postcard") {
    return pk_path.to_path_buf();
  }
  let trim = if lower.ends_with(".pk") {
    3
  } else if lower.ends_with(".pub") {
    4
  } else {
    0
  };
  PathBuf::from(format!("{}.trust.postcard", &raw[..raw.len() - trim]))
}
pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
  run_sign_ledger_at(Path::new(&o.ledger_path), Path::new(&o.secret_key_path), o.out_path.as_deref().map(Path::new))
}
pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  run_verify_ledger_at(Path::new(&o.ledger_path), o.sig_path.as_deref().map(Path::new), &o.trust_keys)
}
fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
  cordis_fs::write_file_atomic_nofollow(p, b, mode, lbl, force)
}
impl PluginBuildConfig {
  pub fn validate(&self) -> Result<(), PluginPolicyError> {
    let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
    ensure(!self.source.trim().is_empty(), || perr("plugin build `source` path cannot be empty"))?;
    validate_wasm_plugin_path(&self.output)?;
    self.artifact.as_deref().map_or(Ok(()), validate_wasm_plugin_path)?;
    self.world.as_deref().map_or(Ok(()), |w| validate_wit_world(w).map(|_| ()).map_err(|r| perr(&r)))?;
    ensure(!self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty()), || perr("plugin build `sign_key` path cannot be empty"))?;
    ensure(!self.build.first().is_some_and(|p| p.trim().is_empty()), || perr("plugin build command program (argv[0]) cannot be empty"))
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
pub fn load_trust_store_from_paths_with_fallback(paths: &[String], primary_base: Option<&Path>, fallback_base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
  let mut store = cordis_package_wasm::TrustStore::new();
  for raw in paths {
    let res = if Path::new(raw).is_absolute() {
      PathBuf::from(raw)
    } else {
      let primary = primary_base.map_or_else(|| PathBuf::from(raw), |b| cordis_fs::resolve_relative_path(b, raw));
      if primary.exists() { primary } else { fallback_base.map(|fb| cordis_fs::resolve_relative_path(fb, raw)).filter(|s| s.exists()).unwrap_or(primary) }
    };
    store.try_extend_from(cordis_package_wasm::load_trust_store_from_path(&res).map_err(|e| format!("load trust key: {e}"))?).map_err(|e| format!("merge trust store: {e}"))?;
  }
  Ok(store)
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
  let mut written: Vec<PathBuf> = Vec::with_capacity(3);
  let mut write_checked = |p: &'static str, path: &Path, bytes: &[u8], mode: u32| -> Result<(), String> {
    if let Err(err) = write_file_atomic_with_mode(path, bytes, mode, p, o.force) {
      (!o.force).then(|| written.iter().for_each(|w| _ = std::fs::remove_file(w)));
      return Err(err);
    }
    written.push(path.to_path_buf());
    Ok(())
  };
  write_checked("secret key", &sk_p, &sk_b, 0o600)?;
  if ts_p.as_deref() == Some(pk_p.as_path()) {
    write_checked("trust store", &pk_p, ts_b.as_deref().unwrap_or(&pk_b), 0o644)?;
  } else {
    write_checked("public key", &pk_p, &pk_b, 0o644)?;
    if let (Some(trust_path), Some(bytes)) = (&ts_p, &ts_b) {
      write_checked("trust store", trust_path, bytes, 0o644)?;
    }
  }
  Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, trust_store_path: ts_p, role: o.role, key_id })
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
pub fn run_sign_ledger_at(ledger_path: &Path, secret_key_path: &Path, out_path: Option<&Path>) -> Result<SignLedgerOutput, String> {
  validate_secret_key_permissions(secret_key_path)?;
  let ledger = read_verified_ledger(ledger_path)?;
  let cp = ledger.sign_checkpoint(&load_secret_key(secret_key_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
  let sp = out_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
  write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
  Ok(SignLedgerOutput { ledger_path: ledger_path.to_path_buf(), signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
}
pub fn run_verify_ledger_at(ledger_path: &Path, sig_path: Option<&Path>, trust_keys: &[String]) -> Result<VerifyLedgerOutput, String> {
  let ledger = read_verified_ledger(ledger_path)?;
  let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
  if sig_path.is_none() && trust_keys.is_empty() {
    return Ok(VerifyLedgerOutput { ledger_path: ledger_path.to_path_buf(), signature_path: None, entry_count, head_hash, signer_key_id: None });
  }
  ensure(!(trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned())?;
  let sp = sig_path.map_or_else(|| LedgerCheckpoint::sidecar_path_for(ledger_path), Path::to_path_buf);
  let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
  let store = load_trust_store_from_paths(trust_keys, None)?;
  let now_unix_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock precedes UNIX epoch".to_owned())?.as_secs();
  let policy = cordis_integrity::VerifyPolicy::with_trust_store(&store).at(now_unix_secs);
  ledger.verify_checkpoint(&cp, &policy).map_err(|e| match e {
    cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
    other => format!("verify checkpoint failed: {other}"),
  })?;
  Ok(VerifyLedgerOutput { ledger_path: ledger_path.to_path_buf(), signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
}
pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
  ensure(!(o.trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify WASM signature".to_owned())?;
  let wp = PathBuf::from(&o.wasm_path);
  let store = load_trust_store_from_paths(&o.trust_keys, None)?;
  let (bytes, manifest, sp, env) = if o.sig_path.is_none() && o.manifest_path.is_none() {
    let bundle = cordis_package_wasm::read_confined_wasm_bundle(&wp, None, MAX_WASM_FILE_BYTES, MAX_SIGNATURE_FILE_BYTES, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read sig: {e}"))?;
    validate_wasm_component_header(Some(&wp), &bundle.wasm_bytes).map_err(|e| format!("invalid WASM component: {e}"))?;
    let manifest = crate::wasm_host::decode_optional_sidecar(bundle.manifest_path.as_deref(), bundle.manifest_bytes.as_deref()).map_err(|e| format!("verify failed: {e}"))?.map(|(_, m)| m);
    let sp = bundle.sig_path.unwrap_or_else(|| wasm_signature_sidecar_path(&wp));
    let env = match bundle.sig_bytes {
      Some(sb) => decode_wasm_envelope(&sb).map_err(|e| format!("invalid sig: {e}"))?,
      None => manifest.as_ref().and_then(|m| m.signature.clone()).ok_or_else(|| format!("read sig: {}", WasmHostError::MissingSignature { path: sp.clone() }))?,
    };
    (bundle.wasm_bytes, manifest, sp, env)
  } else {
    let bytes = read_valid_wasm(&wp)?;
    let manifest = load_sign_or_verify_manifest(&wp, o.manifest_path.as_deref())?;
    let sp = o.sig_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
    let env = match read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES) {
      Ok(sb) => decode_wasm_envelope(&sb).map_err(|e| format!("invalid sig: {e}"))?,
      Err(err) if err.kind() == std::io::ErrorKind::NotFound && o.sig_path.is_none() => manifest.as_ref().and_then(|m| m.signature.clone()).ok_or_else(|| format!("read sig: {err}"))?,
      Err(err) => return Err(format!("read sig: {err}")),
    };
    (bytes, manifest, sp, env)
  };
  let expected_name = resolve_wasm_plugin_name_with_manifest(&wp, o.plugin_name.as_deref(), manifest.as_ref(), None);
  let mode = if o.manifest_path.is_some() { crate::wasm_host::ManifestCheckMode::Explicit } else { crate::wasm_host::ManifestCheckMode::Strict };
  crate::wasm_host::verify_wasm_bundle_envelope(&store, &wp, &bytes, &env, manifest.as_ref(), expected_name.as_deref(), mode).map_err(|e| format!("verify failed: {e}"))?;
  Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: env.body.plugin_name })
}
