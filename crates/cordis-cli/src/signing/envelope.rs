use super::{KeyCommandOutput, KeyInspectOutput, KeyPasswdOutput, KeyPublicKeyOutput, KeygenOutput};
use crate::cli::{KeyAction, KeyInspectOptions, KeyPasswdOptions, KeyPublicKeyOptions, KeygenOptions, KeygenRole};
use crate::{DEFAULT_KEY_PASSWORD_ENV, MAX_KEY_FILE_BYTES, NEW_KEY_PASSWORD_ENV, SECRET_KEY_FILE_VERSION, SECRET_KEY_FILE_VERSION_V2, decode_postcard, encode_postcard, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use cordis_fs::{SafeOpenOptions, open_file_leaf_nofollow};
use cordis_integrity::{ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65SecretKey, PostcardCodec as _, TrustStore, Zeroizing};
use serde::{Deserialize, Serialize};
use std::io::{BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

const SECRET_KEY_V2_AAD_DOMAIN: &[u8] = b"cordis:cli:secret-key:v2";
const ARGON2_DEFAULT_MEM_KIB: u32 = 19_456;
const ARGON2_DEFAULT_TIME_COST: u32 = 2;
const ARGON2_DEFAULT_PARALLELISM: u32 = 1;
const ARGON2_MIN_MEM_KIB: u32 = 8;
const ARGON2_MAX_MEM_KIB: u32 = 262_144;
const ARGON2_MAX_TIME_COST: u32 = 16;
const ARGON2_MAX_PARALLELISM: u32 = 16;
const MAX_PASSPHRASE_BYTES: usize = 4096;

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

pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
  open_secret_key_checked(path).map(|_| ())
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

fn secret_key_source_label(source: &SecretKeySource) -> String {
  match source {
    SecretKeySource::File(p) => p.display().to_string(),
    SecretKeySource::Env(var) => format!("env:{var}"),
    SecretKeySource::Stdin => "stdin".to_owned(),
  }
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

fn default_trust_store_path(pk_path: &Path) -> PathBuf {
  let (raw, lower) = (pk_path.as_os_str().to_string_lossy(), pk_path.as_os_str().to_string_lossy().to_ascii_lowercase());
  let false = lower.ends_with(".trust.postcard") else { return pk_path.to_path_buf() };
  let trim = if lower.ends_with(".pk") { 3 } else { usize::from(lower.ends_with(".pub")) * 4 };
  PathBuf::from(format!("{}.trust.postcard", &raw[..raw.len() - trim]))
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
