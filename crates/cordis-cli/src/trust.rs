use crate::cli::{TrustAction, TrustAddOptions, TrustApplyOptions, TrustInitOptions, TrustInspectOptions, TrustRevokeOptions, TrustRotateOptions};
use crate::signing::{SecretKeySource, load_secret_key_with_password_stdin, resolve_secret_key_source};
use crate::{DEFAULT_KEY_PASSWORD_ENV, ensure, read_bounded_bytes};
use cordis_integrity::{Blake3Hash, KeyRoles, ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, PostcardCodec as _, TrustStore, TrustStoreUpdate, Zeroizing};
use cordis_package_wasm::parse_blake3_hex;
use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_UPDATE_TTL_SECS: u64 = 30 * 24 * 60 * 60;
const NEW_KEY_PASSWORD_ENV: &str = "CORDIS_NEW_KEY_PASSWORD";

fn ser_blake3_hex<S: serde::Serializer>(hash: &Blake3Hash, s: S) -> Result<S::Ok, S::Error> {
  s.serialize_str(&hash.to_hex())
}
fn ser_opt_blake3_hex<S: serde::Serializer>(hash: &Option<Blake3Hash>, s: S) -> Result<S::Ok, S::Error> {
  match hash {
    Some(h) => s.serialize_str(&h.to_hex()),
    None => s.serialize_none(),
  }
}
fn ser_blake3_hex_vec<S: serde::Serializer>(hashes: &[Blake3Hash], s: S) -> Result<S::Ok, S::Error> {
  use serde::ser::SerializeSeq;
  let mut seq = s.serialize_seq(Some(hashes.len()))?;
  for h in hashes {
    seq.serialize_element(&h.to_hex())?;
  }
  seq.end()
}

fn now_unix_secs() -> Result<u64, String> {
  SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock precedes UNIX epoch".to_owned()).map(|d| d.as_secs())
}

fn role_names(roles: KeyRoles) -> Vec<String> {
  let mut out = Vec::with_capacity(4);
  for (flag, name) in [(KeyRoles::ROOT, "ROOT"), (KeyRoles::CHECKPOINT, "CHECKPOINT"), (KeyRoles::WASM_PLUGIN, "WASM_PLUGIN"), (KeyRoles::WITNESS, "WITNESS")] {
    if roles.contains(flag) {
      out.push(name.to_owned());
    }
  }
  out
}

pub fn parse_key_roles(raw: &str) -> Result<KeyRoles, String> {
  let trimmed = raw.trim();
  ensure(!trimmed.is_empty(), || "key role cannot be empty".to_owned())?;
  let mut roles = KeyRoles::NONE;
  for part in trimmed.split([',', '|']) {
    let tok = part.trim();
    ensure(!tok.is_empty(), || format!("empty role token in `{raw}`"))?;
    let flag = match tok.to_ascii_lowercase().as_str() {
      "root" => KeyRoles::ROOT,
      "checkpoint" => KeyRoles::CHECKPOINT,
      "wasm-plugin" | "wasm_plugin" => KeyRoles::WASM_PLUGIN,
      "witness" => KeyRoles::WITNESS,
      "operational" => KeyRoles::OPERATIONAL,
      "all" => KeyRoles::ALL,
      other => return Err(format!("unsupported trust key role `{other}` (expected one of: root, checkpoint, wasm-plugin, witness, operational, all)")),
    };
    roles |= flag;
  }
  ensure(!roles.is_empty(), || format!("invalid empty key role `{raw}`"))?;
  Ok(roles)
}

fn load_public_key_file(path: &Path) -> Result<MlDsa65PublicKey, String> {
  let bytes = read_bounded_bytes(path, TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES).map_err(|e| format!("read public key {}: {e}", path.display()))?;
  if bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN
    && let Ok(pk) = MlDsa65PublicKey::try_from_slice(&bytes)
  {
    return Ok(pk);
  }
  if let Ok(pk) = MlDsa65PublicKey::from_postcard(&bytes) {
    return Ok(pk);
  }
  let store = TrustStore::from_postcard(&bytes).map_err(|e| format!("invalid public key {}: {e}", path.display()))?;
  let mut iter = store.keys();
  let Some((_, pk)) = iter.next() else {
    return Err(format!("trust store {} contains no active public keys", path.display()));
  };
  ensure(iter.next().is_none(), || format!("expected single public key in {}, found multiple keys", path.display()))?;
  Ok(pk.clone())
}

fn load_store_file(path: &Path) -> Result<TrustStore, String> {
  let bytes = read_bounded_bytes(path, TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES).map_err(|e| format!("read trust store {}: {e}", path.display()))?;
  TrustStore::from_postcard(&bytes).map_err(|e| format!("invalid trust store {}: {e}", path.display()))
}

fn write_trust_store_atomic(path: &Path, store: &TrustStore, overwrite: bool) -> Result<(), String> {
  let bytes = store.to_postcard().map_err(|e| format!("encode trust store: {e}"))?;
  cordis_fs::write_file_atomic_nofollow(path, &bytes, 0o644, "trust store", overwrite)
}

fn write_signed_update_atomic(path: &Path, update: &cordis_integrity::SignedTrustStoreUpdate) -> Result<(), String> {
  let bytes = update.to_postcard().map_err(|e| format!("encode trust store update: {e}"))?;
  cordis_fs::write_file_atomic_nofollow(path, &bytes, 0o644, "trust store update", true)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustKeyEntry {
  #[serde(serialize_with = "ser_blake3_hex")]
  pub key_id: Blake3Hash,
  pub roles: Vec<String>,
  pub not_before: Option<u64>,
  pub expires_at: Option<u64>,
  pub signer_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustInspectOutput {
  pub store_path: PathBuf,
  pub version: u64,
  pub active_keys: Vec<TrustKeyEntry>,
  #[serde(serialize_with = "ser_blake3_hex_vec")]
  pub revoked_key_ids: Vec<Blake3Hash>,
}

impl fmt::Display for TrustInspectOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Trust Store: {}\nVersion    : {}\nActive keys: {}", self.store_path.display(), self.version, self.active_keys.len())?;
    for k in &self.active_keys {
      write!(f, "\n  - {}  roles={}", k.key_id.to_hex(), k.roles.join("|"))?;
      if let Some(nb) = k.not_before {
        write!(f, "  not_before={nb}")?;
      }
      if let Some(exp) = k.expires_at {
        write!(f, "  expires_at={exp}")?;
      }
      if let Some(name) = &k.signer_name {
        write!(f, "  signer={name}")?;
      }
    }
    write!(f, "\nRevoked    : {}", self.revoked_key_ids.len())?;
    for id in &self.revoked_key_ids {
      write!(f, "\n  - {}", id.to_hex())?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustInitOutput {
  pub store_path: PathBuf,
  pub version: u64,
  pub active_keys: usize,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub added_key_id: Option<Blake3Hash>,
}

impl fmt::Display for TrustInitOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Initialized trust store\nStore      : {}\nVersion    : {}\nActive keys: {}", self.store_path.display(), self.version, self.active_keys)?;
    if let Some(id) = self.added_key_id {
      write!(f, "\nKey ID     : {}", id.to_hex())?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustUpdateOutput {
  pub action: String,
  pub store_path: PathBuf,
  pub out_path: Option<PathBuf>,
  pub applied: bool,
  pub version: u64,
  pub expires_at: Option<u64>,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub target_key_id: Option<Blake3Hash>,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub signer_key_id: Option<Blake3Hash>,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub counter_signer_key_id: Option<Blake3Hash>,
}

impl fmt::Display for TrustUpdateOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Trust store {} ({})", self.action, if self.applied { "applied" } else { "update written" })?;
    write!(f, "\nStore      : {}", self.store_path.display())?;
    if let Some(out) = &self.out_path {
      write!(f, "\nUpdate     : {}", out.display())?;
    }
    write!(f, "\nVersion    : {}", self.version)?;
    if let Some(exp) = self.expires_at {
      write!(f, "\nExpires at : {exp}")?;
    }
    if let Some(id) = self.target_key_id {
      write!(f, "\nTarget key : {}", id.to_hex())?;
    }
    if let Some(id) = self.signer_key_id {
      write!(f, "\nSigner ID  : {}", id.to_hex())?;
    }
    if let Some(id) = self.counter_signer_key_id {
      write!(f, "\nCounter ID : {}", id.to_hex())?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustApplyOutput {
  pub store_path: PathBuf,
  pub update_path: PathBuf,
  pub previous_version: u64,
  pub version: u64,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub signer_key_id: Blake3Hash,
  #[serde(serialize_with = "ser_opt_blake3_hex")]
  pub counter_signer_key_id: Option<Blake3Hash>,
  pub active_keys: usize,
  pub revoked_keys: usize,
}

impl fmt::Display for TrustApplyOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Applied signed trust store update\nStore      : {}\nUpdate     : {}\nVersion    : {} -> {}\nSigner ID  : {}",
      self.store_path.display(),
      self.update_path.display(),
      self.previous_version,
      self.version,
      self.signer_key_id.to_hex()
    )?;
    if let Some(cid) = self.counter_signer_key_id {
      write!(f, "\nCounter ID : {}", cid.to_hex())?;
    }
    write!(f, "\nActive keys: {}\nRevoked    : {}", self.active_keys, self.revoked_keys)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TrustCommandOutput {
  Inspect(TrustInspectOutput),
  Init(TrustInitOutput),
  Update(TrustUpdateOutput),
  Apply(TrustApplyOutput),
}

impl fmt::Display for TrustCommandOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Inspect(v) => fmt::Display::fmt(v, f),
      Self::Init(v) => fmt::Display::fmt(v, f),
      Self::Update(v) => fmt::Display::fmt(v, f),
      Self::Apply(v) => fmt::Display::fmt(v, f),
    }
  }
}

pub fn run_trust_inspect(o: &TrustInspectOptions) -> Result<TrustInspectOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let store = load_store_file(&store_path)?;
  let active_keys = store
    .entries()
    .map(|(id, _, (not_before, expires_at))| TrustKeyEntry {
      key_id: *id,
      roles: role_names(store.roles(id).unwrap_or(KeyRoles::NONE)),
      not_before,
      expires_at,
      signer_name: store.signer_name(id).map(str::to_owned),
    })
    .collect();
  let revoked_key_ids = store.revoked().copied().collect();
  Ok(TrustInspectOutput { store_path, version: store.version(), active_keys, revoked_key_ids })
}

pub fn run_trust_init(o: &TrustInitOptions) -> Result<TrustInitOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = TrustStore::new();
  let added_key_id = if let Some(pk_path) = o.public_key_path.as_deref() {
    let pk = load_public_key_file(Path::new(pk_path))?;
    let roles = o.role.as_deref().map_or(Ok(KeyRoles::ROOT), parse_key_roles)?;
    let id = match o.signer_name.as_deref() {
      Some(name) => store.insert_with_window_roles_and_signer_name(pk, o.not_before, o.key_expires_at, roles, name),
      None => store.insert_with_window_and_roles(pk, o.not_before, o.key_expires_at, roles),
    }
    .map_err(|e| format!("insert key into trust store: {e}"))?;
    Some(id)
  } else {
    None
  };
  write_trust_store_atomic(&store_path, &store, o.force)?;
  Ok(TrustInitOutput { store_path, version: store.version(), active_keys: store.len(), added_key_id })
}

fn resolve_expires_at(explicit: Option<u64>, now: u64) -> Result<u64, String> {
  match explicit {
    Some(ts) => Ok(ts),
    None => now.checked_add(DEFAULT_UPDATE_TTL_SECS).ok_or_else(|| "trust store update expiry timestamp overflow".to_owned()),
  }
}

fn next_store_version(store: &TrustStore) -> Result<u64, String> {
  store.version().checked_add(1).ok_or_else(|| format!("trust store version {} overflow", store.version()))
}

pub fn run_trust_add(o: &TrustAddOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let pk = load_public_key_file(Path::new(&o.public_key_path))?;
  let roles = o.role.as_deref().map_or(Ok(KeyRoles::OPERATIONAL), parse_key_roles)?;
  let mut next_store = store.clone();
  let key_id = match o.signer_name.as_deref() {
    Some(name) => next_store.insert_with_window_roles_and_signer_name(pk, o.not_before, o.key_expires_at, roles, name),
    None => next_store.insert_with_window_and_roles(pk, o.not_before, o.key_expires_at, roles),
  }
  .map_err(|e| format!("insert key into trust store: {e}"))?;

  let has_signer = o.root_key_path.is_some() || o.key_env.is_some();
  if !has_signer {
    ensure(o.out_path.is_none(), || "writing a signed update with `--out` requires `--root-key <sk>` or `--key-env [VAR]`".to_owned())?;
    ensure(store.version() == 0, || format!("trust store at version {} requires `--root-key <sk>` or `--key-env [VAR]` for signed updates", store.version()))?;
    write_trust_store_atomic(&store_path, &next_store, true)?;
    return Ok(TrustUpdateOutput {
      action: "add".into(),
      store_path,
      out_path: None,
      applied: true,
      version: next_store.version(),
      expires_at: None,
      target_key_id: Some(key_id),
      signer_key_id: None,
      counter_signer_key_id: None,
    });
  }

  let src = resolve_secret_key_source(o.root_key_path.as_deref(), o.key_env.as_deref())?;
  let root_sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  let now = now_unix_secs()?;
  let next_version = next_store_version(&store)?;
  let expires_at = resolve_expires_at(o.expires_at, now)?;
  let update = TrustStoreUpdate::sign(&root_sk, next_version, expires_at, next_store).map_err(|e| format!("sign trust store update: {e}"))?;
  let signer_key_id = Some(update.key_id);
  store.apply_signed_update_at(&update, now).map_err(|e| format!("apply trust store update: {e}"))?;
  if let Some(out) = o.out_path.as_deref() {
    let out_path = PathBuf::from(out);
    write_signed_update_atomic(&out_path, &update)?;
    Ok(TrustUpdateOutput {
      action: "add".into(),
      store_path,
      out_path: Some(out_path),
      applied: false,
      version: next_version,
      expires_at: Some(expires_at),
      target_key_id: Some(key_id),
      signer_key_id,
      counter_signer_key_id: None,
    })
  } else {
    write_trust_store_atomic(&store_path, &store, true)?;
    Ok(TrustUpdateOutput {
      action: "add".into(),
      store_path,
      out_path: None,
      applied: true,
      version: store.version(),
      expires_at: Some(expires_at),
      target_key_id: Some(key_id),
      signer_key_id,
      counter_signer_key_id: None,
    })
  }
}

pub fn run_trust_revoke(o: &TrustRevokeOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let target_id = parse_blake3_hex(&o.key_id).map_err(|e| format!("invalid `--key-id`: {e}"))?;
  let src = resolve_secret_key_source(o.root_key_path.as_deref(), o.key_env.as_deref())?;
  let root_sk = load_secret_key_with_password_stdin(&src, o.password_stdin)?;
  let mut next_store = store.clone();
  next_store.revoke(target_id);
  let now = now_unix_secs()?;
  let next_version = next_store_version(&store)?;
  let expires_at = resolve_expires_at(o.expires_at, now)?;
  let update = TrustStoreUpdate::sign(&root_sk, next_version, expires_at, next_store).map_err(|e| format!("sign trust store revocation: {e}"))?;
  let signer_key_id = Some(update.key_id);
  store.apply_signed_update_at(&update, now).map_err(|e| format!("apply trust store revocation: {e}"))?;
  if let Some(out) = o.out_path.as_deref() {
    let out_path = PathBuf::from(out);
    write_signed_update_atomic(&out_path, &update)?;
    Ok(TrustUpdateOutput {
      action: "revoke".into(),
      store_path,
      out_path: Some(out_path),
      applied: false,
      version: next_version,
      expires_at: Some(expires_at),
      target_key_id: Some(target_id),
      signer_key_id,
      counter_signer_key_id: None,
    })
  } else {
    write_trust_store_atomic(&store_path, &store, true)?;
    Ok(TrustUpdateOutput {
      action: "revoke".into(),
      store_path,
      out_path: None,
      applied: true,
      version: store.version(),
      expires_at: Some(expires_at),
      target_key_id: Some(target_id),
      signer_key_id,
      counter_signer_key_id: None,
    })
  }
}

pub fn run_trust_rotate(o: &TrustRotateOptions) -> Result<TrustUpdateOutput, String> {
  ensure(!(o.keep_old && o.revoke_old), || "cannot use `--keep-old` and `--revoke-old` together".to_owned())?;
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let old_src = resolve_secret_key_source(o.root_key_path.as_deref(), o.key_env.as_deref())?;
  let new_src = resolve_secret_key_source(o.new_root_key_path.as_deref(), o.new_root_key_env.as_deref())?;
  ensure(!(matches!(old_src, SecretKeySource::Stdin) && matches!(new_src, SecretKeySource::Stdin)), || "cannot read both `--root-key` and `--new-root-key` from stdin".to_owned())?;
  ensure(!(o.password_stdin && (matches!(old_src, SecretKeySource::Stdin) || matches!(new_src, SecretKeySource::Stdin))), || {
    "cannot read both secret key (`--root-key -` / `--new-root-key -`) and passphrase (`--password-stdin`) from stdin".to_owned()
  })?;
  let passphrase: Option<Zeroizing<Vec<u8>>> =
    if o.password_stdin { Some(crate::signing::read_passphrase_stdin()?) } else { std::env::var(DEFAULT_KEY_PASSWORD_ENV).ok().filter(|s| !s.is_empty()).map(|s| Zeroizing::new(s.into_bytes())) };
  let new_passphrase: Option<Zeroizing<Vec<u8>>> = std::env::var(NEW_KEY_PASSWORD_ENV).ok().filter(|s| !s.is_empty()).map(|s| Zeroizing::new(s.into_bytes())).or_else(|| passphrase.clone());
  let old_sk = crate::signing::load_secret_key_from_source(&old_src, passphrase.as_deref().map(Vec::as_slice))?;
  let new_sk = crate::signing::load_secret_key_from_source(&new_src, new_passphrase.as_deref().map(Vec::as_slice))?;
  let old_id = old_sk.key_id();
  let new_id = new_sk.key_id();
  ensure(old_id != new_id, || "new root key must be different from the current root key".to_owned())?;

  let mut next_store = store.clone();
  match o.signer_name.as_deref() {
    Some(name) => next_store.insert_with_window_roles_and_signer_name(new_sk.public_key(), o.not_before, o.key_expires_at, KeyRoles::ROOT, name),
    None => next_store.insert_with_window_and_roles(new_sk.public_key(), o.not_before, o.key_expires_at, KeyRoles::ROOT),
  }
  .map_err(|e| format!("insert new root key: {e}"))?;
  if o.revoke_old {
    next_store.revoke(old_id);
  } else if !o.keep_old {
    next_store.remove(&old_id);
  }

  let now = now_unix_secs()?;
  let next_version = next_store_version(&store)?;
  let expires_at = resolve_expires_at(o.expires_at, now)?;
  let update = TrustStoreUpdate::sign_rotation(&old_sk, &new_sk, next_version, expires_at, next_store).map_err(|e| format!("sign root rotation update: {e}"))?;
  let signer_key_id = Some(update.key_id);
  let counter_signer_key_id = update.body.counter_signature.as_ref().map(|c| c.key_id);
  store.apply_signed_update_at(&update, now).map_err(|e| format!("apply root rotation update: {e}"))?;
  if let Some(out) = o.out_path.as_deref() {
    let out_path = PathBuf::from(out);
    write_signed_update_atomic(&out_path, &update)?;
    Ok(TrustUpdateOutput {
      action: "rotate".into(),
      store_path,
      out_path: Some(out_path),
      applied: false,
      version: next_version,
      expires_at: Some(expires_at),
      target_key_id: Some(new_id),
      signer_key_id,
      counter_signer_key_id,
    })
  } else {
    write_trust_store_atomic(&store_path, &store, true)?;
    Ok(TrustUpdateOutput {
      action: "rotate".into(),
      store_path,
      out_path: None,
      applied: true,
      version: store.version(),
      expires_at: Some(expires_at),
      target_key_id: Some(new_id),
      signer_key_id,
      counter_signer_key_id,
    })
  }
}

pub fn run_trust_apply(o: &TrustApplyOptions) -> Result<TrustApplyOutput, String> {
  let (store_path, update_path) = (PathBuf::from(&o.store_path), PathBuf::from(&o.update_path));
  let mut store = load_store_file(&store_path)?;
  let previous_version = store.version();
  let update_bytes = read_bounded_bytes(&update_path, TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES).map_err(|e| format!("read trust store update {}: {e}", update_path.display()))?;
  let update = TrustStoreUpdate::from_postcard(&update_bytes).map_err(|e| format!("invalid trust store update {}: {e}", update_path.display()))?;
  let counter_signer_key_id = update.body.counter_signature.as_ref().map(|c| c.key_id);
  let now = match o.now {
    Some(ts) => ts,
    None => now_unix_secs()?,
  };
  let signer_key_id = store.apply_signed_update_at(&update, now).map_err(|e| format!("apply trust store update: {e}"))?;
  write_trust_store_atomic(&store_path, &store, true)?;
  Ok(TrustApplyOutput { store_path, update_path, previous_version, version: store.version(), signer_key_id, counter_signer_key_id, active_keys: store.len(), revoked_keys: store.revoked_len() })
}

pub fn run_trust(action: &TrustAction) -> Result<TrustCommandOutput, String> {
  match action {
    TrustAction::Inspect(o) => run_trust_inspect(o).map(TrustCommandOutput::Inspect),
    TrustAction::Init(o) => run_trust_init(o).map(TrustCommandOutput::Init),
    TrustAction::Add(o) => run_trust_add(o).map(TrustCommandOutput::Update),
    TrustAction::Revoke(o) => run_trust_revoke(o).map(TrustCommandOutput::Update),
    TrustAction::Rotate(o) => run_trust_rotate(o).map(TrustCommandOutput::Update),
    TrustAction::Apply(o) => run_trust_apply(o).map(TrustCommandOutput::Apply),
  }
}
