use crate::cli::{
  TrustAction, TrustAddOptions, TrustApplyOptions, TrustDelegateAddOptions, TrustDelegateClearOptions, TrustDelegateRemoveOptions, TrustInitOptions, TrustInspectOptions, TrustInspectTufOptions,
  TrustRevokeOptions, TrustRotateOptions, TrustSignSnapshotOptions, TrustSignTargetsOptions, TrustSignTimestampOptions, TrustVerifyTufOptions,
};
use crate::signing::{SecretKeySource, load_secret_key_with_password_stdin, resolve_secret_key_source};
use crate::{DEFAULT_KEY_PASSWORD_ENV, MAX_WASM_FILE_BYTES, NEW_KEY_PASSWORD_ENV, ensure, read_bounded_bytes};
use cordis_integrity::{
  Blake3Hash, KeyRoles, ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, PathDelegation, PostcardCodec as _, SnapshotEntry, SnapshotMeta, TargetEntry, TargetsMeta, TimestampMeta, TrustStore,
  TrustStoreUpdate, TufMetadataState, Zeroizing, blake3_hash, ser_blake3_hex, ser_blake3_hex_slice, ser_opt_blake3_hex,
};
use cordis_package_wasm::{MAX_TUF_METADATA_BYTES, parse_blake3_hex, update_tuf_state_locked};
use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};

const DEFAULT_UPDATE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

pub(crate) fn now_unix_secs(at_method: &'static str) -> Result<u64, String> {
  cordis_integrity::current_unix_secs(at_method).map_err(|e| e.to_string())
}

fn role_names(roles: KeyRoles) -> Vec<String> {
  let mut out = Vec::with_capacity(7);
  for (flag, name) in [
    (KeyRoles::ROOT, "ROOT"),
    (KeyRoles::CHECKPOINT, "CHECKPOINT"),
    (KeyRoles::WASM_PLUGIN, "WASM_PLUGIN"),
    (KeyRoles::WITNESS, "WITNESS"),
    (KeyRoles::TIMESTAMP, "TIMESTAMP"),
    (KeyRoles::SNAPSHOT, "SNAPSHOT"),
    (KeyRoles::TARGETS, "TARGETS"),
  ] {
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
      "timestamp" => KeyRoles::TIMESTAMP,
      "snapshot" => KeyRoles::SNAPSHOT,
      "targets" => KeyRoles::TARGETS,
      "operational" => KeyRoles::OPERATIONAL,
      "all" => KeyRoles::ALL,
      other => return Err(format!("unsupported trust key role `{other}` (expected one of: root, checkpoint, wasm-plugin, witness, timestamp, snapshot, targets, operational, all)")),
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
pub struct TrustDelegationEntry {
  pub name: String,
  pub roles: Vec<String>,
  #[serde(serialize_with = "ser_blake3_hex_slice")]
  pub key_ids: Vec<Blake3Hash>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub path_patterns: Vec<String>,
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub path_hash_prefixes: Vec<String>,
  pub terminating: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustInspectOutput {
  pub store_path: PathBuf,
  pub version: u64,
  pub active_keys: Vec<TrustKeyEntry>,
  #[serde(serialize_with = "ser_blake3_hex_slice")]
  pub revoked_key_ids: Vec<Blake3Hash>,
  pub delegations: Vec<TrustDelegationEntry>,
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
    write!(f, "\nDelegations: {}", self.delegations.len())?;
    for d in &self.delegations {
      let keys: Vec<String> = d.key_ids.iter().map(Blake3Hash::to_hex).collect();
      write!(f, "\n  - {}  roles={}  keys=[{}]", d.name, d.roles.join("|"), keys.join(", "))?;
      if !d.path_patterns.is_empty() {
        write!(f, "  paths=[{}]", d.path_patterns.join(", "))?;
      }
      if !d.path_hash_prefixes.is_empty() {
        write!(f, "  hash_prefixes=[{}]", d.path_hash_prefixes.join(", "))?;
      }
      if d.terminating {
        write!(f, "  terminating=true")?;
      }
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
pub struct TrustSignTufOutput {
  pub role: String,
  pub out_path: PathBuf,
  pub version: u64,
  pub expires_at: u64,
  pub entries: usize,
  #[serde(serialize_with = "ser_blake3_hex_slice")]
  pub signer_key_ids: Vec<Blake3Hash>,
  #[serde(serialize_with = "ser_blake3_hex")]
  pub metadata_blake3: Blake3Hash,
}

impl fmt::Display for TrustSignTufOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let signers: Vec<String> = self.signer_key_ids.iter().map(Blake3Hash::to_hex).collect();
    write!(
      f,
      "Signed TUF {} metadata\nOutput     : {}\nVersion    : {}\nExpires at : {}\nEntries    : {}\nSigners    : {}\nBLAKE3     : {}",
      self.role,
      self.out_path.display(),
      self.version,
      self.expires_at,
      self.entries,
      signers.join(", "),
      self.metadata_blake3.to_hex()
    )
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustVerifyTufOutput {
  pub store_path: PathBuf,
  pub timestamp_version: u64,
  pub snapshot_version: u64,
  pub targets_version: Option<u64>,
  pub targets_verified: usize,
  pub state_path: Option<PathBuf>,
  pub verified: bool,
}

impl fmt::Display for TrustVerifyTufOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Verified TUF metadata\nStore      : {}\nTimestamp  : v{}\nSnapshot   : v{}", self.store_path.display(), self.timestamp_version, self.snapshot_version)?;
    if let Some(tv) = self.targets_version {
      write!(f, "\nTargets    : v{} ({} artifact(s) verified)", tv, self.targets_verified)?;
    }
    if let Some(ref sp) = self.state_path {
      write!(f, "\nState      : {}", sp.display())?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustInspectTufOutput {
  pub path: PathBuf,
  pub kind: String,
  pub version: Option<u64>,
  pub expires_at: Option<u64>,
  pub role: Option<String>,
  #[serde(serialize_with = "ser_blake3_hex_slice")]
  pub signer_key_ids: Vec<Blake3Hash>,
  pub entries: Vec<String>,
}

impl fmt::Display for TrustInspectTufOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "TUF File   : {}\nKind       : {}", self.path.display(), self.kind)?;
    if let Some(ref role) = self.role {
      write!(f, "\nRole       : {role}")?;
    }
    if let Some(v) = self.version {
      write!(f, "\nVersion    : {v}")?;
    }
    if let Some(exp) = self.expires_at {
      write!(f, "\nExpires at : {exp}")?;
    }
    if !self.signer_key_ids.is_empty() {
      let signers: Vec<String> = self.signer_key_ids.iter().map(Blake3Hash::to_hex).collect();
      write!(f, "\nSigners    : {}", signers.join(", "))?;
    }
    write!(f, "\nEntries    : {}", self.entries.len())?;
    for entry in &self.entries {
      write!(f, "\n  - {entry}")?;
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum TrustCommandOutput {
  Inspect(TrustInspectOutput),
  Init(TrustInitOutput),
  Update(TrustUpdateOutput),
  Apply(TrustApplyOutput),
  SignTuf(TrustSignTufOutput),
  VerifyTuf(TrustVerifyTufOutput),
  InspectTuf(TrustInspectTufOutput),
}

impl fmt::Display for TrustCommandOutput {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Inspect(v) => fmt::Display::fmt(v, f),
      Self::Init(v) => fmt::Display::fmt(v, f),
      Self::Update(v) => fmt::Display::fmt(v, f),
      Self::Apply(v) => fmt::Display::fmt(v, f),
      Self::SignTuf(v) => fmt::Display::fmt(v, f),
      Self::VerifyTuf(v) => fmt::Display::fmt(v, f),
      Self::InspectTuf(v) => fmt::Display::fmt(v, f),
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
  let delegations = store
    .delegations()
    .iter()
    .map(|d| TrustDelegationEntry {
      name: d.name.clone(),
      roles: role_names(d.roles),
      key_ids: d.key_ids.clone(),
      path_patterns: d.path_patterns.clone(),
      path_hash_prefixes: d.path_hash_prefixes.clone(),
      terminating: d.terminating,
    })
    .collect();
  Ok(TrustInspectOutput { store_path, version: store.version(), active_keys, revoked_key_ids, delegations })
}

fn insert_key_with_optional_signer(
  store: &mut TrustStore, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles, signer_name: Option<&str>, err_ctx: &str,
) -> Result<Blake3Hash, String> {
  match signer_name {
    Some(name) => store.insert_with_window_roles_and_signer_name(pk, not_before, expires_at, roles, name),
    None => store.insert_with_window_and_roles(pk, not_before, expires_at, roles),
  }
  .map_err(|e| format!("{err_ctx}: {e}"))
}

pub fn run_trust_init(o: &TrustInitOptions) -> Result<TrustInitOutput, String> {
  if o.public_key_path.is_none() && (o.role.is_some() || o.not_before.is_some() || o.key_expires_at.is_some() || o.signer_name.is_some()) {
    return Err("`trust init` requires `--public-key <path>` when specifying key metadata (`--role`, `--not-before`, `--key-expires-at`, or `--signer-name`)".to_owned());
  }
  let store_path = PathBuf::from(&o.store_path);
  let mut store = TrustStore::new();
  let added_key_id = if let Some(pk_path) = o.public_key_path.as_deref() {
    let pk = load_public_key_file(Path::new(pk_path))?;
    let roles = o.role.as_deref().map_or(Ok(KeyRoles::ROOT), parse_key_roles)?;
    Some(insert_key_with_optional_signer(&mut store, pk, o.not_before, o.key_expires_at, roles, o.signer_name.as_deref(), "insert key into trust store")?)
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

fn finalize_signed_trust_update(
  (action, err_label): (&str, &str), store_path: PathBuf, store: &mut TrustStore, target_key_id: Option<Blake3Hash>, out_path: Option<&str>, explicit_expires_at: Option<u64>,
  sign: impl FnOnce(u64, u64) -> Result<cordis_integrity::SignedTrustStoreUpdate, cordis_integrity::IntegrityError>,
) -> Result<TrustUpdateOutput, String> {
  let now = now_unix_secs("apply_signed_update_at")?;
  let next_version = next_store_version(store)?;
  let expires_at = resolve_expires_at(explicit_expires_at, now)?;
  let update = sign(next_version, expires_at).map_err(|e| format!("sign {err_label}: {e}"))?;
  let signer_key_id = Some(update.key_id);
  let counter_signer_key_id = update.body.counter_signature.as_ref().map(|c| c.key_id);
  store.apply_signed_update_at(&update, now).map_err(|e| format!("apply {err_label}: {e}"))?;
  let (out_path, applied, version) = if let Some(out) = out_path {
    let out_path = PathBuf::from(out);
    write_signed_update_atomic(&out_path, &update)?;
    (Some(out_path), false, next_version)
  } else {
    write_trust_store_atomic(&store_path, store, true)?;
    (None, true, store.version())
  };
  Ok(TrustUpdateOutput { action: action.into(), store_path, out_path, applied, version, expires_at: Some(expires_at), target_key_id, signer_key_id, counter_signer_key_id })
}

struct TrustSignerOptions<'a> {
  root_key_path: Option<&'a str>,
  key_env: Option<&'a str>,
  password_stdin: bool,
  expires_at: Option<u64>,
  out_path: Option<&'a str>,
}

impl<'a> TrustSignerOptions<'a> {
  fn new(root_key_path: &'a Option<String>, key_env: &'a Option<String>, password_stdin: bool, expires_at: Option<u64>, out_path: &'a Option<String>) -> Self {
    Self { root_key_path: root_key_path.as_deref(), key_env: key_env.as_deref(), password_stdin, expires_at, out_path: out_path.as_deref() }
  }
}

struct TrustMutation<'a> {
  action: &'a str,
  err_label: &'a str,
  store_path: PathBuf,
  target_key_id: Option<Blake3Hash>,
  signer: TrustSignerOptions<'a>,
  require_signer: bool,
}

fn load_root_signing_key(signer: &TrustSignerOptions<'_>) -> Result<cordis_integrity::MlDsa65SecretKey, String> {
  let src = resolve_secret_key_source(signer.root_key_path, signer.key_env)?;
  load_secret_key_with_password_stdin(&src, signer.password_stdin)
}

fn commit_trust_store_mutation(store: &mut TrustStore, next_store: TrustStore, m: TrustMutation<'_>) -> Result<TrustUpdateOutput, String> {
  let has_signer = m.signer.root_key_path.is_some() || m.signer.key_env.is_some();
  if !has_signer && !m.require_signer {
    ensure(m.signer.out_path.is_none(), || "writing a signed update with `--out` requires `--root-key <sk>` or `--key-env [VAR]`".to_owned())?;
    ensure(store.version() == 0, || format!("trust store at version {} requires `--root-key <sk>` or `--key-env [VAR]` for signed updates", store.version()))?;
    write_trust_store_atomic(&m.store_path, &next_store, true)?;
    return Ok(TrustUpdateOutput {
      action: m.action.into(),
      store_path: m.store_path,
      out_path: None,
      applied: true,
      version: next_store.version(),
      expires_at: None,
      target_key_id: m.target_key_id,
      signer_key_id: None,
      counter_signer_key_id: None,
    });
  }
  let root_sk = load_root_signing_key(&m.signer)?;
  finalize_signed_trust_update((m.action, m.err_label), m.store_path, store, m.target_key_id, m.signer.out_path, m.signer.expires_at, |v, exp| TrustStoreUpdate::sign(&root_sk, v, exp, next_store))
}

fn mutate_delegations(
  store_path_raw: &str, action: &str, err_label: &str, signer: TrustSignerOptions<'_>, mutate: impl FnOnce(&mut TrustStore) -> Result<(), String>,
) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(store_path_raw);
  let mut store = load_store_file(&store_path)?;
  let mut next_store = store.clone();
  mutate(&mut next_store)?;
  commit_trust_store_mutation(&mut store, next_store, TrustMutation { action, err_label, store_path, target_key_id: None, signer, require_signer: false })
}

pub fn run_trust_add(o: &TrustAddOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let pk = load_public_key_file(Path::new(&o.public_key_path))?;
  let roles = o.role.as_deref().map_or(Ok(KeyRoles::OPERATIONAL), parse_key_roles)?;
  let mut next_store = store.clone();
  let key_id = insert_key_with_optional_signer(&mut next_store, pk, o.not_before, o.key_expires_at, roles, o.signer_name.as_deref(), "insert key into trust store")?;
  commit_trust_store_mutation(
    &mut store,
    next_store,
    TrustMutation {
      action: "add",
      err_label: "trust store update",
      store_path,
      target_key_id: Some(key_id),
      signer: TrustSignerOptions::new(&o.root_key_path, &o.key_env, o.password_stdin, o.expires_at, &o.out_path),
      require_signer: false,
    },
  )
}

pub fn run_trust_delegate_add(o: &TrustDelegateAddOptions) -> Result<TrustUpdateOutput, String> {
  let roles = o.role.as_deref().map_or(Ok(KeyRoles::WASM_PLUGIN), parse_key_roles)?;
  let mut key_ids = Vec::with_capacity(o.key_ids.len());
  for raw in &o.key_ids {
    key_ids.push(parse_blake3_hex(raw).map_err(|e| format!("invalid `--key-id`: {e}"))?);
  }
  let has_paths = !o.path_patterns.is_empty();
  let has_prefixes = !o.path_hash_prefixes.is_empty();
  ensure(has_paths != has_prefixes, || {
    if has_paths {
      "cannot specify both `--path` and `--hash-prefix` in the same delegation rule".to_owned()
    } else {
      "`trust delegate-add` requires at least one `--path <pattern>` or `--hash-prefix <hex>`".to_owned()
    }
  })?;
  let delegation = if has_paths {
    PathDelegation::new(o.name.clone(), roles, key_ids, o.path_patterns.clone(), o.terminating)
  } else {
    PathDelegation::new_hash_prefixes(o.name.clone(), roles, key_ids, o.path_hash_prefixes.clone(), o.terminating)
  }
  .map_err(|e| format!("invalid path delegation: {e}"))?;
  mutate_delegations(&o.store_path, "delegate-add", "trust store delegation update", TrustSignerOptions::new(&o.root_key_path, &o.key_env, o.password_stdin, o.expires_at, &o.out_path), |next_store| {
    next_store.add_delegation(delegation).map_err(|e| format!("add path delegation: {e}"))
  })
}

pub fn run_trust_delegate_remove(o: &TrustDelegateRemoveOptions) -> Result<TrustUpdateOutput, String> {
  mutate_delegations(
    &o.store_path,
    "delegate-remove",
    "trust store delegation removal",
    TrustSignerOptions::new(&o.root_key_path, &o.key_env, o.password_stdin, o.expires_at, &o.out_path),
    |next_store| ensure(next_store.remove_delegation(&o.name).is_some(), || format!("path delegation {:?} not found in trust store", o.name)),
  )
}

pub fn run_trust_delegate_clear(o: &TrustDelegateClearOptions) -> Result<TrustUpdateOutput, String> {
  mutate_delegations(
    &o.store_path,
    "delegate-clear",
    "trust store delegation clear",
    TrustSignerOptions::new(&o.root_key_path, &o.key_env, o.password_stdin, o.expires_at, &o.out_path),
    |next_store| {
      next_store.clear_delegations();
      Ok(())
    },
  )
}

pub fn run_trust_revoke(o: &TrustRevokeOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let target_id = parse_blake3_hex(&o.key_id).map_err(|e| format!("invalid `--key-id`: {e}"))?;
  let mut next_store = store.clone();
  next_store.revoke(target_id);
  commit_trust_store_mutation(
    &mut store,
    next_store,
    TrustMutation {
      action: "revoke",
      err_label: "trust store revocation",
      store_path,
      target_key_id: Some(target_id),
      signer: TrustSignerOptions::new(&o.root_key_path, &o.key_env, o.password_stdin, o.expires_at, &o.out_path),
      require_signer: true,
    },
  )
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
  let passphrase = crate::signing::resolve_passphrase(o.password_stdin, None)?;
  let new_passphrase: Option<Zeroizing<Vec<u8>>> = std::env::var(NEW_KEY_PASSWORD_ENV).ok().filter(|s| !s.is_empty()).map(|s| Zeroizing::new(s.into_bytes()));
  let stdin_busy = o.password_stdin || matches!(old_src, SecretKeySource::Stdin) || matches!(new_src, SecretKeySource::Stdin);
  let old_sk = crate::signing::load_secret_key_interactive(&old_src, passphrase.as_deref().map(Vec::as_slice), !stdin_busy, "Enter current root key passphrase: ", DEFAULT_KEY_PASSWORD_ENV)?;
  let new_sk = crate::signing::load_secret_key_interactive(&new_src, new_passphrase.as_deref().map(Vec::as_slice), !stdin_busy, "Enter new root key passphrase: ", NEW_KEY_PASSWORD_ENV)?;
  let old_id = old_sk.key_id();
  let new_id = new_sk.key_id();
  ensure(old_id != new_id, || "new root key must be different from the current root key".to_owned())?;

  let mut next_store = store.clone();
  insert_key_with_optional_signer(&mut next_store, new_sk.public_key(), o.not_before, o.key_expires_at, KeyRoles::ROOT, o.signer_name.as_deref(), "insert new root key")?;
  if o.revoke_old {
    next_store.revoke(old_id);
  } else if !o.keep_old {
    next_store.remove(&old_id);
  }

  finalize_signed_trust_update(("rotate", "root rotation update"), store_path, &mut store, Some(new_id), o.out_path.as_deref(), o.expires_at, |v, exp| {
    TrustStoreUpdate::sign_rotation(&old_sk, &new_sk, v, exp, next_store)
  })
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
    None => now_unix_secs("apply_signed_update_at")?,
  };
  let signer_key_id = store.apply_signed_update_at(&update, now).map_err(|e| format!("apply trust store update: {e}"))?;
  write_trust_store_atomic(&store_path, &store, true)?;
  Ok(TrustApplyOutput { store_path, update_path, previous_version, version: store.version(), signer_key_id, counter_signer_key_id, active_keys: store.len(), revoked_keys: store.revoked_len() })
}

fn parse_target_spec(raw: &str) -> Result<(String, PathBuf), String> {
  if let Some((tp, fp)) = raw.split_once('=') {
    let tp = tp.trim();
    let fp = fp.trim();
    ensure(!tp.is_empty() && !fp.is_empty(), || format!("invalid `--target` `{raw}`: expected `FILE` or `TARGET_PATH=FILE`"))?;
    Ok((tp.to_owned(), PathBuf::from(fp)))
  } else {
    let fp = PathBuf::from(raw.trim());
    let name = fp.file_name().and_then(|n| n.to_str()).map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| format!("invalid `--target` `{raw}`: cannot derive target filename"))?;
    Ok((name.to_owned(), fp))
  }
}

#[allow(clippy::too_many_arguments)]
fn load_authorized_tuf_key(
  store: &TrustStore, store_path: &str, key_path: Option<&str>, key_env: Option<&str>, password_stdin: bool, role: KeyRoles, role_label: &'static str, at_ctx: &'static str,
) -> Result<(cordis_integrity::MlDsa65SecretKey, Blake3Hash), String> {
  let src = resolve_secret_key_source(key_path, key_env)?;
  let sk = load_secret_key_with_password_stdin(&src, password_stdin)?;
  let kid = sk.key_id();
  let now_secs = now_unix_secs(at_ctx)?;
  store.resolve_key_for_role_at(&kid, role, now_secs).map_err(|e| format!("signing key {} is not authorized for {role_label} role in {store_path}: {e}", kid.to_hex()))?;
  Ok((sk, kid))
}

#[allow(clippy::too_many_arguments)]
fn write_signed_tuf_output(
  out_path: &str, role: String, version: u64, expires_at: u64, entries: usize, signer_key_ids: Vec<Blake3Hash>, bytes: &[u8], label: &str,
) -> Result<TrustSignTufOutput, String> {
  let out_path = PathBuf::from(out_path);
  cordis_fs::write_file_atomic_nofollow(&out_path, bytes, 0o644, label, true)?;
  Ok(TrustSignTufOutput { role, out_path, version, expires_at, entries, signer_key_ids, metadata_blake3: blake3_hash(bytes) })
}

pub fn run_trust_sign_targets(o: &TrustSignTargetsOptions) -> Result<TrustSignTufOutput, String> {
  let store = load_store_file(Path::new(&o.store_path))?;
  let mut entries = Vec::with_capacity(o.targets.len());
  for raw in &o.targets {
    let (target_path, file_path) = parse_target_spec(raw)?;
    let bytes = read_bounded_bytes(&file_path, MAX_WASM_FILE_BYTES).map_err(|e| format!("read target `{}`: {e}", file_path.display()))?;
    entries.push(TargetEntry::for_bytes(target_path, &bytes).map_err(|e| format!("build TUF target entry: {e}"))?);
  }
  let meta = TargetsMeta::new_for_role(&o.role_name, o.version, o.expires_at, entries).map_err(|e| format!("build TUF targets metadata: {e}"))?;
  let mut sources = Vec::new();
  if let Some(ref env_var) = o.key_env {
    sources.push(resolve_secret_key_source(None, Some(env_var.as_str()))?);
  } else {
    for kp in &o.signing_keys {
      sources.push(resolve_secret_key_source(Some(kp.as_str()), None)?);
    }
  }
  let stdin_keys = sources.iter().filter(|s| matches!(s, SecretKeySource::Stdin)).count();
  ensure(stdin_keys <= 1, || "cannot read multiple secret keys from stdin (`--key -`)".to_owned())?;
  ensure(!(stdin_keys > 0 && o.password_stdin), || "cannot read both secret key (`--key -`) and passphrase (`--password-stdin`) from stdin".to_owned())?;
  let passphrase = crate::signing::resolve_passphrase(o.password_stdin, None)?;
  let stdin_busy = o.password_stdin || stdin_keys > 0;
  let mut secret_keys = Vec::with_capacity(sources.len());
  for src in &sources {
    secret_keys.push(crate::signing::load_secret_key_interactive(src, passphrase.as_deref().map(Vec::as_slice), !stdin_busy, "Enter key passphrase: ", DEFAULT_KEY_PASSWORD_ENV)?);
  }
  let now_secs = now_unix_secs("trust sign-targets")?;
  let mut sk_refs = Vec::with_capacity(secret_keys.len());
  for sk in &secret_keys {
    let kid = sk.key_id();
    if meta.targets.is_empty() {
      store.resolve_key_for_role_at(&kid, KeyRoles::TARGETS, now_secs).map_err(|e| format!("signing key {} is not authorized for TARGETS role in {}: {e}", kid.to_hex(), o.store_path))?;
    } else {
      for target in &meta.targets {
        store
          .resolve_key_for_role_and_path_at(&kid, KeyRoles::TARGETS, &target.path, now_secs)
          .map_err(|e| format!("signing key {} is not authorized for TARGETS role on `{}` in {}: {e}", kid.to_hex(), target.path, o.store_path))?;
      }
    }
    sk_refs.push(sk);
  }
  let signed = TargetsMeta::sign_multi(&sk_refs, meta).map_err(|e| format!("sign TUF targets metadata: {e}"))?;
  let bytes = signed.to_postcard().map_err(|e| format!("encode TUF targets metadata: {e}"))?;
  write_signed_tuf_output(
    &o.out_path,
    signed.body.role,
    signed.body.version,
    signed.body.expires_at,
    signed.body.targets.len(),
    signed.signatures.iter().map(|s| s.key_id).collect(),
    &bytes,
    "TUF targets metadata",
  )
}

pub fn run_trust_sign_snapshot(o: &TrustSignSnapshotOptions) -> Result<TrustSignTufOutput, String> {
  let store = load_store_file(Path::new(&o.store_path))?;
  let mut entries = Vec::with_capacity(o.targets_files.len());
  for tf in &o.targets_files {
    let p = Path::new(tf);
    let raw = read_bounded_bytes(p, MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF targets metadata `{}`: {e}", p.display()))?;
    let signed_targets = TargetsMeta::from_postcard(&raw).map_err(|e| format!("invalid TUF targets metadata `{}`: {e}", p.display()))?;
    let entry = SnapshotEntry::new(signed_targets.body.role, signed_targets.body.version, Some(raw.len() as u64), Some(blake3_hash(&raw))).map_err(|e| format!("build TUF snapshot entry: {e}"))?;
    entries.push(entry);
  }
  let meta = SnapshotMeta::new(o.version, o.expires_at, entries).map_err(|e| format!("build TUF snapshot metadata: {e}"))?;
  let (sk, kid) = load_authorized_tuf_key(&store, &o.store_path, o.signing_key_path.as_deref(), o.key_env.as_deref(), o.password_stdin, KeyRoles::SNAPSHOT, "SNAPSHOT", "trust sign-snapshot")?;
  let signed = SnapshotMeta::sign(&sk, meta).map_err(|e| format!("sign TUF snapshot metadata: {e}"))?;
  let bytes = signed.to_postcard().map_err(|e| format!("encode TUF snapshot metadata: {e}"))?;
  write_signed_tuf_output(&o.out_path, "snapshot".to_owned(), signed.body.version, signed.body.expires_at, signed.body.entries.len(), vec![kid], &bytes, "TUF snapshot metadata")
}

pub fn run_trust_sign_timestamp(o: &TrustSignTimestampOptions) -> Result<TrustSignTufOutput, String> {
  let store = load_store_file(Path::new(&o.store_path))?;
  let snap_path = Path::new(&o.snapshot_path);
  let snap_bytes = read_bounded_bytes(snap_path, MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF snapshot metadata `{}`: {e}", snap_path.display()))?;
  let signed_snap = SnapshotMeta::from_postcard(&snap_bytes).map_err(|e| format!("invalid TUF snapshot metadata `{}`: {e}", snap_path.display()))?;
  let meta = TimestampMeta::for_snapshot_bytes(o.version, o.expires_at, signed_snap.body.version, &snap_bytes);
  let (sk, kid) = load_authorized_tuf_key(&store, &o.store_path, o.signing_key_path.as_deref(), o.key_env.as_deref(), o.password_stdin, KeyRoles::TIMESTAMP, "TIMESTAMP", "trust sign-timestamp")?;
  let signed = TimestampMeta::sign(&sk, meta).map_err(|e| format!("sign TUF timestamp metadata: {e}"))?;
  let bytes = signed.to_postcard().map_err(|e| format!("encode TUF timestamp metadata: {e}"))?;
  write_signed_tuf_output(&o.out_path, "timestamp".to_owned(), signed.body.version, signed.body.expires_at, 1, vec![kid], &bytes, "TUF timestamp metadata")
}

pub fn run_trust_verify_tuf(o: &TrustVerifyTufOptions) -> Result<TrustVerifyTufOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let store = load_store_file(&store_path)?;
  let ts_bytes = read_bounded_bytes(Path::new(&o.timestamp_path), MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF timestamp `{}`: {e}", o.timestamp_path))?;
  let snap_bytes = read_bounded_bytes(Path::new(&o.snapshot_path), MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF snapshot `{}`: {e}", o.snapshot_path))?;
  let now = match o.now {
    Some(ts) => ts,
    None => now_unix_secs("verify_tuf_at")?,
  };
  let targets_input = match o.targets_path.as_deref() {
    Some(targets_path) => {
      let tgt_bytes = read_bounded_bytes(Path::new(targets_path), MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF targets `{targets_path}`: {e}"))?;
      let mut files = Vec::with_capacity(o.target_files.len());
      for raw in &o.target_files {
        let (target_path, file_path) = parse_target_spec(raw)?;
        let bytes = read_bounded_bytes(&file_path, MAX_WASM_FILE_BYTES).map_err(|e| format!("read target `{}`: {e}", file_path.display()))?;
        files.push((target_path, bytes));
      }
      Some((tgt_bytes, files))
    }
    None => {
      ensure(o.target_files.is_empty(), || "`--target` requires `--tuf-targets <targets.postcard>`".to_owned())?;
      None
    }
  };
  let state_path = o.state_path.as_deref().map(PathBuf::from);
  let verify_with_state = |state: &mut TufMetadataState| -> Result<(u64, u64, Option<u64>, usize), cordis_integrity::IntegrityError> {
    if let Some((tgt_bytes, target_files)) = targets_input.as_ref() {
      let mut candidate = state.clone();
      let (vsnap, vtargets) = candidate.verify_and_advance_with_targets_at(&store, &ts_bytes, &snap_bytes, tgt_bytes, o.targets_threshold, now)?;
      for (target_path, bytes) in target_files {
        vtargets.verify_target_bytes(target_path, bytes)?;
      }
      *state = candidate;
      Ok((vsnap.timestamp().version, vsnap.snapshot_version(), Some(vtargets.version()), target_files.len()))
    } else {
      let vsnap = state.verify_and_advance_at(&store, &ts_bytes, &snap_bytes, now)?;
      Ok((vsnap.timestamp().version, vsnap.snapshot_version(), None, 0))
    }
  };
  let (ts_ver, snap_ver, targets_ver, targets_verified) = match state_path.as_deref() {
    Some(p) => {
      let mut in_mem = TufMetadataState::new();
      update_tuf_state_locked(p, &mut in_mem, verify_with_state).map_err(|e| format!("TUF verification failed: {e}"))?
    }
    None => verify_with_state(&mut TufMetadataState::new()).map_err(|e| format!("TUF verification failed: {e}"))?,
  };
  Ok(TrustVerifyTufOutput { store_path, timestamp_version: ts_ver, snapshot_version: snap_ver, targets_version: targets_ver, targets_verified, state_path, verified: true })
}

pub fn run_trust_inspect_tuf(o: &TrustInspectTufOptions) -> Result<TrustInspectTufOutput, String> {
  let path = PathBuf::from(&o.path);
  let bytes = read_bounded_bytes(&path, MAX_TUF_METADATA_BYTES).map_err(|e| format!("read TUF file `{}`: {e}", path.display()))?;
  if let Ok(ts) = TimestampMeta::from_postcard(&bytes) {
    return Ok(TrustInspectTufOutput {
      path,
      kind: "timestamp".to_owned(),
      version: Some(ts.body.version),
      expires_at: Some(ts.body.expires_at),
      role: Some("timestamp".to_owned()),
      signer_key_ids: vec![ts.key_id],
      entries: vec![format!("snapshot v{} len={} blake3={}", ts.body.snapshot_version, ts.body.snapshot_length, ts.body.snapshot_blake3.to_hex())],
    });
  }
  if let Ok(snap) = SnapshotMeta::from_postcard(&bytes) {
    let entries = snap.body.entries.iter().map(|e| format!("{} v{} len={:?} blake3={}", e.target_role, e.version, e.length, e.blake3.map_or_else(|| "none".to_owned(), |h| h.to_hex()))).collect();
    return Ok(TrustInspectTufOutput {
      path,
      kind: "snapshot".to_owned(),
      version: Some(snap.body.version),
      expires_at: Some(snap.body.expires_at),
      role: Some("snapshot".to_owned()),
      signer_key_ids: vec![snap.key_id],
      entries,
    });
  }
  if let Ok(tgt) = TargetsMeta::from_postcard(&bytes) {
    let entries = tgt.body.targets.iter().map(|t| format!("{} len={} blake3={}", t.path, t.length, t.blake3.to_hex())).collect();
    return Ok(TrustInspectTufOutput {
      path,
      kind: "targets".to_owned(),
      version: Some(tgt.body.version),
      expires_at: Some(tgt.body.expires_at),
      role: Some(tgt.body.role),
      signer_key_ids: tgt.signatures.iter().map(|s| s.key_id).collect(),
      entries,
    });
  }
  if let Ok(state) = TufMetadataState::from_postcard(&bytes) {
    let mut entries = vec![format!("timestamp_version={}", state.timestamp_version), format!("snapshot_version={}", state.snapshot_version)];
    for (role, ver) in &state.target_role_versions {
      entries.push(format!("role:{role} v{ver}"));
    }
    return Ok(TrustInspectTufOutput { path, kind: "state".to_owned(), version: None, expires_at: None, role: None, signer_key_ids: Vec::new(), entries });
  }
  Err(format!("file `{}` is not a valid TUF Timestamp, Snapshot, Targets, or State postcard file", path.display()))
}

pub fn run_trust(action: &TrustAction) -> Result<TrustCommandOutput, String> {
  match action {
    TrustAction::Inspect(o) => run_trust_inspect(o).map(TrustCommandOutput::Inspect),
    TrustAction::Init(o) => run_trust_init(o).map(TrustCommandOutput::Init),
    TrustAction::Add(o) => run_trust_add(o).map(TrustCommandOutput::Update),
    TrustAction::Revoke(o) => run_trust_revoke(o).map(TrustCommandOutput::Update),
    TrustAction::Rotate(o) => run_trust_rotate(o).map(TrustCommandOutput::Update),
    TrustAction::Apply(o) => run_trust_apply(o).map(TrustCommandOutput::Apply),
    TrustAction::DelegateAdd(o) => run_trust_delegate_add(o).map(TrustCommandOutput::Update),
    TrustAction::DelegateRemove(o) => run_trust_delegate_remove(o).map(TrustCommandOutput::Update),
    TrustAction::DelegateClear(o) => run_trust_delegate_clear(o).map(TrustCommandOutput::Update),
    TrustAction::SignTargets(o) => run_trust_sign_targets(o).map(TrustCommandOutput::SignTuf),
    TrustAction::SignSnapshot(o) => run_trust_sign_snapshot(o).map(TrustCommandOutput::SignTuf),
    TrustAction::SignTimestamp(o) => run_trust_sign_timestamp(o).map(TrustCommandOutput::SignTuf),
    TrustAction::VerifyTuf(o) => run_trust_verify_tuf(o).map(TrustCommandOutput::VerifyTuf),
    TrustAction::InspectTuf(o) => run_trust_inspect_tuf(o).map(TrustCommandOutput::InspectTuf),
  }
}
