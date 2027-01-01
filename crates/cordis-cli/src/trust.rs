use crate::cli::{
  TrustAction, TrustAddOptions, TrustApplyOptions, TrustDelegateAddOptions, TrustDelegateClearOptions, TrustDelegateRemoveOptions, TrustInitOptions, TrustInspectOptions, TrustRevokeOptions,
  TrustRotateOptions,
};
use crate::signing::{SecretKeySource, load_secret_key_with_password_stdin, resolve_secret_key_source};
use crate::{DEFAULT_KEY_PASSWORD_ENV, NEW_KEY_PASSWORD_ENV, ensure, read_bounded_bytes};
use cordis_integrity::{
  Blake3Hash, KeyRoles, ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey, PathDelegation, PostcardCodec as _, TrustStore, TrustStoreUpdate, Zeroizing, ser_blake3_hex, ser_blake3_hex_slice,
  ser_opt_blake3_hex,
};
use cordis_package_wasm::parse_blake3_hex;
use serde::Serialize;
use std::fmt;
use std::path::{Path, PathBuf};

const DEFAULT_UPDATE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

pub(crate) fn now_unix_secs(at_method: &'static str) -> Result<u64, String> {
  cordis_integrity::current_unix_secs(at_method).map_err(|e| e.to_string())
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
  store: &mut TrustStore, pk: cordis_integrity::MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>, roles: KeyRoles, signer_name: Option<&str>, err_ctx: &str,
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
      signer: TrustSignerOptions {
        root_key_path: o.root_key_path.as_deref(),
        key_env: o.key_env.as_deref(),
        password_stdin: o.password_stdin,
        expires_at: o.expires_at,
        out_path: o.out_path.as_deref(),
      },
      require_signer: false,
    },
  )
}

pub fn run_trust_delegate_add(o: &TrustDelegateAddOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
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
  let mut next_store = store.clone();
  next_store.add_delegation(delegation).map_err(|e| format!("add path delegation: {e}"))?;
  commit_trust_store_mutation(
    &mut store,
    next_store,
    TrustMutation {
      action: "delegate-add",
      err_label: "trust store delegation update",
      store_path,
      target_key_id: None,
      signer: TrustSignerOptions {
        root_key_path: o.root_key_path.as_deref(),
        key_env: o.key_env.as_deref(),
        password_stdin: o.password_stdin,
        expires_at: o.expires_at,
        out_path: o.out_path.as_deref(),
      },
      require_signer: false,
    },
  )
}

pub fn run_trust_delegate_remove(o: &TrustDelegateRemoveOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let mut next_store = store.clone();
  ensure(next_store.remove_delegation(&o.name).is_some(), || format!("path delegation {:?} not found in trust store", o.name))?;
  commit_trust_store_mutation(
    &mut store,
    next_store,
    TrustMutation {
      action: "delegate-remove",
      err_label: "trust store delegation removal",
      store_path,
      target_key_id: None,
      signer: TrustSignerOptions {
        root_key_path: o.root_key_path.as_deref(),
        key_env: o.key_env.as_deref(),
        password_stdin: o.password_stdin,
        expires_at: o.expires_at,
        out_path: o.out_path.as_deref(),
      },
      require_signer: false,
    },
  )
}

pub fn run_trust_delegate_clear(o: &TrustDelegateClearOptions) -> Result<TrustUpdateOutput, String> {
  let store_path = PathBuf::from(&o.store_path);
  let mut store = load_store_file(&store_path)?;
  let mut next_store = store.clone();
  next_store.clear_delegations();
  commit_trust_store_mutation(
    &mut store,
    next_store,
    TrustMutation {
      action: "delegate-clear",
      err_label: "trust store delegation clear",
      store_path,
      target_key_id: None,
      signer: TrustSignerOptions {
        root_key_path: o.root_key_path.as_deref(),
        key_env: o.key_env.as_deref(),
        password_stdin: o.password_stdin,
        expires_at: o.expires_at,
        out_path: o.out_path.as_deref(),
      },
      require_signer: false,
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
      signer: TrustSignerOptions {
        root_key_path: o.root_key_path.as_deref(),
        key_env: o.key_env.as_deref(),
        password_stdin: o.password_stdin,
        expires_at: o.expires_at,
        out_path: o.out_path.as_deref(),
      },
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
  }
}
