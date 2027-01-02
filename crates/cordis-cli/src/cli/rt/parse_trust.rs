use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInspectOptions {
  pub store_path: String,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInitOptions {
  pub store_path: String,
  pub public_key_path: Option<String>,
  pub role: Option<String>,
  pub not_before: Option<u64>,
  pub key_expires_at: Option<u64>,
  pub signer_name: Option<String>,
  pub force: bool,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAddOptions {
  pub store_path: String,
  pub public_key_path: String,
  pub role: Option<String>,
  pub not_before: Option<u64>,
  pub key_expires_at: Option<u64>,
  pub signer_name: Option<String>,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRevokeOptions {
  pub store_path: String,
  pub key_id: String,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRotateOptions {
  pub store_path: String,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub new_root_key_path: Option<String>,
  pub new_root_key_env: Option<String>,
  pub password_stdin: bool,
  pub keep_old: bool,
  pub revoke_old: bool,
  pub not_before: Option<u64>,
  pub key_expires_at: Option<u64>,
  pub signer_name: Option<String>,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustApplyOptions {
  pub store_path: String,
  pub update_path: String,
  pub now: Option<u64>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDelegateAddOptions {
  pub store_path: String,
  pub name: String,
  pub role: Option<String>,
  pub key_ids: Vec<String>,
  pub path_patterns: Vec<String>,
  pub path_hash_prefixes: Vec<String>,
  pub terminating: bool,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDelegateRemoveOptions {
  pub store_path: String,
  pub name: String,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDelegateClearOptions {
  pub store_path: String,
  pub root_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub expires_at: Option<u64>,
  pub out_path: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustSignTargetsOptions {
  pub store_path: String,
  pub version: u64,
  pub expires_at: u64,
  pub role_name: String,
  pub targets: Vec<String>,
  pub signing_keys: Vec<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: String,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustSignSnapshotOptions {
  pub store_path: String,
  pub version: u64,
  pub expires_at: u64,
  pub targets_files: Vec<String>,
  pub signing_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: String,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustSignTimestampOptions {
  pub store_path: String,
  pub version: u64,
  pub expires_at: u64,
  pub snapshot_path: String,
  pub signing_key_path: Option<String>,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: String,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustVerifyTufOptions {
  pub store_path: String,
  pub timestamp_path: String,
  pub snapshot_path: String,
  pub targets_path: Option<String>,
  pub target_files: Vec<String>,
  pub state_path: Option<String>,
  pub targets_threshold: usize,
  pub now: Option<u64>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInspectTufOptions {
  pub path: String,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAction {
  Inspect(TrustInspectOptions),
  Init(TrustInitOptions),
  Add(TrustAddOptions),
  Revoke(TrustRevokeOptions),
  Rotate(TrustRotateOptions),
  Apply(TrustApplyOptions),
  DelegateAdd(TrustDelegateAddOptions),
  DelegateRemove(TrustDelegateRemoveOptions),
  DelegateClear(TrustDelegateClearOptions),
  SignTargets(TrustSignTargetsOptions),
  SignSnapshot(TrustSignSnapshotOptions),
  SignTimestamp(TrustSignTimestampOptions),
  VerifyTuf(TrustVerifyTufOptions),
  InspectTuf(TrustInspectTufOptions),
}
impl TrustAction {
  pub const fn json(&self) -> bool {
    match self {
      Self::Inspect(o) => o.json,
      Self::Init(o) => o.json,
      Self::Add(o) => o.json,
      Self::Revoke(o) => o.json,
      Self::Rotate(o) => o.json,
      Self::Apply(o) => o.json,
      Self::DelegateAdd(o) => o.json,
      Self::DelegateRemove(o) => o.json,
      Self::DelegateClear(o) => o.json,
      Self::SignTargets(o) => o.json,
      Self::SignSnapshot(o) => o.json,
      Self::SignTimestamp(o) => o.json,
      Self::VerifyTuf(o) => o.json,
      Self::InspectTuf(o) => o.json,
    }
  }
}

pub(super) fn parse_trust_command(spec: &CmdSpec, p: &Parsed) -> Result<CliAction, CliError> {
  let c = spec.name;
  let sub = p.req(c, 0, "missing subcommand (`inspect`, `init`, `add`, `revoke`, `rotate`, `apply`, `delegate-add`, `delegate-remove`, or `delegate-clear`)")?;
  let store_path = p.req(c, 1, "missing required <store> path")?;
  let json = p.fl("json");
  let (not_before, key_expires_at, expires_at, now) = (p.parse_ts(c, "not-before")?, p.parse_ts(c, "key-expires-at")?, p.parse_ts(c, "expires-at")?, p.parse_ts(c, "now")?);
  let key_env = p.key_env_opt(c)?;
  let root_key_path = p.sopt("root-key");
  let password_stdin = p.fl("password-stdin");
  if sub != "apply" {
    ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
  }
  let check_key_source = |path_flag: &str, env_flag: &str, env_hint: &str, path_val: &Option<String>, env_val: &Option<String>, required: bool| -> Result<(), CliError> {
    ensure(!(path_val.is_some() && env_val.is_some()), || syn(c, format!("cannot use `--{path_flag}` and `--{env_flag}` together")))?;
    if required {
      ensure(path_val.is_some() || env_val.is_some(), || syn(c, format!("missing required `--{path_flag} <path>` or `--{env_flag} {env_hint}`")))?;
    }
    Ok(())
  };
  let check_root_key = |required: bool| -> Result<(), CliError> {
    check_key_source("root-key", "key-env", "[var]", &root_key_path, &key_env, required)?;
    ensure(!(root_key_path.as_deref() == Some("-") && password_stdin), || syn(c, "cannot use `--root-key -` and `--password-stdin` together"))
  };
  Ok(CliAction::Trust(match sub.as_str() {
    "inspect" => TrustAction::Inspect(TrustInspectOptions { store_path, json }),
    "init" => TrustAction::Init(TrustInitOptions {
      store_path,
      public_key_path: p.sopt("public-key"),
      role: p.sopt("role"),
      not_before,
      key_expires_at,
      signer_name: p.sopt("signer-name"),
      force: p.fl("force"),
      json,
    }),
    "add" => {
      check_root_key(false)?;
      let public_key_path = p.sopt("public-key").ok_or_else(|| syn(c, "missing required `--public-key <path>`"))?;
      TrustAction::Add(TrustAddOptions {
        store_path,
        public_key_path,
        role: p.sopt("role"),
        not_before,
        key_expires_at,
        signer_name: p.sopt("signer-name"),
        root_key_path,
        key_env,
        password_stdin,
        expires_at,
        out_path: p.sopt("out"),
        json,
      })
    }
    "revoke" => {
      check_root_key(true)?;
      let key_id = p.sopt("key-id").ok_or_else(|| syn(c, "missing required `--key-id <hex>`"))?;
      TrustAction::Revoke(TrustRevokeOptions { store_path, key_id, root_key_path, key_env, password_stdin, expires_at, out_path: p.sopt("out"), json })
    }
    "rotate" => {
      check_key_source("root-key", "key-env", "[var]", &root_key_path, &key_env, true)?;
      let (new_root_key_path, new_root_key_env) = (p.sopt("new-root-key"), p.sopt("new-root-key-env"));
      check_key_source("new-root-key", "new-root-key-env", "<var>", &new_root_key_path, &new_root_key_env, true)?;
      ensure(!((root_key_path.as_deref() == Some("-") || new_root_key_path.as_deref() == Some("-")) && password_stdin), || syn(c, "cannot combine stdin secret key (`-`) with `--password-stdin`"))?;
      let (keep_old, revoke_old) = (p.fl("keep-old"), p.fl("revoke-old"));
      ensure(!(keep_old && revoke_old), || syn(c, "cannot use `--keep-old` and `--revoke-old` together"))?;
      TrustAction::Rotate(TrustRotateOptions {
        store_path,
        root_key_path,
        key_env,
        new_root_key_path,
        new_root_key_env,
        password_stdin,
        keep_old,
        revoke_old,
        not_before,
        key_expires_at,
        signer_name: p.sopt("signer-name"),
        expires_at,
        out_path: p.sopt("out"),
        json,
      })
    }
    "apply" => {
      let update_opt = p.sopt("update");
      let update_pos = p.pos.get(2).cloned();
      let update_path = match (update_pos, update_opt) {
        (Some(_), Some(_)) => return Err(syn(c, "cannot specify both positional <update> and `--update <path>`")),
        (Some(u), None) | (None, Some(u)) => u,
        (None, None) => return Err(syn(c, "missing required <update> path (or `--update <path>`)")),
      };
      TrustAction::Apply(TrustApplyOptions { store_path, update_path, now, json })
    }
    "delegate-add" => {
      check_root_key(false)?;
      let name = p.sopt("name").ok_or_else(|| syn(c, "missing required `--name <name>`"))?;
      let mut key_ids = Vec::new();
      push_non_empty_vals(c, "key-id", p.vals_iter("key-id"), &mut key_ids)?;
      let mut path_patterns = Vec::new();
      push_non_empty_vals(c, "path", p.vals_iter("path"), &mut path_patterns)?;
      let mut path_hash_prefixes = Vec::new();
      push_non_empty_vals(c, "hash-prefix", p.vals_iter("hash-prefix"), &mut path_hash_prefixes)?;
      ensure(path_patterns.is_empty() != path_hash_prefixes.is_empty(), || {
        if !path_patterns.is_empty() {
          syn(c, "cannot use `--path` and `--hash-prefix` together")
        } else {
          syn(c, "`trust delegate-add` requires at least one `--path <pattern>` or `--hash-prefix <hex>`")
        }
      })?;
      TrustAction::DelegateAdd(TrustDelegateAddOptions {
        store_path,
        name,
        role: p.sopt("role"),
        key_ids,
        path_patterns,
        path_hash_prefixes,
        terminating: p.fl("terminating"),
        root_key_path,
        key_env,
        password_stdin,
        expires_at,
        out_path: p.sopt("out"),
        json,
      })
    }
    "delegate-remove" => {
      check_root_key(false)?;
      let name = p.sopt("name").ok_or_else(|| syn(c, "missing required `--name <name>`"))?;
      TrustAction::DelegateRemove(TrustDelegateRemoveOptions { store_path, name, root_key_path, key_env, password_stdin, expires_at, out_path: p.sopt("out"), json })
    }
    "delegate-clear" => {
      check_root_key(false)?;
      TrustAction::DelegateClear(TrustDelegateClearOptions { store_path, root_key_path, key_env, password_stdin, expires_at, out_path: p.sopt("out"), json })
    }
    "sign-targets" => {
      let version = p.opt("version").ok_or_else(|| syn(c, "missing required `--version <n>`"))?.trim().parse::<u64>().map_err(|_| syn(c, "invalid `--version` (expected positive integer)"))?;
      ensure(version >= 1, || syn(c, "`--version` must be >= 1"))?;
      let exp = expires_at.ok_or_else(|| syn(c, "missing required `--expires-at <ts>`"))?;
      let out_path = p.sopt("out").ok_or_else(|| syn(c, "missing required `--out <path>`"))?;
      let mut targets = Vec::new();
      push_non_empty_vals(c, "target", p.vals_iter("target"), &mut targets)?;
      ensure(!targets.is_empty(), || syn(c, "`trust sign-targets` requires at least one `--target <[path=]file>`"))?;
      let mut signing_keys = Vec::new();
      push_non_empty_vals(c, "key", p.vals_iter("key"), &mut signing_keys)?;
      ensure(!(signing_keys.is_empty() && key_env.is_none()), || syn(c, "missing required `--key <sk>` or `--key-env [var]`"))?;
      ensure(!(!signing_keys.is_empty() && key_env.is_some()), || syn(c, "cannot use `--key` and `--key-env` together"))?;
      ensure(!(signing_keys.iter().any(|k| k == "-") && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      let role_name = p.sopt("role-name").map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "targets".to_owned());
      TrustAction::SignTargets(TrustSignTargetsOptions { store_path, version, expires_at: exp, role_name, targets, signing_keys, key_env, password_stdin, out_path, json })
    }
    "sign-snapshot" => {
      let version = p.opt("version").ok_or_else(|| syn(c, "missing required `--version <n>`"))?.trim().parse::<u64>().map_err(|_| syn(c, "invalid `--version` (expected positive integer)"))?;
      ensure(version >= 1, || syn(c, "`--version` must be >= 1"))?;
      let exp = expires_at.ok_or_else(|| syn(c, "missing required `--expires-at <ts>`"))?;
      let out_path = p.sopt("out").ok_or_else(|| syn(c, "missing required `--out <path>`"))?;
      let mut targets_files = Vec::new();
      push_non_empty_vals(c, "tuf-targets", p.vals_iter("tuf-targets"), &mut targets_files)?;
      ensure(!targets_files.is_empty(), || syn(c, "`trust sign-snapshot` requires at least one `--tuf-targets <targets.postcard>`"))?;
      let signing_key_path = p.sopt("key");
      check_key_source("key", "key-env", "[var]", &signing_key_path, &key_env, true)?;
      ensure(!(signing_key_path.as_deref() == Some("-") && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      TrustAction::SignSnapshot(TrustSignSnapshotOptions { store_path, version, expires_at: exp, targets_files, signing_key_path, key_env, password_stdin, out_path, json })
    }
    "sign-timestamp" => {
      let version = p.opt("version").ok_or_else(|| syn(c, "missing required `--version <n>`"))?.trim().parse::<u64>().map_err(|_| syn(c, "invalid `--version` (expected positive integer)"))?;
      ensure(version >= 1, || syn(c, "`--version` must be >= 1"))?;
      let exp = expires_at.ok_or_else(|| syn(c, "missing required `--expires-at <ts>`"))?;
      let out_path = p.sopt("out").ok_or_else(|| syn(c, "missing required `--out <path>`"))?;
      let snapshot_path = p.sopt("tuf-snapshot").ok_or_else(|| syn(c, "missing required `--tuf-snapshot <snapshot.postcard>`"))?;
      let signing_key_path = p.sopt("key");
      check_key_source("key", "key-env", "[var]", &signing_key_path, &key_env, true)?;
      ensure(!(signing_key_path.as_deref() == Some("-") && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      TrustAction::SignTimestamp(TrustSignTimestampOptions { store_path, version, expires_at: exp, snapshot_path, signing_key_path, key_env, password_stdin, out_path, json })
    }
    "verify-tuf" => {
      let timestamp_path = p.sopt("tuf-timestamp").ok_or_else(|| syn(c, "missing required `--tuf-timestamp <path>`"))?;
      let snapshot_path = p.sopt("tuf-snapshot").ok_or_else(|| syn(c, "missing required `--tuf-snapshot <path>`"))?;
      let targets_path = p.sopt("tuf-targets");
      let mut target_files = Vec::new();
      push_non_empty_vals(c, "target", p.vals_iter("target"), &mut target_files)?;
      let targets_threshold = p.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.unwrap_or(1);
      TrustAction::VerifyTuf(TrustVerifyTufOptions { store_path, timestamp_path, snapshot_path, targets_path, target_files, state_path: p.sopt("tuf-state"), targets_threshold, now, json })
    }
    "inspect-tuf" => TrustAction::InspectTuf(TrustInspectTufOptions { path: store_path, json }),
    other => return Err(syn(c, format_invalid_choice("unknown trust subcommand", other, spec.subcommands, ""))),
  }))
}
