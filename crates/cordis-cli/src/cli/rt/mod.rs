use super::*;
const MAX_CMD_OPTS: usize = 64;
struct Parsed {
  idx: &'static CmdOptIndex,
  pos: Vec<String>,
  guest_args: Vec<String>,
  flags: u64,
  set_vals: u64,
  last: [Option<String>; MAX_CMD_OPTS],
  multi: Vec<(u8, String)>,
}
impl Parsed {
  fn new(idx: &'static CmdOptIndex) -> Self {
    Self { idx, pos: Vec::new(), guest_args: Vec::new(), flags: 0, set_vals: 0, last: [const { None }; MAX_CMD_OPTS], multi: Vec::new() }
  }
  #[inline]
  fn set_flag_idx(&mut self, oi: usize, v: bool) {
    (oi < 64).then(|| if v { self.flags |= 1u64 << oi } else { self.flags &= !(1u64 << oi) });
  }
  #[inline]
  fn push_val_idx(&mut self, oi: usize, is_multi: bool, v: String) {
    if is_multi {
      self.multi.push((oi as u8, v.clone()));
    }
    if oi < MAX_CMD_OPTS {
      self.last[oi] = Some(v);
      self.set_vals |= 1u64 << oi;
    }
  }
  #[inline]
  fn fl(&self, k: &str) -> bool {
    self.flags != 0 && self.idx.by_long.get(k).is_some_and(|&oi| (self.flags & (1u64 << oi)) != 0)
  }
  #[inline]
  fn opt(&self, k: &str) -> Option<&str> {
    (self.set_vals != 0).then(|| self.idx.by_long.get(k).and_then(|&oi| self.last.get(usize::from(oi)).and_then(Option::as_deref))).flatten()
  }
  #[inline]
  fn sopt(&self, k: &str) -> Option<String> {
    self.opt(k).map(str::to_owned)
  }
  fn vals_iter<'b>(&'b self, k: &str) -> impl Iterator<Item = &'b str> + 'b {
    let t = (!self.multi.is_empty()).then(|| self.idx.by_long.get(k).copied()).flatten();
    self.multi.iter().filter_map(move |(oi, v)| (t == Some(*oi)).then_some(v.as_str()))
  }
  fn list(&self, k: &str) -> Vec<String> {
    if self.multi.is_empty() { Vec::new() } else { self.vals_iter(k).map(str::to_owned).collect() }
  }
  fn req(&self, c: &str, i: usize, m: &str) -> Result<String, CliError> {
    self.pos.get(i).cloned().ok_or_else(|| syn(c, m))
  }
  fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
    self.vals_iter("wasm").try_for_each(|w| validate_wasm_plugin_path(w).map(|_| base.push(w.to_owned())).map_err(|e| syn(c, e.to_string())))?;
    Ok(base)
  }
  fn trust_keys(&self, mut base: Vec<String>) -> Vec<String> {
    base.extend(self.vals_iter("trust-key").chain(self.vals_iter("trust-store")).map(str::to_owned));
    base
  }
  fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
    let (no_prefix, raw_prefix) = (self.fl("no-env-prefix"), self.opt("env-prefix").map(str::trim));
    ensure(!(no_prefix && raw_prefix.is_some_and(|s| !s.is_empty())), || syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"))?;
    let env_prefix = if no_prefix { None } else { raw_prefix.map_or_else(|| Some(DEFAULT_ENV_PREFIX.to_owned()), |p| (!p.is_empty()).then(|| p.to_owned())) };
    Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
  }
  fn merge_overrides(&self, mut base: Vec<(String, String)>, c: &str) -> Result<Vec<(String, String)>, CliError> {
    for raw in self.vals_iter("config") {
      let (k, v) = raw.split_once('=').ok_or_else(|| syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")))?;
      let key = k.trim();
      ensure(!key.is_empty(), || syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")))?;
      base.push((key.to_owned(), v.to_owned()));
    }
    Ok(base)
  }
  fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
    let target = validate_wasm_build_target(self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET)).map_err(|e| syn(c, e))?.to_owned();
    let world = self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?;
    let jobs = self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?;
    Ok(BuildRunOptions {
      target,
      world,
      release: self.fl("release"),
      jobs,
      sign_key: self.sopt("sign-key"),
      provenance: self.fl("provenance"),
      builder_id: self.sopt("builder-id"),
      build_type: self.sopt("build-type"),
    })
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphFormat {
  Dot,
  Mermaid,
  Postcard,
}
impl_cli_enum!(GraphFormat, "unsupported graph format", [(Dot, "dot", ["dot", "graphviz"]), (Mermaid, "mermaid", ["mermaid", "mmd"]), (Postcard, "postcard", ["postcard"])]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigFormat {
  #[default]
  Yaml,
  Json,
  Postcard,
}
impl_cli_enum!(ConfigFormat, "unsupported config format", [(Yaml, "yaml", ["yaml", "yml"]), (Json, "json", ["json"]), (Postcard, "postcard", ["postcard"])]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeygenRole {
  #[default]
  Operational,
  WasmPlugin,
  Checkpoint,
  Root,
  Witness,
  Timestamp,
  Snapshot,
  Targets,
}
impl_cli_enum!(
  KeygenRole,
  "unsupported key role",
  [
    (Operational, "operational", ["operational"]),
    (WasmPlugin, "wasm-plugin", ["wasm-plugin"]),
    (Checkpoint, "checkpoint", ["checkpoint"]),
    (Root, "root", ["root"]),
    (Witness, "witness", ["witness"]),
    (Timestamp, "timestamp", ["timestamp"]),
    (Snapshot, "snapshot", ["snapshot"]),
    (Targets, "targets", ["targets"])
  ]
);
#[derive(Debug, Clone, PartialEq)]
pub struct RunOptions {
  pub config: WorkerConfig,
  pub in_process: bool,
  pub env: EnvLoadOptions,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunWasmOptions {
  pub wasm_path: String,
  pub guest_args: Vec<String>,
  pub wasm_profile: Option<WasmResourceProfile>,
  pub wasm_manifest: Option<String>,
  pub deps: Vec<String>,
  pub env_allow: Vec<String>,
  pub env: Vec<(String, String)>,
  pub preopened_dirs: Vec<WasmWasiPreopenDir>,
  pub trust_keys: Vec<String>,
  pub allow_unsigned_wasm: bool,
  pub require_provenance: bool,
  pub provenance_builders: Vec<String>,
  pub provenance_build_types: Vec<String>,
  pub provenance_max_age_secs: Option<u64>,
  pub provenance_min_finished_on_unix_secs: Option<u64>,
  pub require_tuf: bool,
  pub tuf_state: Option<String>,
  pub tuf_targets_threshold: Option<usize>,
  pub listen: Option<String>,
  pub host: Option<String>,
  pub port: Option<u16>,
  pub variables: Vec<(String, String)>,
  pub secrets: Vec<(String, String)>,
  pub kv_store: Option<String>,
  pub blob_store: Option<String>,
  pub sql_databases: Vec<String>,
  pub otlp_endpoint: Option<String>,
  pub otlp_traces_endpoint: Option<String>,
  pub otlp_metrics_endpoint: Option<String>,
  pub otlp_logs_endpoint: Option<String>,
  pub otlp_headers: Vec<(String, String)>,
  pub otlp_service_name: Option<String>,
  pub otlp_allow_private_ips: bool,
  pub allow_loopback_http: bool,
  pub oci_username: Option<String>,
  pub oci_password_stdin: bool,
  pub oci_token_env: Option<String>,
  pub oci_ca_cert: Option<String>,
  pub oci_insecure_http: bool,
  pub oci_cache_dir: Option<String>,
}
#[derive(Debug, Clone, PartialEq)]
pub struct DevOptions {
  pub config: WorkerConfig,
  pub build: BuildRunOptions,
  pub plugins: Vec<String>,
  pub skip_build: bool,
  pub debounce_ms: u64,
  pub hmr_port: u16,
  pub hmr_port_explicit: bool,
  pub no_hmr: bool,
  pub strict_port: bool,
  pub open: Option<String>,
  pub clear_screen: bool,
  pub env: EnvLoadOptions,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
  pub path: String,
  pub build: BuildRunOptions,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub plugins: Vec<String>,
  pub trust_keys: Vec<String>,
  pub allow_unsigned_wasm: bool,
  pub json: bool,
  pub watch: bool,
  pub run: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoOptions {
  pub config_path: String,
  pub log_level: Option<String>,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub json: bool,
  pub graph: Option<GraphFormat>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
  pub path: String,
  pub extra_plugins: Vec<String>,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub json: bool,
  pub graph: Option<GraphFormat>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOptions {
  pub path: String,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub format: ConfigFormat,
  pub key: Option<String>,
  pub origins: bool,
  pub diff: Option<String>,
  pub reveal: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
  pub path: String,
  pub target: Option<String>,
  pub extra_plugins: Vec<String>,
  pub trust_keys: Vec<String>,
  pub allow_unsigned_wasm: bool,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub json: bool,
  pub fix: bool,
  pub dry_run: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOptions {
  pub out_secret: String,
  pub out_public: String,
  pub role: KeygenRole,
  pub out_trust_store: Option<String>,
  pub encrypt: bool,
  pub password_stdin: bool,
  pub force: bool,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInspectOptions {
  pub secret_key_path: String,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPublicKeyOptions {
  pub secret_key_path: String,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: Option<String>,
  pub force: bool,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPasswdOptions {
  pub secret_key_path: String,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub new_password_stdin: bool,
  pub out_path: Option<String>,
  pub force: bool,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAction {
  Inspect(KeyInspectOptions),
  PublicKey(KeyPublicKeyOptions),
  Passwd(KeyPasswdOptions),
}
impl KeyAction {
  pub const fn json(&self) -> bool {
    match self {
      Self::Inspect(o) => o.json,
      Self::PublicKey(o) => o.json,
      Self::Passwd(o) => o.json,
    }
  }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignWasmOptions {
  pub wasm_path: String,
  pub secret_key_path: String,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: Option<String>,
  pub plugin_name: Option<String>,
  pub manifest_path: Option<String>,
  pub not_before: Option<u64>,
  pub expires_at: Option<u64>,
  pub provenance: bool,
  pub provenance_out: Option<String>,
  pub builder_id: Option<String>,
  pub build_type: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectOptions {
  pub wasm_path: String,
  pub json: bool,
  pub wit: bool,
  pub manifest_path: Option<String>,
  pub check_link: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignLedgerOptions {
  pub ledger_path: String,
  pub secret_key_path: String,
  pub key_env: Option<String>,
  pub password_stdin: bool,
  pub out_path: Option<String>,
  pub origin: Option<String>,
  pub witness_keys: Vec<String>,
  pub witness_names: Vec<String>,
  pub witness_store: Option<String>,
  pub tile_dir: Option<String>,
  pub json: bool,
}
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyLedgerOptions {
  pub ledger_path: String,
  pub sig_path: Option<String>,
  pub trust_keys: Vec<String>,
  pub origin: Option<String>,
  pub min_witnesses: usize,
  pub witness_trust_keys: Vec<String>,
  pub max_witness_skew: Option<u64>,
  pub tile_dir: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyWasmOptions {
  pub wasm_path: String,
  pub sig_path: Option<String>,
  pub trust_keys: Vec<String>,
  pub plugin_name: Option<String>,
  pub manifest_path: Option<String>,
  pub provenance_path: Option<String>,
  pub builder_id: Option<String>,
  pub build_type: Option<String>,
  pub provenance_max_age_secs: Option<u64>,
  pub provenance_min_finished_on_unix_secs: Option<u64>,
  pub json: bool,
}
impl Default for DevOptions {
  fn default() -> Self {
    Self {
      config: Default::default(),
      build: Default::default(),
      plugins: vec![],
      skip_build: false,
      debounce_ms: DEFAULT_DEV_DEBOUNCE_MS,
      hmr_port: DEFAULT_DEV_HMR_PORT,
      hmr_port_explicit: false,
      no_hmr: false,
      strict_port: false,
      open: None,
      clear_screen: true,
      env: Default::default(),
    }
  }
}
impl Default for BuildOptions {
  fn default() -> Self {
    Self {
      path: crate::DEFAULT_CONFIG_PATH.into(),
      build: Default::default(),
      env: Default::default(),
      config_overrides: vec![],
      plugins: vec![],
      trust_keys: vec![],
      allow_unsigned_wasm: false,
      json: false,
      watch: false,
      run: false,
    }
  }
}
impl Default for DoctorOptions {
  fn default() -> Self {
    Self {
      path: crate::DEFAULT_CONFIG_PATH.into(),
      target: None,
      extra_plugins: vec![],
      trust_keys: vec![],
      allow_unsigned_wasm: false,
      env: Default::default(),
      config_overrides: vec![],
      json: false,
      fix: false,
      dry_run: false,
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAction {
  Compile { input_path: String, out_path: Option<String> },
  Inspect { path: String, json: bool },
  Validate { path: String, json: bool },
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciPushOptions {
  pub reference: String,
  pub wasm_path: String,
  pub manifest_path: Option<String>,
  pub sig_path: Option<String>,
  pub provenance_path: Option<String>,
  pub tuf_timestamp_path: Option<String>,
  pub tuf_snapshot_path: Option<String>,
  pub tuf_targets_path: Option<String>,
  pub annotations: Vec<(String, String)>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub json: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciPullOptions {
  pub reference: String,
  pub out_path: Option<String>,
  pub plugin_name: Option<String>,
  pub trust_keys: Vec<String>,
  pub allow_unsigned_wasm: bool,
  pub require_provenance: bool,
  pub provenance_builders: Vec<String>,
  pub provenance_build_types: Vec<String>,
  pub provenance_max_age_secs: Option<u64>,
  pub provenance_min_finished_on_unix_secs: Option<u64>,
  pub require_tuf: bool,
  pub tuf_state: Option<String>,
  pub tuf_targets_threshold: Option<usize>,
  pub tuf_timestamp_path: Option<String>,
  pub tuf_snapshot_path: Option<String>,
  pub tuf_targets_path: Option<String>,
  pub tuf_target_path: Option<String>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub cache_dir: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciLoginOptions {
  pub server: Option<String>,
  pub username: Option<String>,
  pub password_stdin: bool,
  pub token_env: Option<String>,
  pub ca_cert: Option<String>,
  pub insecure_http: bool,
  pub json: bool,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OciLogoutOptions {
  pub server: Option<String>,
  pub json: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciAction {
  Push(OciPushOptions),
  Pull(OciPullOptions),
  Login(OciLoginOptions),
  Logout(OciLogoutOptions),
}
impl OciAction {
  pub fn json(&self) -> bool {
    match self {
      Self::Push(o) => o.json,
      Self::Pull(o) => o.json,
      Self::Login(o) => o.json,
      Self::Logout(o) => o.json,
    }
  }
}
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CliAction {
  None,
  Output(String),
  Init(CreateArgs),
  New(CreateArgs),
  Add(AddArgs),
  Run(RunOptions),
  RunWasm(RunWasmOptions),
  Dev(Box<DevOptions>),
  Build(BuildOptions),
  Info(InfoOptions),
  Check(CheckOptions),
  Config(ConfigOptions),
  Doctor(DoctorOptions),
  Keygen(KeygenOptions),
  Key(KeyAction),
  SignWasm(SignWasmOptions),
  SignLedger(SignLedgerOptions),
  VerifyLedger(VerifyLedgerOptions),
  VerifyWasm(VerifyWasmOptions),
  Inspect(InspectOptions),
  Trust(TrustAction),
  Wit { version: String, world: String, out_path: Option<String> },
  Schema { service: Option<String>, schema_path: Option<String>, out_path: Option<String> },
  Manifest(ManifestAction),
  Oci(OciAction),
  Completions(Shell),
  ListCommands,
  External { name: String, args: Vec<String> },
}
pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
  parse_args_impl(args, base)
}
fn parse_args_impl<S: AsRef<str>>(args: &[S], base: WorkerConfig) -> Result<CliAction, CliError> {
  let Some(first) = args.first().map(AsRef::as_ref) else { return Ok(CliAction::Output(show_command_list())) };
  if first.starts_with('-') && first != "-" {
    let p = parse_for_spec(0, args)?;
    let false = p.fl("help") else { return Ok(CliAction::Output(show_command_list())) };
    let false = p.fl("version") else { return Ok(CliAction::Output(format!("cordis {CORDIS_VERSION}"))) };
    let false = p.fl("list") else { return Ok(CliAction::ListCommands) };
    return if p.pos.is_empty() { Ok(CliAction::None) } else { parse_args_impl(&p.pos, base) };
  }
  let Some(ci) = cmd_index(first) else {
    if is_valid_external_subcommand_name(first) {
      return Ok(CliAction::External { name: first.to_owned(), args: args[1..].iter().map(|s| s.as_ref().to_owned()).collect() });
    }
    return Err(unknown_cmd_err("", first));
  };
  let (spec, p) = (&CMD_SPECS[ci], parse_for_spec(ci, &args[1..])?);
  let false = p.fl("help") else {
    return Ok(CliAction::Output(p.pos.first().and_then(|sub| show_command_help(&format!("{} {sub}", spec.name))).or_else(|| show_command_help(spec.name)).unwrap_or_else(show_command_list)));
  };
  if let Some(sub) = p.pos.first().map(String::as_str)
    && let Some(allowed_opts) = subcommand_options(spec.name, sub)
  {
    let seen = p.flags | p.set_vals;
    for (oi, opt) in spec.options.iter().enumerate() {
      if (seen & (1u64 << oi)) != 0 && !allowed_opts.iter().any(|ao| ao.long == opt.long) {
        let mut owners = spec.subcommands.iter().copied().filter(|&sc| subcommand_options(spec.name, sc).is_some_and(|os| os.iter().any(|ao| ao.long == opt.long)));
        let msg = match (owners.next(), owners.next()) {
          (Some(only), None) => format!("`--{}` is only valid with `cordis {} {only}`", opt.long, spec.name),
          _ => {
            let valid: Vec<String> = allowed_opts.iter().map(|o| format!("--{}", o.long)).collect();
            format!("option `--{}` is not valid for `cordis {} {sub}` (valid options: {})", opt.long, spec.name, valid.join(", "))
          }
        };
        return Err(syn(&format!("{} {sub}", spec.name), msg));
      }
    }
  }
  let (c, path, graph) =
    (spec.name, || p.pos.first().map_or(base.path.as_str(), String::as_str).to_owned(), || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(spec.name, e))).transpose());
  let parse_ts = |flag: &str| p.opt(flag).map(|raw| raw.trim().parse::<u64>().map_err(|_| syn(c, format!("invalid timestamp `{raw}` for `--{flag}`")))).transpose();
  let key_env_opt = || -> Result<Option<String>, CliError> {
    if !p.fl("key-env") {
      return Ok(None);
    }
    let var = p.opt("key-env").unwrap_or(crate::DEFAULT_SIGNING_KEY_ENV).trim();
    ensure(!var.is_empty(), || syn(spec.name, "`--key-env` variable name cannot be empty"))?;
    Ok(Some(var.to_owned()))
  };
  let req_signing_key = || -> Result<(String, Option<String>), CliError> {
    let key = p.sopt("key");
    let key_env = key_env_opt()?;
    match (key, key_env) {
      (Some(_), Some(_)) => Err(syn(spec.name, "cannot use `--key` and `--key-env` together")),
      (Some(k), None) => Ok((k, None)),
      (None, Some(ev)) => Ok((String::new(), Some(ev))),
      (None, None) => Err(syn(spec.name, "missing required `--key <path>` or `--key-env [var]`")),
    }
  };
  let max_p = match c {
    "keygen" | "schema" => 0,
    "trust" | "oci" => 3,
    "manifest" | "help" | "key" => 2,
    _ => 1,
  };
  ensure(p.pos.len() <= max_p, || syn(c, format!("unexpected argument `{}`", p.pos[max_p])))?;
  match c {
    "help" => match (p.pos.first().map(String::as_str), p.pos.get(1).map(String::as_str)) {
      (None, _) => Ok(CliAction::Output(show_command_list())),
      (Some(cmd), None) => show_command_help(cmd).map(CliAction::Output).ok_or_else(|| unknown_cmd_err(c, cmd)),
      (Some(cmd), Some(sub)) => {
        let t = find_command(cmd).ok_or_else(|| unknown_cmd_err(c, cmd))?;
        show_command_help(&format!("{cmd} {sub}")).map(CliAction::Output).ok_or_else(|| {
          let msg = if t.subcommands.is_empty() {
            format!("command `{}` has no subcommands (unexpected argument `{sub}`)", t.name)
          } else {
            format_invalid_choice(&format!("unknown {} subcommand", t.name), sub, t.subcommands, "")
          };
          syn(c, msg)
        })
      }
    },
    "init" | "new" => {
      let (forced, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
      ensure(!(forced && ignore_existing), || syn(c, "cannot use `--force` and `--ignore-existing` together"))?;
      let (template, lang, from_git, branch, subdir) = (p.sopt("template"), p.sopt("lang"), p.sopt("from-git"), p.sopt("branch"), p.sopt("subdir"));
      ensure(!(from_git.is_some() && template.is_some()), || syn(c, "cannot use `--from-git` and `--template` together"))?;
      ensure(!(from_git.is_some() && lang.is_some()), || syn(c, "cannot use `--from-git` and `--lang` together"))?;
      ensure(!(from_git.is_none() && (branch.is_some() || subdir.is_some())), || syn(c, "`--branch` and `--subdir` require `--from-git <url>`"))?;
      let project = p.pos.first().cloned().or_else(|| (c == "init").then(|| ".".into()));
      let o = CreateArgs { project, template, lang, from_git, branch, subdir, yes: p.fl("yes"), forced, ignore_existing, git: p.fl("git"), dry_run: p.fl("dry-run") };
      Ok(if c == "init" { CliAction::Init(o) } else { CliAction::New(o) })
    }
    "add" => Ok(CliAction::Add(AddArgs {
      name: p.pos.first().cloned(),
      template: p.sopt("template"),
      lang: p.sopt("lang"),
      output: p.sopt("output"),
      file: p.sopt("file"),
      yes: p.fl("yes"),
      force: p.fl("force"),
      dry_run: p.fl("dry-run"),
    })),
    "run" => {
      const OCI_RUN_OPTS: &[&str] = &["username", "password-stdin", "token-env", "ca-cert", "insecure-http", "cache-dir"];
      if let Some(wasm_path) = p.pos.first().filter(|s| is_standalone_run_target(s)).cloned() {
        let is_oci = is_oci_target_ref(&wasm_path);
        const RUN_WASM_ALLOWED: &[&str] = &[
          "wasm-profile", "wasm-manifest", "dep", "env-allow", "env", "dir", "trust-key", "trust-store", "allow-unsigned-wasm", "require-provenance", "provenance-builder", "provenance-build-type",
          "provenance-max-age", "provenance-min-finished-on", "require-tuf", "tuf-state", "tuf-targets-threshold", "listen", "host", "port", "variable", "secret", "kv-store", "blob-store", "sql-db",
          "otlp-endpoint", "otlp-traces-endpoint", "otlp-metrics-endpoint", "otlp-logs-endpoint", "otlp-header", "otlp-service-name", "otlp-allow-private-ips", "allow-loopback-http", "username",
          "password-stdin", "token-env", "ca-cert", "insecure-http", "cache-dir", "help",
        ];
        let seen = p.flags | p.set_vals;
        for (oi, opt) in spec.options.iter().enumerate() {
          if (seen & (1u64 << oi)) != 0 {
            if !RUN_WASM_ALLOWED.contains(&opt.long) {
              return Err(syn(c, format!("option `--{}` is not supported when running a standalone `.wasm` component", opt.long)));
            }
            if !is_oci && OCI_RUN_OPTS.contains(&opt.long) {
              return Err(syn(c, format!("option `--{}` is only supported when running an `oci://` reference", opt.long)));
            }
          }
        }
        let wasm_manifest = {
          let mut manifests = p.vals_iter("wasm-manifest");
          let first = manifests.next().map(str::to_owned);
          ensure(manifests.next().is_none(), || syn(c, "`--wasm-manifest` can only be specified once when running a standalone `.wasm` component"))?;
          first
        };
        let wasm_profile = p.opt("wasm-profile").map(|pr| parse_wasi_profile(c, pr)).transpose()?.or(base.wasm_profile);
        let mut deps = base.wasm_deps;
        parse_wasm_dep_specs(c, p.vals_iter("dep"), &mut deps)?;
        let mut env_allow = base.env_allow;
        env_allow.extend(p.vals_iter("env-allow").map(str::to_owned));
        let mut env = Vec::new();
        parse_wasi_env_specs(c, p.vals_iter("env"), &mut env)?;
        let mut preopened_dirs = base.wasm_preopened_dirs;
        parse_wasi_dir_specs(c, p.vals_iter("dir"), &mut preopened_dirs)?;
        let trust_keys = p.trust_keys(base.trust_keys);
        let allow_unsigned_wasm = base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm");
        let require_provenance = base.require_provenance || p.fl("require-provenance");
        let mut provenance_builders = base.provenance_builders;
        push_non_empty_vals(c, "provenance-builder", p.vals_iter("provenance-builder"), &mut provenance_builders)?;
        let mut provenance_build_types = base.provenance_build_types;
        push_non_empty_vals(c, "provenance-build-type", p.vals_iter("provenance-build-type"), &mut provenance_build_types)?;
        let provenance_max_age_secs = parse_ts("provenance-max-age")?.or(base.provenance_max_age_secs);
        let provenance_min_finished_on_unix_secs = parse_ts("provenance-min-finished-on")?.or(base.provenance_min_finished_on_unix_secs);
        let require_tuf = base.require_tuf || p.fl("require-tuf");
        let tuf_targets_threshold = p.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.or(base.tuf_targets_threshold);
        let listen = match p.opt("listen") {
          Some(raw) => {
            let _ = parse_listen_addr(c, raw)?;
            Some(raw.trim().to_owned())
          }
          None => None,
        };
        let host = if p.fl("host") {
          Some(match p.opt("host") {
            Some(raw) => normalize_host_str(c, raw)?,
            None => "0.0.0.0".to_owned(),
          })
        } else {
          None
        };
        let port = p.opt("port").map(|raw| raw.trim().parse::<u16>().map_err(|_| syn(c, format!("invalid `--port` `{raw}`: expected 0..=65535")))).transpose()?;
        let mut variables = base.variables;
        parse_variable_specs(c, p.vals_iter("variable"), &mut variables)?;
        let mut secrets = base.secrets;
        parse_secret_specs(c, p.vals_iter("secret"), &mut secrets)?;
        let trim_opt = |flag: &str, msg: &str| p.opt(flag).map(|raw| Some(raw.trim()).filter(|t| !t.is_empty()).map(str::to_owned).ok_or_else(|| syn(c, msg))).transpose();
        let tuf_state = trim_opt("tuf-state", "`--tuf-state` requires a non-empty file path")?.or(base.tuf_state);
        let kv_store = trim_opt("kv-store", "`--kv-store` requires a non-empty path")?.or(base.kv_store);
        let blob_store = trim_opt("blob-store", "`--blob-store` requires a non-empty path")?.or(base.blob_store);
        let mut sql_databases = base.sql_databases;
        parse_sql_db_specs(c, p.vals_iter("sql-db"), &mut sql_databases)?;
        let otlp_endpoint = trim_opt("otlp-endpoint", "`--otlp-endpoint` requires a non-empty URL")?.or(base.otlp_endpoint);
        let otlp_traces_endpoint = trim_opt("otlp-traces-endpoint", "`--otlp-traces-endpoint` requires a non-empty URL")?.or(base.otlp_traces_endpoint);
        let otlp_metrics_endpoint = trim_opt("otlp-metrics-endpoint", "`--otlp-metrics-endpoint` requires a non-empty URL")?.or(base.otlp_metrics_endpoint);
        let otlp_logs_endpoint = trim_opt("otlp-logs-endpoint", "`--otlp-logs-endpoint` requires a non-empty URL")?.or(base.otlp_logs_endpoint);
        let mut otlp_headers = base.otlp_headers;
        parse_otlp_header_specs(c, p.vals_iter("otlp-header"), &mut otlp_headers)?;
        let otlp_service_name = trim_opt("otlp-service-name", "`--otlp-service-name` requires a non-empty service name")?.or(base.otlp_service_name);
        let otlp_allow_private_ips = base.otlp_allow_private_ips || p.fl("otlp-allow-private-ips");
        let allow_loopback_http = base.allow_loopback_http || p.fl("allow-loopback-http");
        let oci_username = p.sopt("username");
        let oci_password_stdin = p.fl("password-stdin");
        let oci_token_env = trim_opt("token-env", "`--token-env` requires a non-empty environment variable name")?;
        let oci_ca_cert = p.sopt("ca-cert");
        let oci_insecure_http = p.fl("insecure-http");
        let oci_cache_dir = p.sopt("cache-dir");
        return Ok(CliAction::RunWasm(RunWasmOptions {
          wasm_path,
          guest_args: p.guest_args,
          wasm_profile,
          wasm_manifest,
          deps,
          env_allow,
          env,
          preopened_dirs,
          trust_keys,
          allow_unsigned_wasm,
          require_provenance,
          provenance_builders,
          provenance_build_types,
          provenance_max_age_secs,
          provenance_min_finished_on_unix_secs,
          require_tuf,
          tuf_state,
          tuf_targets_threshold,
          listen,
          host,
          port,
          variables,
          secrets,
          kv_store,
          blob_store,
          sql_databases,
          otlp_endpoint,
          otlp_traces_endpoint,
          otlp_metrics_endpoint,
          otlp_logs_endpoint,
          otlp_headers,
          otlp_service_name,
          otlp_allow_private_ips,
          allow_loopback_http,
          oci_username,
          oci_password_stdin,
          oci_token_env,
          oci_ca_cert,
          oci_insecure_http,
          oci_cache_dir,
        }));
      }
      let seen = p.flags | p.set_vals;
      for (oi, opt) in spec.options.iter().enumerate() {
        if (seen & (1u64 << oi)) != 0 && OCI_RUN_OPTS.contains(&opt.long) {
          return Err(syn(c, format!("option `--{}` is only supported when running an `oci://` reference", opt.long)));
        }
      }
      ensure(p.vals_iter("env").next().is_none(), || syn(c, "option `--env` is only supported when running a standalone `.wasm` component"))?;
      let env = p.env(c)?;
      let mut config = apply_worker(c, &p, base)?;
      config.env = env.clone();
      Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
    }
    "dev" => {
      let (env, mut config) = (p.env(c)?, apply_worker(c, &p, base)?);
      (config.watch, config.env) = (true, env.clone());
      let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| v.parse().map_err(|_| syn(c, format!("invalid debounce `{v}`"))))?;
      let hmr_opt = p.opt("hmr-port");
      let hmr_port = hmr_opt.map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| v.parse().map_err(|_| syn(c, format!("invalid hmr-port `{v}`"))))?;
      let no_clear = p.fl("no-clear-screen");
      ensure(!(p.fl("clear-screen") && no_clear), || syn(c, "cannot use `--clear-screen` and `--no-clear-screen` together"))?;
      let open = p.fl("open").then(|| validate_open_path(p.opt("open").unwrap_or("")).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
      let (build, plugins, skip_build, no_hmr, strict_port) = (p.build_opts(c)?, p.list("plugin"), p.fl("skip-build"), p.fl("no-hmr"), p.fl("strict-port"));
      Ok(CliAction::Dev(Box::new(DevOptions {
        config,
        build,
        plugins,
        skip_build,
        debounce_ms,
        hmr_port,
        hmr_port_explicit: hmr_opt.is_some(),
        no_hmr,
        strict_port,
        open,
        clear_screen: !no_clear,
        env,
      })))
    }
    "build" => {
      let (json, watch, run) = (p.fl("json"), p.fl("watch"), p.fl("run"));
      ensure(!(json && watch && run), || syn(c, "cannot use `--json` with `--watch` and `--run` together"))?;
      ensure(!(json && run), || syn(c, "cannot use `--json` with `--run` (`--json` requires machine-readable stdout while `--run` runs the app)"))?;
      let (path, env, build, config_overrides, plugins, trust_keys) =
        (path(), p.env(c)?, p.build_opts(c)?, p.merge_overrides(base.config_overrides, c)?, p.list("plugin"), p.trust_keys(base.trust_keys));
      Ok(CliAction::Build(BuildOptions { path, build, env, config_overrides, plugins, trust_keys, allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"), json, watch, run }))
    }
    "info" => {
      let (config_path, env, log_level, config_overrides, graph) = (path(), p.env(c)?, p.sopt("log-level").or(base.log_level), p.merge_overrides(base.config_overrides, c)?, graph()?);
      Ok(CliAction::Info(InfoOptions { config_path, log_level, env, config_overrides, json: p.fl("json"), graph }))
    }
    "check" => {
      let (path, env, extra_plugins, config_overrides, graph) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.merge_overrides(base.config_overrides, c)?, graph()?);
      Ok(CliAction::Check(CheckOptions { path, extra_plugins, env, config_overrides, json: p.fl("json"), graph }))
    }
    "config" => {
      let (path, env, config_overrides) = (path(), p.env(c)?, p.merge_overrides(base.config_overrides, c)?);
      let format = p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      Ok(CliAction::Config(ConfigOptions { path, env, config_overrides, format, key: p.sopt("key"), origins: p.fl("origins"), diff: p.sopt("diff"), reveal: p.fl("reveal") }))
    }
    "doctor" => {
      let (fix, dry_run, json, allow_unsigned_wasm) = (p.fl("fix"), p.fl("dry-run"), p.fl("json"), base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"));
      ensure(!dry_run || fix, || syn(c, "`--dry-run` requires `--fix`"))?;
      let target = p.opt("target").map(|t| validate_wasm_build_target(t).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
      let (path, env, extra_plugins, trust_keys, config_overrides) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.trust_keys(base.trust_keys), p.merge_overrides(base.config_overrides, c)?);
      Ok(CliAction::Doctor(DoctorOptions { path, target, extra_plugins, trust_keys, allow_unsigned_wasm, env, config_overrides, json, fix, dry_run }))
    }
    "keygen" => {
      let role = p.opt("role").map(|r| KeygenRole::parse(r).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      let (out_secret, out_public) = (p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(), p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into());
      let (encrypt, password_stdin) = (p.fl("encrypt"), p.fl("password-stdin"));
      Ok(CliAction::Keygen(KeygenOptions {
        out_secret,
        out_public,
        role,
        out_trust_store: p.sopt("out-trust-store"),
        encrypt: encrypt || password_stdin,
        password_stdin,
        force: p.fl("force"),
        json: p.fl("json"),
      }))
    }
    "key" => {
      let sub = p.req(c, 0, "missing subcommand (`inspect`, `public-key`, or `passwd`)")?;
      let pos_key = p.pos.get(1).cloned();
      let opt_key = p.sopt("key");
      let key_env = key_env_opt()?;
      let (secret_key_path, key_env) = match (pos_key, opt_key, key_env) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => return Err(syn(c, "cannot specify both positional <path> and `--key`/`--key-env`")),
        (None, Some(_), Some(_)) => return Err(syn(c, "cannot use `--key` and `--key-env` together")),
        (Some(k), None, None) | (None, Some(k), None) => (k, None),
        (None, None, Some(ev)) => (String::new(), Some(ev)),
        (None, None, None) => return Err(syn(c, "missing required secret key (pass <path>, `--key <path>`, or `--key-env [var]`)")),
      };
      let (password_stdin, new_password_stdin, out_path, force, json) = (p.fl("password-stdin"), p.fl("new-password-stdin"), p.sopt("out"), p.fl("force"), p.fl("json"));
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      ensure(!(secret_key_path == "-" && new_password_stdin), || syn(c, "cannot use `--key -` and `--new-password-stdin` together"))?;
      ensure(!(password_stdin && new_password_stdin), || syn(c, "cannot use `--password-stdin` and `--new-password-stdin` together"))?;
      Ok(CliAction::Key(match sub.as_str() {
        "inspect" => KeyAction::Inspect(KeyInspectOptions { secret_key_path, key_env, password_stdin, json }),
        "public-key" => KeyAction::PublicKey(KeyPublicKeyOptions { secret_key_path, key_env, password_stdin, out_path, force, json }),
        "passwd" => {
          ensure(out_path.is_some() || (key_env.is_none() && secret_key_path != "-"), || syn(c, "`key passwd` requires `--out <path>` when reading key from stdin or `--key-env`"))?;
          KeyAction::Passwd(KeyPasswdOptions { secret_key_path, key_env, password_stdin, new_password_stdin, out_path, force, json })
        }
        other => return Err(syn(c, format_invalid_choice("unknown key subcommand", other, spec.subcommands, ""))),
      }))
    }
    "sign-wasm" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      let (secret_key_path, key_env) = req_signing_key()?;
      let password_stdin = p.fl("password-stdin");
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      let (not_before, expires_at) = (parse_ts("not-before")?, parse_ts("expires-at")?);
      if let (Some(nb), Some(exp)) = (not_before, expires_at) {
        ensure(nb <= exp, || syn(c, format!("invalid validity window: `--not-before` ({nb}) cannot exceed `--expires-at` ({exp})")))?;
      }
      let provenance_out = p.sopt("provenance-out");
      let provenance = p.fl("provenance") || provenance_out.is_some();
      Ok(CliAction::SignWasm(SignWasmOptions {
        wasm_path,
        secret_key_path,
        key_env,
        password_stdin,
        out_path: p.sopt("out"),
        plugin_name: p.sopt("plugin-name"),
        manifest_path: p.sopt("manifest"),
        not_before,
        expires_at,
        provenance,
        provenance_out,
        builder_id: p.sopt("builder-id"),
        build_type: p.sopt("build-type"),
        json: p.fl("json"),
      }))
    }
    "inspect" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      Ok(CliAction::Inspect(InspectOptions { wasm_path, json: p.fl("json"), wit: p.fl("wit"), manifest_path: p.sopt("manifest"), check_link: p.fl("check-link") }))
    }
    "sign-ledger" => {
      let ledger_path = p.req(c, 0, "missing required <ledger> path")?;
      let (secret_key_path, key_env) = req_signing_key()?;
      let password_stdin = p.fl("password-stdin");
      ensure(!(secret_key_path == "-" && password_stdin), || syn(c, "cannot use `--key -` and `--password-stdin` together"))?;
      let witness_keys = p.list("witness-key");
      let witness_names = p.list("witness-name");
      let witness_store = p.sopt("witness-store");
      ensure(witness_names.is_empty() || witness_names.len() == witness_keys.len(), || syn(c, "`--witness-name` count must match `--witness-key` count"))?;
      ensure(witness_store.is_none() || !witness_keys.is_empty(), || syn(c, "`--witness-store` requires at least one `--witness-key <path>`"))?;
      Ok(CliAction::SignLedger(SignLedgerOptions {
        ledger_path,
        secret_key_path,
        key_env,
        password_stdin,
        out_path: p.sopt("out"),
        origin: p.sopt("origin"),
        witness_keys,
        witness_names,
        witness_store,
        tile_dir: p.sopt("tile-dir"),
        json: p.fl("json"),
      }))
    }
    "verify-ledger" => {
      let min_witnesses = p.opt("min-witnesses").map_or(Ok(0), |raw| raw.trim().parse::<usize>().map_err(|_| syn(c, format!("invalid integer `{raw}` for `--min-witnesses`"))))?;
      let max_witness_skew = p.opt("max-witness-skew").map(|raw| raw.trim().parse::<u64>().map_err(|_| syn(c, format!("invalid integer `{raw}` for `--max-witness-skew`")))).transpose()?;
      Ok(CliAction::VerifyLedger(VerifyLedgerOptions {
        ledger_path: p.req(c, 0, "missing required <ledger> path")?,
        sig_path: p.sopt("sig"),
        trust_keys: p.trust_keys(Vec::new()),
        origin: p.sopt("origin"),
        min_witnesses,
        witness_trust_keys: p.list("witness-trust-key"),
        max_witness_skew,
        tile_dir: p.sopt("tile-dir"),
        json: p.fl("json"),
      }))
    }
    "verify-wasm" => {
      let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
      Ok(CliAction::VerifyWasm(VerifyWasmOptions {
        wasm_path,
        sig_path: p.sopt("sig"),
        trust_keys: p.trust_keys(Vec::new()),
        plugin_name: p.sopt("plugin-name"),
        manifest_path: p.sopt("manifest"),
        provenance_path: p.sopt("provenance"),
        builder_id: p.sopt("builder-id"),
        build_type: p.sopt("build-type"),
        provenance_max_age_secs: parse_ts("provenance-max-age")?,
        provenance_min_finished_on_unix_secs: parse_ts("provenance-min-finished-on")?,
        json: p.fl("json"),
      }))
    }
    "trust" => {
      let sub = p.req(c, 0, "missing subcommand (`inspect`, `init`, `add`, `revoke`, `rotate`, `apply`, `delegate-add`, `delegate-remove`, or `delegate-clear`)")?;
      let store_path = p.req(c, 1, "missing required <store> path")?;
      let json = p.fl("json");
      let (not_before, key_expires_at, expires_at, now) = (parse_ts("not-before")?, parse_ts("key-expires-at")?, parse_ts("expires-at")?, parse_ts("now")?);
      let key_env = key_env_opt()?;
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
          ensure(!((root_key_path.as_deref() == Some("-") || new_root_key_path.as_deref() == Some("-")) && password_stdin), || {
            syn(c, "cannot combine stdin secret key (`-`) with `--password-stdin`")
          })?;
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
              syn(c, "cannot specify both `--path` and `--hash-prefix` together")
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
    "wit" => {
      ensure(p.pos.first().is_none_or(|sub| sub == "export"), || syn(c, format_invalid_choice("unknown wit subcommand", &p.pos[0], spec.subcommands, "")))?;
      let world = p.opt("world").map(|w| validate_wit_world(w).map_err(|e| syn(c, e))).transpose()?.unwrap_or(DEFAULT_WIT_WORLD);
      let default_ver = match world {
        "wasi-http" => DEFAULT_WASI_HTTP_WIT_VERSION,
        "wasi-cloud" | "wasi-messaging-handler" => DEFAULT_WASI_CLOUD_WIT_VERSION,
        _ => DEFAULT_WIT_VERSION,
      };
      let version = resolve_wit_contract_for_world(p.opt("version").unwrap_or(default_ver), world).map_err(|e| syn(c, e))?.0.into();
      Ok(CliAction::Wit { version, world: world.into(), out_path: p.sopt("out") })
    }
    "schema" => {
      let (service, schema_path) = (p.sopt("service"), p.sopt("schema"));
      ensure(!(service.is_some() && schema_path.is_some()), || syn(c, "--service and --schema cannot be used together"))?;
      Ok(CliAction::Schema { service, schema_path, out_path: p.sopt("out") })
    }
    "manifest" => {
      let (sub, mp, json) = (p.req(c, 0, "missing subcommand (`compile`, `inspect`, or `validate`)")?, p.req(c, 1, "missing required <path>")?, p.fl("json"));
      Ok(CliAction::Manifest(match sub.as_str() {
        "compile" => ManifestAction::Compile { input_path: mp, out_path: p.sopt("out") },
        "inspect" => ManifestAction::Inspect { path: mp, json },
        "validate" => ManifestAction::Validate { path: mp, json },
        o => return Err(syn(c, format_invalid_choice("unknown manifest subcommand", o, spec.subcommands, ""))),
      }))
    }
    "oci" => {
      let sub = p.req(c, 0, "missing subcommand (`push`, `pull`, `login`, or `logout`)")?;
      let token_env = p
        .opt("token-env")
        .map(|raw| -> Result<String, CliError> {
          let t = raw.trim();
          ensure(!t.is_empty(), || syn(c, "`--token-env` variable name cannot be empty"))?;
          Ok(t.to_owned())
        })
        .transpose()?;
      let (username, password_stdin, ca_cert, insecure_http, json) = (p.sopt("username"), p.fl("password-stdin"), p.sopt("ca-cert"), p.fl("insecure-http"), p.fl("json"));
      ensure(!(password_stdin && token_env.is_some()), || syn(c, "cannot use `--password-stdin` and `--token-env` together"))?;
      ensure(!password_stdin || username.as_deref().is_some_and(|u| !u.trim().is_empty()), || syn(c, "`--password-stdin` requires a non-empty `--username <user>`"))?;
      Ok(CliAction::Oci(match sub.as_str() {
        "push" => {
          let reference = p.req(c, 1, "missing required OCI <reference>")?;
          let wasm_path = p.req(c, 2, "missing required <wasm_path>")?;
          let mut annotations = Vec::new();
          for raw in p.vals_iter("annotation") {
            let Some((k, v)) = raw.split_once('=') else {
              return Err(syn(c, format!("invalid `--annotation` `{raw}`: expected `key=value`")));
            };
            let k = k.trim();
            ensure(!k.is_empty(), || syn(c, format!("invalid `--annotation` `{raw}`: key cannot be empty")))?;
            annotations.push((k.to_owned(), v.to_owned()));
          }
          OciAction::Push(OciPushOptions {
            reference,
            wasm_path,
            manifest_path: p.sopt("manifest"),
            sig_path: p.sopt("sig"),
            provenance_path: p.sopt("provenance"),
            tuf_timestamp_path: p.sopt("tuf-timestamp"),
            tuf_snapshot_path: p.sopt("tuf-snapshot"),
            tuf_targets_path: p.sopt("tuf-targets"),
            annotations,
            username,
            password_stdin,
            token_env,
            ca_cert,
            insecure_http,
            json,
          })
        }
        "pull" => {
          let reference = p.req(c, 1, "missing required OCI <reference>")?;
          ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
          let mut provenance_builders = base.provenance_builders;
          let mut provenance_build_types = base.provenance_build_types;
          push_non_empty_vals(c, "provenance-builder", p.vals_iter("provenance-builder"), &mut provenance_builders)?;
          push_non_empty_vals(c, "provenance-build-type", p.vals_iter("provenance-build-type"), &mut provenance_build_types)?;
          let provenance_max_age_secs = parse_ts("provenance-max-age")?.or(base.provenance_max_age_secs);
          let provenance_min_finished_on_unix_secs = parse_ts("provenance-min-finished-on")?.or(base.provenance_min_finished_on_unix_secs);
          let tuf_targets_threshold = p.opt("tuf-targets-threshold").map(|raw| posint(c, "tuf-targets-threshold", raw)).transpose()?.or(base.tuf_targets_threshold);
          OciAction::Pull(OciPullOptions {
            reference,
            out_path: p.sopt("out"),
            plugin_name: p.sopt("plugin-name"),
            trust_keys: p.trust_keys(base.trust_keys),
            allow_unsigned_wasm: base.allow_unsigned_wasm | p.fl("allow-unsigned-wasm"),
            require_provenance: base.require_provenance | p.fl("require-provenance"),
            provenance_builders,
            provenance_build_types,
            provenance_max_age_secs,
            provenance_min_finished_on_unix_secs,
            require_tuf: base.require_tuf | p.fl("require-tuf"),
            tuf_state: p.sopt("tuf-state").or(base.tuf_state),
            tuf_targets_threshold,
            tuf_timestamp_path: p.sopt("tuf-timestamp"),
            tuf_snapshot_path: p.sopt("tuf-snapshot"),
            tuf_targets_path: p.sopt("tuf-targets"),
            tuf_target_path: p.sopt("tuf-target-path"),
            username,
            password_stdin,
            token_env,
            ca_cert,
            insecure_http,
            cache_dir: p.sopt("cache-dir"),
            json,
          })
        }
        "login" => {
          ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
          OciAction::Login(OciLoginOptions { server: p.pos.get(1).cloned(), username, password_stdin, token_env, ca_cert, insecure_http, json })
        }
        "logout" => {
          ensure(p.pos.len() <= 2, || syn(c, format!("unexpected argument `{}`", p.pos[2])))?;
          OciAction::Logout(OciLogoutOptions { server: p.pos.get(1).cloned(), json })
        }
        other => return Err(syn(c, format_invalid_choice("unknown oci subcommand", other, spec.subcommands, ""))),
      }))
    }
    "completions" => {
      let sh = p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?;
      Ok(CliAction::Completions(Shell::parse(&sh).map_err(|_| syn(c, format_invalid_choice("unsupported shell", &sh, spec.subcommands, "")))?))
    }
    _ => Ok(CliAction::None),
  }
}
pub fn unknown_cmd_err(ctx: &str, cmd: &str) -> CliError {
  syn(ctx, format_invalid_choice("unknown command", cmd, &CMD_SPECS[1..].iter().map(|s| s.name).collect::<Vec<_>>(), ""))
}

mod helpers;
use helpers::{
  apply_worker, format_invalid_choice, parse_for_spec, parse_otlp_header_specs, parse_secret_specs, parse_sql_db_specs, parse_variable_specs, parse_wasi_dir_specs, parse_wasi_env_specs,
  parse_wasi_profile, parse_wasm_dep_specs, posint, push_non_empty_vals,
};
pub use helpers::{find_external_subcommand, find_external_subcommand_in_path, format_installed_commands, list_external_subcommands, list_external_subcommands_in_path, parse_wasi_dir_spec};
pub(crate) use helpers::{normalize_host_str, normalize_wasi_guest_path, parse_listen_addr, validate_wasi_dir_paths};
