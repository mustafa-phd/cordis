use super::*;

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
  pub secrets: Vec<(String, crate::CliSecretValue)>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOptions {
  pub path: String,
  pub env: EnvLoadOptions,
  pub config_overrides: Vec<(String, String)>,
  pub plugins: Vec<String>,
  pub filter: Option<String>,
  pub jobs: Option<usize>,
  pub no_fail_fast: bool,
  pub json: bool,
}

impl Default for TestOptions {
  fn default() -> Self {
    Self { path: crate::DEFAULT_CONFIG_PATH.into(), env: Default::default(), config_overrides: vec![], plugins: vec![], filter: None, jobs: None, no_fail_fast: false, json: false }
  }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAction {
  Compile { input_path: String, out_path: Option<String> },
  Inspect { path: String, json: bool },
  Validate { path: String, json: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreAction {
  KvList { store_path: String, bucket: String, prefix: Option<String>, json: bool },
  KvGet { store_path: String, bucket: String, key: String, out_path: Option<String>, json: bool },
  KvSet { store_path: String, bucket: String, key: String, value: Option<String>, file: Option<String>, ttl_ms: Option<u64>, json: bool },
  KvDelete { store_path: String, bucket: String, key: String, json: bool },
  BlobList { store_dir: String, container: Option<String>, json: bool },
  BlobGet { store_dir: String, container: String, object: String, out_path: Option<String>, json: bool },
  BlobPut { store_dir: String, container: String, object: String, value: Option<String>, file: Option<String>, json: bool },
  BlobDelete { store_dir: String, container: String, object: Option<String>, json: bool },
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
  Test(TestOptions),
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
  Store(StoreAction),
  Completions(Shell),
  ListCommands,
  External { name: String, args: Vec<String> },
}
