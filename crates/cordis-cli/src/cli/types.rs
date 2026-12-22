use crate::Shell;
use crate::config::{EnvLoadOptions, WorkerConfig};

/// Package version reported by `cordis --version`.
pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Resolved execution plan produced by parsing CLI arguments through `crates/cordis-cli`.
#[derive(Debug, Clone, PartialEq)]
pub enum CliAction {
    /// Immediate text output (e.g. `--version` or `help`) with exit code 0.
    Output(String),
    /// Initialize a Cordis project in the current or specified directory (`cordis init [dir]`).
    Init(ScaffoldActionOptions),
    /// Create a new Cordis application or WASM plugin project (`cordis new [name]`).
    New(ScaffoldActionOptions),
    /// Run a Cordis application (either supervised or `--in-process`).
    Run(Box<RunOptions>),
    /// Compile declared WASM plugin sources (`cordis build [path]`).
    Build(BuildOptions),
    /// Build, boot `NativeRuntime` in watch mode, and live-rebuild WASM plugin sources (`cordis dev [path]`).
    Dev(Box<DevOptions>),
    /// Print runtime environment and configuration summary (`cordis info`).
    Info(InfoOptions),
    /// Validate a Cordis configuration file (`cordis check [path]`).
    Check(CheckOptions),
    /// Inspect effective merged configuration (`cordis config [path]`).
    Config(ConfigOptions),
    /// Run non-destructive local diagnostics (`cordis doctor [path]`).
    Doctor(DoctorOptions),
    /// Generate a FIPS 204 ML-DSA-65 signing keypair (`cordis keygen`).
    Keygen(KeygenOptions),
    /// Sign a `.wasm` plugin artifact with an ML-DSA-65 secret key (`cordis sign-wasm <wasm>`).
    SignWasm(SignWasmOptions),
    /// Sign an `IntegrityLedger` file with an ML-DSA-65 secret key (`cordis sign-ledger <ledger>`).
    SignLedger(SignLedgerOptions),
    /// Verify a `.wasm` plugin artifact against its detached `.wasm.sig` signature (`cordis verify-wasm <wasm>`).
    VerifyWasm(VerifyWasmOptions),
    /// Export the embedded `cordis:plugin` WIT contract (`cordis wit [--version <0.2.0|0.1.0>] [--out <path>]`).
    Wit(WitOptions),
    /// Export Draft 2020-12 JSON Schema for `cordis.yml` or a built-in service (`cordis schema [--out <path>] [--service <name>]`).
    Schema(SchemaOptions),
    /// Compile, inspect, or validate binary `.postcard` WASM plugin manifests (`cordis manifest ...`).
    Manifest(ManifestAction),
    /// Emit a shell completion script (`cordis completions <shell>`).
    Completions(Shell),
    /// No-op invocation (e.g. bare `cordis` with no flags).
    None,
}

/// Resolved options for the `cordis init [dir]` and `cordis new [name]` commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScaffoldActionOptions {
    pub target: Option<String>,
    pub template: Option<String>,
    pub yes: bool,
    pub forced: bool,
    pub git: bool,
    pub dry_run: bool,
}

impl ScaffoldActionOptions {
    /// Converts these CLI options into [`create_cordis::CreateArgs`].
    pub fn to_create_args(&self) -> create_cordis::CreateArgs {
        create_cordis::CreateArgs {
            dry_run: self.dry_run,
            forced: self.forced,
            ignore_existing: false,
            git: self.git,
            help: false,
            template: self.template.clone(),
            version: false,
            yes: self.yes,
            project: self.target.clone(),
        }
    }
}

/// Resolved options for the `cordis run [url]` command.
#[derive(Debug, Clone, PartialEq)]
pub struct RunOptions {
    pub config: WorkerConfig,
    pub in_process: bool,
    pub env: EnvLoadOptions,
}

/// Resolved options for the `cordis build [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOptions {
    pub path: String,
    pub release: bool,
    pub target: String,
    pub world: Option<String>,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
    pub env: EnvLoadOptions,
}

/// Resolved options for the `cordis dev [path]` command.
#[derive(Debug, Clone, PartialEq)]
pub struct DevOptions {
    pub config: WorkerConfig,
    pub release: bool,
    pub target: String,
    pub world: Option<String>,
    pub debounce_ms: u64,
    pub hmr_port: u16,
    pub jobs: Option<usize>,
    pub sign_key: Option<String>,
    pub watch_ignore: Vec<String>,
    pub watch_extensions: Vec<String>,
    pub env: EnvLoadOptions,
}

/// Output format for `--graph [format:string]` on `cordis info` and `cordis check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphFormat {
    /// Graphviz DOT format (`dot`).
    Dot,
    /// Mermaid flowchart format (`mermaid`).
    Mermaid,
    /// JSON format serialized via `sonic-rs` (`json`).
    Json,
    /// Binary `postcard` format encoded via `cordis_core::encode_postcard` (`postcard`).
    Postcard,
}

impl GraphFormat {
    /// Parses a `--graph` format string (`dot`, `mermaid`, `json`, or `postcard`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dot" => Ok(Self::Dot),
            "mermaid" => Ok(Self::Mermaid),
            "json" => Ok(Self::Json),
            "postcard" => Ok(Self::Postcard),
            other => Err(format!(
                "unsupported --graph format \"{other}\" (expected one of: dot, mermaid, json, postcard)"
            )),
        }
    }

    /// Returns the canonical lowercase CLI name for this graph format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Mermaid => "mermaid",
            Self::Json => "json",
            Self::Postcard => "postcard",
        }
    }
}

/// Resolved options for the `cordis info [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoOptions {
    pub config_path: String,
    pub log_level: Option<String>,
    pub env: EnvLoadOptions,
    pub json: bool,
    pub graph: Option<GraphFormat>,
}

/// Resolved options for the `cordis check [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
    pub path: String,
    pub extra_plugins: Vec<String>,
    pub env: EnvLoadOptions,
    pub json: bool,
    pub graph: Option<GraphFormat>,
}

/// Output format for `cordis config --format <yaml|json|postcard>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// YAML output formatted via `cordis_include::dump_yaml` (default).
    Yaml,
    /// JSON output serialized via `sonic-rs`.
    Json,
    /// Binary `postcard` output encoded via `cordis_spec::encode_wire`.
    Postcard,
}

impl ConfigFormat {
    /// Parses a `--format` string (`yaml`, `json`, or `postcard`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "yaml" | "yml" => Ok(Self::Yaml),
            "json" => Ok(Self::Json),
            "postcard" => Ok(Self::Postcard),
            other => Err(format!(
                "unsupported --format value \"{other}\" (expected one of: yaml, json, postcard)"
            )),
        }
    }

    /// Returns the canonical lowercase CLI name for this config format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Yaml => "yaml",
            Self::Json => "json",
            Self::Postcard => "postcard",
        }
    }
}

/// Resolved options for the `cordis config [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigOptions {
    pub path: String,
    pub env: EnvLoadOptions,
    pub format: ConfigFormat,
    pub key: Option<String>,
    pub diff: Option<String>,
    pub show_origin: bool,
    pub show_secrets: bool,
}

/// Resolved options for the `cordis doctor [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    pub path: String,
    pub extra_plugins: Vec<String>,
    pub env: EnvLoadOptions,
    pub allow_unsigned_wasm: bool,
    pub allow_unsigned_ledger: bool,
    pub trust_keys: Vec<String>,
    pub ledgers: Vec<String>,
    pub json: bool,
}

/// Resolved options for the `cordis keygen` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenOptions {
    pub out_secret: String,
    pub out_public: String,
    pub force: bool,
}

/// Resolved options for the `cordis sign-wasm <wasm>` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignWasmOptions {
    pub wasm_path: String,
    pub secret_key_path: String,
    pub out_path: Option<String>,
    pub plugin_name: Option<String>,
}

/// Resolved options for the `cordis sign-ledger <ledger>` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignLedgerOptions {
    pub ledger_path: String,
    pub secret_key_path: String,
    pub out_path: Option<String>,
}

/// Resolved options for the `cordis verify-wasm <wasm>` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyWasmOptions {
    pub wasm_path: String,
    pub sig_path: Option<String>,
    pub trust_keys: Vec<String>,
    pub plugin_name: Option<String>,
}

/// Resolved options for the `cordis wit` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitOptions {
    pub out_path: Option<String>,
    pub version: String,
}

/// Resolved options for the `cordis schema` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaOptions {
    pub out_path: Option<String>,
    pub service: Option<String>,
}

/// Resolved subcommand action for `cordis manifest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAction {
    /// Compile a JSON manifest (parsed with `sonic-rs`) into a validated binary `.postcard` sidecar.
    Compile(ManifestCompileOptions),
    /// Inspect an existing `.postcard` (or explicit `.json`) plugin manifest.
    Inspect(ManifestInspectOptions),
    /// Validate an existing `.postcard` (or explicit `.json`) plugin manifest.
    Validate(ManifestValidateOptions),
}

/// Resolved options for `cordis manifest compile <input>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestCompileOptions {
    pub input_path: String,
    pub out_path: Option<String>,
}

/// Resolved options for `cordis manifest inspect <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestInspectOptions {
    pub path: String,
    pub json: bool,
}

/// Resolved options for `cordis manifest validate <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestValidateOptions {
    pub path: String,
    pub json: bool,
}
