use cordis_core::lock::lock;
use std::sync::{Arc, Mutex};

use crate::{
    Argv, ArgvInput, Cli, CliConfig, CliError, CliSyntaxError, CommandConfig, CommandHandle, Input,
    OptionConfig, ParamType, SUPPORTED_SHELLS, Shell, Value, generate_completions,
};
use cordis_logger::{LogLevelFilter, OutputFormat};

use crate::config::{
    DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_WASM_BUILD_TARGET, EnvLoadOptions, WorkerConfig,
    validate_log_rotate_spec,
};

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
    /// Run non-destructive local diagnostics (`cordis doctor [path]`).
    Doctor(DoctorOptions),
    /// Generate a FIPS 204 ML-DSA-65 signing keypair (`cordis keygen`).
    Keygen(KeygenOptions),
    /// Sign a `.wasm` plugin artifact with an ML-DSA-65 secret key (`cordis sign-wasm <wasm>`).
    SignWasm(SignWasmOptions),
    /// Verify a `.wasm` plugin artifact against its detached `.wasm.sig` signature (`cordis verify-wasm <wasm>`).
    VerifyWasm(VerifyWasmOptions),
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
    pub debounce_ms: u64,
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

/// Resolved options for the `cordis doctor [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    pub path: String,
    pub extra_plugins: Vec<String>,
    pub env: EnvLoadOptions,
    pub allow_unsigned_wasm: bool,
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

/// Resolved options for the `cordis verify-wasm <wasm>` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyWasmOptions {
    pub wasm_path: String,
    pub sig_path: Option<String>,
    pub trust_keys: Vec<String>,
}

pub(crate) fn resolve_env_log_filter_spec() -> Option<String> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        for key in ["CORDIS_LOG_LEVEL", "LOG_LEVEL"] {
            if let Ok(raw) = std::env::var(key) {
                let trimmed = raw.trim();
                if LogLevelFilter::parse(trimmed).is_some() {
                    return Some(trimmed.to_string());
                }
            }
        }
        None
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

pub(crate) fn resolve_env_log_format() -> Option<OutputFormat> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        resolve_env_log_format_from(|key| std::env::var(key).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

pub(crate) fn resolve_env_log_format_from<F>(get_var: F) -> Option<OutputFormat>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = get_var("CORDIS_LOG_FORMAT")?;
    OutputFormat::parse(&raw)
}

fn log_level_param_type() -> ParamType {
    ParamType::new(
        Some("filter".to_string()),
        Arc::new(|raw| {
            let trimmed = raw.trim();
            match LogLevelFilter::parse_strict(trimmed) {
                Ok(_) => Ok(Value::String(trimmed.to_string())),
                Err(err) => Err(CliSyntaxError::new(format!(
                    "invalid log level \"{raw}\": {err} (expected a level: error, warn, info, debug, 0..3 or comma-separated target=level directives, e.g. info,http=debug)"
                ))),
            }
        }),
        false,
        false,
    )
}

fn log_format_param_type() -> ParamType {
    ParamType::new(
        Some("pretty|json|postcard".to_string()),
        Arc::new(|raw| match OutputFormat::parse(raw) {
            Some(fmt) => Ok(Value::String(fmt.as_str().to_string())),
            None => Err(CliSyntaxError::new(format!(
                "invalid log format \"{raw}\" (expected one of: pretty, json, postcard)"
            ))),
        }),
        false,
        false,
    )
}

fn log_rotate_param_type() -> ParamType {
    ParamType::new(
        Some("policy".to_string()),
        Arc::new(|raw| match validate_log_rotate_spec(raw) {
            Ok(canonical) => Ok(Value::String(canonical)),
            Err(err) => Err(CliSyntaxError::new(err)),
        }),
        false,
        false,
    )
}

fn register_log_options(cmd: &CommandHandle) {
    cmd.option(
        "--log-level [level:log-level]",
        "Set log verbosity level or target filter (e.g. info, http=debug, db::pool=warn)",
        OptionConfig::default(),
    )
    .expect("--log-level option should register");
    cmd.option(
        "--log-format [format:log-format]",
        "Set log output format (pretty, json, postcard; defaults to CORDIS_LOG_FORMAT or pretty)",
        OptionConfig::default(),
    )
    .expect("--log-format option should register");
    cmd.option(
        "--log-file [path:string]",
        "Write logs to a rotating file sink at the given path",
        OptionConfig::default(),
    )
    .expect("--log-file option should register");
    cmd.option(
        "--log-rotate [policy:log-rotate]",
        "Set log file rotation policy (none, daily, size:<N>[kb|mb|gb], daily-or-size:<N>[kb|mb|gb])",
        OptionConfig::default(),
    )
    .expect("--log-rotate option should register");
    cmd.option(
        "--log-max-files [count:posint]",
        "Maximum number of rotated archive log files to retain",
        OptionConfig::default(),
    )
    .expect("--log-max-files option should register");
}

fn apply_log_options(
    argv: &Argv,
    base_config: &WorkerConfig,
    worker_config: &mut WorkerConfig,
) -> Result<(), String> {
    let cli_log_level = argv
        .options
        .get("logLevel")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    worker_config.log_level = cli_log_level
        .or_else(|| base_config.log_level.clone())
        .or_else(resolve_env_log_filter_spec);

    let cli_log_format = match argv.options.get("logFormat") {
        None => None,
        Some(Value::String(raw)) => Some(OutputFormat::parse(raw).ok_or_else(|| {
            format!("invalid log format \"{raw}\" (expected one of: pretty, json, postcard)")
        })?),
        Some(_) => {
            return Err(
                "--log-format requires a format (expected one of: pretty, json, postcard)"
                    .to_string(),
            );
        }
    };
    worker_config.log_format = cli_log_format
        .or(base_config.log_format)
        .or_else(resolve_env_log_format);

    let cli_log_file = match argv.options.get("logFile") {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => return Err("--log-file requires a non-empty file path".to_string()),
    };
    worker_config.log_file = cli_log_file.or_else(|| base_config.log_file.clone());

    let cli_log_rotate = match argv.options.get("logRotate") {
        None => None,
        Some(Value::String(raw)) => Some(validate_log_rotate_spec(raw)?),
        Some(_) => {
            return Err(
                "--log-rotate requires a policy (expected one of: none, daily, size:<N>[kb|mb|gb], daily-or-size:<N>[kb|mb|gb])"
                    .to_string(),
            );
        }
    };
    worker_config.log_rotate = cli_log_rotate.or_else(|| base_config.log_rotate.clone());

    let cli_log_max_files = extract_posint_option(argv, "logMaxFiles", "--log-max-files")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    worker_config.log_max_files = cli_log_max_files.or(base_config.log_max_files);

    Ok(())
}

fn register_env_options(cmd: &CommandHandle) {
    cmd.option(
        "--mode [mode:string]",
        "Set environment mode for .env.<mode> cascade (defaults to NODE_ENV or development)",
        OptionConfig::default(),
    )
    .expect("--mode option should register");
    cmd.option(
        "--env-file [...path:string]",
        "Load explicit .env file(s) instead of default cascade (repeatable)",
        OptionConfig::default(),
    )
    .expect("--env-file option should register");
    cmd.option(
        "--no-env",
        "Disable automatic .env file loading",
        OptionConfig::default(),
    )
    .expect("--no-env option should register");
}

fn register_wasm_option(cmd: &CommandHandle) {
    cmd.option(
        "--wasm [...path:string]",
        "Preload a WebAssembly (.wasm) plugin module (repeatable)",
        OptionConfig::default(),
    )
    .expect("--wasm option should register");
}

fn register_json_option(cmd: &CommandHandle) {
    cmd.option(
        "--json",
        "Emit machine-readable JSON output",
        OptionConfig::default(),
    )
    .expect("--json option should register");
}

fn extract_json_option(argv: &Argv) -> bool {
    argv.options
        .get("json")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn register_graph_option(cmd: &CommandHandle) {
    cmd.option(
        "--graph [format:string]",
        "Export the dependency graph (dot, mermaid, json, postcard)",
        OptionConfig::default(),
    )
    .expect("--graph option should register");
}

fn extract_graph_option(argv: &Argv) -> Result<Option<GraphFormat>, String> {
    match argv.options.get("graph") {
        None => Ok(None),
        Some(Value::String(raw)) => GraphFormat::parse(raw).map(Some),
        Some(_) => Err(
            "--graph requires a format (expected one of: dot, mermaid, json, postcard)".to_string(),
        ),
    }
}

fn extract_env_options(argv: &Argv) -> Result<EnvLoadOptions, String> {
    let mode = match argv.options.get("mode") {
        None => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err("--mode requires a non-empty mode name".to_string());
            }
            Some(trimmed.to_string())
        }
        Some(_) => return Err("--mode requires a mode name".to_string()),
    };

    let mut env_files = Vec::new();
    if let Some(opt) = argv.options.get("envFile") {
        match opt {
            Value::List(items) => {
                for item in items {
                    let Some(path) = item.as_str() else {
                        return Err("--env-file requires a file path".to_string());
                    };
                    env_files.push(path.to_string());
                }
            }
            Value::String(path) => {
                env_files.push(path.clone());
            }
            _ => {
                return Err("--env-file requires a file path".to_string());
            }
        }
    }

    let no_env = argv
        .options
        .get("noEnv")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(EnvLoadOptions {
        mode,
        env_files,
        no_env,
    })
}

fn split_comma_list_respecting_braces(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut brace_depth = 0usize;
    let mut escaped = false;

    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ',' if brace_depth == 0 => {
                parts.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw[start..]);
    parts
}

fn extract_string_list(opt: &Value, flag: &str, out: &mut Vec<String>) -> Result<(), String> {
    match opt {
        Value::List(items) => {
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(format!("{flag} requires a string value"));
                };
                for part in split_comma_list_respecting_braces(raw) {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
            Ok(())
        }
        Value::String(raw) => {
            for part in split_comma_list_respecting_braces(raw) {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            }
            Ok(())
        }
        _ => Err(format!("{flag} requires a string value")),
    }
}

fn extract_posint_option(argv: &Argv, key: &str, flag: &str) -> Result<Option<u64>, String> {
    match argv.options.get(key) {
        None => Ok(None),
        Some(Value::Number(n)) if n.is_finite() && *n >= 1.0 && n.fract() == 0.0 => {
            Ok(Some(*n as u64))
        }
        Some(Value::String(s)) => {
            let parsed = s
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("{flag} requires a positive integer"))?;
            if parsed == 0 {
                return Err(format!("{flag} requires a positive integer"));
            }
            Ok(Some(parsed))
        }
        Some(_) => Err(format!("{flag} requires a positive integer")),
    }
}

fn extract_wasm_paths(opt: &Value, out: &mut Vec<String>) -> Result<(), String> {
    match opt {
        Value::List(items) => {
            for item in items {
                let Some(path) = item.as_str() else {
                    return Err("--wasm requires a .wasm plugin path".to_string());
                };
                out.push(path.to_string());
            }
            Ok(())
        }
        Value::String(path) => {
            out.push(path.clone());
            Ok(())
        }
        _ => Err("--wasm requires a .wasm plugin path".to_string()),
    }
}

fn shell_param_type() -> ParamType {
    ParamType::new(
        Some(SUPPORTED_SHELLS.join("|")),
        Arc::new(|raw| match Shell::parse(raw) {
            Some(shell) => Ok(Value::String(shell.as_str().to_string())),
            None => Err(CliSyntaxError::new(format!(
                "unsupported shell \"{raw}\" (expected one of: {})",
                SUPPORTED_SHELLS.join(", ")
            ))),
        }),
        false,
        false,
    )
}

fn template_param_type() -> ParamType {
    let choices = create_cordis::BUILTIN_TEMPLATES
        .iter()
        .map(|tpl| tpl.name())
        .collect::<Vec<_>>()
        .join("|");
    ParamType::new(
        Some(choices),
        Arc::new(|raw| {
            let trimmed = raw.trim();
            match create_cordis::BuiltinTemplate::from_name(trimmed) {
                Some(tpl) => Ok(Value::String(tpl.name().to_string())),
                None => Err(CliSyntaxError::new(
                    create_cordis::format_unknown_template_error(trimmed),
                )),
            }
        }),
        false,
        false,
    )
}

fn register_scaffold_options(cmd: &CommandHandle) {
    cmd.option(
        "-t, --template [name:template]",
        &format!(
            "Built-in offline template ({}; default: rust-app)",
            create_cordis::SUPPORTED_TEMPLATE_NAMES
        ),
        OptionConfig::default(),
    )
    .expect("--template option should register");
    cmd.option(
        "-y, --yes",
        "Skip interactive prompts and use defaults",
        OptionConfig::default(),
    )
    .expect("--yes option should register");
    cmd.option(
        "-f, --force, --forced, --overwrite",
        "Overwrite target directory if it exists",
        OptionConfig::default(),
    )
    .expect("--force option should register");
    cmd.option(
        "-g, --git",
        "Initialize a git repository",
        OptionConfig::default(),
    )
    .expect("--git option should register");
    cmd.option(
        "-d, --dry-run",
        "Preview planned actions and files without writing",
        OptionConfig::default(),
    )
    .expect("--dry-run option should register");
}

fn extract_scaffold_options(
    argv: &Argv,
    default_target: Option<&str>,
) -> Result<ScaffoldActionOptions, String> {
    let target = argv
        .args
        .first()
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| default_target.map(ToString::to_string));
    let template = match argv.options.get("template") {
        None => None,
        Some(Value::String(raw)) => Some(raw.clone()),
        Some(_) => {
            return Err(format!(
                "--template requires a template name (supported: {})",
                create_cordis::SUPPORTED_TEMPLATE_NAMES
            ));
        }
    };
    let yes = argv
        .options
        .get("yes")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let forced = argv
        .options
        .get("force")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let git = argv
        .options
        .get("git")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let dry_run = argv
        .options
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(ScaffoldActionOptions {
        target,
        template,
        yes,
        forced,
        git,
        dry_run,
    })
}

/// Registers the root `--version` option and `init`, `new`, `run`, `build`, `dev`, `info`,
/// `check`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`, and `completions` subcommands on a
/// [`Cli`] instance.
///
/// Mirrors `packages/cli-cordis/src/index.ts` while intentionally omitting Node.js-specific
/// `--inspect` and `--expose-internals` flags.
pub fn build_cli(base_config: WorkerConfig, ansi: bool) -> (Cli, Arc<Mutex<Option<CliAction>>>) {
    let cli = Cli::new(CliConfig {
        name: Some("cordis".to_string()),
        ansi,
    });
    cli.define("log-level", log_level_param_type());
    cli.define("log-format", log_format_param_type());
    cli.define("log-rotate", log_rotate_param_type());
    cli.define("shell", shell_param_type());
    cli.define("template", template_param_type());

    let pending_action: Arc<Mutex<Option<CliAction>>> = Arc::new(Mutex::new(None));

    // Root command: `cordis [-v|--version]`
    let root = cli
        .command(
            "",
            "Meta-framework of spatiotemporal composability",
            CommandConfig::default(),
        )
        .expect("root command should register");
    root.option("-v, --version", "Show version", OptionConfig::default())
        .expect("--version option should register");
    root.action(|argv| {
        if argv
            .options
            .get("version")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Ok(Some(format!("cordis {CORDIS_VERSION}")));
        }
        Ok(None)
    });

    // `cordis init [dir]`
    let init_cmd = cli
        .command(
            "init [dir]",
            "Initialize a Cordis project in the current or specified directory",
            CommandConfig::default(),
        )
        .expect("init command should register");
    register_scaffold_options(&init_cmd);
    let init_slot = Arc::clone(&pending_action);
    init_cmd.action(move |argv| {
        let opts = extract_scaffold_options(argv, Some("."))?;
        *lock(&init_slot) = Some(CliAction::Init(opts));
        Ok(None)
    });

    // `cordis new [name]`
    let new_cmd = cli
        .command(
            "new [name]",
            "Create a new Cordis application or WASM plugin project",
            CommandConfig::default(),
        )
        .expect("new command should register");
    register_scaffold_options(&new_cmd);
    let new_slot = Arc::clone(&pending_action);
    new_cmd.action(move |argv| {
        let opts = extract_scaffold_options(argv, None)?;
        *lock(&new_slot) = Some(CliAction::New(opts));
        Ok(None)
    });

    // `cordis info [path]`
    let info_cmd = cli
        .command(
            "info [path]",
            "Print runtime environment and configuration summary",
            CommandConfig::default(),
        )
        .expect("info command should register");
    info_cmd
        .option(
            "--log-level [level:log-level]",
            "Set log verbosity level or target filter (e.g. info, http=debug, db::pool=warn)",
            OptionConfig::default(),
        )
        .expect("--log-level option should register");
    register_env_options(&info_cmd);
    register_json_option(&info_cmd);
    register_graph_option(&info_cmd);
    let info_slot = Arc::clone(&pending_action);
    let info_config_path = base_config.path.clone();
    let info_log_level = base_config.log_level.clone();
    info_cmd.action(move |argv| {
        let config_path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| info_config_path.clone());
        let log_level = argv
            .options
            .get("logLevel")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| info_log_level.clone());
        let env = extract_env_options(argv)?;
        let json = extract_json_option(argv);
        let graph = extract_graph_option(argv)?;
        *lock(&info_slot) = Some(CliAction::Info(InfoOptions {
            config_path,
            log_level,
            env,
            json,
            graph,
        }));
        Ok(None)
    });

    // `cordis check [path]`
    let check_cmd = cli
        .command(
            "check [path]",
            "Validate configuration syntax, aliases, env vars, and WASM plugins",
            CommandConfig::default(),
        )
        .expect("check command should register");
    register_wasm_option(&check_cmd);
    register_env_options(&check_cmd);
    register_json_option(&check_cmd);
    register_graph_option(&check_cmd);
    let check_slot = Arc::clone(&pending_action);
    let check_default_path = base_config.path.clone();
    let check_extra_plugins = base_config.wasm_plugins.clone();
    check_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| check_default_path.clone());
        let mut extra_plugins = check_extra_plugins.clone();
        if let Some(wasm_opt) = argv.options.get("wasm") {
            extract_wasm_paths(wasm_opt, &mut extra_plugins)?;
        }
        let env = extract_env_options(argv)?;
        let json = extract_json_option(argv);
        let graph = extract_graph_option(argv)?;
        *lock(&check_slot) = Some(CliAction::Check(CheckOptions {
            path,
            extra_plugins,
            env,
            json,
            graph,
        }));
        Ok(None)
    });

    // `cordis doctor [path]`
    let doctor_cmd = cli
        .command(
            "doctor [path]",
            "Diagnose local configuration, WASM plugins, ML-DSA-65 signatures, ledgers, and IPC temp directory",
            CommandConfig::default(),
        )
        .expect("doctor command should register");
    register_wasm_option(&doctor_cmd);
    doctor_cmd
        .option(
            "--allow-unsigned-wasm",
            "Downgrade missing WASM ML-DSA-65 signatures from FAIL to WARN (dev only)",
            OptionConfig::default(),
        )
        .expect("--allow-unsigned-wasm option should register");
    doctor_cmd
        .option(
            "--trust-key [...path:string]",
            "Path to a trusted ML-DSA-65 public key or postcard trust bundle (repeatable)",
            OptionConfig::default(),
        )
        .expect("--trust-key option should register");
    doctor_cmd
        .option(
            "--ledger [...path:string]",
            "Path to a postcard-encoded BLAKE3 IntegrityLedger file to verify (repeatable)",
            OptionConfig::default(),
        )
        .expect("--ledger option should register");
    register_env_options(&doctor_cmd);
    register_json_option(&doctor_cmd);
    let doctor_slot = Arc::clone(&pending_action);
    let doctor_default_path = base_config.path.clone();
    let doctor_extra_plugins = base_config.wasm_plugins.clone();
    let doctor_base_allow_unsigned = base_config.allow_unsigned_wasm;
    let doctor_base_trust_keys = base_config.trust_keys.clone();
    doctor_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| doctor_default_path.clone());
        let mut extra_plugins = doctor_extra_plugins.clone();
        if let Some(wasm_opt) = argv.options.get("wasm") {
            extract_wasm_paths(wasm_opt, &mut extra_plugins)?;
        }
        let env = extract_env_options(argv)?;
        let allow_unsigned_wasm = argv
            .options
            .get("allowUnsignedWasm")
            .and_then(Value::as_bool)
            .unwrap_or(doctor_base_allow_unsigned);
        let mut trust_keys = doctor_base_trust_keys.clone();
        if let Some(opt) = argv.options.get("trustKey") {
            extract_string_list(opt, "--trust-key", &mut trust_keys)?;
        }
        let mut ledgers = Vec::new();
        if let Some(opt) = argv.options.get("ledger") {
            extract_string_list(opt, "--ledger", &mut ledgers)?;
        }
        let json = extract_json_option(argv);
        *lock(&doctor_slot) = Some(CliAction::Doctor(DoctorOptions {
            path,
            extra_plugins,
            env,
            allow_unsigned_wasm,
            trust_keys,
            ledgers,
            json,
        }));
        Ok(None)
    });

    // `cordis keygen`
    let keygen_cmd = cli
        .command(
            "keygen",
            "Generate a FIPS 204 ML-DSA-65 signing keypair in postcard format",
            CommandConfig::default(),
        )
        .expect("keygen command should register");
    keygen_cmd
        .option(
            "--out-secret [path:string]",
            "Output path for the ML-DSA-65 secret key (defaults to ./cordis.ml-dsa-65.sk)",
            OptionConfig::default(),
        )
        .expect("--out-secret option should register");
    keygen_cmd
        .option(
            "--out-public [path:string]",
            "Output path for the ML-DSA-65 public key (defaults to ./cordis.ml-dsa-65.pk)",
            OptionConfig::default(),
        )
        .expect("--out-public option should register");
    keygen_cmd
        .option(
            "-f, --force",
            "Overwrite existing key files if they already exist",
            OptionConfig::default(),
        )
        .expect("--force option should register");
    let keygen_slot = Arc::clone(&pending_action);
    keygen_cmd.action(move |argv| {
        let out_secret = argv
            .options
            .get("outSecret")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| "./cordis.ml-dsa-65.sk".to_string());
        let out_public = argv
            .options
            .get("outPublic")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| "./cordis.ml-dsa-65.pk".to_string());
        let force = argv
            .options
            .get("force")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        *lock(&keygen_slot) = Some(CliAction::Keygen(KeygenOptions {
            out_secret,
            out_public,
            force,
        }));
        Ok(None)
    });

    // `cordis sign-wasm <wasm>`
    let sign_wasm_cmd = cli
        .command(
            "sign-wasm <wasm:string>",
            "Sign a .wasm plugin artifact with an ML-DSA-65 secret key (.wasm.sig)",
            CommandConfig::default(),
        )
        .expect("sign-wasm command should register");
    sign_wasm_cmd
        .option(
            "-k, --key [path:string]",
            "Path to the ML-DSA-65 secret key file (required)",
            OptionConfig::default(),
        )
        .expect("--key option should register");
    sign_wasm_cmd
        .option(
            "-o, --out [path:string]",
            "Output path for the detached postcard signature (defaults to <wasm>.sig)",
            OptionConfig::default(),
        )
        .expect("--out option should register");
    sign_wasm_cmd
        .option(
            "--name [name:string]",
            "Optional logical plugin name embedded in the signature envelope",
            OptionConfig::default(),
        )
        .expect("--name option should register");
    let sign_slot = Arc::clone(&pending_action);
    sign_wasm_cmd.action(move |argv| {
        let wasm_path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "sign-wasm requires a <wasm> file path".to_string())?;
        let secret_key_path = argv
            .options
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "sign-wasm requires --key <secret-key-path>".to_string())?;
        let out_path = argv
            .options
            .get("out")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string);
        let plugin_name = argv
            .options
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string);
        *lock(&sign_slot) = Some(CliAction::SignWasm(SignWasmOptions {
            wasm_path,
            secret_key_path,
            out_path,
            plugin_name,
        }));
        Ok(None)
    });

    // `cordis verify-wasm <wasm>`
    let verify_wasm_cmd = cli
        .command(
            "verify-wasm <wasm:string>",
            "Verify a .wasm plugin artifact against its detached ML-DSA-65 .wasm.sig signature",
            CommandConfig::default(),
        )
        .expect("verify-wasm command should register");
    verify_wasm_cmd
        .option(
            "--sig [path:string]",
            "Path to the detached postcard signature file (defaults to <wasm>.sig)",
            OptionConfig::default(),
        )
        .expect("--sig option should register");
    verify_wasm_cmd
        .option(
            "--trust-key [...path:string]",
            "Path to a trusted ML-DSA-65 public key or postcard trust bundle (repeatable)",
            OptionConfig::default(),
        )
        .expect("--trust-key option should register");
    let verify_slot = Arc::clone(&pending_action);
    verify_wasm_cmd.action(move |argv| {
        let wasm_path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "verify-wasm requires a <wasm> file path".to_string())?;
        let sig_path = argv
            .options
            .get("sig")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string);
        let mut trust_keys = Vec::new();
        if let Some(opt) = argv.options.get("trustKey") {
            extract_string_list(opt, "--trust-key", &mut trust_keys)?;
        }
        *lock(&verify_slot) = Some(CliAction::VerifyWasm(VerifyWasmOptions {
            wasm_path,
            sig_path,
            trust_keys,
        }));
        Ok(None)
    });

    // `cordis completions <shell>`
    let completions_cmd = cli
        .command(
            "completions <shell:shell>",
            "Generate shell completion script (bash, zsh, fish)",
            CommandConfig::default(),
        )
        .expect("completions command should register");
    let completions_slot = Arc::clone(&pending_action);
    completions_cmd.action(move |argv| {
        let raw_shell = argv.args.first().and_then(Value::as_str).unwrap_or("");
        let shell = Shell::parse(raw_shell).ok_or_else(|| {
            format!(
                "unsupported shell \"{raw_shell}\" (expected one of: {})",
                SUPPORTED_SHELLS.join(", ")
            )
        })?;
        *lock(&completions_slot) = Some(CliAction::Completions(shell));
        Ok(None)
    });

    // `cordis run [url]`
    let run_cmd = cli
        .command(
            "run [url]",
            "Start a Cordis application",
            CommandConfig::default(),
        )
        .expect("run command should register");
    run_cmd
        .option(
            "-d, --daemon",
            "Run as daemon",
            OptionConfig::default().with_default(Value::Bool(base_config.daemon.enabled)),
        )
        .expect("--daemon option should register");
    run_cmd
        .option(
            "-w, --watch",
            "Watch files and enable hot reloading",
            OptionConfig::default().with_default(Value::Bool(base_config.watch)),
        )
        .expect("--watch option should register");
    register_log_options(&run_cmd);
    run_cmd
        .option(
            "--in-process",
            "Run directly in the current process without spawning a worker",
            OptionConfig::default(),
        )
        .expect("--in-process option should register");
    register_wasm_option(&run_cmd);
    run_cmd
        .option(
            "--wasm-manifest [...path:string]",
            "Attach a binary postcard (or explicit .json) manifest to a --wasm plugin (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm-manifest option should register");
    run_cmd
        .option(
            "--wasm-inject [...service:string]",
            "Grant host service capabilities to preloaded --wasm plugins (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm-inject option should register");
    run_cmd
        .option(
            "--env-allow [...key:string]",
            "Allowlist host environment variable keys for the WASM env RPC bridge (repeatable)",
            OptionConfig::default(),
        )
        .expect("--env-allow option should register");
    run_cmd
        .option(
            "--allow-unsigned-wasm",
            "Allow unsigned .wasm plugins to load (development opt-out; strict ML-DSA-65 verification is enabled by default)",
            OptionConfig::default(),
        )
        .expect("--allow-unsigned-wasm option should register");
    run_cmd
        .option(
            "--trust-key [...path:string]",
            "Path to a trusted ML-DSA-65 public key or postcard trust bundle (repeatable)",
            OptionConfig::default(),
        )
        .expect("--trust-key option should register");
    register_env_options(&run_cmd);

    let run_slot = Arc::clone(&pending_action);
    let run_base_config = base_config.clone();
    run_cmd.action(move |argv| {
        let in_process = argv
            .options
            .get("inProcess")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let daemon_enabled = !in_process
            && argv
                .options
                .get("daemon")
                .and_then(Value::as_bool)
                .unwrap_or(run_base_config.daemon.enabled);
        let watch_enabled = argv
            .options
            .get("watch")
            .and_then(Value::as_bool)
            .unwrap_or(run_base_config.watch);

        let mut worker_config = run_base_config.clone();
        worker_config.daemon.enabled = daemon_enabled;
        worker_config.watch = watch_enabled;
        apply_log_options(argv, &run_base_config, &mut worker_config)?;

        let env = extract_env_options(argv)?;
        worker_config.mode = env.mode.clone().or_else(|| run_base_config.mode.clone());

        if let Some(wasm_opt) = argv.options.get("wasm") {
            extract_wasm_paths(wasm_opt, &mut worker_config.wasm_plugins)?;
        }

        if let Some(manifest_opt) = argv.options.get("wasmManifest") {
            extract_string_list(
                manifest_opt,
                "--wasm-manifest",
                &mut worker_config.wasm_manifests,
            )?;
        }

        if let Some(inject_opt) = argv.options.get("wasmInject") {
            extract_string_list(inject_opt, "--wasm-inject", &mut worker_config.wasm_inject)?;
        }

        if let Some(env_allow_opt) = argv.options.get("envAllow") {
            extract_string_list(env_allow_opt, "--env-allow", &mut worker_config.env_allow)?;
        }

        if let Some(allow_unsigned) = argv
            .options
            .get("allowUnsignedWasm")
            .and_then(Value::as_bool)
        {
            worker_config.allow_unsigned_wasm = allow_unsigned;
        }

        if let Some(trust_key_opt) = argv.options.get("trustKey") {
            extract_string_list(trust_key_opt, "--trust-key", &mut worker_config.trust_keys)?;
        }

        if let Some(url) = argv.args.first().and_then(Value::as_str)
            && !url.is_empty()
        {
            worker_config.path = url.to_string();
        }

        worker_config
            .validate_plugins()
            .map_err(|err| err.to_string())?;

        *lock(&run_slot) = Some(CliAction::Run(Box::new(RunOptions {
            config: worker_config,
            in_process,
            env,
        })));
        Ok(None)
    });

    // `cordis build [path]`
    let build_cmd = cli
        .command(
            "build [path]",
            "Compile declared Rust WASM plugin sources into .wasm modules",
            CommandConfig::default(),
        )
        .expect("build command should register");
    build_cmd
        .option(
            "--release",
            "Build WASM plugins in release mode",
            OptionConfig::default(),
        )
        .expect("--release option should register");
    build_cmd
        .option(
            "--target [target:string]",
            "Rust compilation target triple for default cargo builds (defaults to wasm32-wasip2)",
            OptionConfig::default(),
        )
        .expect("--target option should register");
    build_cmd
        .option(
            "-j, --jobs [jobs:posint]",
            "Maximum number of independent plugins to compile in parallel",
            OptionConfig::default(),
        )
        .expect("--jobs option should register");
    build_cmd
        .option(
            "--sign-key [path:string]",
            "Path to an ML-DSA-65 secret key to sign built .wasm artifacts (.wasm.sig)",
            OptionConfig::default(),
        )
        .expect("--sign-key option should register");
    register_env_options(&build_cmd);

    let build_slot = Arc::clone(&pending_action);
    let build_default_path = base_config.path.clone();
    build_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| build_default_path.clone());
        let release = argv
            .options
            .get("release")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let target = match argv.options.get("target") {
            None => DEFAULT_WASM_BUILD_TARGET.to_string(),
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(_) => return Err("--target requires a non-empty target triple".to_string()),
        };
        let jobs = extract_posint_option(argv, "jobs", "--jobs")?
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let sign_key = match argv.options.get("signKey") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--sign-key requires a non-empty secret key path".to_string()),
        };
        let env = extract_env_options(argv)?;

        *lock(&build_slot) = Some(CliAction::Build(BuildOptions {
            path,
            release,
            target,
            jobs,
            sign_key,
            env,
        }));
        Ok(None)
    });

    // `cordis dev [path]`
    let dev_cmd = cli
        .command(
            "dev [path]",
            "Build WASM plugins, start Cordis in watch mode, and rebuild/reload on source changes",
            CommandConfig::default(),
        )
        .expect("dev command should register");
    dev_cmd
        .option(
            "--release",
            "Build WASM plugins in release mode",
            OptionConfig::default(),
        )
        .expect("--release option should register");
    dev_cmd
        .option(
            "--target [target:string]",
            "Rust compilation target triple for default cargo builds (defaults to wasm32-wasip2)",
            OptionConfig::default(),
        )
        .expect("--target option should register");
    dev_cmd
        .option(
            "--debounce [ms:posint]",
            "Debounce window in milliseconds for plugin source edits (defaults to 150)",
            OptionConfig::default(),
        )
        .expect("--debounce option should register");
    dev_cmd
        .option(
            "-j, --jobs [jobs:posint]",
            "Maximum number of independent plugins to compile in parallel on startup",
            OptionConfig::default(),
        )
        .expect("--jobs option should register");
    register_log_options(&dev_cmd);
    dev_cmd
        .option(
            "--wasm [...path:string]",
            "Preload a WebAssembly (.wasm) plugin module (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm option should register");
    dev_cmd
        .option(
            "--wasm-manifest [...path:string]",
            "Attach a binary postcard (or explicit .json) manifest to a --wasm plugin (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm-manifest option should register");
    dev_cmd
        .option(
            "--wasm-inject [...service:string]",
            "Grant host service capabilities to preloaded --wasm plugins (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm-inject option should register");
    dev_cmd
        .option(
            "--env-allow [...key:string]",
            "Allowlist host environment variable keys for the WASM env RPC bridge (repeatable)",
            OptionConfig::default(),
        )
        .expect("--env-allow option should register");
    dev_cmd
        .option(
            "--allow-unsigned-wasm",
            "Allow unsigned .wasm plugins to load (development opt-out; strict ML-DSA-65 verification is enabled by default)",
            OptionConfig::default(),
        )
        .expect("--allow-unsigned-wasm option should register");
    dev_cmd
        .option(
            "--trust-key [...path:string]",
            "Path to a trusted ML-DSA-65 public key or postcard trust bundle (repeatable)",
            OptionConfig::default(),
        )
        .expect("--trust-key option should register");
    dev_cmd
        .option(
            "--sign-key [path:string]",
            "Path to an ML-DSA-65 secret key to sign built and rebuilt .wasm artifacts (.wasm.sig)",
            OptionConfig::default(),
        )
        .expect("--sign-key option should register");
    dev_cmd
        .option(
            "--watch-ignore [...pattern:string]",
            "Exclude matching relative paths or glob patterns from source watching (repeatable)",
            OptionConfig::default(),
        )
        .expect("--watch-ignore option should register");
    dev_cmd
        .option(
            "--watch-ext [...ext:string]",
            "Additional file extensions that trigger plugin rebuilds (repeatable, e.g. wit,toml)",
            OptionConfig::default(),
        )
        .expect("--watch-ext option should register");
    register_env_options(&dev_cmd);

    let dev_slot = Arc::clone(&pending_action);
    let dev_base_config = base_config;
    dev_cmd.action(move |argv| {
        let release = argv
            .options
            .get("release")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let target = match argv.options.get("target") {
            None => DEFAULT_WASM_BUILD_TARGET.to_string(),
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(_) => return Err("--target requires a non-empty target triple".to_string()),
        };
        let debounce_ms = extract_posint_option(argv, "debounce", "--debounce")?
            .unwrap_or(DEFAULT_DEV_DEBOUNCE_MS);
        let jobs = extract_posint_option(argv, "jobs", "--jobs")?
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        let sign_key = match argv.options.get("signKey") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--sign-key requires a non-empty secret key path".to_string()),
        };
        let mut worker_config = dev_base_config.clone();
        worker_config.daemon.enabled = false;
        worker_config.watch = true;
        apply_log_options(argv, &dev_base_config, &mut worker_config)?;

        let env = extract_env_options(argv)?;
        worker_config.mode = env.mode.clone().or_else(|| dev_base_config.mode.clone());

        if let Some(wasm_opt) = argv.options.get("wasm") {
            extract_wasm_paths(wasm_opt, &mut worker_config.wasm_plugins)?;
        }

        if let Some(manifest_opt) = argv.options.get("wasmManifest") {
            extract_string_list(
                manifest_opt,
                "--wasm-manifest",
                &mut worker_config.wasm_manifests,
            )?;
        }

        if let Some(inject_opt) = argv.options.get("wasmInject") {
            extract_string_list(inject_opt, "--wasm-inject", &mut worker_config.wasm_inject)?;
        }

        if let Some(env_allow_opt) = argv.options.get("envAllow") {
            extract_string_list(env_allow_opt, "--env-allow", &mut worker_config.env_allow)?;
        }

        if let Some(allow_unsigned) = argv
            .options
            .get("allowUnsignedWasm")
            .and_then(Value::as_bool)
        {
            worker_config.allow_unsigned_wasm = allow_unsigned;
        }

        if let Some(trust_key_opt) = argv.options.get("trustKey") {
            extract_string_list(trust_key_opt, "--trust-key", &mut worker_config.trust_keys)?;
        }

        let mut watch_ignore = Vec::new();
        if let Some(ignore_opt) = argv.options.get("watchIgnore") {
            extract_string_list(ignore_opt, "--watch-ignore", &mut watch_ignore)?;
        }

        let mut watch_extensions = Vec::new();
        if let Some(ext_opt) = argv.options.get("watchExt") {
            extract_string_list(ext_opt, "--watch-ext", &mut watch_extensions)?;
        }

        if let Some(path) = argv.args.first().and_then(Value::as_str)
            && !path.is_empty()
        {
            worker_config.path = path.to_string();
        }

        worker_config
            .validate_plugins()
            .map_err(|err| err.to_string())?;

        *lock(&dev_slot) = Some(CliAction::Dev(Box::new(DevOptions {
            config: worker_config,
            release,
            target,
            debounce_ms,
            jobs,
            sign_key,
            watch_ignore,
            watch_extensions,
            env,
        })));
        Ok(None)
    });

    (cli, pending_action)
}

/// Renders a completion script for the full `cordis` CLI targeting `shell`.
pub fn render_completions(shell: Shell) -> String {
    let (cli, _) = build_cli(WorkerConfig::default(), false);
    generate_completions(&cli, shell)
}

/// Parses an argument list (excluding argv[0]) using [`cordis_cli::Cli`] and returns a [`CliAction`].
pub fn parse_args(
    args: &[String],
    base_config: WorkerConfig,
    ansi: bool,
) -> Result<CliAction, CliError> {
    let (cli, pending_action) = build_cli(base_config, ansi);
    let mut input = ArgvInput::new(args.to_vec());
    parse_input(&cli, &pending_action, &mut input)
}

/// Parses any [`cordis_cli::Input`] stream against a built `cordis` CLI.
pub fn parse_input(
    cli: &Cli,
    pending_action: &Arc<Mutex<Option<CliAction>>>,
    input: &mut dyn Input,
) -> Result<CliAction, CliError> {
    let output = cli.execute(input)?;
    if let Some(action) = lock(pending_action).take() {
        return Ok(action);
    }
    match output {
        Some(text) => Ok(CliAction::Output(text)),
        None => Ok(CliAction::None),
    }
}
