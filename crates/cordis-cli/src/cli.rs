use std::sync::{Arc, Mutex};

use crate::{
    generate_completions, Argv, ArgvInput, Cli, CliConfig, CliError, CliSyntaxError, CommandConfig,
    CommandHandle, Input, OptionConfig, ParamType, Shell, Value, SUPPORTED_SHELLS,
};
use cordis_logger::LogLevelFilter;

use crate::config::{EnvLoadOptions, WorkerConfig};

/// Package version reported by `cordis --version`.
pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Resolved execution plan produced by parsing CLI arguments through `crates/cordis-cli`.
#[derive(Debug, Clone, PartialEq)]
pub enum CliAction {
    /// Immediate text output (e.g. `--version` or `help`) with exit code 0.
    Output(String),
    /// Run a Cordis application (either supervised or `--in-process`).
    Run(Box<RunOptions>),
    /// Print runtime environment and configuration summary (`cordis info`).
    Info(InfoOptions),
    /// Validate a Cordis configuration file (`cordis check [path]`).
    Check(CheckOptions),
    /// Run non-destructive local diagnostics (`cordis doctor [path]`).
    Doctor(DoctorOptions),
    /// Emit a shell completion script (`cordis completions <shell>`).
    Completions(Shell),
    /// No-op invocation (e.g. bare `cordis` with no flags).
    None,
}

/// Resolved options for the `cordis run [url]` command.
#[derive(Debug, Clone, PartialEq)]
pub struct RunOptions {
    pub config: WorkerConfig,
    pub in_process: bool,
    pub env: EnvLoadOptions,
}

/// Resolved options for the `cordis info` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfoOptions {
    pub config_path: String,
    pub log_level: Option<String>,
}

/// Resolved options for the `cordis check [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
    pub path: String,
    pub extra_plugins: Vec<String>,
    pub env: EnvLoadOptions,
}

/// Resolved options for the `cordis doctor [path]` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    pub path: String,
    pub extra_plugins: Vec<String>,
    pub env: EnvLoadOptions,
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

fn extract_string_list(opt: &Value, flag: &str, out: &mut Vec<String>) -> Result<(), String> {
    match opt {
        Value::List(items) => {
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(format!("{flag} requires a string value"));
                };
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
            Ok(())
        }
        Value::String(raw) => {
            for part in raw.split(',') {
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

/// Registers the root `--version` option and `run`, `info`, `check`, `doctor`, and `completions`
/// subcommands on a [`Cli`] instance.
///
/// Mirrors `packages/cli-cordis/src/index.ts` while intentionally omitting Node.js-specific
/// `--inspect` and `--expose-internals` flags.
pub fn build_cli(base_config: WorkerConfig, ansi: bool) -> (Cli, Arc<Mutex<Option<CliAction>>>) {
    let cli = Cli::new(CliConfig {
        name: Some("cordis".to_string()),
        ansi,
    });
    cli.define("log-level", log_level_param_type());
    cli.define("shell", shell_param_type());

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

    // `cordis info`
    let info_cmd = cli
        .command(
            "info",
            "Print runtime environment and configuration summary",
            CommandConfig::default(),
        )
        .expect("info command should register");
    let info_slot = Arc::clone(&pending_action);
    let info_config_path = base_config.path.clone();
    let info_log_level = base_config.log_level.clone();
    info_cmd.action(move |_argv| {
        *info_slot.lock().unwrap() = Some(CliAction::Info(InfoOptions {
            config_path: info_config_path.clone(),
            log_level: info_log_level.clone(),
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
    register_env_options(&check_cmd);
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
        let env = extract_env_options(argv)?;
        *check_slot.lock().unwrap() = Some(CliAction::Check(CheckOptions {
            path,
            extra_plugins: check_extra_plugins.clone(),
            env,
        }));
        Ok(None)
    });

    // `cordis doctor [path]`
    let doctor_cmd = cli
        .command(
            "doctor [path]",
            "Diagnose local configuration, WASM plugins, and IPC temp directory",
            CommandConfig::default(),
        )
        .expect("doctor command should register");
    register_env_options(&doctor_cmd);
    let doctor_slot = Arc::clone(&pending_action);
    let doctor_default_path = base_config.path.clone();
    let doctor_extra_plugins = base_config.wasm_plugins.clone();
    doctor_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| doctor_default_path.clone());
        let env = extract_env_options(argv)?;
        *doctor_slot.lock().unwrap() = Some(CliAction::Doctor(DoctorOptions {
            path,
            extra_plugins: doctor_extra_plugins.clone(),
            env,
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
        *completions_slot.lock().unwrap() = Some(CliAction::Completions(shell));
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
    run_cmd
        .option(
            "--log-level [level:log-level]",
            "Set log verbosity level or target filter (e.g. info, http=debug, db::pool=warn)",
            OptionConfig::default(),
        )
        .expect("--log-level option should register");
    run_cmd
        .option(
            "--in-process",
            "Run directly in the current process without spawning a worker",
            OptionConfig::default(),
        )
        .expect("--in-process option should register");
    run_cmd
        .option(
            "--wasm [...path:string]",
            "Preload a WebAssembly (.wasm) plugin module (repeatable)",
            OptionConfig::default(),
        )
        .expect("--wasm option should register");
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
    register_env_options(&run_cmd);

    let run_slot = Arc::clone(&pending_action);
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
                .unwrap_or(base_config.daemon.enabled);
        let watch_enabled = argv
            .options
            .get("watch")
            .and_then(Value::as_bool)
            .unwrap_or(base_config.watch);

        let cli_log_level = argv
            .options
            .get("logLevel")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let mut worker_config = base_config.clone();
        worker_config.daemon.enabled = daemon_enabled;
        worker_config.watch = watch_enabled;
        worker_config.log_level = cli_log_level
            .or_else(|| base_config.log_level.clone())
            .or_else(resolve_env_log_filter_spec);

        let env = extract_env_options(argv)?;

        if let Some(wasm_opt) = argv.options.get("wasm") {
            match wasm_opt {
                Value::List(items) => {
                    for item in items {
                        let Some(path) = item.as_str() else {
                            return Err("--wasm requires a .wasm plugin path".to_string());
                        };
                        worker_config.wasm_plugins.push(path.to_string());
                    }
                }
                Value::String(path) => {
                    worker_config.wasm_plugins.push(path.clone());
                }
                _ => {
                    return Err("--wasm requires a .wasm plugin path".to_string());
                }
            }
        }

        if let Some(inject_opt) = argv.options.get("wasmInject") {
            extract_string_list(inject_opt, "--wasm-inject", &mut worker_config.wasm_inject)?;
        }

        if let Some(env_allow_opt) = argv.options.get("envAllow") {
            extract_string_list(env_allow_opt, "--env-allow", &mut worker_config.env_allow)?;
        }

        if let Some(url) = argv.args.first().and_then(Value::as_str) {
            if !url.is_empty() {
                worker_config.path = url.to_string();
            }
        }

        worker_config
            .validate_plugins()
            .map_err(|err| err.to_string())?;

        *run_slot.lock().unwrap() = Some(CliAction::Run(Box::new(RunOptions {
            config: worker_config,
            in_process,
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
    if let Some(action) = pending_action.lock().unwrap().take() {
        return Ok(action);
    }
    match output {
        Some(text) => Ok(CliAction::Output(text)),
        None => Ok(CliAction::None),
    }
}
