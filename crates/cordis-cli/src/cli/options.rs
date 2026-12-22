use std::sync::Arc;

use cordis_logger::{LogLevelFilter, OutputFormat};
use cordis_package_wasm::WasmResourceProfile;

use super::types::{GraphFormat, ScaffoldActionOptions};
use crate::config::{
    DEFAULT_WASM_BUILD_TARGET, EnvLoadOptions, WorkerConfig, validate_log_rotate_spec,
    validate_wit_world,
};
use crate::{
    Argv, CliSyntaxError, CommandHandle, OptionConfig, ParamType, SUPPORTED_SHELLS, Shell, Value,
};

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

fn resolve_env_log_format() -> Option<OutputFormat> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        resolve_env_log_format_from(|key| std::env::var(key).ok())
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_env_log_format_from<F>(get_var: F) -> Option<OutputFormat>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = get_var("CORDIS_LOG_FORMAT")?;
    OutputFormat::parse(&raw)
}

pub(super) fn log_level_param_type() -> ParamType {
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

pub(super) fn log_format_param_type() -> ParamType {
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

pub(super) fn log_rotate_param_type() -> ParamType {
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

pub(super) fn wasm_profile_param_type() -> ParamType {
    ParamType::new(
        Some("minimal|standard|polyglot".to_string()),
        Arc::new(|raw| match WasmResourceProfile::parse(raw) {
            Some(profile) => Ok(Value::String(profile.as_str().to_string())),
            None => Err(CliSyntaxError::new(format!(
                "invalid wasm resource profile \"{raw}\" (expected one of: minimal, standard, polyglot)"
            ))),
        }),
        false,
        false,
    )
}

pub(super) fn register_log_level_option(cmd: &CommandHandle) {
    cmd.option(
        "--log-level [level:log-level]",
        "Set log verbosity level or target filter (e.g. info, http=debug, db::pool=warn)",
        OptionConfig::default(),
    )
    .expect("--log-level option should register");
}

pub(super) fn register_log_options(cmd: &CommandHandle) {
    register_log_level_option(cmd);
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

pub(super) fn apply_log_options(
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

pub(super) fn register_env_options(cmd: &CommandHandle) {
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

pub(super) const ALLOW_UNSIGNED_WASM_RUNTIME_DESC: &str = "Allow unsigned .wasm plugins to load (development opt-out; strict ML-DSA-65 verification is enabled by default)";

pub(super) fn register_wasm_option(cmd: &CommandHandle) {
    cmd.option(
        "--wasm [...path:string]",
        "Preload a WebAssembly (.wasm) plugin module (repeatable)",
        OptionConfig::default(),
    )
    .expect("--wasm option should register");
}

pub(super) fn register_wasm_runtime_options(cmd: &CommandHandle) {
    cmd.option(
        "--wasm-profile [profile:wasm-profile]",
        "Set host WASM resource profile ceiling (minimal, standard, polyglot; default: minimal)",
        OptionConfig::default(),
    )
    .expect("--wasm-profile option should register");
    cmd.option(
        "--wasm-manifest [...path:string]",
        "Attach a binary postcard (or explicit .json) manifest to a --wasm plugin (repeatable)",
        OptionConfig::default(),
    )
    .expect("--wasm-manifest option should register");
    cmd.option(
        "--wasm-inject [...service:string]",
        "Grant host service capabilities to preloaded --wasm plugins (repeatable)",
        OptionConfig::default(),
    )
    .expect("--wasm-inject option should register");
    cmd.option(
        "--env-allow [...key:string]",
        "Allowlist host environment variable keys for the WASM env RPC bridge (repeatable)",
        OptionConfig::default(),
    )
    .expect("--env-allow option should register");
}

pub(super) fn register_allow_unsigned_wasm_option(cmd: &CommandHandle, description: &str) {
    cmd.option(
        "--allow-unsigned-wasm",
        description,
        OptionConfig::default(),
    )
    .expect("--allow-unsigned-wasm option should register");
}

pub(super) fn register_trust_key_option(cmd: &CommandHandle) {
    cmd.option(
        "--trust-key [...path:string]",
        "Path to a trusted ML-DSA-65 public key or postcard trust bundle (repeatable)",
        OptionConfig::default(),
    )
    .expect("--trust-key option should register");
}

pub(super) fn register_build_target_options(cmd: &CommandHandle) {
    cmd.option(
        "--release",
        "Build WASM plugins in release mode",
        OptionConfig::default(),
    )
    .expect("--release option should register");
    cmd.option(
        "--target [target:string]",
        "Compilation target triple for presets that accept a target (Rust, C/C++, Go/TinyGo; defaults to wasm32-wasip2)",
        OptionConfig::default(),
    )
    .expect("--target option should register");
    cmd.option(
        "--world [world:string]",
        "WIT world to target for polyglot presets (plugin, plugin-with-schema; defaults to plugin)",
        OptionConfig::default(),
    )
    .expect("--world option should register");
}

pub(super) fn register_jobs_option(cmd: &CommandHandle, description: &str) {
    cmd.option(
        "-j, --jobs [jobs:posint]",
        description,
        OptionConfig::default(),
    )
    .expect("--jobs option should register");
}

pub(super) fn register_json_option(cmd: &CommandHandle) {
    cmd.option(
        "--json",
        "Emit machine-readable JSON output",
        OptionConfig::default(),
    )
    .expect("--json option should register");
}

pub(super) fn extract_json_option(argv: &Argv) -> bool {
    argv.options
        .get("json")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub(super) fn register_graph_option(cmd: &CommandHandle) {
    cmd.option(
        "--graph [format:string]",
        "Export the dependency graph (dot, mermaid, json, postcard)",
        OptionConfig::default(),
    )
    .expect("--graph option should register");
}

pub(super) fn extract_graph_option(argv: &Argv) -> Result<Option<GraphFormat>, String> {
    match argv.options.get("graph") {
        None => Ok(None),
        Some(Value::String(raw)) => GraphFormat::parse(raw).map(Some),
        Some(_) => Err(
            "--graph requires a format (expected one of: dot, mermaid, json, postcard)".to_string(),
        ),
    }
}

pub(super) fn extract_env_options(argv: &Argv) -> Result<EnvLoadOptions, String> {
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
        extract_raw_string_list(opt, "--env-file requires a file path", &mut env_files)?;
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

pub(super) fn extract_string_list(
    opt: &Value,
    flag: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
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

pub(super) fn extract_posint_option(
    argv: &Argv,
    key: &str,
    flag: &str,
) -> Result<Option<u64>, String> {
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

pub(super) fn extract_u16_option(
    argv: &Argv,
    key: &str,
    flag: &str,
) -> Result<Option<u16>, String> {
    match argv.options.get(key) {
        None => Ok(None),
        Some(Value::Number(n))
            if n.is_finite() && *n >= 0.0 && *n <= f64::from(u16::MAX) && n.fract() == 0.0 =>
        {
            Ok(Some(*n as u16))
        }
        Some(Value::String(s)) => {
            let parsed = s
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("{flag} requires an integer between 0 and 65535"))?;
            Ok(Some(parsed))
        }
        Some(_) => Err(format!("{flag} requires an integer between 0 and 65535")),
    }
}

pub(super) fn extract_raw_string_list(
    opt: &Value,
    error_msg: &str,
    out: &mut Vec<String>,
) -> Result<(), String> {
    match opt {
        Value::List(items) => {
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(error_msg.to_string());
                };
                out.push(raw.to_string());
            }
            Ok(())
        }
        Value::String(raw) => {
            out.push(raw.clone());
            Ok(())
        }
        _ => Err(error_msg.to_string()),
    }
}

pub(super) fn extract_wasm_paths(opt: &Value, out: &mut Vec<String>) -> Result<(), String> {
    extract_raw_string_list(opt, "--wasm requires a .wasm plugin path", out)
}

pub(super) fn extract_build_flags(
    argv: &Argv,
) -> Result<(bool, String, Option<String>, Option<usize>), String> {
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
    let world = match argv.options.get("world") {
        None => None,
        Some(Value::String(s)) => Some(validate_wit_world(s)?.to_string()),
        Some(_) => {
            return Err(
                "--world requires a WIT world name (expected one of: plugin, plugin-with-schema)"
                    .to_string(),
            );
        }
    };
    let jobs = extract_posint_option(argv, "jobs", "--jobs")?
        .map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    Ok((release, target, world, jobs))
}

pub(super) fn extract_worker_config(
    argv: &Argv,
    base_config: &WorkerConfig,
    daemon_enabled: bool,
    watch_enabled: bool,
) -> Result<(WorkerConfig, EnvLoadOptions), String> {
    let mut worker_config = base_config.clone();
    worker_config.daemon.enabled = daemon_enabled;
    worker_config.watch = watch_enabled;
    apply_log_options(argv, base_config, &mut worker_config)?;

    let env = extract_env_options(argv)?;
    worker_config.mode = env.mode.clone().or_else(|| base_config.mode.clone());
    worker_config.env = env.clone();

    if let Some(profile_opt) = argv.options.get("wasmProfile") {
        match profile_opt {
            Value::String(raw) => {
                worker_config.wasm_profile = WasmResourceProfile::parse(raw).ok_or_else(|| {
                    format!(
                        "invalid wasm resource profile \"{raw}\" (expected one of: minimal, standard, polyglot)"
                    )
                })?;
            }
            _ => {
                return Err(
                    "--wasm-profile requires a profile (expected one of: minimal, standard, polyglot)"
                        .to_string(),
                );
            }
        }
    }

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

    if let Some(path) = argv.args.first().and_then(Value::as_str)
        && !path.is_empty()
    {
        worker_config.path = path.to_string();
    }

    worker_config
        .validate_plugins()
        .map_err(|err| err.to_string())?;

    Ok((worker_config, env))
}

pub(super) fn shell_param_type() -> ParamType {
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

pub(super) fn template_param_type() -> ParamType {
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

pub(super) fn register_scaffold_options(cmd: &CommandHandle) {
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

pub(super) fn extract_scaffold_options(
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
