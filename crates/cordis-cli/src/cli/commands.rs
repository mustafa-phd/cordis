use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;

use super::options::{
    ALLOW_UNSIGNED_WASM_RUNTIME_DESC, extract_build_flags, extract_env_options,
    extract_graph_option, extract_json_option, extract_posint_option, extract_scaffold_options,
    extract_string_list, extract_u16_option, extract_wasm_paths, extract_worker_config,
    log_format_param_type, log_level_param_type, log_rotate_param_type,
    register_allow_unsigned_wasm_option, register_build_target_options, register_env_options,
    register_graph_option, register_jobs_option, register_json_option, register_log_level_option,
    register_log_options, register_scaffold_options, register_trust_key_option,
    register_wasm_option, register_wasm_runtime_options, shell_param_type, template_param_type,
    wasm_profile_param_type,
};
use super::types::{
    BuildOptions, CORDIS_VERSION, CheckOptions, CliAction, ConfigFormat, ConfigOptions, DevOptions,
    DoctorOptions, InfoOptions, KeygenOptions, ManifestAction, ManifestCompileOptions,
    ManifestInspectOptions, ManifestValidateOptions, RunOptions, SchemaOptions, SignLedgerOptions,
    SignWasmOptions, VerifyWasmOptions, WitOptions,
};
use crate::config::{DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, WorkerConfig};
use crate::tooling_cli::{DEFAULT_WIT_VERSION, resolve_wit_contract};
use crate::{
    ArgvInput, Cli, CliConfig, CliError, CommandAlias, CommandConfig, Input, OptionConfig,
    SUPPORTED_SHELLS, Shell, Value, generate_completions,
};

/// Registers the root `--version` option and `init`, `new`, `run`, `build`, `dev`, `info`,
/// `check`, `config`, `doctor`, `keygen`, `sign-wasm`, `verify-wasm`, and `completions`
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
    cli.define("log-format", log_format_param_type());
    cli.define("log-rotate", log_rotate_param_type());
    cli.define("shell", shell_param_type());
    cli.define("template", template_param_type());
    cli.define("wasm-profile", wasm_profile_param_type());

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
    register_log_level_option(&info_cmd);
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

    // `cordis config [path]`
    let config_cmd = cli
        .command(
            "config [path]",
            "Inspect effective merged configuration with optional origin tracking",
            CommandConfig::default(),
        )
        .expect("config command should register");
    register_env_options(&config_cmd);
    config_cmd
        .option(
            "--format [format:string]",
            "Output format (yaml, json, postcard; defaults to yaml)",
            OptionConfig::default(),
        )
        .expect("--format option should register");
    config_cmd
        .option(
            "--key [path:string]",
            "Filter output to a dot-separated key path (e.g. server.port or 0.config.port)",
            OptionConfig::default(),
        )
        .expect("--key option should register");
    config_cmd
        .option(
            "--diff [mode:string]",
            "Compare effective merged configuration against another mode (e.g. production)",
            OptionConfig::default(),
        )
        .expect("--diff option should register");
    config_cmd
        .option(
            "--show-origin",
            "Show winning overlay file layer and environment source for resolved values",
            OptionConfig::default(),
        )
        .expect("--show-origin option should register");
    config_cmd
        .option(
            "--show-secrets",
            "Reveal sensitive values instead of redacting them as [REDACTED]",
            OptionConfig::default(),
        )
        .expect("--show-secrets option should register");
    let config_slot = Arc::clone(&pending_action);
    let config_default_path = base_config.path.clone();
    config_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| config_default_path.clone());
        let env = extract_env_options(argv)?;
        let format = match argv.options.get("format") {
            None => ConfigFormat::Yaml,
            Some(Value::String(raw)) if !raw.trim().is_empty() => ConfigFormat::parse(raw)?,
            Some(_) => {
                return Err(
                    "--format requires a format (expected one of: yaml, json, postcard)"
                        .to_string(),
                );
            }
        };
        let key = match argv.options.get("key") {
            None => None,
            Some(Value::String(raw)) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
            Some(_) => {
                return Err("--key requires a non-empty dot-separated path".to_string());
            }
        };
        let diff = match argv.options.get("diff") {
            None => None,
            Some(Value::String(raw)) if !raw.trim().is_empty() => Some(raw.trim().to_string()),
            Some(_) => {
                return Err("--diff requires a non-empty target mode name".to_string());
            }
        };
        let show_origin = argv
            .options
            .get("showOrigin")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let show_secrets = argv
            .options
            .get("showSecrets")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        *lock(&config_slot) = Some(CliAction::Config(ConfigOptions {
            path,
            env,
            format,
            key,
            diff,
            show_origin,
            show_secrets,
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
    register_allow_unsigned_wasm_option(
        &doctor_cmd,
        "Downgrade missing WASM ML-DSA-65 signatures from FAIL to WARN (dev only)",
    );
    doctor_cmd
        .option(
            "--allow-unsigned-ledger",
            "Downgrade missing ledger ML-DSA-65 checkpoint signatures from FAIL to WARN (dev only)",
            OptionConfig::default(),
        )
        .expect("--allow-unsigned-ledger option should register");
    register_trust_key_option(&doctor_cmd);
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
        let allow_unsigned_ledger = argv
            .options
            .get("allowUnsignedLedger")
            .and_then(Value::as_bool)
            .unwrap_or(false);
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
            allow_unsigned_ledger,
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
            "--name, --plugin-name [name:string]",
            "Logical plugin name embedded in the signature envelope (defaults to sidecar manifest name or .wasm file stem)",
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
            .get("pluginName")
            .or_else(|| argv.options.get("name"))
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

    // `cordis sign-ledger <ledger>`
    let sign_ledger_cmd = cli
        .command(
            "sign-ledger <ledger:string>",
            "Sign a postcard-encoded IntegrityLedger with an ML-DSA-65 secret key (<ledger>.sig)",
            CommandConfig::default(),
        )
        .expect("sign-ledger command should register");
    sign_ledger_cmd
        .option(
            "-k, --key [path:string]",
            "Path to the ML-DSA-65 secret key file (required)",
            OptionConfig::default(),
        )
        .expect("--key option should register");
    sign_ledger_cmd
        .option(
            "-o, --out [path:string]",
            "Output path for the detached postcard checkpoint signature (defaults to <ledger>.sig)",
            OptionConfig::default(),
        )
        .expect("--out option should register");
    let sign_ledger_slot = Arc::clone(&pending_action);
    sign_ledger_cmd.action(move |argv| {
        let ledger_path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "sign-ledger requires a <ledger> file path".to_string())?;
        let secret_key_path = argv
            .options
            .get("key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "sign-ledger requires --key <secret-key-path>".to_string())?;
        let out_path = argv
            .options
            .get("out")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string);
        *lock(&sign_ledger_slot) = Some(CliAction::SignLedger(SignLedgerOptions {
            ledger_path,
            secret_key_path,
            out_path,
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
            "--plugin-name [name:string]",
            "Expected logical plugin name bound in the signature envelope",
            OptionConfig::default(),
        )
        .expect("--plugin-name option should register");
    register_trust_key_option(&verify_wasm_cmd);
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
        let plugin_name = argv
            .options
            .get("pluginName")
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
            plugin_name,
        }));
        Ok(None)
    });

    // `cordis wit [--version <0.2.0|0.1.0>] [--out <path>]` (and `cordis wit export ...`)
    let wit_cmd = cli
        .command(
            "wit",
            "Export the embedded cordis:plugin WIT contract (0.2.0 by default, or 0.1.0) to stdout or a file",
            CommandConfig::default(),
        )
        .expect("wit command should register");
    wit_cmd
        .option(
            "-o, --out [path:string]",
            "Write the WIT contract to a file path instead of stdout",
            OptionConfig::default(),
        )
        .expect("--out option should register");
    wit_cmd
        .option(
            "--version [version:string]",
            "WIT contract version to export (0.2.0 or 0.1.0; defaults to 0.2.0)",
            OptionConfig::default(),
        )
        .expect("--version option should register");
    wit_cmd.alias("wit.export", CommandAlias::default());
    let wit_slot = Arc::clone(&pending_action);
    wit_cmd.action(move |argv| {
        let out_path = match argv.options.get("out") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--out requires a non-empty file path".to_string()),
        };
        let raw_version = match argv.options.get("version") {
            None => DEFAULT_WIT_VERSION,
            Some(Value::String(s)) if !s.trim().is_empty() => s.trim(),
            Some(_) => {
                return Err(
                    "--version requires a WIT contract version (valid versions: 0.2.0, 0.1.0)"
                        .to_string(),
                );
            }
        };
        let (canonical_version, _) = resolve_wit_contract(raw_version)?;
        *lock(&wit_slot) = Some(CliAction::Wit(WitOptions {
            out_path,
            version: canonical_version.to_string(),
        }));
        Ok(None)
    });

    // `cordis schema [-o, --out <path>] [--service <name>]`
    let schema_cmd = cli
        .command(
            "schema",
            "Export Draft 2020-12 JSON Schema for cordis.yml or a built-in service",
            CommandConfig::default(),
        )
        .expect("schema command should register");
    schema_cmd
        .option(
            "-o, --out [path:string]",
            "Write the JSON Schema to a file path instead of stdout",
            OptionConfig::default(),
        )
        .expect("--out option should register");
    schema_cmd
        .option(
            "--service [name:string]",
            "Export JSON Schema for a specific built-in @cordisjs/* service",
            OptionConfig::default(),
        )
        .expect("--service option should register");
    let schema_slot = Arc::clone(&pending_action);
    schema_cmd.action(move |argv| {
        let out_path = match argv.options.get("out") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--out requires a non-empty file path".to_string()),
        };
        let service = match argv.options.get("service") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--service requires a non-empty service name".to_string()),
        };
        *lock(&schema_slot) = Some(CliAction::Schema(SchemaOptions { out_path, service }));
        Ok(None)
    });

    // `cordis manifest` parent command + `compile`, `inspect`, `validate` subcommands
    let manifest_cmd = cli
        .command(
            "manifest",
            "Compile, inspect, and validate binary .postcard WASM plugin manifests",
            CommandConfig::default(),
        )
        .expect("manifest command should register");
    manifest_cmd.action(|_| {
        Err(
            "manifest requires a subcommand (expected one of: compile, inspect, validate)"
                .to_string(),
        )
    });

    let manifest_compile_cmd = cli
        .command(
            "manifest.compile <input:string>",
            "Compile a JSON plugin manifest into a validated binary .postcard sidecar",
            CommandConfig::default(),
        )
        .expect("manifest.compile command should register");
    manifest_compile_cmd.alias("manifest.build", CommandAlias::default());
    manifest_compile_cmd
        .option(
            "-o, --out [path:string]",
            "Output path for the binary .postcard manifest (defaults to <input>.postcard)",
            OptionConfig::default(),
        )
        .expect("--out option should register");
    let manifest_compile_slot = Arc::clone(&pending_action);
    manifest_compile_cmd.action(move |argv| {
        let input_path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "manifest compile requires an <input> JSON manifest path".to_string())?;
        let out_path = match argv.options.get("out") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--out requires a non-empty output file path".to_string()),
        };
        *lock(&manifest_compile_slot) = Some(CliAction::Manifest(ManifestAction::Compile(
            ManifestCompileOptions {
                input_path,
                out_path,
            },
        )));
        Ok(None)
    });

    let manifest_inspect_cmd = cli
        .command(
            "manifest.inspect <path:string>",
            "Inspect a binary .postcard (or explicit .json) WASM plugin manifest",
            CommandConfig::default(),
        )
        .expect("manifest.inspect command should register");
    register_json_option(&manifest_inspect_cmd);
    let manifest_inspect_slot = Arc::clone(&pending_action);
    manifest_inspect_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "manifest inspect requires a <path> manifest file".to_string())?;
        let json = extract_json_option(argv);
        *lock(&manifest_inspect_slot) = Some(CliAction::Manifest(ManifestAction::Inspect(
            ManifestInspectOptions { path, json },
        )));
        Ok(None)
    });

    let manifest_validate_cmd = cli
        .command(
            "manifest.validate <path:string>",
            "Validate a binary .postcard (or explicit .json) WASM plugin manifest",
            CommandConfig::default(),
        )
        .expect("manifest.validate command should register");
    register_json_option(&manifest_validate_cmd);
    let manifest_validate_slot = Arc::clone(&pending_action);
    manifest_validate_cmd.action(move |argv| {
        let path = argv
            .args
            .first()
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string)
            .ok_or_else(|| "manifest validate requires a <path> manifest file".to_string())?;
        let json = extract_json_option(argv);
        *lock(&manifest_validate_slot) = Some(CliAction::Manifest(ManifestAction::Validate(
            ManifestValidateOptions { path, json },
        )));
        Ok(None)
    });

    // `cordis completions <shell>`
    let completions_cmd = cli
        .command(
            "completions <shell:shell>",
            "Generate shell completion script (bash, zsh, fish, powershell)",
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
    register_wasm_runtime_options(&run_cmd);
    register_allow_unsigned_wasm_option(&run_cmd, ALLOW_UNSIGNED_WASM_RUNTIME_DESC);
    register_trust_key_option(&run_cmd);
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

        let (worker_config, env) =
            extract_worker_config(argv, &run_base_config, daemon_enabled, watch_enabled)?;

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
            "Compile declared polyglot WASM plugin sources (Rust, C/C++, Go/TinyGo, Python, JS/TS) into .wasm modules",
            CommandConfig::default(),
        )
        .expect("build command should register");
    register_build_target_options(&build_cmd);
    register_jobs_option(
        &build_cmd,
        "Maximum number of independent plugins to compile in parallel",
    );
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
        let (release, target, world, jobs) = extract_build_flags(argv)?;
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
            world,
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
            "Build polyglot WASM plugins, start Cordis in watch mode, and rebuild/reload on source changes",
            CommandConfig::default(),
        )
        .expect("dev command should register");
    register_build_target_options(&dev_cmd);
    dev_cmd
        .option(
            "--debounce [ms:posint]",
            "Debounce window in milliseconds for plugin source edits (defaults to 150)",
            OptionConfig::default(),
        )
        .expect("--debounce option should register");
    dev_cmd
        .option(
            "--hmr-port [port:natural]",
            "Loopback port for the dev HMR control server (0 selects an ephemeral port)",
            OptionConfig::default(),
        )
        .expect("--hmr-port option should register");
    register_jobs_option(
        &dev_cmd,
        "Maximum number of independent plugins to compile in parallel on startup",
    );
    register_log_options(&dev_cmd);
    register_wasm_option(&dev_cmd);
    register_wasm_runtime_options(&dev_cmd);
    register_allow_unsigned_wasm_option(&dev_cmd, ALLOW_UNSIGNED_WASM_RUNTIME_DESC);
    register_trust_key_option(&dev_cmd);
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
        let (release, target, world, jobs) = extract_build_flags(argv)?;
        let debounce_ms = extract_posint_option(argv, "debounce", "--debounce")?
            .unwrap_or(DEFAULT_DEV_DEBOUNCE_MS);
        let hmr_port =
            extract_u16_option(argv, "hmrPort", "--hmr-port")?.unwrap_or(DEFAULT_DEV_HMR_PORT);
        let sign_key = match argv.options.get("signKey") {
            None => None,
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(_) => return Err("--sign-key requires a non-empty secret key path".to_string()),
        };
        let (worker_config, env) = extract_worker_config(argv, &dev_base_config, false, true)?;

        let mut watch_ignore = Vec::new();
        if let Some(ignore_opt) = argv.options.get("watchIgnore") {
            extract_string_list(ignore_opt, "--watch-ignore", &mut watch_ignore)?;
        }

        let mut watch_extensions = Vec::new();
        if let Some(ext_opt) = argv.options.get("watchExt") {
            extract_string_list(ext_opt, "--watch-ext", &mut watch_extensions)?;
        }

        *lock(&dev_slot) = Some(CliAction::Dev(Box::new(DevOptions {
            config: worker_config,
            release,
            target,
            world,
            debounce_ms,
            hmr_port,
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
