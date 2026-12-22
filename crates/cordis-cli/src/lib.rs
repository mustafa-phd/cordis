#![forbid(unsafe_code)]

//! Pure command-line parser, command registry, and help renderer for Cordis.
//!
//! Port of `@cordisjs/cli`:
//! - [`Input`] trait with [`StringInput`] and [`ArgvInput`]
//! - Built-in parameter types (`string`, `text`, `boolean`, `number`, `integer`, `posint`, `natural`, `date`)
//! - [`Command`] option/argument parsing state machine with negative-number disambiguation
//! - Explicit read-only introspection methods on [`Cli`] and [`Command`] for help rendering
//! - Isolated `execute_argv` adapter on native targets keeping the core 100% pure and WASM-compatible.

use cordis_core::lock::lock;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod builder;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod builtin_registry;
#[cfg(feature = "runtime")]
pub mod cli;
pub mod command;
pub mod completions;
#[cfg(feature = "runtime")]
pub mod config;
#[cfg(feature = "runtime")]
pub mod diagnostics;
#[cfg(feature = "runtime")]
pub mod env_loader;
pub mod help;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod integrity_cli;
#[cfg(feature = "runtime")]
pub mod ipc;
pub mod parser;
#[cfg(feature = "runtime")]
pub mod policy;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub mod runtime;
pub mod suggest;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod supervisor;
#[cfg(feature = "runtime")]
pub mod tooling_cli;
pub mod types;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub mod worker;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use builder::{
    BuildError, BuildRunOptions, BuildSummary, DEFAULT_IGNORED_WATCH_DIRS, DevBuildEvent,
    DevWatchCoordinator, PluginBuildOutcome, PluginBuildSuccess, ResolvedPluginBuild,
    SourceWatchIndex, atomic_write_wasm, atomic_write_wasm_signature, build_all_plugins,
    build_all_plugins_with_signing, build_single_plugin, build_single_plugin_with_signing,
    compile_watch_ignore_matcher, detect_plugin_toolchain, load_plugin_builds_from_file,
    matches_source_watch_path, matches_source_watch_path_for_toolchain,
    matches_source_watch_path_with_filters, missing_toolchain_hint, normalize_watch_extension,
    preset_build_command, preset_build_steps, preset_watch_extensions, preset_watch_filenames,
    resolve_dev_signing_session, resolve_plugin_builds, resolve_plugin_toolchain, run_build,
    run_dev, source_watch_filter, try_source_watch_filter, try_source_watch_filter_for_preset,
    validate_rust_plugin_source,
};
#[cfg(all(feature = "runtime", feature = "hmr", not(target_arch = "wasm32")))]
pub use builder::{DevHmrServer, dev_build_event_to_reload_event};
#[cfg(feature = "runtime")]
pub use cli::{
    BuildOptions, CORDIS_VERSION, CheckOptions, CliAction, ConfigFormat, ConfigOptions, DevOptions,
    DoctorOptions, GraphFormat, InfoOptions, KeygenOptions, ManifestAction, ManifestCompileOptions,
    ManifestInspectOptions, ManifestValidateOptions, RunOptions, ScaffoldActionOptions,
    SchemaOptions, SignLedgerOptions, SignWasmOptions, VerifyWasmOptions, WitOptions, build_cli,
    parse_args, parse_input, render_completions,
};
pub use command::{
    ActionFn, Argv, Command, CommandAlias, CommandConfig, DefinitionError, OptionConfig, OptionDef,
    Param, ParamKind, UnknownNegative, UnknownOption, camelize, hyphenate, parse_params,
};
pub use completions::{SUPPORTED_SHELLS, Shell, generate_completions};
#[cfg(feature = "runtime")]
pub use config::{
    DEFAULT_CONFIG_PATH, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_WASM_BUILD_TARGET,
    DEFAULT_WIT_WORLD, DaemonConfig, EXIT_CODE_FATAL, EXIT_CODE_RELOAD, EnvLoadOptions,
    PluginBuildConfig, PluginBuildConfigError, PluginPolicyError, PluginToolchain,
    SUPPORTED_WIT_WORLDS, SignalKind, WASM_MANIFEST_SIDECAR_EXT, WorkerConfig,
    extract_plugin_builds, validate_wasm_plugin_path, validate_wit_world,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use config::{find_wasm_sidecar_manifest, load_wasm_manifest_file};
#[cfg(feature = "runtime")]
pub use diagnostics::{
    CheckDiagnostic, CheckDiagnosticKind, CheckReport, CheckStatus, ConfigDiffEntry,
    ConfigDiffKind, ConfigDiffOrigin, ConfigDiffReport, ConfigEnvOrigin, ConfigLayerSource,
    ConfigOriginEntry, ConfigOriginReport, ConfigOutput, DoctorCheck, DoctorReport, GraphOutput,
    InfoReport, REDACTED_VALUE, ResolvedConfig, WASM_MAGIC_HEADER, WASM_POLICY_STATUS,
    build_dependency_graph_for_config, build_env_doctor_check, builtin_plugin_schema,
    check_yaml_content, collect_info, diff_resolved_configs, export_config_json_schema,
    extract_referenced_env_vars, format_check_report, format_config_diff, format_dependency_graph,
    format_doctor_report, format_info, format_log_level, format_resolved_config, lookup_config_key,
    redact_config_value, run_check, run_config, run_doctor, to_dot, to_mermaid, write_dot,
    write_mermaid,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use diagnostics::{
    format_report_json, resolve_config_file_with_mode, run_check_file, run_check_file_with_mode,
    run_config_with_process_env, run_doctor_with_env, run_doctor_with_options,
};
#[cfg(feature = "runtime")]
pub use env_loader::{
    CliEnvResult, build_env_config, extra_env_pairs, format_env_parse_warning,
    format_env_parse_warnings, load_cli_env_with_reader, report_env_parse_warnings,
    report_env_parse_warnings_to, resolve_effective_mode,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use env_loader::{
    load_cli_env_for_config, load_cli_env_for_config_with_process_env, resolve_env_base_dir,
};
pub use help::{
    create_unknown_help_error, format_error, format_help_not_found, intercept_help,
    resolve_command_name, show_command_help, show_command_list, strip_ansi,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use integrity_cli::{
    KeygenOutput, SignLedgerOutput, SignWasmOutput, VerifyWasmOutput, format_keygen_output,
    format_sign_ledger_output, format_sign_wasm_output, format_verify_wasm_output, load_public_key,
    load_secret_key, load_trust_store_from_paths, run_keygen, run_sign_ledger, run_sign_wasm,
    run_verify_wasm,
};
#[cfg(feature = "runtime")]
pub use ipc::{
    ConfigBootstrap, DEFAULT_MAX_FRAME_SIZE, ExitPayload, FRAME_HEADER_LEN, HeartbeatPayload,
    IpcError, IpcMessage, SharedState, StartPayload, decode_frame, encode_frame,
};
pub use parser::{ArgvInput, Input, StringInput, Token};
#[cfg(feature = "runtime")]
pub use policy::{ExitDecision, SupervisorPolicy, WorkerExitStatus};
pub use suggest::{edit_distance, find_closest_match};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use supervisor::{Supervisor, SupervisorOutcome, WORKER_IPC_FLAG, WorkerLaunchSpec};
#[cfg(feature = "runtime")]
pub use tooling_cli::{
    CORDIS_PLUGIN_WIT, CORDIS_PLUGIN_WIT_V0_1_0, CORDIS_PLUGIN_WIT_V0_2_0, DEFAULT_WIT_VERSION,
    SUPPORTED_WIT_VERSIONS, resolve_wit_contract,
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use tooling_cli::{
    ManifestCompileOutput, ManifestInspectOutput, ManifestValidateOutput, SchemaExportOutput,
    WitExportOutput, default_manifest_output_path, format_manifest_compile_output,
    format_manifest_inspect_output, format_manifest_validate_output, run_manifest_compile,
    run_manifest_inspect, run_manifest_validate, run_schema, run_wit,
};
pub use types::{CliSyntaxError, ParamType, TypeParser, Value, builtin_types, parse_js_number};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use worker::{
    NativeRuntime, PreloadedWasmPlugin, SHORTCUT_HELP_HINT, ShortcutCommand, StartupError,
    StartupErrorKind, clear_terminal, format_shortcut_help, format_startup_error, parse_shortcut,
    run_in_process, run_in_process_with_env, run_supervised_worker, run_supervised_worker_default,
    spawn_tty_shortcut_listener,
};

/// Configuration for [`Cli`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliConfig {
    pub name: Option<String>,
    pub ansi: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            name: None,
            ansi: true,
        }
    }
}

impl CliConfig {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        cordis_core::encode_postcard(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        cordis_core::decode_postcard_lenient(bytes)
    }
}

struct CliInner {
    config: CliConfig,
    builtins: BTreeMap<String, ParamType>,
    commands: HashMap<u64, Command>,
    aliases: HashMap<String, u64>,
    next_id: u64,
}

/// Handle to a registered command inside a [`Cli`] instance.
#[derive(Clone)]
pub struct CommandHandle {
    cli: Cli,
    id: u64,
}

impl std::fmt::Debug for CommandHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandHandle")
            .field("id", &self.id)
            .finish()
    }
}

impl CommandHandle {
    /// Registers an alias for this command. Dot-prefixed aliases are local to the command.
    pub fn alias(&self, name: impl Into<String>, alias: CommandAlias) -> &Self {
        let name = name.into();
        let mut guard = lock(&self.cli.inner);
        if let Some(cmd) = guard.commands.get_mut(&self.id) {
            cmd.add_alias(name.clone(), alias);
            if !name.starts_with('.') {
                guard.aliases.insert(name, self.id);
            }
        }
        self
    }

    /// Declares an option on this command (e.g. `"-f, --force"` or `"--port <port:posint>"`).
    pub fn option(
        &self,
        source: &str,
        description: &str,
        config: OptionConfig,
    ) -> Result<&Self, DefinitionError> {
        let mut guard = lock(&self.cli.inner);
        let builtins = guard.builtins.clone();
        let resolve = |raw: Option<&str>| resolve_type_from_map(&builtins, raw);
        let cmd = guard
            .commands
            .get_mut(&self.id)
            .ok_or_else(|| DefinitionError("command has been disposed".to_string()))?;
        cmd.add_option(source, description, config, &resolve)?;
        Ok(self)
    }

    /// Sets the action handler executed when this command is invoked.
    pub fn action<F>(&self, handler: F) -> &Self
    where
        F: Fn(&Argv) -> Result<Option<String>, String> + Send + Sync + 'static,
    {
        let mut guard = lock(&self.cli.inner);
        if let Some(cmd) = guard.commands.get_mut(&self.id) {
            cmd.set_action(Arc::new(handler));
        }
        self
    }

    pub(crate) fn cli_action<F>(&self, handler: F) -> &Self
    where
        F: Fn(&Argv) -> Result<Option<String>, CliError> + Send + Sync + 'static,
    {
        let mut guard = lock(&self.cli.inner);
        if let Some(cmd) = guard.commands.get_mut(&self.id) {
            cmd.set_cli_action(Arc::new(handler));
        }
        self
    }

    /// Returns a cloned read-only snapshot of this [`Command`].
    pub fn snapshot(&self) -> Option<Command> {
        let guard = lock(&self.cli.inner);
        guard.commands.get(&self.id).cloned()
    }

    /// Parses `input` directly against this command.
    pub fn parse(&self, input: &mut dyn Input) -> Result<Argv, CliSyntaxError> {
        let cmd = self
            .snapshot()
            .ok_or_else(|| CliSyntaxError::new("command has been disposed"))?;
        cmd.parse(input, Vec::new(), BTreeMap::new())
    }

    /// Removes this command and all of its aliases from the [`Cli`].
    pub fn dispose(&self) {
        self.cli.dispose_command(self.id);
    }
}

/// Service for registering, parsing, and executing command-line commands.
#[derive(Clone)]
pub struct Cli {
    inner: Arc<Mutex<CliInner>>,
}

impl Default for Cli {
    fn default() -> Self {
        Self::new(CliConfig::default())
    }
}

impl Cli {
    /// Creates a new [`Cli`] with built-in types and the default `help` command registered.
    pub fn new(config: CliConfig) -> Self {
        let mut builtins = BTreeMap::new();
        for (name, pt) in builtin_types() {
            builtins.insert(name, pt);
        }
        let cli = Self {
            inner: Arc::new(Mutex::new(CliInner {
                config,
                builtins,
                commands: HashMap::new(),
                aliases: HashMap::new(),
                next_id: 0,
            })),
        };
        cli.register_help_command();
        cli
    }

    fn register_help_command(&self) {
        let cli_for_action = self.clone();
        let handle = self
            .command(
                "help [...command:string]",
                "Print help for a command",
                CommandConfig::default(),
            )
            .expect("built-in help command should register");
        handle
            .option("-H, --show-hidden", "", OptionConfig::default())
            .expect("help -H option should register");
        handle.cli_action(move |argv| {
            let show_hidden = argv
                .options
                .get("showHidden")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let parts: Vec<&str> = argv.args.iter().filter_map(Value::as_str).collect();
            if parts.is_empty() {
                return Ok(Some(show_command_list(&cli_for_action, show_hidden)));
            }
            match resolve_command_name(&cli_for_action, parts[0], &parts[1..], true) {
                Some((cmd, name)) => Ok(Some(show_command_help(
                    &cli_for_action,
                    &cmd,
                    &name,
                    show_hidden,
                ))),
                None => Err(CliError::Syntax(create_unknown_help_error(
                    &cli_for_action,
                    &parts,
                ))),
            }
        });
    }

    // ---- Explicit read-only introspection methods ----

    pub fn config(&self) -> CliConfig {
        lock(&self.inner).config.clone()
    }

    pub fn builtin_type(&self, name: &str) -> Option<ParamType> {
        lock(&self.inner).builtins.get(name).cloned()
    }

    pub fn resolve_alias(&self, alias: &str) -> Option<Command> {
        let guard = lock(&self.inner);
        let id = guard.aliases.get(alias)?;
        guard.commands.get(id).cloned()
    }

    pub fn commands(&self) -> Vec<Command> {
        let guard = lock(&self.inner);
        let mut entries: Vec<(u64, &Command)> =
            guard.commands.iter().map(|(&id, cmd)| (id, cmd)).collect();
        entries.sort_by_key(|(id, _)| *id);
        entries.into_iter().map(|(_, cmd)| cmd.clone()).collect()
    }

    /// Lists direct child commands of `parent_name`, sorted alphabetically by name.
    pub fn list_commands(
        &self,
        parent_name: &str,
        show_hidden: bool,
        include_root: bool,
    ) -> Vec<(String, Command)> {
        let guard = lock(&self.inner);
        let prefix = if parent_name.is_empty() {
            String::new()
        } else {
            format!("{parent_name}.")
        };
        let mut results = Vec::new();
        for cmd in guard.commands.values() {
            let Some(name) = cmd.aliases().first() else {
                continue;
            };
            if !show_hidden && cmd.config().hidden {
                continue;
            }
            if parent_name.is_empty() {
                if !include_root && name.is_empty() {
                    continue;
                }
                if name.contains('.') {
                    continue;
                }
            } else {
                if !name.starts_with(&prefix) {
                    continue;
                }
                if name[prefix.len()..].contains('.') {
                    continue;
                }
            }
            results.push((name.clone(), cmd.clone()));
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }

    pub fn subcommands(&self, parent_name: &str, show_hidden: bool) -> Vec<(String, Command)> {
        self.list_commands(parent_name, show_hidden, false)
    }

    /// Returns visible direct child command/alias names under `parent_name`, sorted alphabetically.
    pub fn subcommand_names(&self, parent_name: &str) -> Vec<String> {
        let guard = lock(&self.inner);
        let prefix = if parent_name.is_empty() {
            String::new()
        } else {
            format!("{parent_name}.")
        };
        let mut names = BTreeSet::new();
        for cmd in guard.commands.values() {
            if cmd.config().hidden {
                continue;
            }
            for alias in cmd.aliases() {
                if alias.is_empty() || alias.starts_with('.') {
                    continue;
                }
                if parent_name.is_empty() {
                    if !alias.contains('.') {
                        names.insert(alias.clone());
                    }
                } else if let Some(rest) = alias.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('.')
                {
                    names.insert(rest.to_string());
                }
            }
        }
        names.into_iter().collect()
    }

    /// Generates a shell completion script for this [`Cli`] targeting `shell`.
    pub fn generate_completions(&self, shell: Shell) -> String {
        generate_completions(self, shell)
    }

    // ---- Registration & mutation ----

    /// Registers a named parameter type for command arguments and options.
    pub fn define(&self, name: impl Into<String>, param_type: ParamType) {
        lock(&self.inner).builtins.insert(name.into(), param_type);
    }

    /// Removes a named parameter type.
    pub fn remove_type(&self, name: &str) -> Option<ParamType> {
        lock(&self.inner).builtins.remove(name)
    }

    /// Registers a command (or dot-separated subcommand) with optional positional argument syntax.
    pub fn command(
        &self,
        source: &str,
        description: &str,
        config: CommandConfig,
    ) -> Result<CommandHandle, DefinitionError> {
        let split_at = source
            .find(|c: char| c.is_whitespace() || matches!(c, '<' | '['))
            .unwrap_or(source.len());
        let path = hyphenate(&source[..split_at]);
        let rest = source[split_at..].trim_start();

        let mut guard = lock(&self.inner);
        let builtins = guard.builtins.clone();
        let resolve = |raw: Option<&str>| resolve_type_from_map(&builtins, raw);
        let arguments = parse_params(rest, ParamKind::Argument, &resolve)?;

        guard.next_id += 1;
        let id = guard.next_id;
        let cmd = Command::new(path.clone(), description.to_string(), config, arguments);
        guard.commands.insert(id, cmd);
        guard.aliases.insert(path, id);

        Ok(CommandHandle {
            cli: self.clone(),
            id,
        })
    }

    fn dispose_command(&self, target_id: u64) {
        let mut guard = lock(&self.inner);
        if let Some(cmd) = guard.commands.remove(&target_id) {
            for alias in cmd.aliases() {
                if guard.aliases.get(alias) == Some(&target_id) {
                    guard.aliases.remove(alias);
                }
            }
        }
    }

    /// Resolves and executes a command from `input`, returning its output string if any.
    pub fn execute(&self, input: &mut dyn Input) -> Result<Option<String>, CliError> {
        if let Some(help_text) = intercept_help(self, input).map_err(CliError::Syntax)? {
            return Ok(Some(help_text));
        }

        let mut resolved = self.resolve_alias("");
        let mut name = String::new();

        while !input.is_empty() {
            let Some(token) = input.next_token() else {
                break;
            };
            let sub_name = if name.is_empty() {
                token.content.clone()
            } else {
                format!("{name}.{}", token.content)
            };
            if let Some(sub) = self.resolve_alias(&sub_name) {
                resolved = Some(sub);
                name = sub_name;
            } else {
                input.unshift(token);
                break;
            }
        }

        let Some(cmd) = resolved else {
            if input.is_empty() {
                return Err(CliError::Syntax(CliSyntaxError::new("no command provided")));
            }
            let unknown = input.next_token().map(|t| t.content).unwrap_or_default();
            let candidates = self.subcommand_names("");
            let suggestion = find_closest_match(&unknown, &candidates);
            let hint = suggestion
                .map(|s| format!(". Did you mean \"{s}\"?"))
                .unwrap_or_default();
            return Err(CliError::Syntax(
                CliSyntaxError::new(format!("command \"{unknown}\" not found{hint}"))
                    .with_token(unknown),
            ));
        };

        let (preset_args, preset_options) = match cmd.alias_config(&name) {
            Some(alias) => (alias.args.clone(), alias.options.clone()),
            None => (Vec::new(), BTreeMap::new()),
        };

        let argv = match cmd.parse(input, preset_args, preset_options) {
            Ok(a) => a,
            Err(mut err) => {
                if err.message == "too many arguments" {
                    let candidates = self.subcommand_names(&name);
                    if !candidates.is_empty() {
                        let suggestion = err
                            .token
                            .as_deref()
                            .and_then(|tok| find_closest_match(tok, &candidates));
                        let hint = suggestion
                            .map(|s| format!(". Did you mean \"{s}\"?"))
                            .unwrap_or_default();
                        err.message = match &err.token {
                            Some(tok) => format!("unknown command \"{tok}\"{hint}"),
                            None => "unknown command".to_string(),
                        };
                    }
                }
                return Err(CliError::Syntax(err.with_command(name)));
            }
        };

        cmd.run_action(&argv).map_err(|err| match err {
            CliError::Syntax(s) => CliError::Syntax(s.with_command(name)),
            other => other,
        })
    }

    /// Resolves effective ANSI color output given configured `ansi`, stream TTY states, and `NO_COLOR`.
    pub fn resolve_ansi(
        configured_ansi: bool,
        stdout_is_tty: bool,
        stderr_is_tty: bool,
        no_color: bool,
    ) -> bool {
        configured_ansi && stdout_is_tty && stderr_is_tty && !no_color
    }

    /// Native-only adapter that executes `std::env::args().skip(1)`, writing output
    /// to stdout or formatted errors to stderr and returning an exit code (`0` or `1`).
    ///
    /// Disables ANSI escape sequences when stdout or stderr is not a TTY or `NO_COLOR` is set.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn execute_argv(&self) -> i32 {
        use std::io::IsTerminal;

        let stdout_is_tty = std::io::stdout().is_terminal();
        let stderr_is_tty = std::io::stderr().is_terminal();
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let prev_ansi = {
            let mut guard = lock(&self.inner);
            let prev = guard.config.ansi;
            guard.config.ansi = Self::resolve_ansi(prev, stdout_is_tty, stderr_is_tty, no_color);
            prev
        };
        struct RestoreAnsi<'a> {
            cli: &'a Cli,
            prev: bool,
        }
        impl Drop for RestoreAnsi<'_> {
            fn drop(&mut self) {
                lock(&self.cli.inner).config.ansi = self.prev;
            }
        }
        let _restore = RestoreAnsi {
            cli: self,
            prev: prev_ansi,
        };

        let mut input = ArgvInput::from_env();
        self.execute_with_writers(&mut input, &mut std::io::stdout(), &mut std::io::stderr())
    }

    /// Executes `input`, writing stdout/stderr to the provided sinks and returning an exit code.
    pub fn execute_with_writers(
        &self,
        input: &mut dyn Input,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> i32 {
        match self.execute(input) {
            Ok(Some(output)) => {
                let _ = writeln!(stdout, "{output}");
                0
            }
            Ok(None) => 0,
            Err(CliError::Syntax(err)) => {
                let formatted = format_error(self, &err.command, &err.message);
                let _ = writeln!(stderr, "{formatted}");
                1
            }
            Err(CliError::Runtime(err)) => {
                let _ = writeln!(stderr, "{err}");
                1
            }
        }
    }
}

/// Top-level execution error distinguishing syntax/validation errors from runtime action errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Syntax(CliSyntaxError),
    Runtime(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(e) => write!(f, "{e}"),
            Self::Runtime(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CliError {}

fn resolve_type_from_map(
    builtins: &BTreeMap<String, ParamType>,
    raw: Option<&str>,
) -> Result<ParamType, DefinitionError> {
    match raw {
        None => Ok(ParamType::new(
            None,
            Arc::new(|s| Ok(Value::String(s.to_string()))),
            false,
            false,
        )),
        Some(name) => builtins
            .get(name)
            .cloned()
            .ok_or_else(|| DefinitionError(format!("unknown type \"{name}\""))),
    }
}
