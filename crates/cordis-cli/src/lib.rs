#![forbid(unsafe_code)]

//! Pure command-line parser, command registry, and help renderer for Cordis.
//!
//! Port of `@cordisjs/cli`:
//! - [`Input`] trait with [`StringInput`] and [`ArgvInput`]
//! - Built-in parameter types (`string`, `text`, `boolean`, `number`, `integer`, `posint`, `natural`, `date`)
//! - [`Command`] option/argument parsing state machine with negative-number disambiguation
//! - Explicit read-only introspection methods on [`Cli`] and [`Command`] for help rendering
//! - Isolated `execute_argv` adapter on native targets keeping the core 100% pure and WASM-compatible.

pub mod command;
pub mod completions;
pub mod help;
pub mod parser;
pub mod suggest;
pub mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

pub use command::{
    camelize, hyphenate, parse_params, ActionFn, Argv, Command, CommandAlias, CommandConfig,
    DefinitionError, OptionConfig, OptionDef, Param, ParamKind, UnknownNegative, UnknownOption,
};
pub use completions::{generate_completions, Shell, SUPPORTED_SHELLS};
pub use help::{
    create_unknown_help_error, format_error, format_help_not_found, intercept_help,
    resolve_command_name, show_command_help, show_command_list, strip_ansi,
};
pub use parser::{ArgvInput, Input, StringInput, Token};
pub use suggest::{edit_distance, find_closest_match};
pub use types::{builtin_types, parse_js_number, CliSyntaxError, ParamType, TypeParser, Value};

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
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

struct CliInner {
    config: CliConfig,
    builtins: BTreeMap<String, ParamType>,
    commands: Vec<(u64, Command)>,
    aliases: BTreeMap<String, u64>,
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
        let mut guard = self.cli.inner.lock().unwrap();
        if let Some((_, cmd)) = guard.commands.iter_mut().find(|(id, _)| *id == self.id) {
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
        let mut guard = self.cli.inner.lock().unwrap();
        let builtins = guard.builtins.clone();
        let resolve = |raw: Option<&str>| resolve_type_from_map(&builtins, raw);
        let cmd = guard
            .commands
            .iter_mut()
            .find(|(id, _)| *id == self.id)
            .map(|(_, c)| c)
            .ok_or_else(|| DefinitionError("command has been disposed".to_string()))?;
        cmd.add_option(source, description, config, &resolve)?;
        Ok(self)
    }

    /// Sets the action handler executed when this command is invoked.
    pub fn action<F>(&self, handler: F) -> &Self
    where
        F: Fn(&Argv) -> Result<Option<String>, String> + Send + Sync + 'static,
    {
        let mut guard = self.cli.inner.lock().unwrap();
        if let Some((_, cmd)) = guard.commands.iter_mut().find(|(id, _)| *id == self.id) {
            cmd.set_action(Arc::new(handler));
        }
        self
    }

    pub(crate) fn cli_action<F>(&self, handler: F) -> &Self
    where
        F: Fn(&Argv) -> Result<Option<String>, CliError> + Send + Sync + 'static,
    {
        let mut guard = self.cli.inner.lock().unwrap();
        if let Some((_, cmd)) = guard.commands.iter_mut().find(|(id, _)| *id == self.id) {
            cmd.set_cli_action(Arc::new(handler));
        }
        self
    }

    /// Returns a cloned read-only snapshot of this [`Command`].
    pub fn snapshot(&self) -> Option<Command> {
        let guard = self.cli.inner.lock().unwrap();
        guard
            .commands
            .iter()
            .find(|(id, _)| *id == self.id)
            .map(|(_, c)| c.clone())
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
                commands: Vec::new(),
                aliases: BTreeMap::new(),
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
        self.inner.lock().unwrap().config.clone()
    }

    pub fn builtin_type(&self, name: &str) -> Option<ParamType> {
        self.inner.lock().unwrap().builtins.get(name).cloned()
    }

    pub fn resolve_alias(&self, alias: &str) -> Option<Command> {
        let guard = self.inner.lock().unwrap();
        let id = *guard.aliases.get(alias)?;
        guard
            .commands
            .iter()
            .find(|(cid, _)| *cid == id)
            .map(|(_, c)| c.clone())
    }

    pub fn commands(&self) -> Vec<Command> {
        self.inner
            .lock()
            .unwrap()
            .commands
            .iter()
            .map(|(_, c)| c.clone())
            .collect()
    }

    /// Lists direct child commands of `parent_name`, sorted alphabetically by name.
    pub fn list_commands(
        &self,
        parent_name: &str,
        show_hidden: bool,
        include_root: bool,
    ) -> Vec<(String, Command)> {
        let guard = self.inner.lock().unwrap();
        let prefix = if parent_name.is_empty() {
            String::new()
        } else {
            format!("{parent_name}.")
        };
        let mut results = Vec::new();
        for (_, cmd) in &guard.commands {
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
        let guard = self.inner.lock().unwrap();
        let prefix = if parent_name.is_empty() {
            String::new()
        } else {
            format!("{parent_name}.")
        };
        let mut names = BTreeSet::new();
        for (_, cmd) in &guard.commands {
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
                } else if let Some(rest) = alias.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('.') {
                        names.insert(rest.to_string());
                    }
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
        self.inner
            .lock()
            .unwrap()
            .builtins
            .insert(name.into(), param_type);
    }

    /// Removes a named parameter type.
    pub fn remove_type(&self, name: &str) -> Option<ParamType> {
        self.inner.lock().unwrap().builtins.remove(name)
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

        let mut guard = self.inner.lock().unwrap();
        let builtins = guard.builtins.clone();
        let resolve = |raw: Option<&str>| resolve_type_from_map(&builtins, raw);
        let arguments = parse_params(rest, ParamKind::Argument, &resolve)?;

        guard.next_id += 1;
        let id = guard.next_id;
        let cmd = Command::new(path.clone(), description.to_string(), config, arguments);
        guard.commands.push((id, cmd));
        guard.aliases.insert(path, id);

        Ok(CommandHandle {
            cli: self.clone(),
            id,
        })
    }

    fn dispose_command(&self, target_id: u64) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(pos) = guard.commands.iter().position(|(id, _)| *id == target_id) {
            let (_, cmd) = guard.commands.remove(pos);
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

        let argv = match cmd.parse(input, Vec::new(), BTreeMap::new()) {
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
            let mut guard = self.inner.lock().unwrap();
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
                self.cli.inner.lock().unwrap().config.ansi = self.prev;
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
