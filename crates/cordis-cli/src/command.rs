use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::parser::Input;
use crate::suggest::find_closest_match;
use crate::types::{parse_js_number, CliSyntaxError, ParamType, Value};
use crate::CliError;

/// How unknown negative numeric tokens (e.g. `-5`) are interpreted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownNegative {
    #[default]
    String,
    Option,
}

/// How unknown options are handled during [`Command::parse`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownOption {
    #[default]
    Error,
    Allow,
}

/// Configuration for a [`Command`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandConfig {
    pub unknown_negative: UnknownNegative,
    pub unknown_option: UnknownOption,
    pub hidden: bool,
}

/// Preset arguments and options associated with a command alias.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CommandAlias {
    pub options: BTreeMap<String, Value>,
    pub args: Vec<Value>,
}

/// Whether a [`Param`] belongs to positional arguments or an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamKind {
    Argument,
    Option,
}

/// Parsed parameter definition (`<name:type>` or `[...name:type]`).
#[derive(Debug, Clone)]
pub struct Param {
    pub kind: ParamKind,
    pub name: String,
    pub variadic: bool,
    pub required: bool,
    pub param_type: ParamType,
}

/// Configuration passed when declaring an option on a [`Command`].
#[derive(Clone, Default)]
pub struct OptionConfig {
    pub param_type: Option<ParamType>,
    pub type_name: Option<String>,
    pub default: Option<Value>,
    pub desc_path: Option<String>,
    pub hidden: bool,
}

impl OptionConfig {
    pub fn with_default(mut self, value: impl Into<Value>) -> Self {
        self.default = Some(value.into());
        self
    }

    pub fn with_type_name(mut self, name: impl Into<String>) -> Self {
        self.type_name = Some(name.into());
        self
    }

    pub fn with_type(mut self, param_type: ParamType) -> Self {
        self.param_type = Some(param_type);
        self
    }

    pub fn hidden(mut self) -> Self {
        self.hidden = true;
        self
    }
}

/// Registered option metadata on a [`Command`].
#[derive(Debug, Clone)]
pub struct OptionDef {
    pub source: String,
    pub description: String,
    pub names: Vec<String>,
    pub param: Option<Param>,
    pub default: Option<Value>,
    pub desc_path: Option<String>,
    pub hidden: bool,
}

/// Result of parsing an [`Input`] stream against a [`Command`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Argv {
    pub command: String,
    pub args: Vec<Value>,
    pub options: BTreeMap<String, Value>,
}

/// Action handler invoked when a command executes.
pub type ActionFn = Arc<dyn Fn(&Argv) -> Result<Option<String>, String> + Send + Sync>;

pub(crate) type CliActionFn = Arc<dyn Fn(&Argv) -> Result<Option<String>, CliError> + Send + Sync>;

#[derive(Clone)]
enum StoredAction {
    User(ActionFn),
    Cli(CliActionFn),
}

/// Error returned when declaring invalid command or option syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefinitionError(pub String);

impl std::fmt::Display for DefinitionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DefinitionError {}

/// Converts kebab-case / snake_case option names to camelCase (matching `cosmokit`'s `camelize`).
pub fn camelize(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut upper_next = false;
    for ch in source.chars() {
        if ch == '-' || ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Converts camelCase / underscore command names to hyphenated form (matching `cosmokit`'s `hyphenate`).
pub fn hyphenate(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let chars: Vec<char> = source.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && chars[idx - 1] != '-' && chars[idx - 1] != '_' && chars[idx - 1] != '.' {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parses bracketed `<required>` and `[optional]` parameters from `source`.
pub fn parse_params(
    source: &str,
    kind: ParamKind,
    resolve_type: &dyn Fn(Option<&str>) -> Result<ParamType, DefinitionError>,
) -> Result<Vec<Param>, DefinitionError> {
    let mut params = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let open = bytes[i];
        if open != b'<' && open != b'[' {
            i += 1;
            continue;
        }
        let close = if open == b'<' { b'>' } else { b']' };
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end] != close && bytes[end] != open {
            end += 1;
        }
        if end < bytes.len() && bytes[end] == close {
            let mut raw = &source[start..end];
            let mut variadic = false;
            if let Some(stripped) = raw.strip_prefix("...") {
                raw = stripped;
                variadic = true;
            }
            let (name, raw_type) = match raw.split_once(':') {
                Some((n, t)) => (n, Some(t)),
                None => (raw, None),
            };
            let param_type = resolve_type(raw_type)?;
            params.push(Param {
                kind,
                name: name.to_string(),
                variadic,
                required: open == b'<',
                param_type,
            });
            i = end + 1;
        } else {
            i += 1;
        }
    }

    Ok(params)
}

/// Registered CLI command with typed arguments, options, aliases, and an optional action handler.
#[derive(Clone)]
pub struct Command {
    name: String,
    description: String,
    config: CommandConfig,
    arguments: Vec<Param>,
    options: Vec<OptionDef>,
    option_dict: HashMap<String, usize>,
    alias_order: Vec<String>,
    aliases: HashMap<String, CommandAlias>,
    action: Option<StoredAction>,
}

impl Command {
    pub(crate) fn new(
        name: String,
        description: String,
        config: CommandConfig,
        arguments: Vec<Param>,
    ) -> Self {
        let mut aliases = HashMap::new();
        aliases.insert(name.clone(), CommandAlias::default());
        Self {
            alias_order: vec![name.clone()],
            name,
            description,
            config,
            arguments,
            options: Vec::new(),
            option_dict: HashMap::new(),
            aliases,
            action: None,
        }
    }

    // ---- Explicit read-only introspection methods (used by help.rs) ----

    /// Primary canonical name of this command.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Human-readable description displayed in help output.
    pub fn description(&self) -> &str {
        &self.description
    }

    /// Configuration options for this command.
    pub fn config(&self) -> &CommandConfig {
        &self.config
    }

    /// Positional argument declarations in registration order.
    pub fn arguments(&self) -> &[Param] {
        &self.arguments
    }

    /// Option declarations in registration order.
    pub fn options(&self) -> &[OptionDef] {
        &self.options
    }

    /// Looks up an option definition by camelized name or short flag.
    pub fn option_by_name(&self, name: &str) -> Option<&OptionDef> {
        self.option_dict.get(name).map(|&idx| &self.options[idx])
    }

    /// All alias names in registration order (index 0 is the primary name).
    pub fn aliases(&self) -> &[String] {
        &self.alias_order
    }

    /// Preset configuration for a specific alias name, if registered.
    pub fn alias_config(&self, name: &str) -> Option<&CommandAlias> {
        self.aliases.get(name)
    }

    // ---- Registration helpers ----

    pub(crate) fn add_alias(&mut self, name: String, alias: CommandAlias) {
        if !self.aliases.contains_key(&name) {
            self.alias_order.push(name.clone());
        }
        self.aliases.insert(name, alias);
    }

    pub(crate) fn add_option(
        &mut self,
        source: &str,
        description: &str,
        config: OptionConfig,
        resolve_type: &dyn Fn(Option<&str>) -> Result<ParamType, DefinitionError>,
    ) -> Result<(), DefinitionError> {
        let mut def = source.trim_start();
        let mut names = Vec::new();

        while def.starts_with('-') {
            let dashes = def.bytes().take_while(|&b| b == b'-').count();
            let after_dashes = &def[dashes..];
            let name_end = after_dashes
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | '<' | '['))
                .unwrap_or(after_dashes.len());
            if name_end == 0 {
                break;
            }
            let raw_name = &after_dashes[..name_end];
            if raw_name.len() > 1 && dashes == 1 {
                return Err(DefinitionError("invalid option name".to_string()));
            }
            names.push(camelize(raw_name));
            let rest = &after_dashes[name_end..];
            let skip = rest
                .find(|c: char| !c.is_whitespace() && c != ',')
                .unwrap_or(rest.len());
            def = &rest[skip..];
        }

        let mut params = parse_params(def, ParamKind::Option, resolve_type)?;
        if params.len() > 1 {
            return Err(DefinitionError(
                "option accepts at most one argument".to_string(),
            ));
        }
        let mut param = params.pop();

        if config.param_type.is_some() || config.type_name.is_some() {
            let Some(p) = param.as_mut() else {
                return Err(DefinitionError(
                    "option with type requires argument".to_string(),
                ));
            };
            if let Some(pt) = config.param_type {
                p.param_type = pt;
            } else if let Some(ref tn) = config.type_name {
                p.param_type = resolve_type(Some(tn.as_str()))?;
            }
        }

        let conflicts: Vec<&str> = names
            .iter()
            .filter(|n| self.option_dict.contains_key(n.as_str()))
            .map(String::as_str)
            .collect();
        if !conflicts.is_empty() {
            return Err(DefinitionError(format!(
                "duplicate option: {}",
                conflicts.join(", ")
            )));
        }

        let idx = self.options.len();
        for name in &names {
            self.option_dict.insert(name.clone(), idx);
        }
        self.options.push(OptionDef {
            source: source.to_string(),
            description: description.to_string(),
            names,
            param,
            default: config.default,
            desc_path: config.desc_path,
            hidden: config.hidden,
        });
        Ok(())
    }

    pub(crate) fn set_action(&mut self, action: ActionFn) {
        self.action = Some(StoredAction::User(action));
    }

    pub(crate) fn set_cli_action(&mut self, action: CliActionFn) {
        self.action = Some(StoredAction::Cli(action));
    }

    pub(crate) fn run_action(&self, argv: &Argv) -> Result<Option<String>, CliError> {
        match &self.action {
            Some(StoredAction::User(handler)) => handler(argv).map_err(CliError::Runtime),
            Some(StoredAction::Cli(handler)) => handler(argv),
            None => Ok(None),
        }
    }

    fn option_flag_candidates(&self) -> Vec<String> {
        let mut flags = BTreeSet::new();
        flags.insert("--help".to_string());
        for opt in &self.options {
            if opt.hidden {
                continue;
            }
            for name in &opt.names {
                if name.chars().count() > 1 {
                    flags.insert(format!("--{}", hyphenate(name)));
                } else {
                    flags.insert(format!("-{name}"));
                }
            }
        }
        flags.into_iter().collect()
    }

    /// Parse positional arguments and options from `input` against this command's declarations.
    ///
    /// Mirrors `packages/cli/src/command.ts:L226-L358`.
    pub fn parse(
        &self,
        input: &mut dyn Input,
        mut args: Vec<Value>,
        mut options: BTreeMap<String, Value>,
    ) -> Result<Argv, CliSyntaxError> {
        let mut variadic: Option<&Param> =
            self.arguments.iter().take(args.len()).find(|p| p.variadic);
        // Maps option.source -> Some(value) or None (explicitly negated via `--no-xxx`).
        let mut parsed_options: HashMap<String, Option<Value>> = HashMap::new();

        if !options.is_empty() {
            let mut unmatched = BTreeMap::new();
            for (key, value) in std::mem::take(&mut options) {
                let matched_opt = self
                    .option_by_name(&key)
                    .or_else(|| self.option_by_name(&camelize(&key)));
                if let Some(opt) = matched_opt {
                    let seeded = if opt.param.as_ref().is_some_and(|p| p.variadic) {
                        match value {
                            Value::List(items) => Value::List(items),
                            other => Value::List(vec![other]),
                        }
                    } else {
                        value
                    };
                    parsed_options.insert(opt.source.clone(), Some(seeded));
                } else {
                    unmatched.insert(key, value);
                }
            }
            options = unmatched;
        }

        let is_param = |content: &str, quotes: &Option<(String, String)>| -> bool {
            if !content.starts_with('-') {
                return true;
            }
            if quotes.is_some() {
                return true;
            }
            let is_numeric = parse_js_number(content).is_some();
            is_numeric
                && self.config.unknown_negative != UnknownNegative::Option
                && !self.option_dict.contains_key(&content[1..])
        };

        while !input.is_empty() {
            let param = self.arguments.get(args.len()).or(variadic);
            if let Some(p) = param {
                if p.variadic {
                    variadic = Some(p);
                }
                if p.param_type.greedy {
                    let drained = input.drain();
                    args.push(p.param_type.parse(&drained)?);
                    break;
                }
            }

            let Some(token) = input.next_token() else {
                break;
            };
            if is_param(&token.content, &token.quotes) {
                let Some(p) = param else {
                    return Err(CliSyntaxError::new("too many arguments").with_token(token.content));
                };
                args.push(p.param_type.parse(&token.content)?);
                continue;
            }

            let raw = token.content;
            let bytes = raw.as_bytes();
            let mut i = 0;
            while i < bytes.len() && bytes[i] == b'-' {
                i += 1;
            }
            let mut j = (i + 1).min(bytes.len());
            while j < bytes.len() && bytes[j] != b'=' {
                j += 1;
            }

            let raw_name = &raw[i..j];
            let has_equals = j < bytes.len();
            let names: Vec<String> = if i > 1 {
                vec![camelize(raw_name)]
            } else {
                raw_name.chars().map(|c| c.to_string()).collect()
            };
            let mut content = if has_equals {
                raw[j + 1..].to_string()
            } else {
                String::new()
            };
            let mut quotes: Option<(String, String)> = None;
            let mut has_value = has_equals;

            if !has_equals {
                let last_name = names.last().map(String::as_str).unwrap_or("");
                if let Some(opt) = self.option_by_name(last_name) {
                    if let Some(ref p) = opt.param {
                        if p.param_type.greedy {
                            content = input.drain();
                            has_value = true;
                        } else if p.required {
                            if input.is_empty() {
                                return Err(CliSyntaxError::new(format!(
                                    "option \"{}\" requires a value",
                                    opt.source
                                )));
                            }
                            if let Some(next_tok) = input.next_token() {
                                content = next_tok.content;
                                quotes = next_tok.quotes;
                                has_value = true;
                            }
                        } else if !input.is_empty() {
                            if let Some(next_tok) = input.next_token() {
                                if is_param(&next_tok.content, &next_tok.quotes) {
                                    content = next_tok.content;
                                    quotes = next_tok.quotes;
                                    has_value = true;
                                } else {
                                    input.unshift(next_tok);
                                }
                            }
                        }
                    }
                } else if i > 1 && raw_name.starts_with("no-") {
                    let negated = camelize(&raw_name[3..]);
                    if let Some(opt) = self.option_by_name(&negated) {
                        // Explicitly set None so default is skipped.
                        parsed_options.insert(opt.source.clone(), None);
                        continue;
                    }
                } else if !input.is_empty() && self.config.unknown_option == UnknownOption::Allow {
                    if let Some(next_tok) = input.next_token() {
                        if is_param(&next_tok.content, &next_tok.quotes) {
                            content = next_tok.content;
                            quotes = next_tok.quotes;
                            has_value = true;
                        } else {
                            input.unshift(next_tok);
                        }
                    }
                }
            }

            for (idx, name) in names.iter().enumerate() {
                let is_last = idx + 1 == names.len();
                let cur_content = if is_last { content.as_str() } else { "" };

                if let Some(opt) = self.option_by_name(name) {
                    let value = match &opt.param {
                        None => Value::Bool(true),
                        Some(p) if is_last && has_value => p.param_type.parse(cur_content)?,
                        Some(p) if !p.required => Value::Bool(true),
                        Some(_) => {
                            return Err(CliSyntaxError::new(format!(
                                "option \"{}\" requires a value",
                                opt.source
                            )));
                        }
                    };
                    if opt.param.as_ref().is_some_and(|p| p.variadic) {
                        let entry = parsed_options
                            .entry(opt.source.clone())
                            .or_insert_with(|| Some(Value::List(Vec::new())));
                        match entry {
                            Some(Value::List(list)) => list.push(value),
                            slot => *slot = Some(Value::List(vec![value])),
                        }
                    } else {
                        parsed_options.insert(opt.source.clone(), Some(value));
                    }
                } else if self.config.unknown_option == UnknownOption::Allow {
                    let val = if is_last && (has_value || quotes.is_some()) {
                        Value::String(cur_content.to_string())
                    } else {
                        Value::Bool(true)
                    };
                    options.insert(name.clone(), val);
                } else {
                    let long_candidates = || -> Vec<String> {
                        self.option_flag_candidates()
                            .into_iter()
                            .filter_map(|c| c.strip_prefix("--").map(ToString::to_string))
                            .collect()
                    };
                    if i == 1 && raw_name.chars().count() > 1 {
                        let candidates = long_candidates();
                        let matched_long = candidates
                            .iter()
                            .find(|c| c.eq_ignore_ascii_case(raw_name))
                            .cloned()
                            .or_else(|| find_closest_match(raw_name, &candidates));
                        if let Some(s) = matched_long {
                            let display_flag = format!("-{raw_name}");
                            return Err(CliSyntaxError::new(format!(
                                "unknown option: \"{display_flag}\"\n\n  tip: a similar argument exists: '--{s}'\n\nFor more information, try '--help'."
                            ))
                            .with_token(display_flag));
                        }
                    }
                    let display_flag = if i > 1 {
                        format!("--{raw_name}")
                    } else {
                        format!("-{name}")
                    };
                    let suggestion = if i > 1 {
                        let candidates = long_candidates();
                        find_closest_match(raw_name, &candidates)
                    } else {
                        None
                    };
                    let hint = suggestion
                        .map(|s| format!(". Did you mean \"--{s}\"?"))
                        .unwrap_or_default();
                    return Err(CliSyntaxError::new(format!(
                        "unknown option: \"{display_flag}\"{hint}"
                    ))
                    .with_token(display_flag));
                }
            }
        }

        // Validate required positional arguments.
        let required_args: Vec<&Param> = self.arguments.iter().filter(|a| a.required).collect();
        if args.len() < required_args.len() {
            let missing: Vec<String> = required_args[args.len()..]
                .iter()
                .map(|a| format!("\"{}\"", a.name))
                .collect();
            return Err(CliSyntaxError::new(format!(
                "missing arguments: {}",
                missing.join(", ")
            )));
        }

        // Apply defaults and validate required options.
        let mut missing_opts = Vec::new();
        for opt in &self.options {
            let value = if let Some(entry) = parsed_options.get(&opt.source) {
                entry.clone()
            } else {
                opt.default.clone()
            };
            match value {
                None => {
                    if opt.param.as_ref().is_some_and(|p| p.required) {
                        missing_opts.push(opt.source.clone());
                    }
                }
                Some(v) => {
                    for name in &opt.names {
                        options.insert(name.clone(), v.clone());
                    }
                }
            }
        }
        if !missing_opts.is_empty() {
            let formatted: Vec<String> = missing_opts.iter().map(|s| format!("\"{s}\"")).collect();
            return Err(CliSyntaxError::new(format!(
                "missing options: {}",
                formatted.join(", ")
            )));
        }

        Ok(Argv {
            command: self.name.clone(),
            args,
            options,
        })
    }
}
