//! Pure-Rust shell completion script emitter for `bash`, `zsh`, `fish`, and `powershell`.
//!
//! Walks [`Cli`] and [`Command`] read-only introspection metadata (`list_commands`,
//! `subcommands`, `options`, `arguments`, and `aliases`) without external dependencies
//! or regular expressions.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::str::FromStr;

use crate::Cli;
use crate::command::{Command, OptionDef, hyphenate};

mod powershell;

/// Supported target shells for completion script generation.
pub const SUPPORTED_SHELLS: [&str; 4] = ["bash", "zsh", "fish", "powershell"];

/// Target shell for completion script generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
}

impl Shell {
    /// Parses a shell name (`bash`, `zsh`, `fish`, `powershell`, or `pwsh`, case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("bash") {
            Some(Self::Bash)
        } else if trimmed.eq_ignore_ascii_case("zsh") {
            Some(Self::Zsh)
        } else if trimmed.eq_ignore_ascii_case("fish") {
            Some(Self::Fish)
        } else if trimmed.eq_ignore_ascii_case("powershell") || trimmed.eq_ignore_ascii_case("pwsh")
        {
            Some(Self::PowerShell)
        } else {
            None
        }
    }

    /// Returns the canonical lowercase shell name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::PowerShell => "powershell",
        }
    }
}

impl fmt::Display for Shell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Shell {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!(
                "unsupported shell \"{s}\" (expected one of: {})",
                SUPPORTED_SHELLS.join(", ")
            )
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct FlagEntry {
    pub(super) short: Option<char>,
    pub(super) long: Option<String>,
    pub(super) description: String,
    pub(super) takes_value: bool,
    pub(super) value_hint: Option<String>,
    pub(super) enum_values: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct CommandNode {
    /// Leaf segment name (e.g. `"run"`, `"add"`).
    pub(super) leaf: String,
    pub(super) description: String,
    /// Additional visible aliases for this command at the same parent level.
    pub(super) aliases: Vec<String>,
    pub(super) flags: Vec<FlagEntry>,
    /// Static enum values extracted from positional arguments (if any).
    pub(super) arg_enum_values: Vec<String>,
    pub(super) children: Vec<CommandNode>,
}

/// Generates a shell completion script for `cli` targeting `shell`.
pub fn generate_completions(cli: &Cli, shell: Shell) -> String {
    let program = cli
        .config()
        .name
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| "cli".to_string());
    let tree = build_command_tree(cli);
    match shell {
        Shell::Bash => emit_bash(&program, &tree),
        Shell::Zsh => emit_zsh(&program, &tree),
        Shell::Fish => emit_fish(&program, &tree),
        Shell::PowerShell => powershell::emit_powershell(&program, &tree),
    }
}

fn build_command_tree(cli: &Cli) -> CommandNode {
    let root_cmd = cli
        .list_commands("", false, true)
        .into_iter()
        .find(|(name, _)| name.is_empty())
        .map(|(_, cmd)| cmd);

    let (description, flags, arg_enum_values) = match root_cmd {
        Some(ref cmd) => (
            cmd.description().to_string(),
            collect_flags(cmd),
            collect_arg_enum_values(cmd),
        ),
        None => (String::new(), default_help_flag(), Vec::new()),
    };

    let children = collect_children(cli, "");
    CommandNode {
        leaf: String::new(),
        description,
        aliases: Vec::new(),
        flags,
        arg_enum_values,
        children,
    }
}

fn collect_children(cli: &Cli, parent_path: &str) -> Vec<CommandNode> {
    let prefix = if parent_path.is_empty() {
        String::new()
    } else {
        format!("{parent_path}.")
    };

    let mut nodes = Vec::new();
    for (full_name, cmd) in cli.subcommands(parent_path, false) {
        let leaf = full_name
            .strip_prefix(&prefix)
            .unwrap_or(&full_name)
            .to_string();
        let aliases = collect_visible_aliases(&cmd, &prefix, &leaf);
        let flags = collect_flags(&cmd);
        let arg_enum_values = collect_arg_enum_values(&cmd);
        let children = collect_children(cli, &full_name);

        nodes.push(CommandNode {
            leaf,
            description: cmd.description().to_string(),
            aliases,
            flags,
            arg_enum_values,
            children,
        });
    }
    nodes
}

fn collect_visible_aliases(cmd: &Command, parent_prefix: &str, primary_leaf: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    seen.insert(primary_leaf.to_string());
    let mut out = Vec::new();

    for alias in cmd.aliases().iter().skip(1) {
        if alias.is_empty() || alias.starts_with('.') {
            continue;
        }
        let leaf = if parent_prefix.is_empty() {
            if alias.contains('.') {
                continue;
            }
            alias.as_str()
        } else if let Some(rest) = alias.strip_prefix(parent_prefix) {
            if rest.is_empty() || rest.contains('.') {
                continue;
            }
            rest
        } else {
            continue;
        };
        if seen.insert(leaf.to_string()) {
            out.push(leaf.to_string());
        }
    }
    out
}

fn default_help_flag() -> Vec<FlagEntry> {
    vec![FlagEntry {
        short: Some('h'),
        long: Some("help".to_string()),
        description: "Display help information".to_string(),
        takes_value: false,
        value_hint: None,
        enum_values: Vec::new(),
    }]
}

fn collect_flags(cmd: &Command) -> Vec<FlagEntry> {
    let mut flags = Vec::new();
    let mut seen_short = HashSet::new();
    let mut seen_long = HashSet::new();

    for opt in cmd.options() {
        if opt.hidden {
            continue;
        }
        for entry in option_to_flag_entries(opt) {
            let short_ok = entry.short.is_none_or(|c| seen_short.insert(c));
            let long_ok = entry
                .long
                .as_ref()
                .is_none_or(|l| seen_long.insert(l.clone()));
            if short_ok || long_ok {
                flags.push(entry);
            }
        }
    }

    if !seen_short.contains(&'h') && !seen_long.contains("help") {
        flags.push(FlagEntry {
            short: Some('h'),
            long: Some("help".to_string()),
            description: "Display help information".to_string(),
            takes_value: false,
            value_hint: None,
            enum_values: Vec::new(),
        });
    } else if !seen_long.contains("help") {
        flags.push(FlagEntry {
            short: None,
            long: Some("help".to_string()),
            description: "Display help information".to_string(),
            takes_value: false,
            value_hint: None,
            enum_values: Vec::new(),
        });
    }

    flags
}

fn option_to_flag_entries(opt: &OptionDef) -> Vec<FlagEntry> {
    let mut shorts: Vec<char> = Vec::new();
    let mut longs: Vec<String> = Vec::new();
    for name in &opt.names {
        let mut chars = name.chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            shorts.push(ch);
        } else if !name.is_empty() {
            longs.push(hyphenate(name));
        }
    }

    let takes_value = opt.param.is_some();
    let value_hint = opt.param.as_ref().map(|p| p.name.clone());
    let enum_values = opt
        .param
        .as_ref()
        .and_then(|p| p.param_type.name.as_deref())
        .map(extract_enum_choices)
        .unwrap_or_default();

    let count = shorts.len().max(longs.len());
    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        entries.push(FlagEntry {
            short: shorts.get(idx).copied(),
            long: longs.get(idx).cloned(),
            description: opt.description.clone(),
            takes_value,
            value_hint: value_hint.clone(),
            enum_values: enum_values.clone(),
        });
    }
    entries
}

fn collect_arg_enum_values(cmd: &Command) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut values = Vec::new();
    for arg in cmd.arguments() {
        if let Some(type_name) = arg.param_type.name.as_deref() {
            for choice in extract_enum_choices(type_name) {
                if seen.insert(choice.clone()) {
                    values.push(choice);
                }
            }
        }
    }
    values
}

fn extract_enum_choices(type_name: &str) -> Vec<String> {
    if !type_name.contains('|') {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut choices = Vec::new();
    for part in type_name.split('|') {
        let trimmed = part.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            choices.push(trimmed.to_string());
        }
    }
    choices
}

fn sanitize_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "cli".to_string()
    } else {
        out
    }
}

pub(super) fn sanitize_comment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\n' | '\r' | '\0') || ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn sanitize_compdef_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '/' | '+' | '@') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "cli".to_string()
    } else {
        out
    }
}

fn escape_single_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("'\"'\"'"),
            '\n' | '\r' | '\0' => out.push(' '),
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn escape_bash_compgen_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' | '\r' | '\t' | ' ' | '\0' => out.push('_'),
            other if other.is_control() => out.push('_'),
            '\\' | '$' | '`' | '"' | '\'' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '*' | '?'
            | '[' | ']' | '{' | '}' | '~' | '#' | '!' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn escape_zsh_desc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("'\\''"),
            '\\' => out.push_str("\\\\"),
            ':' => out.push_str("\\:"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '$' => out.push_str("\\$"),
            '`' => out.push_str("\\`"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\0' => out.push(' '),
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn escape_zsh_word(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\'' => out.push_str("'\\''"),
            '\n' | '\r' | '\t' | ' ' | '\0' => out.push('_'),
            other if other.is_control() => out.push('_'),
            '\\' | ':' | '[' | ']' | '(' | ')' | '$' | '`' | '"' | ';' | '|' | '&' | '<' | '>' => {
                out.push('\\');
                out.push(ch);
            }
            other => out.push(other),
        }
    }
    out
}

fn escape_fish_single_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' | '\r' | '\t' | '\0' => out.push(' '),
            other if other.is_control() => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn is_safe_fish_bare_word(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

fn format_fish_cond_word(s: &str) -> String {
    if is_safe_fish_bare_word(s) {
        s.to_string()
    } else {
        format!("'{}'", escape_fish_single_quoted(s))
    }
}

// ---------------------------------------------------------------------------
// Bash emitter
// ---------------------------------------------------------------------------

fn emit_bash(program: &str, root: &CommandNode) -> String {
    let fn_name = format!("_{}_completions", sanitize_ident(program));
    let safe_comment = sanitize_comment(program);
    let mut out = String::new();

    out.push_str(&format!(
        "# Bash completion for {safe_comment} (generated by cordis-cli)\n"
    ));
    out.push_str(&format!("{fn_name}() {{\n"));
    out.push_str("    local cur prev cmd_path=\"\" i word\n");
    out.push_str("    COMPREPLY=()\n");
    out.push_str("    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n");
    out.push_str("    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n");
    out.push('\n');

    // Collect known command paths (including aliases) into a deterministic map:
    // space-joined path -> (subcommands + args + flags).
    let mut cases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut known_paths: BTreeSet<String> = BTreeSet::new();
    collect_bash_cases("", root, &mut cases, &mut known_paths);

    // Build command-path resolution loop using known command paths.
    out.push_str("    for ((i = 1; i < COMP_CWORD; i++)); do\n");
    out.push_str("        word=\"${COMP_WORDS[i]}\"\n");
    out.push_str("        case \"$word\" in\n");
    out.push_str("            -*) continue ;;\n");
    out.push_str("        esac\n");
    out.push_str("        local candidate\n");
    out.push_str("        if [[ -z \"$cmd_path\" ]]; then\n");
    out.push_str("            candidate=\"$word\"\n");
    out.push_str("        else\n");
    out.push_str("            candidate=\"$cmd_path $word\"\n");
    out.push_str("        fi\n");
    out.push_str("        case \"$candidate\" in\n");
    if !known_paths.is_empty() {
        let joined: Vec<String> = known_paths
            .iter()
            .map(|p| format!("'{}'", escape_single_quoted(p)))
            .collect();
        out.push_str(&format!(
            "            {}) cmd_path=\"$candidate\" ;;\n",
            joined.join("|")
        ));
    }
    out.push_str("            *) break ;;\n");
    out.push_str("        esac\n");
    out.push_str("    done\n\n");

    out.push_str("    local opts=\"\"\n");
    out.push_str("    case \"$cmd_path\" in\n");
    for (path, words) in &cases {
        let words_str = words
            .iter()
            .map(|w| escape_bash_compgen_word(w))
            .collect::<Vec<_>>()
            .join(" ");
        out.push_str(&format!(
            "        '{}')\n            opts='{}'\n            ;;\n",
            escape_single_quoted(path),
            escape_single_quoted(&words_str)
        ));
    }
    out.push_str("    esac\n\n");
    out.push_str("    COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )\n");
    out.push_str("    return 0\n");
    out.push_str("}\n\n");
    out.push_str(&format!(
        "complete -o default -F {fn_name} '{}'\n",
        escape_single_quoted(program)
    ));
    out
}

fn collect_bash_cases(
    space_path: &str,
    node: &CommandNode,
    cases: &mut BTreeMap<String, Vec<String>>,
    known_paths: &mut BTreeSet<String>,
) {
    let mut words = Vec::new();
    let mut seen = HashSet::new();

    for child in &node.children {
        if seen.insert(child.leaf.clone()) {
            words.push(child.leaf.clone());
        }
        for alias in &child.aliases {
            if seen.insert(alias.clone()) {
                words.push(alias.clone());
            }
        }
    }

    for val in &node.arg_enum_values {
        if seen.insert(val.clone()) {
            words.push(val.clone());
        }
    }

    for flag in &node.flags {
        if let Some(s) = flag.short {
            let tok = format!("-{s}");
            if seen.insert(tok.clone()) {
                words.push(tok);
            }
        }
        if let Some(ref l) = flag.long {
            let tok = format!("--{l}");
            if seen.insert(tok.clone()) {
                words.push(tok);
            }
        }
    }

    cases.insert(space_path.to_string(), words);

    for child in &node.children {
        let child_path = if space_path.is_empty() {
            child.leaf.clone()
        } else {
            format!("{space_path} {}", child.leaf)
        };
        known_paths.insert(child_path.clone());
        collect_bash_cases(&child_path, child, cases, known_paths);

        for alias in &child.aliases {
            let alias_path = if space_path.is_empty() {
                alias.clone()
            } else {
                format!("{space_path} {alias}")
            };
            known_paths.insert(alias_path.clone());
            collect_bash_cases(&alias_path, child, cases, known_paths);
        }
    }
}

// ---------------------------------------------------------------------------
// Zsh emitter
// ---------------------------------------------------------------------------

fn emit_zsh(program: &str, root: &CommandNode) -> String {
    let fn_name = format!("_{}", sanitize_ident(program));
    let compdef_tok = sanitize_compdef_token(program);
    let safe_comment = sanitize_comment(program);
    let mut out = String::new();

    out.push_str(&format!("#compdef {compdef_tok}\n"));
    out.push_str(&format!(
        "# Zsh completion for {safe_comment} (generated by cordis-cli)\n\n"
    ));

    emit_zsh_node_fn(&fn_name, root, &mut out);

    out.push_str(&format!(
        "if [ \"$funcstack[1]\" = \"{fn_name}\" ]; then\n    {fn_name} \"$@\"\nelse\n    compdef {fn_name} '{}'\nfi\n",
        escape_single_quoted(program)
    ));
    out
}

fn emit_zsh_node_fn(fn_name: &str, node: &CommandNode, out: &mut String) {
    out.push_str(&format!("{fn_name}() {{\n"));
    if !node.children.is_empty() {
        out.push_str("    local context state state_descr line\n");
        out.push_str("    typeset -A opt_args\n");
    }

    out.push_str("    _arguments -C \\\n");
    for flag in &node.flags {
        let desc = escape_zsh_desc(&flag.description);
        let value_spec = if flag.takes_value {
            if !flag.enum_values.is_empty() {
                let escaped_vals: Vec<String> = flag
                    .enum_values
                    .iter()
                    .map(|v| escape_zsh_word(v))
                    .collect();
                format!(
                    ":{}:({})",
                    escape_zsh_desc(flag.value_hint.as_deref().unwrap_or("value")),
                    escaped_vals.join(" ")
                )
            } else {
                format!(
                    ":{}:",
                    escape_zsh_desc(flag.value_hint.as_deref().unwrap_or("value"))
                )
            }
        } else {
            String::new()
        };

        if let Some(s) = flag.short.filter(|c| c.is_ascii_alphanumeric()) {
            out.push_str(&format!("        '-{s}[{desc}]{value_spec}' \\\n"));
        }
        if let Some(ref l) = flag.long {
            let escaped_long = escape_zsh_word(l);
            out.push_str(&format!(
                "        '--{escaped_long}[{desc}]{value_spec}' \\\n"
            ));
        }
    }

    if !node.children.is_empty() {
        out.push_str("        '1: :->subcommand' \\\n");
        out.push_str("        '*::arg:->args'\n\n");
        out.push_str("    case $state in\n");
        out.push_str("        subcommand)\n");
        out.push_str("            local -a commands\n");
        out.push_str("            commands=(\n");
        for child in &node.children {
            let desc = escape_zsh_desc(&child.description);
            out.push_str(&format!(
                "                '{}:{}'\n",
                escape_zsh_desc(&child.leaf),
                desc
            ));
            for alias in &child.aliases {
                out.push_str(&format!(
                    "                '{}:{}'\n",
                    escape_zsh_desc(alias),
                    desc
                ));
            }
        }
        out.push_str("            )\n");
        out.push_str("            _describe 'command' commands\n");
        out.push_str("            ;;\n");
        out.push_str("        args)\n");
        out.push_str("            case $line[1] in\n");
        for child in &node.children {
            let child_fn = format!("{fn_name}_{}", sanitize_ident(&child.leaf));
            let mut patterns = vec![format!("'{}'", escape_single_quoted(&child.leaf))];
            for alias in &child.aliases {
                patterns.push(format!("'{}'", escape_single_quoted(alias)));
            }
            out.push_str(&format!(
                "                {}) {child_fn} ;;\n",
                patterns.join("|")
            ));
        }
        out.push_str("            esac\n");
        out.push_str("            ;;\n");
        out.push_str("    esac\n");
    } else if !node.arg_enum_values.is_empty() {
        let escaped_vals: Vec<String> = node
            .arg_enum_values
            .iter()
            .map(|v| escape_zsh_word(v))
            .collect();
        out.push_str(&format!("        '1:value:({})'\n", escaped_vals.join(" ")));
    } else {
        out.push_str("        '*:file:_files'\n");
    }

    out.push_str("}\n\n");

    for child in &node.children {
        let child_fn = format!("{fn_name}_{}", sanitize_ident(&child.leaf));
        emit_zsh_node_fn(&child_fn, child, out);
    }
}

// ---------------------------------------------------------------------------
// Fish emitter
// ---------------------------------------------------------------------------

fn emit_fish(program: &str, root: &CommandNode) -> String {
    let mut out = String::new();
    let escaped_prog = escape_fish_single_quoted(program);
    let safe_comment = sanitize_comment(program);

    out.push_str(&format!(
        "# Fish completion for {safe_comment} (generated by cordis-cli)\n"
    ));

    // Root flags
    for flag in &root.flags {
        emit_fish_flag(&escaped_prog, "__fish_use_subcommand", flag, &mut out);
    }

    // Top-level commands and their nested subcommands
    for child in &root.children {
        emit_fish_subcommand(&escaped_prog, &[], child, &mut out);
    }

    out
}

fn emit_fish_subcommand(
    escaped_prog: &str,
    ancestors: &[Vec<String>],
    node: &CommandNode,
    out: &mut String,
) {
    let parent_cond = escape_fish_single_quoted(&fish_condition_for_ancestors(ancestors));
    let desc = escape_fish_single_quoted(&node.description);

    // Emit completion entry for primary command name and aliases.
    out.push_str(&format!(
        "complete -c '{escaped_prog}' -f -n '{parent_cond}' -a '{}' -d '{desc}'\n",
        escape_fish_single_quoted(&node.leaf)
    ));
    for alias in &node.aliases {
        out.push_str(&format!(
            "complete -c '{escaped_prog}' -f -n '{parent_cond}' -a '{}' -d '{desc}'\n",
            escape_fish_single_quoted(alias)
        ));
    }

    let mut self_names = vec![node.leaf.clone()];
    self_names.extend(node.aliases.iter().cloned());

    let mut next_ancestors = ancestors.to_vec();
    next_ancestors.push(self_names);
    let raw_self_cond = fish_condition_for_ancestors(&next_ancestors);
    let escaped_self_cond = escape_fish_single_quoted(&raw_self_cond);

    for flag in &node.flags {
        emit_fish_flag(escaped_prog, &raw_self_cond, flag, out);
    }

    for val in &node.arg_enum_values {
        out.push_str(&format!(
            "complete -c '{escaped_prog}' -f -n '{escaped_self_cond}' -a '{}'\n",
            escape_fish_single_quoted(val)
        ));
    }

    for child in &node.children {
        emit_fish_subcommand(escaped_prog, &next_ancestors, child, out);
    }
}

fn fish_condition_for_ancestors(ancestors: &[Vec<String>]) -> String {
    if ancestors.is_empty() {
        return "__fish_use_subcommand".to_string();
    }
    ancestors
        .iter()
        .map(|names| {
            let escaped: Vec<String> = names.iter().map(|n| format_fish_cond_word(n)).collect();
            format!("__fish_seen_subcommand_from {}", escaped.join(" "))
        })
        .collect::<Vec<_>>()
        .join("; and ")
}

fn emit_fish_flag(escaped_prog: &str, condition: &str, flag: &FlagEntry, out: &mut String) {
    let valid_short = flag.short.filter(|c| c.is_ascii_alphanumeric());
    if valid_short.is_none() && flag.long.is_none() {
        return;
    }
    let escaped_cond = escape_fish_single_quoted(condition);
    let mut line = format!("complete -c '{escaped_prog}' -n '{escaped_cond}'");
    if let Some(s) = valid_short {
        line.push_str(&format!(" -s {s}"));
    }
    if let Some(ref l) = flag.long {
        line.push_str(&format!(" -l '{}'", escape_fish_single_quoted(l)));
    }
    if flag.takes_value {
        line.push_str(" -r");
        if !flag.enum_values.is_empty() {
            line.push_str(&format!(
                " -f -a '{}'",
                escape_fish_single_quoted(&flag.enum_values.join(" "))
            ));
        }
    }
    if !flag.description.is_empty() {
        line.push_str(&format!(
            " -d '{}'",
            escape_fish_single_quoted(&flag.description)
        ));
    }
    line.push('\n');
    out.push_str(&line);
}
