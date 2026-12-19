use crate::command::{Command, Param};
use crate::parser::{Input, Token};
use crate::Cli;

fn style_bold_green(text: &str, ansi: bool) -> String {
    if ansi {
        format!("\u{001b}[1m\u{001b}[32m{text}\u{001b}[39m\u{001b}[22m")
    } else {
        text.to_string()
    }
}

fn style_bold_cyan(text: &str, ansi: bool) -> String {
    if ansi {
        format!("\u{001b}[1m\u{001b}[36m{text}\u{001b}[39m\u{001b}[22m")
    } else {
        text.to_string()
    }
}

fn style_cyan(text: &str, ansi: bool) -> String {
    if ansi {
        format!("\u{001b}[36m{text}\u{001b}[39m")
    } else {
        text.to_string()
    }
}

fn style_bold_red(text: &str, ansi: bool) -> String {
    if ansi {
        format!("\u{001b}[1m\u{001b}[31m{text}\u{001b}[39m\u{001b}[22m")
    } else {
        text.to_string()
    }
}

/// Strips ANSI CSI color escape sequences from `text`.
pub fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{001b}' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Resolves a space-separated command path (`first`, `rest`) via [`Cli::resolve_alias`].
pub fn resolve_command_name(
    cli: &Cli,
    first: &str,
    rest: &[&str],
    exact: bool,
) -> Option<(Command, String)> {
    let mut command = cli.resolve_alias(first)?;
    let mut name = first.to_string();
    for part in rest {
        let candidate = format!("{name}.{part}");
        match cli.resolve_alias(&candidate) {
            Some(sub) => {
                command = sub;
                name = candidate;
            }
            None => {
                if exact {
                    return None;
                }
                break;
            }
        }
    }
    Some((command, name))
}

/// Intercepts empty input or `-h`/`--help` flags before normal command execution.
///
/// Mirrors `packages/cli/src/help.ts:L23-L63`. Uses only public introspection methods on [`Cli`] and [`Command`].
pub fn intercept_help(cli: &Cli, input: &mut dyn Input) -> Option<String> {
    let mut tokens: Vec<Token> = Vec::new();
    while !input.is_empty() {
        if let Some(tok) = input.next_token() {
            tokens.push(tok);
        }
    }

    if tokens.is_empty() {
        if let Some(root) = cli.resolve_alias("") {
            let subs = cli.subcommands("", false);
            if !subs.is_empty() && !root.arguments().iter().any(|a| a.required) {
                return Some(show_command_help(cli, &root, "", false));
            }
        }
        return Some(show_command_list(cli, false));
    }

    let has_help = tokens
        .iter()
        .any(|t| t.quotes.is_none() && (t.content == "-h" || t.content == "--help"));

    if has_help {
        let non_help: Vec<&str> = tokens
            .iter()
            .filter(|t| t.content != "-h" && t.content != "--help")
            .map(|t| t.content.as_str())
            .collect();
        if let Some((first, rest)) = non_help.split_first() {
            if let Some((cmd, name)) = resolve_command_name(cli, first, rest, false) {
                return Some(show_command_help(cli, &cmd, &name, false));
            }
        }
        if let Some(root) = cli.resolve_alias("") {
            return Some(show_command_help(cli, &root, "", false));
        }
        return Some(show_command_list(cli, false));
    }

    // Not help — push tokens back in reverse order.
    for tok in tokens.into_iter().rev() {
        input.unshift(tok);
    }
    None
}

/// Renders the top-level command list (`help`).
pub fn show_command_list(cli: &Cli, show_hidden: bool) -> String {
    let ansi = cli.config().ansi;
    let commands = cli.list_commands("", show_hidden, true);
    let prefix = cli
        .config()
        .name
        .as_deref()
        .map(|n| format!("{n} "))
        .unwrap_or_default();

    let mut lines = vec![
        format!(
            "{} {prefix}<COMMAND> [OPTIONS]",
            style_bold_green("Usage:", ansi)
        ),
        String::new(),
    ];

    if commands.is_empty() {
        lines.push("No commands available.".to_string());
        return lines.join("\n");
    }

    lines.push(style_bold_green("Commands:", ansi));
    let items: Vec<(String, String)> = commands
        .iter()
        .map(|(name, cmd)| (name.clone(), cmd.description().to_string()))
        .collect();
    lines.extend(format_columns(&items, ansi));
    lines.push(String::new());
    lines.push(format!(
        "See {} for more information on a specific command.",
        style_bold_cyan("'<command> --help'", ansi)
    ));
    lines.join("\n")
}

/// Renders detailed help for a specific command.
pub fn show_command_help(cli: &Cli, command: &Command, name: &str, show_hidden: bool) -> String {
    let ansi = cli.config().ansi;
    let display_name = get_display_name(cli, name);
    let option_list: Vec<_> = command
        .options()
        .iter()
        .filter(|opt| show_hidden || !opt.hidden)
        .collect();
    let has_options = !option_list.is_empty();
    let subcommands = cli.subcommands(name, show_hidden);

    let mut lines = Vec::new();
    if !command.description().is_empty() {
        lines.push(command.description().to_string());
        lines.push(String::new());
    }

    lines.push(format_usage_line(
        &display_name,
        has_options,
        !subcommands.is_empty(),
        command.arguments(),
        ansi,
    ));

    if !command.arguments().is_empty() {
        lines.push(String::new());
        lines.push(style_bold_green("Arguments:", ansi));
        for arg in command.arguments() {
            lines.push(format!("  {}", style_bold_cyan(&format_arg(arg), ansi)));
        }
    }

    if has_options {
        lines.push(String::new());
        lines.push(style_bold_green("Options:", ansi));
        let items: Vec<(String, String)> = option_list
            .iter()
            .map(|opt| (opt.source.clone(), opt.description.clone()))
            .collect();
        lines.extend(format_columns(&items, ansi));
    }

    if !subcommands.is_empty() {
        lines.push(String::new());
        lines.push(style_bold_green("Commands:", ansi));
        let strip_len = if name.is_empty() { 0 } else { name.len() + 1 };
        let items: Vec<(String, String)> = subcommands
            .iter()
            .map(|(sub_name, sub_cmd)| {
                (
                    sub_name[strip_len..].to_string(),
                    sub_cmd.description().to_string(),
                )
            })
            .collect();
        lines.extend(format_columns(&items, ansi));
    }

    let aliases = command.aliases();
    if aliases.len() > 1 {
        lines.push(String::new());
        lines.push(format!(
            "{} {}",
            style_bold_green("Aliases:", ansi),
            aliases[1..].join(", ")
        ));
    }

    lines.join("\n")
}

/// Formats a `CliSyntaxError` with command usage and `--help` hint (matching `cli/error`).
pub fn format_error(cli: &Cli, command: &str, message: &str) -> String {
    let ansi = cli.config().ansi;
    let mut output = format!("{} {message}", style_bold_red("Error:", ansi));

    let parts: Vec<&str> = command.split('.').collect();
    if let Some((first, rest)) = parts.split_first() {
        if let Some((cmd, resolved_name)) = resolve_command_name(cli, first, rest, false) {
            let display_name = get_display_name(cli, command);
            let has_options = cmd.options().iter().any(|opt| !opt.hidden);
            let subcommands = cli.subcommands(&resolved_name, false);
            output.push_str("\n\n");
            output.push_str(&format_usage_line(
                &display_name,
                has_options,
                !subcommands.is_empty(),
                cmd.arguments(),
                ansi,
            ));
        }
    }

    output.push_str("\n\nFor more information, try ");
    output.push_str(&style_bold_cyan("'--help'", ansi));
    output.push('.');
    output
}

/// Formats the `help <target>` not-found message.
pub fn format_help_not_found(cli: &Cli, target: &str) -> String {
    let ansi = cli.config().ansi;
    format!(
        "{} command \"{target}\" not found",
        style_bold_red("Error:", ansi)
    )
}

fn get_display_name(cli: &Cli, name: &str) -> String {
    let config = cli.config();
    let prefix = config.name.as_deref().unwrap_or("");
    let command_name = name.replace('.', " ");
    [prefix, command_name.as_str()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn format_usage_line(
    display_name: &str,
    has_options: bool,
    has_subcommands: bool,
    args: &[Param],
    ansi: bool,
) -> String {
    let mut parts = Vec::new();
    if !display_name.is_empty() {
        parts.push(style_bold_cyan(display_name, ansi));
    }
    if has_options {
        parts.push(style_cyan("[OPTIONS]", ansi));
    }
    if has_subcommands {
        parts.push(style_cyan("[COMMAND]", ansi));
    }
    for arg in args {
        parts.push(format_arg(arg));
    }
    format!("{} {}", style_bold_green("Usage:", ansi), parts.join(" "))
}

fn format_columns(items: &[(String, String)], ansi: bool) -> Vec<String> {
    if items.is_empty() {
        return Vec::new();
    }
    let max_len = items
        .iter()
        .map(|(label, _)| label.len())
        .max()
        .unwrap_or(0);
    items
        .iter()
        .map(|(label, description)| {
            let pad_len = (max_len - label.len() + 4).max(2);
            let desc = if description.is_empty() {
                String::new()
            } else {
                format!("{}{description}", " ".repeat(pad_len))
            };
            format!("  {}{desc}", style_bold_cyan(label, ansi))
        })
        .collect()
}

fn format_arg(arg: &Param) -> String {
    let prefix = if arg.variadic { "..." } else { "" };
    if arg.required {
        format!("<{prefix}{}>", arg.name)
    } else {
        format!("[{prefix}{}]", arg.name)
    }
}
