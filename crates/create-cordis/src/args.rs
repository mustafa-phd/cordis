use std::fmt;

use serde::{Deserialize, Serialize};

use crate::templates::{BuiltinTemplate, SUPPORTED_TEMPLATE_NAMES};

/// Error returned when CLI argument parsing or validation fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgParseError(pub String);

impl fmt::Display for ArgParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgParseError {}

/// Parsed CLI flags and positional project name for `create-cordis`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
    pub dry_run: bool,
    pub forced: bool,
    pub git: bool,
    pub help: bool,
    pub template: Option<String>,
    pub version: bool,
    pub yes: bool,
    pub project: Option<String>,
}

/// Configuration options for scaffolding a Cordis project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldOptions {
    pub name: String,
    pub version: String,
    pub template: String,
}

impl Default for ScaffoldOptions {
    fn default() -> Self {
        Self {
            name: "cordis".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            template: BuiltinTemplate::RustApp.name().to_string(),
        }
    }
}

impl ScaffoldOptions {
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }
}

/// Parses command-line arguments leniently, falling back to defaults on error.
///
/// Prefer [`try_parse_args`] when unknown flags, missing flag values, or invalid
/// template names should be rejected with an error.
pub fn parse_args<I, S>(args: I) -> CreateArgs
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_args_inner(args, false).unwrap_or_default()
}

/// Parses and validates command-line arguments, rejecting unknown flags, missing
/// or flag-prefixed option values, and unsupported template names.
pub fn try_parse_args<I, S>(args: I) -> Result<CreateArgs, ArgParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_args_inner(args, true)
}

fn parse_args_inner<I, S>(args: I, strict: bool) -> Result<CreateArgs, ArgParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut parsed = CreateArgs::default();
    let mut i = 0;
    let mut positional_only = false;

    while i < items.len() {
        let arg = &items[i];
        if positional_only {
            if parsed.project.is_none() {
                parsed.project = Some(arg.clone());
            }
            i += 1;
            continue;
        }

        if arg == "--" {
            positional_only = true;
            i += 1;
            continue;
        }

        if let Some(rest) = arg.strip_prefix("--") {
            let (flag, inline_val) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (rest, None),
            };
            match flag {
                "dry-run" => parsed.dry_run = true,
                "forced" | "force" | "overwrite" => parsed.forced = true,
                "git" => parsed.git = true,
                "help" => parsed.help = true,
                "version" => parsed.version = true,
                "yes" => parsed.yes = true,
                "template" => {
                    let val = consume_required_value(&items, &mut i, inline_val, "--template")?;
                    parsed.template = Some(val);
                }
                _ => {
                    if strict {
                        return Err(ArgParseError(format!("unknown option --{flag}")));
                    }
                }
            }
            i += 1;
            continue;
        }

        if arg.starts_with('-') && arg.len() > 1 {
            let shorts = &arg[1..];
            let (flags_part, inline_val) = match shorts.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (shorts, None),
            };
            let chars: Vec<char> = flags_part.chars().collect();
            for (idx, &ch) in chars.iter().enumerate() {
                let is_last = idx + 1 == chars.len();
                match ch {
                    'd' => parsed.dry_run = true,
                    'f' => parsed.forced = true,
                    'g' => parsed.git = true,
                    'h' => parsed.help = true,
                    'v' => parsed.version = true,
                    'y' => parsed.yes = true,
                    't' => {
                        if !is_last {
                            return Err(ArgParseError(
                                "missing value for -t (must be followed by a template name)"
                                    .to_string(),
                            ));
                        }
                        let val = consume_required_value(&items, &mut i, inline_val.clone(), "-t")?;
                        parsed.template = Some(val);
                    }
                    _ => {
                        if strict {
                            return Err(ArgParseError(format!("unknown option -{ch}")));
                        }
                    }
                }
            }
            i += 1;
            continue;
        }

        if parsed.project.is_none() {
            parsed.project = Some(arg.clone());
        }
        i += 1;
    }

    if strict && !parsed.help && !parsed.version {
        if let Some(ref tpl) = parsed.template {
            if BuiltinTemplate::from_name(tpl).is_none() {
                return Err(ArgParseError(format!(
                    "unknown template \"{tpl}\". Supported templates: {SUPPORTED_TEMPLATE_NAMES}"
                )));
            }
        }
    }

    Ok(parsed)
}

fn consume_required_value(
    items: &[String],
    index: &mut usize,
    inline: Option<String>,
    flag_name: &str,
) -> Result<String, ArgParseError> {
    if let Some(v) = inline {
        let trimmed = v.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Err(ArgParseError(format!("missing value for {flag_name}")));
        }
        return Ok(trimmed.to_string());
    }
    if *index + 1 < items.len() {
        let next = items[*index + 1].trim();
        if !next.is_empty() && !next.starts_with('-') {
            *index += 1;
            return Ok(next.to_string());
        }
    }
    Err(ArgParseError(format!("missing value for {flag_name}")))
}

/// Renders CLI usage text for the offline Rust & WASM scaffolder.
pub fn format_help(name: Option<&str>) -> String {
    let cmd = match name {
        Some(n) if !n.is_empty() => format!("create-{n}"),
        _ => "create-cordis".to_string(),
    };
    [
        format!("Usage: {cmd} [options] [project-name]"),
        String::new(),
        "Offline Rust and WASM scaffolder for Cordis applications and plugins.".to_string(),
        String::new(),
        "Options:".to_string(),
        "  -d, --dry-run                     Preview planned actions and files without writing"
            .to_string(),
        "  -f, --forced, --force, --overwrite".to_string(),
        "                                    Overwrite target directory if it exists".to_string(),
        "  -g, --git                         Initialize a git repository".to_string(),
        "  -h, --help                        Display this help message".to_string(),
        format!(
            "  -t, --template <name>             Built-in offline template ({SUPPORTED_TEMPLATE_NAMES}; default: rust-app)"
        ),
        "  -v, --version                     Display version number".to_string(),
        "  -y, --yes                         Skip interactive prompts and use defaults".to_string(),
        String::new(),
        "Next steps after scaffolding:".to_string(),
        "  rust-app:    cargo check && cargo test && cargo run && cordis check && cordis doctor && cordis run"
            .to_string(),
        "  wasm-plugin: cargo test && cargo build --target wasm32-wasip2 --release && cordis check && cordis doctor && cordis run"
            .to_string(),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_template_and_flags() {
        let args = try_parse_args(["my-app", "--template", "wasm-plugin", "--yes"]).unwrap();
        assert_eq!(args.project.as_deref(), Some("my-app"));
        assert_eq!(args.template.as_deref(), Some("wasm-plugin"));
        assert!(args.yes);

        let args2 = try_parse_args(["--template=rust-app"]).unwrap();
        assert_eq!(args2.template.as_deref(), Some("rust-app"));

        let args3 = try_parse_args(["-t", "wasm-plugin", "demo"]).unwrap();
        assert_eq!(args3.template.as_deref(), Some("wasm-plugin"));
        assert_eq!(args3.project.as_deref(), Some("demo"));
    }

    #[test]
    fn parses_overwrite_aliases_and_dry_run_flags() {
        assert!(try_parse_args(["--force"]).unwrap().forced);
        assert!(try_parse_args(["--overwrite"]).unwrap().forced);
        assert!(try_parse_args(["--forced"]).unwrap().forced);
        assert!(try_parse_args(["-f"]).unwrap().forced);

        assert!(try_parse_args(["-d"]).unwrap().dry_run);
        assert!(try_parse_args(["--dry-run"]).unwrap().dry_run);

        let combined = try_parse_args(["-dfy", "demo"]).unwrap();
        assert!(combined.dry_run);
        assert!(combined.forced);
        assert!(combined.yes);
        assert_eq!(combined.project.as_deref(), Some("demo"));
    }

    #[test]
    fn rejects_missing_flag_values_and_flag_prefixed_values() {
        for bad in [
            vec!["--template"],
            vec!["--template", "--yes"],
            vec!["--template", "-y"],
            vec!["--template="],
            vec!["--template=-y"],
            vec!["-t"],
            vec!["-t", "--yes"],
            vec!["-t="],
            vec!["-ty"],
        ] {
            let err = try_parse_args(bad.clone()).unwrap_err();
            assert!(
                err.to_string().contains("missing value"),
                "expected missing value error for {bad:?}, got: {err}"
            );
        }
    }

    #[test]
    fn rejects_unknown_flags_and_unknown_templates() {
        let err = try_parse_args(["--unknown-flag"]).unwrap_err();
        assert_eq!(err.to_string(), "unknown option --unknown-flag");

        let err = try_parse_args(["-z"]).unwrap_err();
        assert_eq!(err.to_string(), "unknown option -z");

        let err = try_parse_args(["--template", "@cordisjs/boilerplate"]).unwrap_err();
        assert!(err.to_string().contains("unknown template"));
        assert!(err.to_string().contains("rust-app, wasm-plugin"));
    }

    #[test]
    fn default_options_use_rust_app_and_round_trip_postcard() {
        let opts = ScaffoldOptions::default();
        assert_eq!(opts.template, "rust-app");
        let bytes = opts.to_postcard().unwrap();
        assert_eq!(ScaffoldOptions::from_postcard(&bytes).unwrap(), opts);

        let args = try_parse_args([
            "demo",
            "--yes",
            "--dry-run",
            "--overwrite",
            "--template",
            "wasm-plugin",
        ])
        .unwrap();
        let bytes = postcard::to_allocvec(&args).unwrap();
        let decoded: CreateArgs = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, args);
    }
}
