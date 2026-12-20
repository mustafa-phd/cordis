use std::fmt;

use serde::{Deserialize, Serialize};

/// Supported package managers for `--pm` / `--package-manager`.
pub const SUPPORTED_PACKAGE_MANAGERS: &[&str] = &["npm", "yarn", "pnpm", "bun"];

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
    pub has_mirror: bool,
    pub mirror: Option<String>,
    pub package_manager: Option<String>,
    pub prod: bool,
    pub ref_tag: Option<String>,
    pub skip_install: bool,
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
    pub timeout_ms: Option<u64>,
}

impl Default for ScaffoldOptions {
    fn default() -> Self {
        Self {
            name: "cordis".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            template: "@cordisjs/boilerplate".to_string(),
            timeout_ms: None,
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

/// Parses command-line arguments matching `packages/create/src/index.ts`,
/// ignoring unknown flags for backward compatibility with existing callers.
///
/// Prefer [`try_parse_args`] when unknown flags and invalid `--pm` values
/// should be rejected with an error.
pub fn parse_args<I, S>(args: I) -> CreateArgs
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_args_inner(args, false).unwrap_or_default()
}

/// Parses and validates command-line arguments, rejecting unknown flags and
/// unsupported `--pm` / `--package-manager` values.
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
                "prod" => parsed.prod = true,
                "skip-install" => parsed.skip_install = true,
                "version" => parsed.version = true,
                "yes" => parsed.yes = true,
                "mirror" => {
                    parsed.has_mirror = true;
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.mirror = Some(val);
                }
                "pm" | "package-manager" => {
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.package_manager = Some(val);
                }
                "ref" => {
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.ref_tag = Some(val);
                }
                "template" => {
                    let val = consume_string_value(&items, &mut i, inline_val);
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
                    'p' => parsed.prod = true,
                    'v' => parsed.version = true,
                    'y' => parsed.yes = true,
                    'm' if is_last => {
                        parsed.has_mirror = true;
                        let val = consume_string_value(&items, &mut i, inline_val.clone());
                        parsed.mirror = Some(val);
                    }
                    'r' if is_last => {
                        let val = consume_string_value(&items, &mut i, inline_val.clone());
                        parsed.ref_tag = Some(val);
                    }
                    't' if is_last => {
                        let val = consume_string_value(&items, &mut i, inline_val.clone());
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

    if let Some(raw_pm) = parsed.package_manager.take() {
        let pm = raw_pm.trim().to_string();
        if strict
            && !parsed.help
            && !parsed.version
            && !SUPPORTED_PACKAGE_MANAGERS.contains(&pm.as_str())
        {
            let detail = if pm.is_empty() {
                String::new()
            } else {
                format!(" {pm}")
            };
            return Err(ArgParseError(format!(
                "unsupported package manager{detail}. Supported: {}",
                SUPPORTED_PACKAGE_MANAGERS.join(", ")
            )));
        }
        parsed.package_manager = Some(pm);
    }

    Ok(parsed)
}

fn consume_string_value(items: &[String], index: &mut usize, inline: Option<String>) -> String {
    if let Some(v) = inline {
        return v;
    }
    if *index + 1 < items.len() && !items[*index + 1].starts_with('-') {
        *index += 1;
        items[*index].clone()
    } else {
        String::new()
    }
}

/// Renders CLI usage text matching `packages/create/src/index.ts:L552-L572`.
pub fn format_help(name: Option<&str>) -> String {
    let cmd = match name {
        Some(n) if !n.is_empty() => format!("create-{n}"),
        _ => "create-cordis".to_string(),
    };
    [
        format!("Usage: {cmd} [options] [project-name]"),
        String::new(),
        "Options:".to_string(),
        "  -d, --dry-run                     Preview planned actions and files without writing"
            .to_string(),
        "  -f, --forced, --force, --overwrite".to_string(),
        "                                    Overwrite target directory if it exists".to_string(),
        "  -g, --git                         Initialize a git repository".to_string(),
        "  -h, --help                        Display this help message".to_string(),
        "  -m, --mirror <url>                Specify a custom npm registry mirror".to_string(),
        "  -p, --prod                        Remove devDependencies and workspaces from package.json"
            .to_string(),
        "      --pm, --package-manager <pm>  Specify package manager (npm, yarn, pnpm, bun)"
            .to_string(),
        "  -r, --ref <tag>                   Specify a template dist-tag (default: latest)"
            .to_string(),
        "      --skip-install                Skip dependency installation".to_string(),
        "  -t, --template <name|pkg>         Built-in template (rust-server, wasm-plugin, ts-app) or npm package"
            .to_string(),
        "  -v, --version                     Display version number".to_string(),
        "  -y, --yes                         Skip interactive prompts and skip installation"
            .to_string(),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pm_package_manager_and_skip_install() {
        let args = try_parse_args(["my-app", "--pm", "pnpm", "--skip-install"]).unwrap();
        assert_eq!(args.project.as_deref(), Some("my-app"));
        assert_eq!(args.package_manager.as_deref(), Some("pnpm"));
        assert!(args.skip_install);

        let args2 = try_parse_args(["--package-manager=bun"]).unwrap();
        assert_eq!(args2.package_manager.as_deref(), Some("bun"));
        assert!(!args2.skip_install);

        // Last --pm wins
        let args3 = try_parse_args(["--pm", "yarn", "--package-manager", "npm"]).unwrap();
        assert_eq!(args3.package_manager.as_deref(), Some("npm"));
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
    fn rejects_unknown_flags_and_invalid_package_managers() {
        let err = try_parse_args(["--unknown-flag"]).unwrap_err();
        assert_eq!(err.to_string(), "unknown option --unknown-flag");

        let err = try_parse_args(["-z"]).unwrap_err();
        assert_eq!(err.to_string(), "unknown option -z");

        let err = try_parse_args(["--pm", "invalid"]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "unsupported package manager invalid. Supported: npm, yarn, pnpm, bun"
        );

        let err = try_parse_args(["--pm"]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "unsupported package manager. Supported: npm, yarn, pnpm, bun"
        );
    }

    #[test]
    fn create_args_postcard_round_trip() {
        let args = try_parse_args([
            "demo",
            "--yes",
            "--dry-run",
            "--overwrite",
            "--pm",
            "pnpm",
            "--skip-install",
        ])
        .unwrap();
        let bytes = postcard::to_allocvec(&args).unwrap();
        let decoded: CreateArgs = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, args);
    }
}
