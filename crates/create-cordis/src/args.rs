use std::fmt;

use serde::{Deserialize, Serialize};

use crate::templates::{BUILTIN_TEMPLATES, BuiltinTemplate, SUPPORTED_TEMPLATE_NAMES};

const KNOWN_LONG_FLAGS: &[&str] = &[
    "dry-run",
    "forced",
    "force",
    "overwrite",
    "git",
    "help",
    "template",
    "version",
    "yes",
];

const fn is_known_short_flag(ch: char) -> bool {
    matches!(ch, 'd' | 'f' | 'g' | 'h' | 't' | 'v' | 'y')
}

/// Computes optimal string alignment (restricted Damerau-Levenshtein) distance
/// so single-character transpositions (e.g. `froce` -> `force`) have distance 1.
fn edit_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut prev2 = vec![0usize; n + 1];
    let mut prev1: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];

    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (prev1[j] + 1).min(curr[j - 1] + 1).min(prev1[j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }

    prev1[n]
}

/// Returns the closest candidate within edit-distance threshold, or `None` if no
/// candidate is sufficiently close.
fn find_closest_match<'a, I>(input: &str, candidates: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let query = input.to_lowercase();
    if query.is_empty() {
        return None;
    }
    let query_len = query.chars().count();

    let mut best: Option<&'a str> = None;
    let mut best_distance = usize::MAX;

    for candidate in candidates {
        if candidate.is_empty() {
            continue;
        }
        let normalized = candidate.to_lowercase();
        if query_len < 2 {
            if normalized == query && candidate != input {
                return Some(candidate);
            }
            continue;
        }
        let max_len = query_len.max(normalized.chars().count());
        let max_distance = ((max_len * 2) / 5).clamp(1, 3);
        let distance = edit_distance(&query, &normalized);
        if distance <= max_distance && distance < best_distance {
            best_distance = distance;
            best = Some(candidate);
        }
    }

    best
}

fn format_unknown_long_option_error(flag: &str) -> String {
    match find_closest_match(flag, KNOWN_LONG_FLAGS.iter().copied()) {
        Some(suggestion) => format!("unknown option --{flag}. Did you mean \"--{suggestion}\"?"),
        None => format!("unknown option --{flag}"),
    }
}

/// Formats an unknown template error with an optional closest-match typo suggestion.
pub fn format_unknown_template_error(tpl: &str) -> String {
    match find_closest_match(tpl, BUILTIN_TEMPLATES.iter().map(|t| t.name())) {
        Some(suggestion) => format!(
            "unknown template \"{tpl}\". Did you mean \"{suggestion}\"? Supported templates: {SUPPORTED_TEMPLATE_NAMES}"
        ),
        None => {
            format!("unknown template \"{tpl}\". Supported templates: {SUPPORTED_TEMPLATE_NAMES}")
        }
    }
}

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
                        return Err(ArgParseError(format_unknown_long_option_error(flag)));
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
            if strict
                && flags_part.chars().count() > 1
                && !flags_part.chars().all(is_known_short_flag)
                && let Some(suggestion) =
                    find_closest_match(flags_part, KNOWN_LONG_FLAGS.iter().copied())
            {
                return Err(ArgParseError(format!(
                    "unknown option -{flags_part}. Did you mean \"--{suggestion}\"?"
                )));
            }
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

    if strict
        && !parsed.help
        && !parsed.version
        && let Some(ref tpl) = parsed.template
        && BuiltinTemplate::from_name(tpl).is_none()
    {
        return Err(ArgParseError(format_unknown_template_error(tpl)));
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
        "  rust-app:           cargo check && cargo test && cargo run && cordis check && cordis doctor && cordis run"
            .to_string(),
        "  wasm-plugin:        cargo test && cordis dev  (or: cordis keygen && cordis build --release --sign-key ./cordis.key && cordis run --trust-key ./cordis.pub)"
            .to_string(),
        "  wasm-plugin-c/go/python/js: build WASI Preview 2 component, then cordis keygen && cordis sign-wasm <plugin.wasm> --key ./cordis.ml-dsa-65.sk && cordis run --trust-key ./cordis.ml-dsa-65.pk"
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
        assert!(!err.to_string().contains("Did you mean"));
    }

    #[test]
    fn suggests_closest_flag_for_double_and_single_dash_typos() {
        for (input, expected) in [
            ("--templat", "--template"),
            ("--tempalte", "--template"),
            ("--forc", "--force"),
            ("--froce", "--force"),
            ("--dryrun", "--dry-run"),
            ("--overwrit", "--overwrite"),
            ("--versoin", "--version"),
            ("-template", "--template"),
            ("-templat", "--template"),
            ("-force", "--force"),
            ("-dryrun", "--dry-run"),
            ("-help", "--help"),
            ("-template=rust-app", "--template"),
        ] {
            let err = try_parse_args([input]).unwrap_err().to_string();
            assert!(
                err.contains(&format!("Did you mean \"{expected}\"?")),
                "expected suggestion {expected:?} for {input:?}, got: {err}"
            );
        }
    }

    #[test]
    fn omits_suggestions_for_unrelated_flags_and_preserves_bundled_shorts() {
        for unrelated in ["--unknown-flag", "--foobar", "--xyz", "-z", "-xyz"] {
            let err = try_parse_args([unrelated]).unwrap_err().to_string();
            assert!(
                !err.contains("Did you mean"),
                "unexpected noisy suggestion for {unrelated:?}: {err}"
            );
        }

        let bundled = try_parse_args(["-dfgt", "wasm-plugin", "demo"]).unwrap();
        assert!(bundled.dry_run);
        assert!(bundled.forced);
        assert!(bundled.git);
        assert_eq!(bundled.template.as_deref(), Some("wasm-plugin"));
        assert_eq!(bundled.project.as_deref(), Some("demo"));
    }

    #[test]
    fn suggests_closest_template_on_typo_and_omits_for_unrelated() {
        for (input, expected) in [
            ("rustapp", "rust-app"),
            ("rsut-app", "rust-app"),
            ("wasmplugin", "wasm-plugin"),
            ("wasm-plguin", "wasm-plugin"),
        ] {
            let err = try_parse_args(["--template", input])
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!("Did you mean \"{expected}\"?")),
                "expected template suggestion {expected:?} for {input:?}, got: {err}"
            );
            assert!(
                err.contains(SUPPORTED_TEMPLATE_NAMES),
                "expected supported templates list for {input:?}, got: {err}"
            );
        }

        for unrelated in ["@cordisjs/boilerplate", "python-cli", "foobar"] {
            let err = try_parse_args(["--template", unrelated])
                .unwrap_err()
                .to_string();
            assert!(
                !err.contains("Did you mean"),
                "unexpected noisy template suggestion for {unrelated:?}: {err}"
            );
            assert!(err.contains(SUPPORTED_TEMPLATE_NAMES));
        }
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
