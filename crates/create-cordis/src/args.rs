use std::fmt;

use serde::{Deserialize, Serialize};

use crate::templates::{BUILTIN_TEMPLATES, BuiltinTemplate, SUPPORTED_TEMPLATE_NAMES};

const KNOWN_LONG_FLAGS: &[&str] = &[
    "dry-run",
    "forced",
    "force",
    "overwrite",
    "ignore-existing",
    "git",
    "help",
    "template",
    "version",
    "yes",
];

fn edit_distance_chars(a: &[char], b: &[char], max: usize) -> usize {
    let (m, n) = (a.len(), b.len());
    if m.abs_diff(n) > max {
        return max.saturating_add(1);
    }
    if m == 0 || n == 0 {
        return m + n;
    }
    let (mut prev2, mut prev1, mut curr) =
        (vec![0; n + 1], (0..=n).collect::<Vec<_>>(), vec![0; n + 1]);
    for i in 1..=m {
        curr[0] = i;
        let mut row_min = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev1[j] + 1).min(curr[j - 1] + 1).min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
            row_min = row_min.min(best);
        }
        if row_min > max {
            return max.saturating_add(1);
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }
    prev1[n]
}

/// Bounded optimal string alignment (restricted Damerau-Levenshtein) distance.
#[doc(hidden)]
pub fn edit_distance(a: &str, b: &str, max_distance: usize) -> usize {
    if a == b {
        return 0;
    }
    if max_distance == 0 {
        return 1;
    }
    let (ac, bc): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    edit_distance_chars(&ac, &bc, max_distance)
}

/// Returns the closest candidate within edit-distance threshold, or `None`.
#[doc(hidden)]
pub fn find_closest_match<'a, I: IntoIterator<Item = &'a str>>(
    input: &str,
    candidates: I,
) -> Option<&'a str> {
    let query: Vec<char> = input.to_lowercase().chars().collect();
    if query.is_empty() {
        return None;
    }
    let mut best = None;
    let mut best_dist = usize::MAX;
    for cand in candidates {
        if cand.is_empty() {
            continue;
        }
        let norm: Vec<char> = cand.to_lowercase().chars().collect();
        if query.len() < 2 {
            if norm == query && cand != input {
                return Some(cand);
            }
            continue;
        }
        let bound = ((query.len().max(norm.len()) * 2) / 5)
            .clamp(1, 3)
            .min(best_dist - 1);
        let dist = if query == norm {
            0
        } else if bound == 0 {
            1
        } else {
            edit_distance_chars(&query, &norm, bound)
        };
        if dist <= bound {
            best_dist = dist;
            best = Some(cand);
            if dist == 0 {
                break;
            }
        }
    }
    best
}

/// Formats an unknown template error with an optional closest-match typo suggestion.
pub fn format_unknown_template_error(tpl: &str) -> String {
    match find_closest_match(tpl, BUILTIN_TEMPLATES.iter().map(|t| t.name())) {
        Some(s) => format!(
            "unknown template \"{tpl}\". Did you mean \"{s}\"? Supported templates: {SUPPORTED_TEMPLATE_NAMES}"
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
    pub ignore_existing: bool,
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
pub fn parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(args: I) -> CreateArgs {
    parse_args_inner(args, false).unwrap_or_default()
}

/// Parses and validates command-line arguments strictly.
pub fn try_parse_args<I: IntoIterator<Item = S>, S: AsRef<str>>(
    args: I,
) -> Result<CreateArgs, ArgParseError> {
    parse_args_inner(args, true)
}

fn parse_args_inner<I: IntoIterator<Item = S>, S: AsRef<str>>(
    args: I,
    strict: bool,
) -> Result<CreateArgs, ArgParseError> {
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut parsed = CreateArgs::default();
    let (mut i, mut positional_only) = (0, false);

    while i < items.len() {
        let arg = &items[i];
        if positional_only {
            parsed.project.get_or_insert_with(|| arg.clone());
        } else if arg == "--" {
            positional_only = true;
        } else if let Some(rest) = arg.strip_prefix("--") {
            let (flag, inline) = rest
                .split_once('=')
                .map_or((rest, None), |(k, v)| (k, Some(v)));
            match flag {
                "dry-run" => parsed.dry_run = true,
                "forced" | "force" | "overwrite" => parsed.forced = true,
                "ignore-existing" => parsed.ignore_existing = true,
                "git" => parsed.git = true,
                "help" => parsed.help = true,
                "version" => parsed.version = true,
                "yes" => parsed.yes = true,
                "template" => {
                    parsed.template = Some(consume_value(&items, &mut i, inline, "--template")?);
                }
                _ if strict => {
                    let msg = match find_closest_match(flag, KNOWN_LONG_FLAGS.iter().copied()) {
                        Some(s) => format!("unknown option --{flag}. Did you mean \"--{s}\"?"),
                        None => format!("unknown option --{flag}"),
                    };
                    return Err(ArgParseError(msg));
                }
                _ => {}
            }
        } else if let Some(shorts) = arg.strip_prefix('-').filter(|s| !s.is_empty()) {
            let (flags, inline) = shorts
                .split_once('=')
                .map_or((shorts, None), |(k, v)| (k, Some(v)));
            if strict
                && flags.chars().count() > 1
                && !flags
                    .chars()
                    .all(|c| matches!(c, 'd' | 'f' | 'g' | 'h' | 't' | 'v' | 'y'))
                && let Some(s) = find_closest_match(flags, KNOWN_LONG_FLAGS.iter().copied())
            {
                return Err(ArgParseError(format!(
                    "unknown option -{flags}. Did you mean \"--{s}\"?"
                )));
            }
            let chars: Vec<char> = flags.chars().collect();
            for (idx, &ch) in chars.iter().enumerate() {
                match ch {
                    'd' => parsed.dry_run = true,
                    'f' => parsed.forced = true,
                    'g' => parsed.git = true,
                    'h' => parsed.help = true,
                    'v' => parsed.version = true,
                    'y' => parsed.yes = true,
                    't' if idx + 1 == chars.len() => {
                        parsed.template = Some(consume_value(&items, &mut i, inline, "-t")?);
                    }
                    't' => {
                        return Err(ArgParseError(
                            "missing value for -t (must be followed by a template name)".into(),
                        ));
                    }
                    _ if strict => return Err(ArgParseError(format!("unknown option -{ch}"))),
                    _ => {}
                }
            }
        } else {
            parsed.project.get_or_insert_with(|| arg.clone());
        }
        i += 1;
    }

    if strict && !parsed.help && !parsed.version {
        if parsed.forced && parsed.ignore_existing {
            return Err(ArgParseError(
                "cannot use --forced and --ignore-existing together".into(),
            ));
        }
        if let Some(ref tpl) = parsed.template
            && BuiltinTemplate::from_name(tpl).is_none()
        {
            return Err(ArgParseError(format_unknown_template_error(tpl)));
        }
    }
    Ok(parsed)
}

fn consume_value(
    items: &[String],
    index: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, ArgParseError> {
    if let Some(v) = inline {
        let t = v.trim();
        return if t.is_empty() || t.starts_with('-') {
            Err(ArgParseError(format!("missing value for {flag}")))
        } else {
            Ok(t.to_string())
        };
    }
    if let Some(next) = items.get(*index + 1).map(|s| s.trim())
        && !next.is_empty()
        && !next.starts_with('-')
    {
        *index += 1;
        return Ok(next.to_string());
    }
    Err(ArgParseError(format!("missing value for {flag}")))
}

/// Renders CLI usage text for the offline Rust & WASM scaffolder.
pub fn format_help(name: Option<&str>) -> String {
    let cmd = match name {
        Some(n) if !n.is_empty() => format!("create-{n}"),
        _ => "create-cordis".to_string(),
    };
    format!(
        "Usage: {cmd} [options] [project-name]

Offline Rust and WASM scaffolder for Cordis applications and plugins.

Options:
  -d, --dry-run                     Preview planned actions and files without writing
  -f, --forced, --force, --overwrite
                                    Overwrite target directory if it exists
      --ignore-existing             Keep existing files in a non-empty target directory
  -g, --git                         Initialize a git repository
  -h, --help                        Display this help message
  -t, --template <name>             Built-in offline template ({SUPPORTED_TEMPLATE_NAMES}; default: rust-app)
  -v, --version                     Display version number
  -y, --yes                         Skip interactive prompts and use defaults

Next steps after scaffolding:
  rust-app:           cargo check && cargo test && cargo run && cordis check && cordis doctor && cordis run
  wasm-plugin:        cargo test && cordis dev  (or: cordis keygen && cordis build --release --sign-key ./cordis.ml-dsa-65.sk && cordis run --trust-key ./cordis.ml-dsa-65.pk)
  wasm-plugin-c/cpp/go/python/js/ts: cordis dev  (or: cordis keygen && cordis build --release --sign-key ./cordis.ml-dsa-65.sk && cordis run --trust-key ./cordis.ml-dsa-65.pk)"
    )
}
