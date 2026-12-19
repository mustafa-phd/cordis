use serde::{Deserialize, Serialize};

/// Parsed CLI flags and positional project name for `create-cordis`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
    pub forced: bool,
    pub git: bool,
    pub help: bool,
    pub has_mirror: bool,
    pub mirror: Option<String>,
    pub prod: bool,
    pub ref_tag: Option<String>,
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

/// Parses command-line arguments matching `yargs-parser` configuration in `packages/create/src/index.ts:L20-L34`.
pub fn parse_args<I, S>(args: I) -> CreateArgs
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
                "forced" => parsed.forced = true,
                "git" => parsed.git = true,
                "help" => parsed.help = true,
                "prod" => parsed.prod = true,
                "version" => parsed.version = true,
                "yes" => parsed.yes = true,
                "mirror" => {
                    parsed.has_mirror = true;
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.mirror = Some(val);
                }
                "ref" => {
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.ref_tag = Some(val);
                }
                "template" => {
                    let val = consume_string_value(&items, &mut i, inline_val);
                    parsed.template = Some(val);
                }
                _ => {}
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
                    _ => {}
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

    parsed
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

/// Renders CLI usage text matching `packages/create/src/index.ts:L397-L413`.
pub fn format_help(name: Option<&str>) -> String {
    let cmd = match name {
        Some(n) if !n.is_empty() => format!("create-{n}"),
        _ => "create-cordis".to_string(),
    };
    [
        format!("Usage: {cmd} [options] [project-name]"),
        String::new(),
        "Options:".to_string(),
        "  -f, --forced          Overwrite target directory if it exists".to_string(),
        "  -g, --git             Initialize a git repository".to_string(),
        "  -h, --help            Display this help message".to_string(),
        "  -m, --mirror <url>    Specify a custom npm registry mirror".to_string(),
        "  -p, --prod            Remove devDependencies and workspaces from package.json"
            .to_string(),
        "  -r, --ref <tag>       Specify a template dist-tag (default: latest)".to_string(),
        "  -t, --template <pkg>  Specify a template package name".to_string(),
        "  -v, --version         Display version number".to_string(),
        "  -y, --yes             Skip interactive prompts and skip installation".to_string(),
    ]
    .join("\n")
}
