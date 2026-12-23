//! Declarative static CLI command table, parser, help renderer, suggestions,
//! global `-C`/`--cwd` extractor, and table-driven shell completion emitter.

use std::fmt::{self, Write as _};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");

macro_rules! impl_err {
    ($t:ty, |$s:ident, $f:ident| $b:expr) => {
        impl fmt::Display for $t { fn fmt(&$s, $f: &mut fmt::Formatter<'_>) -> fmt::Result { $b } }
        impl std::error::Error for $t {}
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliSyntaxError {
    pub command: String,
    pub message: String,
}
impl_err!(CliSyntaxError, |self, f| if self.command.is_empty() {
    f.write_str(&self.message)
} else {
    write!(f, "{}: {}", self.command, self.message)
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Syntax(CliSyntaxError),
    Runtime(String),
}
impl_err!(CliError, |self, f| match self {
    Self::Syntax(e) => write!(f, "{e}"),
    Self::Runtime(m) => f.write_str(m),
});
impl From<CliSyntaxError> for CliError {
    fn from(e: CliSyntaxError) -> Self {
        Self::Syntax(e)
    }
}
fn syn(cmd: &str, msg: impl Into<String>) -> CliError {
    CliError::Syntax(CliSyntaxError {
        command: cmd.into(),
        message: msg.into(),
    })
}

macro_rules! str_enum {
    ($(#[$a:meta])* pub enum $n:ident { $($(#[$va:meta])* $v:ident => $s:literal $(| $al:literal)*),* $(,)? } err: $em:literal) => {
        $(#[$a])* pub enum $n { $($(#[$va])* $v),* }
        impl $n {
            pub fn parse(raw: &str) -> Result<Self, String> {
                match raw.trim().to_ascii_lowercase().as_str() {
                    $($s $(| $al)* => Ok(Self::$v),)*
                    o => Err(format!("{} \"{o}\"", $em)),
                }
            }
            pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
        }
        impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
    };
}

str_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum Shell {
        Bash => "bash",
        Zsh => "zsh",
        Fish => "fish",
        PowerShell => "powershell" | "pwsh" | "ps1",
    }
    err: "unsupported shell"
}
pub const SUPPORTED_SHELLS: &[&str] = &["bash", "zsh", "fish", "powershell"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptKind {
    Bool,
    Value(&'static str),
    Multi(&'static str),
}
#[derive(Debug, Clone, Copy)]
pub struct OptSpec {
    pub long: &'static str,
    pub short: Option<char>,
    pub kind: OptKind,
    pub desc: &'static str,
}
#[derive(Debug, Clone, Copy)]
pub struct CmdSpec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub usage: &'static str,
    pub desc: &'static str,
    pub options: &'static [OptSpec],
}

macro_rules! opt {
    (b $l:literal, $s:expr, $d:literal) => {
        OptSpec {
            long: $l,
            short: $s,
            kind: OptKind::Bool,
            desc: $d,
        }
    };
    (v $l:literal, $s:expr, $m:literal, $d:literal) => {
        OptSpec {
            long: $l,
            short: $s,
            kind: OptKind::Value($m),
            desc: $d,
        }
    };
    (m $l:literal, $s:expr, $m:literal, $d:literal) => {
        OptSpec {
            long: $l,
            short: $s,
            kind: OptKind::Multi($m),
            desc: $d,
        }
    };
}
macro_rules! cmd_table {
    ($($n:literal [$($a:literal),*] $u:literal => $d:literal : [$($o:expr),* $(,)?];)*) => {
        &[$(CmdSpec { name: $n, aliases: &[$($a),*], usage: $u, desc: $d, options: &[$($o),*] }),*]
    };
}

const H: OptSpec = opt!(b "help", Some('h'), "Show help");
const MD: OptSpec = opt!(v "mode", Some('m'), "mode", "Environment mode");
const EF: OptSpec = opt!(m "env-file", None, "path", "Explicit .env file path");
const NE: OptSpec = opt!(b "no-env", None, "Disable automatic .env loading");
const EP: OptSpec = opt!(v "env-prefix", None, "prefix", "Prefixed env override namespace");
const NEP: OptSpec = opt!(b "no-env-prefix", None, "Disable prefixed env overrides");
const CF: OptSpec = opt!(m "config", None, "key=val", "Override config key via dot-path");
const LL: OptSpec = opt!(v "log-level", None, "level", "Log level");
const LF: OptSpec = opt!(v "log-format", None, "fmt", "Log format (pretty, json)");
const WP: OptSpec = opt!(v "wasm-profile", None, "prof", "WASM profile");
const WS: OptSpec = opt!(m "wasm", None, "path", "Load .wasm plugin");
const WM: OptSpec = opt!(m "wasm-manifest", None, "path", "Explicit .wasm manifest");
const WI: OptSpec = opt!(m "wasm-inject", None, "svc", "Inject host service");
const EA: OptSpec = opt!(m "env-allow", None, "key", "Allow env var for WASM");
const TK: OptSpec = opt!(m "trust-key", None, "path", "Trusted ML-DSA-65 pubkey");
const UW: OptSpec = opt!(b "allow-unsigned-wasm", None, "Allow unsigned WASM");
const LH: OptSpec = opt!(b "allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = opt!(v "target", None, "target", "WASM build target");
const WD: OptSpec = opt!(v "world", None, "world", "WIT world");
const RL: OptSpec = opt!(b "release", None, "Release build");
const JB: OptSpec = opt!(v "jobs", Some('j'), "n", "Max parallel builds");
const SK: OptSpec = opt!(v "sign-key", None, "path", "ML-DSA-65 signing key");
const JS: OptSpec = opt!(b "json", None, "Emit JSON");
const GR: OptSpec = opt!(v "graph", None, "fmt", "Dependency graph format");
const OUT: OptSpec = opt!(v "out", Some('o'), "path", "Output file path");
const KEY: OptSpec = opt!(v "key", Some('k'), "path", "ML-DSA-65 secret key");
const LO: OptSpec = opt!(v "ledger-out", None, "path", "Write integrity ledger on shutdown");
const ROOT_O: &[OptSpec] = &[
    opt!(b "version", Some('v'), "Show version"),
    opt!(v "cwd", Some('C'), "dir", "Change working directory"),
    H,
];
const SCAF_O: &[OptSpec] = &[
    opt!(v "template", Some('t'), "tpl", "Project template"),
    opt!(b "yes", Some('y'), "Accept defaults"),
    opt!(b "force", Some('f'), "Overwrite non-empty dir"),
    opt!(b "ignore-existing", None, "Keep existing files in non-empty dir"),
    opt!(b "git", None, "Initialize a git repository"),
    opt!(b "dry-run", None, "Preview without writing"),
    H,
];

pub const CMD_SPECS: &[CmdSpec] = cmd_table! {
    "" [] "cordis [-C <dir>] <command> [options]" => "Cordis CLI" : [ROOT_O[0], ROOT_O[1], H];
    "help" ["h"] "cordis help [command]" => "Display command help" : [H];
    "init" [] "cordis init [dir] [options]" => "Initialize a Cordis project" : [SCAF_O[0], SCAF_O[1], SCAF_O[2], SCAF_O[3], SCAF_O[4], SCAF_O[5], H];
    "new" ["create"] "cordis new [name] [options]" => "Create a new Cordis project" : [SCAF_O[0], SCAF_O[1], SCAF_O[2], SCAF_O[3], SCAF_O[4], SCAF_O[5], H];
    "run" ["start"] "cordis run [config] [options]" => "Start a Cordis application" : [opt!(b "daemon", None, "Enable daemon supervision"), opt!(b "watch", Some('w'), "Watch for hot reload"), opt!(b "in-process", None, "Run in-process"), opt!(v "log-file", None, "path", "Log file path"), opt!(v "log-rotate", None, "spec", "Log rotation policy"), opt!(v "log-max-files", None, "n", "Max rotated log files"), LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H];
    "dev" [] "cordis dev [config] [options]" => "Build, watch, and run in dev mode" : [opt!(v "debounce", None, "ms", "Watch debounce window"), opt!(v "hmr-port", None, "port", "Dev HMR port"), opt!(b "no-hmr", None, "Disable HMR server"), LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H];
    "build" [] "cordis build [config] [options]" => "Build configured WASM plugins" : [TG, WD, RL, JB, SK, MD, EF, NE, H];
    "info" [] "cordis info [config] [options]" => "Show runtime and config summary" : [LL, MD, EF, NE, CF, JS, GR, H];
    "check" ["validate"] "cordis check [config] [options]" => "Validate config & policies" : [WS, MD, EF, NE, EP, NEP, CF, JS, GR, H];
    "config" [] "cordis config [config] [options]" => "Inspect resolved configuration" : [opt!(v "format", None, "fmt", "Output format (yaml, json, postcard)"), opt!(v "key", None, "path", "Inspect dot-separated key"), opt!(b "origins", None, "Show key origins"), opt!(v "diff", None, "mode", "Diff against mode"), opt!(b "reveal", None, "Reveal redacted secrets"), MD, EF, NE, EP, NEP, CF, H];
    "doctor" [] "cordis doctor [config] [options]" => "Run env & integrity diagnostics" : [WS, TK, UW, MD, EF, NE, EP, NEP, CF, JS, H];
    "keygen" [] "cordis keygen [options]" => "Generate ML-DSA-65 signing keypair" : [opt!(v "out-secret", Some('s'), "path", "Secret key output"), opt!(v "out-public", Some('p'), "path", "Public key output"), opt!(b "force", Some('f'), "Overwrite existing keys"), H];
    "sign-wasm" [] "cordis sign-wasm <wasm> --key <sk>" => "Sign a WASM component" : [KEY, OUT, opt!(v "plugin-name", None, "name", "Plugin name override"), H];
    "sign-ledger" [] "cordis sign-ledger <ledger> --key <sk>" => "Sign an integrity ledger" : [KEY, OUT, H];
    "verify-ledger" [] "cordis verify-ledger <ledger> [options]" => "Verify integrity ledger & checkpoint" : [opt!(v "sig", None, "path", "Detached checkpoint signature path"), TK, H];
    "verify-wasm" [] "cordis verify-wasm <wasm> [options]" => "Verify WASM signature" : [opt!(v "sig", None, "path", "Detached signature path"), TK, opt!(v "plugin-name", None, "name", "Expected plugin name"), H];
    "wit" [] "cordis wit [export] [options]" => "Export plugin WIT contract" : [opt!(v "version", Some('v'), "ver", "WIT contract version"), OUT, H];
    "schema" [] "cordis schema [options]" => "Export config JSON Schema" : [opt!(v "service", None, "name", "Built-in service name"), OUT, H];
    "manifest" [] "cordis manifest <compile|inspect|validate> <path>" => "Manage manifests" : [OUT, JS, H];
    "completions" ["completion"] "cordis completions <shell>" => "Generate shell completions" : [H];
};

pub fn find_command(name: &str) -> Option<&'static CmdSpec> {
    CMD_SPECS
        .iter()
        .find(|s| s.name == name || (!name.is_empty() && s.aliases.contains(&name)))
}

/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>` root flags.
pub fn extract_global_cwd(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), CliError> {
    let (mut cwd, mut out, mut i) = (None::<PathBuf>, Vec::with_capacity(args.len()), 0);
    while i < args.len() {
        let tok = &args[i];
        if tok == "--" || !tok.starts_with('-') || tok == "-" {
            out.extend_from_slice(&args[i..]);
            break;
        }
        let val = if tok == "-C" || tok == "--cwd" {
            let v = args.get(i + 1).ok_or_else(|| {
                syn(
                    "",
                    "global option `-C`/`--cwd` requires a directory argument",
                )
            })?;
            i += 2;
            Some(v.as_str())
        } else if let Some(v) = tok
            .strip_prefix("-C=")
            .or_else(|| tok.strip_prefix("--cwd="))
        {
            i += 1;
            Some(v)
        } else {
            out.push(tok.clone());
            i += 1;
            None
        };
        if let Some(raw) = val {
            if raw.is_empty() {
                return Err(syn(
                    "",
                    "global option `-C`/`--cwd` requires a non-empty directory path",
                ));
            }
            let p = PathBuf::from(raw);
            cwd = Some(match cwd.take() {
                Some(prev) if !p.is_absolute() => prev.join(p),
                _ => p,
            });
        }
    }
    Ok((cwd, out))
}

pub fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.is_empty() || b.is_empty() {
        return a.len().max(b.len());
    }
    let (mut prev, mut curr) = ((0..=b.len()).collect::<Vec<_>>(), vec![0; b.len() + 1]);
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            curr[j + 1] = (prev[j + 1] + 1)
                .min(curr[j] + 1)
                .min(prev[j] + usize::from(ca != cb));
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

pub fn find_closest_match<'a>(input: &str, cands: &[&'a str]) -> Option<&'a str> {
    let max_d = (input.len() / 2).clamp(1, 3);
    cands
        .iter()
        .filter_map(|&c| {
            let d = edit_distance(input, c);
            (d <= max_d).then_some((d, c))
        })
        .min_by_key(|&(d, _)| d)
        .map(|(_, c)| c)
}

fn fmt_opt(o: &OptSpec) -> String {
    let sh = o.short.map_or_else(|| "    ".into(), |c| format!("-{c}, "));
    let meta = match o.kind {
        OptKind::Bool => String::new(),
        OptKind::Value(m) | OptKind::Multi(m) => format!(" <{m}>"),
    };
    format!("  {:<28} {}\n", format!("{sh}--{}{meta}", o.long), o.desc)
}

pub fn show_command_list() -> String {
    let opts: String = ROOT_O.iter().map(fmt_opt).collect();
    let cmds: String = CMD_SPECS[1..]
        .iter()
        .map(|s| format!("  {:<14} {}\n", s.name, s.desc))
        .collect();
    format!(
        "Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n{opts}\nCommands:\n{cmds}",
        CMD_SPECS[0].usage
    )
}

pub fn show_command_help(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some(show_command_list());
    }
    let s = find_command(name)?;
    let al = if s.aliases.is_empty() {
        String::new()
    } else {
        format!("\nAliases: {}\n", s.aliases.join(", "))
    };
    let opts: String = s.options.iter().map(fmt_opt).collect();
    let op = if opts.is_empty() {
        String::new()
    } else {
        format!("\nOptions:\n{opts}")
    };
    Some(format!("{}\n\nUsage:\n  {}\n{al}{op}", s.desc, s.usage))
}

pub fn format_error(cmd: &str, msg: &str) -> String {
    let p = if cmd.is_empty() {
        String::new()
    } else {
        format!(" {cmd}")
    };
    format!("cordis{p} error: {msg}\nRun `cordis{p} --help` for usage.")
}

fn opt_flags(os: &[OptSpec]) -> String {
    let mut v = Vec::new();
    for o in os {
        if let Some(c) = o.short {
            v.push(format!("-{c}"));
        }
        v.push(format!("--{}", o.long));
    }
    v.join(" ")
}

fn fish_opt(b: &mut String, cond: &str, o: &OptSpec) {
    let sh = o.short.map_or_else(String::new, |c| format!(" -s {c}"));
    let d = o.desc.replace('\'', "");
    let _ = writeln!(
        b,
        "complete -c cordis -n \"{cond}\"{sh} -l {} -d '{d}'",
        o.long
    );
}

pub fn generate_completions(shell: Shell) -> String {
    let cl = |s: &str| s.replace('\'', "");
    let mut b = String::new();
    match shell {
        Shell::Bash => {
            let mut all = Vec::new();
            for sp in &CMD_SPECS[1..] {
                let mut ns = vec![sp.name];
                ns.extend_from_slice(sp.aliases);
                all.extend_from_slice(&ns);
                let (p, fl) = (ns.join("|"), opt_flags(sp.options));
                let _ = writeln!(
                    b,
                    "    {p}) COMPREPLY=( $(compgen -W \"{fl}\" -- \"$cur\") ) ;;"
                );
            }
            let (cs, rf) = (all.join(" "), opt_flags(ROOT_O));
            format!(
                "# cordis bash completion\n_cordis_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\" cmd=\"\" i=1\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${{COMP_WORDS[$i]}}\" in\n      -C|--cwd) i=$((i+2)); continue ;;\n      -C=*|--cwd=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${{COMP_WORDS[$i]}}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"{cs} {rf}\" -- \"$cur\") ); return 0\n  fi\n  case \"$cmd\" in\n{b}  esac\n}}\ncomplete -F _cordis_completions cordis\n"
            )
        }
        Shell::Zsh => {
            let (mut cmds, mut ro) = (String::new(), String::new());
            for o in ROOT_O {
                let (l, d) = (o.long, cl(o.desc));
                match o.short {
                    Some(c) => {
                        let _ = writeln!(ro, "    '(-{c} --{l}){{-{c},--{l}}}[{d}]' \\");
                    }
                    None => {
                        let _ = writeln!(ro, "    '--{l}[{d}]' \\");
                    }
                }
            }
            for sp in &CMD_SPECS[1..] {
                let _ = writeln!(cmds, "    '{}:{}'", sp.name, cl(sp.desc));
                let os: Vec<_> = sp
                    .options
                    .iter()
                    .map(|o| format!("'--{}[{}]'", o.long, cl(o.desc)))
                    .collect();
                let _ = writeln!(b, "      {}) _arguments {} ;;", sp.name, os.join(" "));
            }
            format!(
                "#compdef cordis\n_cordis() {{\n  local -a commands\n  commands=(\n{cmds}  )\n  _arguments -C \\\n{ro}    '1:command:->cmd' '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands ;;\n    args) case $words[1] in\n{b}    esac ;;\n  esac\n}}\ncompdef _cordis cordis\n"
            )
        }
        Shell::Fish => {
            let l = CMD_SPECS[1..]
                .iter()
                .map(|c| c.name)
                .collect::<Vec<_>>()
                .join(" ");
            b.push_str("# cordis fish completion\n");
            let rc = format!("not __fish_seen_subcommand_from {l}");
            for o in ROOT_O {
                fish_opt(&mut b, &rc, o);
            }
            for sp in &CMD_SPECS[1..] {
                let _ = writeln!(
                    b,
                    "complete -c cordis -n \"{rc}\" -a '{}' -d '{}'",
                    sp.name,
                    cl(sp.desc)
                );
                let sc = format!("__fish_seen_subcommand_from {}", sp.name);
                for o in sp.options {
                    fish_opt(&mut b, &sc, o);
                }
            }
            b
        }
        Shell::PowerShell => {
            let mut cmds = String::new();
            for sp in &CMD_SPECS[1..] {
                let d = sp.desc.replace('\'', "''");
                let _ = writeln!(cmds, "    @{{ Name = '{}'; Desc = '{d}' }}", sp.name);
            }
            for o in ROOT_O {
                let _ = writeln!(b, "    '--{}'", o.long);
                if let Some(c) = o.short {
                    let _ = writeln!(b, "    '-{c}'");
                }
            }
            format!(
                "# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n{cmds}  )\n  $rootFlags = @(\n{b}  )\n  $tokens = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})\n  if ($tokens.Count -le 2) {{\n    ($commands | ForEach-Object {{ $_.Name }}) + $rootFlags | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n  }}\n}}\n"
            )
        }
    }
}

#[cfg(feature = "runtime")]
mod runtime_actions {
    use super::*;
    use crate::config::{
        BuildRunOptions, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX,
        DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASM_BUILD_TARGET,
        EnvLoadOptions, WorkerConfig, validate_log_rotate_spec, validate_wasm_plugin_path,
        validate_wit_world,
    };
    use crate::integrity::{DEFAULT_WIT_VERSION, resolve_wit_contract};
    use cordis_logger::OutputFormat;
    use cordis_package_wasm::WasmResourceProfile;
    use std::collections::HashMap;

    #[derive(Debug, Default)]
    struct Parsed {
        pos: Vec<String>,
        flags: HashMap<&'static str, bool>,
        vals: HashMap<&'static str, Vec<String>>,
    }
    impl Parsed {
        fn fl(&self, k: &str) -> bool {
            self.flags.get(k).copied().unwrap_or(false)
        }
        fn opt(&self, k: &str) -> Option<&str> {
            self.vals.get(k).and_then(|v| v.last()).map(String::as_str)
        }
        fn sopt(&self, k: &str) -> Option<String> {
            self.opt(k).map(ToString::to_string)
        }
        fn list(&self, k: &str) -> Vec<String> {
            self.vals.get(k).cloned().unwrap_or_default()
        }
        fn pos0(&self, def: &str) -> String {
            self.pos.first().cloned().unwrap_or_else(|| def.into())
        }
        fn req(&self, c: &str, i: usize, m: &str) -> Result<String, CliError> {
            self.pos.get(i).cloned().ok_or_else(|| syn(c, m))
        }
        fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
            let no_prefix = self.fl("no-env-prefix");
            let raw_prefix = self.opt("env-prefix").map(str::trim);
            if no_prefix && raw_prefix.is_some_and(|s| !s.is_empty()) {
                return Err(syn(
                    c,
                    "cannot use `--env-prefix` and `--no-env-prefix` together",
                ));
            }
            let env_prefix = if no_prefix {
                None
            } else if let Some(p) = raw_prefix {
                (!p.is_empty()).then(|| p.to_owned())
            } else {
                Some(DEFAULT_ENV_PREFIX.to_owned())
            };
            Ok(EnvLoadOptions {
                mode: self.sopt("mode"),
                env_files: self.list("env-file"),
                no_env: self.fl("no-env"),
                env_prefix,
            })
        }
        fn config_overrides(&self, c: &str) -> Result<Vec<(String, String)>, CliError> {
            let mut out = Vec::new();
            for raw in self.list("config") {
                let Some((k, v)) = raw.split_once('=') else {
                    return Err(syn(
                        c,
                        format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`"),
                    ));
                };
                let key = k.trim();
                if key.is_empty() {
                    return Err(syn(
                        c,
                        format!("invalid `--config` override `{raw}`: key cannot be empty"),
                    ));
                }
                out.push((key.to_owned(), v.to_owned()));
            }
            Ok(out)
        }
        fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
            let world = self
                .opt("world")
                .map(|w| {
                    validate_wit_world(w)
                        .map(str::to_string)
                        .map_err(|e| syn(c, e))
                })
                .transpose()?;
            let jobs = self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?;
            Ok(BuildRunOptions {
                target: self
                    .opt("target")
                    .unwrap_or(DEFAULT_WASM_BUILD_TARGET)
                    .into(),
                world,
                release: self.fl("release"),
                jobs,
                sign_key: self.sopt("sign-key"),
            })
        }
        fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
            for w in self.list("wasm") {
                validate_wasm_plugin_path(&w).map_err(|e| syn(c, e.to_string()))?;
                base.push(w);
            }
            Ok(base)
        }
    }

    fn posint(cmd: &str, flag: &str, raw: &str) -> Result<usize, CliError> {
        match raw.parse::<usize>() {
            Ok(v) if v > 0 => Ok(v),
            Ok(_) => Err(syn(cmd, format!("`--{flag}` must be greater than zero"))),
            Err(_) => Err(syn(
                cmd,
                format!("invalid positive integer `{raw}` for `--{flag}`"),
            )),
        }
    }

    fn parse_for_spec(spec: &CmdSpec, args: &[String]) -> Result<Parsed, CliError> {
        let (mut p, mut i, mut end) = (Parsed::default(), 0, false);
        while i < args.len() {
            let tok = &args[i];
            if end || !tok.starts_with('-') || tok == "-" {
                p.pos.push(tok.clone());
                i += 1;
                continue;
            }
            if tok == "--" {
                (end, i) = (true, i + 1);
                continue;
            }
            let (opt, inline, lbl) = if let Some(rest) = tok.strip_prefix("--") {
                let (name, inl) = rest
                    .split_once('=')
                    .map_or((rest, None), |(n, v)| (n, Some(v.to_string())));
                let Some(o) = spec.options.iter().find(|o| o.long == name) else {
                    let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
                    let h = find_closest_match(name, &ns)
                        .map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
                    return Err(syn(spec.name, format!("unknown option `--{name}`{h}")));
                };
                (o, inl, format!("--{name}"))
            } else {
                let mut chs = tok[1..].chars();
                let ch = chs.next().unwrap();
                let o = spec
                    .options
                    .iter()
                    .find(|o| o.short == Some(ch))
                    .ok_or_else(|| syn(spec.name, format!("unknown option `-{ch}`")))?;
                let tail: String = chs.collect();
                if matches!(o.kind, OptKind::Bool) {
                    p.flags.insert(o.long, true);
                    for e in tail.chars() {
                        let eo = spec
                            .options
                            .iter()
                            .find(|o| o.short == Some(e) && matches!(o.kind, OptKind::Bool))
                            .ok_or_else(|| syn(spec.name, format!("unknown flag `-{e}`")))?;
                        p.flags.insert(eo.long, true);
                    }
                    i += 1;
                    continue;
                }
                let inl = tail
                    .strip_prefix('=')
                    .map(ToString::to_string)
                    .or_else(|| (!tail.is_empty()).then_some(tail));
                (o, inl, format!("-{ch}"))
            };
            if matches!(opt.kind, OptKind::Bool) {
                let b = match inline.as_deref().map(str::to_ascii_lowercase).as_deref() {
                    None | Some("true" | "1" | "yes") => true,
                    Some("false" | "0" | "no") => false,
                    _ => return Err(syn(spec.name, format!("invalid boolean for `{lbl}`"))),
                };
                p.flags.insert(opt.long, b);
                i += 1;
            } else {
                let v = match inline {
                    Some(v) => {
                        i += 1;
                        v
                    }
                    None => {
                        let v = args.get(i + 1).ok_or_else(|| {
                            syn(spec.name, format!("option `{lbl}` requires a value"))
                        })?;
                        i += 2;
                        v.clone()
                    }
                };
                p.vals.entry(opt.long).or_default().push(v);
            }
        }
        Ok(p)
    }

    str_enum! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum GraphFormat { Dot => "dot" | "graphviz", Mermaid => "mermaid" | "mmd", Postcard => "postcard" }
        err: "unsupported graph format"
    }
    str_enum! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
        pub enum ConfigFormat { #[default] Yaml => "yaml" | "yml", Json => "json", Postcard => "postcard" }
        err: "unsupported config format"
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScaffoldActionOptions {
        pub target: Option<String>,
        pub template: Option<String>,
        pub yes: bool,
        pub force: bool,
        pub ignore_existing: bool,
        pub git: bool,
        pub dry_run: bool,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct RunOptions {
        pub config: WorkerConfig,
        pub in_process: bool,
        pub env: EnvLoadOptions,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub struct DevOptions {
        pub config: WorkerConfig,
        pub build: BuildRunOptions,
        pub debounce_ms: u64,
        pub hmr_port: u16,
        pub no_hmr: bool,
        pub env: EnvLoadOptions,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BuildOptions {
        pub path: String,
        pub build: BuildRunOptions,
        pub env: EnvLoadOptions,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct InfoOptions {
        pub config_path: String,
        pub log_level: Option<String>,
        pub env: EnvLoadOptions,
        pub config_overrides: Vec<(String, String)>,
        pub json: bool,
        pub graph: Option<GraphFormat>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CheckOptions {
        pub path: String,
        pub extra_plugins: Vec<String>,
        pub env: EnvLoadOptions,
        pub config_overrides: Vec<(String, String)>,
        pub json: bool,
        pub graph: Option<GraphFormat>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ConfigOptions {
        pub path: String,
        pub env: EnvLoadOptions,
        pub config_overrides: Vec<(String, String)>,
        pub format: ConfigFormat,
        pub key: Option<String>,
        pub origins: bool,
        pub diff: Option<String>,
        pub reveal: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DoctorOptions {
        pub path: String,
        pub extra_plugins: Vec<String>,
        pub trust_keys: Vec<String>,
        pub allow_unsigned_wasm: bool,
        pub env: EnvLoadOptions,
        pub config_overrides: Vec<(String, String)>,
        pub json: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct KeygenOptions {
        pub out_secret: String,
        pub out_public: String,
        pub force: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SignWasmOptions {
        pub wasm_path: String,
        pub secret_key_path: String,
        pub out_path: Option<String>,
        pub plugin_name: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SignLedgerOptions {
        pub ledger_path: String,
        pub secret_key_path: String,
        pub out_path: Option<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VerifyLedgerOptions {
        pub ledger_path: String,
        pub sig_path: Option<String>,
        pub trust_keys: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct VerifyWasmOptions {
        pub wasm_path: String,
        pub sig_path: Option<String>,
        pub trust_keys: Vec<String>,
        pub plugin_name: Option<String>,
    }

    impl ScaffoldActionOptions {
        pub fn to_create_args(&self) -> crate::scaffold::CreateArgs {
            crate::scaffold::CreateArgs {
                dry_run: self.dry_run,
                forced: self.force,
                ignore_existing: self.ignore_existing,
                git: self.git,
                template: self.template.clone(),
                yes: self.yes,
                project: self.target.clone(),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ManifestAction {
        Compile {
            input_path: String,
            out_path: Option<String>,
        },
        Inspect {
            path: String,
            json: bool,
        },
        Validate {
            path: String,
            json: bool,
        },
    }

    #[derive(Debug, Clone, PartialEq)]
    #[allow(clippy::large_enum_variant)]
    pub enum CliAction {
        None,
        Output(String),
        Init(ScaffoldActionOptions),
        New(ScaffoldActionOptions),
        Run(RunOptions),
        Dev(Box<DevOptions>),
        Build(BuildOptions),
        Info(InfoOptions),
        Check(CheckOptions),
        Config(ConfigOptions),
        Doctor(DoctorOptions),
        Keygen(KeygenOptions),
        SignWasm(SignWasmOptions),
        SignLedger(SignLedgerOptions),
        VerifyLedger(VerifyLedgerOptions),
        VerifyWasm(VerifyWasmOptions),
        Wit {
            version: String,
            out_path: Option<String>,
        },
        Schema {
            service: Option<String>,
            out_path: Option<String>,
        },
        Manifest(ManifestAction),
        Completions(Shell),
    }

    fn apply_worker(cmd: &str, p: &Parsed, mut c: WorkerConfig) -> Result<WorkerConfig, CliError> {
        if let Some(path) = p.pos.first().filter(|s| !s.is_empty()) {
            c.path = path.clone();
        }
        c.daemon.enabled |= p.fl("daemon");
        c.watch |= p.fl("watch");
        if let Some(lvl) = p.opt("log-level") {
            let l = lvl.to_ascii_lowercase();
            if !matches!(
                l.as_str(),
                "trace" | "debug" | "info" | "warn" | "error" | "silent"
            ) {
                return Err(syn(cmd, format!("invalid log level `{lvl}`")));
            }
            c.log_level = Some(l);
        }
        if let Some(fmt) = p.opt("log-format") {
            c.log_format = Some(match fmt.to_ascii_lowercase().as_str() {
                "pretty" | "text" => OutputFormat::Pretty,
                "json" => OutputFormat::Json,
                _ => return Err(syn(cmd, format!("invalid log format `{fmt}`"))),
            });
        }
        if let Some(lf) = p.sopt("log-file") {
            c.log_file = Some(lf);
        }
        if let Some(r) = p.opt("log-rotate") {
            c.log_rotate = Some(validate_log_rotate_spec(r).map_err(|e| syn(cmd, e))?);
        }
        if let Some(mf) = p.opt("log-max-files") {
            c.log_max_files = Some(posint(cmd, "log-max-files", mf)?);
        }
        if let Some(lo) = p.opt("ledger-out") {
            let trimmed = lo.trim();
            if trimmed.is_empty() {
                return Err(syn(cmd, "`--ledger-out` requires a non-empty file path"));
            }
            c.ledger_out = Some(trimmed.to_owned());
        }
        if let Some(pr) = p.opt("wasm-profile") {
            c.wasm_profile = match pr.to_ascii_lowercase().as_str() {
                "minimal" | "strict" => WasmResourceProfile::Minimal,
                "standard" | "balanced" => WasmResourceProfile::Standard,
                "polyglot" | "permissive" => WasmResourceProfile::Polyglot,
                _ => return Err(syn(cmd, format!("invalid wasm profile `{pr}`"))),
            };
        }
        c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
        c.wasm_manifests.extend(p.list("wasm-manifest"));
        c.wasm_inject.extend(p.list("wasm-inject"));
        c.env_allow.extend(p.list("env-allow"));
        c.trust_keys.extend(p.list("trust-key"));
        c.config_overrides.extend(p.config_overrides(cmd)?);
        c.allow_unsigned_wasm |= p.fl("allow-unsigned-wasm");
        c.allow_loopback_http |= p.fl("allow-loopback-http");
        Ok(c)
    }

    pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
        if args.is_empty() {
            return Ok(CliAction::Output(show_command_list()));
        }
        if args[0].starts_with('-') {
            let p = parse_for_spec(&CMD_SPECS[0], args)?;
            if p.fl("help") {
                return Ok(CliAction::Output(show_command_list()));
            }
            if p.fl("version") {
                return Ok(CliAction::Output(format!("cordis {CORDIS_VERSION}")));
            }
            return if p.pos.is_empty() {
                Ok(CliAction::None)
            } else {
                parse_args(&p.pos, base)
            };
        }
        let tok = args[0].as_str();
        let Some(spec) = find_command(tok) else {
            let ns: Vec<&str> = CMD_SPECS[1..].iter().map(|c| c.name).collect();
            let h = find_closest_match(tok, &ns)
                .map_or_else(String::new, |m| format!(" (did you mean `{m}`?)"));
            return Err(syn("", format!("unknown command `{tok}`{h}")));
        };
        let p = parse_for_spec(spec, &args[1..])?;
        if p.fl("help") {
            return Ok(CliAction::Output(
                show_command_help(spec.name).unwrap_or_else(show_command_list),
            ));
        }
        let (c, path) = (spec.name, p.pos0(&base.path));
        let env = p.env(c)?;
        let graph = || {
            p.opt("graph")
                .map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e)))
                .transpose()
        };
        let req_key = || {
            p.sopt("key")
                .ok_or_else(|| syn(c, "missing required `--key <path>`"))
        };
        match c {
            "help" => show_command_help(p.pos.first().map_or("", String::as_str))
                .map(CliAction::Output)
                .ok_or_else(|| syn(c, "unknown command")),
            "init" | "new" => {
                let (force, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
                if force && ignore_existing {
                    return Err(syn(
                        c,
                        "cannot use `--force` and `--ignore-existing` together",
                    ));
                }
                let target = p
                    .pos
                    .first()
                    .cloned()
                    .or_else(|| (c == "init").then(|| ".".into()));
                let o = ScaffoldActionOptions {
                    target,
                    template: p.sopt("template"),
                    yes: p.fl("yes"),
                    force,
                    ignore_existing,
                    git: p.fl("git"),
                    dry_run: p.fl("dry-run"),
                };
                Ok(if c == "init" {
                    CliAction::Init(o)
                } else {
                    CliAction::New(o)
                })
            }
            "run" => {
                let mut config = apply_worker(c, &p, base)?;
                config.env = env.clone();
                Ok(CliAction::Run(RunOptions {
                    config,
                    in_process: p.fl("in-process"),
                    env,
                }))
            }
            "dev" => {
                let mut config = apply_worker(c, &p, base)?;
                (config.watch, config.env) = (true, env.clone());
                let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| {
                    v.parse()
                        .map_err(|_| syn(c, format!("invalid debounce `{v}`")))
                })?;
                let hmr_port = p.opt("hmr-port").map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| {
                    v.parse()
                        .map_err(|_| syn(c, format!("invalid hmr-port `{v}`")))
                })?;
                Ok(CliAction::Dev(Box::new(DevOptions {
                    config,
                    build: p.build_opts(c)?,
                    debounce_ms,
                    hmr_port,
                    no_hmr: p.fl("no-hmr"),
                    env,
                })))
            }
            "build" => Ok(CliAction::Build(BuildOptions {
                path,
                build: p.build_opts(c)?,
                env,
            })),
            "info" => {
                let mut config_overrides = base.config_overrides;
                config_overrides.extend(p.config_overrides(c)?);
                Ok(CliAction::Info(InfoOptions {
                    config_path: path,
                    log_level: p.sopt("log-level").or(base.log_level),
                    env,
                    config_overrides,
                    json: p.fl("json"),
                    graph: graph()?,
                }))
            }
            "check" => {
                let mut config_overrides = base.config_overrides;
                config_overrides.extend(p.config_overrides(c)?);
                Ok(CliAction::Check(CheckOptions {
                    path,
                    extra_plugins: p.wasm(c, base.wasm_plugins)?,
                    env,
                    config_overrides,
                    json: p.fl("json"),
                    graph: graph()?,
                }))
            }
            "config" => {
                let format = p
                    .opt("format")
                    .map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e)))
                    .transpose()?
                    .unwrap_or_default();
                let mut config_overrides = base.config_overrides;
                config_overrides.extend(p.config_overrides(c)?);
                Ok(CliAction::Config(ConfigOptions {
                    path,
                    env,
                    config_overrides,
                    format,
                    key: p.sopt("key"),
                    origins: p.fl("origins"),
                    diff: p.sopt("diff"),
                    reveal: p.fl("reveal"),
                }))
            }
            "doctor" => {
                let mut trust_keys = base.trust_keys;
                trust_keys.extend(p.list("trust-key"));
                let mut config_overrides = base.config_overrides;
                config_overrides.extend(p.config_overrides(c)?);
                Ok(CliAction::Doctor(DoctorOptions {
                    path,
                    extra_plugins: p.wasm(c, base.wasm_plugins)?,
                    trust_keys,
                    allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
                    env,
                    config_overrides,
                    json: p.fl("json"),
                }))
            }
            "keygen" => Ok(CliAction::Keygen(KeygenOptions {
                out_secret: p
                    .opt("out-secret")
                    .unwrap_or(DEFAULT_SECRET_KEY_PATH)
                    .into(),
                out_public: p
                    .opt("out-public")
                    .unwrap_or(DEFAULT_PUBLIC_KEY_PATH)
                    .into(),
                force: p.fl("force"),
            })),
            "sign-wasm" => Ok(CliAction::SignWasm(SignWasmOptions {
                wasm_path: p.req(c, 0, "missing required <wasm> path")?,
                secret_key_path: req_key()?,
                out_path: p.sopt("out"),
                plugin_name: p.sopt("plugin-name"),
            })),
            "sign-ledger" => Ok(CliAction::SignLedger(SignLedgerOptions {
                ledger_path: p.req(c, 0, "missing required <ledger> path")?,
                secret_key_path: req_key()?,
                out_path: p.sopt("out"),
            })),
            "verify-ledger" => Ok(CliAction::VerifyLedger(VerifyLedgerOptions {
                ledger_path: p.req(c, 0, "missing required <ledger> path")?,
                sig_path: p.sopt("sig"),
                trust_keys: p.list("trust-key"),
            })),
            "verify-wasm" => Ok(CliAction::VerifyWasm(VerifyWasmOptions {
                wasm_path: p.req(c, 0, "missing required <wasm> path")?,
                sig_path: p.sopt("sig"),
                trust_keys: p.list("trust-key"),
                plugin_name: p.sopt("plugin-name"),
            })),
            "wit" => {
                if let Some(sub) = p.pos.first()
                    && sub != "export"
                {
                    return Err(syn(c, format!("unknown wit subcommand `{sub}`")));
                }
                let (ver, _) =
                    resolve_wit_contract(p.opt("version").unwrap_or(DEFAULT_WIT_VERSION))
                        .map_err(|e| syn(c, e))?;
                Ok(CliAction::Wit {
                    version: ver.into(),
                    out_path: p.sopt("out"),
                })
            }
            "schema" => Ok(CliAction::Schema {
                service: p.sopt("service"),
                out_path: p.sopt("out"),
            }),
            "manifest" => {
                let (sub, mp, json) = (
                    p.req(
                        c,
                        0,
                        "missing subcommand (`compile`, `inspect`, or `validate`)",
                    )?,
                    p.req(c, 1, "missing required <path>")?,
                    p.fl("json"),
                );
                let a = match sub.as_str() {
                    "compile" => ManifestAction::Compile {
                        input_path: mp,
                        out_path: p.sopt("out"),
                    },
                    "inspect" => ManifestAction::Inspect { path: mp, json },
                    "validate" => ManifestAction::Validate { path: mp, json },
                    o => return Err(syn(c, format!("unknown manifest subcommand `{o}`"))),
                };
                Ok(CliAction::Manifest(a))
            }
            "completions" => Ok(CliAction::Completions(
                Shell::parse(&p.req(
                    c,
                    0,
                    "missing shell (expected: bash, zsh, fish, powershell)",
                )?)
                .map_err(|e| syn(c, e))?,
            )),
            _ => Ok(CliAction::None),
        }
    }
}

#[cfg(feature = "runtime")]
pub use runtime_actions::*;
