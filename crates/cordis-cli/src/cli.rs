//! Declarative static CLI command table, parser, help renderer, suggestions,
//! global `-C`/`--cwd` extractor, and table-driven shell completion emitter.

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::LazyLock;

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
impl_err!(CliSyntaxError, |self, f| if self.command.is_empty() { f.write_str(&self.message) } else { write!(f, "{}: {}", self.command, self.message) });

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
  CliError::Syntax(CliSyntaxError { command: cmd.into(), message: msg.into() })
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
  pub values: &'static [&'static str],
}
#[derive(Debug, Clone, Copy)]
pub struct CmdSpec {
  pub name: &'static str,
  pub aliases: &'static [&'static str],
  pub subcommands: &'static [&'static str],
  pub usage: &'static str,
  pub desc: &'static str,
  pub options: &'static [OptSpec],
}

macro_rules! opt {
  (b $l:literal, $s:expr, $d:literal) => {
    OptSpec { long: $l, short: $s, kind: OptKind::Bool, desc: $d, values: &[] }
  };
  (v $l:literal, $s:expr, $m:literal, $d:literal) => {
    OptSpec { long: $l, short: $s, kind: OptKind::Value($m), desc: $d, values: &[] }
  };
  (v $l:literal, $s:expr, $m:literal, $d:literal, [$($val:literal),* $(,)?]) => {
    OptSpec { long: $l, short: $s, kind: OptKind::Value($m), desc: $d, values: &[$($val),*] }
  };
  (m $l:literal, $s:expr, $m:literal, $d:literal) => {
    OptSpec { long: $l, short: $s, kind: OptKind::Multi($m), desc: $d, values: &[] }
  };
}
macro_rules! cmd_table {
    ($($n:literal [$($a:literal),*] $(($($sc:literal),*))? $u:literal => $d:literal : [$($o:expr),* $(,)?];)*) => {
        &[$(CmdSpec { name: $n, aliases: &[$($a),*], subcommands: &[$($($sc),*)?], usage: $u, desc: $d, options: &[$($o),*] }),*]
    };
}

const H: OptSpec = opt!(b "help", Some('h'), "Show help");
const MD: OptSpec = opt!(v "mode", Some('m'), "mode", "Environment mode");
const EF: OptSpec = opt!(m "env-file", None, "path", "Explicit .env file path");
const NE: OptSpec = opt!(b "no-env", None, "Disable automatic .env loading");
const EP: OptSpec = opt!(v "env-prefix", None, "prefix", "Prefixed env override namespace");
const NEP: OptSpec = opt!(b "no-env-prefix", None, "Disable prefixed env overrides");
const CF: OptSpec = opt!(m "config", None, "key=val", "Override config key via dot-path");
const LL: OptSpec = opt!(v "log-level", None, "level", "Log level", ["trace", "debug", "info", "warn", "error", "silent"]);
const LF: OptSpec = opt!(v "log-format", None, "fmt", "Log format (pretty, json)", ["pretty", "json"]);
const WP: OptSpec = opt!(v "wasm-profile", None, "prof", "WASM profile", ["minimal", "standard", "polyglot"]);
const WS: OptSpec = opt!(m "wasm", None, "path", "Load .wasm plugin");
const WM: OptSpec = opt!(m "wasm-manifest", None, "path", "Explicit .wasm manifest");
const WI: OptSpec = opt!(m "wasm-inject", None, "svc", "Inject host service");
const EA: OptSpec = opt!(m "env-allow", None, "key", "Allow env var for WASM");
const TK: OptSpec = opt!(m "trust-key", None, "path", "Trusted ML-DSA-65 pubkey");
const UW: OptSpec = opt!(b "allow-unsigned-wasm", None, "Allow unsigned WASM");
const LH: OptSpec = opt!(b "allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = opt!(v "target", None, "target", "WASM build target");
const WD: OptSpec = opt!(v "world", None, "world", "WIT world", ["plugin", "plugin-v2"]);
const RL: OptSpec = opt!(b "release", None, "Release build");
const JB: OptSpec = opt!(v "jobs", Some('j'), "n", "Max parallel builds");
const PL: OptSpec = opt!(m "plugin", Some('p'), "id", "Build only the specified plugin ID");
const SK: OptSpec = opt!(v "sign-key", None, "path", "ML-DSA-65 signing key");
const JS: OptSpec = opt!(b "json", None, "Emit JSON");
const GR: OptSpec = opt!(v "graph", None, "fmt", "Dependency graph format", ["dot", "mermaid", "postcard"]);
const OUT: OptSpec = opt!(v "out", Some('o'), "path", "Output file path");
const KEY: OptSpec = opt!(v "key", Some('k'), "path", "ML-DSA-65 secret key");
const LO: OptSpec = opt!(v "ledger-out", None, "path", "Write integrity ledger on shutdown");
const ROOT_O: &[OptSpec] = &[opt!(b "version", Some('v'), "Show version"), opt!(v "cwd", Some('C'), "dir", "Change working directory"), H];
const SCAF_O: &[OptSpec] = &[
  opt!(v "template", Some('t'), "tpl", "Project template", ["rust-app", "wasm-plugin", "wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-python", "wasm-plugin-js", "wasm-plugin-ts"]),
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
    "run" ["start"] "cordis run [config] [options]" => "Start a Cordis application" : [
        opt!(b "daemon", None, "Enable daemon supervision"),
        opt!(b "watch", Some('w'), "Watch for hot reload"),
        opt!(b "in-process", None, "Run in-process"),
        opt!(v "log-file", None, "path", "Log file path"),
        opt!(v "log-rotate", None, "spec", "Log rotation policy"),
        opt!(v "log-max-files", None, "n", "Max rotated log files"),
        LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H
    ];
    "dev" [] "cordis dev [config] [options]" => "Build, watch, and run in dev mode" : [
        opt!(v "debounce", None, "ms", "Watch debounce window"),
        opt!(v "hmr-port", None, "port", "Dev HMR port"),
        opt!(b "no-hmr", None, "Disable HMR server"),
        opt!(b "skip-build", None, "Skip initial plugin builds"),
        PL, LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H
    ];
    "build" [] "cordis build [config] [options]" => "Build configured WASM plugins" : [PL, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, JS, H];
    "info" [] "cordis info [config] [options]" => "Show runtime and config summary" : [LL, MD, EF, NE, CF, JS, GR, H];
    "check" ["validate"] "cordis check [config] [options]" => "Validate config & policies" : [WS, MD, EF, NE, EP, NEP, CF, JS, GR, H];
    "config" [] "cordis config [config] [options]" => "Inspect resolved configuration" : [
        opt!(v "format", None, "fmt", "Output format (yaml, json, postcard)", ["yaml", "json", "postcard"]),
        opt!(v "key", None, "path", "Inspect dot-separated key"),
        opt!(b "origins", None, "Show key origins"),
        opt!(v "diff", None, "mode", "Diff against mode"),
        opt!(b "reveal", None, "Reveal redacted secrets"),
        MD, EF, NE, EP, NEP, CF, H
    ];
    "doctor" [] "cordis doctor [config] [options]" => "Run env & integrity diagnostics" : [WS, TK, UW, MD, EF, NE, EP, NEP, CF, JS, H];
    "keygen" [] "cordis keygen [options]" => "Generate ML-DSA-65 signing keypair" : [
        opt!(v "out-secret", Some('s'), "path", "Secret key output"),
        opt!(v "out-public", Some('p'), "path", "Public key output"),
        opt!(b "force", Some('f'), "Overwrite existing keys"),
        H
    ];
    "sign-wasm" [] "cordis sign-wasm <wasm> --key <sk>" => "Sign a WASM component" : [KEY, OUT, opt!(v "plugin-name", None, "name", "Plugin name override"), H];
    "sign-ledger" [] "cordis sign-ledger <ledger> --key <sk>" => "Sign an integrity ledger" : [KEY, OUT, H];
    "verify-ledger" [] "cordis verify-ledger <ledger> [options]" => "Verify integrity ledger & checkpoint" : [opt!(v "sig", None, "path", "Detached checkpoint signature path"), TK, H];
    "verify-wasm" [] "cordis verify-wasm <wasm> [options]" => "Verify WASM signature" : [
        opt!(v "sig", None, "path", "Detached signature path"),
        TK,
        opt!(v "plugin-name", None, "name", "Expected plugin name"),
        H
    ];
    "wit" [] ("export") "cordis wit [export] [options]" => "Export plugin WIT contract" : [opt!(v "version", Some('v'), "ver", "WIT contract version"), OUT, H];
    "schema" [] "cordis schema [options]" => "Export config JSON Schema" : [
        opt!(v "service", None, "name", "Built-in service or wasm-manifest", ["server", "http", "env", "template", "wasm-manifest"]),
        opt!(v "schema", None, "path", "Custom plugin SchemaType JSON file"),
        OUT,
        H
    ];
    "manifest" [] ("compile", "inspect", "validate") "cordis manifest <compile|inspect|validate> <path>" => "Manage manifests" : [OUT, JS, H];
    "completions" ["completion"] ("bash", "zsh", "fish", "powershell") "cordis completions <shell>" => "Generate shell completions" : [H];
};

pub fn find_command(name: &str) -> Option<&'static CmdSpec> {
  static CMD_INDEX: LazyLock<HashMap<&'static str, &'static CmdSpec>> = LazyLock::new(|| {
    let mut map = HashMap::with_capacity(CMD_SPECS.len() * 2);
    for spec in CMD_SPECS {
      map.entry(spec.name).or_insert(spec);
      for &alias in spec.aliases {
        if !alias.is_empty() {
          map.entry(alias).or_insert(spec);
        }
      }
    }
    map
  });
  CMD_INDEX.get(name).copied()
}

/// Walks `start_dir.ancestors()` checking `cordis.yml` before `cordis.yaml`
/// (regular files only), falling back to `"./cordis.yml"`.
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_config_path(start_dir: &std::path::Path) -> String {
  for dir in start_dir.ancestors() {
    for name in ["cordis.yml", "cordis.yaml"] {
      let cand = dir.join(name);
      if cand.is_file() {
        return cand.to_string_lossy().into_owned();
      }
    }
  }
  "./cordis.yml".to_owned()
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
      let v = args.get(i + 1).ok_or_else(|| syn("", "global option `-C`/`--cwd` requires a directory argument"))?;
      i += 2;
      Some(v.as_str())
    } else if let Some(v) = tok.strip_prefix("-C=").or_else(|| tok.strip_prefix("--cwd=")) {
      i += 1;
      Some(v)
    } else {
      out.push(tok.clone());
      i += 1;
      None
    };
    if let Some(raw) = val {
      if raw.is_empty() {
        return Err(syn("", "global option `-C`/`--cwd` requires a non-empty directory path"));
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
      curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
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
  let cmds: String = CMD_SPECS[1..].iter().map(|s| format!("  {:<14} {}\n", s.name, s.desc)).collect();
  format!("Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n{opts}\nCommands:\n{cmds}", CMD_SPECS[0].usage)
}

pub fn show_command_help(name: &str) -> Option<String> {
  if name.is_empty() {
    return Some(show_command_list());
  }
  let s = find_command(name)?;
  let al = if s.aliases.is_empty() { String::new() } else { format!("\nAliases: {}\n", s.aliases.join(", ")) };
  let opts: String = s.options.iter().map(fmt_opt).collect();
  let op = if opts.is_empty() { String::new() } else { format!("\nOptions:\n{opts}") };
  Some(format!("{}\n\nUsage:\n  {}\n{al}{op}", s.desc, s.usage))
}

pub fn format_error(cmd: &str, msg: &str) -> String {
  let p = if cmd.is_empty() { String::new() } else { format!(" {cmd}") };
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
  let vals = if o.values.is_empty() { String::new() } else { format!(" -x -a '{}'", o.values.join(" ")) };
  let _ = writeln!(b, "complete -c cordis -n \"{cond}\"{sh} -l {}{vals} -d '{d}'", o.long);
}

fn zsh_opt(o: &OptSpec) -> String {
  let d = o.desc.replace('\'', "").replace('[', "\\[").replace(']', "\\]");
  let vsuf = match o.kind {
    OptKind::Bool => String::new(),
    OptKind::Value(m) | OptKind::Multi(m) => {
      if o.values.is_empty() {
        format!(":{m}:")
      } else {
        format!(":{m}:({})", o.values.join(" "))
      }
    }
  };
  match o.short {
    Some(c) => format!("'(-{c} --{}){{-{c},--{}}}[{d}]{vsuf}'", o.long, o.long),
    None => format!("'--{}[{d}]{vsuf}'", o.long),
  }
}

pub fn generate_completions(shell: Shell) -> String {
  let cl = |s: &str| s.replace('\'', "");
  let ps_esc = |s: &str| s.replace('\'', "''");
  let mut b = String::new();
  match shell {
    Shell::Bash => {
      let mut all = Vec::new();
      for sp in &CMD_SPECS[1..] {
        let mut ns = vec![sp.name];
        ns.extend_from_slice(sp.aliases);
        all.extend_from_slice(&ns);
        let p = ns.join("|");
        let mut words = Vec::new();
        if !sp.subcommands.is_empty() {
          words.push(sp.subcommands.join(" "));
        }
        let fl = opt_flags(sp.options);
        if !fl.is_empty() {
          words.push(fl);
        }
        let mut val_cases = String::new();
        for o in sp.options {
          if !o.values.is_empty() {
            let pat = match o.short {
              Some(c) => format!("-{c}|--{}", o.long),
              None => format!("--{}", o.long),
            };
            let _ = write!(val_cases, "{pat}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;; ", o.values.join(" "));
          }
        }
        if val_cases.is_empty() {
          let _ = writeln!(b, "    {p}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ) ;;", words.join(" "));
        } else {
          let _ = writeln!(b, "    {p}) case \"$prev\" in {val_cases}esac; COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ) ;;", words.join(" "));
        }
      }
      let (cs, rf) = (all.join(" "), opt_flags(ROOT_O));
      format!(
        concat!(
          "# cordis bash completion\n_cordis_completions() {{\n", "  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\" prev=\"\" cmd=\"\" i=1\n",
          "  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"; fi\n", "  while [[ $i -lt $COMP_CWORD ]]; do\n", "    case \"${{COMP_WORDS[$i]}}\" in\n",
          "      -C|--cwd) i=$((i+2)); continue ;;\n", "      -C=*|--cwd=*|-*) i=$((i+1)); continue ;;\n", "      *) cmd=\"${{COMP_WORDS[$i]}}\"; break ;;\n",
          "    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n", "    COMPREPLY=( $(compgen -W \"{cs} {rf}\" -- \"$cur\") ); return 0\n",
          "  fi\n  case \"$cmd\" in\n{b}  esac\n}}\ncomplete -F _cordis_completions cordis\n"
        ),
        cs = cs,
        rf = rf,
        b = b
      )
    }
    Shell::Zsh => {
      let (mut cmds, mut ro) = (String::new(), String::new());
      for o in ROOT_O {
        let _ = writeln!(ro, "    {} \\", zsh_opt(o));
      }
      for sp in &CMD_SPECS[1..] {
        let mut ns = vec![sp.name];
        ns.extend_from_slice(sp.aliases);
        for &n in &ns {
          let _ = writeln!(cmds, "    '{n}:{}'", cl(sp.desc));
        }
        let mut os: Vec<String> = sp.options.iter().map(zsh_opt).collect();
        if !sp.subcommands.is_empty() {
          os.push(format!("'1:subcommand:({})'", sp.subcommands.join(" ")));
        }
        let _ = writeln!(b, "      {}) _arguments {} ;;", ns.join("|"), os.join(" "));
      }
      format!(
        concat!(
          "#compdef cordis\n_cordis() {{\n  local -a commands\n  commands=(\n{cmds}  )\n", "  _arguments -C \\\n{ro}    '1:command:->cmd' '*::arg:->args'\n  case $state in\n",
          "    cmd) _describe 'command' commands ;;\n", "    args) case $words[1] in\n{b}    esac ;;\n  esac\n}}\ncompdef _cordis cordis\n"
        ),
        cmds = cmds,
        ro = ro,
        b = b
      )
    }
    Shell::Fish => {
      let mut all_names = Vec::new();
      for sp in &CMD_SPECS[1..] {
        all_names.push(sp.name);
        all_names.extend_from_slice(sp.aliases);
      }
      let l = all_names.join(" ");
      b.push_str("# cordis fish completion\n");
      let rc = format!("not __fish_seen_subcommand_from {l}");
      for o in ROOT_O {
        fish_opt(&mut b, &rc, o);
      }
      for sp in &CMD_SPECS[1..] {
        let mut ns = vec![sp.name];
        ns.extend_from_slice(sp.aliases);
        for &n in &ns {
          let _ = writeln!(b, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '{}'", cl(sp.desc));
        }
        let sc = format!("__fish_seen_subcommand_from {}", ns.join(" "));
        if !sp.subcommands.is_empty() {
          let subs = sp.subcommands.join(" ");
          let scond = format!("{sc}; and not __fish_seen_subcommand_from {subs}");
          for &sub in sp.subcommands {
            let _ = writeln!(b, "complete -c cordis -n \"{scond}\" -f -a '{sub}'");
          }
        }
        for o in sp.options {
          fish_opt(&mut b, &sc, o);
        }
      }
      b
    }
    Shell::PowerShell => {
      let (mut cmds, mut rflags, mut cmd_opts, mut cmd_subs) = (String::new(), String::new(), String::new(), String::new());
      for sp in &CMD_SPECS[1..] {
        let d = ps_esc(sp.desc);
        let mut ns = vec![sp.name];
        ns.extend_from_slice(sp.aliases);
        for &n in &ns {
          let _ = writeln!(cmds, "    @{{ Name = '{n}'; Desc = '{d}' }}");
        }
        let mut opts_entries = Vec::new();
        for o in sp.options {
          let od = ps_esc(o.desc);
          let vals = if o.values.is_empty() {
            "@()".to_owned()
          } else {
            let vs: Vec<String> = o.values.iter().map(|v| format!("'{}'", ps_esc(v))).collect();
            format!("@({})", vs.join(", "))
          };
          opts_entries.push(format!("@{{ Name = '--{}'; Desc = '{od}'; Values = {vals} }}", o.long));
          if let Some(c) = o.short {
            opts_entries.push(format!("@{{ Name = '-{c}'; Desc = '{od}'; Values = {vals} }}"));
          }
        }
        let opts_arr = format!("@({})", opts_entries.join(", "));
        for &n in &ns {
          let _ = writeln!(cmd_opts, "    '{n}' = {opts_arr}");
        }
        if !sp.subcommands.is_empty() {
          let subs: Vec<String> = sp.subcommands.iter().map(|s| format!("@{{ Name = '{}'; Desc = '{}' }}", ps_esc(s), ps_esc(s))).collect();
          let subs_arr = format!("@({})", subs.join(", "));
          for &n in &ns {
            let _ = writeln!(cmd_subs, "    '{n}' = {subs_arr}");
          }
        }
      }
      for o in ROOT_O {
        let od = ps_esc(o.desc);
        let _ = writeln!(rflags, "    @{{ Name = '--{}'; Desc = '{od}' }}", o.long);
        if let Some(c) = o.short {
          let _ = writeln!(rflags, "    @{{ Name = '-{c}'; Desc = '{od}' }}");
        }
      }
      format!(
        concat!(
          "# cordis PowerShell completion\n", "Register-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {{\n", "  param($wordToComplete, $commandAst, $cursorPosition)\n",
          "  $commands = @(\n{cmds}  )\n", "  $rootFlags = @(\n{rflags}  )\n", "  $cmdOpts = @{{\n{cmd_opts}  }}\n", "  $cmdSubs = @{{\n{cmd_subs}  }}\n",
          "  $tokens = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})\n", "  $limit = if ($wordToComplete -ne '') {{ $tokens.Count - 1 }} else {{ $tokens.Count }}\n",
          "  $cmd = $null\n", "  $i = 1\n", "  while ($i -lt $limit) {{\n", "    $tok = $tokens[$i]\n", "    if ($tok -eq '-C' -or $tok -eq '--cwd') {{ $i += 2; continue }}\n",
          "    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok.StartsWith('-')) {{ $i += 1; continue }}\n", "    $cmd = $tok; break\n", "  }}\n", "  if ($null -eq $cmd) {{\n",
          "    ($commands + $rootFlags) | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ",
          "ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n", "    return\n", "  }}\n", "  $opts = $cmdOpts[$cmd]\n",
          "  if ($null -eq $opts) {{ return }}\n", "  $prevIdx = if ($wordToComplete -ne '') {{ $tokens.Count - 2 }} else {{ $tokens.Count - 1 }}\n", "  if ($prevIdx -ge 1) {{\n",
          "    $prev = $tokens[$prevIdx]\n", "    $matched = $opts | Where-Object {{ $_.Name -eq $prev -and $_.Values.Count -gt 0 }} | Select-Object -First 1\n", "    if ($null -ne $matched) {{\n",
          "      $matched.Values | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ", "ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n",
          "      return\n", "    }}\n", "  }}\n", "  $cands = @()\n", "  if ($cmdSubs.ContainsKey($cmd)) {{ $cands += $cmdSubs[$cmd] }}\n", "  $cands += $opts\n",
          "  $cands | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ",
          "ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n", "}}\n"
        ),
        cmds = cmds,
        rflags = rflags,
        cmd_opts = cmd_opts,
        cmd_subs = cmd_subs
      )
    }
  }
}

#[cfg(feature = "runtime")]
mod runtime_actions {
  use super::*;
  use crate::runtime::config::{
    BuildRunOptions, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASM_BUILD_TARGET, EnvLoadOptions, WorkerConfig,
    validate_log_rotate_spec, validate_wasm_plugin_path, validate_wit_world,
  };
  use crate::runtime::diagnostics::{DEFAULT_WIT_VERSION, resolve_wit_contract};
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
        return Err(syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"));
      }
      let env_prefix = if no_prefix {
        None
      } else if let Some(p) = raw_prefix {
        (!p.is_empty()).then(|| p.to_owned())
      } else {
        Some(DEFAULT_ENV_PREFIX.to_owned())
      };
      Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
    }
    fn config_overrides(&self, c: &str) -> Result<Vec<(String, String)>, CliError> {
      let mut out = Vec::new();
      for raw in self.list("config") {
        let Some((k, v)) = raw.split_once('=') else {
          return Err(syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")));
        };
        let key = k.trim();
        if key.is_empty() {
          return Err(syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")));
        }
        out.push((key.to_owned(), v.to_owned()));
      }
      Ok(out)
    }
    fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
      let world = self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?;
      let jobs = self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?;
      Ok(BuildRunOptions { target: self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET).into(), world, release: self.fl("release"), jobs, sign_key: self.sopt("sign-key") })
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
      Err(_) => Err(syn(cmd, format!("invalid positive integer `{raw}` for `--{flag}`"))),
    }
  }

  struct CmdOptIndex {
    by_long: HashMap<&'static str, &'static OptSpec>,
    by_short: HashMap<char, &'static OptSpec>,
  }

  fn opt_index_for(spec: &'static CmdSpec) -> &'static CmdOptIndex {
    static OPT_INDICES: LazyLock<HashMap<&'static str, CmdOptIndex>> = LazyLock::new(|| {
      CMD_SPECS
        .iter()
        .map(|s| {
          let mut by_long = HashMap::with_capacity(s.options.len());
          let mut by_short = HashMap::with_capacity(s.options.len());
          for o in s.options {
            by_long.entry(o.long).or_insert(o);
            if let Some(ch) = o.short {
              by_short.entry(ch).or_insert(o);
            }
          }
          (s.name, CmdOptIndex { by_long, by_short })
        })
        .collect()
    });
    &OPT_INDICES[spec.name]
  }

  fn parse_for_spec(spec: &'static CmdSpec, args: &[String]) -> Result<Parsed, CliError> {
    let idx = opt_index_for(spec);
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
        let (name, inl) = rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(v.to_string())));
        let Some(&o) = idx.by_long.get(name) else {
          let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
          let h = find_closest_match(name, &ns).map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
          return Err(syn(spec.name, format!("unknown option `--{name}`{h}")));
        };
        (o, inl, format!("--{name}"))
      } else {
        let mut chs = tok[1..].chars();
        let ch = chs.next().unwrap();
        let &o = idx.by_short.get(&ch).ok_or_else(|| syn(spec.name, format!("unknown option `-{ch}`")))?;
        let tail: String = chs.collect();
        if matches!(o.kind, OptKind::Bool) {
          p.flags.insert(o.long, true);
          for e in tail.chars() {
            let eo = idx.by_short.get(&e).copied().filter(|o| matches!(o.kind, OptKind::Bool)).ok_or_else(|| syn(spec.name, format!("unknown flag `-{e}`")))?;
            p.flags.insert(eo.long, true);
          }
          i += 1;
          continue;
        }
        let inl = tail.strip_prefix('=').map(ToString::to_string).or_else(|| (!tail.is_empty()).then_some(tail));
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
            let v = args.get(i + 1).ok_or_else(|| syn(spec.name, format!("option `{lbl}` requires a value")))?;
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

  macro_rules! define_opts {
    ($($(#[$meta:meta])* pub struct $name:ident { $($f:ident : $t:ty),* $(,)? })*) => {
      $($(#[$meta])* #[derive(Debug, Clone, PartialEq)] pub struct $name { $(pub $f: $t),* })*
    };
  }

  define_opts! {
    #[derive(Eq)] pub struct ScaffoldActionOptions { target: Option<String>, template: Option<String>, yes: bool, force: bool, ignore_existing: bool, git: bool, dry_run: bool }
    pub struct RunOptions { config: WorkerConfig, in_process: bool, env: EnvLoadOptions }
    pub struct DevOptions {
      config: WorkerConfig, build: BuildRunOptions, plugins: Vec<String>, skip_build: bool, debounce_ms: u64,
      hmr_port: u16, hmr_port_explicit: bool, no_hmr: bool, env: EnvLoadOptions
    }
    #[derive(Eq)] pub struct BuildOptions { path: String, build: BuildRunOptions, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, plugins: Vec<String>, json: bool }
    #[derive(Eq)] pub struct InfoOptions { config_path: String, log_level: Option<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
    #[derive(Eq)] pub struct CheckOptions { path: String, extra_plugins: Vec<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
    #[derive(Eq)] pub struct ConfigOptions {
      path: String, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, format: ConfigFormat,
      key: Option<String>, origins: bool, diff: Option<String>, reveal: bool
    }
    #[derive(Eq)] pub struct DoctorOptions {
      path: String, extra_plugins: Vec<String>, trust_keys: Vec<String>, allow_unsigned_wasm: bool,
      env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool
    }
    #[derive(Eq)] pub struct KeygenOptions { out_secret: String, out_public: String, force: bool }
    #[derive(Eq)] pub struct SignWasmOptions { wasm_path: String, secret_key_path: String, out_path: Option<String>, plugin_name: Option<String> }
    #[derive(Eq)] pub struct SignLedgerOptions { ledger_path: String, secret_key_path: String, out_path: Option<String> }
    #[derive(Eq)] pub struct VerifyLedgerOptions { ledger_path: String, sig_path: Option<String>, trust_keys: Vec<String> }
    #[derive(Eq)] pub struct VerifyWasmOptions { wasm_path: String, sig_path: Option<String>, trust_keys: Vec<String>, plugin_name: Option<String> }
  }

  impl ScaffoldActionOptions {
    pub fn to_create_args(&self) -> crate::cli::scaffold::CreateArgs {
      crate::cli::scaffold::CreateArgs {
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
    Compile { input_path: String, out_path: Option<String> },
    Inspect { path: String, json: bool },
    Validate { path: String, json: bool },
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
    Wit { version: String, out_path: Option<String> },
    Schema { service: Option<String>, schema_path: Option<String>, out_path: Option<String> },
    Manifest(ManifestAction),
    Completions(Shell),
  }

  fn merge_overrides(mut base: Vec<(String, String)>, p: &Parsed, cmd: &str) -> Result<Vec<(String, String)>, CliError> {
    base.extend(p.config_overrides(cmd)?);
    Ok(base)
  }

  fn apply_worker(cmd: &str, p: &Parsed, mut c: WorkerConfig) -> Result<WorkerConfig, CliError> {
    if let Some(path) = p.pos.first().filter(|s| !s.is_empty()) {
      c.path = path.clone();
    }
    c.daemon.enabled |= p.fl("daemon");
    c.watch |= p.fl("watch");
    c.allow_unsigned_wasm |= p.fl("allow-unsigned-wasm");
    c.allow_loopback_http |= p.fl("allow-loopback-http");
    if let Some(lvl) = p.opt("log-level") {
      let l = lvl.to_ascii_lowercase();
      if !matches!(l.as_str(), "trace" | "debug" | "info" | "warn" | "error" | "silent") {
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
    c.log_file = p.sopt("log-file").or(c.log_file);
    if let Some(r) = p.opt("log-rotate") {
      c.log_rotate = Some(validate_log_rotate_spec(r).map_err(|e| syn(cmd, e))?);
    }
    if let Some(mf) = p.opt("log-max-files") {
      c.log_max_files = Some(posint(cmd, "log-max-files", mf)?);
    }
    if c.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (c.log_rotate.is_some() || c.log_max_files.is_some()) {
      return Err(syn(cmd, "`--log-rotate` and `--log-max-files` require `--log-file`"));
    }
    if let Some(lo) = p.opt("ledger-out") {
      let trimmed = lo.trim();
      if trimmed.is_empty() {
        return Err(syn(cmd, "`--ledger-out` requires a non-empty file path"));
      }
      c.ledger_out = Some(trimmed.to_owned());
    }
    if let Some(pr) = p.opt("wasm-profile") {
      c.wasm_profile = Some(match pr.to_ascii_lowercase().as_str() {
        "minimal" | "strict" => WasmResourceProfile::Minimal,
        "standard" | "balanced" => WasmResourceProfile::Standard,
        "polyglot" | "permissive" => WasmResourceProfile::Polyglot,
        _ => return Err(syn(cmd, format!("invalid wasm profile `{pr}`"))),
      });
    }
    c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
    c.wasm_manifests.extend(p.list("wasm-manifest"));
    c.wasm_inject.extend(p.list("wasm-inject"));
    c.env_allow.extend(p.list("env-allow"));
    c.trust_keys.extend(p.list("trust-key"));
    c.config_overrides = merge_overrides(c.config_overrides, p, cmd)?;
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
      return if p.pos.is_empty() { Ok(CliAction::None) } else { parse_args(&p.pos, base) };
    }
    let tok = args[0].as_str();
    let Some(spec) = find_command(tok) else {
      let ns: Vec<&str> = CMD_SPECS[1..].iter().map(|c| c.name).collect();
      let h = find_closest_match(tok, &ns).map_or_else(String::new, |m| format!(" (did you mean `{m}`?)"));
      return Err(syn("", format!("unknown command `{tok}`{h}")));
    };
    let p = parse_for_spec(spec, &args[1..])?;
    if p.fl("help") {
      return Ok(CliAction::Output(show_command_help(spec.name).unwrap_or_else(show_command_list)));
    }
    let (c, path, env) = (spec.name, p.pos0(&base.path), p.env(spec.name)?);
    let graph = || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e))).transpose();
    let req_key = || p.sopt("key").ok_or_else(|| syn(c, "missing required `--key <path>`"));
    match c {
      "help" => show_command_help(p.pos.first().map_or("", String::as_str)).map(CliAction::Output).ok_or_else(|| syn(c, "unknown command")),
      "init" | "new" => {
        let (force, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
        if force && ignore_existing {
          return Err(syn(c, "cannot use `--force` and `--ignore-existing` together"));
        }
        let target = p.pos.first().cloned().or_else(|| (c == "init").then(|| ".".into()));
        let o = ScaffoldActionOptions { target, template: p.sopt("template"), yes: p.fl("yes"), force, ignore_existing, git: p.fl("git"), dry_run: p.fl("dry-run") };
        Ok(if c == "init" { CliAction::Init(o) } else { CliAction::New(o) })
      }
      "run" => {
        let mut config = apply_worker(c, &p, base)?;
        config.env = env.clone();
        Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
      }
      "dev" => {
        let mut config = apply_worker(c, &p, base)?;
        (config.watch, config.env) = (true, env.clone());
        let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| v.parse().map_err(|_| syn(c, format!("invalid debounce `{v}`"))))?;
        let hmr_port_opt = p.opt("hmr-port");
        let hmr_port_explicit = hmr_port_opt.is_some();
        let hmr_port = hmr_port_opt.map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| v.parse().map_err(|_| syn(c, format!("invalid hmr-port `{v}`"))))?;
        Ok(CliAction::Dev(Box::new(DevOptions {
          config,
          build: p.build_opts(c)?,
          plugins: p.list("plugin"),
          skip_build: p.fl("skip-build"),
          debounce_ms,
          hmr_port,
          hmr_port_explicit,
          no_hmr: p.fl("no-hmr"),
          env,
        })))
      }
      "build" => {
        Ok(CliAction::Build(BuildOptions { path, build: p.build_opts(c)?, env, config_overrides: merge_overrides(base.config_overrides, &p, c)?, plugins: p.list("plugin"), json: p.fl("json") }))
      }
      "info" => Ok(CliAction::Info(InfoOptions {
        config_path: path,
        log_level: p.sopt("log-level").or(base.log_level),
        env,
        config_overrides: merge_overrides(base.config_overrides, &p, c)?,
        json: p.fl("json"),
        graph: graph()?,
      })),
      "check" => Ok(CliAction::Check(CheckOptions {
        path,
        extra_plugins: p.wasm(c, base.wasm_plugins)?,
        env,
        config_overrides: merge_overrides(base.config_overrides, &p, c)?,
        json: p.fl("json"),
        graph: graph()?,
      })),
      "config" => Ok(CliAction::Config(ConfigOptions {
        path,
        env,
        config_overrides: merge_overrides(base.config_overrides, &p, c)?,
        format: p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default(),
        key: p.sopt("key"),
        origins: p.fl("origins"),
        diff: p.sopt("diff"),
        reveal: p.fl("reveal"),
      })),
      "doctor" => {
        let mut trust_keys = base.trust_keys;
        trust_keys.extend(p.list("trust-key"));
        Ok(CliAction::Doctor(DoctorOptions {
          path,
          extra_plugins: p.wasm(c, base.wasm_plugins)?,
          trust_keys,
          allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          json: p.fl("json"),
        }))
      }
      "keygen" => Ok(CliAction::Keygen(KeygenOptions {
        out_secret: p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(),
        out_public: p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into(),
        force: p.fl("force"),
      })),
      "sign-wasm" => {
        Ok(CliAction::SignWasm(SignWasmOptions { wasm_path: p.req(c, 0, "missing required <wasm> path")?, secret_key_path: req_key()?, out_path: p.sopt("out"), plugin_name: p.sopt("plugin-name") }))
      }
      "sign-ledger" => Ok(CliAction::SignLedger(SignLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, secret_key_path: req_key()?, out_path: p.sopt("out") })),
      "verify-ledger" => Ok(CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, sig_path: p.sopt("sig"), trust_keys: p.list("trust-key") })),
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
        let (ver, _) = resolve_wit_contract(p.opt("version").unwrap_or(DEFAULT_WIT_VERSION)).map_err(|e| syn(c, e))?;
        Ok(CliAction::Wit { version: ver.into(), out_path: p.sopt("out") })
      }
      "schema" => {
        let (service, schema_path) = (p.sopt("service"), p.sopt("schema"));
        if service.is_some() && schema_path.is_some() {
          return Err(syn(c, "--service and --schema cannot be used together"));
        }
        Ok(CliAction::Schema { service, schema_path, out_path: p.sopt("out") })
      }
      "manifest" => {
        let (sub, mp, json) = (p.req(c, 0, "missing subcommand (`compile`, `inspect`, or `validate`)")?, p.req(c, 1, "missing required <path>")?, p.fl("json"));
        let a = match sub.as_str() {
          "compile" => ManifestAction::Compile { input_path: mp, out_path: p.sopt("out") },
          "inspect" => ManifestAction::Inspect { path: mp, json },
          "validate" => ManifestAction::Validate { path: mp, json },
          o => return Err(syn(c, format!("unknown manifest subcommand `{o}`"))),
        };
        Ok(CliAction::Manifest(a))
      }
      "completions" => Ok(CliAction::Completions(Shell::parse(&p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?).map_err(|e| syn(c, e))?)),
      _ => Ok(CliAction::None),
    }
  }
}

#[cfg(feature = "runtime")]
pub use runtime_actions::*;

#[cfg(feature = "runtime")]
pub mod scaffold {
  //! Offline Rust and WASM scaffolder for Cordis applications and plugins.

  use serde::{Deserialize, Serialize};
  use std::path::{Component, Path, PathBuf};

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct TemplateFile {
    pub path: &'static str,
    pub contents: &'static str,
  }

  const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
    TemplateFile { path, contents }
  }

  pub const CANONICAL_CORDIS_PLUGIN_WIT: &str = include_str!("../../cordis-package-wasm/wit/plugin.wit");
  pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin, wasm-plugin-c, wasm-plugin-cpp, wasm-plugin-go, wasm-plugin-python, wasm-plugin-js, wasm-plugin-ts";

  macro_rules! f {
    (wit) => {
      tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT)
    };
    ($p:literal => $s:literal) => {
      tf($p, include_str!(concat!("../templates/", $s)))
    };
  }

  macro_rules! define_templates {
    ($( $v:ident, $n:literal, $d:expr, [ $($files:expr),+ ] );+ $(;)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum BuiltinTemplate { $($v),+ }
        pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[$(BuiltinTemplate::$v),+];
        const META: &[(&str, &str, &[TemplateFile])] = &[$(($n, $d, &[$($files),+])),+];
        impl BuiltinTemplate {
            pub fn from_name(n: &str) -> Option<Self> { match n { $($n => Some(Self::$v),)+ _ => None } }
            pub const fn name(self) -> &'static str { META[self as usize].0 }
            pub const fn description(self) -> &'static str { META[self as usize].1 }
            pub const fn files(self) -> &'static [TemplateFile] { META[self as usize].2 }
        }
    };
}

  define_templates! {
      RustApp, "rust-app", "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)", [
        f!("rust-toolchain.toml" => "rust-app/rust-toolchain.toml"),
        f!("Cargo.toml" => "rust-app/Cargo.toml.tmpl"),
        f!("src/lib.rs" => "rust-app/src/lib.rs"),
        f!("src/main.rs" => "rust-app/src/main.rs"),
        f!("tests/health_tests.rs" => "rust-app/tests/health_tests.rs"),
        f!("cordis.yml" => "rust-app/cordis.yml"),
        f!(".gitignore" => "rust-app/gitignore.tmpl"),
        f!("README.md" => "rust-app/README.md")
      ];
      WasmPlugin, "wasm-plugin", "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)", [
        f!("rust-toolchain.toml" => "wasm-plugin/rust-toolchain.toml"),
        f!("Cargo.toml" => "wasm-plugin/Cargo.toml.tmpl"),
        f!("cordis.yml" => "wasm-plugin/cordis.yml"),
        f!("src/lib.rs" => "wasm-plugin/src/lib.rs"),
        f!("tests/plugin_tests.rs" => "wasm-plugin/tests/plugin_tests.rs"),
        f!(wit),
        f!(".gitignore" => "wasm-plugin/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin/README.md")
      ];
      WasmPluginC, "wasm-plugin-c", "Cordis C WASM Component Model plugin (cordis:plugin@1.0.0, wit-bindgen, wasi-sdk, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-c/cordis.yml"),
        f!("Makefile" => "wasm-plugin-c/Makefile"),
        f!("src/plugin.c" => "wasm-plugin-c/src/plugin.c"),
        f!(".gitignore" => "wasm-plugin-c/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-c/README.md")
      ];
      WasmPluginCpp, "wasm-plugin-cpp", "Cordis C++ WASM Component Model plugin (cordis:plugin@1.0.0, wit-bindgen, wasi-sdk clang++, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-cpp/cordis.yml"),
        f!("Makefile" => "wasm-plugin-cpp/Makefile"),
        f!("src/plugin.cpp" => "wasm-plugin-cpp/src/plugin.cpp"),
        f!(".gitignore" => "wasm-plugin-cpp/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-cpp/README.md")
      ];
      WasmPluginGo, "wasm-plugin-go", "Cordis Go WASM Component Model plugin (cordis:plugin@1.0.0, TinyGo wasip2, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-go/cordis.yml"),
        f!("go.mod" => "wasm-plugin-go/go.mod"),
        f!("main.go" => "wasm-plugin-go/main.go"),
        f!(".gitignore" => "wasm-plugin-go/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-go/README.md")
      ];
      WasmPluginPython, "wasm-plugin-python", "Cordis Python WASM Component Model plugin (cordis:plugin@1.0.0, componentize-py, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-python/cordis.yml"),
        f!("pyproject.toml" => "wasm-plugin-python/pyproject.toml"),
        f!("app.py" => "wasm-plugin-python/app.py"),
        f!(".gitignore" => "wasm-plugin-python/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-python/README.md")
      ];
      WasmPluginJs, "wasm-plugin-js", "Cordis JavaScript WASM Component Model plugin (cordis:plugin@1.0.0, jco componentize, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-js/cordis.yml"),
        f!("package.json" => "wasm-plugin-js/package.json"),
        f!("src/plugin.js" => "wasm-plugin-js/src/plugin.js"),
        f!(".gitignore" => "wasm-plugin-js/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-js/README.md")
      ];
      WasmPluginTs, "wasm-plugin-ts", "Cordis TypeScript WASM Component Model plugin (cordis:plugin@1.0.0, tsc + jco componentize, postcard)", [
        f!(wit),
        f!("cordis.yml" => "wasm-plugin-ts/cordis.yml"),
        f!("package.json" => "wasm-plugin-ts/package.json"),
        f!("tsconfig.json" => "wasm-plugin-ts/tsconfig.json"),
        f!("src/plugin.ts" => "wasm-plugin-ts/src/plugin.ts"),
        f!(".gitignore" => "wasm-plugin-ts/gitignore.tmpl"),
        f!("README.md" => "wasm-plugin-ts/README.md")
      ];
  }

  pub fn to_valid_cargo_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.trim().bytes().map(|b| b.to_ascii_lowercase()) {
      if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
        out.push(b as char);
      } else if !out.is_empty() && !out.ends_with('-') {
        out.push('-');
      }
    }
    match out.trim_matches(['-', '_']) {
      "" => "cordis-app".into(),
      t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
      t => t.into(),
    }
  }

  pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
    let err = || format!("unsafe template path \"{p}\"");
    if p.is_empty() || p.bytes().any(|b| matches!(b, 0 | b'\\')) {
      return Err(err());
    }
    let mut clean = PathBuf::new();
    for c in Path::new(p).components() {
      match c {
        Component::Normal(s) if !s.eq_ignore_ascii_case(".git") => clean.push(s),
        Component::CurDir => {}
        _ => return Err(err()),
      }
    }
    (!clean.as_os_str().is_empty()).then_some(clean).ok_or_else(err)
  }

  pub fn format_unknown_template_error(tpl: &str) -> String {
    let q = tpl.to_ascii_lowercase();
    let best = BUILTIN_TEMPLATES
      .iter()
      .filter_map(|&t| {
        let name = t.name();
        let d = crate::cli::edit_distance(&q, name);
        let max_d = ((q.len().max(name.len()) * 2) / 5).clamp(1, 3);
        (q.len() >= 2 && d <= max_d).then_some((d, name))
      })
      .min_by_key(|&(d, _)| d)
      .map(|(_, n)| n);
    let h = best.map(|n| format!(" Did you mean \"{n}\"? "));
    let sep = h.as_deref().unwrap_or(" ");
    format!("unknown template \"{tpl}\".{sep}Supported templates: {SUPPORTED_TEMPLATE_NAMES}")
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct CreateArgs {
    pub dry_run: bool,
    pub forced: bool,
    pub ignore_existing: bool,
    pub git: bool,
    pub template: Option<String>,
    pub yes: bool,
    pub project: Option<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ScaffoldOptions {
    pub name: String,
    pub version: String,
    pub template: String,
  }

  impl Default for ScaffoldOptions {
    fn default() -> Self {
      Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into() }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use std::io::{self, BufRead, Write};
    use std::{error::Error, fs, path::Path, process::Command};

    use super::*;

    type Res<T = ()> = Result<T, Box<dyn Error>>;
    type StrRes = Result<(), String>;
    const NO_GIT: &str = "requested `--git`, but `git` was not found on PATH; omit `--git`";

    #[doc(hidden)]
    pub enum TargetState {
      NotFound,
      EmptyDir,
      NonEmptyDir,
      File,
    }

    pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
      status(run_inner(o, a, cwd, &mut io::stdin().lock()))
    }

    #[doc(hidden)]
    pub fn run_scaffold_with_args_reader<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> i32 {
      status(run_inner(o, a, cwd, r))
    }

    fn status(res: Res) -> i32 {
      let Err(e) = res else {
        return 0;
      };
      eprintln!("error {e}");
      1
    }

    fn prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> Res<String> {
      print!("{msg}");
      let _ = io::stdout().flush();
      let mut s = String::new();
      (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
    }

    fn run_inner<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> Res {
      use BuiltinTemplate::*;
      use TargetState::*;
      if a.forced && a.ignore_existing {
        return Err("cannot use --force and --ignore-existing together".into());
      }
      println!("\n  create {}  v{}\n", o.name, o.version);
      let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
      let name = match &a.project {
        Some(p) => p.clone(),
        None if a.yes => def,
        None => {
          let l = prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?;
          Some(l.trim()).filter(|s| !s.is_empty()).map_or(def, str::to_owned)
        }
      };
      if name.is_empty() || name.bytes().any(|b| b == 0) {
        return Err("invalid project name".into());
      }
      let root = if name == "." { cwd.into() } else { cwd.join(&name) };
      let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
      let tpl = pick_tpl(&a, &o, r)?;
      let st = match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => NotFound,
        Err(e) => return Err(e.into()),
        Ok(m) if m.is_symlink() => return Err("refusing symlink target".into()),
        Ok(m) if m.is_dir() => {
          let mut it = fs::read_dir(&root)?;
          let ne = it.any(|e| e.map_or(true, |e| !e.file_name().eq_ignore_ascii_case(".git")));
          if ne { NonEmptyDir } else { EmptyDir }
        }
        Ok(_) => File,
      };
      let ign = match st {
        File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
        File if a.yes && !a.forced && !a.dry_run => {
          return Err("not a directory; pass --force".into());
        }
        NonEmptyDir if a.forced => {
          ensure_safe_overwrite_target(&root, cwd, proj)?;
          false
        }
        NonEmptyDir if a.ignore_existing => true,
        NonEmptyDir if a.yes => {
          return Err("is not empty; --force or --ignore-existing".into());
        }
        NotFound | EmptyDir => false,
        _ if a.forced || a.dry_run => false,
        File => {
          let q = "Remove existing files and continue? (Y/n) ";
          let s = prompt(q, "pass --force", r)?;
          match s.trim().to_ascii_lowercase().as_str() {
            "" | "y" | "yes" => false,
            _ => return Ok(()),
          }
        }
        NonEmptyDir => {
          println!("  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue");
          loop {
            let q = "Select an action [1-3] (1): ";
            let s = prompt(q, "pass --force or --ignore-existing", r)?;
            match s.trim().to_ascii_lowercase().as_str() {
              "" | "1" | "cancel" | "c" | "n" | "no" => return Ok(()),
              "2" | "remove" | "overwrite" | "y" | "yes" => {
                ensure_safe_overwrite_target(&root, cwd, proj)?;
                break false;
              }
              "3" | "ignore" | "ignore-existing" | "i" => break true,
              _ => eprintln!("Invalid selection."),
            }
          }
        }
      };
      let git_ok = !a.git || Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success());
      if a.dry_run {
        let act = match st {
          NonEmptyDir if a.forced => "overwrite non-empty directory",
          NonEmptyDir if a.ignore_existing => "scaffold ignoring existing files",
          _ => "scaffold",
        };
        let tn = tpl.name();
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {tn} (built-in offline)\n  Planned files:");
        let pre = if name == "." { "" } else { proj };
        let sep = if name == "." { "" } else { "/" };
        for f in tpl.files() {
          validate_template_rel_path(f.path)?;
          println!("    - {pre}{sep}{}", f.path);
        }
        if a.git {
          let g = if git_ok { "git init" } else { "unavailable\n" };
          println!("  Planned git: {g}");
        }
        return if git_ok { Ok(()) } else { Err(NO_GIT.into()) };
      }
      if !git_ok {
        return Err(NO_GIT.into());
      }
      prepare_dir(&root, cwd, proj, &st, ign)?;
      println!("  Scaffolding {} project in {proj} ...", tpl.name());
      write_template_files(&root, proj, tpl, ign)?;
      println!("  Done.\n");
      if a.git {
        println!("  Initializing git repository ...");
        let mut cmd = Command::new("git");
        let out = cmd.arg("init").current_dir(&root).output()?;
        if !out.status.success() {
          return Err(String::from_utf8_lossy(&out.stderr).trim().into());
        }
        println!("  Done.\n");
      }
      let rel = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty());
      let cd = rel.map_or(String::new(), |p| format!("  cd {}\n", p.display()));
      let cargo = to_valid_cargo_name(proj);
      let id = cargo.replace('-', "_");
      let flag = (cargo != id).then(|| format!(" --plugin-name {cargo}"));
      let flag = flag.as_deref().unwrap_or("");
      let (sk, pk) = (crate::runtime::config::DEFAULT_SECRET_KEY_PATH, crate::runtime::config::DEFAULT_PUBLIC_KEY_PATH);
      match tpl {
        RustApp => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
        WasmPlugin => print!(
          concat!(
            "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n", "  cordis keygen\n  cordis build --release --sign-key {sk}\n  cordis run --trust-key {pk}\n",
            "  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n\n"
          ),
          cd = cd,
          sk = sk,
          pk = pk,
          id = id
        ),
        _ => print!(
          concat!(
            "  Next steps:\n\n{cd}  cordis dev\n  cordis keygen\n  cordis build --release --sign-key {sk}\n", "  cordis run --trust-key {pk}\n  cordis sign-wasm ./build/{id}.wasm --key {sk}{flag}\n",
            "  cordis verify-wasm ./build/{id}.wasm --trust-key {pk}{flag}\n\n"
          ),
          cd = cd,
          sk = sk,
          pk = pk,
          id = id,
          flag = flag
        ),
      }
      Ok(())
    }

    #[doc(hidden)]
    pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> StrRes {
      match crate::cli::internal::canonicalize_confined(root, cwd, true) {
        Ok(_) => Err(format!("refusing ancestor directory \"{proj}\"")),
        Err(crate::cli::internal::ConfineError::Escapes) => Ok(()),
        Err(crate::cli::internal::ConfineError::BaseIo(e) | crate::cli::internal::ConfineError::TargetIo(e)) => Err(e.to_string()),
      }
    }

    #[doc(hidden)]
    pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> StrRes {
      use TargetState::*;
      (|| -> Res {
        match st {
          NotFound => fs::create_dir_all(r)?,
          File => {
            fs::remove_file(r)?;
            fs::create_dir_all(r)?;
          }
          NonEmptyDir if !ign => {
            ensure_safe_overwrite_target(r, cwd, p)?;
            for e in fs::read_dir(r)? {
              let e = e?;
              if !e.file_name().eq_ignore_ascii_case(".git") {
                let p = e.path();
                let is_d = e.file_type()?.is_dir();
                if is_d { fs::remove_dir_all(&p) } else { fs::remove_file(&p) }?;
              }
            }
          }
          _ => {}
        }
        Ok(())
      })()
      .map_err(|e| e.to_string())
    }

    #[doc(hidden)]
    pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> StrRes {
      let mut log = Vec::new();
      let res = (|| -> Res {
        let cargo = to_valid_cargo_name(proj);
        let id = cargo.replace('-', "_");
        for f in tpl.files() {
          let rel = validate_template_rel_path(f.path)?;
          let mut cur = root.to_path_buf();
          for c in rel.parent().into_iter().flat_map(Path::components) {
            cur.push(c);
            match fs::symlink_metadata(&cur) {
              Ok(m) if m.is_symlink() => {
                return Err("refusing symlinked directory".into());
              }
              Ok(m) if !m.is_dir() => return Err("expected directory".into()),
              Ok(_) => {}
              Err(_) => {
                fs::create_dir(&cur)?;
                log.push((cur.clone(), true));
              }
            }
          }
          let t = root.join(&rel);
          match fs::symlink_metadata(&t) {
            Ok(m) if m.is_symlink() => return Err("refusing symlink".into()),
            Ok(m) if ign && m.is_file() => continue,
            Ok(_) if ign => return Err("expected file".into()),
            _ => {}
          }
          let b = f.contents.replace("{{project_name}}", &cargo);
          fs::write(&t, b.replace("{{crate_name}}", &id))?;
          log.push((t, false));
        }
        Ok(())
      })();
      if res.is_err() {
        for (p, dir) in log.iter().rev() {
          let _ = if *dir { fs::remove_dir(p) } else { fs::remove_file(p) };
        }
      }
      res.map_err(|e| e.to_string())
    }

    fn pick_tpl<R: BufRead>(a: &CreateArgs, o: &ScaffoldOptions, r: &mut R) -> Res<BuiltinTemplate> {
      let t = a.template.as_deref().unwrap_or("").trim();
      if !t.is_empty() {
        return BuiltinTemplate::from_name(t).ok_or_else(|| format_unknown_template_error(t).into());
      }
      if a.yes {
        return Ok(BuiltinTemplate::from_name(&o.template).unwrap_or(BuiltinTemplate::RustApp));
      }
      println!("Select a template:");
      for (i, &t) in BUILTIN_TEMPLATES.iter().enumerate() {
        println!("  {}) {:<18} - {}", i + 1, t.name(), t.description());
      }
      let eof = format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes");
      let msg = format!("Template [1-{} or name] (rust-app): ", BUILTIN_TEMPLATES.len());
      loop {
        let raw = prompt(&msg, &eof, r)?;
        let t = raw.trim();
        if t.is_empty() {
          return Ok(BuiltinTemplate::RustApp);
        }
        let idx = t.parse::<usize>().unwrap_or(0).wrapping_sub(1);
        if let Some(tpl) = BUILTIN_TEMPLATES.get(idx).copied().or_else(|| BuiltinTemplate::from_name(t)) {
          return Ok(tpl);
        }
        eprintln!("Invalid template selection.");
      }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub use native::{TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_args, run_scaffold_with_args_reader, write_template_files};
}

pub(crate) mod internal {
  use std::collections::HashMap;
  #[cfg(not(target_arch = "wasm32"))]
  use std::path::{Component, Path, PathBuf};

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|d| !d.as_os_str().is_empty())
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn parent_dir_or_dot(path: &Path) -> &Path {
    non_empty_parent(path).unwrap_or_else(|| Path::new("."))
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
    let p = path.as_ref();
    if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[derive(Debug)]
  pub enum ConfineError {
    BaseIo(std::io::Error),
    TargetIo(std::io::Error),
    Escapes,
  }

  /// Returns `true` if `path` is absolute or contains parent/root/prefix traversal components.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn has_traversal_or_abs(path: &Path) -> bool {
    path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
  }

  /// Canonicalizes `target` and verifies it stays confined within an already-canonicalized `canon_base`.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
    let canon_target = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
    if !canon_target.starts_with(canon_base) || (!allow_equal && canon_target == canon_base) {
      return Err(ConfineError::Escapes);
    }
    Ok(canon_target)
  }

  /// Canonicalizes both `base` and `target` and verifies `target` stays confined within `base`.
  #[cfg(not(target_arch = "wasm32"))]
  pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
    let canon_base = std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?;
    canonicalize_under_canon_root(&canon_base, target, allow_equal)
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn ensure_parent(p: &Path) -> Result<(), String> {
    if let Some(d) = non_empty_parent(p) {
      std::fs::create_dir_all(d).map_err(|e| format!("create dir: {e}"))?;
    }
    Ok(())
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  fn random_temp_sibling(p: &Path) -> Result<PathBuf, String> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&r);
    let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
    Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
  }

  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> Result<(), String> {
    use std::io::Write;

    let parent = parent_dir_or_dot(p);
    let canon_parent = std::fs::canonicalize(parent).map_err(|e| format!("create {lbl}: {e}"))?;
    let name = p.file_name().ok_or_else(|| format!("create {lbl}: path {} has no file name", p.display()))?;
    let mut f = cordis_fs::open_file_nofollow_in(&canon_parent, Path::new(name), cordis_fs::SafeOpenOptions::write_create_new().with_mode(mode)).map_err(|e| format!("create {lbl}: {e}"))?;
    if let Err(e) = f.write_all(b).and_then(|()| f.flush()).and_then(|()| f.sync_all()) {
      drop(f);
      let _ = std::fs::remove_file(p);
      return Err(format!("write {lbl}: {e}"));
    }
    Ok(())
  }

  /// Writes a file atomically via a unique sibling temporary file with strict permissions,
  /// rejecting symlink or directory destinations both with and without `force`.
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> Result<(), String> {
    use std::io::ErrorKind;

    ensure_parent(p)?;
    match std::fs::symlink_metadata(p) {
      Ok(m) if m.file_type().is_symlink() => return Err(format!("refusing to overwrite symlink {lbl} {}", p.display())),
      Ok(m) if m.is_dir() => return Err(format!("refusing to overwrite directory {lbl} {}", p.display())),
      Ok(_) if !force => return Err(format!("refusing to overwrite existing {lbl} {} without --force", p.display())),
      Ok(_) => {}
      Err(e) if e.kind() == ErrorKind::NotFound => {}
      Err(e) => return Err(format!("inspect {lbl}: {e}")),
    }
    let tmp = random_temp_sibling(p)?;
    create_and_write_file(&tmp, b, mode, "temp key")?;
    std::fs::rename(&tmp, p).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("replace {lbl}: {e}")
    })
  }

  /// Writes a file atomically via a unique sibling temporary file and rename,
  /// refusing symlink or directory destinations.
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> Result<(), String> {
    write_file_atomic_with_mode(p, b, 0o644, lbl, true)
  }

  /// Shared depth-bounded variable expansion hooks for `.env` and config interpolation.
  pub trait ExpandHooks {
    fn max_depth(&self) -> usize;
    fn max_bytes(&self) -> Option<usize> {
      None
    }
    fn escape_backslash_dollar(&self) -> bool {
      false
    }
    fn escape_double_dollar_brace(&self) -> bool {
      false
    }
    fn expand_unbraced(&self) -> bool {
      false
    }
    fn on_depth_exceeded(&mut self);
    fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool>;
    fn resolve_unbraced(&mut self, _name: &str, _out: &mut String, _depth: usize) -> bool {
      false
    }
  }

  pub fn push_str_capped(out: &mut String, s: &str, max_bytes: Option<usize>) -> bool {
    let Some(cap) = max_bytes else {
      out.push_str(s);
      return false;
    };
    let rem = cap.saturating_sub(out.len());
    if s.len() <= rem {
      out.push_str(s);
      out.len() >= cap
    } else {
      out.push_str(&s[..s.floor_char_boundary(rem)]);
      true
    }
  }

  fn match_braces(bytes: &[u8], respect_backslash: bool) -> HashMap<usize, usize> {
    let (mut braces, mut stack, mut i) = (HashMap::new(), Vec::new(), 0);
    while i < bytes.len() {
      if respect_backslash && bytes[i] == b'\\' && i + 1 < bytes.len() {
        i += 2;
        continue;
      }
      if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
        stack.push(i);
        i += 2;
        continue;
      }
      if bytes[i] == b'}'
        && let Some(open) = stack.pop()
      {
        braces.insert(open, i);
      }
      i += 1;
    }
    braces
  }

  pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
    if depth >= hooks.max_depth() {
      hooks.on_depth_exceeded();
      return false;
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let cap = hooks.max_bytes();
    let esc_bs = hooks.escape_backslash_dollar();
    let esc_dd = hooks.escape_double_dollar_brace();
    let unbraced = hooks.expand_unbraced();
    let braces = if bytes.contains(&b'{') && bytes.contains(&b'}') { Some(match_braces(bytes, esc_bs)) } else { None };
    let (mut i, mut lit_start) = (0, 0);

    while i < len {
      if esc_bs && bytes[i] == b'\\' && i + 1 < len && bytes[i + 1] == b'$' {
        if (lit_start < i && push_str_capped(out, &input[lit_start..i], cap)) || push_str_capped(out, "$", cap) {
          return true;
        }
        i += 2;
        lit_start = i;
        continue;
      }
      if bytes[i] != b'$' {
        i += 1;
        continue;
      }
      if esc_dd && i + 2 < len && bytes[i + 1] == b'$' && bytes[i + 2] == b'{' {
        if (lit_start < i && push_str_capped(out, &input[lit_start..i], cap)) || push_str_capped(out, "${", cap) {
          return true;
        }
        i += 3;
        lit_start = i;
        continue;
      }
      if i + 1 < len
        && bytes[i + 1] == b'{'
        && let Some(&close) = braces.as_ref().and_then(|m| m.get(&i))
      {
        if lit_start < i && push_str_capped(out, &input[lit_start..i], cap) {
          return true;
        }
        if let Some(capped) = hooks.resolve_braced(&input[i + 2..close], out, depth) {
          if capped {
            return true;
          }
          i = close + 1;
          lit_start = i;
          continue;
        }
        if push_str_capped(out, "$", cap) {
          return true;
        }
        i += 1;
        lit_start = i;
        continue;
      }
      if unbraced && i + 1 < len && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
        if lit_start < i && push_str_capped(out, &input[lit_start..i], cap) {
          return true;
        }
        let start = i + 1;
        let mut end = start + 1;
        while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
          end += 1;
        }
        if hooks.resolve_unbraced(&input[start..end], out, depth) {
          return true;
        }
        i = end;
        lit_start = i;
        continue;
      }
      i += 1;
    }

    lit_start < len && push_str_capped(out, &input[lit_start..len], cap)
  }
}

pub mod env {
  //! Environment file loader for Cordis (`.env` cascade, variable expansion),
  //! CLI `.env` cascade integration, and bounded file I/O.

  use std::collections::{BTreeMap, HashMap};
  use std::fmt;

  use serde::{Deserialize, Serialize};

  #[cfg(not(target_arch = "wasm32"))]
  use crate::cli::internal::{ConfineError, canonicalize_confined, has_traversal_or_abs};
  pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

  /// Default maximum `.env` file size read by [`FsFileReader`] (1 MiB).
  pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum EnvValueSource {
    File { file: String, line: usize },
    ProcessEnv,
  }

  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvConfig {
    #[serde(default)]
    pub populate: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub env_dir: Option<String>,
    #[serde(default)]
    pub env_file_path: Vec<String>,
    #[serde(default)]
    pub env_prefix: Vec<String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum EnvError {
    NotFound(String),
    PermissionDenied(String),
    Io(String),
    Config(String),
  }

  impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::NotFound(p) => write!(f, "file not found: {p}"),
        Self::PermissionDenied(m) => write!(f, "permission denied: {m}"),
        Self::Io(m) => write!(f, "io error: {m}"),
        Self::Config(m) => write!(f, "invalid configuration: {m}"),
      }
    }
  }

  impl std::error::Error for EnvError {}

  /// Minimal file-reading abstraction so `.env` loading stays pure and WASM-compatible.
  pub trait FileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
  }

  /// Path-confined native filesystem [`FileReader`] rooted at `base_dir`.
  #[cfg(not(target_arch = "wasm32"))]
  #[derive(Debug, Clone)]
  pub struct FsFileReader {
    base_dir: std::path::PathBuf,
  }

  #[cfg(not(target_arch = "wasm32"))]
  impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
      Self { base_dir: base_dir.into() }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
    use std::io::ErrorKind;

    let disp = display_path.display();
    io::read_bounded_string_display(target, display_path, max_bytes).map_err(|e| match e.kind() {
      ErrorKind::NotFound => EnvError::NotFound(disp.to_string()),
      ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{disp}: {e}")),
      _ => {
        let msg = e.to_string();
        let prefix = format!("{disp}: ");
        EnvError::Io(if msg.starts_with(&prefix) { msg } else { format!("{prefix}{msg}") })
      }
    })
  }

  #[cfg(not(target_arch = "wasm32"))]
  impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      use std::io::ErrorKind;
      use std::path::Path;

      if path.as_bytes().contains(&0) {
        return Err(EnvError::PermissionDenied(format!("{path}: path contains NUL byte")));
      }
      let rel = Path::new(path);
      if has_traversal_or_abs(rel) {
        return Err(EnvError::PermissionDenied(format!("{path}: path escapes base directory")));
      }
      let full = self.base_dir.join(rel);
      let io = |e: std::io::Error| match e.kind() {
        ErrorKind::NotFound => EnvError::NotFound(full.display().to_string()),
        ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{}: {e}", full.display())),
        _ => EnvError::Io(format!("{}: {e}", full.display())),
      };
      let canon_target = canonicalize_confined(&self.base_dir, &full, true).map_err(|e| match e {
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => io(err),
        ConfineError::Escapes => EnvError::PermissionDenied(format!("{}: path escapes base directory", full.display())),
      })?;
      read_bounded_regular_file(&canon_target, &full, DEFAULT_MAX_ENV_FILE_BYTES)
    }
  }

  /// Read-only frozen environment map with automatic secret redaction in `Debug`.
  #[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvMap {
    values: BTreeMap<String, String>,
  }

  impl EnvMap {
    pub fn new(values: BTreeMap<String, String>) -> Self {
      Self { values }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
      self.values.get(key).map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
      self.values.is_empty()
    }

    pub fn as_map(&self) -> &BTreeMap<String, String> {
      &self.values
    }
  }

  impl fmt::Debug for EnvMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      let mut map = f.debug_map();
      for (k, v) in &self.values {
        if is_sensitive_key(k) {
          map.entry(k, &"[REDACTED]");
        } else {
          map.entry(k, v);
        }
      }
      map.finish()
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct LoadedEnv {
    pub env: EnvMap,
    pub file_keys: Vec<String>,
    #[serde(default)]
    pub diagnostics: Vec<EnvParseDiagnostic>,
    #[serde(default)]
    pub sources: BTreeMap<String, EnvValueSource>,
  }

  /// Returns `true` if `key` matches known sensitive-key markers and should be redacted.
  pub fn is_sensitive_key(key: &str) -> bool {
    const MARKERS: &[&str] = &["SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "CREDENTIAL", "AUTH", "API_KEY", "ACCESS_KEY", "SIGNING_KEY", "ENCRYPTION_KEY"];
    let upper = key.to_ascii_uppercase();
    MARKERS.iter().any(|m| upper.contains(m))
  }

  fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
    let b = raw.as_bytes();
    let msg = if b.contains(&0) {
      "must not contain NUL bytes"
    } else if b.contains(&b'\\') {
      "must not contain backslashes"
    } else if raw.starts_with('/') || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':') {
      "must be a relative path"
    } else if raw.split('/').any(|s| s == "..") {
      "must not contain '..' components"
    } else {
      return Ok(());
    };
    Err(EnvError::Config(format!("{field} {msg}")))
  }

  fn dir_prefix(env_dir: Option<&str>) -> Result<String, EnvError> {
    let Some(raw) = env_dir.map(str::trim) else {
      return Ok("./".into());
    };
    if raw.is_empty() || raw == "." || raw == "./" {
      return Ok("./".into());
    }
    validate_rel_path(raw, "env_dir")?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
      return Err(EnvError::Config("env_dir must be a relative path".into()));
    }
    Ok(format!("{trimmed}/"))
  }

  /// Validates and resolves ordered `.env` candidate paths (low to high priority).
  pub fn try_resolve_env_files(config: &EnvConfig, process_env: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
    let prefix = dir_prefix(config.env_dir.as_deref())?;
    if !config.env_file_path.is_empty() {
      return config
        .env_file_path
        .iter()
        .map(|raw| {
          let p = raw.trim();
          if p.is_empty() {
            return Err(EnvError::Config("env_file_path must not contain empty file paths".into()));
          }
          validate_rel_path(p, "env_file_path")?;
          Ok(if p.starts_with("./") || prefix == "./" { p.to_string() } else { format!("{prefix}{p}") })
        })
        .collect();
    }
    let mode = config.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()).or_else(|| process_env.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development");
    let b = mode.as_bytes();
    if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
      return Err(EnvError::Config(format!("invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes")));
    }
    Ok(vec![format!("{prefix}.env"), format!("{prefix}.env.local"), format!("{prefix}.env.{mode}"), format!("{prefix}.env.{mode}.local")])
  }

  /// Loads pre-resolved `.env` `files` in priority order, merges beneath `process_env`,
  /// and applies prefix rules.
  pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
    if explicit && files.is_empty() {
      return Err(EnvError::Config("env_file_path must contain at least one non-empty file path".into()));
    }

    let mut merged: Vec<(String, String)> = Vec::new();
    let mut indices: HashMap<String, usize> = HashMap::new();
    let mut sources: HashMap<String, EnvValueSource> = HashMap::new();
    let mut diagnostics = Vec::new();

    for file in files {
      match reader.read_to_string(file) {
        Ok(content) => {
          let parsed = parse_dotenv_with_diagnostics(&content, Some(file));
          diagnostics.extend(parsed.diagnostics);
          for entry in parsed.entries {
            sources.insert(entry.key.clone(), EnvValueSource::File { file: file.clone(), line: entry.line });
            if let Some(&idx) = indices.get(&entry.key) {
              merged[idx].1 = entry.value;
            } else {
              indices.insert(entry.key.clone(), merged.len());
              merged.push((entry.key, entry.value));
            }
          }
        }
        Err(EnvError::NotFound(_)) if !explicit => continue,
        Err(err) => return Err(err),
      }
    }

    for k in process_env.keys() {
      sources.insert(k.clone(), EnvValueSource::ProcessEnv);
    }

    let mut file_keys: Vec<String> = merged.iter().map(|(k, _)| k.clone()).collect();
    let mut expanded = expand_env(&merged, process_env);

    if !config.env_prefix.is_empty() {
      let prefixes: Vec<&str> = config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect();
      let keep = |k: &str| prefixes.iter().any(|p| k.starts_with(p));
      expanded.retain(|k, _| keep(k));
      file_keys.retain(|k| keep(k));
      sources.retain(|k, _| keep(k));
    }

    Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources: sources.into_iter().collect() })
  }

  /// Loads `.env` files in priority order, merges beneath `process_env`, and applies prefix rules.
  pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
    let explicit = !config.env_file_path.is_empty();
    let files = try_resolve_env_files(config, process_env)?;
    load_env_from_files(reader, process_env, &files, explicit, config)
  }

  /// Zero-regex `.env` parser with diagnostics and DoS-bounded `dotenv-expand` variable expansion.
  pub mod parser {
    use std::borrow::Cow;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::fmt;

    use serde::{Deserialize, Serialize};

    /// Maximum byte length of a single expanded variable value (1 MiB).
    pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
    /// Maximum recursion depth for nested fallbacks and variable reference chains.
    pub const MAX_EXPANSION_DEPTH: usize = 64;
    const MAX_EXPANSION_STEPS: usize = 4_096;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum EnvParseDiagnosticKind {
      MissingSeparator,
      InvalidKey,
      UnclosedQuote,
    }

    impl fmt::Display for EnvParseDiagnosticKind {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
          Self::MissingSeparator => "missing separator",
          Self::InvalidKey => "invalid key",
          Self::UnclosedQuote => "unclosed quote",
        })
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EnvParseDiagnostic {
      pub file: Option<String>,
      pub line: usize,
      pub kind: EnvParseDiagnosticKind,
      pub message: String,
    }

    impl fmt::Display for EnvParseDiagnostic {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.file {
          Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message),
          None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message),
        }
      }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ParsedEnvEntry {
      pub key: String,
      pub value: String,
      pub line: usize,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ParsedDotenv {
      pub entries: Vec<ParsedEnvEntry>,
      pub diagnostics: Vec<EnvParseDiagnostic>,
    }

    fn normalize_newlines(src: &str) -> Cow<'_, str> {
      if !src.as_bytes().contains(&b'\r') {
        return Cow::Borrowed(src);
      }
      Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n"))
    }

    /// Parses `.env` text into ordered entries with 1-based line numbers and syntax diagnostics.
    pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
      let normalized = normalize_newlines(src);
      let file_owned = file.map(str::to_string);
      let (mut entries, mut index_by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<String, usize>::new(), Vec::new());
      let (bytes, len) = (normalized.as_bytes(), normalized.len());
      let (mut i, mut line) = (0, 1usize);
      let skip_hs = |i: &mut usize| {
        while *i < len && matches!(bytes[*i], b' ' | b'\t') {
          *i += 1;
        }
      };
      let skip_eol = |i: &mut usize| {
        while *i < len && bytes[*i] != b'\n' {
          *i += 1;
        }
      };
      let mut diag = |line: usize, kind: EnvParseDiagnosticKind, message: String| {
        diagnostics.push(EnvParseDiagnostic { file: file_owned.clone(), line, kind, message });
      };

      while i < len {
        while i < len && matches!(bytes[i], b' ' | b'\t' | b'\n') {
          line += usize::from(bytes[i] == b'\n');
          i += 1;
        }
        if i >= len {
          break;
        }
        if bytes[i] == b'#' {
          skip_eol(&mut i);
          continue;
        }

        let entry_line = line;
        if normalized[i..].starts_with("export") && i + 6 < len && matches!(bytes[i + 6], b' ' | b'\t') {
          i += 6;
          skip_hs(&mut i);
        }

        let key_start = i;
        while i < len && !matches!(bytes[i], b'=' | b':' | b'\n') {
          i += 1;
        }
        if i >= len || bytes[i] == b'\n' {
          diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
          continue;
        }

        let key = normalized[key_start..i].trim();
        i += 1;

        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
          let msg = if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") };
          diag(entry_line, EnvParseDiagnosticKind::InvalidKey, msg);
          skip_eol(&mut i);
          continue;
        }

        skip_hs(&mut i);
        let value = if i >= len || bytes[i] == b'\n' {
          String::new()
        } else if matches!(bytes[i], b'"' | b'\'' | b'`') {
          let quote = bytes[i];
          i += 1;
          let (mut val, mut closed) = (String::new(), false);
          while i < len {
            if quote == b'"' && bytes[i] == b'\\' && i + 1 < len {
              let next = normalized[i + 1..].chars().next().unwrap();
              line += usize::from(next == '\n');
              match next {
                'n' => val.push('\n'),
                'r' => val.push('\r'),
                't' => val.push('\t'),
                '"' | '\\' => val.push(next),
                other => {
                  val.push('\\');
                  val.push(other);
                }
              }
              i += 1 + next.len_utf8();
            } else if bytes[i] == quote {
              (i, closed) = (i + 1, true);
              break;
            } else {
              let ch = normalized[i..].chars().next().unwrap();
              line += usize::from(ch == '\n');
              val.push(ch);
              i += ch.len_utf8();
            }
          }
          if !closed {
            diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {} quote", quote as char));
          }
          skip_eol(&mut i);
          val
        } else {
          let val_start = i;
          while i < len && !matches!(bytes[i], b'\n' | b'#') {
            i += 1;
          }
          let val = normalized[val_start..i].trim().to_string();
          skip_eol(&mut i);
          val
        };

        if let Some(&idx) = index_by_key.get(key) {
          (entries[idx].value, entries[idx].line) = (value, entry_line);
        } else {
          index_by_key.insert(key.to_string(), entries.len());
          entries.push(ParsedEnvEntry { key: key.to_string(), value, line: entry_line });
        }
      }

      ParsedDotenv { entries, diagnostics }
    }

    /// Parses `.env` text into declaration-ordered `(key, value)` pairs.
    pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
      parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
    }

    struct ExpandCtx<'a> {
      process_env: &'a BTreeMap<String, String>,
      raw: HashMap<&'a str, &'a str>,
      memo: HashMap<&'a str, String>,
      active: HashSet<&'a str>,
      remaining_steps: usize,
    }

    struct EnvExpandDriver<'a, 'b> {
      ctx: &'b mut ExpandCtx<'a>,
      tainted: &'b mut bool,
    }

    /// Expands variable references in `parsed` against `process_env` and earlier entries.
    pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
      let raw: HashMap<&str, &str> = parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
      let mut ctx = ExpandCtx { process_env, raw, memo: HashMap::with_capacity(parsed.len()), active: HashSet::new(), remaining_steps: MAX_EXPANSION_STEPS };

      for (key, _) in parsed {
        let k = key.as_str();
        if process_env.get(k).is_some_and(|v| !v.is_empty()) || ctx.memo.contains_key(k) {
          continue;
        }
        let val = ctx.raw[k];
        ctx.remaining_steps = MAX_EXPANSION_STEPS;
        ctx.active.insert(k);
        let mut out = String::with_capacity(val.len().min(MAX_EXPANDED_VALUE_BYTES));
        let mut tainted = false;
        let mut driver = EnvExpandDriver { ctx: &mut ctx, tainted: &mut tainted };
        crate::cli::internal::expand_template(val, &mut out, 0, &mut driver);
        ctx.active.remove(k);
        ctx.memo.insert(k, out);
      }

      let mut env = process_env.clone();
      for (k, v) in ctx.memo {
        if !process_env.contains_key(k) {
          env.insert(k.to_string(), v);
        }
      }
      env
    }

    impl crate::cli::internal::ExpandHooks for EnvExpandDriver<'_, '_> {
      fn max_depth(&self) -> usize {
        MAX_EXPANSION_DEPTH
      }
      fn max_bytes(&self) -> Option<usize> {
        Some(MAX_EXPANDED_VALUE_BYTES)
      }
      fn escape_backslash_dollar(&self) -> bool {
        true
      }
      fn expand_unbraced(&self) -> bool {
        true
      }
      fn on_depth_exceeded(&mut self) {
        *self.tainted = true;
      }
      fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
        let bytes = expr.as_bytes();
        let op = bytes.iter().enumerate().find_map(|(idx, &b)| match b {
          b':' if bytes.get(idx + 1) == Some(&b'-') => Some((idx, ":-")),
          b':' if bytes.get(idx + 1) == Some(&b'+') => Some((idx, ":+")),
          b'-' => Some((idx, "-")),
          b'+' => Some((idx, "+")),
          _ => None,
        });
        let capped = if let Some((pos, op)) = op {
          let fallback = &expr[pos + op.len()..];
          let use_fallback = match lookup_var(&expr[..pos], self.ctx, self.tainted, depth) {
            Some(v) => match op {
              ":-" if !v.is_empty() => return Some(crate::cli::internal::push_str_capped(out, &v, Some(MAX_EXPANDED_VALUE_BYTES))),
              "-" => return Some(crate::cli::internal::push_str_capped(out, &v, Some(MAX_EXPANDED_VALUE_BYTES))),
              ":+" => !v.is_empty(),
              ":-" | "+" => true,
              _ => false,
            },
            None => matches!(op, ":-" | "-"),
          };
          use_fallback && crate::cli::internal::expand_template(fallback, out, depth + 1, self)
        } else if let Some(val) = lookup_var(expr, self.ctx, self.tainted, depth) {
          crate::cli::internal::push_str_capped(out, &val, Some(MAX_EXPANDED_VALUE_BYTES))
        } else {
          false
        };
        Some(capped)
      }
      fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
        lookup_var(name, self.ctx, self.tainted, depth).is_some_and(|val| crate::cli::internal::push_str_capped(out, &val, Some(MAX_EXPANDED_VALUE_BYTES)))
      }
    }

    fn lookup_var<'a>(name: &str, ctx: &mut ExpandCtx<'a>, tainted: &mut bool, depth: usize) -> Option<Cow<'a, str>> {
      if let Some(val) = ctx.memo.get(name) {
        return Some(Cow::Owned(val.clone()));
      }
      if ctx.active.contains(name) {
        *tainted = true;
        return Some(Cow::Borrowed(""));
      }
      if let Some(val) = ctx.process_env.get(name) {
        return Some(Cow::Borrowed(val.as_str()));
      }
      let (&key_ref, &raw) = ctx.raw.get_key_value(name)?;
      if depth + 1 >= MAX_EXPANSION_DEPTH || ctx.remaining_steps == 0 {
        *tainted = true;
        return Some(Cow::Borrowed(""));
      }
      ctx.remaining_steps -= 1;
      ctx.active.insert(key_ref);
      let mut out = String::with_capacity(raw.len().min(MAX_EXPANDED_VALUE_BYTES));
      let mut child_tainted = false;
      let mut driver = EnvExpandDriver { ctx, tainted: &mut child_tainted };
      crate::cli::internal::expand_template(raw, &mut out, depth + 1, &mut driver);
      ctx.active.remove(key_ref);
      if child_tainted {
        *tainted = true;
      } else {
        ctx.memo.insert(key_ref, out.clone());
      }
      Some(Cow::Owned(out))
    }
  }

  /// Shared `.env` cascade loader for CLI commands (`check`, `doctor`, `config`, `run`, `dev`, `build`).
  #[cfg(feature = "runtime")]
  pub mod loader {
    #[cfg(not(target_arch = "wasm32"))]
    use std::cell::RefCell;
    #[cfg(not(target_arch = "wasm32"))]
    use std::collections::BTreeMap;

    #[cfg(not(target_arch = "wasm32"))]
    use super::{EnvConfig, EnvError, EnvMap, EnvValueSource, FileReader, load_env_from_files, try_resolve_env_files};
    use super::{EnvParseDiagnostic, LoadedEnv};
    #[cfg(not(target_arch = "wasm32"))]
    use crate::runtime::config::EnvLoadOptions;

    #[derive(Debug, Clone, PartialEq)]
    pub struct CliEnvResult {
      pub loaded: LoadedEnv,
      pub disabled: bool,
      pub mode: String,
      pub loaded_files: Vec<String>,
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct TrackingReader<'a> {
      inner: &'a dyn FileReader,
      files: RefCell<Vec<String>>,
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl FileReader for TrackingReader<'_> {
      fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        let content = self.inner.read_to_string(path)?;
        self.files.borrow_mut().push(path.to_string());
        Ok(content)
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
      opts.mode.as_deref().map(str::trim).filter(|m| !m.is_empty()).or_else(|| penv.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development").to_string()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
      EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn resolve_cli_env_files(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
      if opts.env_files.is_empty() {
        return try_resolve_env_files(&build_env_config(opts), penv);
      }
      let mut out = Vec::with_capacity(opts.env_files.len());
      for raw in &opts.env_files {
        if raw.as_bytes().contains(&0) {
          return Err(EnvError::Config("env_file_path must not contain NUL bytes".into()));
        }
        let t = raw.trim();
        if t.is_empty() {
          return Err(EnvError::Config("env_file_path must not contain empty file paths".into()));
        }
        out.push(t.to_string());
      }
      Ok(out)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
      let mode = resolve_effective_mode(opts, penv);
      if opts.no_env {
        let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
        let loaded = LoadedEnv { env: EnvMap::new(penv.clone()), file_keys: Vec::new(), diagnostics: Vec::new(), sources };
        return Ok(CliEnvResult { loaded, disabled: true, mode, loaded_files: Vec::new() });
      }
      let explicit = !opts.env_files.is_empty();
      let files = resolve_cli_env_files(opts, penv)?;
      let cfg = build_env_config(opts);
      let tracker = TrackingReader { inner: reader, files: RefCell::new(Vec::new()) };
      let loaded = load_env_from_files(&tracker, penv, &files, explicit, &cfg)?;
      Ok(CliEnvResult { loaded, disabled: false, mode, loaded_files: tracker.files.into_inner() })
    }

    #[cfg(not(target_arch = "wasm32"))]
    struct ExplicitCliEnvReader {
      base_dir: std::path::PathBuf,
      max_bytes: usize,
    }
    #[cfg(not(target_arch = "wasm32"))]
    impl FileReader for ExplicitCliEnvReader {
      fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
        if path.as_bytes().contains(&0) {
          return Err(EnvError::Config(format!("{path}: path contains NUL byte")));
        }
        let full = crate::cli::internal::resolve_relative_path(&self.base_dir, path);
        super::read_bounded_regular_file(&full, &full, self.max_bytes)
      }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
      crate::cli::internal::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
      load_cli_env_for_config_with_process_env(config_path, opts, &std::env::vars().collect())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_cli_env_for_config_with_process_env(config_path: &str, opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<CliEnvResult, EnvError> {
      let base_dir = resolve_env_base_dir(config_path);
      if !opts.env_files.is_empty() {
        let reader = ExplicitCliEnvReader { base_dir, max_bytes: super::DEFAULT_MAX_ENV_FILE_BYTES };
        load_cli_env_with_reader(&reader, penv, opts)
      } else {
        load_cli_env_with_reader(&super::FsFileReader::new(base_dir), penv, opts)
      }
    }

    const DANGEROUS_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RUSTC", "RUSTDOC", "CARGO_BUILD_", "CARGO_TARGET_", "CARGO_ENV_", "CARGO_REGISTRIES_", "CARGO_HTTP_", "CARGO_NET_"];
    const DANGEROUS_ENV_EXACT: &[&str] = &[
      "PATH", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
      "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
    ];

    fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
      s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    }

    /// Returns `true` if `key` is an invalid or security-sensitive environment variable name.
    pub fn is_dangerous_env_key(key: &str) -> bool {
      if key.bytes().any(|b| b == b'=' || b == 0) {
        return true;
      }
      let trimmed = key.trim();
      if trimmed.is_empty() {
        return true;
      }
      DANGEROUS_ENV_PREFIXES.iter().any(|p| starts_with_ignore_ascii_case(trimmed, p)) || DANGEROUS_ENV_EXACT.iter().any(|e| trimmed.eq_ignore_ascii_case(e))
    }

    pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
      loaded
        .file_keys
        .iter()
        .filter_map(|k| {
          if is_dangerous_env_key(k) {
            eprintln!("cordis warning: ignoring dangerous .env key `{k}`");
            return None;
          }
          loaded.env.get(k).map(|v| (k.clone(), v.to_string()))
        })
        .collect()
    }

    pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
      let loc = d.file.as_deref().map_or_else(|| format!("at line {}", d.line), |f| format!("in {f}:{}", d.line));
      format!("cordis warning: .env parse issue {loc} ({}): {}", d.kind, d.message)
    }

    pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
      for d in diagnostics {
        eprintln!("{}", format_env_parse_warning(d));
      }
    }
  }

  /// Bounded regular-file I/O helpers enforcing regular-file checks before and after
  /// open (preventing FIFO hangs and directory reads) and explicit per-class byte caps.
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  pub mod io {
    use std::io::{self, ErrorKind, Read};
    use std::path::Path;

    /// Maximum size for YAML config files, overlays, and `Cargo.toml` manifests (4 MiB).
    pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
    /// Maximum size for WASM plugin manifests (1 MiB).
    pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
    /// Maximum size for ML-DSA-65 secret key files (64 KiB).
    pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
    /// Maximum size for detached signature envelopes and ledger checkpoints (256 KiB).
    pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
    /// Maximum size for persisted integrity ledgers (16 MiB).
    pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
    /// Maximum size for compiled WASM component binaries (64 MiB).
    pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;

    fn ensure_regular_file(meta: &std::fs::Metadata, display_path: &Path) -> io::Result<()> {
      if meta.is_file() { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidInput, format!("{}: not a regular file", display_path.display()))) }
    }

    fn ensure_within_limit(len: usize, max_bytes: usize, display_path: &Path) -> io::Result<()> {
      if len <= max_bytes { Ok(()) } else { Err(io::Error::new(ErrorKind::InvalidData, format!("{}: file exceeds maximum allowed size of {max_bytes} bytes", display_path.display()))) }
    }

    /// Reads at most `max_bytes` from a regular file at `target`, formatting diagnostics with `display_path`.
    pub fn read_bounded_bytes_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
      // Check metadata before open to avoid blocking on FIFOs.
      ensure_regular_file(&std::fs::metadata(target)?, display_path)?;
      let file = std::fs::File::open(target)?;
      ensure_regular_file(&file.metadata()?, display_path)?;
      let mut buf = Vec::new();
      file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf)?;
      ensure_within_limit(buf.len(), max_bytes, display_path)?;
      Ok(buf)
    }

    /// Reads at most `max_bytes` from a regular file at `path`.
    #[cfg(feature = "runtime")]
    pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
      read_bounded_bytes_display(path, path, max_bytes)
    }

    /// Reads a UTF-8 regular file of at most `max_bytes` at `target`, formatting diagnostics with `display_path`.
    pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
      let buf = read_bounded_bytes_display(target, display_path, max_bytes)?;
      String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", display_path.display())))
    }

    /// Reads a UTF-8 regular file of at most `max_bytes` at `path`.
    #[cfg(feature = "runtime")]
    pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
      read_bounded_string_display(path, path, max_bytes)
    }

    /// Atomically opens and reads at most `max_bytes` from a regular file at `path`
    /// without following symlinks in any path component.
    #[cfg(feature = "runtime")]
    #[cfg(feature = "builder")]
    pub fn read_bounded_bytes_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
      let file = cordis_fs::open_file_nofollow(path, cordis_fs::SafeOpenOptions::read_only())?;
      let mut buf = Vec::new();
      file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf)?;
      ensure_within_limit(buf.len(), max_bytes, path)?;
      Ok(buf)
    }

    /// Atomically opens and reads a UTF-8 regular file of at most `max_bytes` at `path`
    /// without following symlinks in any path component.
    #[cfg(feature = "runtime")]
    #[cfg(feature = "builder")]
    pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
      let buf = read_bounded_bytes_nofollow(path, max_bytes)?;
      String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
    }

    /// Asynchronously reads at most `max_bytes` from a regular file at `path`.
    #[cfg(feature = "runtime")]
    pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
      use tokio::io::AsyncReadExt;

      ensure_regular_file(&tokio::fs::metadata(path).await?, path)?;
      let file = tokio::fs::File::open(path).await?;
      ensure_regular_file(&file.metadata().await?, path)?;
      let mut buf = Vec::new();
      file.take(max_bytes.saturating_add(1) as u64).read_to_end(&mut buf).await?;
      ensure_within_limit(buf.len(), max_bytes, path)?;
      Ok(buf)
    }

    /// Asynchronously reads a UTF-8 regular file of at most `max_bytes` at `path`.
    #[cfg(feature = "runtime")]
    pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
      let buf = read_bounded_bytes_async(path, max_bytes).await?;
      String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, format!("{}: {e}", path.display())))
    }
  }
}
