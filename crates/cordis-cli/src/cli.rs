//! Declarative static CLI command table, parser, help renderer, suggestions,
//! global `-C`/`--cwd` extractor, and table-driven shell completion emitter.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::LazyLock;
pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct CliSyntaxError { command: String, message: String }
}
impl_err!(CliSyntaxError, |s, f| if s.command.is_empty() { f.write_str(&s.message) } else { write!(f, "{}: {}", s.command, s.message) });
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
  Syntax(CliSyntaxError),
  Runtime(String),
}
impl_err!(CliError, |s, f| match s {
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
        match raw.trim().to_ascii_lowercase().as_str() { $($s $(| $al)* => Ok(Self::$v),)* o => Err(format!("{} \"{o}\"", $em)) }
      }
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
    }
    impl fmt::Display for $n { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
  };
}
str_enum! {
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum Shell { Bash => "bash", Zsh => "zsh", Fish => "fish", PowerShell => "powershell" | "pwsh" | "ps1" }
  err: "unsupported shell"
}
str_enum! {
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum ColorChoice { #[default] Auto => "auto", Always => "always", Never => "never" }
  err: "invalid color mode"
}
impl ColorChoice {
  pub fn use_color(self, is_tty: bool, no_color_env: Option<&str>) -> bool {
    match self {
      Self::Always => true,
      Self::Never => false,
      Self::Auto => is_tty && no_color_env.is_none_or(str::is_empty),
    }
  }
  fn should_color(self, is_tty: bool) -> bool {
    self.use_color(is_tty, std::env::var("NO_COLOR").ok().as_deref())
  }
  pub fn should_color_stdout(self) -> bool {
    self.should_color(std::io::IsTerminal::is_terminal(&std::io::stdout()))
  }
  pub fn should_color_stderr(self) -> bool {
    self.should_color(std::io::IsTerminal::is_terminal(&std::io::stderr()))
  }
}
pub_structs! {
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)] pub struct CliOutputOptions { quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct GlobalOptions { cwd: Option<PathBuf>, quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Copy)] pub struct OptSpec { long: &'static str, short: Option<char>, short_aliases: &'static [char], kind: OptKind, desc: &'static str, values: &'static [&'static str], value_aliases: &'static [&'static str] }
  #[derive(Debug, Clone, Copy)] pub struct CmdSpec { name: &'static str, aliases: &'static [&'static str], subcommands: &'static [&'static str], usage: &'static str, desc: &'static str, options: &'static [OptSpec] }
}
impl GlobalOptions {
  pub const fn output_options(&self) -> CliOutputOptions {
    CliOutputOptions { quiet: self.quiet, color: self.color }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptKind {
  Bool,
  Value(&'static str),
  Multi(&'static str),
}
impl OptSpec {
  fn all_shorts(&self) -> impl Iterator<Item = char> + '_ {
    self.short.into_iter().chain(self.short_aliases.iter().copied())
  }
}

macro_rules! opt {
  (b $l:literal, $s:expr, $d:literal) => { OptSpec { long: $l, short: $s, short_aliases: &[], kind: OptKind::Bool, desc: $d, values: &[], value_aliases: &[] } };
  (b $l:literal, $s:expr, [$($sa:literal),* $(,)?], $d:literal) => { OptSpec { long: $l, short: $s, short_aliases: &[$($sa),*], kind: OptKind::Bool, desc: $d, values: &[], value_aliases: &[] } };
  (v $l:literal, $s:expr, $m:literal, $d:literal) => { OptSpec { long: $l, short: $s, short_aliases: &[], kind: OptKind::Value($m), desc: $d, values: &[], value_aliases: &[] } };
  (v $l:literal, $s:expr, $m:literal, $d:literal, [$($val:literal),* $(,)?]) => { OptSpec { long: $l, short: $s, short_aliases: &[], kind: OptKind::Value($m), desc: $d, values: &[$($val),*], value_aliases: &[] } };
  (v $l:literal, $s:expr, $m:literal, $d:literal, [$($val:literal),* $(,)?], [$($al:literal),* $(,)?]) => { OptSpec { long: $l, short: $s, short_aliases: &[], kind: OptKind::Value($m), desc: $d, values: &[$($val),*], value_aliases: &[$($al),*] } };
  (m $l:literal, $s:expr, $m:literal, $d:literal) => { OptSpec { long: $l, short: $s, short_aliases: &[], kind: OptKind::Multi($m), desc: $d, values: &[], value_aliases: &[] } };
}
macro_rules! cmd_table {
  ($($n:literal [$($a:literal),*] $(($($sc:literal),*))? $u:literal => $d:literal : $opts:expr;)*) => {
    &[$(CmdSpec { name: $n, aliases: &[$($a),*], subcommands: &[$($($sc),*)?], usage: $u, desc: $d, options: $opts }),*]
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
const LF: OptSpec = opt!(v "log-format", None, "fmt", "Log format (pretty, json)", ["pretty", "json"], ["text"]);
const WP: OptSpec = opt!(v "wasm-profile", None, "prof", "WASM profile", ["minimal", "standard", "polyglot"], ["strict", "balanced", "permissive"]);
const WS: OptSpec = opt!(m "wasm", None, "path", "Load .wasm plugin");
const WM: OptSpec = opt!(m "wasm-manifest", None, "path", "Explicit .wasm manifest");
const WI: OptSpec = opt!(m "wasm-inject", None, "svc", "Inject host service");
const EA: OptSpec = opt!(m "env-allow", None, "key", "Allow env var for WASM");
const TK: OptSpec = opt!(m "trust-key", None, "path", "Trusted ML-DSA-65 pubkey");
const UW: OptSpec = opt!(b "allow-unsigned-wasm", None, "Allow unsigned WASM");
const LH: OptSpec = opt!(b "allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = opt!(v "target", None, "target", "WASM build target");
const WD: OptSpec = opt!(v "world", None, "world", "WIT world", ["plugin"]);
const RL: OptSpec = opt!(b "release", None, "Release build");
const JB: OptSpec = opt!(v "jobs", Some('j'), "n", "Max parallel builds");
const PL: OptSpec = opt!(m "plugin", Some('p'), "id", "Build only the specified plugin ID");
const SK: OptSpec = opt!(v "sign-key", None, "path", "ML-DSA-65 signing key");
const JS: OptSpec = opt!(b "json", None, "Emit JSON");
const GR: OptSpec = opt!(v "graph", None, "fmt", "Dependency graph format", ["dot", "mermaid", "postcard"], ["graphviz", "mmd"]);
const OUT: OptSpec = opt!(v "out", Some('o'), "path", "Output file path");
const KEY: OptSpec = opt!(v "key", Some('k'), "path", "ML-DSA-65 secret key");
const LO: OptSpec = opt!(v "ledger-out", None, "path", "Write integrity ledger on shutdown");
const PT: OptSpec = opt!(v "port", None, "port", "Override server bind port");
const HS: OptSpec = opt!(v "host", None, "host", "Override server bind host");
const LS: OptSpec = opt!(v "listen", None, "addr", "Override server bind host:port");
const ROOT_O: &[OptSpec] = &[
  opt!(b "version", Some('v'), ['V'], "Show version"),
  opt!(v "cwd", Some('C'), "dir", "Change working directory"),
  opt!(b "quiet", Some('q'), "Suppress routine informational output"),
  opt!(v "color", None, "when", "Control ANSI color output", ["auto", "always", "never"]),
  H,
];
const SCAF_O: &[OptSpec] = &[
  opt!(v "template", Some('t'), "tpl", "Project template", ["rust-app", "wasm-plugin"]),
  opt!(b "yes", Some('y'), "Accept defaults"),
  opt!(b "force", Some('f'), "Overwrite non-empty dir"),
  opt!(b "ignore-existing", None, "Keep existing files in non-empty dir"),
  opt!(b "git", None, "Initialize a git repository"),
  opt!(b "dry-run", None, "Preview without writing"),
  H,
];

pub const CMD_SPECS: &[CmdSpec] = cmd_table! {
  "" [] "cordis [-C <dir>] <command> [options]" => "Cordis CLI" : ROOT_O;
  "help" ["h"] "cordis help [command]" => "Display command help" : &[H];
  "init" [] "cordis init [dir] [options]" => "Initialize a Cordis project" : SCAF_O;
  "new" ["create"] "cordis new [name] [options]" => "Create a new Cordis project" : SCAF_O;
  "run" ["start"] "cordis run [config] [options]" => "Start a Cordis application" : &[
    opt!(b "daemon", None, "Enable daemon supervision"), opt!(b "watch", Some('w'), "Watch for hot reload"), opt!(b "in-process", None, "Run in-process"),
    opt!(v "log-file", None, "path", "Log file path"), opt!(v "log-rotate", None, "spec", "Log rotation policy"), opt!(v "log-max-files", None, "n", "Max rotated log files"),
    PT, HS, LS, LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H
  ];
  "dev" [] "cordis dev [config] [options]" => "Build, watch, and run in dev mode" : &[
    opt!(v "debounce", None, "ms", "Watch debounce window"), opt!(v "hmr-port", None, "port", "Dev HMR port"),
    opt!(b "no-hmr", None, "Disable HMR server"), opt!(b "skip-build", None, "Skip initial plugin builds"),
    PT, HS, LS, PL, LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, TK, UW, LH, H
  ];
  "build" [] "cordis build [config] [options]" => "Build configured WASM plugins" : &[
    opt!(b "watch", Some('w'), "Watch plugin sources and rebuild on changes"), opt!(b "run", Some('r'), "Run the application after building"),
    PL, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, JS, H
  ];
  "info" [] "cordis info [config] [options]" => "Show runtime and config summary" : &[LL, MD, EF, NE, EP, NEP, CF, JS, GR, H];
  "check" ["validate"] "cordis check [config] [options]" => "Validate config & policies" : &[WS, MD, EF, NE, EP, NEP, CF, JS, GR, H];
  "config" [] "cordis config [config] [options]" => "Inspect resolved configuration" : &[
    opt!(v "format", None, "fmt", "Output format (yaml, json, postcard)", ["yaml", "json", "postcard"], ["yml"]),
    opt!(v "key", None, "path", "Inspect dot-separated key"), opt!(b "origins", None, "Show key origins"),
    opt!(v "diff", None, "mode", "Diff against mode"), opt!(b "reveal", None, "Reveal redacted secrets"), MD, EF, NE, EP, NEP, CF, H
  ];
  "doctor" [] "cordis doctor [config] [options]" => "Run env & integrity diagnostics" : &[TG, WS, TK, UW, MD, EF, NE, EP, NEP, CF, JS, H];
  "keygen" [] "cordis keygen [options]" => "Generate ML-DSA-65 signing keypair" : &[
    opt!(v "out-secret", Some('s'), "path", "Secret key output"), opt!(v "out-public", Some('p'), "path", "Public key output"), opt!(b "force", Some('f'), "Overwrite existing keys"), H
  ];
  "sign-wasm" [] "cordis sign-wasm <wasm> --key <sk>" => "Sign a WASM component" : &[KEY, OUT, opt!(v "plugin-name", None, "name", "Plugin name override"), H];
  "sign-ledger" [] "cordis sign-ledger <ledger> --key <sk>" => "Sign an integrity ledger" : &[KEY, OUT, H];
  "verify-ledger" [] "cordis verify-ledger <ledger> [options]" => "Verify integrity ledger & checkpoint" : &[opt!(v "sig", None, "path", "Detached checkpoint signature path"), TK, H];
  "verify-wasm" [] "cordis verify-wasm <wasm> [options]" => "Verify WASM signature" : &[
    opt!(v "sig", None, "path", "Detached signature path"), TK, opt!(v "plugin-name", None, "name", "Expected plugin name"), H
  ];
  "wit" [] ("export") "cordis wit [export] [options]" => "Export plugin WIT contract" : &[opt!(v "version", Some('v'), "ver", "WIT contract version"), OUT, H];
  "schema" [] "cordis schema [options]" => "Export config JSON Schema" : &[
    opt!(v "service", None, "name", "Built-in service or wasm-manifest", ["server", "http", "env", "template", "wasm-manifest"]),
    opt!(v "schema", None, "path", "Custom plugin SchemaType JSON file"), OUT, H
  ];
  "manifest" [] ("compile", "inspect", "validate") "cordis manifest <compile|inspect|validate> <path>" => "Manage manifests" : &[OUT, JS, H];
  "completions" ["completion"] ("bash", "zsh", "fish", "powershell") "cordis completions <shell>" => "Generate shell completions" : &[H];
};

pub fn find_command(name: &str) -> Option<&'static CmdSpec> {
  static CMD_INDEX: LazyLock<HashMap<&'static str, &'static CmdSpec>> = LazyLock::new(|| {
    let mut map = HashMap::with_capacity(CMD_SPECS.len() * 2);
    for spec in CMD_SPECS {
      map.entry(spec.name).or_insert(spec);
      for &alias in spec.aliases.iter().filter(|a| !a.is_empty()) {
        map.entry(alias).or_insert(spec);
      }
    }
    map
  });
  CMD_INDEX.get(name).copied()
}

/// Walks `start_dir.ancestors()` checking `cordis.yml` before `cordis.yaml` (regular files only), falling back to `"./cordis.yml"`.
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

struct CmdOptIndex {
  by_long: HashMap<&'static str, &'static OptSpec>,
  by_short: HashMap<char, &'static OptSpec>,
}
fn opt_index_for(spec: &'static CmdSpec) -> &'static CmdOptIndex {
  static OPT_INDICES: LazyLock<HashMap<&'static str, CmdOptIndex>> = LazyLock::new(|| {
    CMD_SPECS
      .iter()
      .map(|s| {
        let (mut by_long, mut by_short) = (HashMap::with_capacity(s.options.len()), HashMap::with_capacity(s.options.len()));
        for o in s.options {
          by_long.entry(o.long).or_insert(o);
          for ch in o.all_shorts() {
            by_short.entry(ch).or_insert(o);
          }
        }
        (s.name, CmdOptIndex { by_long, by_short })
      })
      .collect()
  });
  &OPT_INDICES[spec.name]
}

fn format_did_you_mean(input: &str, cands: &[&str], prefix: &str) -> String {
  let lower = input.to_ascii_lowercase();
  find_closest_match(&lower, cands).map_or_else(String::new, |m| format!(" Did you mean '{prefix}{m}'?"))
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn format_invalid_choice(subject: &str, input: &str, valid: &[&str], prefix: &str) -> String {
  let hint = format_did_you_mean(input, valid, prefix);
  format!("{subject} `{input}` (expected one of: {}).{hint}", valid.join(", "))
}

fn format_invalid_opt_value(lbl: &str, raw: &str, valid: &[&str]) -> String {
  let hint = format_did_you_mean(raw, valid, "");
  format!("invalid value `{raw}` for `{lbl}` (expected one of: {}).{hint}", valid.join(", "))
}

fn parse_bool_val(cmd: &str, lbl: &str, raw: &str) -> Result<bool, CliError> {
  match raw.to_ascii_lowercase().as_str() {
    "true" | "1" | "yes" => Ok(true),
    "false" | "0" | "no" => Ok(false),
    _ => Err(syn(cmd, format!("invalid boolean `{raw}` for `{lbl}` (expected one of: true, false)"))),
  }
}

fn apply_cwd(cwd: &mut Option<PathBuf>, raw: &str) -> Result<(), CliError> {
  if raw.is_empty() {
    return Err(syn("", "global option `-C`/`--cwd` requires a non-empty directory path"));
  }
  let p = PathBuf::from(raw);
  *cwd = Some(match cwd.take() {
    Some(prev) if !p.is_absolute() => prev.join(p),
    _ => p,
  });
  Ok(())
}

fn split_long_opt(tok: &str) -> Option<(&str, Option<&str>)> {
  let rest = tok.strip_prefix("--")?;
  Some(rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(v))))
}

fn take_opt_val<'a>(args: &'a [String], i: &mut usize, inline: Option<&'a str>, cmd: &str, err: impl FnOnce() -> String) -> Result<&'a str, CliError> {
  if let Some(v) = inline {
    *i += 1;
    Ok(v)
  } else {
    let v = args.get(*i + 1).ok_or_else(|| syn(cmd, err()))?;
    *i += 2;
    Ok(v.as_str())
  }
}

/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>`, `-q` / `--quiet`,
/// and `--color <auto|always|never>` flags before or after any subcommand (stopping at `--`).
pub fn extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), CliError> {
  const COLOR_VALUES: &[&str] = &["auto", "always", "never"];
  let (mut globals, mut out, mut i) = (GlobalOptions::default(), Vec::with_capacity(args.len()), 0);
  let (mut active_cmd, mut seen_cmd) = (None, false);

  while i < args.len() {
    let tok = &args[i];
    if tok == "--" {
      out.extend_from_slice(&args[i..]);
      break;
    }
    if !tok.starts_with('-') || tok == "-" {
      if !seen_cmd {
        (seen_cmd, active_cmd) = (true, find_command(tok));
      }
      out.push(tok.clone());
      i += 1;
      continue;
    }
    if let Some((name, inl)) = split_long_opt(tok) {
      match name {
        "cwd" => {
          let v = take_opt_val(args, &mut i, inl, "", || "global option `-C`/`--cwd` requires a directory argument".into())?;
          apply_cwd(&mut globals.cwd, v)?;
        }
        "quiet" => {
          globals.quiet = inl.map_or(Ok(true), |v| parse_bool_val("", "--quiet", v))?;
          i += 1;
        }
        "color" => {
          let v = take_opt_val(args, &mut i, inl, "", || "global option `--color` requires a value (expected one of: auto, always, never)".into())?;
          globals.color = ColorChoice::parse(v).map_err(|_| syn("", format_invalid_opt_value("--color", v, COLOR_VALUES)))?;
        }
        _ => {
          out.push(tok.clone());
          if inl.is_none()
            && active_cmd.and_then(|s| opt_index_for(s).by_long.get(name)).is_some_and(|o| !matches!(o.kind, OptKind::Bool))
            && let Some(next) = args.get(i + 1)
          {
            out.push(next.clone());
            i += 2;
          } else {
            i += 1;
          }
        }
      }
      continue;
    }
    let idx = opt_index_for(active_cmd.unwrap_or(&CMD_SPECS[0]));
    let body = &tok[1..];
    let (mut kept, mut consumed_cwd_next, mut consumed_subcmd_next) = (String::new(), false, false);
    for (byte_pos, ch) in body.char_indices() {
      let rem = &body[byte_pos + ch.len_utf8()..];
      if ch == 'C' {
        let raw = if rem.is_empty() {
          consumed_cwd_next = true;
          args.get(i + 1).ok_or_else(|| syn("", "global option `-C`/`--cwd` requires a directory argument"))?.as_str()
        } else {
          rem.strip_prefix('=').unwrap_or(rem)
        };
        apply_cwd(&mut globals.cwd, raw)?;
        break;
      }
      if ch == 'q' {
        globals.quiet = true;
        continue;
      }
      kept.push(ch);
      if idx.by_short.get(&ch).is_some_and(|o| !matches!(o.kind, OptKind::Bool)) {
        kept.push_str(rem);
        consumed_subcmd_next = rem.is_empty() && args.get(i + 1).is_some();
        break;
      }
    }
    if !kept.is_empty() {
      out.push(format!("-{kept}"));
      if consumed_subcmd_next && let Some(next) = args.get(i + 1) {
        out.push(next.clone());
      }
    }
    i += usize::from(consumed_cwd_next || consumed_subcmd_next) + 1;
  }
  Ok((globals, out))
}

fn edit_distance(a: &str, b: &str) -> usize {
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
  let sh = match (o.short, o.short_aliases) {
    (Some(c), []) => format!("-{c}, "),
    (Some(c), aliases) => {
      let mut s = format!("-{c}, ");
      for &a in aliases {
        let _ = write!(s, "-{a}, ");
      }
      s
    }
    (None, _) => "    ".into(),
  };
  let meta = match o.kind {
    OptKind::Bool => String::new(),
    OptKind::Value(m) | OptKind::Multi(m) => format!(" <{m}>"),
  };
  let vals = if o.values.is_empty() { String::new() } else { format!(" [possible values: {}]", o.values.join(", ")) };
  format!("  {:<28} {}{vals}\n", format!("{sh}--{}{meta}", o.long), o.desc)
}

pub fn show_command_list() -> String {
  let opts: String = ROOT_O.iter().map(fmt_opt).collect();
  let cmds: String = CMD_SPECS[1..].iter().map(|s| format!("  {:<14} {}\n", s.name, s.desc)).collect();
  format!("Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n{opts}\nCommands:\n{cmds}", CMD_SPECS[0].usage)
}

const SUBCMD_GLOBAL_O: &[OptSpec] = &[ROOT_O[1], ROOT_O[2], ROOT_O[3]];

pub fn show_command_help(name: &str) -> Option<String> {
  if name.is_empty() {
    return Some(show_command_list());
  }
  let s = find_command(name)?;
  let al = if s.aliases.is_empty() { String::new() } else { format!("\nAliases: {}\n", s.aliases.join(", ")) };
  let subs = if s.subcommands.is_empty() {
    String::new()
  } else {
    let mut out = String::from("\nSubcommands:\n");
    for &sub in s.subcommands {
      let _ = writeln!(out, "  {sub}");
    }
    out
  };
  let opts: String = s.options.iter().map(fmt_opt).collect();
  let op = if opts.is_empty() { String::new() } else { format!("\nOptions:\n{opts}") };
  let gopts: String = SUBCMD_GLOBAL_O.iter().map(fmt_opt).collect();
  Some(format!("{}\n\nUsage:\n  {}\n{al}{subs}{op}\nGlobal options:\n{gopts}", s.desc, s.usage))
}

pub fn format_error_with_color(cmd: &str, msg: &str, use_color: bool) -> String {
  let p = if cmd.is_empty() { String::new() } else { format!(" {cmd}") };
  if use_color { format!("\x1b[1;31mcordis{p} error:\x1b[0m {msg}\nRun `cordis{p} --help` for usage.") } else { format!("cordis{p} error: {msg}\nRun `cordis{p} --help` for usage.") }
}

fn cmd_names(sp: &CmdSpec) -> Vec<&'static str> {
  std::iter::once(sp.name).chain(sp.aliases.iter().copied()).collect()
}
fn opt_flags(os: &[OptSpec]) -> String {
  os.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}")).chain(std::iter::once(format!("--{}", o.long)))).collect::<Vec<_>>().join(" ")
}

struct CompletionTable {
  all_cmds: Vec<&'static str>,
  help_targets: Vec<&'static str>,
  root_flags: String,
  subcmd_global_flags: String,
}

impl CompletionTable {
  fn build() -> Self {
    Self {
      all_cmds: CMD_SPECS[1..].iter().flat_map(cmd_names).collect(),
      help_targets: CMD_SPECS[1..].iter().map(|s| s.name).collect(),
      root_flags: opt_flags(ROOT_O),
      subcmd_global_flags: opt_flags(SUBCMD_GLOBAL_O),
    }
  }
  fn subs_for(&self, sp: &CmdSpec) -> &[&'static str] {
    if sp.name == "help" { &self.help_targets } else { sp.subcommands }
  }
}

fn opt_path_hint(o: &OptSpec) -> Option<&'static str> {
  match o.kind {
    OptKind::Value("dir") | OptKind::Multi("dir") => Some("dir"),
    OptKind::Value("path") | OptKind::Multi("path") => Some("file"),
    _ => None,
  }
}

pub fn generate_completions(shell: Shell) -> String {
  let tbl = CompletionTable::build();
  let (cl, ps) = (|s: &str| s.replace('\'', ""), |s: &str| s.replace('\'', "''"));
  let zsh_opt = |o: &OptSpec| {
    let d = cl(o.desc).replace('[', "\\[").replace(']', "\\]");
    let vsuf = match o.kind {
      OptKind::Bool => String::new(),
      OptKind::Value(m) | OptKind::Multi(m) if !o.values.is_empty() => format!(":{m}:({})", o.values.join(" ")),
      OptKind::Value(m) | OptKind::Multi(m) => match opt_path_hint(o) {
        Some("dir") => format!(":{m}:_directories"),
        Some("file") => format!(":{m}:_files"),
        _ => format!(":{m}:"),
      },
    };
    let mut forms: Vec<String> = o.all_shorts().map(|c| format!("-{c}")).collect();
    if forms.is_empty() {
      format!("'--{}[{d}]{vsuf}'", o.long)
    } else {
      forms.push(format!("--{}", o.long));
      format!("'({}){{{}}}[{d}]{vsuf}'", forms.join(" "), forms.join(","))
    }
  };
  let mut b = String::new();
  match shell {
    Shell::Bash => {
      for sp in &CMD_SPECS[1..] {
        let subs = tbl.subs_for(sp);
        let words = [(!subs.is_empty()).then(|| subs.join(" ")), Some(opt_flags(sp.options)).filter(|s| !s.is_empty()), Some(tbl.subcmd_global_flags.clone())]
          .into_iter()
          .flatten()
          .collect::<Vec<_>>()
          .join(" ");
        let vc: String = sp
          .options
          .iter()
          .filter_map(|o| {
            let pat = o.short.map_or_else(|| format!("--{}", o.long), |c| format!("-{c}|--{}", o.long));
            if !o.values.is_empty() {
              Some(format!("{pat}) COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") ); return 0 ;; ", o.values.join(" ")))
            } else if opt_path_hint(o) == Some("dir") {
              Some(format!("{pat}) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;; "))
            } else if opt_path_hint(o) == Some("file") {
              Some(format!("{pat}) COMPREPLY=( $(compgen -f -- \"$cur\") ); return 0 ;; "))
            } else {
              None
            }
          })
          .collect();
        let pre = if vc.is_empty() { String::new() } else { format!("case \"$prev\" in {vc}esac; ") };
        let _ = writeln!(b, "    {}) {pre}COMPREPLY=( $(compgen -W \"{words}\" -- \"$cur\") ) ;;", cmd_names(sp).join("|"));
      }
      format!(
        "# cordis bash completion\n_cordis_completions() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\" prev=\"\" cmd=\"\" i=1\n  if [[ $COMP_CWORD -gt 0 ]]; then prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"; fi\n  case \"$prev\" in\n    --color) COMPREPLY=( $(compgen -W \"auto always never\" -- \"$cur\") ); return 0 ;;\n    -C|--cwd) COMPREPLY=( $(compgen -d -- \"$cur\") ); return 0 ;;\n  esac\n  while [[ $i -lt $COMP_CWORD ]]; do\n    case \"${{COMP_WORDS[$i]}}\" in\n      -C|--cwd|--color) i=$((i+2)); continue ;;\n      -C=*|--cwd=*|--color=*|-*) i=$((i+1)); continue ;;\n      *) cmd=\"${{COMP_WORDS[$i]}}\"; break ;;\n    esac\n  done\n  if [[ -z \"$cmd\" ]]; then\n    COMPREPLY=( $(compgen -W \"{} {}\" -- \"$cur\") ); return 0\n  fi\n  case \"$cmd\" in\n{b}  esac\n}}\ncomplete -F _cordis_completions cordis\n",
        tbl.all_cmds.join(" "),
        tbl.root_flags
      )
    }
    Shell::Zsh => {
      let ro: String = ROOT_O.iter().map(|o| format!("    {} \\\n", zsh_opt(o))).collect();
      let g_zsh: Vec<String> = SUBCMD_GLOBAL_O.iter().map(&zsh_opt).collect();
      let mut cmds = String::new();
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        for &n in &ns {
          let _ = writeln!(cmds, "    '{n}:{}'", cl(sp.desc));
        }
        let mut os: Vec<String> = sp.options.iter().map(&zsh_opt).chain(g_zsh.iter().cloned()).collect();
        let subs = tbl.subs_for(sp);
        if !subs.is_empty() {
          os.push(format!("'1:subcommand:({})'", subs.join(" ")));
        }
        let _ = writeln!(b, "      {}) _arguments {} ;;", ns.join("|"), os.join(" "));
      }
      format!(
        "#compdef cordis\n_cordis() {{\n  local -a commands\n  commands=(\n{cmds}  )\n  _arguments -C \\\n{ro}    '1:command:->cmd' '*::arg:->args'\n  case $state in\n    cmd) _describe 'command' commands ;;\n    args) case $words[1] in\n{b}    esac ;;\n  esac\n}}\ncompdef _cordis cordis\n"
      )
    }
    Shell::Fish => {
      let rc = format!("not __fish_seen_subcommand_from {}", tbl.all_cmds.join(" "));
      let emit_fish = |out: &mut String, cond: &str, o: &OptSpec| {
        let (sh, desc) = (o.short.map_or_else(String::new, |c| format!(" -s {c}")), cl(o.desc));
        let vals = if !o.values.is_empty() {
          format!(" -x -a '{}'", o.values.join(" "))
        } else {
          match opt_path_hint(o) {
            Some("dir") => " -x -a '(__fish_complete_directories)'".into(),
            Some("file") => " -r -F".into(),
            _ => String::new(),
          }
        };
        let _ = writeln!(out, "complete -c cordis -n \"{cond}\"{sh} -l {}{vals} -d '{desc}'", o.long);
        for &a in o.short_aliases {
          let _ = writeln!(out, "complete -c cordis -n \"{cond}\" -s {a}{vals} -d '{desc}'");
        }
      };
      b.push_str("# cordis fish completion\n");
      ROOT_O.iter().for_each(|o| emit_fish(&mut b, &rc, o));
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        for &n in &ns {
          let _ = writeln!(b, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '{}'", cl(sp.desc));
        }
        let sc = format!("__fish_seen_subcommand_from {}", ns.join(" "));
        let subs = tbl.subs_for(sp);
        if !subs.is_empty() {
          let scond = format!("{sc}; and not __fish_seen_subcommand_from {}", subs.join(" "));
          for &sub in subs {
            let _ = writeln!(b, "complete -c cordis -n \"{scond}\" -f -a '{sub}'");
          }
        }
        sp.options.iter().chain(SUBCMD_GLOBAL_O.iter()).for_each(|o| emit_fish(&mut b, &sc, o));
      }
      b
    }
    Shell::PowerShell => {
      let (mut cmds, mut rflags, mut cmd_opts, mut cmd_subs) = (String::new(), String::new(), String::new(), String::new());
      let ps_entry = |name: String, desc: &str, vals: Option<&str>, path_hint: Option<&str>| match (vals, path_hint) {
        (Some(v), Some(p)) => format!("@{{ Name = '{name}'; Desc = '{desc}'; Values = {v}; PathKind = '{p}' }}"),
        (Some(v), None) => format!("@{{ Name = '{name}'; Desc = '{desc}'; Values = {v} }}"),
        (None, Some(p)) => format!("@{{ Name = '{name}'; Desc = '{desc}'; PathKind = '{p}' }}"),
        (None, None) => format!("@{{ Name = '{name}'; Desc = '{desc}' }}"),
      };
      let ps_opt_entries = |opts: &[OptSpec]| -> Vec<String> {
        opts
          .iter()
          .flat_map(|o| {
            let (od, vals, ph) = (ps(o.desc), format!("@({})", o.values.iter().map(|v| format!("'{}'", ps(v))).collect::<Vec<_>>().join(", ")), opt_path_hint(o));
            std::iter::once(format!("--{}", o.long)).chain(o.all_shorts().map(|c| format!("-{c}"))).map(move |n| ps_entry(n, &od, Some(&vals), ph))
          })
          .collect()
      };
      let g_ps = ps_opt_entries(SUBCMD_GLOBAL_O);
      for sp in &CMD_SPECS[1..] {
        let (d, ns) = (ps(sp.desc), cmd_names(sp));
        let mut oe = ps_opt_entries(sp.options);
        oe.extend(g_ps.iter().cloned());
        let oa = format!("@({})", oe.join(", "));
        let subs = tbl.subs_for(sp);
        let sa = (!subs.is_empty()).then(|| format!("@({})", subs.iter().map(|s| ps_entry(ps(s), &ps(s), None, None)).collect::<Vec<_>>().join(", ")));
        for &n in &ns {
          let _ = writeln!(cmds, "    {}", ps_entry(n.into(), &d, None, None));
          let _ = writeln!(cmd_opts, "    '{n}' = {oa}");
          if let Some(ref sa) = sa {
            let _ = writeln!(cmd_subs, "    '{n}' = {sa}");
          }
        }
      }
      for o in ROOT_O {
        let (od, ph) = (ps(o.desc), opt_path_hint(o));
        for n in std::iter::once(format!("--{}", o.long)).chain(o.all_shorts().map(|c| format!("-{c}"))) {
          let _ = writeln!(rflags, "    {}", ps_entry(n, &od, None, ph));
        }
      }
      format!(
        "# cordis PowerShell completion\nRegister-ArgumentCompleter -Native -CommandName cordis -ScriptBlock {{\n  param($wordToComplete, $commandAst, $cursorPosition)\n  $commands = @(\n{cmds}  )\n  $rootFlags = @(\n{rflags}  )\n  $cmdOpts = @{{\n{cmd_opts}  }}\n  $cmdSubs = @{{\n{cmd_subs}  }}\n  $completePath = {{ param($kind) Get-ChildItem -Path \"$wordToComplete*\" -ErrorAction SilentlyContinue | Where-Object {{ $kind -ne 'dir' -or $_.PSIsContainer }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ProviderItem', $_.FullName) }} }}\n  $tokens = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})\n  $limit = if ($wordToComplete -ne '') {{ $tokens.Count - 1 }} else {{ $tokens.Count }}\n  $prevIdx = if ($wordToComplete -ne '') {{ $tokens.Count - 2 }} else {{ $tokens.Count - 1 }}\n  if ($prevIdx -ge 1) {{\n    $prevTok = $tokens[$prevIdx]\n    if ($prevTok -eq '--color') {{\n      @('auto', 'always', 'never') | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n      return\n    }}\n    if ($prevTok -eq '-C' -or $prevTok -eq '--cwd') {{ & $completePath 'dir'; return }}\n  }}\n  $cmd = $null\n  $i = 1\n  while ($i -lt $limit) {{\n    $tok = $tokens[$i]\n    if ($tok -eq '-C' -or $tok -eq '--cwd' -or $tok -eq '--color') {{ $i += 2; continue }}\n    if ($tok -like '-C=*' -or $tok -like '--cwd=*' -or $tok -like '--color=*' -or $tok.StartsWith('-')) {{ $i += 1; continue }}\n    $cmd = $tok; break\n  }}\n  if ($null -eq $cmd) {{\n    ($commands + $rootFlags) | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n    return\n  }}\n  $opts = $cmdOpts[$cmd]\n  if ($null -eq $opts) {{ return }}\n  if ($prevIdx -ge 1) {{\n    $prev = $tokens[$prevIdx]\n    $matched = $opts | Where-Object {{ $_.Name -eq $prev }} | Select-Object -First 1\n    if ($null -ne $matched -and $matched.Values.Count -gt 0) {{\n      $matched.Values | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_) }}\n      return\n    }}\n    if ($null -ne $matched -and $matched.ContainsKey('PathKind')) {{ & $completePath $matched.PathKind; return }}\n  }}\n  $cands = @()\n  if ($cmdSubs.ContainsKey($cmd)) {{ $cands += $cmdSubs[$cmd] }}\n  $cands += $opts\n  $cands | Where-Object {{ $_.Name -like \"$wordToComplete*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_.Name, $_.Name, 'ParameterValue', $_.Desc) }}\n}}\n"
      )
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod runtime_actions {
  use super::*;
  use crate::runtime::config::{
    BuildRunOptions, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASM_BUILD_TARGET, EnvLoadOptions, WorkerConfig,
    validate_log_rotate_spec, validate_wasm_plugin_path, validate_wit_world,
  };
  use crate::runtime::diagnostics::{DEFAULT_WIT_VERSION, resolve_wit_contract};
  use cordis_logger::OutputFormat;
  use cordis_package_wasm::WasmResourceProfile;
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
    fn max_pos(&self, c: &str, max: usize) -> Result<(), CliError> {
      if let Some(extra) = self.pos.get(max) {
        return Err(syn(c, format!("unexpected argument `{extra}`")));
      }
      Ok(())
    }
    fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
      let (no_prefix, raw_prefix) = (self.fl("no-env-prefix"), self.opt("env-prefix").map(str::trim));
      if no_prefix && raw_prefix.is_some_and(|s| !s.is_empty()) {
        return Err(syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"));
      }
      let env_prefix = if no_prefix { None } else { raw_prefix.map_or_else(|| Some(DEFAULT_ENV_PREFIX.to_owned()), |p| (!p.is_empty()).then(|| p.to_owned())) };
      Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
    }
    fn config_overrides(&self, c: &str) -> Result<Vec<(String, String)>, CliError> {
      self
        .vals
        .get("config")
        .into_iter()
        .flatten()
        .map(|raw| {
          let (k, v) = raw.split_once('=').ok_or_else(|| syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")))?;
          let key = k.trim();
          if key.is_empty() {
            return Err(syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")));
          }
          Ok((key.to_owned(), v.to_owned()))
        })
        .collect()
    }
    fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
      Ok(BuildRunOptions {
        target: self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET).into(),
        world: self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?,
        release: self.fl("release"),
        jobs: self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?,
        sign_key: self.sopt("sign-key"),
      })
    }
    fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
      for w in self.vals.get("wasm").into_iter().flatten() {
        validate_wasm_plugin_path(w).map_err(|e| syn(c, e.to_string()))?;
        base.push(w.clone());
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

  fn unknown_short_opt_msg(spec: &CmdSpec, ch: char) -> String {
    let shorts: Vec<String> = spec.options.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}"))).collect();
    if shorts.is_empty() { format!("unknown option `-{ch}`") } else { format!("unknown option `-{ch}` (valid short options: {})", shorts.join(", ")) }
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
      let (opt, inline, lbl) = if let Some((name, inl)) = split_long_opt(tok) {
        let Some(&o) = idx.by_long.get(name) else {
          let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
          let h = find_closest_match(name, &ns).map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
          let valid: Vec<String> = ns.iter().map(|n| format!("--{n}")).collect();
          return Err(syn(spec.name, format!("unknown option `--{name}`{h} (valid options: {})", valid.join(", "))));
        };
        (o, inl, format!("--{name}"))
      } else {
        let body = &tok[1..];
        let mut found_val: Option<(&'static OptSpec, Option<&str>, String)> = None;
        for (byte_pos, ch) in body.char_indices() {
          let &o = idx.by_short.get(&ch).ok_or_else(|| syn(spec.name, unknown_short_opt_msg(spec, ch)))?;
          if matches!(o.kind, OptKind::Bool) {
            p.flags.insert(o.long, true);
          } else {
            let rem = &body[byte_pos + ch.len_utf8()..];
            let inl = rem.strip_prefix('=').or_else(|| (!rem.is_empty()).then_some(rem));
            found_val = Some((o, inl, format!("-{ch}")));
            break;
          }
        }
        let Some(val_opt) = found_val else {
          i += 1;
          continue;
        };
        val_opt
      };
      if matches!(opt.kind, OptKind::Bool) {
        p.flags.insert(opt.long, inline.map_or(Ok(true), |raw| parse_bool_val(spec.name, &lbl, raw))?);
        i += 1;
      } else {
        let v = take_opt_val(args, &mut i, inline, spec.name, || format!("option `{lbl}` requires a value"))?;
        if !opt.values.is_empty() && !opt.values.iter().chain(opt.value_aliases.iter()).any(|&allowed| allowed.eq_ignore_ascii_case(v)) {
          return Err(syn(spec.name, format_invalid_opt_value(&lbl, v, opt.values)));
        }
        p.vals.entry(opt.long).or_default().push(v.to_owned());
      }
    }
    Ok(p)
  }

  str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum GraphFormat { Dot => "dot" | "graphviz", Mermaid => "mermaid" | "mmd", Postcard => "postcard" } err: "unsupported graph format" }
  str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum ConfigFormat { #[default] Yaml => "yaml" | "yml", Json => "json", Postcard => "postcard" } err: "unsupported config format" }

  macro_rules! define_opts {
    ($($(#[$meta:meta])* pub struct $name:ident { $($f:ident : $t:ty),* $(,)? })*) => {
      $($(#[$meta])* #[derive(Debug, Clone, PartialEq)] pub struct $name { $(pub $f: $t),* })*
    };
  }

  define_opts! {
    pub struct RunOptions { config: WorkerConfig, in_process: bool, env: EnvLoadOptions }
    pub struct DevOptions { config: WorkerConfig, build: BuildRunOptions, plugins: Vec<String>, skip_build: bool, debounce_ms: u64, hmr_port: u16, hmr_port_explicit: bool, no_hmr: bool, env: EnvLoadOptions }
    #[derive(Eq)] pub struct BuildOptions { path: String, build: BuildRunOptions, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, plugins: Vec<String>, json: bool, watch: bool, run: bool }
    #[derive(Eq)] pub struct InfoOptions { config_path: String, log_level: Option<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
    #[derive(Eq)] pub struct CheckOptions { path: String, extra_plugins: Vec<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
    #[derive(Eq)] pub struct ConfigOptions { path: String, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, format: ConfigFormat, key: Option<String>, origins: bool, diff: Option<String>, reveal: bool }
    #[derive(Eq)] pub struct DoctorOptions { path: String, target: Option<String>, extra_plugins: Vec<String>, trust_keys: Vec<String>, allow_unsigned_wasm: bool, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool }
    #[derive(Eq)] pub struct KeygenOptions { out_secret: String, out_public: String, force: bool }
    #[derive(Eq)] pub struct SignWasmOptions { wasm_path: String, secret_key_path: String, out_path: Option<String>, plugin_name: Option<String> }
    #[derive(Eq)] pub struct SignLedgerOptions { ledger_path: String, secret_key_path: String, out_path: Option<String> }
    #[derive(Eq)] pub struct VerifyLedgerOptions { ledger_path: String, sig_path: Option<String>, trust_keys: Vec<String> }
    #[derive(Eq)] pub struct VerifyWasmOptions { wasm_path: String, sig_path: Option<String>, trust_keys: Vec<String>, plugin_name: Option<String> }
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
    Init(crate::cli::scaffold::CreateArgs),
    New(crate::cli::scaffold::CreateArgs),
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

  fn parse_listen_addr(cmd: &str, raw: &str) -> Result<(String, u16), CliError> {
    let t = raw.trim();
    let (host, port_str) = if let Some(rest) = t.strip_prefix('[') {
      rest.split_once("]:").ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `[host]:port`")))?
    } else {
      let (h, p) = t.rsplit_once(':').ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `host:port`")))?;
      if h.contains(':') {
        return Err(syn(cmd, format!("invalid `--listen` address `{raw}`: wrap IPv6 addresses in brackets like `[::1]:8080`")));
      }
      (h, p)
    };
    let host = host.trim();
    if host.is_empty() {
      return Err(syn(cmd, format!("invalid `--listen` address `{raw}`: host cannot be empty")));
    }
    let port = port_str.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--listen` port `{port_str}` in `{raw}`")))?;
    Ok((host.to_owned(), port))
  }

  fn apply_bind_overrides(cmd: &str, p: &Parsed, overrides: &mut Vec<(String, String)>) -> Result<(), CliError> {
    if let Some(raw) = p.opt("listen") {
      let (host, port) = parse_listen_addr(cmd, raw)?;
      overrides.push(("server.host".to_owned(), host));
      overrides.push(("server.port".to_owned(), port.to_string()));
    }
    if let Some(raw) = p.opt("host") {
      let host = raw.trim();
      if host.is_empty() {
        return Err(syn(cmd, "`--host` cannot be empty"));
      }
      overrides.push(("server.host".to_owned(), host.to_owned()));
    }
    if let Some(raw) = p.opt("port") {
      let port = raw.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--port` `{raw}`: expected 0..=65535")))?;
      overrides.push(("server.port".to_owned(), port.to_string()));
    }
    Ok(())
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
        return Err(syn(cmd, format_invalid_choice("invalid log level", lvl, LL.values, "")));
      }
      c.log_level = Some(l);
    }
    if let Some(fmt) = p.opt("log-format") {
      c.log_format = Some(match fmt.to_ascii_lowercase().as_str() {
        "pretty" | "text" => OutputFormat::Pretty,
        "json" => OutputFormat::Json,
        _ => return Err(syn(cmd, format_invalid_choice("invalid log format", fmt, LF.values, ""))),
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
        _ => return Err(syn(cmd, format_invalid_choice("invalid wasm profile", pr, WP.values, ""))),
      });
    }
    c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
    c.wasm_manifests.extend(p.list("wasm-manifest"));
    c.wasm_inject.extend(p.list("wasm-inject"));
    c.env_allow.extend(p.list("env-allow"));
    c.trust_keys.extend(p.list("trust-key"));
    c.config_overrides = merge_overrides(c.config_overrides, p, cmd)?;
    apply_bind_overrides(cmd, p, &mut c.config_overrides)?;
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
      return Err(syn("", format_invalid_choice("unknown command", tok, &ns, "")));
    };
    let p = parse_for_spec(spec, &args[1..])?;
    if p.fl("help") {
      return Ok(CliAction::Output(show_command_help(spec.name).unwrap_or_else(show_command_list)));
    }
    let (c, path, env) = (spec.name, p.pos0(&base.path), p.env(spec.name)?);
    let graph = || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e))).transpose();
    let req_key = || p.sopt("key").ok_or_else(|| syn(c, "missing required `--key <path>`"));
    match c {
      "help" => {
        p.max_pos(c, 1)?;
        let target = p.pos.first().map_or("", String::as_str);
        show_command_help(target).map(CliAction::Output).ok_or_else(|| {
          let ns: Vec<&str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
          syn(c, format_invalid_choice("unknown command", target, &ns, ""))
        })
      }
      "init" | "new" => {
        p.max_pos(c, 1)?;
        let (force, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
        if force && ignore_existing {
          return Err(syn(c, "cannot use `--force` and `--ignore-existing` together"));
        }
        let o = crate::cli::scaffold::CreateArgs {
          project: p.pos.first().cloned().or_else(|| (c == "init").then(|| ".".into())),
          template: p.sopt("template"),
          yes: p.fl("yes"),
          forced: force,
          ignore_existing,
          git: p.fl("git"),
          dry_run: p.fl("dry-run"),
        };
        Ok(if c == "init" { CliAction::Init(o) } else { CliAction::New(o) })
      }
      "run" => {
        p.max_pos(c, 1)?;
        let mut config = apply_worker(c, &p, base)?;
        config.env = env.clone();
        Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
      }
      "dev" => {
        p.max_pos(c, 1)?;
        let mut config = apply_worker(c, &p, base)?;
        (config.watch, config.env) = (true, env.clone());
        let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| v.parse().map_err(|_| syn(c, format!("invalid debounce `{v}`"))))?;
        let hmr_port_opt = p.opt("hmr-port");
        let hmr_port = hmr_port_opt.map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| v.parse().map_err(|_| syn(c, format!("invalid hmr-port `{v}`"))))?;
        Ok(CliAction::Dev(Box::new(DevOptions {
          config,
          build: p.build_opts(c)?,
          plugins: p.list("plugin"),
          skip_build: p.fl("skip-build"),
          debounce_ms,
          hmr_port,
          hmr_port_explicit: hmr_port_opt.is_some(),
          no_hmr: p.fl("no-hmr"),
          env,
        })))
      }
      "build" => {
        p.max_pos(c, 1)?;
        Ok(CliAction::Build(BuildOptions {
          path,
          build: p.build_opts(c)?,
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          plugins: p.list("plugin"),
          json: p.fl("json"),
          watch: p.fl("watch"),
          run: p.fl("run"),
        }))
      }
      "info" => {
        p.max_pos(c, 1)?;
        Ok(CliAction::Info(InfoOptions {
          config_path: path,
          log_level: p.sopt("log-level").or(base.log_level),
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          json: p.fl("json"),
          graph: graph()?,
        }))
      }
      "check" => {
        p.max_pos(c, 1)?;
        Ok(CliAction::Check(CheckOptions {
          path,
          extra_plugins: p.wasm(c, base.wasm_plugins)?,
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          json: p.fl("json"),
          graph: graph()?,
        }))
      }
      "config" => {
        p.max_pos(c, 1)?;
        let format = p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
        Ok(CliAction::Config(ConfigOptions {
          path,
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          format,
          key: p.sopt("key"),
          origins: p.fl("origins"),
          diff: p.sopt("diff"),
          reveal: p.fl("reveal"),
        }))
      }
      "doctor" => {
        p.max_pos(c, 1)?;
        let mut trust_keys = base.trust_keys;
        trust_keys.extend(p.list("trust-key"));
        Ok(CliAction::Doctor(DoctorOptions {
          path,
          target: p.sopt("target"),
          extra_plugins: p.wasm(c, base.wasm_plugins)?,
          trust_keys,
          allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
          env,
          config_overrides: merge_overrides(base.config_overrides, &p, c)?,
          json: p.fl("json"),
        }))
      }
      "keygen" => {
        p.max_pos(c, 0)?;
        Ok(CliAction::Keygen(KeygenOptions {
          out_secret: p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(),
          out_public: p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into(),
          force: p.fl("force"),
        }))
      }
      "sign-wasm" => {
        let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
        p.max_pos(c, 1)?;
        Ok(CliAction::SignWasm(SignWasmOptions { wasm_path, secret_key_path: req_key()?, out_path: p.sopt("out"), plugin_name: p.sopt("plugin-name") }))
      }
      "sign-ledger" => {
        let ledger_path = p.req(c, 0, "missing required <ledger> path")?;
        p.max_pos(c, 1)?;
        Ok(CliAction::SignLedger(SignLedgerOptions { ledger_path, secret_key_path: req_key()?, out_path: p.sopt("out") }))
      }
      "verify-ledger" => {
        let ledger_path = p.req(c, 0, "missing required <ledger> path")?;
        p.max_pos(c, 1)?;
        Ok(CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path, sig_path: p.sopt("sig"), trust_keys: p.list("trust-key") }))
      }
      "verify-wasm" => {
        let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
        p.max_pos(c, 1)?;
        Ok(CliAction::VerifyWasm(VerifyWasmOptions { wasm_path, sig_path: p.sopt("sig"), trust_keys: p.list("trust-key"), plugin_name: p.sopt("plugin-name") }))
      }
      "wit" => {
        p.max_pos(c, 1)?;
        if let Some(sub) = p.pos.first()
          && sub != "export"
        {
          return Err(syn(c, format_invalid_choice("unknown wit subcommand", sub, spec.subcommands, "")));
        }
        let (ver, _) = resolve_wit_contract(p.opt("version").unwrap_or(DEFAULT_WIT_VERSION)).map_err(|e| syn(c, e))?;
        Ok(CliAction::Wit { version: ver.into(), out_path: p.sopt("out") })
      }
      "schema" => {
        p.max_pos(c, 0)?;
        let (service, schema_path) = (p.sopt("service"), p.sopt("schema"));
        if service.is_some() && schema_path.is_some() {
          return Err(syn(c, "--service and --schema cannot be used together"));
        }
        Ok(CliAction::Schema { service, schema_path, out_path: p.sopt("out") })
      }
      "manifest" => {
        let (sub, mp, json) = (p.req(c, 0, "missing subcommand (`compile`, `inspect`, or `validate`)")?, p.req(c, 1, "missing required <path>")?, p.fl("json"));
        p.max_pos(c, 2)?;
        Ok(CliAction::Manifest(match sub.as_str() {
          "compile" => ManifestAction::Compile { input_path: mp, out_path: p.sopt("out") },
          "inspect" => ManifestAction::Inspect { path: mp, json },
          "validate" => ManifestAction::Validate { path: mp, json },
          o => return Err(syn(c, format_invalid_choice("unknown manifest subcommand", o, spec.subcommands, ""))),
        }))
      }
      "completions" => {
        let sh = p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?;
        p.max_pos(c, 1)?;
        Ok(CliAction::Completions(Shell::parse(&sh).map_err(|_| syn(c, format_invalid_choice("unsupported shell", &sh, spec.subcommands, "")))?))
      }
      _ => Ok(CliAction::None),
    }
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use runtime_actions::*;

#[cfg(feature = "runtime")]
pub mod scaffold {
  //! Offline Rust and WASM scaffolder for Cordis applications and plugins.

  use serde::{Deserialize, Serialize};
  use std::path::{Component, Path, PathBuf};

  pub_structs! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct TemplateFile { path: &'static str, contents: &'static str }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct CreateArgs { dry_run: bool, forced: bool, ignore_existing: bool, git: bool, template: Option<String>, yes: bool, project: Option<String> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ScaffoldOptions { name: String, version: String, template: String }
  }
  const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
    TemplateFile { path, contents }
  }

  pub const CANONICAL_CORDIS_PLUGIN_WIT: &str = include_str!("../../cordis-package-wasm/wit/plugin.wit");
  pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin";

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
        pub fn from_name(n: &str) -> Option<Self> { match n.trim().to_ascii_lowercase().as_str() { $($n => Some(Self::$v),)+ _ => None } }
        pub const fn name(self) -> &'static str { META[self as usize].0 }
        pub const fn description(self) -> &'static str { META[self as usize].1 }
        pub const fn files(self) -> &'static [TemplateFile] { META[self as usize].2 }
      }
    };
  }

  define_templates! {
    RustApp, "rust-app", "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)", [
      f!("rust-toolchain.toml" => "rust-app/rust-toolchain.toml"), f!("Cargo.toml" => "rust-app/Cargo.toml.tmpl"),
      f!("src/lib.rs" => "rust-app/src/lib.rs"), f!("src/main.rs" => "rust-app/src/main.rs"),
      f!("tests/health_tests.rs" => "rust-app/tests/health_tests.rs"), f!("cordis.yml" => "rust-app/cordis.yml"),
      f!(".gitignore" => "rust-app/gitignore.tmpl"), f!("README.md" => "rust-app/README.md")
    ];
    WasmPlugin, "wasm-plugin", "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)", [
      f!("rust-toolchain.toml" => "wasm-plugin/rust-toolchain.toml"), f!("Cargo.toml" => "wasm-plugin/Cargo.toml.tmpl"),
      f!("cordis.yml" => "wasm-plugin/cordis.yml"), f!("src/lib.rs" => "wasm-plugin/src/lib.rs"),
      f!("tests/plugin_tests.rs" => "wasm-plugin/tests/plugin_tests.rs"), f!(wit),
      f!(".gitignore" => "wasm-plugin/gitignore.tmpl"), f!("README.md" => "wasm-plugin/README.md")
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
        let (name, d) = (t.name(), crate::cli::edit_distance(&q, t.name()));
        let max_d = ((q.len().max(name.len()) * 2) / 5).clamp(1, 3);
        (q.len() >= 2 && d <= max_d).then_some((d, name))
      })
      .min_by_key(|&(d, _)| d)
      .map(|(_, n)| n);
    let h = best.map(|n| format!(" Did you mean \"{n}\"? "));
    format!("unknown template \"{tpl}\".{}Supported templates: {SUPPORTED_TEMPLATE_NAMES}", h.as_deref().unwrap_or(" "))
  }

  impl Default for ScaffoldOptions {
    fn default() -> Self {
      Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into() }
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod native {
    use super::*;
    use std::io::{self, BufRead, Write};
    use std::{error::Error, fs, path::Path, process::Command};

    type Res<T = ()> = Result<T, Box<dyn Error>>;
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
      if let Err(e) = res {
        eprintln!("error {e}");
        1
      } else {
        0
      }
    }
    fn prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> Res<String> {
      print!("{msg}");
      let _ = io::stdout().flush();
      let mut s = String::new();
      (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
    }

    fn run_inner<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> Res {
      use {BuiltinTemplate::*, TargetState::*};
      if a.forced && a.ignore_existing {
        return Err("cannot use --force and --ignore-existing together".into());
      }
      println!("\n  create {}  v{}\n", o.name, o.version);
      let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
      let name = match a.project.as_deref() {
        Some(p) => p.to_owned(),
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
          if fs::read_dir(&root)?.any(|e| e.map_or(true, |e| !e.file_name().eq_ignore_ascii_case(".git"))) {
            NonEmptyDir
          } else {
            EmptyDir
          }
        }
        Ok(_) => File,
      };
      let ign = match st {
        File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
        File if a.yes && !a.forced && !a.dry_run => return Err("not a directory; pass --force".into()),
        NonEmptyDir if a.forced => {
          ensure_safe_overwrite_target(&root, cwd, proj)?;
          false
        }
        NonEmptyDir if a.ignore_existing => true,
        NonEmptyDir if a.yes => return Err("is not empty; --force or --ignore-existing".into()),
        NotFound | EmptyDir => false,
        _ if a.forced || a.dry_run => false,
        File => match prompt("Remove existing files and continue? (Y/n) ", "pass --force", r)?.trim().to_ascii_lowercase().as_str() {
          "" | "y" | "yes" => false,
          _ => return Ok(()),
        },
        NonEmptyDir => {
          println!("  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue");
          loop {
            match prompt("Select an action [1-3] (1): ", "pass --force or --ignore-existing", r)?.trim().to_ascii_lowercase().as_str() {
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
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {} (built-in offline)\n  Planned files:", tpl.name());
        let (pre, sep) = if name == "." { ("", "") } else { (proj, "/") };
        for f in tpl.files() {
          validate_template_rel_path(f.path)?;
          println!("    - {pre}{sep}{}", f.path);
        }
        if a.git {
          println!("  Planned git: {}", if git_ok { "git init" } else { "unavailable\n" });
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
        let out = Command::new("git").arg("init").current_dir(&root).output()?;
        if !out.status.success() {
          return Err(String::from_utf8_lossy(&out.stderr).trim().into());
        }
        println!("  Done.\n");
      }
      let cd = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty()).map_or(String::new(), |p| format!("  cd {}\n", p.display()));
      let id = to_valid_cargo_name(proj).replace('-', "_");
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
      }
      Ok(())
    }
    #[doc(hidden)]
    pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> Result<(), String> {
      match cordis_fs::canonicalize_confined(root, cwd, true) {
        Ok(_) => Err(format!("refusing ancestor directory \"{proj}\"")),
        Err(cordis_fs::ConfineError::Escapes) => Ok(()),
        Err(cordis_fs::ConfineError::BaseIo(e) | cordis_fs::ConfineError::TargetIo(e)) => Err(e.to_string()),
      }
    }
    #[doc(hidden)]
    pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> Result<(), String> {
      (|| -> Res {
        match st {
          TargetState::NotFound => fs::create_dir_all(r)?,
          TargetState::File => {
            fs::remove_file(r)?;
            fs::create_dir_all(r)?;
          }
          TargetState::NonEmptyDir if !ign => {
            ensure_safe_overwrite_target(r, cwd, p)?;
            for e in fs::read_dir(r)? {
              let e = e?;
              if !e.file_name().eq_ignore_ascii_case(".git") {
                if e.file_type()?.is_dir() { fs::remove_dir_all(e.path()) } else { fs::remove_file(e.path()) }?;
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
    pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> Result<(), String> {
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
              Ok(m) if m.is_symlink() => return Err("refusing symlinked directory".into()),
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
          fs::write(&t, f.contents.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id))?;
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
      let (eof, msg) = (format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes"), format!("Template [1-{} or name] (rust-app): ", BUILTIN_TEMPLATES.len()));
      loop {
        let raw = prompt(&msg, &eof, r)?;
        let t = raw.trim();
        if t.is_empty() {
          return Ok(BuiltinTemplate::RustApp);
        }
        if let Some(tpl) = BUILTIN_TEMPLATES.get(t.parse::<usize>().unwrap_or(0).wrapping_sub(1)).copied().or_else(|| BuiltinTemplate::from_name(t)) {
          return Ok(tpl);
        }
        eprintln!("Invalid template selection.");
      }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub use native::{TargetState, ensure_safe_overwrite_target, prepare_dir, run_scaffold_with_args, run_scaffold_with_args_reader, write_template_files};
}

pub mod env {
  //! Path-confined `.env` file loader, zero-regex `.env` parser, depth-bounded variable expansion,
  //! CLI `.env` cascade integration, and bounded file I/O.

  use serde::{Deserialize, Serialize};
  use std::collections::{BTreeMap, HashMap};
  use std::fmt;

  #[cfg(not(target_arch = "wasm32"))]
  use cordis_fs::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
  pub use parser::{EnvParseDiagnostic, EnvParseDiagnosticKind, ParsedDotenv, ParsedEnvEntry, expand_env, parse_dotenv, parse_dotenv_with_diagnostics};

  pub const DEFAULT_MAX_ENV_FILE_BYTES: usize = 1024 * 1024;
  pub const DEFAULT_ENV_PREFIX: &str = "CORDIS";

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
    let cut = if s.len() <= rem { s.len() } else { s.floor_char_boundary(rem) };
    out.push_str(&s[..cut]);
    out.len() >= cap || cut < s.len()
  }

  fn build_brace_map(b: &[u8], start: usize, esc_bs: bool) -> HashMap<usize, usize> {
    let (mut st, mut map, mut j) = (Vec::new(), HashMap::new(), start);
    while j < b.len() {
      match b[j] {
        b'\\' if esc_bs && j + 1 < b.len() => j += 2,
        b'$' if b.get(j + 1) == Some(&b'{') => (st.push(j), j += 2).0,
        b'}' => (st.pop().into_iter().for_each(|o| _ = map.insert(o, j)), j += 1).0,
        _ => j += 1,
      }
    }
    map
  }

  pub fn expand_template(input: &str, out: &mut String, depth: usize, hooks: &mut impl ExpandHooks) -> bool {
    if depth >= hooks.max_depth() {
      hooks.on_depth_exceeded();
      return false;
    }
    let (b, cap) = (input.as_bytes(), hooks.max_bytes());
    let (esc_bs, esc_dd, unbraced, has_close) = (hooks.escape_backslash_dollar(), hooks.escape_double_dollar_brace(), hooks.expand_unbraced(), b.contains(&b'}'));
    let (mut bmap, mut i, mut lit) = (None::<HashMap<usize, usize>>, 0, 0);
    let flush = |out: &mut String, a: usize, z: usize| a < z && push_str_capped(out, &input[a..z], cap);

    while i < b.len() {
      if esc_bs && b[i] == b'\\' && b.get(i + 1) == Some(&b'$') {
        if flush(out, lit, i) || push_str_capped(out, "$", cap) {
          return true;
        }
        (i, lit) = (i + 2, i + 2);
      } else if b[i] != b'$' {
        i += 1;
      } else if esc_dd && b.get(i + 1..i + 3) == Some(b"${".as_slice()) {
        if flush(out, lit, i) || push_str_capped(out, "${", cap) {
          return true;
        }
        (i, lit) = (i + 3, i + 3);
      } else if has_close && b.get(i + 1) == Some(&b'{') {
        let Some(&close) = bmap.get_or_insert_with(|| build_brace_map(b, i, esc_bs)).get(&i) else {
          i += 1;
          continue;
        };
        if flush(out, lit, i) {
          return true;
        }
        match hooks.resolve_braced(&input[i + 2..close], out, depth) {
          Some(true) => return true,
          Some(false) => (i, lit) = (close + 1, close + 1),
          None => {
            if push_str_capped(out, "$", cap) {
              return true;
            }
            (i, lit) = (i + 1, i + 1);
          }
        }
      } else if unbraced && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
        if flush(out, lit, i) {
          return true;
        }
        let end = (i + 2..b.len()).find(|&k| !b[k].is_ascii_alphanumeric() && b[k] != b'_').unwrap_or(b.len());
        if hooks.resolve_unbraced(&input[i + 1..end], out, depth) {
          return true;
        }
        (i, lit) = (end, end);
      } else {
        i += 1;
      }
    }
    flush(out, lit, b.len())
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum EnvValueSource {
    File { file: String, line: usize },
    ProcessEnv,
  }

  pub_structs! {
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
    pub struct EnvConfig { populate: bool, mode: Option<String>, env_dir: Option<String>, env_file_path: Vec<String>, env_prefix: Vec<String> }
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
    pub struct LoadedEnv { env: EnvMap, file_keys: Vec<String>, diagnostics: Vec<EnvParseDiagnostic>, sources: BTreeMap<String, EnvValueSource> }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
    pub struct EnvLoadOptions { mode: Option<String>, env_files: Vec<String>, no_env: bool, env_prefix: Option<String> }
  }
  impl Default for EnvLoadOptions {
    fn default() -> Self {
      Self { mode: None, env_files: Vec::new(), no_env: false, env_prefix: Some(DEFAULT_ENV_PREFIX.into()) }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum EnvError {
    NotFound(String),
    PermissionDenied(String),
    Io(String),
    Config(String),
  }
  impl_err!(EnvError, |s, f| {
    let (lbl, m) = match s {
      Self::NotFound(p) => ("file not found", p),
      Self::PermissionDenied(m) => ("permission denied", m),
      Self::Io(m) => ("io error", m),
      Self::Config(m) => ("invalid configuration", m),
    };
    write!(f, "{lbl}: {m}")
  });

  pub trait FileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError>;
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[derive(Debug, Clone)]
  pub struct FsFileReader {
    base_dir: std::path::PathBuf,
    anchor: Option<std::sync::Arc<CapDir>>,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl FsFileReader {
    pub fn new(base_dir: impl Into<std::path::PathBuf>) -> Self {
      let base_dir = base_dir.into();
      let anchor = open_dir_leaf_nofollow(&base_dir).ok().map(std::sync::Arc::new);
      Self { base_dir, anchor }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn map_env_io(e: std::io::Error, p: &std::path::Path) -> EnvError {
    let d = p.display();
    match e.kind() {
      std::io::ErrorKind::NotFound => EnvError::NotFound(d.to_string()),
      std::io::ErrorKind::PermissionDenied => EnvError::PermissionDenied(format!("{d}: {e}")),
      _ => EnvError::Io(if e.to_string().starts_with(&format!("{d}: ")) { e.to_string() } else { format!("{d}: {e}") }),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn read_bounded_regular_file(target: &std::path::Path, display_path: &std::path::Path, max_bytes: usize) -> Result<String, EnvError> {
    read_bounded_string_display(target, display_path, max_bytes).map_err(|e| map_env_io(e, display_path))
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl FileReader for FsFileReader {
    fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
      if path.as_bytes().contains(&0) {
        return Err(EnvError::PermissionDenied(format!("{path}: path contains NUL byte")));
      }
      let rel = std::path::Path::new(path);
      if has_traversal_or_abs(rel) {
        return Err(EnvError::PermissionDenied(format!("{path}: path escapes base directory")));
      }
      let full = self.base_dir.join(rel);
      let owned;
      let anchor = match &self.anchor {
        Some(dir) => dir.as_ref(),
        None => {
          owned = open_dir_leaf_nofollow(&self.base_dir).map_err(|e| map_env_io(e, &full))?;
          &owned
        }
      };
      read_bounded_string_in_dir(anchor, rel, &full, DEFAULT_MAX_ENV_FILE_BYTES)
        .map_err(|e| if is_symlink_io_error(&e, anchor, rel) { EnvError::PermissionDenied(format!("{}: symlink rejected", full.display())) } else { map_env_io(e, &full) })
    }
  }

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
      f.debug_map().entries(self.values.iter().map(|(k, v)| (k, if is_sensitive_key(k) { "[REDACTED]" } else { v.as_str() }))).finish()
    }
  }

  pub fn is_sensitive_key(key: &str) -> bool {
    const MARKERS: &[&[u8]] = &[b"SECRET", b"TOKEN", b"PASSWORD", b"PASSWD", b"PRIVATE", b"CREDENTIAL", b"AUTH", b"API_KEY", b"ACCESS_KEY", b"SIGNING_KEY", b"ENCRYPTION_KEY"];
    let bytes = key.as_bytes();
    MARKERS.iter().any(|m| bytes.windows(m.len()).any(|w| w.eq_ignore_ascii_case(m)))
  }

  fn effective_mode_str<'a>(mode: Option<&'a str>, process_env: &'a BTreeMap<String, String>) -> &'a str {
    mode.map(str::trim).filter(|m| !m.is_empty()).or_else(|| process_env.get("CORDIS_ENV").map(|m| m.trim()).filter(|m| !m.is_empty())).unwrap_or("development")
  }

  fn validate_rel_path(raw: &str, field: &str) -> Result<(), EnvError> {
    let b = raw.as_bytes();
    let err = if b.contains(&0) {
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
    Err(EnvError::Config(format!("{field} {err}")))
  }

  pub fn try_resolve_env_files(config: &EnvConfig, process_env: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
    let prefix = match config.env_dir.as_deref().map(str::trim).filter(|r| !matches!(*r, "" | "." | "./")) {
      None => "./".into(),
      Some(raw) => {
        validate_rel_path(raw, "env_dir")?;
        let t = raw.trim_end_matches('/');
        if t.is_empty() {
          return Err(EnvError::Config("env_dir must be a relative path".into()));
        }
        format!("{t}/")
      }
    };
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
    let mode = effective_mode_str(config.mode.as_deref(), process_env);
    let b = mode.as_bytes();
    if b.iter().any(|&c| matches!(c, 0 | b'/' | b'\\')) || b.windows(2).any(|w| w == b"..") {
      return Err(EnvError::Config(format!("invalid mode {mode:?}: must not contain '/', '\\\\', '..', or NUL bytes")));
    }
    Ok(vec![format!("{prefix}.env"), format!("{prefix}.env.local"), format!("{prefix}.env.{mode}"), format!("{prefix}.env.{mode}.local")])
  }

  pub fn load_env_from_files(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, files: &[String], explicit: bool, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
    if explicit && files.is_empty() {
      return Err(EnvError::Config("env_file_path must contain at least one non-empty file path".into()));
    }
    let (mut merged, mut indices, mut sources, mut diagnostics) = (Vec::<(String, String)>::new(), HashMap::<String, usize>::new(), BTreeMap::new(), Vec::new());
    for file in files {
      let content = match reader.read_to_string(file) {
        Ok(c) => c,
        Err(EnvError::NotFound(_)) if !explicit => continue,
        Err(err) => return Err(err),
      };
      let parsed = parse_dotenv_with_diagnostics(&content, Some(file));
      diagnostics.extend(parsed.diagnostics);
      for e in parsed.entries {
        sources.insert(e.key.clone(), EnvValueSource::File { file: file.clone(), line: e.line });
        if let Some(&idx) = indices.get(&e.key) {
          merged[idx].1 = e.value;
        } else {
          indices.insert(e.key.clone(), merged.len());
          merged.push((e.key, e.value));
        }
      }
    }
    let prefixes: Option<Vec<&str>> = (!config.env_prefix.is_empty()).then(|| config.env_prefix.iter().map(String::as_str).filter(|p| !p.is_empty()).collect());
    let keep = |k: &str| prefixes.as_ref().is_none_or(|ps| ps.iter().any(|p| k.starts_with(p)));
    process_env.keys().filter(|k| keep(k)).for_each(|k| _ = sources.insert(k.clone(), EnvValueSource::ProcessEnv));
    let mut expanded = expand_env(&merged, process_env);
    let file_keys = merged.into_iter().map(|(k, _)| k).filter(|k| keep(k)).collect();
    if prefixes.is_some() {
      expanded.retain(|k, _| {
        keep(k) || {
          sources.remove(k);
          false
        }
      });
    }
    Ok(LoadedEnv { env: EnvMap::new(expanded), file_keys, diagnostics, sources })
  }

  pub fn load_env_with_config(reader: &dyn FileReader, process_env: &BTreeMap<String, String>, config: &EnvConfig) -> Result<LoadedEnv, EnvError> {
    let files = try_resolve_env_files(config, process_env)?;
    load_env_from_files(reader, process_env, &files, !config.env_file_path.is_empty(), config)
  }

  pub mod parser {
    use super::{ExpandHooks, expand_template, push_str_capped};
    use serde::{Deserialize, Serialize};
    use std::borrow::Cow;
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::fmt;

    pub const MAX_EXPANDED_VALUE_BYTES: usize = 1024 * 1024;
    pub const MAX_TOTAL_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
    pub const MAX_EXPANDED_ENTRIES: usize = 4_096;
    pub const MAX_EXPANSION_DEPTH: usize = 64;
    pub const MAX_EXPANSION_STEPS: usize = 4_096;
    pub const MAX_TOTAL_EXPANSION_STEPS: usize = 65_536;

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

    pub_structs! {
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct EnvParseDiagnostic { file: Option<String>, line: usize, kind: EnvParseDiagnosticKind, message: String }
      #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
      pub struct ParsedEnvEntry { key: String, value: String, line: usize }
      #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
      pub struct ParsedDotenv { entries: Vec<ParsedEnvEntry>, diagnostics: Vec<EnvParseDiagnostic> }
    }
    impl fmt::Display for EnvParseDiagnostic {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.file {
          Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message),
          None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message),
        }
      }
    }

    pub fn parse_dotenv_with_diagnostics(src: &str, file: Option<&str>) -> ParsedDotenv {
      let norm = if src.contains('\r') { Cow::Owned(src.replace("\r\n", "\n").replace('\r', "\n")) } else { Cow::Borrowed(src) };
      let (mut rest, mut line) = (norm.as_ref(), 1usize);
      let (mut entries, mut by_key, mut diagnostics) = (Vec::<ParsedEnvEntry>::new(), HashMap::<&str, usize>::new(), Vec::new());
      let mut diag = |line, kind, message| diagnostics.push(EnvParseDiagnostic { file: file.map(str::to_string), line, kind, message });
      let drop_eol = |s: &mut &str| *s = s.find('\n').map_or("", |n| &s[n..]);

      while !rest.is_empty() {
        let trimmed = rest.trim_start_matches([' ', '\t', '\n']);
        line += rest[..rest.len() - trimmed.len()].bytes().filter(|&b| b == b'\n').count();
        rest = trimmed;
        if rest.is_empty() {
          break;
        }
        if rest.starts_with('#') {
          drop_eol(&mut rest);
          continue;
        }
        let entry_line = line;
        if let Some(after) = rest.strip_prefix("export").filter(|s| s.starts_with([' ', '\t'])) {
          rest = after.trim_start_matches([' ', '\t']);
        }
        let sep = rest.find(['=', ':', '\n']);
        if sep.is_none_or(|p| rest.as_bytes()[p] == b'\n') {
          diag(entry_line, EnvParseDiagnosticKind::MissingSeparator, "missing '=' or ':' separator".into());
          drop_eol(&mut rest);
          continue;
        }
        let sep = sep.unwrap_or(0);
        let key = rest[..sep].trim();
        rest = rest[sep + 1..].trim_start_matches([' ', '\t']);
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) {
          diag(entry_line, EnvParseDiagnosticKind::InvalidKey, if key.is_empty() { "empty environment variable key".into() } else { format!("invalid environment variable key '{key}'") });
          drop_eol(&mut rest);
          continue;
        }
        let value = if rest.is_empty() || rest.starts_with('\n') {
          String::new()
        } else if matches!(rest.as_bytes()[0], b'"' | b'\'' | b'`') {
          let (quote, mut val, mut closed) = (rest.as_bytes()[0] as char, String::new(), false);
          let mut chars = rest[1..].char_indices();
          let mut end = rest.len();
          while let Some((idx, ch)) = chars.next() {
            if quote == '"'
              && ch == '\\'
              && let Some((_, next)) = chars.next()
            {
              line += usize::from(next == '\n');
              match next {
                'n' => val.push('\n'),
                'r' => val.push('\r'),
                't' => val.push('\t'),
                '"' | '\\' => val.push(next),
                o => (val.push('\\'), val.push(o)).0,
              }
            } else if ch == quote {
              (end, closed) = (1 + idx + ch.len_utf8(), true);
              break;
            } else {
              line += usize::from(ch == '\n');
              val.push(ch);
            }
          }
          rest = &rest[end..];
          if !closed {
            diag(entry_line, EnvParseDiagnosticKind::UnclosedQuote, format!("unclosed {quote} quote"));
          }
          drop_eol(&mut rest);
          val
        } else {
          let stop = rest.find(['\n', '#']).unwrap_or(rest.len());
          let val = rest[..stop].trim().to_string();
          rest = &rest[stop..];
          drop_eol(&mut rest);
          val
        };
        if let Some(&idx) = by_key.get(key) {
          (entries[idx].value, entries[idx].line) = (value, entry_line);
        } else {
          by_key.insert(key, entries.len());
          entries.push(ParsedEnvEntry { key: key.to_string(), value, line: entry_line });
        }
      }
      ParsedDotenv { entries, diagnostics }
    }

    pub fn parse_dotenv(src: &str) -> Vec<(String, String)> {
      parse_dotenv_with_diagnostics(src, None).entries.into_iter().map(|e| (e.key, e.value)).collect()
    }

    struct EnvExpander<'a> {
      process_env: &'a BTreeMap<String, String>,
      raw: HashMap<&'a str, &'a str>,
      memo: HashMap<&'a str, String>,
      active: HashSet<&'a str>,
      rem_steps: usize,
      total_rem_steps: usize,
      total_bytes: usize,
      cap: usize,
      tainted: bool,
    }
    impl<'a> EnvExpander<'a> {
      fn value_cap(&self) -> usize {
        MAX_EXPANDED_VALUE_BYTES.min(MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes))
      }
      fn memoize(&mut self, key: &'a str, mut val: String) {
        let rem = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(self.total_bytes);
        if val.len() > rem {
          val.truncate(val.floor_char_boundary(rem));
        }
        self.total_bytes = self.total_bytes.saturating_add(val.len()).min(MAX_TOTAL_EXPANDED_BYTES);
        if self.memo.len() < MAX_EXPANDED_ENTRIES {
          self.memo.insert(key, val);
        }
      }
      fn eval(&mut self, key: &'a str, raw: &'a str, depth: usize, cap: usize) -> (String, bool) {
        self.active.insert(key);
        let (saved_cap, saved_tainted) = (std::mem::replace(&mut self.cap, cap), std::mem::replace(&mut self.tainted, false));
        let mut out = String::with_capacity(raw.len().min(cap));
        expand_template(raw, &mut out, depth, self);
        let child_tainted = self.tainted;
        (self.cap, self.tainted) = (saved_cap, saved_tainted || child_tainted);
        self.active.remove(key);
        (out, child_tainted)
      }
      fn lookup(&mut self, name: &str, depth: usize) -> Option<Cow<'a, str>> {
        if let Some(val) = self.process_env.get(name).filter(|v| !v.is_empty()) {
          return Some(Cow::Borrowed(val.as_str()));
        }
        if let Some(val) = self.memo.get(name) {
          return Some(Cow::Owned(val.clone()));
        }
        if let Some(val) = self.process_env.get(name) {
          return Some(Cow::Borrowed(val.as_str()));
        }
        if self.active.contains(name) {
          self.tainted = true;
          return Some(Cow::Borrowed(""));
        }
        let (&key_ref, &raw) = self.raw.get_key_value(name)?;
        let cap = self.value_cap();
        if cap == 0 || depth + 1 >= MAX_EXPANSION_DEPTH || self.rem_steps == 0 || self.total_rem_steps == 0 {
          self.tainted = true;
          return Some(Cow::Borrowed(""));
        }
        (self.rem_steps, self.total_rem_steps) = (self.rem_steps - 1, self.total_rem_steps - 1);
        let (out, child_tainted) = self.eval(key_ref, raw, depth + 1, cap);
        if child_tainted {
          self.total_bytes = self.total_bytes.saturating_add(out.len()).min(MAX_TOTAL_EXPANDED_BYTES);
        } else {
          self.memoize(key_ref, out.clone());
        }
        Some(Cow::Owned(out))
      }
    }
    impl ExpandHooks for EnvExpander<'_> {
      fn max_depth(&self) -> usize {
        MAX_EXPANSION_DEPTH
      }
      fn max_bytes(&self) -> Option<usize> {
        Some(self.cap)
      }
      fn escape_backslash_dollar(&self) -> bool {
        true
      }
      fn expand_unbraced(&self) -> bool {
        true
      }
      fn on_depth_exceeded(&mut self) {
        self.tainted = true;
      }
      fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
        let b = expr.as_bytes();
        let op = b.iter().enumerate().find_map(|(i, &c)| match (c, b.get(i + 1)) {
          (b':', Some(b'-')) => Some((i, ":-")),
          (b':', Some(b'+')) => Some((i, ":+")),
          (b'-', _) => Some((i, "-")),
          (b'+', _) => Some((i, "+")),
          _ => None,
        });
        Some(if let Some((pos, op)) = op {
          let fb = match self.lookup(&expr[..pos], depth) {
            Some(v) => match op {
              ":-" if !v.is_empty() => return Some(push_str_capped(out, &v, self.max_bytes())),
              "-" => return Some(push_str_capped(out, &v, self.max_bytes())),
              ":+" => !v.is_empty(),
              ":-" | "+" => true,
              _ => false,
            },
            None => matches!(op, ":-" | "-"),
          };
          fb && expand_template(&expr[pos + op.len()..], out, depth + 1, self)
        } else {
          self.lookup(expr, depth).is_some_and(|v| push_str_capped(out, &v, self.max_bytes()))
        })
      }
      fn resolve_unbraced(&mut self, name: &str, out: &mut String, depth: usize) -> bool {
        self.lookup(name, depth).is_some_and(|v| push_str_capped(out, &v, self.max_bytes()))
      }
    }

    pub fn expand_env(parsed: &[(String, String)], process_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
      if parsed.is_empty() {
        return process_env.clone();
      }
      let mut exp = EnvExpander {
        process_env,
        raw: parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect(),
        memo: HashMap::with_capacity(parsed.len().min(MAX_EXPANDED_ENTRIES)),
        active: HashSet::new(),
        rem_steps: MAX_EXPANSION_STEPS,
        total_rem_steps: MAX_TOTAL_EXPANSION_STEPS,
        total_bytes: 0,
        cap: MAX_EXPANDED_VALUE_BYTES,
        tainted: false,
      };
      for (key, _) in parsed {
        let k = key.as_str();
        if exp.memo.len() >= MAX_EXPANDED_ENTRIES {
          break;
        }
        if process_env.get(k).is_some_and(|v| !v.is_empty()) || exp.memo.contains_key(k) {
          continue;
        }
        let cap = exp.value_cap();
        if cap == 0 {
          exp.memoize(k, String::new());
          continue;
        }
        exp.rem_steps = MAX_EXPANSION_STEPS.min(exp.total_rem_steps);
        let (out, _) = exp.eval(k, exp.raw[k], 0, cap);
        exp.memoize(k, out);
      }
      let mut env = process_env.clone();
      exp.memo.into_iter().filter(|(k, _)| !process_env.contains_key(*k)).for_each(|(k, v)| _ = env.insert(k.to_string(), v));
      env
    }
  }

  /// Shared `.env` cascade loader for CLI commands (`check`, `doctor`, `config`, `run`, `dev`, `build`).
  #[cfg(feature = "runtime")]
  pub mod loader {
    use super::{EnvParseDiagnostic, LoadedEnv};
    pub_structs! {
      #[derive(Debug, Clone, PartialEq)] pub struct CliEnvResult { loaded: LoadedEnv, disabled: bool, mode: String }
    }
    #[cfg(not(target_arch = "wasm32"))]
    mod native {
      use super::super::{
        DEFAULT_MAX_ENV_FILE_BYTES, EnvConfig, EnvError, EnvLoadOptions, EnvMap, EnvValueSource, FileReader, FsFileReader, effective_mode_str, load_env_from_files, read_bounded_regular_file,
        try_resolve_env_files,
      };
      use super::*;
      use std::collections::BTreeMap;
      pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
        effective_mode_str(opts.mode.as_deref(), penv).to_string()
      }
      fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
        EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
      }
      pub fn resolve_cli_env_files(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
        if opts.env_files.is_empty() {
          return try_resolve_env_files(&build_env_config(opts), penv);
        }
        opts
          .env_files
          .iter()
          .map(|raw| {
            if raw.as_bytes().contains(&0) {
              Err(EnvError::Config("env_file_path must not contain NUL bytes".into()))
            } else if raw.trim().is_empty() {
              Err(EnvError::Config("env_file_path must not contain empty file paths".into()))
            } else {
              Ok(raw.trim().to_string())
            }
          })
          .collect()
      }
      pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
        let mode = resolve_effective_mode(opts, penv);
        if opts.no_env {
          let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
          return Ok(CliEnvResult { loaded: LoadedEnv { env: EnvMap::new(penv.clone()), file_keys: Vec::new(), diagnostics: Vec::new(), sources }, disabled: true, mode });
        }
        let cfg = build_env_config(opts);
        let files = if opts.env_files.is_empty() { try_resolve_env_files(&cfg, penv)? } else { resolve_cli_env_files(opts, penv)? };
        let loaded = load_env_from_files(reader, penv, &files, !opts.env_files.is_empty(), &cfg)?;
        Ok(CliEnvResult { loaded, disabled: false, mode })
      }
      struct ExplicitCliEnvReader(std::path::PathBuf);
      impl FileReader for ExplicitCliEnvReader {
        fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
          if path.as_bytes().contains(&0) {
            return Err(EnvError::Config(format!("{path}: path contains NUL byte")));
          }
          let full = cordis_fs::resolve_relative_path(&self.0, path);
          read_bounded_regular_file(&full, &full, DEFAULT_MAX_ENV_FILE_BYTES)
        }
      }
      fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
        cordis_fs::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
      }
      pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
        load_cli_env_for_config_with_process_env(config_path, opts, &std::env::vars().collect())
      }
      pub fn load_cli_env_for_config_with_process_env(config_path: &str, opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<CliEnvResult, EnvError> {
        let base_dir = resolve_env_base_dir(config_path);
        if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), penv, opts) } else { load_cli_env_with_reader(&FsFileReader::new(base_dir), penv, opts) }
      }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub use native::*;
    const DANGEROUS_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RUSTC", "RUSTDOC", "CARGO_BUILD_", "CARGO_TARGET_", "CARGO_ENV_", "CARGO_REGISTRIES_", "CARGO_HTTP_", "CARGO_NET_"];
    const DANGEROUS_ENV_EXACT: &[&str] = &[
      "PATH", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
      "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
    ];
    static DANGEROUS_ENV_EXACT_SET: std::sync::LazyLock<std::collections::HashSet<&'static str>> = std::sync::LazyLock::new(|| DANGEROUS_ENV_EXACT.iter().copied().collect());
    /// Returns `true` if `key` is an invalid or security-sensitive environment variable name.
    pub fn is_dangerous_env_key(key: &str) -> bool {
      let t = key.trim();
      if key.bytes().any(|b| b == b'=' || b == 0) || t.is_empty() || DANGEROUS_ENV_PREFIXES.iter().any(|p| t.len() >= p.len() && t.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())) {
        return true;
      }
      if t.len() <= 32 && t.is_ascii() {
        let mut buf = [0u8; 32];
        for (dst, &src) in buf.iter_mut().zip(t.as_bytes()) {
          *dst = src.to_ascii_uppercase();
        }
        std::str::from_utf8(&buf[..t.len()]).is_ok_and(|u| DANGEROUS_ENV_EXACT_SET.contains(u))
      } else {
        false
      }
    }
    pub fn extra_env_pairs(loaded: &LoadedEnv) -> Vec<(String, String)> {
      loaded
        .file_keys
        .iter()
        .filter_map(|k| {
          if is_dangerous_env_key(k) {
            eprintln!("cordis warning: ignoring dangerous .env key `{k}`");
            None
          } else {
            loaded.env.get(k).map(|v| (k.clone(), v.to_string()))
          }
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
  #[cfg(not(target_arch = "wasm32"))]
  #[doc(hidden)]
  pub mod io {
    pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
    pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
    pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
    pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
    pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;
    pub use cordis_fs::{read_bounded_bytes, read_bounded_string, read_bounded_string_async};
  }
}
