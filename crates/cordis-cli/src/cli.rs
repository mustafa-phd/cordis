use crate::macros::FxHashMap;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use crate::{
  BuildRunOptions, CreateArgs, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASI_CLOUD_WIT_VERSION,
  DEFAULT_WASI_HTTP_WIT_VERSION, DEFAULT_WASM_BUILD_TARGET, DEFAULT_WIT_VERSION, DEFAULT_WIT_WORLD, EnvLoadOptions, WorkerConfig, resolve_wit_contract_for_world, validate_log_rotate_spec,
  validate_wasm_plugin_path, validate_wit_world,
};
use crate::{CORDIS_VERSION, ensure};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_logger::OutputFormat;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_package_wasm::{WasmResourceProfile, WasmWasiPreopenDir, WasmWasiPreopenMode};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::LazyLock;

pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct CliSyntaxError { command: String, message: String }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)] pub struct CliOutputOptions { quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct GlobalOptions { cwd: Option<PathBuf>, quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Copy)] pub struct OptSpec { long: &'static str, short: Option<char>, short_aliases: &'static [char], kind: OptKind, desc: &'static str, values: &'static [&'static str], value_aliases: &'static [&'static str] }
  #[derive(Debug, Clone, Copy)] pub struct CmdSpec { name: &'static str, aliases: &'static [&'static str], subcommands: &'static [&'static str], usage: &'static str, desc: &'static str, options: &'static [OptSpec] }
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
impl_from_err!(CliError; CliSyntaxError => Syntax);
fn syn(cmd: &str, msg: impl Into<String>) -> CliError {
  CliError::Syntax(CliSyntaxError { command: cmd.into(), message: msg.into() })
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
  pub(crate) fn all_shorts(&self) -> impl Iterator<Item = char> + '_ {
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
const TK: OptSpec = opt!(m "trust-key", None, "path", "Trusted ML-DSA-65 pubkey, trust store, or dir (repeatable)");
const TS: OptSpec = opt!(m "trust-store", None, "path", "Trusted ML-DSA-65 postcard trust store (repeatable)");
const UW: OptSpec = opt!(b "allow-unsigned-wasm", None, "Disable strict WASM signature check (dev/local only)");
const LH: OptSpec = opt!(b "allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = opt!(v "target", None, "target", "WASM build target");
const WD: OptSpec = opt!(v "world", None, "world", "WIT world", ["plugin", "wasi-http", "wasi-cloud"]);
const RL: OptSpec = opt!(b "release", None, "Release build");
const JB: OptSpec = opt!(v "jobs", Some('j'), "n", "Max parallel builds");
const PL: OptSpec = opt!(m "plugin", Some('p'), "id", "Build only the specified plugin ID");
const SK: OptSpec = opt!(v "sign-key", None, "path", "ML-DSA-65 secret key for signing built plugins");
const JS: OptSpec = opt!(b "json", None, "Emit JSON");
const GR: OptSpec = opt!(v "graph", None, "fmt", "Dependency graph format", ["dot", "mermaid", "postcard"], ["graphviz", "mmd"]);
const OUT: OptSpec = opt!(v "out", Some('o'), "path", "Output file path");
const KEY: OptSpec = opt!(v "key", Some('k'), "path", "ML-DSA-65 secret key file (mode 0600)");
const LO: OptSpec = opt!(v "ledger-out", None, "path", "Write integrity ledger on shutdown");
const PT: OptSpec = opt!(v "port", None, "port", "Override server bind port");
const HS: OptSpec = opt!(v "host", None, "host", "Override server bind host");
const LS: OptSpec = opt!(v "listen", None, "addr", "Override server bind host:port");
const VAR: OptSpec = opt!(m "variable", None, "spec", "Set WASI Cloud variable (KEY=VALUE, KEY=@FILE, @FILE.json, @FILE.toml)");
const KV: OptSpec = opt!(v "kv-store", None, "path", "WASI Cloud KV store snapshot path");
const DIR: OptSpec = opt!(m "dir", None, "spec", "Preopen host dir for WASI (HOST_DIR[::GUEST_DIR[:ro|:rw]])");
pub(crate) const ROOT_O: &[OptSpec] = &[
  opt!(b "version", Some('v'), ['V'], "Show version"),
  opt!(v "cwd", Some('C'), "dir", "Change working directory"),
  opt!(b "quiet", Some('q'), "Suppress routine informational output"),
  opt!(v "color", None, "when", "Control ANSI color output", ["auto", "always", "never"]),
  H,
];
const SCAF_O: &[OptSpec] = &[
  opt!(v "template", Some('t'), "tpl", "Project template", ["rust-app", "wasm-plugin", "wasi-http", "wasi-cloud"], ["wasi-http-plugin", "wasi-cloud-plugin"]),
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
    PT, HS, LS, LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, DIR, VAR, KV, TK, TS, UW, LH, H
  ];
  "dev" [] "cordis dev [config] [options]" => "Build, watch, and run in dev mode" : &[
    opt!(v "debounce", None, "ms", "Watch debounce window"), opt!(v "hmr-port", None, "port", "Dev HMR port"),
    opt!(b "no-hmr", None, "Disable HMR server"), opt!(b "skip-build", None, "Skip initial plugin builds"),
    PT, HS, LS, PL, LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, DIR, VAR, KV, TK, TS, UW, LH, H
  ];
  "build" [] "cordis build [config] [options]" => "Build configured WASM plugins" : &[
    opt!(b "watch", Some('w'), "Watch plugin sources and rebuild on changes"), opt!(b "run", Some('r'), "Run the application after building"),
    PL, TG, WD, RL, JB, SK, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H
  ];
  "info" [] "cordis info [config] [options]" => "Show runtime and config summary" : &[LL, MD, EF, NE, EP, NEP, CF, JS, GR, H];
  "check" ["validate"] "cordis check [config] [options]" => "Validate config & policies" : &[WS, MD, EF, NE, EP, NEP, CF, JS, GR, H];
  "config" [] "cordis config [config] [options]" => "Inspect resolved configuration" : &[
    opt!(v "format", None, "fmt", "Output format (yaml, json, postcard)", ["yaml", "json", "postcard"], ["yml"]),
    opt!(v "key", None, "path", "Inspect dot-separated key"), opt!(b "origins", None, "Show key origins"),
    opt!(v "diff", None, "mode", "Diff against mode"), opt!(b "reveal", None, "Reveal redacted secrets"), MD, EF, NE, EP, NEP, CF, H
  ];
  "doctor" [] "cordis doctor [config] [options]" => "Run env & integrity diagnostics" : &[
    opt!(b "fix", None, "Auto-remediate fixable diagnostic issues"),
    opt!(b "dry-run", None, "Preview --fix actions without modifying files"),
    TG, WS, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H
  ];
  "keygen" [] "cordis keygen [options]" => "Generate ML-DSA-65 signing keypair" : &[
    opt!(v "out-secret", Some('s'), "path", "Secret key output"),
    opt!(v "out-public", Some('p'), "path", "Public key output"),
    opt!(v "role", None, "role", "Authorized key role", ["wasm-plugin", "checkpoint", "root", "operational"]),
    opt!(v "out-trust-store", None, "path", "Role-scoped postcard trust store output"),
    opt!(b "force", Some('f'), "Overwrite existing keys"),
    H
  ];
  "sign-wasm" [] "cordis sign-wasm <wasm> --key <sk>" => "Sign a WASM component" : &[
    KEY, OUT, opt!(v "plugin-name", None, "name", "Plugin name override"), opt!(v "manifest", None, "path", "Explicit manifest path"), H
  ];
  "sign-ledger" [] "cordis sign-ledger <ledger> --key <sk>" => "Sign an integrity ledger" : &[KEY, OUT, H];
  "verify-ledger" [] "cordis verify-ledger <ledger> [options]" => "Verify integrity ledger & checkpoint" : &[opt!(v "sig", None, "path", "Detached checkpoint signature path"), TK, TS, H];
  "verify-wasm" [] "cordis verify-wasm <wasm> [options]" => "Verify WASM signature" : &[
    opt!(v "sig", None, "path", "Detached signature path"), TK, TS, opt!(v "plugin-name", None, "name", "Expected plugin name"), opt!(v "manifest", None, "path", "Explicit manifest path"), H
  ];
  "wit" [] ("export") "cordis wit [export] [options]" => "Export plugin WIT contract" : &[opt!(v "version", Some('v'), "ver", "WIT contract version"), WD, OUT, H];
  "schema" [] "cordis schema [options]" => "Export config JSON Schema" : &[
    opt!(v "service", None, "name", "Built-in service or wasm-manifest", ["server", "http", "env", "template", "wasm-manifest"]),
    opt!(v "schema", None, "path", "Custom plugin SchemaType JSON file"), OUT, H
  ];
  "manifest" [] ("compile", "inspect", "validate") "cordis manifest <compile|inspect|validate> <path>" => "Manage manifests" : &[OUT, JS, H];
  "completions" ["completion"] ("bash", "zsh", "fish", "powershell") "cordis completions <shell>" => "Generate shell completions" : &[H];
};
pub fn validate_wasm_build_target(raw: &str) -> Result<&str, String> {
  ensure(!raw.is_empty(), || "WASM build target cannot be empty".to_owned())?;
  ensure(raw.len() <= 128, || format!("WASM build target `{raw}` exceeds maximum length (128)"))?;
  ensure(
    !raw.starts_with('-')
      && !raw.contains("..")
      && !raw.contains(['/', '\\', '\0'])
      && !raw.bytes().any(|b| b.is_ascii_whitespace())
      && raw.as_bytes()[0].is_ascii_alphanumeric()
      && raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
    || format!("invalid WASM build target `{raw}`: expected a valid Rust target triple such as `wasm32-wasip2`"),
  )?;
  Ok(raw)
}
const fn cmd_index(name: &str) -> Option<usize> {
  match name.as_bytes() {
    b"" => Some(0),
    b"help" | b"h" => Some(1),
    b"init" => Some(2),
    b"new" | b"create" => Some(3),
    b"run" | b"start" => Some(4),
    b"dev" => Some(5),
    b"build" => Some(6),
    b"info" => Some(7),
    b"check" | b"validate" => Some(8),
    b"config" => Some(9),
    b"doctor" => Some(10),
    b"keygen" => Some(11),
    b"sign-wasm" => Some(12),
    b"sign-ledger" => Some(13),
    b"verify-ledger" => Some(14),
    b"verify-wasm" => Some(15),
    b"wit" => Some(16),
    b"schema" => Some(17),
    b"manifest" => Some(18),
    b"completions" | b"completion" => Some(19),
    _ => None,
  }
}
pub fn find_command(name: &str) -> Option<&'static CmdSpec> {
  cmd_index(name).map(|i| &CMD_SPECS[i])
}
/// Walks `start_dir.ancestors()` checking `cordis.yml` before `cordis.yaml` (regular files only), falling back to `"./cordis.yml"`.
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_config_path(start_dir: &std::path::Path) -> String {
  start_dir.ancestors().find_map(|d| ["cordis.yml", "cordis.yaml"].into_iter().map(|n| d.join(n)).find(|p| p.is_file())).map_or_else(|| "./cordis.yml".to_owned(), |p| p.to_string_lossy().into_owned())
}
struct CmdOptIndex {
  by_long: FxHashMap<&'static str, u8>,
  by_short: [u8; 128],
}
impl CmdOptIndex {
  #[inline]
  fn get_short(&self, ch: char) -> Option<usize> {
    let b = u32::from(ch);
    if b < 128 {
      let idx = self.by_short[b as usize];
      (idx != u8::MAX).then_some(usize::from(idx))
    } else {
      None
    }
  }
}
fn opt_index_for_idx(cmd_idx: usize) -> &'static CmdOptIndex {
  static OPT_INDICES: LazyLock<Vec<CmdOptIndex>> = LazyLock::new(|| {
    CMD_SPECS
      .iter()
      .map(|s| {
        let mut by_long = FxHashMap::with_capacity_and_hasher(s.options.len(), Default::default());
        let mut by_short = [u8::MAX; 128];
        for (i, o) in s.options.iter().enumerate() {
          let idx = i as u8;
          by_long.entry(o.long).or_insert(idx);
          for ch in o.all_shorts() {
            let b = u32::from(ch);
            if b < 128 && by_short[b as usize] == u8::MAX {
              by_short[b as usize] = idx;
            }
          }
        }
        CmdOptIndex { by_long, by_short }
      })
      .collect()
  });
  &OPT_INDICES[cmd_idx]
}
fn format_did_you_mean(input: &str, cands: &[&str], prefix: &str) -> String {
  let lower = input.to_ascii_lowercase();
  find_closest_match(&lower, cands).map_or_else(String::new, |m| format!(" Did you mean '{prefix}{m}'?"))
}
fn format_invalid_opt_value(lbl: &str, raw: &str, valid: &[&str]) -> String {
  let hint = format_did_you_mean(raw, valid, "");
  format!("invalid value `{raw}` for `{lbl}` (expected one of: {}).{hint}", valid.join(", "))
}
fn parse_bool_val(cmd: &str, lbl: &str, raw: &str) -> Result<bool, CliError> {
  if raw.eq_ignore_ascii_case("true") || raw == "1" || raw.eq_ignore_ascii_case("yes") {
    Ok(true)
  } else if raw.eq_ignore_ascii_case("false") || raw == "0" || raw.eq_ignore_ascii_case("no") {
    Ok(false)
  } else {
    Err(syn(cmd, format!("invalid boolean `{raw}` for `{lbl}` (expected one of: true, false)")))
  }
}
fn apply_cwd(cwd: &mut Option<PathBuf>, raw: &str) -> Result<(), CliError> {
  ensure(!(raw.is_empty()), || syn("", "global option `-C`/`--cwd` requires a non-empty directory path"))?;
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
fn take_opt_val<'a, S: AsRef<str>>(args: &'a [S], i: &mut usize, inline: Option<&'a str>, cmd: &str, err: impl FnOnce() -> String) -> Result<&'a str, CliError> {
  if let Some(v) = inline {
    *i += 1;
    Ok(v)
  } else {
    let v = args.get(*i + 1).ok_or_else(|| syn(cmd, err()))?;
    *i += 2;
    Ok(v.as_ref())
  }
}
/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>`, `-q` / `--quiet`,
/// and `--color <auto|always|never>` flags before or after any subcommand (stopping at `--`).
pub fn extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), CliError> {
  const COLOR_VALUES: &[&str] = &["auto", "always", "never"];
  let (mut globals, mut out, mut i) = (GlobalOptions::default(), Vec::with_capacity(args.len()), 0);
  let (mut active_cmd_idx, mut seen_cmd) = (None::<usize>, false);
  while i < args.len() {
    let tok = &args[i];
    if tok == "--" {
      out.extend_from_slice(&args[i..]);
      break;
    }
    if !tok.starts_with('-') || tok == "-" {
      if !seen_cmd {
        (seen_cmd, active_cmd_idx) = (true, cmd_index(tok));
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
            && active_cmd_idx.and_then(|ci| opt_index_for_idx(ci).by_long.get(name).map(|&oi| &CMD_SPECS[ci].options[usize::from(oi)])).is_some_and(|o| !matches!(o.kind, OptKind::Bool))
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
    let ci = active_cmd_idx.unwrap_or(0);
    let (spec, idx) = (&CMD_SPECS[ci], opt_index_for_idx(ci));
    let body = &tok[1..];
    if !body.as_bytes().iter().any(|&b| b == b'C' || b == b'q') {
      out.push(tok.clone());
      let mut consumed_next = false;
      for (byte_pos, ch) in body.char_indices() {
        if idx.get_short(ch).is_some_and(|oi| !matches!(spec.options[oi].kind, OptKind::Bool)) {
          consumed_next = byte_pos + ch.len_utf8() == body.len() && args.get(i + 1).is_some();
          break;
        }
      }
      if consumed_next && let Some(next) = args.get(i + 1) {
        out.push(next.clone());
      }
      i += usize::from(consumed_next) + 1;
      continue;
    }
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
      if kept.is_empty() {
        kept.push('-');
      }
      kept.push(ch);
      if idx.get_short(ch).is_some_and(|oi| !matches!(spec.options[oi].kind, OptKind::Bool)) {
        kept.push_str(rem);
        consumed_subcmd_next = rem.is_empty() && args.get(i + 1).is_some();
        break;
      }
    }
    if !kept.is_empty() {
      out.push(kept);
      if consumed_subcmd_next && let Some(next) = args.get(i + 1) {
        out.push(next.clone());
      }
    }
    i += usize::from(consumed_cwd_next || consumed_subcmd_next) + 1;
  }
  Ok((globals, out))
}
fn levenshtein_bounded<T: Eq>(a: &[T], b: &[T], max_d: usize) -> usize {
  if a.is_empty() || b.is_empty() {
    return a.len().max(b.len());
  }
  if a.len().abs_diff(b.len()) > max_d {
    return max_d + 1;
  }
  let m = b.len();
  if m < 64 {
    let (mut prev, mut curr) = ([0usize; 64], [0usize; 64]);
    for (j, slot) in prev.iter_mut().enumerate().take(m + 1) {
      *slot = j;
    }
    for (i, ca) in a.iter().enumerate() {
      curr[0] = i + 1;
      let mut row_min = curr[0];
      for (j, cb) in b.iter().enumerate() {
        let v = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
        curr[j + 1] = v;
        if v < row_min {
          row_min = v;
        }
      }
      if row_min > max_d {
        return max_d + 1;
      }
      std::mem::swap(&mut prev, &mut curr);
    }
    return prev[m];
  }
  let (mut prev, mut curr) = ((0..=m).collect::<Vec<_>>(), vec![0; m + 1]);
  for (i, ca) in a.iter().enumerate() {
    curr[0] = i + 1;
    let mut row_min = curr[0];
    for (j, cb) in b.iter().enumerate() {
      let v = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
      curr[j + 1] = v;
      if v < row_min {
        row_min = v;
      }
    }
    if row_min > max_d {
      return max_d + 1;
    }
    std::mem::swap(&mut prev, &mut curr);
  }
  prev[m]
}
fn edit_distance_bounded(a: &str, b: &str, max_d: usize) -> usize {
  if a.is_ascii() && b.is_ascii() {
    return levenshtein_bounded(a.as_bytes(), b.as_bytes(), max_d);
  }
  let (ac, bc): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
  levenshtein_bounded(&ac, &bc, max_d)
}
pub fn find_closest_match<'a>(input: &str, cands: &[&'a str]) -> Option<&'a str> {
  let (max_d, ascii, mut best) = ((input.len() / 2).clamp(1, 3), input.is_ascii(), None::<(usize, &'a str)>);
  let mut cap = max_d;
  for &c in cands {
    if ascii && c.is_ascii() && input.len().abs_diff(c.len()) > cap {
      continue;
    }
    let d = edit_distance_bounded(input, c, cap);
    if d <= cap && best.is_none_or(|(bd, _)| d < bd) {
      best = Some((d, c));
      if d == 0 {
        break;
      }
      cap = d - 1;
    }
  }
  best.map(|(_, c)| c)
}
fn fmt_opt_into(buf: &mut String, o: &OptSpec) {
  buf.push_str("  ");
  let col_start = buf.len();
  if let Some(c) = o.short {
    let _ = write!(buf, "-{c}, ");
    for &a in o.short_aliases {
      let _ = write!(buf, "-{a}, ");
    }
  } else {
    buf.push_str("    ");
  }
  let _ = write!(buf, "--{}", o.long);
  if let OptKind::Value(m) | OptKind::Multi(m) = o.kind {
    let _ = write!(buf, " <{m}>");
  }
  let pad = 28usize.saturating_sub(buf.len() - col_start);
  let _ = write!(buf, "{:pad$} {}", "", o.desc);
  if !o.values.is_empty() {
    let _ = write!(buf, " [possible values: {}]", o.values.join(", "));
  }
  buf.push('\n');
}
pub fn show_command_list() -> String {
  static CACHE: LazyLock<String> = LazyLock::new(|| {
    let mut out = String::with_capacity(1536);
    let _ = write!(out, "Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n", CMD_SPECS[0].usage);
    for o in ROOT_O {
      fmt_opt_into(&mut out, o);
    }
    out.push_str("\nCommands:\n");
    for s in &CMD_SPECS[1..] {
      let _ = writeln!(out, "  {:<14} {}", s.name, s.desc);
    }
    out
  });
  CACHE.clone()
}
pub(crate) const SUBCMD_GLOBAL_O: &[OptSpec] = &[ROOT_O[1], ROOT_O[2], ROOT_O[3]];
fn resolve_subcommand_help(spec: &CmdSpec, sub: &str) -> Option<(&'static str, String)> {
  match (spec.name, sub) {
    ("manifest", "compile") => Some(("Compile a JSON/YAML WASM manifest into postcard binary format", "cordis manifest compile <path> [--out <path>]".into())),
    ("manifest", "inspect") => Some(("Inspect a compiled or JSON WASM manifest", "cordis manifest inspect <path> [--json]".into())),
    ("manifest", "validate") => Some(("Validate a WASM manifest", "cordis manifest validate <path> [--json]".into())),
    ("wit", "export") => Some(("Export plugin WIT contract", "cordis wit export [options]".into())),
    ("completions", s) => Shell::parse(s).ok().map(|sh| ("Generate shell completions", format!("cordis completions {}", sh.as_str()))),
    _ => spec.subcommands.contains(&sub).then(|| (spec.desc, format!("cordis {} {sub} [options]", spec.name))),
  }
}
fn render_cmd_help(s: &CmdSpec) -> String {
  let mut out = String::with_capacity(256 + s.options.len() * 64);
  let _ = write!(out, "{}\n\nUsage:\n  {}\n", s.desc, s.usage);
  if !s.aliases.is_empty() {
    let _ = writeln!(out, "\nAliases: {}", s.aliases.join(", "));
  }
  if !s.subcommands.is_empty() {
    out.push_str("\nSubcommands:\n");
    for &sc in s.subcommands {
      let _ = writeln!(out, "  {sc}");
    }
  }
  if !s.options.is_empty() {
    out.push_str("\nOptions:\n");
    s.options.iter().for_each(|o| fmt_opt_into(&mut out, o));
  }
  out.push_str("\nGlobal options:\n");
  SUBCMD_GLOBAL_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
  out
}
pub fn show_command_help(name: &str) -> Option<String> {
  static HELP_CACHE: LazyLock<Vec<String>> = LazyLock::new(|| CMD_SPECS.iter().map(render_cmd_help).collect());
  let mut parts = name.split_whitespace();
  let Some(cmd) = parts.next() else { return Some(show_command_list()) };
  let ci = cmd_index(cmd)?;
  let sub = parts.next();
  if parts.next().is_some() {
    return None;
  }
  let Some(sub) = sub else {
    return Some(HELP_CACHE[ci].clone());
  };
  let s = &CMD_SPECS[ci];
  let (d, u) = resolve_subcommand_help(s, sub)?;
  let mut out = String::with_capacity(256 + s.options.len() * 64);
  let _ = write!(out, "{d}\n\nUsage:\n  {u}\n");
  if !s.options.is_empty() {
    out.push_str("\nOptions:\n");
    s.options.iter().for_each(|o| fmt_opt_into(&mut out, o));
  }
  out.push_str("\nGlobal options:\n");
  SUBCMD_GLOBAL_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
  Some(out)
}
pub fn format_error_with_color(cmd: &str, msg: &str, use_color: bool) -> String {
  let p = if cmd.is_empty() { String::new() } else { format!(" {cmd}") };
  if use_color { format!("\x1b[1;31mcordis{p} error:\x1b[0m {msg}\nRun `cordis{p} --help` for usage.") } else { format!("cordis{p} error: {msg}\nRun `cordis{p} --help` for usage.") }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
const MAX_CMD_OPTS: usize = 40;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct Parsed<'a> {
  idx: &'static CmdOptIndex,
  pos: Vec<&'a str>,
  flags: u64,
  last: [Option<&'a str>; MAX_CMD_OPTS],
  multi: Vec<(u8, &'a str)>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl<'a> Parsed<'a> {
  fn new(idx: &'static CmdOptIndex) -> Self {
    Self { idx, pos: Vec::new(), flags: 0, last: [None; MAX_CMD_OPTS], multi: Vec::new() }
  }
  #[inline]
  fn set_flag_idx(&mut self, oi: usize, v: bool) {
    if oi < 64 {
      if v {
        self.flags |= 1u64 << oi;
      } else {
        self.flags &= !(1u64 << oi);
      }
    }
  }
  #[inline]
  fn push_val_idx(&mut self, oi: usize, is_multi: bool, v: &'a str) {
    if oi < MAX_CMD_OPTS {
      self.last[oi] = Some(v);
    }
    if is_multi {
      self.multi.push((oi as u8, v));
    }
  }
  #[inline]
  fn fl(&self, k: &str) -> bool {
    self.idx.by_long.get(k).is_some_and(|&oi| (self.flags & (1u64 << oi)) != 0)
  }
  #[inline]
  fn opt(&self, k: &str) -> Option<&'a str> {
    self.idx.by_long.get(k).and_then(|&oi| self.last.get(usize::from(oi)).copied().flatten())
  }
  #[inline]
  fn sopt(&self, k: &str) -> Option<String> {
    self.opt(k).map(str::to_owned)
  }
  fn vals_iter<'b>(&'b self, k: &str) -> impl Iterator<Item = &'a str> + 'b {
    let target = self.idx.by_long.get(k).copied();
    self.multi.iter().filter_map(move |&(oi, v)| (target == Some(oi)).then_some(v))
  }
  fn list(&self, k: &str) -> Vec<String> {
    self.vals_iter(k).map(str::to_owned).collect()
  }
  fn pos0(&self, def: &str) -> String {
    self.pos.first().copied().unwrap_or(def).to_owned()
  }
  fn req(&self, c: &str, i: usize, m: &str) -> Result<String, CliError> {
    self.pos.get(i).copied().map(str::to_owned).ok_or_else(|| syn(c, m))
  }
  fn max_pos(&self, c: &str, max: usize) -> Result<(), CliError> {
    if let Some(&extra) = self.pos.get(max) {
      return Err(syn(c, format!("unexpected argument `{extra}`")));
    }
    Ok(())
  }
  fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
    let (no_prefix, raw_prefix) = (self.fl("no-env-prefix"), self.opt("env-prefix").map(str::trim));
    ensure(!(no_prefix && raw_prefix.is_some_and(|s| !s.is_empty())), || syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"))?;
    let env_prefix = if no_prefix { None } else { raw_prefix.map_or_else(|| Some(DEFAULT_ENV_PREFIX.to_owned()), |p| (!p.is_empty()).then(|| p.to_owned())) };
    Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
  }
  fn config_overrides(&self, c: &str) -> Result<Vec<(String, String)>, CliError> {
    self
      .vals_iter("config")
      .map(|raw| {
        let (k, v) = raw.split_once('=').ok_or_else(|| syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")))?;
        let key = k.trim();
        ensure(!(key.is_empty()), || syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")))?;
        Ok((key.to_owned(), v.to_owned()))
      })
      .collect()
  }
  fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
    let target = validate_wasm_build_target(self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET)).map_err(|e| syn(c, e))?.to_owned();
    Ok(BuildRunOptions {
      target,
      world: self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?,
      release: self.fl("release"),
      jobs: self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?,
      sign_key: self.sopt("sign-key"),
    })
  }
  fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
    for w in self.vals_iter("wasm") {
      validate_wasm_plugin_path(w).map_err(|e| syn(c, e.to_string()))?;
      base.push(w.to_owned());
    }
    Ok(base)
  }
  fn trust_keys(&self, mut base: Vec<String>) -> Vec<String> {
    base.extend(self.vals_iter("trust-key").map(str::to_owned));
    base.extend(self.vals_iter("trust-store").map(str::to_owned));
    base
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum GraphFormat { Dot => "dot" | "graphviz", Mermaid => "mermaid" | "mmd", Postcard => "postcard" } err: "unsupported graph format" }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum ConfigFormat { #[default] Yaml => "yaml" | "yml", Json => "json", Postcard => "postcard" } err: "unsupported config format" }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
str_enum! {
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "kebab-case")]
  pub enum KeygenRole {
    #[default]
    Operational => "operational",
    WasmPlugin => "wasm-plugin",
    Checkpoint => "checkpoint",
    Root => "root",
  }
  err: "unsupported key role"
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! define_opts {
  ($($(#[$meta:meta])* pub struct $name:ident { $($f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$meta])* #[derive(Debug, Clone, PartialEq)] pub struct $name { $(pub $f: $t),* })*
  };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
define_opts! {
  pub struct RunOptions { config: WorkerConfig, in_process: bool, env: EnvLoadOptions }
  pub struct DevOptions { config: WorkerConfig, build: BuildRunOptions, plugins: Vec<String>, skip_build: bool, debounce_ms: u64, hmr_port: u16, hmr_port_explicit: bool, no_hmr: bool, env: EnvLoadOptions }
  #[derive(Eq)] pub struct BuildOptions { path: String, build: BuildRunOptions, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, plugins: Vec<String>, trust_keys: Vec<String>, allow_unsigned_wasm: bool, json: bool, watch: bool, run: bool }
  #[derive(Eq)] pub struct InfoOptions { config_path: String, log_level: Option<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
  #[derive(Eq)] pub struct CheckOptions { path: String, extra_plugins: Vec<String>, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, graph: Option<GraphFormat> }
  #[derive(Eq)] pub struct ConfigOptions { path: String, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, format: ConfigFormat, key: Option<String>, origins: bool, diff: Option<String>, reveal: bool }
  #[derive(Eq)] pub struct DoctorOptions { path: String, target: Option<String>, extra_plugins: Vec<String>, trust_keys: Vec<String>, allow_unsigned_wasm: bool, env: EnvLoadOptions, config_overrides: Vec<(String, String)>, json: bool, fix: bool, dry_run: bool }
  #[derive(Eq)] pub struct KeygenOptions { out_secret: String, out_public: String, role: KeygenRole, out_trust_store: Option<String>, force: bool }
  #[derive(Eq)] pub struct SignWasmOptions { wasm_path: String, secret_key_path: String, out_path: Option<String>, plugin_name: Option<String>, manifest_path: Option<String> }
  #[derive(Eq)] pub struct SignLedgerOptions { ledger_path: String, secret_key_path: String, out_path: Option<String> }
  #[derive(Eq)] pub struct VerifyLedgerOptions { ledger_path: String, sig_path: Option<String>, trust_keys: Vec<String> }
  #[derive(Eq)] pub struct VerifyWasmOptions { wasm_path: String, sig_path: Option<String>, trust_keys: Vec<String>, plugin_name: Option<String>, manifest_path: Option<String> }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for DevOptions {
  fn default() -> Self {
    Self {
      config: WorkerConfig::default(),
      build: BuildRunOptions::default(),
      plugins: Vec::new(),
      skip_build: false,
      debounce_ms: DEFAULT_DEV_DEBOUNCE_MS,
      hmr_port: DEFAULT_DEV_HMR_PORT,
      hmr_port_explicit: false,
      no_hmr: false,
      env: EnvLoadOptions::default(),
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for BuildOptions {
  fn default() -> Self {
    Self {
      path: crate::DEFAULT_CONFIG_PATH.into(),
      build: BuildRunOptions::default(),
      env: EnvLoadOptions::default(),
      config_overrides: Vec::new(),
      plugins: Vec::new(),
      trust_keys: Vec::new(),
      allow_unsigned_wasm: false,
      json: false,
      watch: false,
      run: false,
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for DoctorOptions {
  fn default() -> Self {
    Self {
      path: crate::DEFAULT_CONFIG_PATH.into(),
      target: None,
      extra_plugins: Vec::new(),
      trust_keys: Vec::new(),
      allow_unsigned_wasm: false,
      env: EnvLoadOptions::default(),
      config_overrides: Vec::new(),
      json: false,
      fix: false,
      dry_run: false,
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestAction {
  Compile { input_path: String, out_path: Option<String> },
  Inspect { path: String, json: bool },
  Validate { path: String, json: bool },
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum CliAction {
  None,
  Output(String),
  Init(CreateArgs),
  New(CreateArgs),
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
  Wit { version: String, world: String, out_path: Option<String> },
  Schema { service: Option<String>, schema_path: Option<String>, out_path: Option<String> },
  Manifest(ManifestAction),
  Completions(Shell),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
  parse_args_impl(args, base)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_args_impl<S: AsRef<str>>(args: &[S], base: WorkerConfig) -> Result<CliAction, CliError> {
  if args.is_empty() {
    return Ok(CliAction::Output(show_command_list()));
  }
  let first = args[0].as_ref();
  if first.starts_with('-') {
    let p = parse_for_spec(0, args)?;
    if p.fl("help") {
      return Ok(CliAction::Output(show_command_list()));
    }
    if p.fl("version") {
      return Ok(CliAction::Output(format!("cordis {CORDIS_VERSION}")));
    }
    return if p.pos.is_empty() { Ok(CliAction::None) } else { parse_args_impl(&p.pos, base) };
  }
  let Some(ci) = cmd_index(first) else {
    return Err(unknown_cmd_err("", first));
  };
  let spec = &CMD_SPECS[ci];
  let p = parse_for_spec(ci, &args[1..])?;
  if p.fl("help") {
    let sub_help = p.pos.first().and_then(|sub| show_command_help(&format!("{} {sub}", spec.name)));
    return Ok(CliAction::Output(sub_help.or_else(|| show_command_help(spec.name)).unwrap_or_else(show_command_list)));
  }
  let (c, path, env) = (spec.name, p.pos0(&base.path), p.env(spec.name)?);
  let graph = || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e))).transpose();
  let req_key = || p.sopt("key").ok_or_else(|| syn(c, "missing required `--key <path>`"));
  let max_p = match c {
    "keygen" | "schema" => 0,
    "manifest" | "help" => 2,
    _ => 1,
  };
  p.max_pos(c, max_p)?;
  match c {
    "help" => match p.pos.as_slice() {
      [] => Ok(CliAction::Output(show_command_list())),
      [cmd] => show_command_help(cmd).map(CliAction::Output).ok_or_else(|| unknown_cmd_err(c, cmd)),
      [cmd, sub] => {
        let Some(target) = find_command(cmd) else { return Err(unknown_cmd_err(c, cmd)) };
        show_command_help(&format!("{cmd} {sub}")).map(CliAction::Output).ok_or_else(|| {
          if target.subcommands.is_empty() {
            syn(c, format!("command `{}` has no subcommands (unexpected argument `{sub}`)", target.name))
          } else {
            syn(c, format_invalid_choice(&format!("unknown {} subcommand", target.name), sub, target.subcommands, ""))
          }
        })
      }
      _ => Err(syn(c, format!("unexpected argument `{}`", p.pos[2]))),
    },
    "init" | "new" => {
      let (forced, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
      ensure(!(forced && ignore_existing), || syn(c, "cannot use `--force` and `--ignore-existing` together"))?;
      let o = CreateArgs {
        project: p.pos.first().copied().map(str::to_owned).or_else(|| (c == "init").then(|| ".".into())),
        template: p.sopt("template"),
        yes: p.fl("yes"),
        forced,
        ignore_existing,
        git: p.fl("git"),
        dry_run: p.fl("dry-run"),
      };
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
      let (json, watch, run) = (p.fl("json"), p.fl("watch"), p.fl("run"));
      ensure(!(json && watch && run), || syn(c, "cannot use `--json` with `--watch` and `--run` together"))?;
      Ok(CliAction::Build(BuildOptions {
        path,
        build: p.build_opts(c)?,
        env,
        config_overrides: merge_overrides(base.config_overrides, &p, c)?,
        plugins: p.list("plugin"),
        trust_keys: p.trust_keys(base.trust_keys),
        allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
        json,
        watch,
        run,
      }))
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
    "config" => {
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
      let (fix, dry_run) = (p.fl("fix"), p.fl("dry-run"));
      ensure(!dry_run || fix, || syn(c, "`--dry-run` requires `--fix`"))?;
      let target = p.opt("target").map(|t| validate_wasm_build_target(t).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
      Ok(CliAction::Doctor(DoctorOptions {
        path,
        target,
        extra_plugins: p.wasm(c, base.wasm_plugins)?,
        trust_keys: p.trust_keys(base.trust_keys),
        allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
        env,
        config_overrides: merge_overrides(base.config_overrides, &p, c)?,
        json: p.fl("json"),
        fix,
        dry_run,
      }))
    }
    "keygen" => {
      let role = p.opt("role").map(|r| KeygenRole::parse(r).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      Ok(CliAction::Keygen(KeygenOptions {
        out_secret: p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(),
        out_public: p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into(),
        role,
        out_trust_store: p.sopt("out-trust-store"),
        force: p.fl("force"),
      }))
    }
    "sign-wasm" => Ok(CliAction::SignWasm(SignWasmOptions {
      wasm_path: p.req(c, 0, "missing required <wasm> path")?,
      secret_key_path: req_key()?,
      out_path: p.sopt("out"),
      plugin_name: p.sopt("plugin-name"),
      manifest_path: p.sopt("manifest"),
    })),
    "sign-ledger" => Ok(CliAction::SignLedger(SignLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, secret_key_path: req_key()?, out_path: p.sopt("out") })),
    "verify-ledger" => Ok(CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, sig_path: p.sopt("sig"), trust_keys: p.trust_keys(Vec::new()) })),
    "verify-wasm" => Ok(CliAction::VerifyWasm(VerifyWasmOptions {
      wasm_path: p.req(c, 0, "missing required <wasm> path")?,
      sig_path: p.sopt("sig"),
      trust_keys: p.trust_keys(Vec::new()),
      plugin_name: p.sopt("plugin-name"),
      manifest_path: p.sopt("manifest"),
    })),
    "wit" => {
      if let Some(&sub) = p.pos.first()
        && sub != "export"
      {
        return Err(syn(c, format_invalid_choice("unknown wit subcommand", sub, spec.subcommands, "")));
      }
      let world = p.opt("world").map(|w| validate_wit_world(w).map_err(|e| syn(c, e))).transpose()?.unwrap_or(DEFAULT_WIT_WORLD);
      let default_ver = match world {
        "wasi-http" => DEFAULT_WASI_HTTP_WIT_VERSION,
        "wasi-cloud" => DEFAULT_WASI_CLOUD_WIT_VERSION,
        _ => DEFAULT_WIT_VERSION,
      };
      let version = resolve_wit_contract_for_world(p.opt("version").unwrap_or(default_ver), world).map_err(|e| syn(c, e))?.0.into();
      Ok(CliAction::Wit { version, world: world.into(), out_path: p.sopt("out") })
    }
    "schema" => {
      let (service, schema_path) = (p.sopt("service"), p.sopt("schema"));
      ensure(!(service.is_some() && schema_path.is_some()), || syn(c, "--service and --schema cannot be used together"))?;
      Ok(CliAction::Schema { service, schema_path, out_path: p.sopt("out") })
    }
    "manifest" => {
      let (sub, mp, json) = (p.req(c, 0, "missing subcommand (`compile`, `inspect`, or `validate`)")?, p.req(c, 1, "missing required <path>")?, p.fl("json"));
      Ok(CliAction::Manifest(match sub.as_str() {
        "compile" => ManifestAction::Compile { input_path: mp, out_path: p.sopt("out") },
        "inspect" => ManifestAction::Inspect { path: mp, json },
        "validate" => ManifestAction::Validate { path: mp, json },
        o => return Err(syn(c, format_invalid_choice("unknown manifest subcommand", o, spec.subcommands, ""))),
      }))
    }
    "completions" => {
      let sh = p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?;
      Ok(CliAction::Completions(Shell::parse(&sh).map_err(|_| syn(c, format_invalid_choice("unsupported shell", &sh, spec.subcommands, "")))?))
    }
    _ => Ok(CliAction::None),
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn unknown_cmd_err(ctx: &str, cmd: &str) -> CliError {
  let ns: Vec<&str> = CMD_SPECS[1..].iter().map(|s| s.name).collect();
  syn(ctx, format_invalid_choice("unknown command", cmd, &ns, ""))
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn format_invalid_choice(subject: &str, input: &str, valid: &[&str], prefix: &str) -> String {
  let hint = format_did_you_mean(input, valid, prefix);
  format!("{subject} `{input}` (expected one of: {}).{hint}", valid.join(", "))
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn posint(cmd: &str, flag: &str, raw: &str) -> Result<usize, CliError> {
  match raw.parse::<usize>() {
    Ok(v) if v > 0 => Ok(v),
    Ok(_) => Err(syn(cmd, format!("`--{flag}` must be greater than zero"))),
    Err(_) => Err(syn(cmd, format!("invalid positive integer `{raw}` for `--{flag}`"))),
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn unknown_short_opt_msg(spec: &CmdSpec, ch: char) -> String {
  let shorts: Vec<String> = spec.options.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}"))).collect();
  if shorts.is_empty() { format!("unknown option `-{ch}`") } else { format!("unknown option `-{ch}` (valid short options: {})", shorts.join(", ")) }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Clone, Copy)]
enum OptLabel<'a> {
  Long(&'a str),
  Short(char),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl OptLabel<'_> {
  fn render(self) -> String {
    match self {
      Self::Long(n) => format!("--{n}"),
      Self::Short(c) => format!("-{c}"),
    }
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_for_spec<'a, S: AsRef<str>>(cmd_idx: usize, args: &'a [S]) -> Result<Parsed<'a>, CliError> {
  let (spec, idx) = (&CMD_SPECS[cmd_idx], opt_index_for_idx(cmd_idx));
  let (mut p, mut i, mut end) = (Parsed::new(idx), 0, false);
  while i < args.len() {
    let tok = args[i].as_ref();
    if end || !tok.starts_with('-') || tok == "-" {
      p.pos.push(tok);
      i += 1;
      continue;
    }
    if tok == "--" {
      (end, i) = (true, i + 1);
      continue;
    }
    let (oi, opt, inline, lbl) = if let Some((name, inl)) = split_long_opt(tok) {
      let Some(&oi) = idx.by_long.get(name) else {
        let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
        let h = find_closest_match(name, &ns).map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
        let valid: Vec<String> = ns.iter().map(|n| format!("--{n}")).collect();
        return Err(syn(spec.name, format!("unknown option `--{name}`{h} (valid options: {})", valid.join(", "))));
      };
      let oi = usize::from(oi);
      (oi, &spec.options[oi], inl, OptLabel::Long(name))
    } else {
      let body = &tok[1..];
      let mut found_val = None;
      for (byte_pos, ch) in body.char_indices() {
        let oi = idx.get_short(ch).ok_or_else(|| syn(spec.name, unknown_short_opt_msg(spec, ch)))?;
        let o = &spec.options[oi];
        if matches!(o.kind, OptKind::Bool) {
          p.set_flag_idx(oi, true);
        } else {
          let rem = &body[byte_pos + ch.len_utf8()..];
          let inl = rem.strip_prefix('=').or_else(|| (!rem.is_empty()).then_some(rem));
          found_val = Some((oi, o, inl, OptLabel::Short(ch)));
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
      let v = match inline {
        None => true,
        Some(raw) => parse_bool_val(spec.name, &lbl.render(), raw)?,
      };
      p.set_flag_idx(oi, v);
      i += 1;
    } else {
      let v = take_opt_val(args, &mut i, inline, spec.name, || format!("option `{}` requires a value", lbl.render()))?;
      if !opt.values.is_empty() && !opt.values.iter().chain(opt.value_aliases.iter()).any(|&allowed| allowed.eq_ignore_ascii_case(v)) {
        return Err(syn(spec.name, format_invalid_opt_value(&lbl.render(), v, opt.values)));
      }
      p.push_val_idx(oi, matches!(opt.kind, OptKind::Multi(_)), v);
    }
  }
  Ok(p)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn merge_overrides(mut base: Vec<(String, String)>, p: &Parsed<'_>, cmd: &str) -> Result<Vec<(String, String)>, CliError> {
  base.extend(p.config_overrides(cmd)?);
  Ok(base)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_listen_addr(cmd: &str, raw: &str) -> Result<(String, u16), CliError> {
  let t = raw.trim();
  let (host, port_str) = if let Some(rest) = t.strip_prefix('[') {
    rest.split_once("]:").ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `[host]:port`")))?
  } else {
    let (h, p) = t.rsplit_once(':').ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `host:port`")))?;
    ensure(!(h.contains(':')), || syn(cmd, format!("invalid `--listen` address `{raw}`: wrap IPv6 addresses in brackets like `[::1]:8080`")))?;
    (h, p)
  };
  let host = host.trim();
  ensure(!(host.is_empty()), || syn(cmd, format!("invalid `--listen` address `{raw}`: host cannot be empty")))?;
  let port = port_str.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--listen` port `{port_str}` in `{raw}`")))?;
  Ok((host.to_owned(), port))
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn apply_bind_overrides(cmd: &str, p: &Parsed<'_>, overrides: &mut Vec<(String, String)>) -> Result<(), CliError> {
  if let Some(raw) = p.opt("listen") {
    let (host, port) = parse_listen_addr(cmd, raw)?;
    overrides.push(("server.host".to_owned(), host));
    overrides.push(("server.port".to_owned(), port.to_string()));
  }
  if let Some(raw) = p.opt("host") {
    let host = raw.trim();
    ensure(!(host.is_empty()), || syn(cmd, "`--host` cannot be empty"))?;
    overrides.push(("server.host".to_owned(), host.to_owned()));
  }
  if let Some(raw) = p.opt("port") {
    let port = raw.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--port` `{raw}`: expected 0..=65535")))?;
    overrides.push(("server.port".to_owned(), port.to_string()));
  }
  Ok(())
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_variable_file(cmd: &str, path_raw: &str, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
  let trimmed = path_raw.trim();
  ensure(!trimmed.is_empty(), || syn(cmd, "invalid `--variable` file spec: path cannot be empty"))?;
  let path = std::path::Path::new(trimmed);
  let text = crate::read_bounded_string(path, crate::MAX_CONFIG_FILE_BYTES).map_err(|e| CliError::Runtime(format!("read `--variable` file `{trimmed}`: {e}")))?;
  let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
  let push_kv = |out: &mut Vec<(String, String)>, k: &str, val: String| -> Result<(), CliError> {
    let key = k.trim();
    ensure(!key.is_empty(), || syn(cmd, format!("`--variable` file `{trimmed}` contains an empty key")))?;
    out.push((key.to_owned(), val));
    Ok(())
  };
  if ext.eq_ignore_ascii_case("json") {
    #[cfg(feature = "json")]
    {
      let val: serde_json::Value = serde_json::from_str(&text).map_err(|e| syn(cmd, format!("invalid JSON in `--variable` file `{trimmed}`: {e}")))?;
      let obj = val.as_object().ok_or_else(|| syn(cmd, format!("`--variable` JSON file `{trimmed}` must contain a top-level object")))?;
      for (k, v) in obj {
        let s = match v {
          serde_json::Value::String(s) => s.clone(),
          serde_json::Value::Bool(b) => b.to_string(),
          serde_json::Value::Number(n) => n.to_string(),
          _ => return Err(syn(cmd, format!("`--variable` file `{trimmed}` key `{}` must be a string, number, or boolean", k.trim()))),
        };
        push_kv(out, k, s)?;
      }
      Ok(())
    }
    #[cfg(not(feature = "json"))]
    {
      let _ = (&text, out, push_kv);
      Err(syn(cmd, format!("`--variable` JSON file `{trimmed}` requires the `json` feature")))
    }
  } else if ext.eq_ignore_ascii_case("toml") {
    #[cfg(feature = "builder")]
    {
      let val: toml::Value = toml::from_str(&text).map_err(|e| syn(cmd, format!("invalid TOML in `--variable` file `{trimmed}`: {e}")))?;
      let tbl = val.as_table().ok_or_else(|| syn(cmd, format!("`--variable` TOML file `{trimmed}` must contain a top-level table")))?;
      for (k, v) in tbl {
        let s = match v {
          toml::Value::String(s) => s.clone(),
          toml::Value::Integer(i) => i.to_string(),
          toml::Value::Float(f) => f.to_string(),
          toml::Value::Boolean(b) => b.to_string(),
          toml::Value::Datetime(d) => d.to_string(),
          _ => return Err(syn(cmd, format!("`--variable` file `{trimmed}` key `{}` must be a scalar value", k.trim()))),
        };
        push_kv(out, k, s)?;
      }
      Ok(())
    }
    #[cfg(not(feature = "builder"))]
    {
      let _ = (&text, out, push_kv);
      Err(syn(cmd, format!("`--variable` TOML file `{trimmed}` requires the `builder` feature")))
    }
  } else {
    let _ = (&text, out, push_kv);
    Err(syn(cmd, format!("unsupported `--variable` file `{trimmed}`: expected `.json` or `.toml`")))
  }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_variable_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
  for raw in raw_specs {
    if let Some(file_path) = raw.strip_prefix('@') {
      parse_variable_file(cmd, file_path, out)?;
    } else {
      let (k, v) = raw.split_once('=').ok_or_else(|| syn(cmd, format!("invalid `--variable` `{raw}`: expected `KEY=VALUE`, `KEY=@FILE`, `@FILE.json`, or `@FILE.toml`")))?;
      let key = k.trim();
      ensure(!key.is_empty(), || syn(cmd, format!("invalid `--variable` `{raw}`: key cannot be empty")))?;
      let val = if let Some(file_path) = v.strip_prefix('@') {
        let trimmed = file_path.trim();
        ensure(!trimmed.is_empty(), || syn(cmd, format!("invalid `--variable` `{raw}`: file path after `@` cannot be empty")))?;
        crate::read_bounded_string(std::path::Path::new(trimmed), crate::MAX_CONFIG_FILE_BYTES)
          .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
          .map_err(|e| CliError::Runtime(format!("read `--variable` value file `{trimmed}`: {e}")))?
      } else {
        v.to_owned()
      };
      out.push((key.to_owned(), val));
    }
  }
  Ok(())
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn normalize_wasi_guest_path(path: &str) -> String {
  let parts: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
  if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_wasi_dir_spec(raw: &str) -> Result<WasmWasiPreopenDir, String> {
  ensure(!raw.trim().is_empty(), || "`--dir` cannot be empty".to_owned())?;
  ensure(!raw.contains('\0'), || "`--dir` cannot contain NUL bytes".to_owned())?;
  let (host_raw, guest_raw, mode) = match raw.split_once("::") {
    None => (raw, ".", WasmWasiPreopenMode::ReadOnly),
    Some((host, rest)) => {
      ensure(!rest.contains("::"), || format!("invalid `--dir` `{raw}`: unexpected extra `::`"))?;
      match rest.rsplit_once(':') {
        Some((guest, m)) if m.eq_ignore_ascii_case("ro") => (host, guest, WasmWasiPreopenMode::ReadOnly),
        Some((guest, m)) if m.eq_ignore_ascii_case("rw") => (host, guest, WasmWasiPreopenMode::ReadWrite),
        Some((_, m)) => return Err(format!("invalid `--dir` `{raw}`: unknown mode `{m}` (expected `ro` or `rw`)")),
        None => (host, rest, WasmWasiPreopenMode::ReadOnly),
      }
    }
  };
  let (host, guest) = (host_raw.trim(), guest_raw.trim());
  ensure(!host.is_empty(), || format!("invalid `--dir` `{raw}`: host path cannot be empty"))?;
  ensure(!guest.is_empty(), || format!("invalid `--dir` `{raw}`: guest path cannot be empty"))?;
  ensure(!host.split(['/', '\\']).any(|s| s == ".."), || format!("invalid `--dir` `{raw}`: host path cannot contain `..` segments"))?;
  ensure(!guest.split(['/', '\\']).any(|s| s == ".."), || format!("invalid `--dir` `{raw}`: guest path cannot contain `..` segments"))?;
  Ok(WasmWasiPreopenDir { host_path: host.to_owned(), guest_path: guest.to_owned(), mode })
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn parse_wasi_dir_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<WasmWasiPreopenDir>) -> Result<(), CliError> {
  let mut seen: std::collections::HashSet<String> = out.iter().map(|d| normalize_wasi_guest_path(&d.guest_path)).collect();
  for raw in raw_specs {
    let dir = parse_wasi_dir_spec(raw).map_err(|e| syn(cmd, e))?;
    let norm_guest = normalize_wasi_guest_path(&dir.guest_path);
    ensure(seen.insert(norm_guest), || syn(cmd, format!("duplicate `--dir` guest path `{}`", dir.guest_path)))?;
    out.push(dir);
  }
  Ok(())
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn apply_worker(cmd: &str, p: &Parsed<'_>, mut c: WorkerConfig) -> Result<WorkerConfig, CliError> {
  if let Some(&path) = p.pos.first().filter(|s| !s.is_empty()) {
    c.path = path.to_owned();
  }
  c.daemon.enabled |= p.fl("daemon");
  c.watch |= p.fl("watch");
  c.allow_unsigned_wasm |= p.fl("allow-unsigned-wasm");
  c.allow_loopback_http |= p.fl("allow-loopback-http");
  if let Some(lvl) = p.opt("log-level") {
    let canon = if lvl.eq_ignore_ascii_case("trace") {
      "trace"
    } else if lvl.eq_ignore_ascii_case("debug") {
      "debug"
    } else if lvl.eq_ignore_ascii_case("info") {
      "info"
    } else if lvl.eq_ignore_ascii_case("warn") {
      "warn"
    } else if lvl.eq_ignore_ascii_case("error") {
      "error"
    } else if lvl.eq_ignore_ascii_case("silent") {
      "silent"
    } else {
      return Err(syn(cmd, format_invalid_choice("invalid log level", lvl, LL.values, "")));
    };
    c.log_level = Some(canon.to_owned());
  }
  if let Some(fmt) = p.opt("log-format") {
    c.log_format = Some(if fmt.eq_ignore_ascii_case("pretty") || fmt.eq_ignore_ascii_case("text") {
      OutputFormat::Pretty
    } else if fmt.eq_ignore_ascii_case("json") {
      OutputFormat::Json
    } else {
      return Err(syn(cmd, format_invalid_choice("invalid log format", fmt, LF.values, "")));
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
    ensure(!(trimmed.is_empty()), || syn(cmd, "`--ledger-out` requires a non-empty file path"))?;
    c.ledger_out = Some(trimmed.to_owned());
  }
  if let Some(pr) = p.opt("wasm-profile") {
    c.wasm_profile = Some(if pr.eq_ignore_ascii_case("minimal") || pr.eq_ignore_ascii_case("strict") {
      WasmResourceProfile::Minimal
    } else if pr.eq_ignore_ascii_case("standard") || pr.eq_ignore_ascii_case("balanced") {
      WasmResourceProfile::Standard
    } else if pr.eq_ignore_ascii_case("polyglot") || pr.eq_ignore_ascii_case("permissive") {
      WasmResourceProfile::Polyglot
    } else {
      return Err(syn(cmd, format_invalid_choice("invalid wasm profile", pr, WP.values, "")));
    });
  }
  c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
  c.wasm_manifests.extend(p.vals_iter("wasm-manifest").map(str::to_owned));
  c.wasm_inject.extend(p.vals_iter("wasm-inject").map(str::to_owned));
  c.env_allow.extend(p.vals_iter("env-allow").map(str::to_owned));
  parse_wasi_dir_specs(cmd, p.vals_iter("dir"), &mut c.wasm_preopened_dirs)?;
  parse_variable_specs(cmd, p.vals_iter("variable"), &mut c.variables)?;
  if let Some(ks) = p.opt("kv-store") {
    let trimmed = ks.trim();
    ensure(!trimmed.is_empty(), || syn(cmd, "`--kv-store` requires a non-empty path"))?;
    c.kv_store = Some(trimmed.to_owned());
  }
  c.trust_keys = p.trust_keys(c.trust_keys);
  c.config_overrides = merge_overrides(c.config_overrides, p, cmd)?;
  apply_bind_overrides(cmd, p, &mut c.config_overrides)?;
  Ok(c)
}
