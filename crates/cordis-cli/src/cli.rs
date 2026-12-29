#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use crate::{
  BuildRunOptions, CreateArgs, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASI_CLOUD_WIT_VERSION,
  DEFAULT_WASI_HTTP_WIT_VERSION, DEFAULT_WASM_BUILD_TARGET, DEFAULT_WIT_VERSION, DEFAULT_WIT_WORLD, EnvLoadOptions, WorkerConfig, resolve_wit_contract_for_world, validate_log_rotate_spec,
  validate_wasm_plugin_path, validate_wit_world,
};
use crate::{CORDIS_VERSION, ensure};
use cordis_integrity::FxHashMap;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_logger::OutputFormat;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use cordis_package_wasm::{WasmResourceProfile, WasmWasiPreopenDir, WasmWasiPreopenMode};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write as _};
use std::path::PathBuf;
use std::sync::LazyLock;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliSyntaxError {
  pub command: String,
  pub message: String,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CliOutputOptions {
  pub quiet: bool,
  pub verbose: bool,
  pub color: ColorChoice,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalOptions {
  pub cwd: Option<PathBuf>,
  pub quiet: bool,
  pub verbose: bool,
  pub color: ColorChoice,
}
#[derive(Debug, Clone, Copy)]
pub struct OptSpec {
  pub long: &'static str,
  pub short: Option<char>,
  pub short_aliases: &'static [char],
  pub kind: OptKind,
  pub desc: &'static str,
  pub values: &'static [&'static str],
  pub value_aliases: &'static [&'static str],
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
impl fmt::Display for CliSyntaxError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    if self.command.is_empty() { f.write_str(&self.message) } else { write!(f, "{}: {}", self.command, self.message) }
  }
}
impl std::error::Error for CliSyntaxError {}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
  Syntax(CliSyntaxError),
  Runtime(String),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptKind {
  Bool,
  Value(&'static str),
  OptionalValue(&'static str),
  Multi(&'static str),
}
impl fmt::Display for CliError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Syntax(e) => write!(f, "{e}"),
      Self::Runtime(m) => f.write_str(m),
    }
  }
}
impl std::error::Error for CliError {}
impl From<CliSyntaxError> for CliError {
  fn from(err: CliSyntaxError) -> Self {
    Self::Syntax(err)
  }
}
fn syn(cmd: &str, msg: impl Into<String>) -> CliError {
  CliError::Syntax(CliSyntaxError { command: cmd.into(), message: msg.into() })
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
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_config_path(start_dir: &std::path::Path) -> String {
  start_dir.ancestors().find_map(|d| ["cordis.yml", "cordis.yaml"].into_iter().map(|n| d.join(n)).find(|p| p.is_file())).map_or_else(|| "./cordis.yml".to_owned(), |p| p.to_string_lossy().into_owned())
}
fn format_did_you_mean(input: &str, cands: &[&str], prefix: &str) -> String {
  find_closest_match(&input.to_ascii_lowercase(), cands).map_or_else(String::new, |m| format!(" Did you mean '{prefix}{m}'?"))
}
fn format_invalid_opt_value(lbl: &str, raw: &str, valid: &[&str]) -> String {
  format!("invalid value `{raw}` for `{lbl}` (expected one of: {}).{}", valid.join(", "), format_did_you_mean(raw, valid, ""))
}
fn split_long_opt(tok: &str) -> Option<(&str, Option<&str>)> {
  tok.strip_prefix("--").map(|rest| rest.split_once('=').map_or((rest, None), |(n, v)| (n, Some(v))))
}
pub fn format_error_with_color(cmd: &str, msg: &str, use_color: bool) -> String {
  let p = if cmd.is_empty() { String::new() } else { format!(" {cmd}") };
  if use_color { format!("\x1b[1;31mcordis{p} error:\x1b[0m {msg}\nRun `cordis{p} --help` for usage.") } else { format!("cordis{p} error: {msg}\nRun `cordis{p} --help` for usage.") }
}
impl ColorChoice {
  pub fn use_color_with_env(self, is_tty: bool, no_color: Option<&str>, clicolor_force: Option<&str>, force_color: Option<&str>, clicolor: Option<&str>, term: Option<&str>) -> bool {
    let Self::Auto = self else { return matches!(self, Self::Always) };
    !no_color.is_some_and(|v| !v.is_empty())
      && ([clicolor_force, force_color].into_iter().any(|v| v.is_some_and(|s| !s.is_empty() && s != "0")) || (clicolor != Some("0") && !term.is_some_and(|t| t.eq_ignore_ascii_case("dumb")) && is_tty))
  }
  pub fn use_color(self, is_tty: bool, no_color_env: Option<&str>) -> bool {
    self.use_color_with_env(is_tty, no_color_env, None, None, None, None)
  }
  fn should_color_with_tty(self, is_tty: bool) -> bool {
    let Self::Auto = self else { return matches!(self, Self::Always) };
    let [nc, cf, fc, cc, tm] = ["NO_COLOR", "CLICOLOR_FORCE", "FORCE_COLOR", "CLICOLOR", "TERM"].map(|k| std::env::var(k).ok());
    self.use_color_with_env(is_tty, nc.as_deref(), cf.as_deref(), fc.as_deref(), cc.as_deref(), tm.as_deref())
  }
  pub fn should_color_stdout(self) -> bool {
    self.should_color_with_tty(std::io::IsTerminal::is_terminal(&std::io::stdout()))
  }
  pub fn should_color_stderr(self) -> bool {
    self.should_color_with_tty(std::io::IsTerminal::is_terminal(&std::io::stderr()))
  }
}
impl GlobalOptions {
  pub const fn output_options(&self) -> CliOutputOptions {
    CliOutputOptions { quiet: self.quiet, verbose: self.verbose, color: self.color }
  }
}
impl CmdOptIndex {
  #[inline]
  fn get_short(&self, ch: char) -> Option<usize> {
    let b = u32::from(ch);
    (b < 128).then(|| self.by_short[b as usize]).filter(|&i| i != u8::MAX).map(usize::from)
  }
}
fn parse_enum<T: Copy>(raw: &str, cases: &[(T, &[&str])], err_prefix: &str) -> Result<T, String> {
  let trimmed = raw.trim();
  cases.iter().find_map(|(v, al)| al.iter().any(|a| trimmed.eq_ignore_ascii_case(a)).then_some(*v)).ok_or_else(|| format!("{err_prefix}: {raw:?}"))
}
macro_rules! impl_cli_enum {
  ($ty:ident, $err:expr, [$(($var:ident, $canon:expr, [$($alias:expr),+])),+ $(,)?]) => {
    impl $ty {
      const NAMES: &'static [&'static str] = &[$($canon),+];
      pub fn parse(raw: &str) -> Result<Self, String> { parse_enum(raw, &[$( (Self::$var, &[$($alias),+]) ),+], $err) }
      pub const fn as_str(self) -> &'static str { Self::NAMES[self as usize] }
    }
    impl fmt::Display for $ty {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
    }
  };
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Shell {
  Bash,
  Zsh,
  Fish,
  PowerShell,
}
impl_cli_enum!(Shell, "unsupported shell", [(Bash, "bash", ["bash"]), (Zsh, "zsh", ["zsh"]), (Fish, "fish", ["fish"]), (PowerShell, "powershell", ["powershell", "pwsh", "ps1"])]);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
  #[default]
  Auto,
  Always,
  Never,
}
impl_cli_enum!(ColorChoice, "invalid color mode", [(Auto, "auto", ["auto"]), (Always, "always", ["always"]), (Never, "never", ["never"])]);
impl OptSpec {
  pub(crate) fn all_shorts(&self) -> impl Iterator<Item = char> + '_ {
    self.short.into_iter().chain(self.short_aliases.iter().copied())
  }
  const fn new(long: &'static str, short: Option<char>, kind: OptKind, desc: &'static str) -> Self {
    Self { long, short, short_aliases: &[], kind, desc, values: &[], value_aliases: &[] }
  }
  const fn fl(long: &'static str, short: Option<char>, desc: &'static str) -> Self {
    Self::new(long, short, OptKind::Bool, desc)
  }
  const fn vl(long: &'static str, short: Option<char>, meta: &'static str, desc: &'static str) -> Self {
    Self::new(long, short, OptKind::Value(meta), desc)
  }
  const fn ml(long: &'static str, short: Option<char>, meta: &'static str, desc: &'static str) -> Self {
    Self::new(long, short, OptKind::Multi(meta), desc)
  }
  const fn vals(mut self, values: &'static [&'static str]) -> Self {
    self.values = values;
    self
  }
  const fn aliases(mut self, value_aliases: &'static [&'static str]) -> Self {
    self.value_aliases = value_aliases;
    self
  }
}
const fn cmd(name: &'static str, aliases: &'static [&'static str], subcommands: &'static [&'static str], usage: &'static str, desc: &'static str, options: &'static [OptSpec]) -> CmdSpec {
  CmdSpec { name, aliases, subcommands, usage, desc, options }
}
const H: OptSpec = OptSpec::fl("help", Some('h'), "Show help");
const MD: OptSpec = OptSpec::vl("mode", Some('m'), "mode", "Environment mode");
const EF: OptSpec = OptSpec::ml("env-file", None, "path", "Explicit .env file path");
const NE: OptSpec = OptSpec::fl("no-env", None, "Disable automatic .env loading");
const EP: OptSpec = OptSpec::vl("env-prefix", None, "prefix", "Prefixed env override namespace");
const NEP: OptSpec = OptSpec::fl("no-env-prefix", None, "Disable prefixed env overrides");
const CF: OptSpec = OptSpec::ml("config", None, "key=val", "Override config key via dot-path");
const LL: OptSpec = OptSpec::vl("log-level", None, "level", "Log level").vals(&["trace", "debug", "info", "warn", "error", "silent"]);
const LF: OptSpec = OptSpec::vl("log-format", None, "fmt", "Log format (pretty, json)").vals(&["pretty", "json"]).aliases(&["text"]);
const WP: OptSpec = OptSpec::vl("wasm-profile", None, "prof", "WASM profile").vals(&["minimal", "standard", "polyglot"]).aliases(&["strict", "balanced", "permissive"]);
const WS: OptSpec = OptSpec::ml("wasm", None, "path", "Load .wasm plugin");
const WM: OptSpec = OptSpec::ml("wasm-manifest", None, "path", "Explicit .wasm manifest");
const WI: OptSpec = OptSpec::ml("wasm-inject", None, "svc", "Inject host service");
const EA: OptSpec = OptSpec::ml("env-allow", None, "key", "Allow env var for WASM");
const TK: OptSpec = OptSpec::ml("trust-key", None, "path", "Trusted ML-DSA-65 pubkey, trust store, or dir (repeatable)");
const TS: OptSpec = OptSpec::ml("trust-store", None, "path", "Trusted ML-DSA-65 postcard trust store (repeatable)");
const UW: OptSpec = OptSpec::fl("allow-unsigned-wasm", None, "Disable strict WASM signature check (dev/local only)");
const LH: OptSpec = OptSpec::fl("allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = OptSpec::vl("target", None, "target", "WASM build target");
const WD: OptSpec = OptSpec::vl("world", None, "world", "WIT world").vals(&["plugin", "wasi-http", "wasi-cloud"]);
const RL: OptSpec = OptSpec::fl("release", None, "Release build");
const JB: OptSpec = OptSpec::vl("jobs", Some('j'), "n", "Max parallel builds");
const PL: OptSpec = OptSpec::ml("plugin", Some('p'), "id", "Build only the specified plugin ID");
const SK: OptSpec = OptSpec::vl("sign-key", None, "path", "ML-DSA-65 secret key for signing built plugins");
const JS: OptSpec = OptSpec::fl("json", None, "Emit JSON");
const GR: OptSpec = OptSpec::vl("graph", None, "fmt", "Dependency graph format").vals(&["dot", "mermaid", "postcard"]).aliases(&["graphviz", "mmd"]);
const OUT: OptSpec = OptSpec::vl("out", Some('o'), "path", "Output file path");
const KEY: OptSpec = OptSpec::vl("key", Some('k'), "path", "ML-DSA-65 secret key file (mode 0600)");
const LO: OptSpec = OptSpec::vl("ledger-out", None, "path", "Write integrity ledger on shutdown");
const PT: OptSpec = OptSpec::vl("port", None, "port", "Override server bind port");
const HS: OptSpec = OptSpec::new("host", None, OptKind::OptionalValue("host"), "Override server bind host (bare --host binds 0.0.0.0)");
const LS: OptSpec = OptSpec::vl("listen", None, "addr", "Override server bind host:port");
const VAR: OptSpec = OptSpec::ml("variable", None, "spec", "Set WASI Cloud variable (KEY=VALUE, KEY=@FILE, @FILE.json, @FILE.toml)");
const KV: OptSpec = OptSpec::vl("kv-store", None, "path", "WASI Cloud KV store snapshot path");
const DIR: OptSpec = OptSpec::ml("dir", None, "spec", "Preopen host dir for WASI (HOST_DIR[::GUEST_DIR[:ro|:rw]])");
const DM: OptSpec = OptSpec::fl("daemon", None, "Enable daemon supervision");
const RW: OptSpec = OptSpec::fl("watch", Some('w'), "Watch for hot reload");
const IP: OptSpec = OptSpec::fl("in-process", None, "Run in-process");
const LFL: OptSpec = OptSpec::vl("log-file", None, "path", "Log file path");
const LRT: OptSpec = OptSpec::vl("log-rotate", None, "spec", "Log rotation policy");
const LMF: OptSpec = OptSpec::vl("log-max-files", None, "n", "Max rotated log files");
const DB: OptSpec = OptSpec::vl("debounce", None, "ms", "Watch debounce window");
const HP: OptSpec = OptSpec::vl("hmr-port", None, "port", "Dev HMR port");
const NH: OptSpec = OptSpec::fl("no-hmr", None, "Disable HMR server");
const SB: OptSpec = OptSpec::fl("skip-build", None, "Skip initial plugin builds");
const SP: OptSpec = OptSpec::fl("strict-port", None, "Fail if the configured server or HMR port is already in use");
const OP: OptSpec = OptSpec::new("open", None, OptKind::OptionalValue("path"), "Open browser on startup (optional relative path via --open=<path>)");
const CS: OptSpec = OptSpec::fl("clear-screen", None, "Clear terminal screen before startup and rebuild output");
const NCS: OptSpec = OptSpec::fl("no-clear-screen", None, "Do not clear terminal screen before startup and rebuild output");
const BW: OptSpec = OptSpec::fl("watch", Some('w'), "Watch plugin sources and rebuild on changes");
const BR: OptSpec = OptSpec::fl("run", Some('r'), "Run the application after building");
const FMT: OptSpec = OptSpec::vl("format", None, "fmt", "Output format (yaml, json, postcard)").vals(&["yaml", "json", "postcard"]).aliases(&["yml"]);
const KY: OptSpec = OptSpec::vl("key", None, "path", "Inspect dot-separated key");
const OR: OptSpec = OptSpec::fl("origins", None, "Show key origins");
const DF: OptSpec = OptSpec::vl("diff", None, "mode", "Diff against mode");
const RV: OptSpec = OptSpec::fl("reveal", None, "Reveal redacted secrets");
const FX: OptSpec = OptSpec::fl("fix", None, "Auto-remediate fixable diagnostic issues");
const DR: OptSpec = OptSpec::fl("dry-run", None, "Preview --fix actions without modifying files");
const SG: OptSpec = OptSpec::vl("sig", None, "path", "Detached signature path");
const PNO: OptSpec = OptSpec::vl("plugin-name", None, "name", "Plugin name override");
const PNE: OptSpec = OptSpec::vl("plugin-name", None, "name", "Expected plugin name");
const MNF: OptSpec = OptSpec::vl("manifest", None, "path", "Explicit manifest path");
pub(crate) const ROOT_O: &[OptSpec] = &[
  OptSpec { short_aliases: &['V'], ..OptSpec::fl("version", Some('v'), "Show version") },
  OptSpec::vl("cwd", Some('C'), "dir", "Change working directory"),
  OptSpec::fl("quiet", Some('q'), "Suppress routine informational output"),
  OptSpec::fl("verbose", None, "Enable verbose diagnostic output"),
  OptSpec::vl("color", None, "when", "Control ANSI color output").vals(&["auto", "always", "never"]),
  OptSpec::fl("list", None, "List installed commands"),
  H,
];
const SCAF_O: &[OptSpec] = &[
  OptSpec::vl("template", Some('t'), "tpl", "Project template").vals(&["rust-app", "wasm-plugin", "wasi-http", "wasi-cloud"]).aliases(&["wasi-http-plugin", "wasi-cloud-plugin"]),
  OptSpec::fl("yes", Some('y'), "Accept defaults"),
  OptSpec::fl("force", Some('f'), "Overwrite non-empty dir"),
  OptSpec::fl("ignore-existing", None, "Keep existing files in non-empty dir"),
  OptSpec::fl("git", None, "Initialize a git repository"),
  OptSpec::fl("dry-run", None, "Preview without writing"),
  H,
];
const RUN_O: &[OptSpec] = &[DM, RW, IP, LFL, LRT, LMF, PT, HS, LS, LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, DIR, VAR, KV, TK, TS, UW, LH, H];
const DEV_O: &[OptSpec] = &[DB, HP, NH, SB, OP, CS, NCS, PT, SP, HS, LS, PL, LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, WM, WI, EA, DIR, VAR, KV, TK, TS, UW, LH, H];
const KEYGEN_O: &[OptSpec] = &[
  OptSpec::vl("out-secret", Some('s'), "path", "Secret key output"),
  OptSpec::vl("out-public", Some('p'), "path", "Public key output"),
  OptSpec::vl("role", None, "role", "Authorized key role").vals(&["wasm-plugin", "checkpoint", "root", "operational"]),
  OptSpec::vl("out-trust-store", None, "path", "Role-scoped postcard trust store output"),
  OptSpec::fl("force", Some('f'), "Overwrite existing keys"),
  H,
];
const VL_SIG: OptSpec = OptSpec::vl("sig", None, "path", "Detached checkpoint signature path");
const SCHEMA_O: &[OptSpec] = &[
  OptSpec::vl("service", None, "name", "Built-in service or wasm-manifest").vals(&["server", "http", "env", "template", "wasm-manifest"]),
  OptSpec::vl("schema", None, "path", "Custom plugin SchemaType JSON file"),
  OUT,
  H,
];
pub const CMD_SPECS: &[CmdSpec] = &[
  cmd("", &[], &[], "cordis [-C <dir>] <command> [options]", "Cordis CLI", ROOT_O),
  cmd("help", &["h"], &[], "cordis help [command]", "Display command help", &[H]),
  cmd("init", &[], &[], "cordis init [dir] [options]", "Initialize a Cordis project", SCAF_O),
  cmd("new", &["create"], &[], "cordis new [name] [options]", "Create a new Cordis project", SCAF_O),
  cmd("run", &["start"], &[], "cordis run [config] [options]", "Start a Cordis application", RUN_O),
  cmd("dev", &[], &[], "cordis dev [config] [options]", "Build, watch, and run in dev mode", DEV_O),
  cmd("build", &[], &[], "cordis build [config] [options]", "Build configured WASM plugins", &[BW, BR, PL, TG, WD, RL, JB, SK, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H]),
  cmd("info", &[], &[], "cordis info [config] [options]", "Show runtime and config summary", &[LL, MD, EF, NE, EP, NEP, CF, JS, GR, H]),
  cmd("check", &["validate"], &[], "cordis check [config] [options]", "Validate config & policies", &[WS, MD, EF, NE, EP, NEP, CF, JS, GR, H]),
  cmd("config", &[], &[], "cordis config [config] [options]", "Inspect resolved configuration", &[FMT, KY, OR, DF, RV, MD, EF, NE, EP, NEP, CF, H]),
  cmd("doctor", &[], &[], "cordis doctor [config] [options]", "Run env & integrity diagnostics", &[FX, DR, TG, WS, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H]),
  cmd("keygen", &[], &[], "cordis keygen [options]", "Generate ML-DSA-65 signing keypair", KEYGEN_O),
  cmd("sign-wasm", &[], &[], "cordis sign-wasm <wasm> --key <sk>", "Sign a WASM component", &[KEY, OUT, PNO, MNF, H]),
  cmd("sign-ledger", &[], &[], "cordis sign-ledger <ledger> --key <sk>", "Sign an integrity ledger", &[KEY, OUT, H]),
  cmd("verify-ledger", &[], &[], "cordis verify-ledger <ledger> [options]", "Verify integrity ledger & checkpoint", &[VL_SIG, TK, TS, H]),
  cmd("verify-wasm", &[], &[], "cordis verify-wasm <wasm> [options]", "Verify WASM signature", &[SG, TK, TS, PNE, MNF, H]),
  cmd("wit", &[], &["export"], "cordis wit [export] [options]", "Export plugin WIT contract", &[OptSpec::vl("version", Some('v'), "ver", "WIT contract version"), WD, OUT, H]),
  cmd("schema", &[], &[], "cordis schema [options]", "Export config JSON Schema", SCHEMA_O),
  cmd("manifest", &[], &["compile", "inspect", "validate"], "cordis manifest <compile|inspect|validate> <path>", "Manage manifests", &[OUT, JS, H]),
  cmd("completions", &["completion"], &["bash", "zsh", "fish", "powershell"], "cordis completions <shell>", "Generate shell completions", &[H]),
];
pub fn is_valid_external_subcommand_name(name: &str) -> bool {
  let bytes = name.as_bytes();
  (1..=64).contains(&bytes.len()) && bytes[0] != b'-' && bytes.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
pub fn validate_wasm_build_target(raw: &str) -> Result<&str, String> {
  ensure(!raw.is_empty(), || "WASM build target cannot be empty".to_owned())?;
  ensure(raw.len() <= 128, || format!("WASM build target `{raw}` exceeds maximum length (128)"))?;
  let ok = !raw.starts_with('-')
    && !raw.contains("..")
    && !raw.contains(['/', '\\', '\0'])
    && raw.as_bytes()[0].is_ascii_alphanumeric()
    && raw.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
  ensure(ok, || format!("invalid WASM build target `{raw}`: expected a valid Rust target triple such as `wasm32-wasip2`"))?;
  Ok(raw)
}
struct CmdOptIndex {
  by_long: FxHashMap<&'static str, u8>,
  by_short: [u8; 128],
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
          o.all_shorts().filter_map(|ch| usize::try_from(u32::from(ch)).ok().filter(|&b| b < 128)).for_each(|b| _ = (by_short[b] == u8::MAX).then(|| by_short[b] = idx));
        }
        CmdOptIndex { by_long, by_short }
      })
      .collect()
  });
  &OPT_INDICES[cmd_idx]
}
fn parse_bool_val(cmd: &str, lbl: &str, raw: &str) -> Result<bool, CliError> {
  let false = ["true", "1", "yes"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(true) };
  let false = ["false", "0", "no"].iter().any(|s| raw.eq_ignore_ascii_case(s)) else { return Ok(false) };
  Err(syn(cmd, format!("invalid boolean `{raw}` for `{lbl}` (expected one of: true, false)")))
}
fn apply_cwd(cwd: &mut Option<PathBuf>, raw: &str) -> Result<(), CliError> {
  ensure(!raw.is_empty(), || syn("", "global option `-C`/`--cwd` requires a non-empty directory path"))?;
  let p = PathBuf::from(raw);
  *cwd = Some(cwd.take().filter(|_| !p.is_absolute()).map_or_else(|| p.clone(), |prev| prev.join(&p)));
  Ok(())
}
fn take_opt_val<'a, S: AsRef<str>>(args: &'a [S], i: &mut usize, inline: Option<&'a str>, cmd: &str, err: impl FnOnce() -> String) -> Result<&'a str, CliError> {
  let (v, step) = if let Some(v) = inline { (v, 1) } else { (args.get(*i + 1).ok_or_else(|| syn(cmd, err()))?.as_ref(), 2) };
  *i += step;
  Ok(v)
}
#[inline(always)]
fn scan_short_cluster<'a>(body: &'a str, mut on_opt: impl FnMut(char, &'a str, Option<&'a str>) -> Result<bool, CliError>) -> Result<(), CliError> {
  for (byte_pos, ch) in body.char_indices() {
    let rem = &body[byte_pos + ch.len_utf8()..];
    let inl = rem.strip_prefix('=').or_else(|| (!rem.is_empty()).then_some(rem));
    if on_opt(ch, rem, inl)? {
      break;
    }
  }
  Ok(())
}
/// Pure single-pass O(N) extractor for global `-C <dir>` / `--cwd <dir>`, `-q` / `--quiet`,
/// `--verbose`, and `--color <auto|always|never>` flags before or after any subcommand (stopping at `--`).
pub fn extract_global_options(args: &[String]) -> Result<(GlobalOptions, Vec<String>), CliError> {
  let (mut globals, mut out, mut i) = (GlobalOptions::default(), Vec::with_capacity(args.len()), 0);
  let (mut active_cmd_idx, mut active_opt_idx, mut seen_cmd) = (None::<usize>, None::<&'static CmdOptIndex>, false);
  while i < args.len() {
    let tok = &args[i];
    let false = tok == "--" else {
      out.extend_from_slice(&args[i..]);
      break;
    };
    if !tok.starts_with('-') || tok == "-" {
      if !seen_cmd {
        let Some(ci) = cmd_index(tok) else {
          out.extend_from_slice(&args[i..]);
          break;
        };
        (seen_cmd, active_cmd_idx, active_opt_idx) = (true, Some(ci), Some(opt_index_for_idx(ci)));
      }
      _ = (out.push(tok.clone()), i += 1);
      continue;
    }
    let mut pass = |take_next: bool, i: &mut usize| {
      out.push(tok.clone());
      *i += if take_next && let Some(next) = args.get(*i + 1) { (out.push(next.clone()), 2).1 } else { 1 };
    };
    if let Some((name, inl)) = split_long_opt(tok) {
      match name {
        "cwd" => apply_cwd(&mut globals.cwd, take_opt_val(args, &mut i, inl, "", || "global option `-C`/`--cwd` requires a directory argument".into())?)?,
        "quiet" => (globals.quiet = inl.map_or(Ok(true), |v| parse_bool_val("", "--quiet", v))?, i += 1).0,
        "verbose" => (globals.verbose = inl.map_or(Ok(true), |v| parse_bool_val("", "--verbose", v))?, i += 1).0,
        "color" => {
          let v = take_opt_val(args, &mut i, inl, "", || "global option `--color` requires a value (expected one of: auto, always, never)".into())?;
          globals.color = ColorChoice::parse(v).map_err(|_| syn("", format_invalid_opt_value("--color", v, &["auto", "always", "never"])))?;
        }
        _ => {
          let takes_val = inl.is_none()
            && active_cmd_idx
              .zip(active_opt_idx)
              .and_then(|(ci, idx)| idx.by_long.get(name).map(|&oi| &CMD_SPECS[ci].options[usize::from(oi)]))
              .is_some_and(|o| !matches!(o.kind, OptKind::Bool | OptKind::OptionalValue(_)));
          pass(takes_val, &mut i);
        }
      }
      continue;
    }
    let (spec, idx, body) = (&CMD_SPECS[active_cmd_idx.unwrap_or(0)], active_opt_idx.unwrap_or_else(|| opt_index_for_idx(0)), &tok[1..]);
    let takes = |ch| idx.get_short(ch).is_some_and(|oi| !matches!(spec.options[oi].kind, OptKind::Bool | OptKind::OptionalValue(_)));
    if !body.as_bytes().iter().any(|&b| b == b'C' || b == b'q') {
      pass(body.char_indices().find(|&(_, ch)| takes(ch)).is_some_and(|(bp, ch)| bp + ch.len_utf8() == body.len()), &mut i);
      continue;
    }
    let (mut kept, mut take_next, mut consumed_next) = (String::new(), false, false);
    scan_short_cluster(body, |ch, rem, inl| {
      match ch {
        'C' => {
          let raw = match inl {
            Some(v) => v,
            None => (consumed_next = true, args.get(i + 1).ok_or_else(|| syn("", "global option `-C`/`--cwd` requires a directory argument"))?.as_str()).1,
          };
          apply_cwd(&mut globals.cwd, raw)?;
          return Ok(true);
        }
        'q' => globals.quiet = true,
        _ => {
          _ = (kept.is_empty().then(|| kept.push('-')), kept.push(ch));
          if takes(ch) {
            _ = (kept.push_str(rem), take_next = rem.is_empty() && args.get(i + 1).is_some());
            return Ok(true);
          }
        }
      }
      Ok(false)
    })?;
    (!kept.is_empty()).then(|| _ = (out.push(kept), take_next.then(|| args.get(i + 1).into_iter().for_each(|n| out.push(n.clone())))));
    i += usize::from(take_next || consumed_next) + 1;
  }
  Ok((globals, out))
}
fn levenshtein_bounded(a: &[char], b: &[char], cap: usize) -> usize {
  let (n, m) = (a.len(), b.len());
  if n.abs_diff(m) > cap {
    return cap + 1;
  }
  let (mut prev, mut curr) = ((0..=m).collect::<Vec<_>>(), vec![0; m + 1]);
  for (i, &ca) in a.iter().enumerate() {
    curr[0] = i + 1;
    let mut row_min = curr[0];
    for (j, &cb) in b.iter().enumerate() {
      curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + usize::from(ca != cb));
      row_min = row_min.min(curr[j + 1]);
    }
    if row_min > cap {
      return cap + 1;
    }
    std::mem::swap(&mut prev, &mut curr);
  }
  prev[m]
}
pub fn find_closest_match<'a>(input: &str, cands: &[&'a str]) -> Option<&'a str> {
  let (a, mut b, mut cap, mut best) = (input.chars().collect::<Vec<_>>(), Vec::new(), (input.len() / 2).clamp(1, 3), None::<(usize, &'a str)>);
  for &c in cands {
    b.clear();
    b.extend(c.chars());
    let d = levenshtein_bounded(&a, &b, cap);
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
  match o.short {
    Some(c) => _ = (write!(buf, "-{c}, "), o.short_aliases.iter().for_each(|a| _ = write!(buf, "-{a}, "))),
    None => buf.push_str("    "),
  }
  let _ = write!(buf, "--{}", o.long);
  match o.kind {
    OptKind::Value(m) | OptKind::Multi(m) => _ = write!(buf, " <{m}>"),
    OptKind::OptionalValue(m) => _ = write!(buf, "[=<{m}>]"),
    OptKind::Bool => {}
  }
  let _ = write!(buf, "{:pad$} {}", "", o.desc, pad = 28usize.saturating_sub(buf.len() - col_start));
  (!o.values.is_empty()).then(|| _ = write!(buf, " [possible values: {}]", o.values.join(", ")));
  buf.push('\n');
}
pub fn show_command_list() -> String {
  static CACHE: LazyLock<String> = LazyLock::new(|| {
    let mut out = String::with_capacity(1536);
    let _ = write!(out, "Cordis CLI v{CORDIS_VERSION}\n\nUsage:\n  {}\n\nGlobal options:\n", CMD_SPECS[0].usage);
    ROOT_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
    out.push_str("\nCommands:\n");
    CMD_SPECS[1..].iter().for_each(|s| _ = writeln!(out, "  {:<14} {}", s.name, s.desc));
    out
  });
  CACHE.clone()
}
pub(crate) const SUBCMD_GLOBAL_O: &[OptSpec] = &[ROOT_O[1], ROOT_O[2], ROOT_O[3], ROOT_O[4]];
fn resolve_subcommand_help(spec: &CmdSpec, sub: &str) -> Option<(&'static str, String)> {
  match (spec.name, sub) {
    ("manifest", "compile") => Some(("Compile a JSON, YAML, or compiled postcard WASM manifest into postcard binary format", "cordis manifest compile <path> [--out <path>]".into())),
    ("manifest", "inspect") => Some(("Inspect a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest inspect <path> [--json]".into())),
    ("manifest", "validate") => Some(("Validate a JSON, YAML, or compiled postcard WASM manifest", "cordis manifest validate <path> [--json]".into())),
    ("wit", "export") => Some(("Export plugin WIT contract", "cordis wit export [options]".into())),
    ("completions", s) => Shell::parse(s).ok().map(|sh| ("Generate shell completions", format!("cordis completions {}", sh.as_str()))),
    _ => spec.subcommands.contains(&sub).then(|| (spec.desc, format!("cordis {} {sub} [options]", spec.name))),
  }
}
fn render_help_body(desc: &str, usage: &str, aliases: &[&str], subcommands: &[&str], options: &[OptSpec]) -> String {
  let mut out = String::with_capacity(256 + options.len() * 64);
  let _ = write!(out, "{desc}\n\nUsage:\n  {usage}\n");
  (!aliases.is_empty()).then(|| _ = writeln!(out, "\nAliases: {}", aliases.join(", ")));
  (!subcommands.is_empty()).then(|| _ = (out.push_str("\nSubcommands:\n"), subcommands.iter().for_each(|sc| _ = writeln!(out, "  {sc}"))));
  (!options.is_empty()).then(|| _ = (out.push_str("\nOptions:\n"), options.iter().for_each(|o| fmt_opt_into(&mut out, o))));
  out.push_str("\nGlobal options:\n");
  SUBCMD_GLOBAL_O.iter().for_each(|o| fmt_opt_into(&mut out, o));
  out
}
pub fn show_command_help(name: &str) -> Option<String> {
  static HELP_CACHE: LazyLock<Vec<String>> = LazyLock::new(|| CMD_SPECS.iter().map(|s| render_help_body(s.desc, s.usage, s.aliases, s.subcommands, s.options)).collect());
  let mut parts = name.split_whitespace();
  let Some(cmd) = parts.next() else { return Some(show_command_list()) };
  let (ci, sub) = (cmd_index(cmd)?, parts.next());
  let None = parts.next() else { return None };
  let Some(sub) = sub else { return Some(HELP_CACHE[ci].clone()) };
  let s = &CMD_SPECS[ci];
  let (d, u) = resolve_subcommand_help(s, sub)?;
  Some(render_help_body(d, &u, &[], &[], s.options))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn validate_open_path(raw: &str) -> Result<&str, String> {
  ensure(!raw.chars().any(char::is_control), || "invalid `--open` path: control characters and NUL bytes are not allowed".to_owned())?;
  let (trimmed, inv) = (raw.trim(), |msg: &str| format!("invalid `--open` path `{raw}`: {msg}"));
  let false = trimmed.is_empty() else { return Ok(trimmed) };
  ensure(!trimmed.chars().any(char::is_whitespace), || inv("whitespace is not allowed"))?;
  ensure(!trimmed.contains('\\'), || inv("backslashes are not allowed"))?;
  ensure(!(trimmed.contains("://") || trimmed.starts_with("//") || trimmed.split(['/', '?', '#']).next().is_some_and(|seg| seg.contains(':'))), || inv("expected a relative path"))?;
  Ok(trimmed)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod rt {
  use super::*;
  const MAX_CMD_OPTS: usize = 48;
  struct Parsed<'a> {
    idx: &'static CmdOptIndex,
    pos: Vec<&'a str>,
    flags: u64,
    set_vals: u64,
    last: [Option<&'a str>; MAX_CMD_OPTS],
    multi: Vec<(u8, &'a str)>,
  }
  impl<'a> Parsed<'a> {
    fn new(idx: &'static CmdOptIndex) -> Self {
      Self { idx, pos: Vec::new(), flags: 0, set_vals: 0, last: [None; MAX_CMD_OPTS], multi: Vec::new() }
    }
    #[inline]
    fn set_flag_idx(&mut self, oi: usize, v: bool) {
      (oi < 64).then(|| if v { self.flags |= 1u64 << oi } else { self.flags &= !(1u64 << oi) });
    }
    #[inline]
    fn push_val_idx(&mut self, oi: usize, is_multi: bool, v: &'a str) {
      _ = ((oi < MAX_CMD_OPTS).then(|| (self.last[oi] = Some(v), self.set_vals |= 1u64 << oi)), is_multi.then(|| self.multi.push((oi as u8, v))));
    }
    #[inline]
    fn fl(&self, k: &str) -> bool {
      self.flags != 0 && self.idx.by_long.get(k).is_some_and(|&oi| (self.flags & (1u64 << oi)) != 0)
    }
    #[inline]
    fn opt(&self, k: &str) -> Option<&'a str> {
      (self.set_vals != 0).then(|| self.idx.by_long.get(k).and_then(|&oi| self.last.get(usize::from(oi)).copied().flatten())).flatten()
    }
    #[inline]
    fn sopt(&self, k: &str) -> Option<String> {
      self.opt(k).map(str::to_owned)
    }
    fn vals_iter<'b>(&'b self, k: &str) -> impl Iterator<Item = &'a str> + 'b {
      let t = (!self.multi.is_empty()).then(|| self.idx.by_long.get(k).copied()).flatten();
      self.multi.iter().filter_map(move |&(oi, v)| (t == Some(oi)).then_some(v))
    }
    fn list(&self, k: &str) -> Vec<String> {
      if self.multi.is_empty() { Vec::new() } else { self.vals_iter(k).map(str::to_owned).collect() }
    }
    fn req(&self, c: &str, i: usize, m: &str) -> Result<String, CliError> {
      self.pos.get(i).copied().map(str::to_owned).ok_or_else(|| syn(c, m))
    }
    fn wasm(&self, c: &str, mut base: Vec<String>) -> Result<Vec<String>, CliError> {
      self.vals_iter("wasm").try_for_each(|w| validate_wasm_plugin_path(w).map(|_| base.push(w.to_owned())).map_err(|e| syn(c, e.to_string())))?;
      Ok(base)
    }
    fn trust_keys(&self, mut base: Vec<String>) -> Vec<String> {
      base.extend(self.vals_iter("trust-key").chain(self.vals_iter("trust-store")).map(str::to_owned));
      base
    }
    fn env(&self, c: &str) -> Result<EnvLoadOptions, CliError> {
      let (no_prefix, raw_prefix) = (self.fl("no-env-prefix"), self.opt("env-prefix").map(str::trim));
      ensure(!(no_prefix && raw_prefix.is_some_and(|s| !s.is_empty())), || syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"))?;
      let env_prefix = if no_prefix { None } else { raw_prefix.map_or_else(|| Some(DEFAULT_ENV_PREFIX.to_owned()), |p| (!p.is_empty()).then(|| p.to_owned())) };
      Ok(EnvLoadOptions { mode: self.sopt("mode"), env_files: self.list("env-file"), no_env: self.fl("no-env"), env_prefix })
    }
    fn merge_overrides(&self, mut base: Vec<(String, String)>, c: &str) -> Result<Vec<(String, String)>, CliError> {
      for raw in self.vals_iter("config") {
        let (k, v) = raw.split_once('=').ok_or_else(|| syn(c, format!("invalid `--config` override `{raw}`: expected `KEY=VALUE`")))?;
        let key = k.trim();
        ensure(!key.is_empty(), || syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")))?;
        base.push((key.to_owned(), v.to_owned()));
      }
      Ok(base)
    }
    fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
      let target = validate_wasm_build_target(self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET)).map_err(|e| syn(c, e))?.to_owned();
      let world = self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?;
      let jobs = self.opt("jobs").map(|j| posint(c, "jobs", j)).transpose()?;
      Ok(BuildRunOptions { target, world, release: self.fl("release"), jobs, sign_key: self.sopt("sign-key") })
    }
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum GraphFormat {
    Dot,
    Mermaid,
    Postcard,
  }
  impl_cli_enum!(GraphFormat, "unsupported graph format", [(Dot, "dot", ["dot", "graphviz"]), (Mermaid, "mermaid", ["mermaid", "mmd"]), (Postcard, "postcard", ["postcard"])]);
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
  pub enum ConfigFormat {
    #[default]
    Yaml,
    Json,
    Postcard,
  }
  impl_cli_enum!(ConfigFormat, "unsupported config format", [(Yaml, "yaml", ["yaml", "yml"]), (Json, "json", ["json"]), (Postcard, "postcard", ["postcard"])]);
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
  #[serde(rename_all = "kebab-case")]
  pub enum KeygenRole {
    #[default]
    Operational,
    WasmPlugin,
    Checkpoint,
    Root,
  }
  impl_cli_enum!(
    KeygenRole,
    "unsupported key role",
    [(Operational, "operational", ["operational"]), (WasmPlugin, "wasm-plugin", ["wasm-plugin"]), (Checkpoint, "checkpoint", ["checkpoint"]), (Root, "root", ["root"])]
  );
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
    pub plugins: Vec<String>,
    pub skip_build: bool,
    pub debounce_ms: u64,
    pub hmr_port: u16,
    pub hmr_port_explicit: bool,
    pub no_hmr: bool,
    pub strict_port: bool,
    pub open: Option<String>,
    pub clear_screen: bool,
    pub env: EnvLoadOptions,
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct BuildOptions {
    pub path: String,
    pub build: BuildRunOptions,
    pub env: EnvLoadOptions,
    pub config_overrides: Vec<(String, String)>,
    pub plugins: Vec<String>,
    pub trust_keys: Vec<String>,
    pub allow_unsigned_wasm: bool,
    pub json: bool,
    pub watch: bool,
    pub run: bool,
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
    pub target: Option<String>,
    pub extra_plugins: Vec<String>,
    pub trust_keys: Vec<String>,
    pub allow_unsigned_wasm: bool,
    pub env: EnvLoadOptions,
    pub config_overrides: Vec<(String, String)>,
    pub json: bool,
    pub fix: bool,
    pub dry_run: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct KeygenOptions {
    pub out_secret: String,
    pub out_public: String,
    pub role: KeygenRole,
    pub out_trust_store: Option<String>,
    pub force: bool,
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct SignWasmOptions {
    pub wasm_path: String,
    pub secret_key_path: String,
    pub out_path: Option<String>,
    pub plugin_name: Option<String>,
    pub manifest_path: Option<String>,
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
    pub manifest_path: Option<String>,
  }
  impl Default for DevOptions {
    fn default() -> Self {
      Self {
        config: Default::default(),
        build: Default::default(),
        plugins: vec![],
        skip_build: false,
        debounce_ms: DEFAULT_DEV_DEBOUNCE_MS,
        hmr_port: DEFAULT_DEV_HMR_PORT,
        hmr_port_explicit: false,
        no_hmr: false,
        strict_port: false,
        open: None,
        clear_screen: true,
        env: Default::default(),
      }
    }
  }
  impl Default for BuildOptions {
    fn default() -> Self {
      Self {
        path: crate::DEFAULT_CONFIG_PATH.into(),
        build: Default::default(),
        env: Default::default(),
        config_overrides: vec![],
        plugins: vec![],
        trust_keys: vec![],
        allow_unsigned_wasm: false,
        json: false,
        watch: false,
        run: false,
      }
    }
  }
  impl Default for DoctorOptions {
    fn default() -> Self {
      Self {
        path: crate::DEFAULT_CONFIG_PATH.into(),
        target: None,
        extra_plugins: vec![],
        trust_keys: vec![],
        allow_unsigned_wasm: false,
        env: Default::default(),
        config_overrides: vec![],
        json: false,
        fix: false,
        dry_run: false,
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
    ListCommands,
    External { name: String, args: Vec<String> },
  }
  pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
    parse_args_impl(args, base)
  }
  fn parse_args_impl<S: AsRef<str>>(args: &[S], base: WorkerConfig) -> Result<CliAction, CliError> {
    let Some(first) = args.first().map(AsRef::as_ref) else { return Ok(CliAction::Output(show_command_list())) };
    if first.starts_with('-') && first != "-" {
      let p = parse_for_spec(0, args)?;
      let false = p.fl("help") else { return Ok(CliAction::Output(show_command_list())) };
      let false = p.fl("version") else { return Ok(CliAction::Output(format!("cordis {CORDIS_VERSION}"))) };
      let false = p.fl("list") else { return Ok(CliAction::ListCommands) };
      return if p.pos.is_empty() { Ok(CliAction::None) } else { parse_args_impl(&p.pos, base) };
    }
    let Some(ci) = cmd_index(first) else {
      if is_valid_external_subcommand_name(first) {
        return Ok(CliAction::External { name: first.to_owned(), args: args[1..].iter().map(|s| s.as_ref().to_owned()).collect() });
      }
      return Err(unknown_cmd_err("", first));
    };
    let (spec, p) = (&CMD_SPECS[ci], parse_for_spec(ci, &args[1..])?);
    let false = p.fl("help") else {
      return Ok(CliAction::Output(p.pos.first().and_then(|sub| show_command_help(&format!("{} {sub}", spec.name))).or_else(|| show_command_help(spec.name)).unwrap_or_else(show_command_list)));
    };
    let (c, path, graph, req_key) = (
      spec.name,
      || p.pos.first().copied().unwrap_or(&base.path).to_owned(),
      || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(spec.name, e))).transpose(),
      || p.sopt("key").ok_or_else(|| syn(spec.name, "missing required `--key <path>`")),
    );
    let max_p = if matches!(c, "keygen" | "schema") { 0 } else { 1 + usize::from(matches!(c, "manifest" | "help")) };
    ensure(p.pos.len() <= max_p, || syn(c, format!("unexpected argument `{}`", p.pos[max_p])))?;
    match c {
      "help" => match p.pos.as_slice() {
        [] => Ok(CliAction::Output(show_command_list())),
        [cmd] => show_command_help(cmd).map(CliAction::Output).ok_or_else(|| unknown_cmd_err(c, cmd)),
        [cmd, sub] => {
          let t = find_command(cmd).ok_or_else(|| unknown_cmd_err(c, cmd))?;
          show_command_help(&format!("{cmd} {sub}")).map(CliAction::Output).ok_or_else(|| {
            let msg = if t.subcommands.is_empty() {
              format!("command `{}` has no subcommands (unexpected argument `{sub}`)", t.name)
            } else {
              format_invalid_choice(&format!("unknown {} subcommand", t.name), sub, t.subcommands, "")
            };
            syn(c, msg)
          })
        }
        _ => Err(syn(c, format!("unexpected argument `{}`", p.pos[2]))),
      },
      "init" | "new" => {
        let (forced, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
        ensure(!(forced && ignore_existing), || syn(c, "cannot use `--force` and `--ignore-existing` together"))?;
        let project = p.pos.first().copied().map(str::to_owned).or_else(|| (c == "init").then(|| ".".into()));
        let o = CreateArgs { project, template: p.sopt("template"), yes: p.fl("yes"), forced, ignore_existing, git: p.fl("git"), dry_run: p.fl("dry-run") };
        Ok(if c == "init" { CliAction::Init(o) } else { CliAction::New(o) })
      }
      "run" => {
        let env = p.env(c)?;
        let mut config = apply_worker(c, &p, base)?;
        config.env = env.clone();
        Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
      }
      "dev" => {
        let (env, mut config) = (p.env(c)?, apply_worker(c, &p, base)?);
        (config.watch, config.env) = (true, env.clone());
        let debounce_ms = p.opt("debounce").map_or(Ok(DEFAULT_DEV_DEBOUNCE_MS), |v| v.parse().map_err(|_| syn(c, format!("invalid debounce `{v}`"))))?;
        let hmr_opt = p.opt("hmr-port");
        let hmr_port = hmr_opt.map_or(Ok(DEFAULT_DEV_HMR_PORT), |v| v.parse().map_err(|_| syn(c, format!("invalid hmr-port `{v}`"))))?;
        let no_clear = p.fl("no-clear-screen");
        ensure(!(p.fl("clear-screen") && no_clear), || syn(c, "cannot use `--clear-screen` and `--no-clear-screen` together"))?;
        let open = p.fl("open").then(|| validate_open_path(p.opt("open").unwrap_or("")).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
        let (build, plugins, skip_build, no_hmr, strict_port) = (p.build_opts(c)?, p.list("plugin"), p.fl("skip-build"), p.fl("no-hmr"), p.fl("strict-port"));
        Ok(CliAction::Dev(Box::new(DevOptions {
          config,
          build,
          plugins,
          skip_build,
          debounce_ms,
          hmr_port,
          hmr_port_explicit: hmr_opt.is_some(),
          no_hmr,
          strict_port,
          open,
          clear_screen: !no_clear,
          env,
        })))
      }
      "build" => {
        let (json, watch, run) = (p.fl("json"), p.fl("watch"), p.fl("run"));
        ensure(!(json && watch && run), || syn(c, "cannot use `--json` with `--watch` and `--run` together"))?;
        let (path, env, build, config_overrides, plugins, trust_keys) =
          (path(), p.env(c)?, p.build_opts(c)?, p.merge_overrides(base.config_overrides, c)?, p.list("plugin"), p.trust_keys(base.trust_keys));
        Ok(CliAction::Build(BuildOptions { path, build, env, config_overrides, plugins, trust_keys, allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"), json, watch, run }))
      }
      "info" => {
        let (config_path, env, log_level, config_overrides, graph) = (path(), p.env(c)?, p.sopt("log-level").or(base.log_level), p.merge_overrides(base.config_overrides, c)?, graph()?);
        Ok(CliAction::Info(InfoOptions { config_path, log_level, env, config_overrides, json: p.fl("json"), graph }))
      }
      "check" => {
        let (path, env, extra_plugins, config_overrides, graph) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.merge_overrides(base.config_overrides, c)?, graph()?);
        Ok(CliAction::Check(CheckOptions { path, extra_plugins, env, config_overrides, json: p.fl("json"), graph }))
      }
      "config" => {
        let (path, env, config_overrides) = (path(), p.env(c)?, p.merge_overrides(base.config_overrides, c)?);
        let format = p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
        Ok(CliAction::Config(ConfigOptions { path, env, config_overrides, format, key: p.sopt("key"), origins: p.fl("origins"), diff: p.sopt("diff"), reveal: p.fl("reveal") }))
      }
      "doctor" => {
        let (fix, dry_run, json, allow_unsigned_wasm) = (p.fl("fix"), p.fl("dry-run"), p.fl("json"), base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"));
        ensure(!dry_run || fix, || syn(c, "`--dry-run` requires `--fix`"))?;
        let target = p.opt("target").map(|t| validate_wasm_build_target(t).map(str::to_owned).map_err(|e| syn(c, e))).transpose()?;
        let (path, env, extra_plugins, trust_keys, config_overrides) = (path(), p.env(c)?, p.wasm(c, base.wasm_plugins)?, p.trust_keys(base.trust_keys), p.merge_overrides(base.config_overrides, c)?);
        Ok(CliAction::Doctor(DoctorOptions { path, target, extra_plugins, trust_keys, allow_unsigned_wasm, env, config_overrides, json, fix, dry_run }))
      }
      "keygen" => {
        let role = p.opt("role").map(|r| KeygenRole::parse(r).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
        let (out_secret, out_public) = (p.opt("out-secret").unwrap_or(DEFAULT_SECRET_KEY_PATH).into(), p.opt("out-public").unwrap_or(DEFAULT_PUBLIC_KEY_PATH).into());
        Ok(CliAction::Keygen(KeygenOptions { out_secret, out_public, role, out_trust_store: p.sopt("out-trust-store"), force: p.fl("force") }))
      }
      "sign-wasm" => {
        let (wasm_path, secret_key_path) = (p.req(c, 0, "missing required <wasm> path")?, req_key()?);
        Ok(CliAction::SignWasm(SignWasmOptions { wasm_path, secret_key_path, out_path: p.sopt("out"), plugin_name: p.sopt("plugin-name"), manifest_path: p.sopt("manifest") }))
      }
      "sign-ledger" => Ok(CliAction::SignLedger(SignLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, secret_key_path: req_key()?, out_path: p.sopt("out") })),
      "verify-ledger" => {
        Ok(CliAction::VerifyLedger(VerifyLedgerOptions { ledger_path: p.req(c, 0, "missing required <ledger> path")?, sig_path: p.sopt("sig"), trust_keys: p.trust_keys(Vec::new()) }))
      }
      "verify-wasm" => {
        let wasm_path = p.req(c, 0, "missing required <wasm> path")?;
        Ok(CliAction::VerifyWasm(VerifyWasmOptions { wasm_path, sig_path: p.sopt("sig"), trust_keys: p.trust_keys(Vec::new()), plugin_name: p.sopt("plugin-name"), manifest_path: p.sopt("manifest") }))
      }
      "wit" => {
        ensure(p.pos.first().is_none_or(|&sub| sub == "export"), || syn(c, format_invalid_choice("unknown wit subcommand", p.pos[0], spec.subcommands, "")))?;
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
  pub fn unknown_cmd_err(ctx: &str, cmd: &str) -> CliError {
    syn(ctx, format_invalid_choice("unknown command", cmd, &CMD_SPECS[1..].iter().map(|s| s.name).collect::<Vec<_>>(), ""))
  }
  fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    if !meta.is_file() {
      return false;
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
      true
    }
  }
  #[cfg(windows)]
  fn pathext_entries() -> Vec<String> {
    let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    raw.split(';').map(str::trim).filter(|e| !e.is_empty()).map(str::to_ascii_lowercase).collect()
  }
  pub fn find_external_subcommand_in_path(name: &str, path_env: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    if !is_valid_external_subcommand_name(name) {
      return None;
    }
    let path_env = path_env?;
    let bin = format!("cordis-{name}");
    #[cfg(windows)]
    let exts = pathext_entries();
    for dir in std::env::split_paths(path_env).filter(|d| !d.as_os_str().is_empty()) {
      #[cfg(windows)]
      {
        for ext in &exts {
          let cand = dir.join(format!("{bin}{ext}"));
          if is_executable_file(&cand) {
            return Some(cand);
          }
        }
      }
      #[cfg(not(windows))]
      {
        let cand = dir.join(&bin);
        if is_executable_file(&cand) {
          return Some(cand);
        }
      }
    }
    None
  }
  pub fn find_external_subcommand(name: &str) -> Option<PathBuf> {
    find_external_subcommand_in_path(name, std::env::var_os("PATH").as_deref())
  }
  pub fn list_external_subcommands_in_path(path_env: Option<&std::ffi::OsStr>) -> Vec<String> {
    let Some(path_env) = path_env else { return Vec::new() };
    let mut found = std::collections::BTreeSet::new();
    #[cfg(windows)]
    let exts = pathext_entries();
    for dir in std::env::split_paths(path_env).filter(|d| !d.as_os_str().is_empty()) {
      let Ok(entries) = std::fs::read_dir(&dir) else { continue };
      for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(fname) = fname.to_str() else { continue };
        #[cfg(windows)]
        let stem = {
          let lower = fname.to_ascii_lowercase();
          let Some(ext) = exts.iter().find(|e| lower.ends_with(e.as_str())) else { continue };
          &fname[..fname.len() - ext.len()]
        };
        #[cfg(not(windows))]
        let stem = fname;
        let Some(sub) = stem.strip_prefix("cordis-") else { continue };
        if is_valid_external_subcommand_name(sub) && cmd_index(sub).is_none() && is_executable_file(&entry.path()) {
          found.insert(sub.to_owned());
        }
      }
    }
    found.into_iter().collect()
  }
  pub fn list_external_subcommands() -> Vec<String> {
    list_external_subcommands_in_path(std::env::var_os("PATH").as_deref())
  }
  pub fn format_installed_commands(external: &[String]) -> String {
    let mut out = String::with_capacity(1024 + external.len() * 24);
    out.push_str("Installed Commands:\n");
    for s in &CMD_SPECS[1..] {
      let _ = writeln!(out, "  {:<14} {}", s.name, s.desc);
    }
    for name in external {
      let _ = writeln!(out, "  {name}");
    }
    out
  }
  fn format_invalid_choice(subject: &str, input: &str, valid: &[&str], prefix: &str) -> String {
    format!("{subject} `{input}` (expected one of: {}).{}", valid.join(", "), format_did_you_mean(input, valid, prefix))
  }
  fn posint(cmd: &str, flag: &str, raw: &str) -> Result<usize, CliError> {
    match raw.parse::<usize>() {
      Ok(v) if v > 0 => Ok(v),
      Ok(_) => Err(syn(cmd, format!("`--{flag}` must be greater than zero"))),
      Err(_) => Err(syn(cmd, format!("invalid positive integer `{raw}` for `--{flag}`"))),
    }
  }
  fn parse_for_spec<'a, S: AsRef<str>>(cmd_idx: usize, args: &'a [S]) -> Result<Parsed<'a>, CliError> {
    let (spec, idx) = (&CMD_SPECS[cmd_idx], opt_index_for_idx(cmd_idx));
    let (mut p, mut i, mut end) = (Parsed::new(idx), 0, false);
    while i < args.len() {
      let tok = args[i].as_ref();
      if end || !tok.starts_with('-') || tok == "-" {
        _ = (p.pos.push(tok), i += 1);
        continue;
      }
      if tok == "--" {
        (end, i) = (true, i + 1);
        continue;
      }
      let (oi, opt, inline, short_ch) = if let Some((name, inl)) = split_long_opt(tok) {
        let Some(&oi) = idx.by_long.get(name) else {
          let ns: Vec<&str> = spec.options.iter().map(|o| o.long).collect();
          let h = find_closest_match(name, &ns).map_or_else(String::new, |m| format!(" (did you mean `--{m}`?)"));
          let valid: Vec<String> = ns.iter().map(|n| format!("--{n}")).collect();
          return Err(syn(spec.name, format!("unknown option `--{name}`{h} (valid options: {})", valid.join(", "))));
        };
        (usize::from(oi), &spec.options[usize::from(oi)], inl, None)
      } else {
        let mut found_val = None;
        scan_short_cluster(&tok[1..], |ch, _, inl| {
          let Some(oi) = idx.get_short(ch) else {
            let shorts: Vec<String> = spec.options.iter().flat_map(|o| o.all_shorts().map(|c| format!("-{c}"))).collect();
            let msg = if shorts.is_empty() { format!("unknown option `-{ch}`") } else { format!("unknown option `-{ch}` (valid short options: {})", shorts.join(", ")) };
            return Err(syn(spec.name, msg));
          };
          let o = &spec.options[oi];
          if matches!(o.kind, OptKind::Bool | OptKind::OptionalValue(_)) { (p.set_flag_idx(oi, true), Ok(false)).1 } else { (found_val = Some((oi, o, inl, Some(ch))), Ok(true)).1 }
        })?;
        let Some(val_opt) = found_val else {
          i += 1;
          continue;
        };
        val_opt
      };
      let lbl = || short_ch.map_or_else(|| format!("--{}", opt.long), |c| format!("-{c}"));
      match opt.kind {
        OptKind::Bool => _ = (p.set_flag_idx(oi, inline.map_or(Ok(true), |raw| parse_bool_val(spec.name, &lbl(), raw))?), i += 1),
        OptKind::OptionalValue(_) => {
          p.set_flag_idx(oi, true);
          if let Some(v) = inline {
            p.push_val_idx(oi, false, v);
            i += 1;
          } else if opt.long == "host"
            && let Some(next) = args.get(i + 1).map(AsRef::as_ref)
            && !next.starts_with('-')
            && !looks_like_config_path(next)
          {
            p.push_val_idx(oi, false, next);
            i += 2;
          } else {
            i += 1;
          }
        }
        OptKind::Value(_) | OptKind::Multi(_) => {
          let v = take_opt_val(args, &mut i, inline, spec.name, || format!("option `{}` requires a value", lbl()))?;
          if opt.long == "log-level" && (v.contains(',') || v.contains('=')) {
            validate_log_level_directive(v).map_err(|e| syn(spec.name, format!("invalid log level `{v}`: {e}")))?;
          } else {
            ensure(opt.values.is_empty() || opt.values.iter().chain(opt.value_aliases.iter()).any(|&a| a.eq_ignore_ascii_case(v)), || syn(spec.name, format_invalid_opt_value(&lbl(), v, opt.values)))?;
          }
          p.push_val_idx(oi, matches!(opt.kind, OptKind::Multi(_)), v);
        }
      }
    }
    Ok(p)
  }
  fn parse_listen_addr(cmd: &str, raw: &str) -> Result<(String, u16), CliError> {
    let t = raw.trim();
    let (host, port_str) = if let Some(rest) = t.strip_prefix('[') {
      rest.split_once("]:").ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `[host]:port`")))?
    } else {
      let (h, p) = t.rsplit_once(':').ok_or_else(|| syn(cmd, format!("invalid `--listen` address `{raw}`: expected `host:port`")))?;
      ensure(!h.contains(':'), || syn(cmd, format!("invalid `--listen` address `{raw}`: wrap IPv6 addresses in brackets like `[::1]:8080`")))?;
      (h, p)
    };
    let host = host.trim();
    ensure(!host.is_empty(), || syn(cmd, format!("invalid `--listen` address `{raw}`: host cannot be empty")))?;
    let port = port_str.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--listen` port `{port_str}` in `{raw}`")))?;
    Ok((host.to_owned(), port))
  }
  fn looks_like_config_path(s: &str) -> bool {
    s.contains(['/', '\\']) || s.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
  }
  fn apply_bind_overrides(cmd: &str, p: &Parsed<'_>, overrides: &mut Vec<(String, String)>) -> Result<(), CliError> {
    if let Some((host, port)) = p.opt("listen").map(|raw| parse_listen_addr(cmd, raw)).transpose()? {
      overrides.extend([("server.host".to_owned(), host), ("server.port".to_owned(), port.to_string())]);
    }
    if p.fl("host") {
      let host = match p.opt("host") {
        Some(raw) => {
          let trimmed = raw.trim();
          ensure(!trimmed.is_empty(), || syn(cmd, "`--host` cannot be empty"))?;
          trimmed
        }
        None => "0.0.0.0",
      };
      overrides.push(("server.host".to_owned(), host.to_owned()));
    }
    if let Some(raw) = p.opt("port") {
      overrides.push(("server.port".to_owned(), raw.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--port` `{raw}`: expected 0..=65535")))?.to_string()));
    }
    Ok(())
  }
  fn parse_variable_file(cmd: &str, path_raw: &str, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
    let trimmed = path_raw.trim();
    ensure(!trimmed.is_empty(), || syn(cmd, "invalid `--variable` file spec: path cannot be empty"))?;
    let path = std::path::Path::new(trimmed);
    let text = crate::read_bounded_string(path, crate::MAX_CONFIG_FILE_BYTES).map_err(|e| CliError::Runtime(format!("read `--variable` file `{trimmed}`: {e}")))?;
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    #[cfg(any(feature = "json", feature = "builder"))]
    let mut emit_kv = |fmt: &str, k: String, v: Option<String>| -> Result<(), CliError> {
      let s = v.ok_or_else(|| syn(cmd, format!("invalid {fmt} in `--variable` file `{trimmed}`: expected scalar value for `{k}`")))?;
      ensure(!k.trim().is_empty(), || syn(cmd, format!("`--variable` file `{trimmed}` contains an empty key")))?;
      (out.push((k.trim().to_owned(), s)), Ok(())).1
    };
    #[cfg(not(any(feature = "json", feature = "builder")))]
    let _ = (&text, &out);
    match ext.to_ascii_lowercase().as_str() {
      "json" => {
        #[cfg(feature = "json")]
        return serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&text)
          .map_err(|e| syn(cmd, format!("invalid JSON in `--variable` file `{trimmed}`: {e}")))?
          .into_iter()
          .try_for_each(|(k, v)| {
            emit_kv(
              "JSON",
              k,
              match v {
                serde_json::Value::Null | serde_json::Value::Array(_) | serde_json::Value::Object(_) => None,
                serde_json::Value::String(s) => Some(s),
                o => Some(o.to_string()),
              },
            )
          });
        #[cfg(not(feature = "json"))]
        Err(syn(cmd, format!("`--variable` JSON file `{trimmed}` requires the `json` feature")))
      }
      "toml" => {
        #[cfg(feature = "builder")]
        return toml::from_str::<toml::Table>(&text).map_err(|e| syn(cmd, format!("invalid TOML in `--variable` file `{trimmed}`: {e}")))?.into_iter().try_for_each(|(k, v)| {
          emit_kv(
            "TOML",
            k,
            match v {
              toml::Value::Array(_) | toml::Value::Table(_) => None,
              toml::Value::String(s) => Some(s),
              o => Some(o.to_string()),
            },
          )
        });
        #[cfg(not(feature = "builder"))]
        Err(syn(cmd, format!("`--variable` TOML file `{trimmed}` requires the `builder` feature")))
      }
      _ => Err(syn(cmd, format!("unsupported `--variable` file `{trimmed}`: expected `.json` or `.toml`"))),
    }
  }
  fn parse_variable_specs<'a>(cmd: &str, raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<(String, String)>) -> Result<(), CliError> {
    for raw in raw_specs {
      if let Some(file_path) = raw.strip_prefix('@') {
        parse_variable_file(cmd, file_path, out)?;
        continue;
      }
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
    Ok(())
  }
  pub(crate) fn normalize_wasi_guest_path(path: &str) -> String {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect();
    if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
  }
  fn validate_log_level_directive(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let false = matches!(trimmed, "trace" | "debug" | "info" | "warn" | "error" | "silent") else { return Ok(trimmed.to_owned()) };
    cordis_logger::LogLevelFilter::parse_strict(trimmed)?;
    Ok(if !trimmed.contains(',') && !trimmed.contains('=') { trimmed.to_ascii_lowercase() } else { trimmed.to_owned() })
  }
  fn parse_wasi_dir_specs<'a>(cmd: &str, mut raw_specs: impl Iterator<Item = &'a str>, out: &mut Vec<WasmWasiPreopenDir>) -> Result<(), CliError> {
    let Some(first) = raw_specs.next() else { return Ok(()) };
    let mut seen: cordis_integrity::FxHashSet<String> = out.iter().map(|d| normalize_wasi_guest_path(&d.guest_path)).collect();
    for raw in std::iter::once(first).chain(raw_specs) {
      let dir = parse_wasi_dir_spec(raw).map_err(|e| syn(cmd, e))?;
      ensure(seen.insert(normalize_wasi_guest_path(&dir.guest_path)), || syn(cmd, format!("duplicate `--dir` guest path `{}`", dir.guest_path)))?;
      out.push(dir);
    }
    Ok(())
  }
  pub(crate) fn validate_wasi_dir_paths<'a>(host: &'a str, guest: &'a str, raw: Option<&str>) -> Result<(&'a str, &'a str), String> {
    let (host, guest) = (host.trim(), guest.trim());
    let fmt = |msg: String| raw.map_or_else(|| format!("`--dir` {msg}"), |r| format!("invalid `--dir` `{r}`: {msg}"));
    for (lbl, val) in [("host", host), ("guest", guest)] {
      ensure(!val.is_empty(), || fmt(format!("{lbl} path cannot be empty")))?;
      ensure(!val.contains('\0'), || "`--dir` path cannot contain NUL bytes".to_owned())?;
      ensure(!val.split(['/', '\\']).any(|s| s == ".."), || fmt(format!("{lbl} path `{val}` cannot contain `..` segments")))?;
    }
    Ok((host, guest))
  }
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
    let (host, guest) = validate_wasi_dir_paths(host_raw, guest_raw, Some(raw))?;
    Ok(WasmWasiPreopenDir { host_path: host.to_owned(), guest_path: guest.to_owned(), mode })
  }
  fn apply_worker(cmd: &str, p: &Parsed<'_>, mut c: WorkerConfig) -> Result<WorkerConfig, CliError> {
    p.pos.first().filter(|s| !s.is_empty()).into_iter().for_each(|&path| c.path = path.to_owned());
    (c.daemon.enabled, c.watch, c.allow_unsigned_wasm, c.allow_loopback_http) =
      (c.daemon.enabled | p.fl("daemon"), c.watch | p.fl("watch"), c.allow_unsigned_wasm | p.fl("allow-unsigned-wasm"), c.allow_loopback_http | p.fl("allow-loopback-http"));
    fn map_opt<T>(p: &Parsed<'_>, cmd: &str, flag: &str, cur: Option<T>, f: impl FnOnce(&str, &str) -> Result<T, CliError>) -> Result<Option<T>, CliError> {
      Ok(p.opt(flag).map(|v| f(cmd, v)).transpose()?.or(cur))
    }
    c.log_level = map_opt(p, cmd, "log-level", c.log_level, |cmd, l| validate_log_level_directive(l).map_err(|e| syn(cmd, format!("invalid log level `{l}`: {e}"))))?;
    c.log_format = map_opt(p, cmd, "log-format", c.log_format, |cmd, f| {
      parse_enum(f, &[(OutputFormat::Pretty, &["pretty", "text"]), (OutputFormat::Json, &["json"])], "").map_err(|_| syn(cmd, format_invalid_choice("invalid log format", f, LF.values, "")))
    })?;
    c.log_file = p.sopt("log-file").or(c.log_file);
    c.log_rotate = map_opt(p, cmd, "log-rotate", c.log_rotate, |cmd, r| validate_log_rotate_spec(r).map_err(|e| syn(cmd, e)))?;
    c.log_max_files = map_opt(p, cmd, "log-max-files", c.log_max_files, |cmd, mf| posint(cmd, "log-max-files", mf))?;
    ensure(!(c.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (c.log_rotate.is_some() || c.log_max_files.is_some())), || {
      syn(cmd, "`--log-rotate` and `--log-max-files` require `--log-file`")
    })?;
    let trim_opt = |flag: &str, msg: &str| p.opt(flag).map(|raw| Some(raw.trim()).filter(|t| !t.is_empty()).map(str::to_owned).ok_or_else(|| syn(cmd, msg))).transpose();
    c.ledger_out = trim_opt("ledger-out", "`--ledger-out` requires a non-empty file path")?.or(c.ledger_out);
    c.wasm_profile = map_opt(p, cmd, "wasm-profile", c.wasm_profile, |cmd, pr| {
      const PROFS: &[(WasmResourceProfile, &[&str])] =
        &[(WasmResourceProfile::Minimal, &["minimal", "strict"]), (WasmResourceProfile::Standard, &["standard", "balanced"]), (WasmResourceProfile::Polyglot, &["polyglot", "permissive"])];
      parse_enum(pr, PROFS, "").map_err(|_| syn(cmd, format_invalid_choice("invalid wasm profile", pr, WP.values, "")))
    })?;
    c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
    c.wasm_manifests.extend(p.vals_iter("wasm-manifest").map(str::to_owned));
    c.wasm_inject.extend(p.vals_iter("wasm-inject").map(str::to_owned));
    c.env_allow.extend(p.vals_iter("env-allow").map(str::to_owned));
    parse_wasi_dir_specs(cmd, p.vals_iter("dir"), &mut c.wasm_preopened_dirs)?;
    parse_variable_specs(cmd, p.vals_iter("variable"), &mut c.variables)?;
    c.kv_store = trim_opt("kv-store", "`--kv-store` requires a non-empty path")?.or(c.kv_store);
    c.trust_keys = p.trust_keys(c.trust_keys);
    c.config_overrides = p.merge_overrides(c.config_overrides, cmd)?;
    apply_bind_overrides(cmd, p, &mut c.config_overrides)?;
    Ok(c)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use rt::*;
