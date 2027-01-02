#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use crate::{
  AddArgs, BuildRunOptions, CreateArgs, DEFAULT_DEV_DEBOUNCE_MS, DEFAULT_DEV_HMR_PORT, DEFAULT_ENV_PREFIX, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, DEFAULT_WASI_CLOUD_WIT_VERSION,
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn syn(cmd: &str, msg: impl Into<String>) -> CliError {
  CliError::Syntax(CliSyntaxError { command: cmd.into(), message: msg.into() })
}
fn cmd_index(name: &str) -> Option<usize> {
  static CMD_INDEX: LazyLock<FxHashMap<&'static str, usize>> = LazyLock::new(|| {
    let mut map = FxHashMap::with_capacity_and_hasher(CMD_SPECS.len() * 2, Default::default());
    for (idx, spec) in CMD_SPECS.iter().enumerate() {
      map.insert(spec.name, idx);
      for &alias in spec.aliases {
        map.insert(alias, idx);
      }
    }
    map
  });
  CMD_INDEX.get(name).copied()
}
pub fn find_command(name: &str) -> Option<&'static CmdSpec> {
  cmd_index(name).map(|i| &CMD_SPECS[i])
}
#[cfg(not(target_arch = "wasm32"))]
pub fn discover_config_path(start_dir: &std::path::Path) -> String {
  start_dir.ancestors().find_map(|d| ["cordis.yml", "cordis.yaml"].into_iter().map(|n| d.join(n)).find(|p| p.is_file())).map_or_else(|| "./cordis.yml".to_owned(), |p| p.to_string_lossy().into_owned())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn format_did_you_mean(input: &str, cands: &[&str], prefix: &str) -> String {
  find_closest_match(&input.to_ascii_lowercase(), cands).map_or_else(String::new, |m| format!(" Did you mean '{prefix}{m}'?"))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
fn format_invalid_opt_value(lbl: &str, raw: &str, valid: &[&str]) -> String {
  format!("invalid value `{raw}` for `{lbl}` (expected one of: {}).{}", valid.join(", "), format_did_you_mean(raw, valid, ""))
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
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
  #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
  pub(crate) const fn takes_value(&self) -> bool {
    matches!(self.kind, OptKind::Value(_) | OptKind::Multi(_))
  }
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
const DEP: OptSpec = OptSpec::ml("dep", None, "path", "Register local .wasm dependency component for composition (repeatable)");
const WM: OptSpec = OptSpec::ml("wasm-manifest", None, "path", "Explicit .wasm manifest");
const WI: OptSpec = OptSpec::ml("wasm-inject", None, "svc", "Inject host service");
const EA: OptSpec = OptSpec::ml("env-allow", None, "key", "Allow env var for WASM");
const WASI_ENV: OptSpec = OptSpec::ml("env", None, "KEY=VALUE", "Set env var for standalone WASI component (repeatable)");
const TK: OptSpec = OptSpec::ml("trust-key", None, "path", "Trusted ML-DSA-65 pubkey, trust store, or dir (repeatable)");
const TS: OptSpec = OptSpec::ml("trust-store", None, "path", "Trusted ML-DSA-65 postcard trust store (repeatable)");
const UW: OptSpec = OptSpec::fl("allow-unsigned-wasm", None, "Disable strict WASM signature check (dev/local only)");
const LH: OptSpec = OptSpec::fl("allow-loopback-http", None, "Allow loopback HTTP");
const TG: OptSpec = OptSpec::vl("target", None, "target", "WASM build target");
const WD: OptSpec = OptSpec::vl("world", None, "world", "WIT world").vals(&["plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"]);
const RL: OptSpec = OptSpec::fl("release", None, "Release build");
const JB: OptSpec = OptSpec::vl("jobs", Some('j'), "n", "Max parallel builds");
const PL: OptSpec = OptSpec::ml("plugin", Some('p'), "id", "Build only the specified plugin ID");
const SK: OptSpec = OptSpec::vl("sign-key", None, "path", "ML-DSA-65 secret key for signing built plugins");
const JS: OptSpec = OptSpec::fl("json", None, "Emit JSON");
const GR: OptSpec = OptSpec::vl("graph", None, "fmt", "Dependency graph format").vals(&["dot", "mermaid", "postcard"]).aliases(&["graphviz", "mmd"]);
const OUT: OptSpec = OptSpec::vl("out", Some('o'), "path", "Output file path");
const KEY: OptSpec = OptSpec::vl("key", Some('k'), "path", "ML-DSA-65 secret key file (mode 0600) or `-` for stdin");
const KEY_ENV: OptSpec = OptSpec::new("key-env", None, OptKind::OptionalValue("var"), "Load signing key from env var (default: CORDIS_SIGNING_KEY)");
const PW_STDIN: OptSpec = OptSpec::fl("password-stdin", None, "Read secret key passphrase from stdin");
const NEW_PW_STDIN: OptSpec = OptSpec::fl("new-password-stdin", None, "Read new secret key passphrase from stdin");
const LO: OptSpec = OptSpec::vl("ledger-out", None, "path", "Write integrity ledger on shutdown");
const PT: OptSpec = OptSpec::vl("port", None, "port", "Override server bind port");
const HS: OptSpec = OptSpec::new("host", None, OptKind::OptionalValue("host"), "Override server bind host (bare --host binds 0.0.0.0)");
const LS: OptSpec = OptSpec::vl("listen", None, "addr", "Override server bind host:port");
const VAR: OptSpec = OptSpec::ml("variable", None, "spec", "Set WASI Cloud variable (KEY=VALUE, KEY=@FILE, @FILE.json, @FILE.toml)");
const SECRET: OptSpec = OptSpec::ml("secret", None, "spec", "Set WASI Cloud secret (KEY=VALUE, KEY=@FILE, @FILE.json, @FILE.toml)");
const KV: OptSpec = OptSpec::vl("kv-store", None, "path", "WASI Cloud KV store snapshot path");
const BLOB: OptSpec = OptSpec::vl("blob-store", None, "path", "WASI Cloud blob store directory path (or `memory`)");
const SQL_DB: OptSpec = OptSpec::ml("sql-db", None, "name", "Allow WASI SQL database name (repeatable)");
const OTLP_EP: OptSpec = OptSpec::vl("otlp-endpoint", None, "url", "Base OTLP/HTTP JSON collector endpoint (e.g. http://127.0.0.1:4318)");
const OTLP_TRACES_EP: OptSpec = OptSpec::vl("otlp-traces-endpoint", None, "url", "Override OTLP/HTTP traces endpoint URL");
const OTLP_METRICS_EP: OptSpec = OptSpec::vl("otlp-metrics-endpoint", None, "url", "Override OTLP/HTTP metrics endpoint URL");
const OTLP_LOGS_EP: OptSpec = OptSpec::vl("otlp-logs-endpoint", None, "url", "Override OTLP/HTTP logs endpoint URL");
const OTLP_HDR: OptSpec = OptSpec::ml("otlp-header", None, "KEY=VALUE", "Custom HTTP header for OTLP export requests (repeatable)");
const OTLP_SVC: OptSpec = OptSpec::vl("otlp-service-name", None, "name", "OTLP resource service.name attribute");
const OTLP_PRIV: OptSpec = OptSpec::fl("otlp-allow-private-ips", None, "Allow OTLP export to private RFC 1918 / internal IP addresses");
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
const SIGN_NB: OptSpec = OptSpec::vl("not-before", None, "ts", "Signature validity start (UNIX seconds)");
const SIGN_EXP: OptSpec = OptSpec::vl("expires-at", None, "ts", "Signature validity expiry (UNIX seconds)");
const PROV_FLAG: OptSpec = OptSpec::fl("provenance", None, "Emit SLSA Provenance v1.0 DSSE sidecar (.wasm.intoto.json)");
const PROV_OUT: OptSpec = OptSpec::vl("provenance-out", None, "path", "Output path for SLSA provenance sidecar");
const PROV_IN: OptSpec = OptSpec::vl("provenance", None, "path", "SLSA Provenance v1.0 DSSE sidecar path");
const BUILDER_ID: OptSpec = OptSpec::vl("builder-id", None, "uri", "SLSA provenance builder ID URI");
const BUILD_TYPE: OptSpec = OptSpec::vl("build-type", None, "uri", "SLSA provenance buildType URI");
const REQ_PROV: OptSpec = OptSpec::fl("require-provenance", None, "Require verified SLSA Provenance v1.0 DSSE sidecars for WASM plugins");
const PROV_BUILDER: OptSpec = OptSpec::ml("provenance-builder", None, "uri", "Allowed SLSA provenance builder ID URI (repeatable)");
const PROV_BUILD_TYPE: OptSpec = OptSpec::ml("provenance-build-type", None, "uri", "Allowed SLSA provenance buildType URI (repeatable)");
const PROV_MAX_AGE: OptSpec = OptSpec::vl("provenance-max-age", None, "secs", "Maximum allowed age in seconds for SLSA provenance metadata.finishedOn");
const PROV_MIN_FINISHED_ON: OptSpec = OptSpec::vl("provenance-min-finished-on", None, "ts", "Minimum allowed UNIX timestamp for SLSA provenance metadata.finishedOn");
const REQ_TUF: OptSpec = OptSpec::fl("require-tuf", None, "Require verified TUF Timestamp/Snapshot/Targets metadata freshness");
const TUF_STATE: OptSpec = OptSpec::vl("tuf-state", None, "path", "Persisted TUF rollback state postcard path");
const TUF_THRESHOLD: OptSpec = OptSpec::vl("tuf-targets-threshold", None, "n", "Minimum required distinct TUF Targets key signatures (default: 1)");
const TUF_TIMESTAMP: OptSpec = OptSpec::vl("tuf-timestamp", None, "path", "Signed TUF Timestamp metadata postcard path");
const TUF_SNAPSHOT: OptSpec = OptSpec::vl("tuf-snapshot", None, "path", "Signed TUF Snapshot metadata postcard path");
const TUF_TARGETS: OptSpec = OptSpec::ml("tuf-targets", None, "path", "Signed TUF Targets metadata postcard path");
const TUF_TARGET_PATH: OptSpec = OptSpec::vl("tuf-target-path", None, "path", "Expected target path inside TUF Targets metadata");
const LEDGER_ORIGIN: OptSpec = OptSpec::vl("origin", None, "origin", "C2SP checkpoint origin line");
const WITNESS_KEY: OptSpec = OptSpec::ml("witness-key", None, "path", "ML-DSA-65 witness secret key file for C2SP cosigning (repeatable)");
const WITNESS_NAME: OptSpec = OptSpec::ml("witness-name", None, "name", "C2SP witness signer name matching --witness-key (repeatable)");
const WITNESS_STORE: OptSpec = OptSpec::vl("witness-store", None, "dir", "Directory for persistent POSIX witness state");
const TILE_DIR: OptSpec = OptSpec::vl("tile-dir", None, "dir", "POSIX C2SP Merkle tile store directory");
const MIN_WITNESSES: OptSpec = OptSpec::vl("min-witnesses", None, "n", "Minimum required verified C2SP witness cosignatures");
const WITNESS_TK: OptSpec = OptSpec::ml("witness-trust-key", None, "path", "Trusted witness ML-DSA-65 pubkey, trust store, or dir (repeatable)");
const MAX_WITNESS_SKEW: OptSpec = OptSpec::vl("max-witness-skew", None, "secs", "Maximum allowed witness timestamp skew in seconds");
const WIT_F: OptSpec = OptSpec::fl("wit", None, "Render WIT-style interface summary");
const CHK_LNK: OptSpec = OptSpec::fl("check-link", None, "Verify component imports against Cordis host linker");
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
  OptSpec::vl("template", Some('t'), "tpl", "Project template")
    .vals(&["rust-app", "wasm-plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"])
    .aliases(&["wasi-http-plugin", "wasi-cloud-plugin", "wasi-messaging-handler-plugin"]),
  OptSpec::vl("lang", None, "lang", "Plugin language (default: rust)").vals(&["rust", "c", "cpp", "go", "js", "python", "ts"]),
  OptSpec::vl("from-git", None, "url", "External Git repository template URL"),
  OptSpec::vl("branch", None, "ref", "Git branch or tag for `--from-git`"),
  OptSpec::vl("subdir", None, "path", "Subdirectory inside `--from-git` template repository"),
  OptSpec::fl("yes", Some('y'), "Accept defaults"),
  OptSpec::fl("force", Some('f'), "Overwrite non-empty dir"),
  OptSpec::fl("ignore-existing", None, "Keep existing files in non-empty dir"),
  OptSpec::fl("git", None, "Initialize a git repository"),
  OptSpec::fl("dry-run", None, "Preview without writing"),
  H,
];
const ADD_O: &[OptSpec] = &[
  OptSpec::vl("template", Some('t'), "tpl", "Plugin template")
    .vals(&["wasm-plugin", "wasi-http", "wasi-cloud", "wasi-messaging-handler"])
    .aliases(&["wasi-http-plugin", "wasi-cloud-plugin", "wasi-messaging-handler-plugin"]),
  OptSpec::vl("lang", None, "lang", "Plugin language (default: rust)").vals(&["rust", "c", "cpp", "go", "js", "python", "ts"]),
  OptSpec::vl("output", Some('o'), "dir", "Output plugin directory (default: plugins/<name>)"),
  OptSpec::vl("file", Some('f'), "path", "Target cordis.yml manifest path"),
  OptSpec::fl("yes", Some('y'), "Accept defaults"),
  OptSpec::fl("force", None, "Overwrite existing plugin directory"),
  OptSpec::fl("dry-run", None, "Preview without writing"),
  H,
];
const RUN_O: &[OptSpec] = &[
  DM, RW, IP, LFL, LRT, LMF, PT, HS, LS, LO, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, DEP, WM, WI, EA, WASI_ENV, DIR, VAR, SECRET, KV, BLOB, SQL_DB, OTLP_EP, OTLP_TRACES_EP, OTLP_METRICS_EP,
  OTLP_LOGS_EP, OTLP_HDR, OTLP_SVC, OTLP_PRIV, TK, TS, UW, REQ_PROV, PROV_BUILDER, PROV_BUILD_TYPE, PROV_MAX_AGE, PROV_MIN_FINISHED_ON, REQ_TUF, TUF_STATE, TUF_THRESHOLD, LH, OCI_USER, PW_STDIN,
  OCI_TOKEN_ENV, OCI_CA_CERT, OCI_INSECURE_HTTP, OCI_CACHE_DIR, H,
];
const DEV_O: &[OptSpec] = &[
  DB, HP, NH, SB, OP, CS, NCS, PT, SP, HS, LS, PL, LO, TG, WD, RL, JB, SK, MD, EF, NE, EP, NEP, CF, LL, LF, WP, WS, DEP, WM, WI, EA, DIR, VAR, SECRET, KV, BLOB, SQL_DB, OTLP_EP, OTLP_TRACES_EP,
  OTLP_METRICS_EP, OTLP_LOGS_EP, OTLP_HDR, OTLP_SVC, OTLP_PRIV, TK, TS, UW, REQ_PROV, PROV_BUILDER, PROV_BUILD_TYPE, PROV_MAX_AGE, PROV_MIN_FINISHED_ON, REQ_TUF, TUF_STATE, TUF_THRESHOLD, LH, H,
];
const KEYGEN_O: &[OptSpec] = &[
  OptSpec::vl("out-secret", Some('s'), "path", "Secret key output"),
  OptSpec::vl("out-public", Some('p'), "path", "Public key output"),
  OptSpec::vl("role", None, "role", "Authorized key role").vals(&["wasm-plugin", "checkpoint", "root", "operational", "witness", "timestamp", "snapshot", "targets"]),
  OptSpec::vl("out-trust-store", None, "path", "Role-scoped postcard trust store output"),
  OptSpec::fl("encrypt", None, "Encrypt secret key at rest (Argon2id + ChaCha20-Poly1305)"),
  PW_STDIN,
  OptSpec::fl("force", Some('f'), "Overwrite existing keys"),
  JS,
  H,
];
const KEY_FORCE: OptSpec = OptSpec::fl("force", Some('f'), "Overwrite existing output file");
const KEY_INSPECT_O: &[OptSpec] = &[KEY, KEY_ENV, PW_STDIN, JS, H];
const KEY_PUBLIC_O: &[OptSpec] = &[KEY, KEY_ENV, PW_STDIN, OUT, KEY_FORCE, JS, H];
const KEY_PASSWD_O: &[OptSpec] = &[KEY, KEY_ENV, PW_STDIN, NEW_PW_STDIN, OUT, KEY_FORCE, JS, H];
const KEY_O: &[OptSpec] = KEY_PASSWD_O;
const TR_PK: OptSpec = OptSpec::vl("public-key", Some('p'), "path", "ML-DSA-65 public key or single-key trust store path");
const TR_ROLE: OptSpec = OptSpec::vl("role", None, "role", "Authorized key roles (root, checkpoint, wasm-plugin, witness, timestamp, snapshot, targets, operational, all)");
const TR_NB: OptSpec = OptSpec::vl("not-before", None, "ts", "Key validity start (UNIX seconds)");
const TR_KEXP: OptSpec = OptSpec::vl("key-expires-at", None, "ts", "Key validity expiry (UNIX seconds)");
const TR_SIGNER: OptSpec = OptSpec::vl("signer-name", None, "name", "Canonical C2SP witness signer name");
const TR_KID: OptSpec = OptSpec::ml("key-id", None, "hex", "64-character hex BLAKE3 key ID (repeatable for delegate-add)");
const TR_NAME: OptSpec = OptSpec::vl("name", None, "name", "TUF path delegation rule name");
const TR_PATH: OptSpec = OptSpec::ml("path", None, "pattern", "Delegated target path pattern (repeatable)");
const TR_HASH_PREFIX: OptSpec = OptSpec::ml("hash-prefix", None, "hex", "Delegated target BLAKE3 hex hash prefix (repeatable)");
const TR_TERMINATING: OptSpec = OptSpec::fl("terminating", None, "Stop delegation search when this rule matches");
const TR_RK: OptSpec = OptSpec::vl("root-key", Some('k'), "path", "Root ML-DSA-65 secret key file (or `-` for stdin)");
const TR_NRK: OptSpec = OptSpec::vl("new-root-key", None, "path", "Incoming root ML-DSA-65 secret key file for rotation (or `-` for stdin)");
const TR_NRKE: OptSpec = OptSpec::vl("new-root-key-env", None, "var", "Load incoming root secret key from env var");
const TR_EXP: OptSpec = OptSpec::vl("expires-at", None, "ts", "Signed trust store update expiry (UNIX seconds)");
const TR_KEEP: OptSpec = OptSpec::fl("keep-old", None, "Keep previous root key active during rotation");
const TR_REV: OptSpec = OptSpec::fl("revoke-old", None, "Permanently revoke previous root key during rotation");
const TR_UPD: OptSpec = OptSpec::vl("update", Some('u'), "path", "Signed trust store update postcard path");
const TR_NOW: OptSpec = OptSpec::vl("now", None, "ts", "Override current UNIX timestamp for verification");
const TR_FORCE: OptSpec = OptSpec::fl("force", Some('f'), "Overwrite existing trust store");
const TR_VER: OptSpec = OptSpec::vl("version", None, "n", "Monotonic TUF metadata version (>= 1)");
const TR_TARGET: OptSpec = OptSpec::ml("target", None, "spec", "Target artifact file (`FILE` or `TARGET_PATH=FILE`, repeatable)");
const TR_ROLE_NAME: OptSpec = OptSpec::vl("role-name", None, "name", "TUF targets role name (default: targets)");
const TR_SIGN_KEY: OptSpec = OptSpec::ml("key", None, "path", "ML-DSA-65 signing secret key file (repeatable for threshold)");
const TRUST_INSPECT_O: &[OptSpec] = &[JS, H];
const TRUST_INIT_O: &[OptSpec] = &[TR_PK, TR_ROLE, TR_NB, TR_KEXP, TR_SIGNER, TR_FORCE, JS, H];
const TRUST_ADD_O: &[OptSpec] = &[TR_PK, TR_ROLE, TR_NB, TR_KEXP, TR_SIGNER, TR_RK, KEY_ENV, PW_STDIN, TR_EXP, OUT, JS, H];
const TRUST_REVOKE_O: &[OptSpec] = &[TR_KID, TR_RK, KEY_ENV, PW_STDIN, TR_EXP, OUT, JS, H];
const TRUST_ROTATE_O: &[OptSpec] = &[TR_RK, KEY_ENV, TR_NRK, TR_NRKE, PW_STDIN, TR_NB, TR_KEXP, TR_SIGNER, TR_EXP, TR_KEEP, TR_REV, OUT, JS, H];
const TRUST_APPLY_O: &[OptSpec] = &[TR_UPD, TR_NOW, JS, H];
const TRUST_DELEGATE_ADD_O: &[OptSpec] = &[TR_NAME, TR_ROLE, TR_KID, TR_PATH, TR_HASH_PREFIX, TR_TERMINATING, TR_RK, KEY_ENV, PW_STDIN, TR_EXP, OUT, JS, H];
const TRUST_DELEGATE_REMOVE_O: &[OptSpec] = &[TR_NAME, TR_RK, KEY_ENV, PW_STDIN, TR_EXP, OUT, JS, H];
const TRUST_DELEGATE_CLEAR_O: &[OptSpec] = &[TR_RK, KEY_ENV, PW_STDIN, TR_EXP, OUT, JS, H];
const TRUST_SIGN_TARGETS_O: &[OptSpec] = &[TR_VER, TR_EXP, TR_ROLE_NAME, TR_TARGET, TR_SIGN_KEY, KEY_ENV, PW_STDIN, OUT, JS, H];
const TRUST_SIGN_SNAPSHOT_O: &[OptSpec] = &[TR_VER, TR_EXP, TUF_TARGETS, TR_SIGN_KEY, KEY_ENV, PW_STDIN, OUT, JS, H];
const TRUST_SIGN_TIMESTAMP_O: &[OptSpec] = &[TR_VER, TR_EXP, TUF_SNAPSHOT, TR_SIGN_KEY, KEY_ENV, PW_STDIN, OUT, JS, H];
const TRUST_VERIFY_TUF_O: &[OptSpec] = &[TUF_TIMESTAMP, TUF_SNAPSHOT, TUF_TARGETS, TR_TARGET, TUF_STATE, TUF_THRESHOLD, TR_NOW, JS, H];
const TRUST_INSPECT_TUF_O: &[OptSpec] = &[JS, H];
const TRUST_O: &[OptSpec] = &[
  TR_PK, TR_ROLE, TR_NB, TR_KEXP, TR_SIGNER, TR_KID, TR_NAME, TR_PATH, TR_HASH_PREFIX, TR_TERMINATING, TR_RK, KEY_ENV, TR_NRK, TR_NRKE, PW_STDIN, TR_EXP, TR_KEEP, TR_REV, TR_UPD, TR_NOW, OUT,
  TR_FORCE, TR_VER, TR_TARGET, TR_ROLE_NAME, TR_SIGN_KEY, TUF_TIMESTAMP, TUF_SNAPSHOT, TUF_TARGETS, TUF_STATE, TUF_THRESHOLD, JS, H,
];
const MANIFEST_COMPILE_O: &[OptSpec] = &[OUT, H];
const MANIFEST_READ_O: &[OptSpec] = &[JS, H];
const OCI_USER: OptSpec = OptSpec::vl("username", Some('u'), "user", "Registry username");
const OCI_TOKEN_ENV: OptSpec = OptSpec::vl("token-env", None, "var", "Read registry bearer token or password from env var");
const OCI_CA_CERT: OptSpec = OptSpec::vl("ca-cert", None, "path", "Custom CA certificate bundle PEM path");
const OCI_INSECURE_HTTP: OptSpec = OptSpec::fl("insecure-http", None, "Allow plain HTTP registry connections (local/dev only)");
const OCI_ANNOTATION: OptSpec = OptSpec::ml("annotation", Some('a'), "key=val", "OCI manifest annotation (repeatable)");
const OCI_CACHE_DIR: OptSpec = OptSpec::vl("cache-dir", None, "dir", "Local OCI digest cache directory");
const OCI_PUSH_O: &[OptSpec] = &[OCI_USER, PW_STDIN, OCI_TOKEN_ENV, OCI_CA_CERT, OCI_INSECURE_HTTP, OCI_ANNOTATION, MNF, SG, PROV_IN, TUF_TIMESTAMP, TUF_SNAPSHOT, TUF_TARGETS, JS, H];
const OCI_PULL_O: &[OptSpec] = &[
  OUT, PNE, OCI_USER, PW_STDIN, OCI_TOKEN_ENV, OCI_CA_CERT, OCI_INSECURE_HTTP, TK, TS, UW, REQ_PROV, PROV_BUILDER, PROV_BUILD_TYPE, PROV_MAX_AGE, PROV_MIN_FINISHED_ON, REQ_TUF, TUF_STATE,
  TUF_THRESHOLD, TUF_TIMESTAMP, TUF_SNAPSHOT, TUF_TARGETS, TUF_TARGET_PATH, OCI_CACHE_DIR, JS, H,
];
const OCI_LOGIN_O: &[OptSpec] = &[OCI_USER, PW_STDIN, OCI_TOKEN_ENV, OCI_CA_CERT, OCI_INSECURE_HTTP, JS, H];
const OCI_LOGOUT_O: &[OptSpec] = &[JS, H];
const OCI_O: &[OptSpec] = &[
  OUT, PNE, OCI_USER, PW_STDIN, OCI_TOKEN_ENV, OCI_CA_CERT, OCI_INSECURE_HTTP, OCI_ANNOTATION, MNF, SG, PROV_IN, TK, TS, UW, REQ_PROV, PROV_BUILDER, PROV_BUILD_TYPE, PROV_MAX_AGE,
  PROV_MIN_FINISHED_ON, REQ_TUF, TUF_STATE, TUF_THRESHOLD, TUF_TIMESTAMP, TUF_SNAPSHOT, TUF_TARGETS, TUF_TARGET_PATH, OCI_CACHE_DIR, JS, H,
];
pub(crate) fn subcommand_options(cmd: &str, sub: &str) -> Option<&'static [OptSpec]> {
  match (cmd, sub) {
    ("key", "inspect") => Some(KEY_INSPECT_O),
    ("key", "public-key") => Some(KEY_PUBLIC_O),
    ("key", "passwd") => Some(KEY_PASSWD_O),
    ("trust", "inspect") => Some(TRUST_INSPECT_O),
    ("trust", "init") => Some(TRUST_INIT_O),
    ("trust", "add") => Some(TRUST_ADD_O),
    ("trust", "revoke") => Some(TRUST_REVOKE_O),
    ("trust", "rotate") => Some(TRUST_ROTATE_O),
    ("trust", "apply") => Some(TRUST_APPLY_O),
    ("trust", "delegate-add") => Some(TRUST_DELEGATE_ADD_O),
    ("trust", "delegate-remove") => Some(TRUST_DELEGATE_REMOVE_O),
    ("trust", "delegate-clear") => Some(TRUST_DELEGATE_CLEAR_O),
    ("trust", "sign-targets") => Some(TRUST_SIGN_TARGETS_O),
    ("trust", "sign-snapshot") => Some(TRUST_SIGN_SNAPSHOT_O),
    ("trust", "sign-timestamp") => Some(TRUST_SIGN_TIMESTAMP_O),
    ("trust", "verify-tuf") => Some(TRUST_VERIFY_TUF_O),
    ("trust", "inspect-tuf") => Some(TRUST_INSPECT_TUF_O),
    ("manifest", "compile") => Some(MANIFEST_COMPILE_O),
    ("manifest", "inspect" | "validate") => Some(MANIFEST_READ_O),
    ("oci", "push") => Some(OCI_PUSH_O),
    ("oci", "pull") => Some(OCI_PULL_O),
    ("oci", "login") => Some(OCI_LOGIN_O),
    ("oci", "logout") => Some(OCI_LOGOUT_O),
    ("store", "kv") => Some(STORE_KV_O),
    ("store", "blob") => Some(STORE_BLOB_O),
    ("store", "kv list") => Some(STORE_KV_LIST_O),
    ("store", "kv get") => Some(STORE_KV_GET_O),
    ("store", "kv set") => Some(STORE_KV_SET_O),
    ("store", "kv delete" | "kv del" | "kv rm") => Some(STORE_KV_DELETE_O),
    ("store", "blob list") => Some(STORE_BLOB_LIST_O),
    ("store", "blob get") => Some(STORE_BLOB_GET_O),
    ("store", "blob put" | "blob set") => Some(STORE_BLOB_PUT_O),
    ("store", "blob delete" | "blob del" | "blob rm") => Some(STORE_BLOB_DELETE_O),
    _ => None,
  }
}
const VL_SIG: OptSpec = OptSpec::vl("sig", None, "path", "Detached checkpoint signature path");
const SCHEMA_O: &[OptSpec] = &[
  OptSpec::vl("service", None, "name", "Built-in service or wasm-manifest").vals(&["server", "http", "env", "template", "wasm-manifest"]),
  OptSpec::vl("schema", None, "path", "Custom plugin SchemaType JSON file"),
  OUT,
  H,
];
const TEST_FILTER: OptSpec = OptSpec::vl("filter", Some('f'), "pattern", "Filter tests by name or pattern");
const TEST_NO_FAIL_FAST: OptSpec = OptSpec::fl("no-fail-fast", None, "Continue running remaining plugin test suites after a failure");
const TEST_O: &[OptSpec] = &[PL, TEST_FILTER, JB, TEST_NO_FAIL_FAST, MD, EF, NE, EP, NEP, CF, JS, H];
const STORE_PATH: OptSpec = OptSpec::vl("store", Some('s'), "path", "Local KV snapshot file or blobstore directory path");
const STORE_BUCKET: OptSpec = OptSpec::vl("bucket", Some('b'), "name", "KV bucket name (default: default)");
const STORE_PREFIX: OptSpec = OptSpec::vl("prefix", None, "pfx", "Filter KV keys by prefix");
const STORE_FILE: OptSpec = OptSpec::vl("file", Some('f'), "path", "Read value/object bytes from file");
const STORE_TTL_MS: OptSpec = OptSpec::vl("ttl-ms", None, "ms", "Optional KV entry TTL in milliseconds");
const STORE_KV_LIST_O: &[OptSpec] = &[STORE_PATH, KV, STORE_BUCKET, STORE_PREFIX, JS, H];
const STORE_KV_GET_O: &[OptSpec] = &[STORE_PATH, KV, STORE_BUCKET, OUT, JS, H];
const STORE_KV_SET_O: &[OptSpec] = &[STORE_PATH, KV, STORE_BUCKET, STORE_FILE, STORE_TTL_MS, JS, H];
const STORE_KV_DELETE_O: &[OptSpec] = &[STORE_PATH, KV, STORE_BUCKET, JS, H];
const STORE_KV_O: &[OptSpec] = &[STORE_PATH, KV, STORE_BUCKET, STORE_PREFIX, STORE_FILE, STORE_TTL_MS, OUT, JS, H];
const STORE_BLOB_LIST_O: &[OptSpec] = &[STORE_PATH, BLOB, JS, H];
const STORE_BLOB_GET_O: &[OptSpec] = &[STORE_PATH, BLOB, OUT, JS, H];
const STORE_BLOB_PUT_O: &[OptSpec] = &[STORE_PATH, BLOB, STORE_FILE, JS, H];
const STORE_BLOB_DELETE_O: &[OptSpec] = &[STORE_PATH, BLOB, JS, H];
const STORE_BLOB_O: &[OptSpec] = &[STORE_PATH, BLOB, STORE_FILE, OUT, JS, H];
const STORE_O: &[OptSpec] = &[STORE_PATH, KV, BLOB, STORE_BUCKET, STORE_PREFIX, STORE_FILE, STORE_TTL_MS, OUT, JS, H];
pub const CMD_SPECS: &[CmdSpec] = &[
  cmd("", &[], &[], "cordis [-C <dir>] <command> [options]", "Cordis CLI", ROOT_O),
  cmd("help", &["h"], &[], "cordis help [command]", "Display command help", &[H]),
  cmd("init", &[], &[], "cordis init [dir] [options]", "Initialize a Cordis project", SCAF_O),
  cmd("new", &["create"], &[], "cordis new [name] [options]", "Create a new Cordis project", SCAF_O),
  cmd("add", &[], &[], "cordis add [name] [options]", "Add a WASM plugin to an existing Cordis project", ADD_O),
  cmd("run", &["start"], &[], "cordis run [config | wasm] [options] [-- args...]", "Start a Cordis application or run a standalone WASI component (local .wasm or oci://<ref>)", RUN_O),
  cmd("dev", &[], &[], "cordis dev [config] [options]", "Build, watch, and run in dev mode", DEV_O),
  cmd(
    "build",
    &[],
    &[],
    "cordis build [config] [options]",
    "Build configured WASM plugins",
    &[BW, BR, PL, TG, WD, RL, JB, SK, PROV_FLAG, BUILDER_ID, BUILD_TYPE, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H],
  ),
  cmd("test", &[], &[], "cordis test [config] [options]", "Run tests for configured plugins", TEST_O),
  cmd("info", &[], &[], "cordis info [config] [options]", "Show runtime and config summary", &[LL, MD, EF, NE, EP, NEP, CF, JS, GR, H]),
  cmd("check", &["validate"], &[], "cordis check [config] [options]", "Validate config & policies", &[WS, MD, EF, NE, EP, NEP, CF, JS, GR, H]),
  cmd("config", &[], &[], "cordis config [config] [options]", "Inspect resolved configuration", &[FMT, KY, OR, DF, RV, MD, EF, NE, EP, NEP, CF, H]),
  cmd("doctor", &[], &[], "cordis doctor [config] [options]", "Run env & integrity diagnostics", &[FX, DR, TG, WS, TK, TS, UW, MD, EF, NE, EP, NEP, CF, JS, H]),
  cmd("keygen", &[], &[], "cordis keygen [options]", "Generate ML-DSA-65 signing keypair", KEYGEN_O),
  cmd("key", &[], &["inspect", "public-key", "passwd"], "cordis key <inspect|public-key|passwd> [path] [options]", "Inspect and manage ML-DSA-65 secret keys", KEY_O),
  cmd(
    "sign-wasm",
    &[],
    &[],
    "cordis sign-wasm <wasm> (--key <sk> | --key-env [var])",
    "Sign a WASM component",
    &[KEY, KEY_ENV, PW_STDIN, OUT, PNO, MNF, SIGN_NB, SIGN_EXP, PROV_FLAG, PROV_OUT, BUILDER_ID, BUILD_TYPE, JS, H],
  ),
  cmd(
    "sign-ledger",
    &[],
    &[],
    "cordis sign-ledger <ledger> (--key <sk> | --key-env [var])",
    "Sign an integrity ledger",
    &[KEY, KEY_ENV, PW_STDIN, OUT, LEDGER_ORIGIN, WITNESS_KEY, WITNESS_NAME, WITNESS_STORE, TILE_DIR, JS, H],
  ),
  cmd(
    "verify-ledger",
    &[],
    &[],
    "cordis verify-ledger <ledger> [options]",
    "Verify integrity ledger & checkpoint",
    &[VL_SIG, TK, TS, LEDGER_ORIGIN, MIN_WITNESSES, WITNESS_TK, MAX_WITNESS_SKEW, TILE_DIR, JS, H],
  ),
  cmd("verify-wasm", &[], &[], "cordis verify-wasm <wasm> [options]", "Verify WASM signature", &[SG, TK, TS, PNE, MNF, PROV_IN, BUILDER_ID, BUILD_TYPE, PROV_MAX_AGE, PROV_MIN_FINISHED_ON, JS, H]),
  cmd("inspect", &[], &[], "cordis inspect <wasm> [options]", "Inspect a compiled WASM component", &[JS, WIT_F, MNF, CHK_LNK, H]),
  cmd(
    "trust",
    &[],
    &["inspect", "init", "add", "revoke", "rotate", "apply", "delegate-add", "delegate-remove", "delegate-clear", "sign-targets", "sign-snapshot", "sign-timestamp", "verify-tuf", "inspect-tuf"],
    "cordis trust <inspect|init|add|revoke|rotate|apply|delegate-*|sign-targets|sign-snapshot|sign-timestamp|verify-tuf|inspect-tuf> <path> [options]",
    "Manage ML-DSA-65 trust stores and TUF metadata",
    TRUST_O,
  ),
  cmd("wit", &[], &["export"], "cordis wit [export] [options]", "Export plugin WIT contract", &[OptSpec::vl("version", Some('v'), "ver", "WIT contract version"), WD, OUT, H]),
  cmd("schema", &[], &[], "cordis schema [options]", "Export config JSON Schema", SCHEMA_O),
  cmd("manifest", &[], &["compile", "inspect", "validate"], "cordis manifest <compile|inspect|validate> <path>", "Manage manifests", &[OUT, JS, H]),
  cmd("oci", &[], &["push", "pull", "login", "logout"], "cordis oci <push|pull|login|logout> [args] [options]", "Authenticate with and push/pull signed WASM plugins via OCI v1.1 registries", OCI_O),
  cmd("store", &[], &["kv", "blob"], "cordis store <kv|blob> <action> [args...] [options]", "Inspect and seed local KV snapshots and blob stores", STORE_O),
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
pub(crate) fn is_oci_target_ref(raw: &str) -> bool {
  raw.trim().strip_prefix("oci://").is_some_and(|rest| !rest.trim().is_empty())
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn is_standalone_run_target(raw: &str) -> bool {
  is_wasm_target_path(raw) || is_oci_target_ref(raw)
}

#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub(crate) fn is_wasm_target_path(path: &str) -> bool {
  cordis_package_wasm::is_wasm_path(path)
}

mod parse;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use parse::CmdOptIndex;
pub(crate) use parse::SUBCMD_GLOBAL_O;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use parse::{extract_global_options, find_closest_match};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use parse::{lexopt_parser, opt_index_for_idx, os_to_string, parse_bool_val, take_lexopt_val};
pub use parse::{show_command_help, show_command_list};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
mod rt;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use rt::*;
