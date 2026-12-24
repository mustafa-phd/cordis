#![forbid(unsafe_code)]
#![recursion_limit = "256"]

//! Declarative command-line parser, help renderer, table-driven shell completions,
//! and native Cordis CLI / daemon supervisor.

#[cfg(all(feature = "builder", not(target_arch = "wasm32")))]
use cordis_fs::GlobMatcher;
#[cfg(not(target_arch = "wasm32"))]
use cordis_fs::{CapDir, has_traversal_or_abs, is_symlink_io_error, open_dir_leaf_nofollow, read_bounded_string_display, read_bounded_string_in_dir};
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
use cordis_http::{Http, HttpConfig};
#[doc(hidden)]
#[cfg(all(feature = "template", not(target_arch = "wasm32")))]
use cordis_template::{TEMPLATE_SERVICE_NAME, TemplateInterceptMeta};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};
#[cfg(all(not(target_arch = "wasm32"), not(feature = "runtime")))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "runtime")]
use std::path::{Component, Path};
use std::sync::LazyLock;
#[cfg(all(feature = "runtime", unix, not(target_arch = "wasm32")))]
use tokio::net::{UnixListener, UnixStream};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
use {
  cordis_core::lock::{lock, read},
  cordis_core::{AggregateError, Component as CoreComponent, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState, Inject, RealmId, Service},
  cordis_fs::{
    ConfineError, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, LocalFs, MountGuard, PathInput, WatchFilter, WatchOptions, Watcher, canonicalize_confined, canonicalize_under_canon_root,
    ensure_parent, non_empty_parent, parent_dir_or_dot, parent_dir_or_dot as base_dir, read_bounded_bytes_async, resolve_path, resolve_relative_path, resolve_relative_path as resolve_rel,
  },
  cordis_integrity::{
    Blake3Hash, IntegrityError, IntegrityLedger, LedgerCheckpoint, ML_DSA_65_SECRET_KEY_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, PostcardCodec as _, TrustStore, Zeroizing,
    blake3_hash, encode_hex_lower,
  },
  cordis_logger::{ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, LogValue, Logger, LoggerService, OutputFormat, RotationPolicy},
  cordis_package_wasm as wasm,
  cordis_package_wasm::wasm_policy::strip_query_and_fragment,
  cordis_package_wasm::{
    CompileOptions, ComponentOptions, WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmHostError, WasmManifestLimits, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmResourceLimits, WasmResourceProfile, WasmSignedEnvelope, WasmSource, WasmTrustPolicy, WasmWasiPolicy, WireConfigValue, decode_wasm_envelope, encode_wasm_envelope,
    find_forbidden_native_extension, parse_blake3_hex, sign_wasm_artifact, validate_wasm_component_header, verify_wasm_envelope, wasm_signature_sidecar_path,
  },
  cordis_spec::{ConfigObject, ObjectBuilder, SchemaType},
  futures_util::future::join_all,
  saphyr_parser::{Event, Parser, ScalarStyle, Span},
  serde::Serializer,
  serde::ser::{SerializeMap as _, SerializeSeq as _},
  std::any::Any,
  std::collections::VecDeque,
  std::hash::Hash,
  std::io::{BufRead, Write as _},
  std::process::Stdio,
  std::sync::atomic::{AtomicBool, AtomicU64, Ordering},
  std::sync::{Arc, Mutex, RwLock, Weak},
  std::time::{Duration, Instant, SystemTime, UNIX_EPOCH},
  tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
  tokio::process::Command,
  tokio::sync::{Mutex as AsyncMutex, Semaphore, broadcast, mpsc},
  tokio::task::JoinHandle,
  url::{Host, Url},
};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub use {
  cordis_core::now_epoch_ms,
  cordis_integrity::codec::{decode_postcard, encode_postcard},
  cordis_package_wasm::bridges as wasm_bridges,
  cordis_spec::value::{ConfigValue, PathSegment},
};
#[cfg(all(feature = "hmr", not(target_arch = "wasm32")))]
use {
  cordis_server::cookie::{CookieOptions, SameSite, parse_cookie_header_into},
  cordis_server::sse::SseEvent,
  cordis_server::{CompressionConfig, Request, Response, Server, ServerConfig, ServerError, async_middleware},
  futures_util::stream,
  std::net::{IpAddr, Ipv4Addr, SocketAddr},
  tokio::sync::broadcast::error::RecvError,
};
macro_rules! pub_structs {
  ($($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* pub struct $name { $($(#[$fm])* pub $f: $t),* })*
  };
}
#[cfg(all(any(feature = "runtime", feature = "builder", feature = "hmr"), not(target_arch = "wasm32")))]
macro_rules! priv_structs {
  ($($(#[$m:meta])* $vis:vis struct $name:ident { $($(#[$fm:meta])* $fvis:vis $f:ident : $t:ty),* $(,)? })*) => {
    $($(#[$m])* $vis struct $name { $($(#[$fm])* $fvis $f: $t),* })*
  };
}
macro_rules! impl_err {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl std::error::Error for $ty {}
  };
  ($ty:ty, $s:ident => { $($pat:pat => $fmt:expr),* $(,)? }) => {
    impl std::fmt::Display for $ty {
      fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let $s = self;
        match $s { $($pat => $fmt(f)),* }
      }
    }
    impl std::error::Error for $ty {}
  };
}
macro_rules! impl_disp {
    ($($ty:ty => |$s:ident, $f:ident| $b:expr;)*) => {
      $(impl fmt::Display for $ty { fn fmt(&$s, $f: &mut fmt::Formatter<'_>) -> fmt::Result { $b } })*
    };
  }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_disp! {
  KeygenOutput => |self, f| write!(f, "Generated ML-DSA-65 keypair\nSecret key : {}\nPublic key : {}\nKey ID     : {}", self.secret_key_path.display(), self.public_key_path.display(), self.key_id.to_hex());
  SignWasmOutput => |self, f| write!(f, "Signed WASM component\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name, self.digest.to_hex(), self.signer_key_id.to_hex());
  SignLedgerOutput => |self, f| write!(f, "Signed integrity ledger\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), self.signature_path.display(), self.entry_count, self.head_hash.to_hex(), self.signer_key_id.to_hex());
  VerifyLedgerOutput => |self, f| match (&self.signature_path, &self.signer_key_id) {
    (Some(sig), Some(kid)) => write!(f, "Verified integrity ledger and checkpoint\nLedger    : {}\nSignature : {}\nEntries   : {}\nHead Hash : {}\nSigner ID : {}", self.ledger_path.display(), sig.display(), self.entry_count, self.head_hash.to_hex(), kid.to_hex()),
    _ => write!(f, "Verified integrity ledger\nLedger    : {}\nEntries   : {}\nHead Hash : {}", self.ledger_path.display(), self.entry_count, self.head_hash.to_hex()),
  };
  VerifyWasmOutput => |self, f| write!(f, "Verified WASM signature\nWASM      : {}\nSignature : {}\nPlugin    : {}\nDigest    : {}\nSigner ID : {}", self.wasm_path.display(), self.signature_path.display(), self.plugin_name.as_deref().unwrap_or("<unspecified>"), self.digest.to_hex(), self.signer_key_id.to_hex());
}
macro_rules! impl_from_err {
  ($dst:ty; $($ty:ty => $var:ident),* $(,)?) => {
    $(impl From<$ty> for $dst { fn from(err: $ty) -> Self { Self::$var(err) } })*
  };
}
pub const CORDIS_VERSION: &str = env!("CARGO_PKG_VERSION");
fn ensure<E>(ok: bool, err: impl FnOnce() -> E) -> Result<(), E> {
  ok.then_some(()).ok_or_else(err)
}
pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct CliSyntaxError { command: String, message: String }
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)] pub struct CliOutputOptions { quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Default, PartialEq, Eq)] pub struct GlobalOptions { cwd: Option<PathBuf>, quiet: bool, color: ColorChoice }
  #[derive(Debug, Clone, Copy)] pub struct OptSpec { long: &'static str, short: Option<char>, short_aliases: &'static [char], kind: OptKind, desc: &'static str, values: &'static [&'static str], value_aliases: &'static [&'static str] }
  #[derive(Debug, Clone, Copy)] pub struct CmdSpec { name: &'static str, aliases: &'static [&'static str], subcommands: &'static [&'static str], usage: &'static str, desc: &'static str, options: &'static [OptSpec] }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct EnvConfig { populate: bool, mode: Option<String>, env_dir: Option<String>, env_file_path: Vec<String>, env_prefix: Vec<String> }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct LoadedEnv { env: EnvMap, file_keys: Vec<String>, diagnostics: Vec<EnvParseDiagnostic>, sources: BTreeMap<String, EnvValueSource> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(default)]
  pub struct EnvLoadOptions { mode: Option<String>, env_files: Vec<String>, no_env: bool, env_prefix: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct EnvParseDiagnostic { file: Option<String>, line: usize, kind: EnvParseDiagnosticKind, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ParsedEnvEntry { key: String, value: String, line: usize }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ParsedDotenv { entries: Vec<ParsedEnvEntry>, diagnostics: Vec<EnvParseDiagnostic> }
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
const WD: OptSpec = opt!(v "world", None, "world", "WIT world", ["plugin", "wasi-http"]);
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
      if consumed_subcmd_next {
        out.extend(args.get(i + 1).cloned());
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
  let (tbl, cl, ps) = (CompletionTable::build(), |s: &str| s.replace('\'', ""), |s: &str| s.replace('\'', "''"));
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
            let arg = if !o.values.is_empty() {
              format!("-W \"{}\"", o.values.join(" "))
            } else if opt_path_hint(o) == Some("dir") {
              "-d".into()
            } else if opt_path_hint(o) == Some("file") {
              "-f".into()
            } else {
              return None;
            };
            Some(format!("{pat}) COMPREPLY=( $(compgen {arg} -- \"$cur\") ); return 0 ;; "))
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
      let zsh_opt = |o: &OptSpec| {
        let d = cl(o.desc).replace('[', "\\[").replace(']', "\\]");
        let vsuf = match o.kind {
          OptKind::Bool => String::new(),
          OptKind::Value(m) | OptKind::Multi(m) if !o.values.is_empty() => format!(":{m}:({})", o.values.join(" ")),
          OptKind::Value(m) | OptKind::Multi(m) => format!(
            ":{m}:{}",
            match opt_path_hint(o) {
              Some("dir") => "_directories",
              Some("file") => "_files",
              _ => "",
            }
          ),
        };
        let mut forms: Vec<String> = o.all_shorts().map(|c| format!("-{c}")).collect();
        if forms.is_empty() {
          format!("'--{}[{d}]{vsuf}'", o.long)
        } else {
          forms.push(format!("--{}", o.long));
          format!("'({}){{{}}}[{d}]{vsuf}'", forms.join(" "), forms.join(","))
        }
      };
      let (ro, g_zsh, mut cmds) = (ROOT_O.iter().map(|o| format!("    {} \\\n", zsh_opt(o))).collect::<String>(), SUBCMD_GLOBAL_O.iter().map(&zsh_opt).collect::<Vec<_>>(), String::new());
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        ns.iter().for_each(|&n| {
          let _ = writeln!(cmds, "    '{n}:{}'", cl(sp.desc));
        });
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
        } else if opt_path_hint(o) == Some("dir") {
          " -x -a '(__fish_complete_directories)'".into()
        } else if opt_path_hint(o) == Some("file") {
          " -r -F".into()
        } else {
          String::new()
        };
        let _ = writeln!(out, "complete -c cordis -n \"{cond}\"{sh} -l {}{vals} -d '{desc}'", o.long);
        o.short_aliases.iter().for_each(|&a| {
          let _ = writeln!(out, "complete -c cordis -n \"{cond}\" -s {a}{vals} -d '{desc}'");
        });
      };
      b.push_str("# cordis fish completion\n");
      ROOT_O.iter().for_each(|o| emit_fish(&mut b, &rc, o));
      for sp in &CMD_SPECS[1..] {
        let ns = cmd_names(sp);
        ns.iter().for_each(|&n| {
          let _ = writeln!(b, "complete -c cordis -n \"{rc}\" -f -a '{n}' -d '{}'", cl(sp.desc));
        });
        let (sc, subs) = (format!("__fish_seen_subcommand_from {}", ns.join(" ")), tbl.subs_for(sp));
        if !subs.is_empty() {
          let scond = format!("{sc}; and not __fish_seen_subcommand_from {}", subs.join(" "));
          subs.iter().for_each(|&sub| {
            let _ = writeln!(b, "complete -c cordis -n \"{scond}\" -f -a '{sub}'");
          });
        }
        sp.options.iter().chain(SUBCMD_GLOBAL_O.iter()).for_each(|o| emit_fish(&mut b, &sc, o));
      }
      b
    }
    Shell::PowerShell => {
      let (mut cmds, mut rflags, mut cmd_opts, mut cmd_subs) = (String::new(), String::new(), String::new(), String::new());
      let ps_entry = |name: String, desc: &str, vals: Option<&str>, ph: Option<&str>| {
        format!("@{{ Name = '{name}'; Desc = '{desc}'{}{} }}", vals.map_or(String::new(), |v| format!("; Values = {v}")), ph.map_or(String::new(), |p| format!("; PathKind = '{p}'")))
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
        let (d, ns, subs) = (ps(sp.desc), cmd_names(sp), tbl.subs_for(sp));
        let oa = format!("@({})", ps_opt_entries(sp.options).into_iter().chain(g_ps.iter().cloned()).collect::<Vec<_>>().join(", "));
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
    ensure(!(no_prefix && raw_prefix.is_some_and(|s| !s.is_empty())), || syn(c, "cannot use `--env-prefix` and `--no-env-prefix` together"))?;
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
        ensure(!(key.is_empty()), || syn(c, format!("invalid `--config` override `{raw}`: key cannot be empty")))?;
        Ok((key.to_owned(), v.to_owned()))
      })
      .collect()
  }
  fn build_opts(&self, c: &str) -> Result<BuildRunOptions, CliError> {
    Ok(BuildRunOptions {
      target: self.opt("target").unwrap_or(DEFAULT_WASM_BUILD_TARGET).into(),
      world: self.opt("world").map(|w| validate_wit_world(w).map(str::to_string).map_err(|e| syn(c, e))).transpose()?,
      release: self.fl("release"),
      jobs: self.opt("jobs").map(|j| Rt::posint(c, "jobs", j)).transpose()?,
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub enum GraphFormat { Dot => "dot" | "graphviz", Mermaid => "mermaid" | "mmd", Postcard => "postcard" } err: "unsupported graph format" }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
str_enum! { #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum ConfigFormat { #[default] Yaml => "yaml" | "yml", Json => "json", Postcard => "postcard" } err: "unsupported config format" }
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
  Wit { version: String, out_path: Option<String> },
  Schema { service: Option<String>, schema_path: Option<String>, out_path: Option<String> },
  Manifest(ManifestAction),
  Completions(Shell),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_args(args: &[String], base: WorkerConfig) -> Result<CliAction, CliError> {
  if args.is_empty() {
    return Ok(CliAction::Output(show_command_list()));
  }
  if args[0].starts_with('-') {
    let p = Rt::parse_for_spec(&CMD_SPECS[0], args)?;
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
    return Err(syn("", Rt::format_invalid_choice("unknown command", tok, &ns, "")));
  };
  let p = Rt::parse_for_spec(spec, &args[1..])?;
  if p.fl("help") {
    return Ok(CliAction::Output(show_command_help(spec.name).unwrap_or_else(show_command_list)));
  }
  let (c, path, env) = (spec.name, p.pos0(&base.path), p.env(spec.name)?);
  let graph = || p.opt("graph").map(|g| GraphFormat::parse(g).map_err(|e| syn(c, e))).transpose();
  let req_key = || p.sopt("key").ok_or_else(|| syn(c, "missing required `--key <path>`"));
  let max_p = match c {
    "keygen" | "schema" => 0,
    "manifest" => 2,
    _ => 1,
  };
  p.max_pos(c, max_p)?;
  match c {
    "help" => {
      let target = p.pos.first().map_or("", String::as_str);
      show_command_help(target).map(CliAction::Output).ok_or_else(|| syn(c, Rt::format_invalid_choice("unknown command", target, &CMD_SPECS[1..].iter().map(|s| s.name).collect::<Vec<_>>(), "")))
    }
    "init" | "new" => {
      let (forced, ignore_existing) = (p.fl("force"), p.fl("ignore-existing"));
      ensure(!(forced && ignore_existing), || syn(c, "cannot use `--force` and `--ignore-existing` together"))?;
      let o = CreateArgs {
        project: p.pos.first().cloned().or_else(|| (c == "init").then(|| ".".into())),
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
      let mut config = Rt::apply_worker(c, &p, base)?;
      config.env = env.clone();
      Ok(CliAction::Run(RunOptions { config, in_process: p.fl("in-process"), env }))
    }
    "dev" => {
      let mut config = Rt::apply_worker(c, &p, base)?;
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
    "build" => Ok(CliAction::Build(BuildOptions {
      path,
      build: p.build_opts(c)?,
      env,
      config_overrides: Rt::merge_overrides(base.config_overrides, &p, c)?,
      plugins: p.list("plugin"),
      json: p.fl("json"),
      watch: p.fl("watch"),
      run: p.fl("run"),
    })),
    "info" => Ok(CliAction::Info(InfoOptions {
      config_path: path,
      log_level: p.sopt("log-level").or(base.log_level),
      env,
      config_overrides: Rt::merge_overrides(base.config_overrides, &p, c)?,
      json: p.fl("json"),
      graph: graph()?,
    })),
    "check" => Ok(CliAction::Check(CheckOptions {
      path,
      extra_plugins: p.wasm(c, base.wasm_plugins)?,
      env,
      config_overrides: Rt::merge_overrides(base.config_overrides, &p, c)?,
      json: p.fl("json"),
      graph: graph()?,
    })),
    "config" => {
      let format = p.opt("format").map(|f| ConfigFormat::parse(f).map_err(|e| syn(c, e))).transpose()?.unwrap_or_default();
      Ok(CliAction::Config(ConfigOptions {
        path,
        env,
        config_overrides: Rt::merge_overrides(base.config_overrides, &p, c)?,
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
      Ok(CliAction::Doctor(DoctorOptions {
        path,
        target: p.sopt("target"),
        extra_plugins: p.wasm(c, base.wasm_plugins)?,
        trust_keys,
        allow_unsigned_wasm: base.allow_unsigned_wasm || p.fl("allow-unsigned-wasm"),
        env,
        config_overrides: Rt::merge_overrides(base.config_overrides, &p, c)?,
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
        return Err(syn(c, Rt::format_invalid_choice("unknown wit subcommand", sub, spec.subcommands, "")));
      }
      Ok(CliAction::Wit { version: resolve_wit_contract(p.opt("version").unwrap_or(DEFAULT_WIT_VERSION)).map_err(|e| syn(c, e))?.0.into(), out_path: p.sopt("out") })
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
        o => return Err(syn(c, Rt::format_invalid_choice("unknown manifest subcommand", o, spec.subcommands, ""))),
      }))
    }
    "completions" => {
      let sh = p.req(c, 0, "missing shell (expected: bash, zsh, fish, powershell)")?;
      Ok(CliAction::Completions(Shell::parse(&sh).map_err(|_| syn(c, Rt::format_invalid_choice("unsupported shell", &sh, spec.subcommands, "")))?))
    }
    _ => Ok(CliAction::None),
  }
}
#[cfg(feature = "runtime")]
pub_structs! {
  #[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct TemplateFile { path: &'static str, contents: &'static str }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct CreateArgs { dry_run: bool, forced: bool, ignore_existing: bool, git: bool, template: Option<String>, yes: bool, project: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ScaffoldOptions { name: String, version: String, template: String }
  #[derive(Debug, Clone, PartialEq)] pub struct CliEnvResult { loaded: LoadedEnv, disabled: bool, mode: String }
}
#[cfg(feature = "runtime")]
const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
  TemplateFile { path, contents }
}
pub const CANONICAL_CORDIS_PLUGIN_WIT: &str = include_str!("../../cordis-package-wasm/wit/plugin.wit");
pub const SUPPORTED_TEMPLATE_NAMES: &str = "rust-app, wasm-plugin";
#[cfg(feature = "runtime")]
macro_rules! f {
  (wit) => {
    tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT)
  };
  ($p:literal => $s:literal) => {
    tf($p, include_str!(concat!("../templates/", $s)))
  };
}
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
  let err = || format!("unsafe template path \"{p}\"");
  ensure(!(p.is_empty() || p.bytes().any(|b| matches!(b, 0 | b'\\'))), err)?;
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
#[cfg(feature = "runtime")]
pub fn format_unknown_template_error(tpl: &str) -> String {
  let q = tpl.to_ascii_lowercase();
  let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.name()).collect();
  let h = (q.len() >= 2).then(|| find_closest_match(&q, &names)).flatten().map(|n| format!(" Did you mean \"{n}\"? "));
  format!("unknown template \"{tpl}\".{}Supported templates: {SUPPORTED_TEMPLATE_NAMES}", h.as_deref().unwrap_or(" "))
}
#[cfg(feature = "runtime")]
impl Default for ScaffoldOptions {
  fn default() -> Self {
    Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into() }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type ScaffoldRes<T = ()> = Result<T, Box<dyn std::error::Error>>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub enum TargetState {
  NotFound,
  EmptyDir,
  NonEmptyDir,
  File,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
  Rt::scaffold_status(Rt::scaffold_run_inner(o, a, cwd, &mut std::io::stdin().lock()))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn run_scaffold_with_args_reader<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> i32 {
  Rt::scaffold_status(Rt::scaffold_run_inner(o, a, cwd, r))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn ensure_safe_overwrite_target(root: &Path, cwd: &Path, proj: &str) -> Result<(), String> {
  match cordis_fs::canonicalize_confined(root, cwd, true) {
    Ok(_) => Err(format!("refusing ancestor directory \"{proj}\"")),
    Err(cordis_fs::ConfineError::Escapes) => Ok(()),
    Err(cordis_fs::ConfineError::BaseIo(e) | cordis_fs::ConfineError::TargetIo(e)) => Err(e.to_string()),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn prepare_dir(r: &Path, cwd: &Path, p: &str, st: &TargetState, ign: bool) -> Result<(), String> {
  (|| -> ScaffoldRes {
    match st {
      TargetState::NotFound => std::fs::create_dir_all(r)?,
      TargetState::File => {
        std::fs::remove_file(r)?;
        std::fs::create_dir_all(r)?;
      }
      TargetState::NonEmptyDir if !ign => {
        ensure_safe_overwrite_target(r, cwd, p)?;
        for e in std::fs::read_dir(r)? {
          let e = e?;
          if !e.file_name().eq_ignore_ascii_case(".git") {
            if e.file_type()?.is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) }?;
          }
        }
      }
      _ => {}
    }
    Ok(())
  })()
  .map_err(|e| e.to_string())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> Result<(), String> {
  let mut log = Vec::new();
  let res = (|| -> ScaffoldRes {
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    for f in tpl.files() {
      let rel = validate_template_rel_path(f.path)?;
      let mut cur = root.to_path_buf();
      for c in rel.parent().into_iter().flat_map(Path::components) {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
          Ok(m) if m.is_symlink() => return Err("refusing symlinked directory".into()),
          Ok(m) if !m.is_dir() => return Err("expected directory".into()),
          Ok(_) => {}
          Err(_) => {
            std::fs::create_dir(&cur)?;
            log.push((cur.clone(), true));
          }
        }
      }
      let t = root.join(&rel);
      match std::fs::symlink_metadata(&t) {
        Ok(m) if m.is_symlink() => return Err("refusing symlink".into()),
        Ok(m) if ign && m.is_file() => continue,
        Ok(_) if ign => return Err("expected file".into()),
        _ => {}
      }
      std::fs::write(&t, f.contents.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id))?;
      log.push((t, false));
    }
    Ok(())
  })();
  if res.is_err() {
    for (p, dir) in log.iter().rev() {
      let _ = if *dir { std::fs::remove_dir(p) } else { std::fs::remove_file(p) };
    }
  }
  res.map_err(|e| e.to_string())
}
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
    ensure(!(path.as_bytes().contains(&0)), || EnvError::PermissionDenied(format!("{path}: path contains NUL byte")))?;
    let rel = std::path::Path::new(path);
    ensure(!(has_traversal_or_abs(rel)), || EnvError::PermissionDenied(format!("{path}: path escapes base directory")))?;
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
      ensure(!(t.is_empty()), || EnvError::Config("env_dir must be a relative path".into()))?;
      format!("{t}/")
    }
  };
  if !config.env_file_path.is_empty() {
    return config
      .env_file_path
      .iter()
      .map(|raw| {
        let p = raw.trim();
        ensure(!(p.is_empty()), || EnvError::Config("env_file_path must not contain empty file paths".into()))?;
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
  ensure(!(explicit && files.is_empty()), || EnvError::Config("env_file_path must contain at least one non-empty file path".into()))?;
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
impl_disp! {
  EnvParseDiagnosticKind => |self, f| f.write_str(match self { Self::MissingSeparator => "missing separator", Self::InvalidKey => "invalid key", Self::UnclosedQuote => "unclosed quote" });
  EnvParseDiagnostic => |self, f| match &self.file { Some(file) => write!(f, "{file}:{} ({}): {}", self.line, self.kind, self.message), None => write!(f, "line {} ({}): {}", self.line, self.kind, self.message) };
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
    if let Some(val) = self.process_env.get(name) {
      return Some(Cow::Borrowed(val.as_str()));
    }
    if let Some(val) = self.memo.get(name) {
      return Some(Cow::Owned(val.clone()));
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
    if process_env.contains_key(k) || exp.memo.contains_key(k) {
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_effective_mode(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> String {
  effective_mode_str(opts.mode.as_deref(), penv).to_string()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_cli_env_files(opts: &EnvLoadOptions, penv: &BTreeMap<String, String>) -> Result<Vec<String>, EnvError> {
  if opts.env_files.is_empty() {
    return try_resolve_env_files(&Rt::build_env_config(opts), penv);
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
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_cli_env_with_reader(reader: &dyn FileReader, penv: &BTreeMap<String, String>, opts: &EnvLoadOptions) -> Result<CliEnvResult, EnvError> {
  let mode = resolve_effective_mode(opts, penv);
  if opts.no_env {
    let sources = penv.keys().map(|k| (k.clone(), EnvValueSource::ProcessEnv)).collect();
    return Ok(CliEnvResult { loaded: LoadedEnv { env: EnvMap::new(penv.clone()), file_keys: Vec::new(), diagnostics: Vec::new(), sources }, disabled: true, mode });
  }
  let cfg = Rt::build_env_config(opts);
  let files = if opts.env_files.is_empty() { try_resolve_env_files(&cfg, penv)? } else { resolve_cli_env_files(opts, penv)? };
  let loaded = load_env_from_files(reader, penv, &files, !opts.env_files.is_empty(), &cfg)?;
  Ok(CliEnvResult { loaded, disabled: false, mode })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct ExplicitCliEnvReader(std::path::PathBuf);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl FileReader for ExplicitCliEnvReader {
  fn read_to_string(&self, path: &str) -> Result<String, EnvError> {
    ensure(!(path.as_bytes().contains(&0)), || EnvError::Config(format!("{path}: path contains NUL byte")))?;
    let full = cordis_fs::resolve_relative_path(&self.0, path);
    read_bounded_regular_file(&full, &full, DEFAULT_MAX_ENV_FILE_BYTES)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_cli_env_for_config(config_path: &str, opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>) -> Result<CliEnvResult, EnvError> {
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let base_dir = Rt::resolve_env_base_dir(config_path);
  if !opts.env_files.is_empty() { load_cli_env_with_reader(&ExplicitCliEnvReader(base_dir), env, opts) } else { load_cli_env_with_reader(&FsFileReader::new(base_dir), env, opts) }
}
#[cfg(feature = "runtime")]
const DANGEROUS_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RUSTC", "RUSTDOC", "CARGO_BUILD_", "CARGO_TARGET_", "CARGO_ENV_", "CARGO_REGISTRIES_", "CARGO_HTTP_", "CARGO_NET_"];
#[cfg(feature = "runtime")]
const DANGEROUS_ENV_EXACT: &[&str] = &[
  "PATH", "IFS", "ENV", "BASH_ENV", "ZDOTDIR", "GCONV_PATH", "LOCPATH", "HOSTALIASES", "RESOLV_HOST_CONF", "TMPDIR", "WASI_SDK_PATH", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_HOME",
  "PYTHONPATH", "PYTHONSTARTUP", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "GOFLAGS", "GOENV", "GOPATH", "GOCACHE", "CC", "CXX",
];
#[cfg(feature = "runtime")]
static DANGEROUS_ENV_EXACT_SET: std::sync::LazyLock<std::collections::HashSet<&'static str>> = std::sync::LazyLock::new(|| DANGEROUS_ENV_EXACT.iter().copied().collect());
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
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
#[cfg(feature = "runtime")]
pub fn format_env_parse_warning(d: &EnvParseDiagnostic) -> String {
  let loc = d.file.as_deref().map_or_else(|| format!("at line {}", d.line), |f| format!("in {f}:{}", d.line));
  format!("cordis warning: .env parse issue {loc} ({}): {}", d.kind, d.message)
}
#[cfg(feature = "runtime")]
pub fn report_env_parse_warnings(diagnostics: &[EnvParseDiagnostic]) {
  for d in diagnostics {
    eprintln!("{}", format_env_parse_warning(d));
  }
}
pub const MAX_CONFIG_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_MANIFEST_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;
pub const MAX_SIGNATURE_FILE_BYTES: usize = 256 * 1024;
pub const MAX_LEDGER_FILE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_FILE_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub use cordis_fs::{read_bounded_bytes, read_bounded_string, read_bounded_string_async};
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! ref_getters {
  ($($(#[$m:meta])* $fn:ident -> $ty:ty : |$s:ident| $body:expr);* $(;)?) => {
    $($(#[$m])* pub fn $fn(&self) -> $ty { let $s = self; $body })*
  };
}
pub const EXIT_CODE_RELOAD: i32 = 51;
pub const EXIT_CODE_FATAL: i32 = 52;
pub const DEFAULT_CONFIG_PATH: &str = "./cordis.yml";
pub const DEFAULT_DEV_DEBOUNCE_MS: u64 = 150;
pub const DEFAULT_DEV_HMR_PORT: u16 = 0;
pub const DEFAULT_SECRET_KEY_PATH: &str = "./cordis.ml-dsa-65.sk";
pub const DEFAULT_PUBLIC_KEY_PATH: &str = "./cordis.ml-dsa-65.pk";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn normalize_config_keys(v: &ConfigValue) -> ConfigValue {
  match v {
    ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(normalize_config_keys).collect()),
    ConfigValue::Object(es) => ConfigValue::object(es.iter().map(|(k, v)| (Rt::normalize_key(k).into_owned(), normalize_config_keys(v))).collect::<Vec<_>>()),
    other => other.clone(),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct ConfigValueJson<'a>(&'a ConfigValue);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Serialize for ConfigValueJson<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use ConfigValue as V;
    match self.0 {
      V::Null => s.serialize_unit(),
      V::Bool(b) => s.serialize_bool(*b),
      V::Int(i) => s.serialize_i64(*i),
      V::Float(f) if f.is_finite() => s.serialize_f64(*f),
      V::Float(_) => s.serialize_unit(),
      V::String(st) => s.serialize_str(st),
      V::Array(items) => {
        let mut seq = s.serialize_seq(Some(items.len()))?;
        items.iter().try_for_each(|x| seq.serialize_element(&Self(x)))?;
        seq.end()
      }
      V::Object(obj) => {
        let mut m = s.serialize_map(Some(obj.len()))?;
        obj.iter().try_for_each(|(k, v)| m.serialize_entry(k.as_str(), &Self(v)))?;
        m.end()
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! signal_kind {
  ($($v:ident => ($s:literal, $c:literal)),* $(,)?) => {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[serde(rename_all = "UPPERCASE")]
    pub enum SignalKind { $($v),* }
    impl SignalKind {
      pub const fn as_str(self) -> &'static str { match self { $(Self::$v => $s),* } }
      pub const fn exit_code(self) -> i32 { match self { $(Self::$v => $c),* } }
    }
    impl fmt::Display for SignalKind { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) } }
  };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
signal_kind!(
  SigInt => ("SIGINT", 130), SigTerm => ("SIGTERM", 143), SigHup => ("SIGHUP", 129), SigKill => ("SIGKILL", 137), SigAbrt => ("SIGABRT", 134),
  SigBus => ("SIGBUS", 135), SigFpe => ("SIGFPE", 136), SigIll => ("SIGILL", 132), SigSegv => ("SIGSEGV", 139), SigStop => ("SIGSTOP", 147),
);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub_structs! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct DiagnosticWarning { format: String, args: Vec<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HostError { code: String, message: String, location: Option<SourceLocation> }
  #[derive(Debug, Clone)]
  pub struct IncludeConfig {
    path: String, mode: Option<String>, initial: Option<Vec<ConfigValue>>, patches: Vec<PatchOptions>, watch: bool,
    env: Option<Arc<HashMap<String, String>>>, env_prefix: Option<String>, env_separator: String, cli_overrides: Vec<(String, String)>,
    wasm_manifests: HashMap<String, cordis_package_wasm::WasmPluginManifest>,
  }
  #[derive(Clone)] pub struct WasmDeclReloadContext { decl: ConfigValue, preloaded_manifest: Option<WasmPluginManifest>, decl_inject: Inject, base_dir: Option<PathBuf> }
  #[derive(Clone)] pub struct ActiveWasmPlugin { path: PathBuf, component: CoreComponent, manifest: Arc<WasmPluginManifest>, observer: WasmPluginObserver, digest: Blake3Hash, signer_key_id: Option<Blake3Hash>, reload_context: Option<WasmDeclReloadContext> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct DaemonConfig {
    enabled: bool, auto_restart: bool, heartbeat_interval_ms: Option<u64>, heartbeat_timeout_ms: Option<u64>,
    exit_timeout_ms: u64, restart_delay_ms: u64, max_restart_delay_ms: u64, backoff_multiplier: f64,
    max_restarts: usize, crash_window_ms: u64, stability_threshold_ms: u64,
  }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct WorkerConfig {
    base_url: Option<String>, path: String, mode: Option<String>, env: EnvLoadOptions, daemon: DaemonConfig,
    watch: bool, log_level: Option<String>, wasm_profile: Option<WasmResourceProfile>,
    wasm_plugins: Vec<String>, wasm_manifests: Vec<String>, wasm_inject: Vec<String>,
    wasm_fs_root: Option<String>,
    env_allow: Vec<String>, plugin_builds: Vec<PluginBuildConfig>, allow_unsigned_wasm: bool,
    allow_loopback_http: bool, trust_keys: Vec<String>, log_format: Option<cordis_logger::OutputFormat>,
    log_file: Option<String>, log_rotate: Option<String>, log_max_files: Option<usize>,
    ledger_out: Option<String>, config_overrides: Vec<(String, String)>,
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct BuiltinServiceFeature { service: &'static str, feature: &'static str, enabled: bool }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct SourceLocation { filename: String, line: usize, column: usize }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct InterpolationIssue { key: String, path: Vec<PathSegment>, message: String, location: Option<SourceLocation> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] pub struct InterpolateEnvResponse { value: ConfigValue, issues: Vec<InterpolationIssue> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct YamlError { message: String, line: usize, column: usize, filename: Option<String> }
  #[derive(Debug, Clone, PartialEq)]
  pub struct ParsedDocument { value: ConfigValue, errors: Vec<YamlError>, root_pos: Option<(usize, usize)> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct InvalidModeError { mode: String, reason: String }
  #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
  pub struct PatchOptions { id: Option<String>, insert: Option<Vec<ConfigValue>>, name: Option<String>, overrides: HashMap<String, ConfigValue> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct PatchResult { data: Vec<ConfigValue>, warnings: Vec<DiagnosticWarning> }
  pub struct ResolvedConfig { value: ConfigValue, mode: String, file_origins: OriginMap, env_origins: OriginMap }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckDiagnostic { kind: &'static str, severity: CheckStatus, path: Option<String>, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct CheckReport { config_path: String, mode: String, diagnostics: Vec<CheckDiagnostic> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorCheck { name: String, status: CheckStatus, message: String }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct DoctorReport { config_path: String, checks: Vec<DoctorCheck> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct InfoReport { version: String, config_path: String, mode: String, log_level: String, wasm_policy: String, features: Vec<String>, env_files_loaded: Vec<String> }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
  pub struct DependencyGraphSnapshot { nodes: Vec<String>, edges: Vec<(String, String)> }
  #[derive(Debug, Clone)] pub struct KeygenOutput { secret_key_path: PathBuf, public_key_path: PathBuf, key_id: Blake3Hash }
  #[derive(Debug, Clone)] pub struct SignWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: String }
  #[derive(Debug, Clone)] pub struct SignLedgerOutput { ledger_path: PathBuf, signature_path: PathBuf, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Blake3Hash }
  #[derive(Debug, Clone)] pub struct VerifyLedgerOutput { ledger_path: PathBuf, signature_path: Option<PathBuf>, entry_count: u64, head_hash: Blake3Hash, signer_key_id: Option<Blake3Hash> }
  #[derive(Debug, Clone)] pub struct VerifyWasmOutput { wasm_path: PathBuf, signature_path: PathBuf, digest: Blake3Hash, signer_key_id: Blake3Hash, plugin_name: Option<String> }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SharedState { start_time_ms: u64, entries: BTreeMap<String, Vec<u8>> }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct ConfigBootstrap { config: WorkerConfig, shared: SharedState }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  pub struct StartPayload { daemon: DaemonConfig }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
  pub struct HeartbeatPayload { timestamp_ms: u64 }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ExitPayload { signal: Option<SignalKind>, reason: Option<String> }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct WorkerExitStatus { code: Option<i32>, signal: Option<SignalKind>, started: bool, uptime_ms: Option<u64>, exiting: bool, heartbeat_timed_out: bool }
  #[derive(Debug, Clone)] pub struct WorkerLaunchSpec { program: PathBuf, pre_args: Vec<String>, extra_env: Vec<(String, String)> }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct SupervisorOutcome { exit_code: i32, restarts: usize, stop_reason: String }
  #[derive(Serialize, Deserialize)] pub struct SecretKeyFileEnvelope { version: u16, secret_key_bytes: Zeroizing<Vec<u8>> }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct PluginPolicyError { path: String, reason: String }
  #[derive(Debug, Clone, PartialEq, Eq)] pub struct BuildRunOptions { target: String, world: Option<String>, release: bool, jobs: Option<usize>, sign_key: Option<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct PluginBuildConfig {
    #[serde(default)] id: Option<String>, source: String, #[serde(default)] toolchain: Option<PluginToolchain>, #[serde(default)] world: Option<String>,
    #[serde(default)] sign_key: Option<String>, #[serde(default, deserialize_with = "Rt::de_str_or_vec")] watch: Vec<String>,
    #[serde(default, deserialize_with = "Rt::de_str_or_vec")] watch_ignore: Vec<String>, #[serde(default, deserialize_with = "Rt::de_str_or_vec")] ignore_dirs: Vec<String>,
    #[serde(default, deserialize_with = "Rt::de_str_or_vec")] watch_extensions: Vec<String>, #[serde(default, deserialize_with = "Rt::de_str_or_vec")] build: Vec<String>,
    #[serde(alias = "name")] output: String, #[serde(default)] artifact: Option<String>,
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for DaemonConfig {
  fn default() -> Self {
    Self {
      enabled: false,
      auto_restart: true,
      heartbeat_interval_ms: None,
      heartbeat_timeout_ms: None,
      exit_timeout_ms: 10_000,
      restart_delay_ms: 1_000,
      max_restart_delay_ms: 30_000,
      backoff_multiplier: 2.0,
      max_restarts: 5,
      crash_window_ms: 60_000,
      stability_threshold_ms: 30_000,
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for WorkerConfig {
  fn default() -> Self {
    Self {
      base_url: None,
      path: DEFAULT_CONFIG_PATH.into(),
      mode: None,
      env: Default::default(),
      daemon: Default::default(),
      watch: false,
      log_level: None,
      wasm_profile: None,
      wasm_plugins: vec![],
      wasm_manifests: vec![],
      wasm_inject: vec![],
      wasm_fs_root: None,
      env_allow: vec![],
      plugin_builds: vec![],
      allow_unsigned_wasm: false,
      allow_loopback_http: false,
      trust_keys: vec![],
      log_format: None,
      log_file: None,
      log_rotate: None,
      log_max_files: None,
      ledger_out: None,
      config_overrides: vec![],
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl WorkerConfig {
  fn validate_plugins(&self) -> Result<(), PluginPolicyError> {
    self.wasm_plugins.iter().try_for_each(|p| validate_wasm_plugin_path(p))?;
    self.plugin_builds.iter().try_for_each(PluginBuildConfig::validate)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_log_rotate_spec(raw: &str) -> Result<String, String> {
  raw.parse::<cordis_logger::RotationPolicy>().map(|p| p.to_string())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn extract_plugin_builds(value: &ConfigValue) -> Result<Vec<PluginBuildConfig>, PluginPolicyError> {
  const KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins", "builds", "plugin_builds", "pluginBuilds"];
  let mut out = Vec::new();
  Rt::walk_config_objects(value, KEYS, &mut |v, es, _| {
    if es.get("source").is_some() {
      let path = es.get("id").and_then(ConfigValue::as_str).or_else(|| es.get("name").and_then(ConfigValue::as_str)).unwrap_or("<plugin>").to_string();
      let cfg = Rt::extract_config::<PluginBuildConfig>(v).map_err(|e| PluginPolicyError { path, reason: e.to_string() })?;
      cfg.validate()?;
      out.push(cfg);
    }
    Ok(())
  })?;
  Ok(out)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_cli_config_value(raw: &str) -> ConfigValue {
  let trimmed = raw.trim();
  if trimmed.starts_with(['"', '[', '{']) {
    let doc = parse_yaml(trimmed);
    if doc.errors.is_empty() {
      return doc.value;
    }
  }
  coerce_env_scalar(raw)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const BUILTIN_SERVICE_FEATURES: &[BuiltinServiceFeature] = &[
  BuiltinServiceFeature { service: "@cordisjs/server", feature: "server", enabled: cfg!(feature = "server") },
  BuiltinServiceFeature { service: "@cordisjs/http", feature: "http", enabled: cfg!(feature = "http") },
  BuiltinServiceFeature { service: "@cordisjs/timer", feature: "timer", enabled: cfg!(feature = "timer") },
  BuiltinServiceFeature { service: "@cordisjs/ssr", feature: "ssr", enabled: cfg!(feature = "ssr") },
  BuiltinServiceFeature { service: "@cordisjs/template", feature: "template", enabled: cfg!(feature = "template") },
  BuiltinServiceFeature { service: "@cordisjs/hmr", feature: "hmr", enabled: cfg!(feature = "hmr") },
];
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const fn builtin_service_feature(name: &str) -> Option<BuiltinServiceFeature> {
  match name.as_bytes() {
    b"@cordisjs/server" => Some(BUILTIN_SERVICE_FEATURES[0]),
    b"@cordisjs/http" => Some(BUILTIN_SERVICE_FEATURES[1]),
    b"@cordisjs/timer" => Some(BUILTIN_SERVICE_FEATURES[2]),
    b"@cordisjs/ssr" => Some(BUILTIN_SERVICE_FEATURES[3]),
    b"@cordisjs/template" => Some(BUILTIN_SERVICE_FEATURES[4]),
    b"@cordisjs/hmr" => Some(BUILTIN_SERVICE_FEATURES[5]),
    _ => None,
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const COMPILED_FEATURES: &[(&str, bool)] = &[
  ("runtime", cfg!(feature = "runtime")),
  ("builder", cfg!(feature = "builder")),
  ("server", cfg!(feature = "server")),
  ("http", cfg!(feature = "http")),
  ("timer", cfg!(feature = "timer")),
  ("ssr", cfg!(feature = "ssr")),
  ("template", cfg!(feature = "template")),
  ("hmr", cfg!(feature = "hmr")),
];
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn compiled_features() -> Vec<String> {
  COMPILED_FEATURES.iter().filter(|&&(_, on)| on).map(|&(name, _)| name.to_owned()).collect()
}
pub const MAX_INTERPOLATION_DEPTH: usize = 64;
pub const DEFAULT_ENV_SEPARATOR: &str = "__";
pub const DECL_RESERVED_FIELDS: &[&str] = &["id", "name", "config", "disabled", "inject", "isolate", "when", "manifest"];
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub type OriginMap = HashMap<Vec<PathSegment>, String>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub trait EnvLookup {
  fn get_var(&self, key: &str) -> Option<&str>;
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl EnvLookup for BTreeMap<String, String> {
  fn get_var(&self, key: &str) -> Option<&str> {
    self.get(key).map(String::as_str)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl EnvLookup for HashMap<String, String> {
  fn get_var(&self, key: &str) -> Option<&str> {
    self.get(key).map(String::as_str)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Deep-merges two `ConfigValue::Object`s, optionally recording winning file origins for overwritten/new leaves.
fn merge_objects_tracked(base: &ConfigValue, overlay: &ConfigValue, pos_path: &mut Vec<PathSegment>, ov_src: &str, mut origins: Option<&mut OriginMap>) -> ConfigValue {
  let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
    if let Some(orig) = origins {
      Rt::record_leaf_origins(overlay, pos_path, ov_src, orig);
    }
    return overlay.clone();
  };
  let mut merged = b.clone();
  for (k, v) in o {
    if origins.is_some() {
      pos_path.push(PathSegment::Key(k.clone()));
    }
    let next_val = match merged.get(k) {
      Some(ex) => merge_objects_tracked(ex, v, pos_path, ov_src, origins.as_deref_mut()),
      None => {
        if let Some(orig) = origins.as_deref_mut() {
          Rt::record_leaf_origins(v, pos_path, ov_src, orig);
        }
        v.clone()
      }
    };
    if origins.is_some() {
      pos_path.pop();
    }
    merged.insert(k.clone(), next_val);
  }
  ConfigValue::Object(merged)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn interpolate_env_with<E: EnvLookup>(v: &ConfigValue, env: &E, base: &[PathSegment]) -> InterpolateEnvResponse {
  let (mut path, mut issues) = (base.to_vec(), Vec::new());
  let value = Rt::interpolate_walk(v, env, &mut path, &mut issues, None, 0);
  InterpolateEnvResponse { value, issues }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct Interp<'a, E: EnvLookup> {
  env: &'a E,
  path: &'a [PathSegment],
  issues: &'a mut Vec<InterpolationIssue>,
  used_vars: Option<&'a mut Vec<String>>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl<E: EnvLookup> Interp<'_, E> {
  fn record_var(&mut self, var: &str) {
    if let Some(vars) = self.used_vars.as_deref_mut()
      && !vars.iter().any(|existing| existing == var)
    {
      vars.push(var.to_owned());
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl<E: EnvLookup> ExpandHooks for Interp<'_, E> {
  fn max_depth(&self) -> usize {
    MAX_INTERPOLATION_DEPTH
  }
  fn escape_double_dollar_brace(&self) -> bool {
    true
  }
  fn on_depth_exceeded(&mut self) {
    Rt::push_issue(self.issues, "", self.path, "interpolation recursion depth limit exceeded");
  }
  fn resolve_braced(&mut self, expr: &str, out: &mut String, depth: usize) -> Option<bool> {
    let b = expr.as_bytes();
    let op = b.windows(2).position(|w| w[0] == b':' && (w[1] == b'-' || w[1] == b'?')).map(|p| (p, b[p + 1]));
    match op {
      Some((pos, kind)) if Rt::is_var(&expr[..pos]) => {
        let var = &expr[..pos];
        self.record_var(var);
        if let Some(v) = self.env.get_var(var).filter(|v| !v.is_empty()) {
          out.push_str(v);
          return Some(false);
        }
        if kind == b'-' {
          let def_raw = &expr[pos + 2..];
          if def_raw.as_bytes().contains(&b'$') {
            expand_template(def_raw, out, depth + 1, self);
          } else {
            out.push_str(def_raw);
          }
          Some(false)
        } else {
          let custom = &expr[pos + 2..];
          let msg = if custom.is_empty() { format!("missing or empty required environment variable {var}") } else { format!("missing required environment variable {var}: {custom}") };
          Rt::push_issue(self.issues, var, self.path, msg);
          Some(false)
        }
      }
      None if Rt::is_var(expr) => {
        self.record_var(expr);
        match self.env.get_var(expr) {
          Some(v) => out.push_str(v),
          None => {
            let msg = format!("missing environment variable {expr}");
            Rt::push_issue(self.issues, expr, self.path, msg);
          }
        }
        Some(false)
      }
      _ => None,
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Safely coerces a raw environment variable string into a `ConfigValue` scalar.
pub fn coerce_env_scalar(raw: &str) -> ConfigValue {
  if raw.is_empty() { ConfigValue::String(String::new()) } else { Rt::parse_scalar(raw, false) }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl DeclPosIndex {
  fn build(items: &[ConfigValue], prefix: &[PathSegment]) -> Self {
    let mut idx = Self { exact: HashMap::with_capacity(items.len()), lower: HashMap::with_capacity(items.len()), server_pos: None };
    idx.visit(items, prefix);
    idx
  }
  fn visit(&mut self, items: &[ConfigValue], prefix: &[PathSegment]) {
    for (i, item) in items.iter().enumerate() {
      let mut cur = Vec::with_capacity(prefix.len() + 2);
      cur.extend_from_slice(prefix);
      cur.push(PathSegment::Index(i));
      if self.server_pos.is_none() && item.spec_name() == Some("@cordisjs/server") {
        self.server_pos = Some(cur.clone());
      }
      if let Some(id) = item.spec_id() {
        self.exact.entry(id.to_owned()).or_insert_with(|| cur.clone());
        self.lower.entry(id.to_ascii_lowercase()).or_insert_with(|| cur.clone());
      }
      if let Some(members) = group_members(item) {
        cur.push(PathSegment::Key("config".to_owned()));
        self.visit(members, &cur);
      }
    }
  }
  fn get_exact(&self, id: &str) -> Option<&[PathSegment]> {
    self.exact.get(id).map(Vec::as_slice)
  }
  fn get_ci(&self, id: &str) -> Option<&[PathSegment]> {
    self
      .exact
      .get(id)
      .or_else(|| self.lower.get(&id.to_ascii_lowercase()))
      .or_else(|| (id.eq_ignore_ascii_case("server") || id.eq_ignore_ascii_case("@cordisjs/server")).then_some(self.server_pos.as_ref()).flatten())
      .map(Vec::as_slice)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub struct OriginTrack<'a> {
  pub base_pos: &'a [PathSegment],
  pub source: &'a str,
  pub file_origins: &'a mut OriginMap,
  pub env_origins: &'a mut OriginMap,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Scans `env` in a single linear pass (no regex) for variables matching `prefix`
/// and binds coerced scalar values into matching declarations in `items`.
pub fn bind_prefixed_env(items: &mut [ConfigValue], env: &HashMap<String, String>, prefix: &str, separator: &str) -> Vec<(String, String)> {
  if prefix.is_empty() || env.is_empty() || items.is_empty() {
    return Vec::new();
  }
  let sep = if separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { separator };
  let prefix_has_sep = prefix.ends_with(sep);
  let mut matches: Vec<(&str, &str, &str)> = env
    .iter()
    .filter_map(|(k, v)| {
      let after = k.strip_prefix(prefix)?;
      let rest = if prefix_has_sep { after } else { after.strip_prefix(sep)? };
      (!rest.is_empty() && !rest.contains('\0')).then_some((k.as_str(), rest, v.as_str()))
    })
    .collect();
  matches.sort_unstable_by_key(|(k, _, _)| *k);
  if matches.is_empty() {
    return Vec::new();
  }
  let index = DeclPosIndex::build(items, &[]);
  let mut applied = Vec::with_capacity(matches.len());
  for (env_var, rest, raw_val) in matches {
    let segs: Vec<&str> = rest.split(sep).collect();
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) || segs[1].eq_ignore_ascii_case("id") {
      continue;
    }
    let Some(pos) = index.get_ci(segs[0]) else { continue };
    let Some(decl) = Rt::resolve_items_pos_path_mut(items, pos) else { continue };
    let Some(decl_id) = decl.spec_id().map(str::to_owned) else { continue };
    let into_cfg = !Rt::is_reserved_or_existing_field(decl, segs[1]) && decl.get("config").and_then(ConfigValue::as_object_ref).is_some();
    if let Some(keys) = Rt::set_decl_field(decl, &segs[1..], coerce_env_scalar(raw_val), into_cfg, true, false, None) {
      applied.push((Rt::format_canonical_path(&decl_id, &keys), env_var.to_owned()));
    }
  }
  applied
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn lookup_config_key_with_paths<'a>(v: &'a ConfigValue, key_path: &str) -> Option<(&'a ConfigValue, String, Vec<PathSegment>)> {
  let (mut cur, mut sem, mut pos) = (v, String::new(), Vec::new());
  let push = |p: &mut String, s: &str| {
    if !p.is_empty() {
      p.push('.');
    }
    p.push_str(s);
  };
  for seg in key_path.split('.').filter(|s| !s.is_empty()) {
    match cur {
      ConfigValue::Object(es) => {
        if let Some(val) = es.get(seg) {
          push(&mut sem, seg);
          pos.push(PathSegment::Key(seg.to_owned()));
          cur = val;
        } else if cur.spec_name().is_some()
          && let Some(val) = es.get("config").and_then(ConfigValue::as_object_ref).and_then(|c| c.get(seg))
        {
          push(&mut sem, "config");
          push(&mut sem, seg);
          pos.extend([PathSegment::Key("config".into()), PathSegment::Key(seg.to_owned())]);
          cur = val;
        } else {
          return None;
        }
      }
      ConfigValue::Array(xs) => {
        let (idx, item) = Rt::find_array_element(xs, seg)?;
        push(&mut sem, &Rt::array_semantic_segment_single(xs, item, idx));
        pos.push(PathSegment::Index(idx));
        cur = item;
      }
      _ => return None,
    }
  }
  Some((cur, sem, pos))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn lookup_config_key<'a>(v: &'a ConfigValue, key_path: &str) -> Option<&'a ConfigValue> {
  lookup_config_key_with_paths(v, key_path).map(|(val, _, _)| val)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct DiffLeafRef<'a> {
  path: String,
  positional_path: Vec<PathSegment>,
  value: &'a ConfigValue,
}
pub const MAX_EVAL_DEPTH: usize = 64;
pub const MAX_EVAL_NODES: usize = 10_000;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl YamlError {
  pub fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
    Self { message: message.into(), line, column, filename: None }
  }
  fn at(message: impl Into<String>, span: Span) -> Self {
    Self::new(message, span.start.line(), span.start.col() + 1)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(YamlError, |s, f| {
  if let Some(file) = &s.filename {
    write!(f, "{file}:")?;
  }
  write!(f, "{}:{}: {}", s.line, s.column, s.message)
});
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(InvalidModeError, |s, f| write!(f, "invalid config mode {:?}: {}", s.mode, s.reason));
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl PatchOptions {
  pub fn set_override(&mut self, key: String, value: ConfigValue) {
    self.overrides.insert(key, value);
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_core_scalar(s: &str) -> ConfigValue {
  Rt::parse_scalar(s, true)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
enum Frame {
  Seq(Vec<ConfigValue>, usize),
  Map(Vec<(String, ConfigValue, bool)>, Option<(String, bool)>, usize),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_yaml(content: &str) -> ParsedDocument {
  let (mut errors, mut stack, mut anchors) = (Vec::new(), Vec::with_capacity(8), HashMap::<usize, (ConfigValue, usize)>::new());
  let (mut root, mut root_pos, mut budget) = (None, None, MAX_EVAL_NODES);
  let lim_err = |span| YamlError::at(format!("YAML node limit exceeded (max {MAX_EVAL_NODES})"), span);
  for item in Parser::new_from_str(content) {
    let (event, span) = match item {
      Ok(pair) => pair,
      Err(err) => {
        let (m, info) = (err.marker(), err.info());
        let msg = if info.contains("unknown anchor") { format!("Unresolved alias ({info})") } else { info.to_owned() };
        errors.push(YamlError::new(msg, m.line(), m.col() + 1));
        break;
      }
    };
    if root_pos.is_none() && matches!(event, Event::Scalar(..) | Event::Alias(_) | Event::SequenceStart(..) | Event::MappingStart(..)) {
      root_pos = Some((span.start.line(), span.start.col() + 1));
    }
    match event {
      Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) | Event::DocumentEnd => {}
      Event::Alias(aid) => {
        let Some((anchored, node_count)) = anchors.get(&aid) else {
          errors.push(YamlError::at(format!("Unresolved alias #{aid}"), span));
          Rt::push_val(ConfigValue::Null, &mut stack, &mut root);
          continue;
        };
        if *node_count > budget {
          errors.push(lim_err(span));
          break;
        }
        budget -= *node_count;
        Rt::push_val(anchored.clone(), &mut stack, &mut root);
      }
      Event::Scalar(text, style, aid, tag) => {
        if budget == 0 {
          errors.push(lim_err(span));
          break;
        }
        budget -= 1;
        let raw = text.as_ref();
        let val = match (tag.as_deref(), Rt::tag_sfx(tag.as_deref())) {
          (None, _) | (_, Some("raw")) if style == ScalarStyle::Plain => resolve_core_scalar(raw),
          (None, _) | (_, Some("raw" | "str")) => ConfigValue::String(raw.to_owned()),
          (_, Some("null")) => ConfigValue::Null,
          (_, Some("bool" | "int" | "float")) => resolve_core_scalar(raw),
          (Some(t), _) => {
            errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
            ConfigValue::String(raw.to_owned())
          }
        };
        if style != ScalarStyle::Plain
          && val.as_str() == Some("<<")
          && let Some(Frame::Map(_, pk @ None, ..)) = stack.last_mut()
        {
          *pk = Some(("<<".to_owned(), false));
          continue;
        }
        if aid != 0 {
          anchors.insert(aid, (val.clone(), 1));
        }
        Rt::push_val(val, &mut stack, &mut root);
      }
      Event::SequenceStart(aid, ref tag) | Event::MappingStart(aid, ref tag) => {
        if stack.len() >= MAX_EVAL_DEPTH || budget == 0 {
          errors.push(if stack.len() >= MAX_EVAL_DEPTH { YamlError::at(format!("YAML nesting depth limit exceeded (max {MAX_EVAL_DEPTH})"), span) } else { lim_err(span) });
          break;
        }
        budget -= 1;
        if let Some(t) = tag.as_deref()
          && !matches!(Rt::tag_sfx(Some(t)), Some("raw" | "seq" | "map"))
        {
          errors.push(YamlError::at(format!("Unresolved tag: {}{}", t.handle, t.suffix), span));
        }
        stack.push(if matches!(event, Event::SequenceStart(..)) { Frame::Seq(Vec::new(), aid) } else { Frame::Map(Vec::new(), None, aid) });
      }
      Event::SequenceEnd | Event::MappingEnd => {
        let Some(frame) = stack.pop() else { continue };
        let (val, aid) = match frame {
          Frame::Seq(items, aid) => (ConfigValue::Array(items), aid),
          Frame::Map(entries, _, aid) => {
            let (mut obj, mut merges) = (ConfigObject::new(), Vec::new());
            for (k, v, m) in entries {
              if m {
                merges.push(v);
              } else {
                obj.insert(k, v);
              }
            }
            merges.iter().for_each(|m| Rt::apply_merge(&mut obj, m));
            (ConfigValue::Object(obj), aid)
          }
        };
        if aid != 0 {
          anchors.insert(aid, (val.clone(), Rt::subtree_node_count(&val, MAX_EVAL_NODES.saturating_add(1))));
        }
        Rt::push_val(val, &mut stack, &mut root);
      }
    }
  }
  ParsedDocument { value: root.unwrap_or(ConfigValue::Null), errors, root_pos }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
// ── Mode overlays & patching ────────────────────────────────────────────────
pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
  let trimmed = mode.trim();
  let reason = if mode.contains('\0') {
    "mode name cannot contain null bytes"
  } else if mode.contains(['/', '\\']) {
    "mode name cannot contain path separators"
  } else if trimmed.is_empty() {
    "mode name cannot be empty"
  } else if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
    "mode name cannot contain '..' segments"
  } else {
    return Ok(trimmed);
  };
  Err(InvalidModeError { mode: mode.to_owned(), reason: reason.to_owned() })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_overlay_paths(base_path: &str, mode: Option<&str>) -> Result<[Option<String>; 3], InvalidModeError> {
  let mode = mode.map(validate_mode_name).transpose()?;
  let (dir, file) = base_path.rfind(['/', '\\']).map_or(("", base_path), |i| (&base_path[..=i], &base_path[i + 1..]));
  if file.is_empty() {
    return Ok([None, None, None]);
  }
  let (stem, ext) = file.rfind('.').filter(|&i| i > 0).map_or((file, ""), |i| (&file[..i], &file[i..]));
  Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_overlay_yaml(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
  Rt::parse_top_level_array(filename, content)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
  let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
  Rt::index_entries(base_data, &mut known);
  let (mut patches, mut empty_path) = (Vec::new(), Vec::new());
  for &layer in layers {
    for entry in layer {
      let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
        patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() });
        Rt::index_entries(std::slice::from_ref(entry), &mut known);
        continue;
      };
      let (Some(fields), Some(existing)) = (entry.as_object(), known.get_mut(id)) else { continue };
      let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: HashMap::with_capacity(fields.len()), ..Default::default() };
      for (key, value) in fields {
        if key == "id" {
          continue;
        }
        if key == "name" && existing.spec_name() == value.as_str() {
          patch.name = value.as_str().map(str::to_owned);
          continue;
        }
        let eff = match (key.as_str(), existing.get("config")) {
          ("config", Some(ex)) => merge_objects_tracked(ex, value, &mut empty_path, "", None),
          _ => value.clone(),
        };
        patch.overrides.insert(key.clone(), eff.clone());
        existing.to_mut().set_field(key.clone(), eff);
      }
      if !patch.overrides.is_empty() {
        patches.push(patch);
      }
    }
  }
  patches
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
  if patches.is_empty() {
    return PatchResult { data: data.to_vec(), warnings: Vec::new() };
  }
  let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), HashMap::with_capacity(data.len()), Vec::new());
  Rt::index_entry_paths(&out, &mut prefix, 0, &mut id_index);
  for p in patches {
    if let Some(ref ins) = p.insert {
      match p.id.as_deref() {
        None => {
          let start = out.len();
          out.extend(ins.iter().cloned());
          prefix.clear();
          Rt::index_entry_paths(&out[start..], &mut prefix, start, &mut id_index);
        }
        Some(gid) => {
          let Some((path, entry)) = Rt::resolve_patch_target(&mut out, &id_index, gid, p.name.as_deref(), "cannot insert into group %C: not found", &mut warnings) else { continue };
          let Some(m) = Rt::group_members_mut(entry) else {
            warnings.push(DiagnosticWarning::new("cannot insert into group %C: not a group", vec![gid.to_owned()]));
            continue;
          };
          let start = m.len();
          m.extend(ins.iter().cloned());
          prefix.clear();
          prefix.extend_from_slice(&path);
          Rt::index_entry_paths(&m[start..], &mut prefix, start, &mut id_index);
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some((path, entry)) = Rt::resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
    let old_id = entry.spec_id().map(str::to_owned);
    let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(GROUP_NAME) && p.overrides.contains_key("config"));
    if touches_group && let Some(old_members) = group_members(entry) {
      Rt::remove_subtree_paths(old_members, &path, &mut id_index);
    }
    for (k, v) in &p.overrides {
      entry.set_field(k.clone(), v.clone());
    }
    let new_id = entry.spec_id();
    if old_id.as_deref() != new_id {
      if let Some(old) = old_id
        && id_index.get(&old).is_some_and(|p| p == &path)
      {
        id_index.remove(&old);
      }
      if let Some(nid) = new_id {
        id_index.entry(nid.to_owned()).or_insert_with(|| path.clone());
      }
    }
    if touches_group && let Some(new_members) = group_members(entry) {
      prefix.clear();
      prefix.extend_from_slice(&path);
      Rt::index_entry_paths(new_members, &mut prefix, 0, &mut id_index);
    }
  }
  PatchResult { data: out, warnings }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn bind_cli_overrides(items: &mut [ConfigValue], overrides: &[(String, String)]) -> Vec<(String, String)> {
  Rt::apply_cli_overrides_to_items(items, overrides, None, parse_cli_config_value)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_config_sync(cfg_path: &Path, env_res: &CliEnvResult, env_prefix: Option<&str>, cli_overrides: &[(String, String)]) -> Result<ResolvedConfig, String> {
  let mode = validate_mode_name(&env_res.mode).map_err(|e| e.to_string())?.to_owned();
  let cs = cfg_path.to_string_lossy().into_owned();
  let raw = read_bounded_string(cfg_path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read {cs}: {e}"))?;
  let doc = parse_yaml(&raw);
  ensure(doc.errors.is_empty(), || Rt::format_yaml_errors(&cs, &doc.errors))?;
  let mut file_origins: OriginMap = HashMap::new();
  Rt::record_leaf_origins(&doc.value, &mut Vec::new(), "base", &mut file_origins);
  let mut merged = doc.value;
  for ov_path in resolve_overlay_paths(&cs, Some(&mode)).map_err(|e| e.to_string())?.into_iter().flatten() {
    let p = Path::new(&ov_path);
    if !p.exists() {
      continue;
    }
    let ov_raw = read_bounded_string(p, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read overlay {ov_path}: {e}"))?;
    if let ConfigValue::Array(cur_items) = &merged {
      let layer = parse_overlay_yaml(&ov_path, &ov_raw).map_err(|errs| Rt::format_yaml_errors(&ov_path, &errs))?;
      let patches = overlay_layers_to_patches(cur_items, &[layer.as_slice()]);
      let next_merged = ConfigValue::Array(apply_patches(cur_items, &patches).data);
      let (mut before, mut after) = (Vec::new(), Vec::new());
      Rt::collect_diff_leaf_refs(&merged, "", &mut Vec::new(), &mut before);
      let before_map: HashMap<&str, &DiffLeafRef<'_>> = before.iter().map(|leaf| (leaf.path.as_str(), leaf)).collect();
      let prev_origins = std::mem::take(&mut file_origins);
      Rt::collect_diff_leaf_refs(&next_merged, "", &mut Vec::new(), &mut after);
      for leaf in after {
        let origin = match before_map.get(leaf.path.as_str()) {
          Some(prev) if prev.value == leaf.value => prev_origins.get(&prev.positional_path).cloned().unwrap_or_else(|| "base".to_owned()),
          _ => ov_path.clone(),
        };
        file_origins.insert(leaf.positional_path, origin);
      }
      merged = next_merged;
    } else {
      let ov_doc = parse_yaml(&ov_raw);
      ensure(ov_doc.errors.is_empty(), || Rt::format_yaml_errors(&ov_path, &ov_doc.errors))?;
      if matches!(merged, ConfigValue::Object(_)) {
        merged = merge_objects_tracked(&merged, &ov_doc.value, &mut Vec::new(), &ov_path, Some(&mut file_origins));
      } else {
        file_origins.clear();
        Rt::record_leaf_origins(&ov_doc.value, &mut Vec::new(), &ov_path, &mut file_origins);
        merged = ov_doc.value;
      }
    }
  }
  let (resolved_value, env_origins) =
    Rt::apply_env_and_overrides_to_value(&merged, env_res.loaded.env.as_map(), Some(&env_res.loaded.sources), env_prefix, DEFAULT_ENV_SEPARATOR, cli_overrides, Some(&mut file_origins)).map_err(
      |issues| {
        issues
          .iter()
          .map(|iss| {
            let loc = iss.location.as_ref().map_or_else(|| format!("{cs}:1:1"), |l| format!("{}:{}:{}", if l.filename.is_empty() { cs.as_str() } else { l.filename.as_str() }, l.line, l.column));
            let kp = Rt::format_path_segments(&iss.path);
            if kp.is_empty() { format!("{loc}: {}", iss.message) } else { format!("{loc} ({kp}): {}", iss.message) }
          })
          .collect::<Vec<_>>()
          .join("; ")
      },
    )?;
  Ok(ResolvedConfig { value: resolved_value, mode, file_origins, env_origins })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), not(feature = "template")))]
const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const GROUP_NAME: &str = "@cordisjs/group";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn group_members(value: &ConfigValue) -> Option<&[ConfigValue]> {
  (value.spec_name() == Some(GROUP_NAME)).then(|| value.get("config")?.as_array()).flatten()
}
// ── Errors & diagnostics ────────────────────────────────────────────────────
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl DiagnosticWarning {
  pub fn new(format: impl Into<String>, args: Vec<String>) -> Self {
    Self { format: format.into(), args }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl HostError {
  pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
    Self { code: code.into(), message: message.into(), location: None }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(HostError, |s, f| write!(f, "{}: {}", s.code, s.message));
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoadReconcileError {
  Yaml(Vec<YamlError>),
  EnvInterpolation(Vec<InterpolationIssue>),
  Host(HostError),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl fmt::Display for LoadReconcileError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (label, items): (&str, Vec<String>) = match self {
      Self::Yaml(e) => ("YAML", e.iter().map(ToString::to_string).collect()),
      Self::EnvInterpolation(i) => ("env interpolation", i.iter().map(|x| format!("{}: {}", Rt::fmt_path(&x.path), x.message)).collect()),
      Self::Host(e) => return write!(f, "host error: {e}"),
    };
    match items.as_slice() {
      [] => write!(f, "{label} error"),
      [one] => f.write_str(one),
      many => {
        write!(f, "Found {} {label} errors:", many.len())?;
        for item in many {
          write!(f, "\n  - {item}")?;
        }
        Ok(())
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl std::error::Error for LoadReconcileError {}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
macro_rules! define_include_errors {
  ($($var:ident $(($ty:ty))? => |$v:ident| $fmt:expr),* $(,)?) => {
    #[derive(Debug)]
    pub enum IncludeError { $($var $(($ty))?),* }
    impl fmt::Display for IncludeError {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { $(define_include_errors!(@bind $var $(($ty))? => $v) => write!(f, "{}", $fmt)),* }
      }
    }
    impl std::error::Error for IncludeError {}
  };
  (@bind $var:ident ($ty:ty) => $v:ident) => { Self::$var($v) };
  (@bind $var:ident => $v:ident) => { Self::$var };
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
define_include_errors!(
  UnsupportedExtension(String) => |p| format!("unsupported config file extension: {p}"),
  Fs(FsError) => |e| format!("fs error: {e}"),
  LoadReconcile(LoadReconcileError) => |e| format!("config load/reconcile error: {e}"),
  Host(HostError) => |e| format!("host error: {e}"),
  Core(CoreError) => |e| format!("core error: {e}"),
  Aggregate(AggregateError) => |e| format!("{e}"),
  NotFound(String) => |p| format!("config file not found: {p}"),
  InvalidConfig(String) => |m| format!("invalid config: {m}"),
  Integrity(IntegrityError) => |e| format!("integrity error: {e}"),
);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_from_err!(LoadReconcileError; Vec<YamlError> => Yaml, HostError => Host);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_from_err!(IncludeError; FsError => Fs, LoadReconcileError => LoadReconcile, HostError => Host, CoreError => Core, AggregateError => Aggregate, IntegrityError => Integrity);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
// ── Group reconciliation ────────────────────────────────────────────────────
const GROUP_META_KEY: &str = "cordis.group";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub type SpecSpawner = Arc<dyn Fn(&Context, ConfigValue) -> Result<Fiber, CoreError> + Send + Sync + 'static>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
  Create { id: String, config: ConfigValue },
  Update { id: String, config: ConfigValue },
  Remove { id: String },
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
priv_structs! {
  #[derive(Debug, Default)] struct Parsed { pos: Vec<String>, flags: HashMap<&'static str, bool>, vals: HashMap<&'static str, Vec<String>> }
  struct DeclPosIndex { exact: HashMap<String, Vec<PathSegment>>, lower: HashMap<String, Vec<PathSegment>>, server_pos: Option<Vec<PathSegment>> }
  #[derive(Clone)] pub struct Group { ctx: Context, spawner: SpecSpawner, state: Arc<Mutex<GroupState>> }
  #[derive(Clone, Default)] pub struct ComponentMap { entries: Arc<Mutex<HashMap<String, CoreComponent>>> }
  #[derive(Clone)] struct SpecRuntimeEnv { components: ComponentMap, global_realms: GlobalRealmMap, wasm: WasmSpawnerState }
  struct StagedReconcile { effective_tree: Vec<ConfigValue>, actions: Vec<GroupAction> }
  struct PreloadedInclude { digest: Blake3Hash, effective_tree: Vec<ConfigValue> }
  #[derive(Clone)] pub struct Include { state: Arc<IncludeState> }
  struct EnvReloadEntry { ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: Arc<BTreeMap<String, String>> }
  pub struct RegisteredWasmBridges { pub live_env: LiveEnvMap, pub route_registry: wasm_bridges::ServerRouteRegistry, #[cfg(feature = "http")] pub http_bridge: LateBindingHttpBridge }
  #[derive(Default)] struct TableInner { by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>, by_fiber: HashMap<u64, PathBuf>, ledger: IntegrityLedger }
  #[derive(Clone, Default)] pub struct WasmPluginTable { inner: Arc<Mutex<TableInner>> }
  struct VerifiedWasmSidecar { pub decl_key: Option<String>, pub path: PathBuf, pub manifest: WasmPluginManifest, pub bytes: Arc<Vec<u8>> }
  #[derive(Default)]
  struct GroupState { config: Vec<ConfigValue>, config_index: HashMap<String, usize>, children: HashMap<String, Fiber>, disposed: bool }
  struct WatchGuard { watcher: Arc<Watcher>, unsub: Option<Box<dyn FnOnce() + Send>>, task: Option<tokio::task::JoinHandle<()>> }
  struct IncludeInner {
    group: Group, components: ComponentMap, wasm: WasmSpawnerState, effective_tree: Vec<ConfigValue>,
    programmatic_patches: Vec<PatchOptions>, patches_dirty: bool, env: Arc<HashMap<String, String>>, env_prefix: Option<String>,
    env_separator: String, cli_overrides: Vec<(String, String)>, env_dirty: bool, revision: u64, cached_digest: Option<Blake3Hash>,
    ledger: IntegrityLedger, watch: Option<WatchGuard>, disposed: bool,
  }
  struct IncludeState {
    fs: Fs, url: Url, overlay_urls: [Option<Url>; 3], dirty_read: AtomicBool,
    watch_notify: Arc<tokio::sync::Notify>,
    flush_lock: tokio::sync::Mutex<()>,
    inner: Mutex<IncludeInner>,
  }
  #[derive(Debug, Clone)] pub struct SupervisorPolicy { config: DaemonConfig, crash_timestamps: VecDeque<u64> }
  pub struct ShutdownSignals { #[cfg(unix)] sigint: tokio::signal::unix::Signal, #[cfg(unix)] sigterm: tokio::signal::unix::Signal, #[cfg(unix)] sighup: tokio::signal::unix::Signal }
  pub struct Supervisor { config: WorkerConfig, launch_spec: WorkerLaunchSpec, max_frame_size: usize, startup_timeout: Duration, ipc_write_timeout: Duration }
  pub struct NativeRuntime {
    ctx: Context, include: Include, loader: WasmPluginLoader, bridges: RegisteredWasmBridges, env_reload: EnvReloadRegistry,
    #[cfg(feature = "template")] template_services: TemplateServiceRegistry,
    logger: Logger, ledger_out: Option<PathBuf>, _fs_mount: MountGuard, watched_env_paths: Vec<PathBuf>,
    env_watches: EnvWatchGuard, env_watch_task: Option<JoinHandle<()>>,
  }
  struct EnvWatchCtx { cfg_str: String, env_opts: EnvLoadOptions, penv: Arc<BTreeMap<String, String>>, include: Include, live_env: LiveEnvMap, env_reload: EnvReloadRegistry, logger: Logger }
  #[derive(Default, serde::Deserialize)] #[serde(default)]
  struct DeclManifestOverlay {
    inject: Option<InjectSpec>, #[serde(alias = "allowed_events")] events: Option<StringOrVec>,
    #[serde(alias = "allowedOutboundHosts")] allowed_outbound_hosts: Option<StringOrVec>,
    #[serde(alias = "allowedEnv")] allowed_env: Option<StringOrVec>,
    #[serde(alias = "allowedKvStores")] allowed_kv_stores: Option<StringOrVec>,
    #[serde(alias = "allowedVariables")] allowed_variables: Option<StringOrVec>,
    #[serde(alias = "allowedProvides")] allowed_provides: Option<StringOrVec>,
    #[serde(alias = "maxProvidedServices")] max_provided_services: Option<usize>,
    #[serde(alias = "fsRoot")] fs_root: Option<String>, profile: Option<String>,
    signature: Option<WasmSignedEnvelope>, #[serde(alias = "expected_blake3")] blake3: Option<String>,
  }
  #[derive(Clone)]
  pub struct WasmSpawnerState {
    pub loader: Arc<tokio::sync::OnceCell<WasmPluginLoader>>,
    profile: WasmResourceProfile,
    pub plugins: WasmPluginTable,
    pub base_dir: Option<PathBuf>,
    pub preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>,
    pub prevalidated: PrevalidatedWasmMap,
    pub verified_boot: VerifiedBootWasmMap,
  }
  #[derive(Deserialize)] struct FsRuleSpec { prefix: String, #[serde(default)] permissions: Option<FsPermsSpec> }
  #[derive(Default, Deserialize)] #[serde(default)]
  struct FsInterceptObjectSpec {
    #[serde(alias = "denyAll", alias = "deny")] deny_all: Option<bool>,
    #[serde(alias = "readOnly", alias = "read_only")] readonly: Option<bool>,
    permissions: Option<FsPermsSpec>, #[serde(alias = "baseUrl")] base_url: Option<String>,
    root: Option<String>, prefix: Option<String>, scheme: Option<String>, rules: Option<Vec<FsRuleSpec>>,
  }
  #[derive(Default)]
  struct PluginCeilingAcc { inject: HashSet<String>, events: HashSet<String>, outbound_hosts: HashSet<String>, env: HashSet<String>, kv_stores: HashSet<String>, variables: HashSet<String>, provides: HashSet<String> }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl GroupState {
  fn rebuild_config_index(&mut self) {
    self.config_index.clear();
    self.config_index.reserve(self.config.len());
    for (idx, decl) in self.config.iter().enumerate() {
      if let Some(id) = Rt::decl_id(decl) {
        self.config_index.insert(id.to_owned(), idx);
      }
    }
  }
  fn upsert_cfg(&mut self, id: &str, cfg: &ConfigValue) {
    if let Some(&idx) = self.config_index.get(id) {
      self.config[idx] = cfg.clone();
    } else {
      let idx = self.config.len();
      self.config.push(cfg.clone());
      self.config_index.insert(id.to_owned(), idx);
    }
  }
  fn compact_removed(&mut self, removed_slots: &HashSet<usize>) {
    let mut write = 0;
    for read in 0..self.config.len() {
      if !removed_slots.contains(&read) {
        if write != read {
          self.config.swap(write, read);
        }
        write += 1;
      }
    }
    self.config.truncate(write);
    self.rebuild_config_index();
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Group {
  pub fn new(ctx: Context, spawner: SpecSpawner) -> Self {
    Self { ctx, spawner, state: Arc::new(Mutex::new(GroupState::default())) }
  }
  pub fn component(spawner: SpecSpawner) -> CoreComponent {
    CoreComponent::with_config::<Vec<ConfigValue>, _>(move |ctx, init| {
      let group = Group::new(ctx.clone(), Arc::clone(&spawner));
      group.reconcile((*init).clone())?;
      let ug = group.clone();
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let ug = ug.clone();
        Box::pin(async move {
          let list = next_cfg.downcast::<Vec<ConfigValue>>().map_err(|_| CoreError::custom("group update config type mismatch"))?;
          ug.reconcile((*list).clone()).map(|_| ())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          group.dispose().await;
          Ok(())
        })
      }))
    })
    .with_name("@cordisjs/group")
  }
  pub fn child(&self, id: &str) -> Option<Fiber> {
    lock(&self.state).children.get(id).cloned()
  }
  pub fn children(&self) -> Vec<(String, Fiber)> {
    let st = lock(&self.state);
    st.config.iter().filter_map(Rt::decl_id).filter_map(|id| st.children.get(id).map(|f| (id.to_owned(), f.clone()))).collect()
  }
  pub fn reconcile(&self, next: Vec<ConfigValue>) -> Result<Vec<GroupAction>, CoreError> {
    Rt::ensure_valid(&next)?;
    let actions = Rt::diff_group(&lock(&self.state).config, &next);
    self.apply_actions(&actions, Some(next))?;
    Ok(actions)
  }
  fn apply_actions_with_config(&self, actions: &[GroupAction], next_config: Vec<ConfigValue>) -> Result<(), CoreError> {
    self.apply_actions(actions, Some(next_config))
  }
  fn dispose_fibers_bg(&self, fibers: Vec<Fiber>) {
    for f in fibers {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.dispose().await;
      }));
    }
  }
  pub fn apply_actions(&self, actions: &[GroupAction], next_config: Option<Vec<ConfigValue>>) -> Result<(), CoreError> {
    if lock(&self.state).disposed {
      return Ok(());
    }
    let create_count = actions.iter().filter(|a| matches!(a, GroupAction::Create { .. })).count();
    let mut spawned = Vec::with_capacity(create_count);
    if create_count > 0 {
      let child_ctx = self.ctx.extend_with(GROUP_META_KEY, self.clone());
      for action in actions {
        if let GroupAction::Create { config, .. } = action {
          match (self.spawner)(&child_ctx, config.clone()) {
            Ok(f) => spawned.push(f),
            Err(err) => {
              self.dispose_fibers_bg(spawned);
              return Err(err);
            }
          }
        }
      }
    }
    let (mut to_dispose, mut to_update) = (Vec::new(), Vec::new());
    {
      let mut st = lock(&self.state);
      if st.disposed {
        drop(st);
        self.dispose_fibers_bg(spawned);
        return Ok(());
      }
      let track_config = next_config.is_none();
      let mut removed_slots: HashSet<usize> = HashSet::new();
      let mut spawned_iter = spawned.into_iter();
      for action in actions {
        match action {
          GroupAction::Remove { id } => {
            to_dispose.extend(st.children.remove(id));
            if track_config && let Some(idx) = st.config_index.remove(id) {
              removed_slots.insert(idx);
            }
          }
          GroupAction::Update { id, config } => {
            if track_config {
              st.upsert_cfg(id, config);
            }
            if let Some(f) = st.children.get(id).cloned() {
              to_update.push((f, config.clone()));
            }
          }
          GroupAction::Create { id, config } => {
            let Some(f) = spawned_iter.next() else { return Err(CoreError::custom("missing pre-spawned fiber for GroupAction::Create")) };
            to_dispose.extend(st.children.remove(id));
            st.children.insert(id.clone(), f);
            if track_config {
              st.upsert_cfg(id, config);
            }
          }
        }
      }
      if let Some(next) = next_config {
        st.config = next;
        st.rebuild_config_index();
      } else if !removed_slots.is_empty() {
        st.compact_removed(&removed_slots);
      }
    }
    self.dispose_fibers_bg(to_dispose);
    for (f, cfg) in to_update {
      self.ctx.spawn(Box::pin(async move {
        let _ = f.update(Arc::new(cfg)).await;
      }));
    }
    Ok(())
  }
  pub async fn settle(&self) -> Result<(), AggregateError> {
    let (mut errors, mut seen) = (Vec::new(), HashSet::new());
    loop {
      self.ctx.flush().await;
      let fibers: Vec<Fiber> = lock(&self.state).children.values().cloned().collect();
      let mut progressed = false;
      for f in fibers {
        if seen.insert(f.id()) {
          progressed = true;
          if let Err(err) = f.await_active().await {
            errors.push(err.to_string());
          }
        }
      }
      if !progressed {
        break;
      }
    }
    self.ctx.flush().await;
    if errors.is_empty() { Ok(()) } else { Err(AggregateError::new("group/settle", errors)) }
  }
  pub async fn dispose(&self) {
    let fibers: Vec<Fiber> = {
      let mut st = lock(&self.state);
      if st.disposed {
        return;
      }
      st.disposed = true;
      st.config.clear();
      st.config_index.clear();
      st.children.drain().map(|(_, f)| f).collect()
    };
    let _ = join_all(fibers.into_iter().map(|f| async move {
      let _ = f.dispose().await;
    }))
    .await;
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
// ── Host component registry, intercepts & spec spawner ──────────────────────
type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl ComponentMap {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn register(&self, spec: impl Into<String>, comp: CoreComponent) {
    lock(&self.entries).insert(spec.into(), comp);
  }
  pub fn get(&self, spec: &str) -> Option<CoreComponent> {
    lock(&self.entries).get(spec).cloned()
  }
  pub fn contains(&self, spec: &str) -> bool {
    lock(&self.entries).contains_key(spec)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn merge_component_inject(comp: &Inject, decl: Inject) -> Inject {
  if decl.names().is_empty() {
    return comp.clone();
  }
  comp.names().into_iter().fold(decl, |m, n| if m.contains(&n) { m } else { m.with_name(n) })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
  Rt::build_spec_spawner_from_env(SpecRuntimeEnv { components, global_realms: Arc::new(Mutex::new(HashMap::new())), wasm: WasmSpawnerState::new(None, None, Arc::new(HashMap::new())) })
}
// ── Include hot-reload engine ───────────────────────────────────────────────
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for IncludeConfig {
  fn default() -> Self {
    Self {
      path: String::new(),
      mode: None,
      initial: None,
      patches: vec![],
      watch: false,
      env: None,
      env_prefix: None,
      env_separator: DEFAULT_ENV_SEPARATOR.to_owned(),
      cli_overrides: vec![],
      wasm_manifests: HashMap::new(),
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Drop for WatchGuard {
  fn drop(&mut self) {
    if let Some(u) = self.unsub.take() {
      u();
    }
    self.watcher.dispose();
    if let Some(t) = self.task.take() {
      t.abort();
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl IncludeInner {
  fn commit_staged(&mut self, staged: StagedReconcile) -> Result<(), IncludeError> {
    self.group.apply_actions_with_config(&staged.actions, staged.effective_tree.clone())?;
    self.effective_tree = staged.effective_tree;
    self.revision = self.revision.wrapping_add(1);
    Ok(())
  }
  fn finish_commit(&mut self, staged: StagedReconcile, url: &str, digest: Blake3Hash) -> Result<(), IncludeError> {
    self.commit_staged(staged)?;
    (self.cached_digest, self.env_dirty, self.patches_dirty) = (Some(digest), false, false);
    let _ = self.ledger.append_postcard("include.read", &(url, digest));
    Ok(())
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Include {
  pub async fn start(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, None, None, HashMap::new()).await
  }
  pub async fn start_with_wasm_loader(ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), None, HashMap::new()).await
  }
  fn parse_config_sources(url: &str, content: &str, ov_texts: Vec<(usize, String, String)>) -> Result<(Vec<ConfigValue>, Vec<Vec<ConfigValue>>), IncludeError> {
    let base = Rt::parse_top_level_array(url, content).map_err(LoadReconcileError::Yaml)?;
    let layers = ov_texts.into_iter().map(|(_, p, t)| parse_overlay_yaml(&p, &t).map_err(|e| IncludeError::from(LoadReconcileError::Yaml(e)))).collect::<Result<Vec<_>, _>>()?;
    Ok((base, layers))
  }
  async fn preload_config(fs: &Fs, config: &IncludeConfig) -> Result<PreloadedInclude, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(fs, config.path.as_str(), config.mode.as_deref())?;
    let (content, ov_texts, digest) = Self::read_config_sources(fs, &url, &overlay_urls).await?;
    let (base_items, overlay_layers) = Self::parse_config_sources(url.as_str(), &content, ov_texts)?;
    let fallback_env;
    let env = match config.env.as_deref() {
      Some(e) => e,
      None => {
        fallback_env = std::env::vars().collect();
        &fallback_env
      }
    };
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR } else { config.env_separator.as_str() };
    let effective_tree = Rt::resolve_effective_tree(&base_items, &overlay_layers, &config.patches, env, config.env_prefix.as_deref(), env_separator, &config.cli_overrides)?;
    Ok(PreloadedInclude { digest, effective_tree })
  }
  async fn start_with_wasm_loader_and_preloaded(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: cordis_package_wasm::WasmPluginLoader, preloaded: PreloadedInclude,
    verified_boot: HashMap<std::path::PathBuf, (cordis_package_wasm::WasmPluginManifest, Arc<Vec<u8>>)>,
  ) -> Result<Self, IncludeError> {
    Self::start_internal(ctx, fs, config, components, Some(wasm_loader), Some(preloaded), verified_boot).await
  }
  fn clear_verified_boot_cache(&self) {
    lock(&lock(&self.state.inner).wasm.verified_boot).clear();
  }
  fn resolve_config_urls(fs: &Fs, path: &str, mode: Option<&str>) -> Result<(Url, [Option<Url>; 3]), IncludeError> {
    let url = fs.resolve(PathInput::from(path))?;
    let p = url.path();
    ensure(!(!(p.ends_with(".yml") || p.ends_with(".yaml") || p.ends_with(".json"))), || IncludeError::UnsupportedExtension(p.to_owned()))?;
    let overlay_urls = resolve_overlay_paths(p, mode).map_err(|e| IncludeError::InvalidConfig(e.to_string()))?.map(|o| {
      o.map(|ov_path| {
        let mut u = url.clone();
        u.set_path(&ov_path);
        u
      })
    });
    Ok((url, overlay_urls))
  }
  async fn read_bounded_config_text(fs: &Fs, url: &Url) -> Result<String, IncludeError> {
    use futures_util::StreamExt;
    const MAX_CONFIG_BYTES: usize = MAX_CONFIG_FILE_BYTES;
    let mut stream = fs.file(PathInput::from(url.clone()))?.stream()?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
      let bytes = chunk?;
      let next_len = buf.len().saturating_add(bytes.len());
      ensure(!(next_len > MAX_CONFIG_BYTES), || IncludeError::InvalidConfig(format!("config file `{url}` exceeding maximum allowed size of {MAX_CONFIG_BYTES} bytes")))?;
      buf.extend_from_slice(&bytes);
    }
    String::from_utf8(buf).map_err(|e| IncludeError::InvalidConfig(format!("config file `{url}` is not valid UTF-8: {e}")))
  }
  async fn read_config_sources(fs: &Fs, url: &Url, overlay_urls: &[Option<Url>; 3]) -> Result<(String, Vec<(usize, String, String)>, Blake3Hash), IncludeError> {
    let content = Self::read_bounded_config_text(fs, url).await?;
    let (mut ov_texts, mut ov_digests) = (Vec::new(), [None; 3]);
    for (i, u) in overlay_urls.iter().enumerate() {
      let Some(ov_url) = u else { continue };
      match Self::read_bounded_config_text(fs, ov_url).await {
        Ok(t) => {
          ov_digests[i] = Some(blake3_hash(t.as_bytes()));
          ov_texts.push((i, ov_url.as_str().to_owned(), t));
        }
        Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => {}
        Err(e) => return Err(e),
      }
    }
    let digest = Rt::composite_digest(blake3_hash(content.as_bytes()), &ov_digests);
    Ok((content, ov_texts, digest))
  }
  async fn start_internal(
    ctx: Context, fs: Fs, config: IncludeConfig, components: ComponentMap, wasm_loader: Option<cordis_package_wasm::WasmPluginLoader>, preloaded: Option<PreloadedInclude>,
    verified_boot: HashMap<std::path::PathBuf, (cordis_package_wasm::WasmPluginManifest, Arc<Vec<u8>>)>,
  ) -> Result<Self, IncludeError> {
    let (url, overlay_urls) = Self::resolve_config_urls(&fs, config.path.as_str(), config.mode.as_deref())?;
    let global_realms: GlobalRealmMap = Arc::new(Mutex::new(HashMap::new()));
    let (wasm, spawner) = {
      let base_dir = url.to_file_path().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
      let loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(l), Some(d)) if l.module_root().is_none() => Some(l.with_module_root(d.clone())),
        (l, _) => l,
      };
      let wasm = WasmSpawnerState::new(loader, base_dir, Arc::new(config.wasm_manifests)).with_verified_boot(verified_boot);
      let env = SpecRuntimeEnv { components: components.clone(), global_realms, wasm: wasm.clone() };
      (wasm, Rt::build_spec_spawner_from_env(env))
    };
    let env = config.env.unwrap_or_else(|| Arc::new(std::env::vars().collect()));
    let env_separator = if config.env_separator.is_empty() { DEFAULT_ENV_SEPARATOR.to_owned() } else { config.env_separator };
    let group = Group::new(ctx, spawner);
    let include = Self {
      state: Arc::new(IncludeState {
        fs,
        url,
        overlay_urls,
        dirty_read: AtomicBool::new(false),
        watch_notify: Arc::new(tokio::sync::Notify::new()),
        flush_lock: tokio::sync::Mutex::new(()),
        inner: Mutex::new(IncludeInner {
          group,
          components,
          wasm,
          effective_tree: Vec::new(),
          programmatic_patches: config.patches,
          patches_dirty: false,
          env,
          env_prefix: config.env_prefix,
          env_separator,
          cli_overrides: config.cli_overrides,
          env_dirty: false,
          revision: 0,
          cached_digest: None,
          ledger: IntegrityLedger::new(),
          watch: None,
          disposed: false,
        }),
      }),
    };
    if config.watch {
      include.setup_watch().await?;
    }
    let init_res = if let Some(pre) = preloaded { include.apply_preloaded(pre).await } else { include.read_or_initial(config.initial).await };
    if let Err(err) = init_res {
      let _ = include.dispose().await;
      return Err(err);
    }
    Ok(include)
  }
  async fn reconcile_items_async(&self, base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], digest: Option<Blake3Hash>) -> Result<(), IncludeError> {
    const MAX_RECONCILE_RETRIES: usize = 16;
    let st = &self.state;
    for _ in 0..MAX_RECONCILE_RETRIES {
      let (revision, staged, components, wasm_ctx) = {
        let i = lock(&st.inner);
        if i.disposed {
          return Ok(());
        }
        let next = Rt::resolve_effective_tree(base_items, overlay_layers, &i.programmatic_patches, i.env.as_ref(), i.env_prefix.as_deref(), &i.env_separator, &i.cli_overrides)?;
        let staged = Rt::validate_and_diff(&i.effective_tree, next, &i.components)?;
        (i.revision, staged, i.components.clone(), i.wasm.clone())
      };
      Rt::prevalidate_wasm_actions_async(staged.actions.clone(), wasm_ctx, components).await?;
      let mut inner = lock(&st.inner);
      if inner.disposed {
        return Ok(());
      }
      if inner.revision != revision {
        continue;
      }
      match digest {
        Some(d) => inner.finish_commit(staged, st.url.as_str(), d)?,
        None => inner.commit_staged(staged)?,
      }
      return Ok(());
    }
    Err(IncludeError::InvalidConfig(format!("reconcile exceeded {MAX_RECONCILE_RETRIES} concurrent revision retries")))
  }
  async fn read_or_initial(&self, initial: Option<Vec<ConfigValue>>) -> Result<(), IncludeError> {
    match self.read_and_reconcile().await {
      Err(IncludeError::Fs(e)) if e.code == FsErrorCode::NotFound => match initial {
        Some(decls) => self.reconcile_items_async(&decls, &[], None).await,
        None => Err(IncludeError::NotFound(self.state.url.as_str().to_owned())),
      },
      res => res,
    }
  }
  async fn setup_watch(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let names: HashSet<String> = self.watched_urls().into_iter().filter_map(|u| u.path().rsplit('/').next().filter(|s| !s.is_empty()).map(str::to_owned)).collect();
    let dir = st.url.join("./").unwrap_or_else(|_| st.url.clone());
    let filter = WatchFilter::Predicate(Arc::new(move |rel, d| !d && names.contains(rel)));
    let watcher = st.fs.watch_async_with(PathInput::from(dir), WatchOptions { filter: Some(filter), debounce_ms: Some(25) }).await?;
    let weak = Arc::downgrade(&self.state);
    let unsub = watcher.on_event(move |_| {
      if let Some(s) = weak.upgrade() {
        s.dirty_read.store(true, Ordering::SeqCst);
        s.watch_notify.notify_one();
      }
    });
    let task = {
      let (bg, notify) = (self.clone(), Arc::clone(&st.watch_notify));
      Some(tokio::spawn(async move {
        use std::time::Duration;
        loop {
          notify.notified().await;
          'cycle: loop {
            if lock(&bg.state.inner).disposed {
              return;
            }
            let mut res = bg.flush().await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            while res.is_err() {
              if lock(&bg.state.inner).disposed {
                return;
              }
              let now = tokio::time::Instant::now();
              if now >= deadline {
                break;
              }
              let next_tick = (now + Duration::from_millis(30)).min(deadline);
              tokio::select! { biased; _ = notify.notified() => {}, _ = tokio::time::sleep_until(next_tick) => {} }
              if lock(&bg.state.inner).disposed {
                return;
              }
              bg.state.dirty_read.store(true, Ordering::SeqCst);
              res = bg.flush().await;
            }
            if res.is_ok() && bg.state.dirty_read.load(Ordering::SeqCst) {
              continue 'cycle;
            }
            break 'cycle;
          }
        }
      }))
    };
    lock(&st.inner).watch = Some(WatchGuard { watcher, unsub: Some(unsub), task });
    Ok(())
  }
  async fn apply_preloaded(&self, pre: PreloadedInclude) -> Result<(), IncludeError> {
    let st = &self.state;
    let (components, wasm) = {
      let i = lock(&st.inner);
      (i.components.clone(), i.wasm.clone())
    };
    let staged = Rt::validate_and_diff(&[], pre.effective_tree, &components)?;
    Rt::prevalidate_wasm_actions_async(staged.actions.clone(), wasm, components).await?;
    let mut inner = lock(&st.inner);
    if !inner.disposed {
      inner.finish_commit(staged, st.url.as_str(), pre.digest)?;
    }
    Ok(())
  }
  async fn read_and_reconcile(&self) -> Result<(), IncludeError> {
    let st = &self.state;
    let (content, ov_texts, digest) = Self::read_config_sources(&st.fs, &st.url, &st.overlay_urls).await?;
    {
      let i = lock(&st.inner);
      if i.disposed || (!i.env_dirty && !i.patches_dirty && i.cached_digest == Some(digest)) {
        return Ok(());
      }
    }
    let (base_items, overlay_layers) = Self::parse_config_sources(st.url.as_str(), &content, ov_texts)?;
    self.reconcile_items_async(&base_items, &overlay_layers, Some(digest)).await
  }
  ref_getters! {
    url -> &Url : |s| &s.state.url;
    watched_urls -> Vec<Url> : |s| std::iter::once(&s.state.url).chain(s.state.overlay_urls.iter().flatten()).cloned().collect();
    effective_tree -> Vec<ConfigValue> : |s| lock(&s.state.inner).effective_tree.clone();
    revision -> u64 : |s| lock(&s.state.inner).revision;
    children -> Vec<(String, Fiber)> : |s| lock(&s.state.inner).group.children();
    wasm_plugins -> WasmPluginTable : |s| lock(&s.state.inner).wasm.plugins.clone();
    verify_ledger -> Result<(), IntegrityError> : |s| lock(&s.state.inner).ledger.verify();
    ledger_snapshot -> IntegrityLedger : |s| lock(&s.state.inner).ledger.clone();
  }
  pub async fn refresh(&self) -> Result<(), IncludeError> {
    self.state.dirty_read.store(true, Ordering::SeqCst);
    self.flush().await
  }
  pub async fn refresh_with_env(&self, env: Arc<HashMap<String, String>>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.env = env;
      i.env_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn refresh_with_patches(&self, patches: Vec<PatchOptions>) -> Result<(), IncludeError> {
    {
      let mut i = lock(&self.state.inner);
      i.programmatic_patches = patches;
      i.patches_dirty = true;
      i.revision = i.revision.wrapping_add(1);
    }
    self.refresh().await
  }
  pub async fn flush(&self) -> Result<(), IncludeError> {
    let _guard = self.state.flush_lock.lock().await;
    if self.state.dirty_read.swap(false, Ordering::SeqCst) {
      self.read_and_reconcile().await?;
    }
    Ok(())
  }
  pub async fn settle(&self) -> Result<(), IncludeError> {
    let group = lock(&self.state.inner).group.clone();
    group.settle().await?;
    Ok(())
  }
  pub async fn dispose(&self) -> Result<(), IncludeError> {
    let (group, watch) = {
      let mut i = lock(&self.state.inner);
      if i.disposed {
        return Ok(());
      }
      i.disposed = true;
      (i.group.clone(), i.watch.take())
    };
    self.state.watch_notify.notify_one();
    drop(watch);
    group.dispose().await;
    Ok(())
  }
}
pub const WASM_POLICY_STATUS: &str = "WASM-only (native .node/.so/.dylib/.dll forbidden)";
pub const REDACTED_VALUE: &str = "[REDACTED]";
pub const DEFAULT_WIT_VERSION: &str = "1.0.0";
pub const CORDIS_PLUGIN_WIT_V1_0_0: &str = CANONICAL_CORDIS_PLUGIN_WIT;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn dump_json(value: &ConfigValue) -> String {
  serde_json::to_string_pretty(&ConfigValueJson(value)).unwrap_or_default()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn dump_json_array(items: &[ConfigValue]) -> String {
  let wrapped: Vec<ConfigValueJson<'_>> = items.iter().map(ConfigValueJson).collect();
  serde_json::to_string_pretty(&wrapped).unwrap_or_default()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn dump_yaml(value: &ConfigValue) -> String {
  let mut out = String::new();
  Rt::write_yaml(&mut out, value, 0);
  if out.ends_with('\n') {
    out.pop();
  }
  out
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_wit_contract(version: &str) -> Result<(&'static str, &'static str), String> {
  let t = version.trim();
  match t.strip_prefix(['v', 'V']).unwrap_or(t) {
    "1.0.0" | "1.0" => Ok(("1.0.0", CORDIS_PLUGIN_WIT_V1_0_0)),
    o => Err(format!("unsupported WIT version {o:?} (supported: 1.0.0)")),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
  Pass,
  Warn,
  Fail,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl CheckStatus {
  const fn tag(self) -> &'static str {
    match self {
      Self::Pass => "PASS",
      Self::Warn => "WARN",
      Self::Fail => "FAIL",
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl CheckReport {
  pub fn is_ok(&self) -> bool {
    !self.diagnostics.iter().any(|d| d.severity == CheckStatus::Fail)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl DoctorReport {
  pub fn has_failures(&self) -> bool {
    self.checks.iter().any(|c| c.status == CheckStatus::Fail)
  }
  fn counts(&self) -> (usize, usize, usize) {
    self.checks.iter().fold((0, 0, 0), |(p, w, f), c| match c.status {
      CheckStatus::Pass => (p + 1, w, f),
      CheckStatus::Warn => (p, w + 1, f),
      CheckStatus::Fail => (p, w, f + 1),
    })
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigOutput {
  Text(String),
  Binary(Vec<u8>),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn check_yaml_content(content: &str, cfg_path: &str, mode: &str) -> CheckReport {
  let doc = parse_yaml(content);
  let mut diags: Vec<_> = doc.errors.iter().map(|e| Rt::fdiag("yaml_syntax", cfg_path, &e.message)).collect();
  Rt::check_config_value(&doc.value, cfg_path, &mut diags);
  CheckReport { config_path: cfg_path.into(), mode: mode.into(), diagnostics: diags }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_dependency_graph(s: &DependencyGraphSnapshot, fmt: GraphFormat) -> Result<ConfigOutput, String> {
  let mut o = String::from(match fmt {
    GraphFormat::Dot => "digraph cordis {\n",
    GraphFormat::Mermaid => "graph TD\n",
    GraphFormat::Postcard => return cordis_integrity::codec::encode_postcard(s).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
  });
  if matches!(fmt, GraphFormat::Dot) {
    let esc = |x: &str| x.replace('"', "\\\"");
    s.nodes.iter().for_each(|n| {
      let _ = writeln!(o, "  \"{}\";", esc(n));
    });
    s.edges.iter().for_each(|(a, b)| {
      let _ = writeln!(o, "  \"{}\" -> \"{}\";", esc(a), esc(b));
    });
    o.push_str("}\n");
  } else {
    let fmt_node =
      |id: &str| if !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { id.to_owned() } else { format!("\"{}\"", id.replace('\\', "\\\\").replace('"', "\\\"")) };
    let connected: std::collections::HashSet<&str> = s.edges.iter().flat_map(|(a, b)| [a.as_str(), b.as_str()]).collect();
    s.nodes.iter().filter(|n| !connected.contains(n.as_str())).for_each(|n| {
      let _ = writeln!(o, "  {}", fmt_node(n));
    });
    s.edges.iter().for_each(|(a, b)| {
      let _ = writeln!(o, "  {} --> {}", fmt_node(a), fmt_node(b));
    });
  }
  Ok(ConfigOutput::Text(o))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_check_report(r: &CheckReport) -> String {
  if r.diagnostics.is_empty() {
    return format!("OK: {} (mode: {})", r.config_path, r.mode);
  }
  let mut o = format!("Check report for {} (mode: {})\n", r.config_path, r.mode);
  for d in &r.diagnostics {
    let p = d.path.as_deref().map_or_else(String::new, |s| format!(" [{s}]"));
    let _ = writeln!(o, "  {}{p}: {}", d.severity.tag(), d.message);
  }
  o
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_doctor_report(r: &DoctorReport) -> String {
  let mut o = format!("Cordis Doctor ({})\n", r.config_path);
  for c in &r.checks {
    let _ = writeln!(o, "  [{}] {}: {}", c.status.tag(), c.name, c.message);
  }
  let (p, w, f) = r.counts();
  let _ = write!(o, "Summary: {p} passed, {w} warnings, {f} failed");
  o
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_info(r: &InfoReport) -> String {
  let f = if r.features.is_empty() { "(none)".into() } else { r.features.join(", ") };
  let e = if r.env_files_loaded.is_empty() { "(none)".into() } else { r.env_files_loaded.join(", ") };
  format!(
    "Cordis CLI  : v{}\nConfig      : {}\nMode        : {}\nLog Level   : {}\nWASM Policy : {}\nFeatures    : {f}\nEnv Files   : {e}",
    r.version, r.config_path, r.mode, r.log_level, r.wasm_policy
  )
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Serializes any [`SchemaType`] (including custom plugin schemas) as a
/// pretty-printed JSON Schema Draft 2020-12 document.
pub fn export_schema_type_json_schema(schema: &SchemaType, title: Option<&str>, description: Option<&str>) -> Result<String, String> {
  let doc = schema.to_json_schema(title, description);
  let mut out = serde_json::to_string_pretty(&ConfigValueJson(&doc)).map_err(|e| e.to_string())?;
  out.push('\n');
  Ok(out)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn export_config_json_schema(service: Option<&str>) -> Result<String, String> {
  let (schema, title, description) = builtin_config_schema(service)?;
  export_schema_type_json_schema(schema, Some(title), Some(description))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_report_json<T: Serialize>(r: &T) -> Result<String, serde_json::Error> {
  serde_json::to_string_pretty(r)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn try_collect_info(o: &InfoOptions) -> Result<InfoReport, String> {
  let penv: BTreeMap<String, String> = std::env::vars().collect();
  let env_res = load_cli_env_for_config(&o.config_path, &o.env, Some(&penv)).map_err(|e| format!("failed to load .env files: {e}"))?;
  Ok(Rt::build_info_report(o, Some(&env_res), &penv))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_check(o: &CheckOptions, penv: Option<&BTreeMap<String, String>>) -> CheckReport {
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let (path, ps) = (Path::new(&o.path), o.path.clone());
  let (mut mode, mut diags) = (resolve_effective_mode(&o.env, env), Vec::new());
  let env_res = load_cli_env_for_config(&ps, &o.env, Some(env));
  match &env_res {
    Ok(r) => mode = r.mode.clone(),
    Err(e) => diags.push(Rt::fdiag("env_error", &ps, e.to_string())),
  }
  if !path.exists() {
    diags.push(Rt::fdiag("missing_file", &ps, format!("config file not found: {ps}")));
    return CheckReport { config_path: ps, mode, diagnostics: diags };
  }
  let wasm_paths = match Rt::run_check_or_doctor_load(path, &ps, env_res.as_ref(), o.env.env_prefix.as_deref(), &o.config_overrides) {
    Ok((val, _, errs)) => {
      diags.extend(errs.iter().map(|e| Rt::fdiag("yaml_syntax", &ps, &e.message)));
      Rt::check_config_value(&val, &ps, &mut diags);
      Rt::config_wasm_paths_from_value(&val)
    }
    Err((true, _)) => {
      diags.push(Rt::fdiag("missing_file", &ps, format!("config file not found: {ps}")));
      return CheckReport { config_path: ps, mode, diagnostics: diags };
    }
    Err((false, e)) => {
      diags.push(Rt::fdiag("config_error", &ps, e));
      Vec::new()
    }
  };
  let base = base_dir(path);
  for n in wasm_paths {
    let wp = resolve_rel(base, &n);
    if !wp.is_file() {
      diags.push(Rt::fdiag("missing_file", &n, format!("WASM plugin not found: {}", wp.display())));
    }
  }
  for ep in &o.extra_plugins {
    if let Err(e) = validate_wasm_plugin_path(ep) {
      diags.push(Rt::fdiag("plugin_policy", ep, e.to_string()));
    } else {
      let wp = resolve_rel(base, ep);
      if !wp.is_file() {
        diags.push(Rt::fdiag("missing_file", ep, format!("extra WASM plugin not found: {}", wp.display())));
      }
    }
  }
  CheckReport { config_path: ps, mode, diagnostics: diags }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_config(o: &ConfigOptions, penv: Option<&BTreeMap<String, String>>) -> Result<ConfigOutput, String> {
  let owned;
  let env = match penv {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let env_res = load_cli_env_for_config(&o.path, &o.env, Some(env)).map_err(|e| format!("failed to load .env files: {e}"))?;
  let active = resolve_config_sync(Path::new(&o.path), &env_res, o.env.env_prefix.as_deref(), &o.config_overrides)?;
  if let Some(ref target_mode_raw) = o.diff {
    let target_mode = validate_mode_name(target_mode_raw).map_err(|e| e.to_string())?.to_owned();
    let mut target_env_opts = o.env.clone();
    target_env_opts.mode = Some(target_mode.clone());
    let target_env = load_cli_env_for_config(&o.path, &target_env_opts, Some(env)).map_err(|e| format!("failed to load .env files for mode `{target_mode}`: {e}"))?;
    let target = resolve_config_sync(Path::new(&o.path), &target_env, target_env_opts.env_prefix.as_deref(), &o.config_overrides)?;
    let diff_val = Rt::diff_resolved_configs(&active, &target, o.key.as_deref(), o.reveal, o.origins);
    return Rt::encode_config_output(&diff_val, o.format);
  }
  let red = Rt::redact_config_value(&active.value, o.reveal);
  if o.origins {
    let leaves = Rt::collect_leaves_for_key(&red, o.key.as_deref()).ok_or_else(|| format!("config key `{}` not found", o.key.as_deref().unwrap_or_default()))?;
    let entries: Vec<(String, ConfigValue)> = leaves
      .into_iter()
      .map(|leaf| {
        let origin = Rt::env_origins_for_path(&active.env_origins, &leaf.positional_path).unwrap_or_else(|| Rt::lookup_winning_file(&active.file_origins, &leaf.positional_path)).to_owned();
        (leaf.path, ConfigValue::object(vec![("value".into(), leaf.value.clone()), ("origin".into(), ConfigValue::String(origin))]))
      })
      .collect();
    return Rt::encode_config_output(&ConfigValue::object(entries), o.format);
  }
  let sel = match o.key.as_deref() {
    Some(k) => lookup_config_key(&red, k).ok_or_else(|| format!("config key `{k}` not found"))?.clone(),
    None => red,
  };
  Rt::encode_config_output(&sel, o.format)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_doctor(o: &DoctorOptions, penv_opt: Option<&BTreeMap<String, String>>, base_opt: Option<&Path>) -> DoctorReport {
  use CheckStatus::*;
  let owned;
  let penv = match penv_opt {
    Some(m) => m,
    None => {
      owned = std::env::vars().collect();
      &owned
    }
  };
  let cfg_path = Path::new(&o.path);
  let base = base_opt.unwrap_or_else(|| base_dir(cfg_path));
  let (env_opts, extra, keys, unsigned, cli_overrides, target) = (&o.env, &o.extra_plugins, &o.trust_keys, o.allow_unsigned_wasm, &o.config_overrides, o.target.as_deref());
  let cs = cfg_path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&cs, env_opts, Some(penv));
  let enabled_feats = compiled_features();
  let disabled_feats = Rt::disabled_optional_features();
  let features_check = if disabled_feats.is_empty() {
    Rt::dcheck("features", Pass, format!("compiled features: {}", enabled_feats.join(", ")))
  } else {
    Rt::dcheck(
      "features",
      Warn,
      format!("compiled features: {} (disabled: {}; rebuild with `--features full-services` for all built-in services and HMR)", enabled_feats.join(", "), disabled_feats.join(", ")),
    )
  };
  let mut checks = vec![Rt::build_env_doctor_check(env_res.as_ref()), features_check];
  let mut wasm_paths = extra.to_vec();
  let mut resolved_value: Option<ConfigValue> = None;
  match Rt::run_check_or_doctor_load(cfg_path, &cs, env_res.as_ref(), env_opts.env_prefix.as_deref(), cli_overrides) {
    Ok((_, None, errs)) if !errs.is_empty() => checks.push(Rt::dcheck("config", Fail, Rt::format_yaml_errors(&cs, &errs))),
    Ok((val, mode_opt, _)) => {
      checks.push(Rt::dcheck("config", Pass, mode_opt.map_or_else(|| format!("parsed {cs}"), |m| format!("resolved {cs} (mode={m})"))));
      wasm_paths.extend(Rt::config_wasm_paths_from_value(&val));
      resolved_value = Some(val);
    }
    Err((_, e)) => checks.push(Rt::dcheck("config", Fail, if env_res.is_ok() { e } else { format!("config unreadable ({cs}): {e}") })),
  }
  #[cfg(feature = "builder")]
  if let Some(ref cfg_val) = resolved_value {
    Bld::check_plugin_build_toolchains(cfg_val, base, penv, target, &mut checks);
  }
  #[cfg(not(feature = "builder"))]
  let _ = (&resolved_value, target);
  let store = (!keys.is_empty()).then(|| load_trust_store_from_paths(keys, Some(base))).and_then(|r| r.map_err(|e| checks.push(Rt::dcheck("trust-store", Fail, e))).ok());
  for raw in wasm_paths {
    let res: Result<&str, String> = (|| {
      validate_wasm_plugin_path(&raw).map_err(|e| e.to_string())?;
      let p = resolve_rel(base, &raw);
      let bytes = read_bounded_bytes(&p, MAX_WASM_FILE_BYTES)
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { format!("missing file {}", p.display()) } else { format!("read WASM plugin {}: {e}", p.display()) })?;
      validate_wasm_component_header(Some(&p), &bytes).map_err(|e| format!("invalid WASM component header: {e}"))?;
      if let Some(ref st) = store {
        let se = |e: &dyn std::fmt::Display| format!("signature verification failed: {e}");
        let sb = read_bounded_bytes(&wasm_signature_sidecar_path(&p), MAX_SIGNATURE_FILE_BYTES).map_err(|e| se(&e))?;
        let env = decode_wasm_envelope(&sb).map_err(|e| se(&e))?;
        verify_wasm_envelope(st, &bytes, &env, None, None).map_err(|e| se(&e))?;
        Ok("valid WASM component and signature")
      } else if unsigned {
        Ok("valid WASM component header (unsigned allowed)")
      } else if !keys.is_empty() {
        Err("trust store failed to load; cannot verify WASM signature under strict trust policy".into())
      } else {
        Err("unsigned WASM plugin rejected under strict trust policy (pass --trust-key <path> or --allow-unsigned-wasm)".into())
      }
    })();
    let lbl = format!("plugin:{raw}");
    checks.push(match res {
      Ok(m) => Rt::dcheck(&lbl, Pass, m),
      Err(e) => Rt::dcheck(&lbl, Fail, e),
    });
  }
  DoctorReport { config_path: cs, checks }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn build_dependency_graph_from_value(value: &ConfigValue) -> DependencyGraphSnapshot {
  let mut es = Vec::new();
  Rt::collect_plugins(value, &mut es);
  let mut seen = HashSet::with_capacity(es.len() + 1);
  seen.insert("root");
  let (mut nodes, mut edges) = (vec!["root".to_owned()], Vec::with_capacity(es.len()));
  for (id, name, _, disabled) in es {
    if disabled {
      continue;
    }
    let l = id.unwrap_or(name);
    if seen.insert(l) {
      nodes.push(l.to_owned());
    }
    edges.push(("root".to_owned(), l.to_owned()));
  }
  DependencyGraphSnapshot { nodes, edges }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn build_dependency_graph(path: &Path, env_opts: &EnvLoadOptions, penv: Option<&BTreeMap<String, String>>, cli_overrides: &[(String, String)]) -> Result<DependencyGraphSnapshot, String> {
  let ps = path.to_string_lossy().into_owned();
  let env_res = load_cli_env_for_config(&ps, env_opts, penv).map_err(|e| format!("failed to load .env files: {e}"))?;
  let resolved = resolve_config_sync(path, &env_res, env_opts.env_prefix.as_deref(), cli_overrides)?;
  Ok(build_dependency_graph_from_value(&resolved.value))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_keygen(o: &KeygenOptions) -> Result<KeygenOutput, String> {
  let (sk_p, pk_p) = (PathBuf::from(&o.out_secret), PathBuf::from(&o.out_public));
  let kp = MlDsa65Keypair::generate().map_err(|e| format!("keygen failed: {e}"))?;
  let key_id = kp.public_key().key_id();
  let env = SecretKeyFileEnvelope { version: SECRET_KEY_FILE_VERSION, secret_key_bytes: Zeroizing::new(kp.secret_key().try_to_bytes().map_err(|e| format!("encode secret key: {e}"))?.to_vec()) };
  let sk_b = Zeroizing::new(encode_postcard(&env).map_err(|e| format!("encode secret key: {e}"))?);
  let pk_b = kp.public_key().to_postcard().map_err(|e| format!("encode public key: {e}"))?;
  Rt::write_file_atomic_with_mode(&sk_p, &sk_b, 0o600, "secret key", o.force)?;
  if let Err(err) = Rt::write_file_atomic_with_mode(&pk_p, &pk_b, 0o644, "public key", o.force) {
    if !o.force {
      let _ = std::fs::remove_file(&sk_p);
    }
    return Err(err);
  }
  Ok(KeygenOutput { secret_key_path: sk_p, public_key_path: pk_p, key_id })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_sign_wasm(o: &SignWasmOptions) -> Result<SignWasmOutput, String> {
  let (wp, sk_path) = (PathBuf::from(&o.wasm_path), Path::new(&o.secret_key_path));
  validate_secret_key_permissions(sk_path)?;
  let (bytes, sk) = (Rt::read_valid_wasm(&wp)?, load_secret_key(sk_path)?);
  let pname = resolve_wasm_signing_plugin_name(&wp, o.plugin_name.as_deref(), None).ok_or_else(|| "unable to determine plugin name (pass --plugin-name)".to_string())?;
  let env = sign_wasm_artifact(&sk, &bytes, Some(pname.clone()), None).map_err(|e| format!("sign failed: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  write_file_atomic(&sp, &encode_wasm_envelope(&env).map_err(|e| e.to_string())?, "signature")?;
  Ok(SignWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: pname })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_sign_ledger(o: &SignLedgerOptions) -> Result<SignLedgerOutput, String> {
  let (lp, sk_path) = (PathBuf::from(&o.ledger_path), Path::new(&o.secret_key_path));
  validate_secret_key_permissions(sk_path)?;
  let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
  let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
  let cp = ledger.sign_checkpoint(&load_secret_key(sk_path)?).map_err(|e| format!("sign checkpoint: {e}"))?;
  let sp = o.out_path.as_deref().map_or_else(|| PathBuf::from(format!("{}.sig", lp.display())), PathBuf::from);
  write_file_atomic(&sp, &cp.to_postcard().map_err(|e| e.to_string())?, "checkpoint")?;
  Ok(SignLedgerOutput { ledger_path: lp, signature_path: sp, entry_count: cp.entry_count, head_hash: cp.head_hash, signer_key_id: cp.key_id })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_verify_ledger(o: &VerifyLedgerOptions) -> Result<VerifyLedgerOutput, String> {
  let lp = PathBuf::from(&o.ledger_path);
  let raw = read_bounded_bytes(&lp, MAX_LEDGER_FILE_BYTES).map_err(|e| format!("read ledger: {e}"))?;
  let ledger = IntegrityLedger::from_postcard_verified(&raw).map_err(|e| format!("invalid ledger: {e}"))?;
  let (entry_count, head_hash) = (ledger.total_count(), ledger.head());
  if o.sig_path.is_none() && o.trust_keys.is_empty() {
    return Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: None, entry_count, head_hash, signer_key_id: None });
  }
  ensure(!(o.trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify ledger checkpoint".to_owned())?;
  let sp = o.sig_path.as_deref().map_or_else(|| LedgerCheckpoint::sidecar_path_for(&lp), PathBuf::from);
  let cp = LedgerCheckpoint::from_postcard(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read checkpoint: {e}"))?).map_err(|e| format!("invalid checkpoint: {e}"))?;
  let store = load_trust_store_from_paths(&o.trust_keys, None)?;
  let now_unix_secs = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "system clock precedes UNIX epoch".to_owned())?.as_secs();
  ledger.verify_checkpoint_with_trust_store_at(&cp, &store, now_unix_secs).map_err(|e| match e {
    cordis_integrity::IntegrityError::UntrustedKey(id) => format!("checkpoint signed by untrusted key {id}"),
    other => format!("verify checkpoint failed: {other}"),
  })?;
  Ok(VerifyLedgerOutput { ledger_path: lp, signature_path: Some(sp), entry_count, head_hash, signer_key_id: Some(cp.key_id) })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_verify_wasm(o: &VerifyWasmOptions) -> Result<VerifyWasmOutput, String> {
  ensure(!(o.trust_keys.is_empty()), || "missing required `--trust-key <path>` to verify WASM signature".to_owned())?;
  let wp = PathBuf::from(&o.wasm_path);
  let bytes = Rt::read_valid_wasm(&wp)?;
  let sp = o.sig_path.as_deref().map_or_else(|| wasm_signature_sidecar_path(&wp), PathBuf::from);
  let env = decode_wasm_envelope(&read_bounded_bytes(&sp, MAX_SIGNATURE_FILE_BYTES).map_err(|e| format!("read sig: {e}"))?).map_err(|e| format!("invalid sig: {e}"))?;
  let store = load_trust_store_from_paths(&o.trust_keys, None)?;
  verify_wasm_envelope(&store, &bytes, &env, o.plugin_name.as_deref(), None).map_err(|e| format!("verify failed: {e}"))?;
  Ok(VerifyWasmOutput { wasm_path: wp, signature_path: sp, digest: env.body.artifact_digest, signer_key_id: env.key_id, plugin_name: env.body.plugin_name })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_wit(version: &str, out_path: Option<&str>) -> Result<String, String> {
  let (v, content) = resolve_wit_contract(version)?;
  let Some(p) = out_path else { return Ok(content.to_string()) };
  write_file_atomic(Path::new(p), content.as_bytes(), "WIT")?;
  Ok(format!("Wrote cordis:plugin@{v} WIT contract to {p} ({} bytes)", content.len()))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_schema(service: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  Rt::emit_schema_output(export_config_json_schema(service)?, out_path)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_schema_for_type(schema: &SchemaType, title: Option<&str>, description: Option<&str>, out_path: Option<&str>) -> Result<String, String> {
  Rt::emit_schema_output(export_schema_type_json_schema(schema, title, description)?, out_path)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_schema_file(schema_path: &str, out_path: Option<&str>) -> Result<String, String> {
  let path = Path::new(schema_path);
  let bytes = read_bounded_bytes(path, MAX_CONFIG_FILE_BYTES).map_err(|e| format!("read schema {schema_path}: {e}"))?;
  let schema: SchemaType = serde_json::from_slice(&bytes).map_err(|e| format!("invalid SchemaType JSON {schema_path}: {e}"))?;
  run_schema_for_type(&schema, path.file_stem().and_then(|s| s.to_str()), None, out_path)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn run_manifest(action: &ManifestAction) -> Result<String, String> {
  match action {
    ManifestAction::Compile { input_path, out_path } => {
      let ip = Path::new(input_path);
      let m = load_wasm_manifest_file(ip)?;
      let b = encode_postcard(&m).map_err(|e| format!("encode manifest: {e}"))?;
      let op = out_path.as_ref().map_or_else(|| Rt::default_manifest_output_path(ip), PathBuf::from);
      write_file_atomic(&op, &b, "manifest")?;
      Ok(format!("Compiled WASM manifest\nInput   : {}\nOutput  : {}\nPlugin  : {}\nSize    : {} bytes", ip.display(), op.display(), m.name, b.len()))
    }
    ManifestAction::Inspect { path, json } => {
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { serde_json::to_string_pretty(&m).map_err(|e| e.to_string()) } else { Ok(format!("Manifest: {path}\nName    : {}\nInject  : {:?}", m.name, m.inject)) }
    }
    ManifestAction::Validate { path, json } => {
      #[derive(serde::Serialize)]
      struct ValidManifest<'a> {
        path: &'a str,
        name: &'a str,
        valid: bool,
      }
      let m = load_wasm_manifest_file(Path::new(path))?;
      if *json { serde_json::to_string(&ValidManifest { path, name: &m.name, valid: true }).map_err(|e| e.to_string()) } else { Ok(format!("OK: valid WASM manifest {path} ({})", m.name)) }
    }
  }
}
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const FRAME_HEADER_LEN: usize = 4;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum IpcMessage {
  ConfigBootstrap(ConfigBootstrap),
  Start(StartPayload),
  Shared(SharedState),
  Heartbeat(HeartbeatPayload),
  Exit(ExitPayload),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug)]
pub enum IpcError {
  EmptyFrame,
  FrameTooLarge { len: usize, max: usize },
  TruncatedFrame { expected: usize, actual: usize },
  Encode(String),
  Decode(String),
  Io(std::io::Error),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(IpcError, |s, f| match s {
  Self::EmptyFrame => f.write_str("IPC frame length must be non-zero"),
  Self::FrameTooLarge { len, max } => write!(f, "IPC frame {len} exceeds max {max}"),
  Self::TruncatedFrame { expected, actual } => write!(f, "IPC frame truncated: {actual}/{expected}"),
  Self::Encode(e) => write!(f, "postcard encode: {e}"),
  Self::Decode(e) => write!(f, "postcard decode: {e}"),
  Self::Io(e) => write!(f, "IPC I/O: {e}"),
});
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_from_err!(IpcError; std::io::Error => Io);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn encode_frame(message: &IpcMessage, max: usize) -> Result<Vec<u8>, IpcError> {
  let payload = encode_postcard(message).map_err(|e| IpcError::Encode(e.to_string()))?;
  Rt::check_len(payload.len(), max)?;
  let n = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge { len: payload.len(), max })?;
  let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
  frame.extend_from_slice(&n.to_be_bytes());
  frame.extend_from_slice(&payload);
  Ok(frame)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn decode_frame(bytes: &[u8], max: usize) -> Result<(IpcMessage, usize), IpcError> {
  ensure(!(bytes.len() < FRAME_HEADER_LEN), || IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: bytes.len() })?;
  let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
  Rt::check_len(len, max)?;
  let total = FRAME_HEADER_LEN.saturating_add(len);
  ensure(!(bytes.len() < total), || IpcError::TruncatedFrame { expected: total, actual: bytes.len() })?;
  Ok((decode_postcard(&bytes[FRAME_HEADER_LEN..total]).map_err(|e| IpcError::Decode(e.to_string()))?, total))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, msg: &IpcMessage, max: usize) -> Result<(), IpcError> {
  w.write_all(&encode_frame(msg, max)?).await?;
  w.flush().await?;
  Ok(())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Option<IpcMessage>, IpcError> {
  let (mut hdr, mut filled) = ([0u8; FRAME_HEADER_LEN], 0);
  while filled < FRAME_HEADER_LEN {
    let n = r.read(&mut hdr[filled..]).await?;
    if n == 0 {
      return if filled == 0 { Ok(None) } else { Err(IpcError::TruncatedFrame { expected: FRAME_HEADER_LEN, actual: filled }) };
    }
    filled += n;
  }
  let len = u32::from_be_bytes(hdr) as usize;
  Rt::check_len(len, max)?;
  let mut payload = vec![0u8; len];
  r.read_exact(&mut payload).await.map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { IpcError::TruncatedFrame { expected: len, actual: 0 } } else { IpcError::Io(e) })?;
  Ok(Some(decode_postcard(&payload).map_err(|e| IpcError::Decode(e.to_string()))?))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl WorkerExitStatus {
  fn resolved_exit_code(&self, ensure_non_zero: bool) -> i32 {
    let c = self.code.or_else(|| self.signal.map(SignalKind::exit_code)).unwrap_or(1);
    if ensure_non_zero && c == 0 { 1 } else { c }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitDecision {
  Stop { exit_code: i32, reason: String },
  RestartImmediate,
  RestartAfter { delay_ms: u64 },
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl SupervisorPolicy {
  pub fn new(config: DaemonConfig) -> Self {
    Self { config, crash_timestamps: VecDeque::new() }
  }
  fn set_config(&mut self, config: DaemonConfig) {
    self.config = config;
  }
  ref_getters! { crash_count -> usize : |s| s.crash_timestamps.len(); }
  pub fn evaluate_exit(&mut self, s: WorkerExitStatus, now_ms: u64) -> ExitDecision {
    let auto = self.config.enabled && self.config.auto_restart;
    let stop_reason = if !s.started {
      Some("worker exited before sending Start".into())
    } else if s.exiting {
      Some("worker exited during graceful shutdown".into())
    } else if s.code == Some(0) {
      Some("worker exited cleanly (0)".into())
    } else if s.code == Some(EXIT_CODE_FATAL) {
      Some("worker requested fatal stop (52)".into())
    } else if let Some(sig) = s.signal.filter(|&sig| !s.heartbeat_timed_out || (sig == SignalKind::SigKill && !auto)) {
      Some(format!("worker terminated by {sig}"))
    } else if s.code != Some(EXIT_CODE_RELOAD) && !auto {
      Some(format!("worker exited with code {}", s.code.unwrap_or(1)))
    } else {
      None
    };
    if let Some(reason) = stop_reason {
      return ExitDecision::Stop { exit_code: s.resolved_exit_code(false), reason };
    }
    if s.uptime_ms.is_some_and(|u| u >= self.config.stability_threshold_ms) {
      self.crash_timestamps.clear();
    }
    if s.code == Some(EXIT_CODE_RELOAD) {
      return ExitDecision::RestartImmediate;
    }
    let win = self.config.crash_window_ms;
    while self.crash_timestamps.front().is_some_and(|&t| now_ms.saturating_sub(t) > win) {
      self.crash_timestamps.pop_front();
    }
    self.crash_timestamps.push_back(now_ms);
    let n = self.crash_timestamps.len();
    if n > self.config.max_restarts {
      let reason = format!("daemon: crashed {n} times within {win}ms (limit: {})", self.config.max_restarts);
      return ExitDecision::Stop { exit_code: s.resolved_exit_code(true), reason };
    }
    let max_d = self.config.max_restart_delay_ms.max(self.config.restart_delay_ms) as f64;
    let mult = self.config.backoff_multiplier.max(1.0).powi(n.saturating_sub(1) as i32);
    let raw = (self.config.restart_delay_ms as f64) * mult;
    let delay_ms = if !raw.is_finite() || raw >= max_d { max_d as u64 } else { raw.max(0.0).round() as u64 };
    if delay_ms == 0 { ExitDecision::RestartImmediate } else { ExitDecision::RestartAfter { delay_ms } }
  }
}
pub const WORKER_IPC_FLAG: &str = "--worker-ipc";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl WorkerLaunchSpec {
  pub fn current_exe() -> std::io::Result<Self> {
    Ok(Self { program: std::env::current_exe()?, pre_args: Vec::new(), extra_env: Vec::new() })
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl ShutdownSignals {
  pub fn new() -> std::io::Result<Self> {
    #[cfg(unix)]
    {
      use tokio::signal::unix::{SignalKind as TokioSignalKind, signal};
      Ok(Self { sigint: signal(TokioSignalKind::interrupt())?, sigterm: signal(TokioSignalKind::terminate())?, sighup: signal(TokioSignalKind::hangup())? })
    }
    #[cfg(not(unix))]
    {
      Ok(Self {})
    }
  }
  pub async fn recv(&mut self) -> SignalKind {
    #[cfg(unix)]
    {
      tokio::select! {
        _ = self.sigint.recv() => SignalKind::SigInt,
        _ = self.sigterm.recv() => SignalKind::SigTerm,
        _ = self.sighup.recv() => SignalKind::SigHup,
      }
    }
    #[cfg(not(unix))]
    {
      let _ = tokio::signal::ctrl_c().await;
      SignalKind::SigInt
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct SocketDirGuard(Option<PathBuf>);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl SocketDirGuard {
  fn path(&self) -> &Path {
    self.0.as_deref().unwrap_or_else(|| Path::new(""))
  }
  async fn cleanup_async(mut self) {
    if let Some(dir) = self.0.take() {
      let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_dir_all(&dir);
      })
      .await;
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Drop for SocketDirGuard {
  fn drop(&mut self) {
    if let Some(dir) = self.0.take() {
      let _ = std::fs::remove_dir_all(&dir);
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn create_private_socket_dir() -> std::io::Result<PathBuf> {
  const MAX_ATTEMPTS: usize = 16;
  let base = std::env::temp_dir();
  let pid = std::process::id();
  for _ in 0..MAX_ATTEMPTS {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| std::io::Error::other(format!("getrandom failed: {e}")))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&rnd);
    let dir = base.join(format!("cordis-ipc-{pid}-{hex}"));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(&dir) {
      Ok(()) => return Ok(dir),
      Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
      Err(e) => return Err(e),
    }
  }
  Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "failed to create unique private socket directory"))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn bind_unix_listener(socket_path: &Path) -> std::io::Result<UnixListener> {
  let _ = std::fs::remove_file(socket_path);
  let listener = UnixListener::bind(socket_path)?;
  #[cfg(unix)]
  std::fs::set_permissions(socket_path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
  Ok(listener)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Supervisor {
  pub fn new(config: WorkerConfig, launch_spec: WorkerLaunchSpec) -> Self {
    Self { config, launch_spec, max_frame_size: DEFAULT_MAX_FRAME_SIZE, startup_timeout: Duration::from_secs(30), ipc_write_timeout: Duration::from_secs(10) }
  }
  pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
    self.startup_timeout = timeout.max(Duration::from_millis(1));
    self
  }
  pub fn with_ipc_write_timeout(mut self, timeout: Duration) -> Self {
    self.ipc_write_timeout = timeout.max(Duration::from_millis(1));
    self
  }
  async fn write_ipc(&self, stream: &mut tokio::net::UnixStream, msg: &IpcMessage) -> Result<(), IpcError> {
    tokio::time::timeout(self.ipc_write_timeout, write_frame(stream, msg, self.max_frame_size))
      .await
      .map_err(|_| IpcError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timed out")))?
  }
  pub async fn run(self) -> Result<SupervisorOutcome, IpcError> {
    let mut signals = ShutdownSignals::new()?;
    let (sock_dir, expected_uid) = tokio::task::spawn_blocking(|| -> std::io::Result<(PathBuf, u32)> {
      let dir = create_private_socket_dir()?;
      #[cfg(unix)]
      let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir)?);
      #[cfg(not(unix))]
      let uid = 0u32;
      Ok((dir, uid))
    })
    .await
    .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket dir task failed: {e}"))))??;
    let sock_dir_guard = SocketDirGuard(Some(sock_dir));
    #[cfg(not(unix))]
    let _ = expected_uid;
    let sock_path = sock_dir_guard.path().join("worker.sock");
    let mut policy = SupervisorPolicy::new(self.config.daemon.clone());
    let mut shared = SharedState { start_time_ms: now_epoch_ms(), entries: Default::default() };
    let mut restarts = 0usize;
    let outcome = loop {
      let rm_path = sock_path.clone();
      let _ = tokio::task::spawn_blocking(move || {
        let _ = std::fs::remove_file(&rm_path);
      })
      .await;
      let listener = UnixListener::bind(&sock_path)?;
      #[cfg(unix)]
      {
        let perm_path = sock_path.clone();
        tokio::task::spawn_blocking(move || std::fs::set_permissions(&perm_path, std::os::unix::fs::PermissionsExt::from_mode(0o600)))
          .await
          .map_err(|e| IpcError::Io(std::io::Error::other(format!("socket chmod task failed: {e}"))))??;
      }
      let mut cmd = Command::new(&self.launch_spec.program);
      cmd.args(&self.launch_spec.pre_args).arg(WORKER_IPC_FLAG).arg(&sock_path).stdin(Stdio::null());
      for (k, v) in &self.launch_spec.extra_env {
        if is_dangerous_env_key(k) {
          eprintln!("cordis warning: supervisor skipping dangerous env key `{k}`");
        } else {
          cmd.env(k, v);
        }
      }
      let mut child = cmd.spawn()?;
      let (mut started, mut started_at, mut exiting) = (false, None::<Instant>, false);
      let mut exit_timeout_ms = self.config.daemon.exit_timeout_ms;
      let initial_hb = self.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
      let initial_deadline = tokio::time::Instant::now() + initial_hb.map_or(self.startup_timeout, |hb| hb.min(self.startup_timeout));
      let (mut heartbeat_timeout, mut heartbeat_deadline, mut heartbeat_timed_out) = (initial_hb, Some(initial_deadline), false);
      let (mut startup_signal, mut ipc_error) = (None::<SignalKind>, false);
      let accepted = tokio::select! {
        res = listener.accept() => Some(res?),
        _ = tokio::time::sleep(self.startup_timeout) => {
          eprintln!("cordis supervisor ipc error: worker did not connect within {}ms", self.startup_timeout.as_millis());
          ipc_error = true;
          let _ = child.start_kill();
          None
        }
        _ = child.wait() => None,
        sig = signals.recv() => { (exiting, startup_signal) = (true, Some(sig)); let _ = child.start_kill(); None }
      };
      drop(listener);
      if let Some((mut stream, _)) = accepted {
        #[cfg(unix)]
        let peer_err = match stream.peer_cred() {
          Ok(cred) if cred.uid() != expected_uid => Some(format!("rejecting worker connection from unexpected uid {} (expected {expected_uid})", cred.uid())),
          Ok(cred) if child.id().map(|id| id as _) != cred.pid() || child.id().is_none() => {
            Some(format!("rejecting worker connection from unexpected pid {:?} (expected {:?})", cred.pid(), child.id()))
          }
          Ok(_) => None,
          Err(err) => Some(format!("failed to inspect peer credentials: {err}")),
        };
        #[cfg(not(unix))]
        let peer_err: Option<String> = None;
        if let Some(msg) = peer_err {
          eprintln!("cordis supervisor ipc error: {msg}");
          ipc_error = true;
          let _ = child.start_kill();
        } else if let Err(err) = self.write_ipc(&mut stream, &IpcMessage::ConfigBootstrap(ConfigBootstrap { config: self.config.clone(), shared: shared.clone() })).await {
          eprintln!("cordis supervisor ipc error: {err}");
          ipc_error = true;
          let _ = child.start_kill();
        } else {
          loop {
            tokio::select! {
              frame = read_frame(&mut stream, self.max_frame_size) => match frame {
                Ok(Some(IpcMessage::Start(s))) => {
                  (started, started_at, exit_timeout_ms) = (true, Some(Instant::now()), s.daemon.exit_timeout_ms);
                  heartbeat_timeout = s.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
                  heartbeat_deadline = heartbeat_timeout.map(|d| tokio::time::Instant::now() + d);
                  policy.set_config(s.daemon);
                }
                Ok(Some(IpcMessage::Shared(st))) => shared = st,
                Ok(Some(IpcMessage::Heartbeat(_))) => if let Some(d) = heartbeat_timeout { heartbeat_deadline = Some(tokio::time::Instant::now() + d); },
                Ok(Some(IpcMessage::Exit(_))) => { exiting = true; break; }
                Ok(Some(IpcMessage::ConfigBootstrap(_)) | None) => break,
                Err(err) => { eprintln!("cordis supervisor ipc error: {err}"); ipc_error = true; break; }
              },
              _ = async { match heartbeat_deadline { Some(d) => tokio::time::sleep_until(d).await, None => std::future::pending::<()>().await } } => {
                heartbeat_timed_out = true;
                let _ = child.start_kill();
                break;
              }
              sig = signals.recv() => {
                exiting = true;
                let _ = self.write_ipc(&mut stream, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None })).await;
                break;
              }
            }
          }
        }
      }
      let mut ipc_killed = false;
      let reap_timeout = if exiting && exit_timeout_ms > 0 {
        Some((Duration::from_millis(exit_timeout_ms), false))
      } else if ipc_error {
        Some((Duration::from_millis(250), true))
      } else {
        None
      };
      let status = match reap_timeout {
        Some((dur, mark_ipc)) => match tokio::time::timeout(dur, child.wait()).await {
          Ok(res) => res?,
          Err(_) => {
            ipc_killed |= mark_ipc;
            let _ = child.start_kill();
            child.wait().await?
          }
        },
        None => child.wait().await?,
      };
      if let Some(sig) = startup_signal {
        break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during startup") };
      }
      let exit_status = WorkerExitStatus {
        code: if ipc_error && status.code() == Some(0) { Some(1) } else { status.code() },
        signal: Rt::exit_status_signal(&status),
        started,
        uptime_ms: started_at.map(|t| t.elapsed().as_millis() as u64),
        exiting,
        heartbeat_timed_out: heartbeat_timed_out || ipc_killed,
      };
      match policy.evaluate_exit(exit_status, now_epoch_ms()) {
        ExitDecision::Stop { exit_code, reason } => break SupervisorOutcome { exit_code, restarts, stop_reason: reason },
        ExitDecision::RestartImmediate => restarts += 1,
        ExitDecision::RestartAfter { delay_ms } => {
          restarts += 1;
          eprintln!("cordis supervisor: restarting worker in {delay_ms}ms (attempt {restarts})");
          tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            sig = signals.recv() => break SupervisorOutcome { exit_code: sig.exit_code(), restarts, stop_reason: format!("supervisor received {sig} during restart backoff") },
          }
        }
      }
    };
    sock_dir_guard.cleanup_async().await;
    Ok(outcome)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Tracks active `@cordisjs/env` fibers so watch-mode `.env` hot reloads can refresh `std:env`.
#[derive(Clone, Default)]
pub struct EnvReloadRegistry {
  entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
  next_id: Arc<AtomicU64>,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl EnvReloadRegistry {
  pub fn new() -> Self {
    Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>) -> u64 {
    self.register_arc(ctx, config, reader_dir, Arc::new(process_env))
  }
  fn register_arc(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: Arc<BTreeMap<String, String>>) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    lock(&self.entries).insert(id, EnvReloadEntry { ctx, config, reader_dir, process_env });
    id
  }
  pub fn unregister(&self, id: u64) {
    lock(&self.entries).remove(&id);
  }
  /// Reloads all active `@cordisjs/env` fibers, atomically replacing each fiber's `std:env` registration.
  pub async fn reload_all(&self) {
    let dead = |c: &Context| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed);
    let snapshot: Vec<_> = {
      let mut entries = lock(&self.entries);
      entries.retain(|_, e| !dead(&e.ctx));
      entries.iter().map(|(&id, e)| (id, e.ctx.clone(), e.config.clone(), e.reader_dir.clone(), Arc::clone(&e.process_env))).collect()
    };
    for (id, ctx, config, reader_dir, process_env) in snapshot {
      if dead(&ctx) {
        self.unregister(id);
      } else if let Ok(Ok(loaded)) = tokio::task::spawn_blocking(move || load_env_with_config(&FsFileReader::new(reader_dir), &process_env, &config)).await
        && lock(&self.entries).contains_key(&id)
      {
        let _ = ctx.set_named("std:env", Arc::new(loaded));
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_env_config_value(v: &ConfigValue) -> Result<EnvConfig, String> {
  Rt::decode_cv(v)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub fn parse_template_config_value(v: &ConfigValue) -> Result<cordis_template::TemplateConfig, String> {
  #[derive(Default, Deserialize)]
  #[serde(default, deny_unknown_fields)]
  struct Dto {
    max_fuel: Option<u64>,
    max_depth: Option<usize>,
    max_loop_iterations: Option<usize>,
    max_allocations: Option<usize>,
    max_artifacts: Option<usize>,
    max_source_bytes: Option<usize>,
    max_scoped_per_shard: Option<usize>,
    max_concurrent_renders: Option<usize>,
    render_permit_timeout_ms: Option<u64>,
  }
  fn pos<T: PartialEq + From<u8>>(name: &str, val: Option<T>, default: T) -> Result<T, String> {
    match val {
      Some(v) if v == T::from(0) => Err(format!("`{name}` must be >= 1")),
      Some(v) => Ok(v),
      None => Ok(default),
    }
  }
  let d: Dto = Rt::decode_cv(v)?;
  let mut cfg = cordis_template::TemplateConfig::default();
  let l = &mut cfg.limits;
  l.max_fuel = pos("max_fuel", d.max_fuel, l.max_fuel)?;
  l.max_depth = pos("max_depth", d.max_depth, l.max_depth)?;
  l.max_loop_iterations = pos("max_loop_iterations", d.max_loop_iterations, l.max_loop_iterations)?;
  l.max_allocations = pos("max_allocations", d.max_allocations, l.max_allocations)?;
  cfg.max_artifacts = pos("max_artifacts", d.max_artifacts, cfg.max_artifacts)?;
  cfg.max_source_bytes = pos("max_source_bytes", d.max_source_bytes, cfg.max_source_bytes)?;
  cfg.max_scoped_per_shard = pos("max_scoped_per_shard", d.max_scoped_per_shard, cfg.max_scoped_per_shard)?;
  cfg.max_concurrent_renders = pos("max_concurrent_renders", d.max_concurrent_renders, cfg.max_concurrent_renders)?;
  if let Some(ms) = d.render_permit_timeout_ms {
    cfg.render_permit_timeout = std::time::Duration::from_millis(ms);
  }
  Ok(cfg)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
  if let Some(cap) = builtin_service_feature(name)
    && !cap.enabled
  {
    return Err(format!("feature_disabled: built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature));
  }
  match name {
    "@cordisjs/env" => Rt::decode_cv::<EnvConfig>(cfg).map(|_| ()),
    #[cfg(feature = "server")]
    "@cordisjs/server" => Rt::decode_cv::<cordis_server::ServerConfig>(cfg).map(|_| ()),
    #[cfg(feature = "http")]
    "@cordisjs/http" => Rt::decode_cv::<HttpConfig>(cfg).map(|_| ()),
    #[cfg(feature = "template")]
    "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
    _ => Ok(()),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "http"))]
pub use cordis_package_wasm::bridges::LateBindingHttpBridge;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl RegisteredWasmBridges {
  pub fn dispose(&self) {
    #[cfg(feature = "server")]
    self.route_registry.detach_http_bridge();
    #[cfg(feature = "http")]
    self.http_bridge.clear_all();
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
pub fn register_builtin_components_with_wasm_loader(
  map: &ComponentMap, fs: Fs, logger: Logger, base_dir: Option<PathBuf>, env_map: Option<Arc<BTreeMap<String, String>>>, route_registry: wasm_bridges::ServerRouteRegistry, allow_loopback_http: bool,
  wasm_loader: Option<wasm::WasmPluginLoader>, env_reload: Option<EnvReloadRegistry>, #[cfg(feature = "template")] template_registry: Option<TemplateServiceRegistry>,
  #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
) {
  let (bd, em) = (base_dir.clone(), env_map.clone());
  Rt::reg_sync(map, "@cordisjs/env", move |ctx, decl| {
    let cfg = parse_env_config_value(&decl).map_err(|e| Rt::ce("@cordisjs/env config", e))?;
    let reader_dir = bd.clone().unwrap_or_else(|| PathBuf::from("."));
    let penv = em.as_ref().map_or_else(|| Arc::new(std::env::vars().collect()), Arc::clone);
    let _ = ctx.provide_named("std:env", Arc::new(load_env_with_config(&FsFileReader::new(reader_dir.clone()), &penv, &cfg).map_err(|e| Rt::ce("@cordisjs/env", e))?))?;
    env_reload.as_ref().map_or(Ok(EffectOutput::None), |reg| {
      let (id, reg_c) = (reg.register_arc(ctx.clone(), cfg, reader_dir, penv), reg.clone());
      Rt::sync_disposer(move || reg_c.unregister(id))
    })
  });
  Rt::reg_sync(map, "@cordisjs/fs", move |ctx, _| ctx.provide(Arc::new(fs.clone())).map(|_| EffectOutput::None));
  Rt::reg_sync(map, "@cordisjs/logger", move |ctx, _| Rt::pn(&ctx, "std:logger", logger.clone()).map(|_| EffectOutput::None));
  #[cfg(feature = "server")]
  Rt::reg_async(map, "@cordisjs/server", move |ctx, decl| {
    let rr = route_registry.clone();
    async move {
      let cfg: cordis_server::ServerConfig = Rt::decode_cv(&decl).map_err(|e| Rt::ce("@cordisjs/server config", e))?;
      let br = Arc::new(wasm_bridges::WasmHttpBridge::new(cordis_server::Server::start(&ctx, cfg).await.map_err(|e| Rt::ce("@cordisjs/server", e))?));
      ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
      let id = rr.attach_http_bridge((*br).clone()).map_err(|e| Rt::ce("@cordisjs/server attach", e))?;
      Rt::sync_disposer(move || rr.detach_http_bridge_if(id))
    }
  });
  #[cfg(not(feature = "server"))]
  let _ = route_registry;
  #[cfg(feature = "http")]
  Rt::reg_sync(map, "@cordisjs/http", move |ctx, decl| {
    let http = Http::register(&ctx, Rt::decode_cv(&decl).map_err(|e| Rt::ce("@cordisjs/http config", e))?)?;
    http_bridge.as_ref().map_or(Ok(EffectOutput::None), |bridge| {
      let rpc = Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(http), wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http)));
      let (gid, b) = (bridge.set_active(rpc), bridge.clone());
      Rt::sync_disposer(move || b.clear_active_if(gid))
    })
  });
  #[cfg(not(feature = "http"))]
  let _ = allow_loopback_http;
  #[cfg(feature = "timer")]
  Rt::reg_sync(map, "@cordisjs/timer", |ctx, _| ctx.provide(Arc::new(cordis_timer::TimerService)).map(|_| EffectOutput::None));
  #[cfg(feature = "ssr")]
  Rt::reg_sync(map, "@cordisjs/ssr", |ctx, _| {
    let (br, mut head) = (wasm_bridges::SsrBridge::new(), cordis_ssr::RenderHead::new());
    let hook_br = br.clone();
    head.register_async_fn(move |info| {
      let (br, path, title) = (hook_br.clone(), info.path.clone(), info.title.clone());
      async move { br.collect_head_elements(&path, &title).await.iter().map(|el| cordis_ssr::IntoHtml::into_html(wasm_bridges::ssr::SsrBridge::to_ssr_head_element(el))).collect() }
    });
    Rt::pn(&ctx, "std:ssr", head)?;
    Rt::pn(&ctx, SSR_BRIDGE_SERVICE, br.clone())?;
    Rt::pn(&ctx, cordis_package_wasm::wire::services::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))?;
    Ok(EffectOutput::None)
  });
  #[cfg(all(feature = "template", feature = "hmr"))]
  let hmr_tpl_reg = template_registry.clone();
  #[cfg(feature = "template")]
  Rt::reg_sync(map, "@cordisjs/template", move |ctx, decl| {
    let svc = Arc::new(cordis_template::TemplateService::with_config(parse_template_config_value(&decl).map_err(|e| Rt::ce("@cordisjs/template config", e))?));
    ctx.provide(Arc::clone(&svc))?;
    template_registry.as_ref().map_or(Ok(EffectOutput::None), |reg| {
      let (id, reg_c) = (reg.register(svc), reg.clone());
      Rt::sync_disposer(move || reg_c.unregister(id))
    })
  });
  #[cfg(feature = "hmr")]
  Rt::reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
    let loader = wasm_loader.clone().ok_or_else(|| Rt::ce("@cordisjs/hmr", "WasmPluginLoader is required for @cordisjs/hmr"))?;
    let hmr = WasmHmr::new(ctx.clone(), loader, HmrConfig::default());
    #[cfg(feature = "template")]
    if let Some(ref reg) = hmr_tpl_reg {
      hmr.bind_template_registry(reg);
    }
    let h = hmr.clone();
    Rt::pn(&ctx, "std:hmr", hmr)?;
    Rt::sync_disposer(move || h.dispose())
  });
  #[cfg(not(feature = "hmr"))]
  let _ = wasm_loader;
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Aligns `--wasm-manifest` paths to `--wasm` plugins when counts match so that
/// name-matched manifests bind first and any remaining unmatched manifests fall back
/// positionally to the remaining unmatched plugins (even when passed out of order).
pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
  let svc = LoggerService::new();
  if let Some(ref lvl) = config.log_level {
    svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
  }
  let exp_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| ExporterConfig::default().with_format(f));
  if config.log_format.is_some() {
    if let Some(id) = svc.console_exporter_id() {
      svc.remove_exporter(id);
    }
    svc.register_exporter(Arc::new(ConsoleExporter::with_config(exp_cfg.clone())));
  }
  let rotation = match config.log_rotate.as_deref() {
    Some(spec) => spec.parse::<RotationPolicy>().map_err(StartupError::boot)?,
    None => RotationPolicy::None,
  };
  ensure(!(config.log_max_files == Some(0)), || StartupError::boot("`--log-max-files` must be greater than zero"))?;
  if config.log_file.as_deref().is_none_or(|f| f.trim().is_empty()) && (config.log_rotate.is_some() || config.log_max_files.is_some()) {
    return Err(StartupError::boot("`--log-rotate` and `--log-max-files` require `--log-file`"));
  }
  if let Some(ref path) = config.log_file {
    let fcfg = FileExporterConfig::new(path).with_exporter_config(exp_cfg).with_rotation(rotation).with_max_files(config.log_max_files);
    let exp = FileExporter::new(fcfg).map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?;
    svc.register_exporter(Arc::new(exp));
  }
  Ok(Arc::new(svc))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
  MissingConfig { path: String },
  BootFailed { message: String },
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub_structs! { #[derive(Debug, Clone, PartialEq, Eq)] pub struct StartupError { kind: StartupErrorKind } }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl StartupError {
  fn boot(e: impl fmt::Display) -> Self {
    Self { kind: StartupErrorKind::BootFailed { message: e.to_string() } }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(StartupError, |s, f| match &s.kind {
  StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
  StartupErrorKind::BootFailed { message } => f.write_str(message),
});
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
  path.map_or_else(|| format!("{prefix}: {err}"), |p| format!("{prefix} ({p}): {err}"))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Resolves all `.env` file paths that dev/watch mode should monitor, using `resolve_cli_env_files`
/// so absolute `--env-file` paths are never dropped.
pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
  if env_options.no_env {
    return Vec::new();
  }
  let Ok(candidates) = resolve_cli_env_files(env_options, process_env) else {
    return Vec::new();
  };
  let dir = parent_dir_or_dot(config_file_path);
  candidates.into_iter().map(|c| resolve_relative_path(dir, c)).collect()
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type WatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct EnvWatchGuard(Vec<WatchHandle>);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Drop for EnvWatchGuard {
  fn drop(&mut self) {
    for (w, unsub) in self.0.drain(..) {
      unsub();
      w.dispose();
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Default)]
pub struct BootOptions<'a> {
  pub base_process_env: Option<&'a BTreeMap<String, String>>,
  pub preloaded_env: Option<&'a CliEnvResult>,
  pub extra_trust_keys: &'a [MlDsa65PublicKey],
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Read-only handle to a runtime's live reloaded environment map.
#[derive(Clone)]
pub struct LiveEnvReader(LiveEnvMap);
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl LiveEnvReader {
  /// Returns the latest environment snapshot after startup and any `.env` reloads.
  pub fn snapshot(&self) -> Arc<BTreeMap<String, String>> {
    Arc::clone(&cordis_core::lock::read(&self.0))
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl NativeRuntime {
  ref_getters! {
    ctx -> &Context : |s| &s.ctx;
    include -> &Include : |s| &s.include;
    wasm_loader -> &WasmPluginLoader : |s| &s.loader;
    watched_env_paths -> &[PathBuf] : |s| &s.watched_env_paths;
    env_watch_count -> usize : |s| s.env_watches.0.len();
    env_reload -> &EnvReloadRegistry : |s| &s.env_reload;
    #[cfg(feature = "template")]
    template_services -> &TemplateServiceRegistry : |s| &s.template_services;
    live_env -> LiveEnvReader : |s| LiveEnvReader(Arc::clone(&s.bridges.live_env));
    ledger_out -> Option<&Path> : |s| s.ledger_out.as_deref();
  }
  fn snapshot_template_ledger(&self) -> Option<IntegrityLedger> {
    #[cfg(feature = "template")]
    {
      let root_cache = self.ctx.get_service::<cordis_template::TemplateService>().map(|s| s.cache());
      self.template_services.snapshot_unified_ledger(root_cache)
    }
    #[cfg(not(feature = "template"))]
    {
      None
    }
  }
  fn build_unified_ledger(&self, template_ledger: Option<IntegrityLedger>) -> IntegrityLedger {
    let mut unified = IntegrityLedger::new();
    for src in [Some(self.include.ledger_snapshot()), Some(self.include.wasm_plugins().ledger_snapshot()), Some(self.loader.ledger_snapshot()), template_ledger].into_iter().flatten() {
      for entry in src.iter() {
        unified.append(entry.kind.clone(), entry.payload_hash);
      }
    }
    unified
  }
  pub async fn boot(config: &WorkerConfig, logger: &Logger, opts: BootOptions<'_>) -> Result<Self, StartupError> {
    config.validate_plugins().map_err(StartupError::boot)?;
    let base_dir = config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let cfg_path = resolve_relative_path(&base_dir, &config.path);
    let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir).to_path_buf();
    let penv = Arc::new(opts.base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect()));
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let preloaded_env_map = opts.preloaded_env.map(|e| Arc::new(e.loaded.env.as_map().clone()));
    let (env_map, inserts, wasm_manifests, base_dir_canon) = {
      let (cfg_path_b, cfg_str_b, cfg_dir_b, base_dir_b) = (cfg_path.clone(), cfg_str.clone(), cfg_dir.clone(), base_dir.clone());
      let (env_opts_b, penv_b) = (config.env.clone(), Arc::clone(&penv));
      let (wasm_plugins_b, wasm_manifests_b, wasm_inject_b) = (config.wasm_plugins.clone(), config.wasm_manifests.clone(), config.wasm_inject.clone());
      tokio::task::spawn_blocking(move || -> Result<_, StartupError> {
        ensure(cfg_path_b.exists(), || StartupError { kind: StartupErrorKind::MissingConfig { path: cfg_path_b.display().to_string() } })?;
        let env_map = match preloaded_env_map {
          Some(m) => m,
          None => Arc::new(load_cli_env_for_config(&cfg_str_b, &env_opts_b, Some(&penv_b)).map_err(StartupError::boot)?.loaded.env.as_map().clone()),
        };
        let (inserts, wasm_manifests) = Rt::build_cli_wasm_inserts(&wasm_plugins_b, &wasm_manifests_b, &wasm_inject_b, &base_dir_b, &cfg_dir_b).map_err(StartupError::boot)?;
        Ok((env_map, inserts, wasm_manifests, std::fs::canonicalize(&base_dir_b).unwrap_or(base_dir_b)))
      })
      .await
      .map_err(|e| StartupError::boot(format!("boot blocking task failed: {e}")))??
    };
    let patches = inserts.into_iter().map(|v| PatchOptions { insert: Some(vec![v]), ..Default::default() }).collect();
    let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
    let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
    ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
    ctx.provide_named("std:logger", Arc::new(logger.clone())).map_err(StartupError::boot)?;
    let validated_wasm_fs_root = config.wasm_fs_root.as_deref().map(cordis_package_wasm::validate_fs_root).transpose().map_err(StartupError::boot)?;
    let intercept = match validated_wasm_fs_root.as_deref() {
      Some(root) => {
        let mut u = cordis_fs::resolve_path(root, Some(&base_url)).map_err(StartupError::boot)?;
        if !u.path().ends_with('/') {
          u.set_path(&format!("{}/", u.path()));
        }
        cordis_fs::FsIntercept::allow(u.as_str(), cordis_fs::FsPermissionSet::ALL)
      }
      None => cordis_fs::FsIntercept::deny_all(),
    };
    let fs_scope = crate::wasm_bridges::WasmFsScope::new(fs.with_intercept(intercept).map_err(StartupError::boot)?, base_url.clone()).map_err(StartupError::boot)?;
    ctx.provide_named(cordis_package_wasm::wire::services::SERVICE_FS, Arc::new(crate::wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;
    let icfg = IncludeConfig {
      path: cfg_str.clone(),
      mode: config.mode.clone(),
      patches,
      watch: config.watch,
      env: Some(Arc::new(env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())),
      env_prefix: config.env.env_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned),
      cli_overrides: config.config_overrides.clone(),
      wasm_manifests,
      ..Default::default()
    };
    let preloaded = Include::preload_config(&fs, &icfg).await.map_err(StartupError::boot)?;
    let (trust_store, verified_sidecars) = {
      let (trust_keys_b, extra_keys_b, base_dir_b, cfg_dir_b, wasm_plugins_b, tree_b) =
        (config.trust_keys.clone(), opts.extra_trust_keys.to_vec(), base_dir.clone(), cfg_dir.clone(), config.wasm_plugins.clone(), preloaded.effective_tree.clone());
      tokio::task::spawn_blocking(move || -> Result<_, StartupError> {
        let trust_store = (!trust_keys_b.is_empty() || !extra_keys_b.is_empty())
          .then(|| {
            let mut store = if trust_keys_b.is_empty() { TrustStore::new() } else { load_trust_store_from_paths(&trust_keys_b, Some(&base_dir_b)).map_err(StartupError::boot)? };
            extra_keys_b.into_iter().try_for_each(|pk| store.insert(pk).map(|_| ()).map_err(StartupError::boot))?;
            Ok(store)
          })
          .transpose()?;
        let verified_sidecars = Rt::collect_verified_sidecars(&wasm_plugins_b, &cfg_dir_b, &tree_b, trust_store.as_ref(), MAX_WASM_FILE_BYTES);
        Ok((trust_store, verified_sidecars))
      })
      .await
      .map_err(|e| StartupError::boot(format!("trust verification task failed: {e}")))??
    };
    let sidecar_manifests: Vec<_> = verified_sidecars.iter().map(|v| (v.decl_key.clone(), v.manifest.clone())).collect();
    let effective_profile = Rt::resolve_worker_wasm_profile(config.wasm_profile, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests);
    let capabilities = resolve_worker_wasm_capabilities(&config.wasm_inject, &config.env_allow, &preloaded.effective_tree, &icfg.wasm_manifests, &sidecar_manifests).map_err(StartupError::boot)?;
    let verified_boot: HashMap<_, _> = verified_sidecars.into_iter().map(|v| (v.path, (v.manifest, v.bytes))).collect();
    let bridges = Rt::register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, Some(Arc::clone(&env_map)), config.allow_loopback_http).map_err(StartupError::boot)?;
    let sink_logger = logger.clone();
    let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
      use cordis_package_wasm::WasmLogLevel::*;
      Rt::emit_log(
        &sink_logger,
        plugin,
        match level {
          Error => 0,
          Warn => 1,
          Info => 2,
          Debug => 3,
          Trace => 4,
        },
        msg.to_owned(),
        Vec::new(),
      );
    });
    let mut loader = WasmPluginLoader::new(WasmResourceLimits::from_profile(effective_profile))
      .map_err(StartupError::boot)?
      .with_log_sink(log_sink)
      .with_capability_ceiling(capabilities)
      .with_allow_loopback_http(config.allow_loopback_http)
      .with_trust_policy(if config.allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict });
    if let Some(root) = validated_wasm_fs_root {
      loader = loader.with_fs_root(root).map_err(StartupError::boot)?;
    }
    if let Some(store) = trust_store {
      loader = loader.with_trust_store(store);
    }
    let (env_reload, components) = (EnvReloadRegistry::new(), ComponentMap::new());
    #[cfg(feature = "template")]
    let template_services = TemplateServiceRegistry::new();
    register_builtin_components_with_wasm_loader(
      &components,
      fs.clone(),
      logger.clone(),
      Some(cfg_dir.clone()),
      Some(Arc::clone(&penv)),
      bridges.route_registry.clone(),
      config.allow_loopback_http,
      Some(loader.clone()),
      Some(env_reload.clone()),
      #[cfg(feature = "template")]
      Some(template_services.clone()),
      #[cfg(feature = "http")]
      Some(bridges.http_bridge.clone()),
    );
    let (watched_env_paths, env_watches, env_watch_rx) = if config.watch {
      let (cfg_dir_b, env_opts_b, penv_b, logger_b) = (cfg_dir.clone(), config.env.clone(), Arc::clone(&penv), logger.clone());
      let (paths, by_dir) = tokio::task::spawn_blocking(move || Rt::collect_confined_env_watch_targets(&cfg_dir_b, &env_opts_b, &penv_b, &logger_b))
        .await
        .map_err(|e| StartupError::boot(format!("env watch target scan failed: {e}")))?;
      let (watches, rx) = Rt::arm_env_watchers(&fs, by_dir).await;
      (paths, EnvWatchGuard(watches), rx)
    } else {
      (Vec::new(), EnvWatchGuard(Vec::new()), None)
    };
    let include = Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs.clone(), icfg, components, loader.clone(), preloaded, verified_boot).await.map_err(StartupError::boot)?;
    include.settle().await.map_err(StartupError::boot)?;
    include.clear_verified_boot_cache();
    let env_watch_task = env_watch_rx.map(|rx| {
      Rt::spawn_env_watcher_task(
        rx,
        Arc::new(EnvWatchCtx {
          cfg_str,
          env_opts: config.env.clone(),
          penv,
          include: include.clone(),
          live_env: Arc::clone(&bridges.live_env),
          env_reload: env_reload.clone(),
          logger: logger.clone(),
        }),
      )
    });
    let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| resolve_relative_path(&base_dir, raw));
    Ok(Self {
      ctx,
      include,
      loader,
      bridges,
      env_reload,
      #[cfg(feature = "template")]
      template_services,
      logger: logger.clone(),
      ledger_out,
      _fs_mount,
      watched_env_paths,
      env_watches,
      env_watch_task,
    })
  }
  pub async fn shutdown(mut self) {
    if let Some(task) = self.env_watch_task.take() {
      task.abort();
    }
    self.env_watches = EnvWatchGuard(Vec::new());
    let template_ledger = self.ledger_out.is_some().then(|| self.snapshot_template_ledger()).flatten();
    let _ = self.include.dispose().await;
    let _ = self.ctx.fiber().dispose().await;
    self.bridges.dispose();
    if let Some(out_path) = self.ledger_out.clone() {
      let res = match self.build_unified_ledger(template_ledger).to_postcard().map_err(|e| format!("encode integrity ledger: {e}")) {
        Ok(bytes) => {
          let p = out_path.clone();
          tokio::task::spawn_blocking(move || write_file_atomic(&p, &bytes, "integrity ledger")).await.unwrap_or_else(|e| Err(format!("integrity ledger write task failed: {e}")))
        }
        Err(e) => Err(e),
      };
      if let Err(err) = res {
        self.logger.error(vec![format!("failed to persist integrity ledger to `{}`: {err}", out_path.display()).into()]);
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn matches_env_watch_path(names: &HashSet<String>, rel: &str, is_dir: bool) -> bool {
  !is_dir && names.contains(rel)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn run_in_process_with_env(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>) -> Result<i32, StartupError> {
  let mut signals = ShutdownSignals::new().map_err(StartupError::boot)?;
  let svc = build_logger(&config)?;
  let rt = NativeRuntime::boot(&config, &svc.logger("cordis"), BootOptions { base_process_env, ..Default::default() }).await?;
  let _ = signals.recv().await;
  rt.shutdown().await;
  Ok(0)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
  let mut signals = ShutdownSignals::new()?;
  let mut stream = UnixStream::connect(socket_path).await?;
  let Some(IpcMessage::ConfigBootstrap(bs)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await? else {
    return Ok(1);
  };
  let rt = match async {
    let svc = build_logger(&bs.config)?;
    NativeRuntime::boot(&bs.config, &svc.logger("worker"), BootOptions::default()).await
  }
  .await
  {
    Ok(rt) => rt,
    Err(e) => {
      eprintln!("cordis worker boot error: {e}");
      return Ok(1);
    }
  };
  if let Err(err) = write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await {
    eprintln!("cordis worker ipc error: {err}");
    rt.shutdown().await;
    return Ok(1);
  }
  let (mut rd, mut wr) = stream.into_split();
  let mut heartbeat = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1))).map(|ms| {
    let period = Duration::from_millis(ms);
    let mut iv = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    iv
  });
  loop {
    let mut read_fut = std::pin::pin!(read_frame(&mut rd, DEFAULT_MAX_FRAME_SIZE));
    let msg = loop {
      tokio::select! {
        res = &mut read_fut => break res,
        _ = async { match heartbeat.as_mut() { Some(iv) => { iv.tick().await; } None => std::future::pending::<()>().await } } => {
          if write_frame(&mut wr, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() }), DEFAULT_MAX_FRAME_SIZE).await.is_err() { rt.shutdown().await; return Ok(0); }
        }
        sig = signals.recv() => {
          let _ = write_frame(&mut wr, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), DEFAULT_MAX_FRAME_SIZE).await;
          rt.shutdown().await;
          return Ok(0);
        }
      }
    };
    match msg {
      Ok(Some(IpcMessage::Exit(_)) | None) => {
        rt.shutdown().await;
        return Ok(0);
      }
      Ok(_) => {}
      Err(err) => {
        eprintln!("cordis worker ipc error: {err}");
        rt.shutdown().await;
        return Ok(1);
      }
    }
  }
}
pub const DEFAULT_WATCH_MAX_PENDING: usize = 256;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchBatch<T> {
  pub items: Vec<T>,
  pub overflowed: bool,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug)]
pub struct WatchDebouncer<T: Eq + Hash> {
  window: Duration,
  max_wait: Duration,
  max_pending: usize,
  pending: HashSet<T>,
  first_event_at: Option<Instant>,
  deadline: Option<Instant>,
  overflowed: bool,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl<T: Eq + Hash> WatchDebouncer<T> {
  pub fn new(window: Duration) -> Self {
    Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
  }
  pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
    Self { window, max_wait: max_wait.max(window), max_pending, pending: HashSet::new(), first_event_at: None, deadline: None, overflowed: false }
  }
  pub fn push(&mut self, item: T, now: Instant) {
    let first = *self.first_event_at.get_or_insert(now);
    if !self.pending.contains(&item) {
      if self.pending.len() >= self.max_pending {
        self.overflowed = true;
      } else {
        self.pending.insert(item);
      }
    }
    self.deadline = Some((now + self.window).min(first + self.max_wait));
  }
  fn mark_overflow(&mut self, now: Instant) {
    let first = *self.first_event_at.get_or_insert(now);
    self.overflowed = true;
    self.deadline = Some((now + self.window).min(first + self.max_wait));
  }
  ref_getters! {
    deadline -> Option<Instant> : |s| s.deadline;
    pending_len -> usize : |s| s.pending.len();
    is_overflowed -> bool : |s| s.overflowed;
  }
  pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
    if now < self.deadline? {
      return None;
    }
    (self.deadline, self.first_event_at) = (None, None);
    Some(WatchBatch { items: self.pending.drain().collect(), overflowed: std::mem::take(&mut self.overflowed) })
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn next_debounced_batch<T: Eq + Hash>(rx: &mut tokio::sync::mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>> {
  loop {
    if overflow.swap(false, Ordering::AcqRel) {
      deb.mark_overflow(Instant::now());
    }
    tokio::select! {
      biased;
      _ = async { if let Some(dl) = deb.deadline() { tokio::time::sleep_until(dl.into()).await; } else { std::future::pending::<()>().await; } } => {
        let now = Instant::now();
        if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
        if let Some(mut batch) = deb.drain_ready(now) {
          batch.overflowed |= overflow.swap(false, Ordering::AcqRel);
          return Some(batch);
        }
      }
      maybe_item = rx.recv() => match maybe_item {
        Some(item) => {
          let now = Instant::now();
          deb.push(item, now);
          if overflow.swap(false, Ordering::AcqRel) { deb.mark_overflow(now); }
        }
        None => return None,
      }
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn run_debounced_channel_loop<T: Eq + Hash, F: FnMut(WatchBatch<T>) -> Fut, Fut: Future<Output = bool>>(
  mut rx: tokio::sync::mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F,
) {
  while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
    if !on_batch(batch).await {
      break;
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
pub enum TemplateServiceEvent {
  Added(Arc<cordis_template::TemplateService>),
  Removed(Arc<cordis_template::TemplateService>),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
priv_structs! {
  #[derive(Default)] struct State { entries: HashMap<u64, Arc<cordis_template::TemplateService>>, listeners: HashMap<u64, Arc<dyn Fn(TemplateServiceEvent) + Send + Sync>>, archived_ledger: cordis_integrity::IntegrityLedger }
  #[derive(Clone, Default)] pub struct TemplateServiceRegistry { state: Arc<Mutex<State>>, next_id: Arc<AtomicU64> }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
impl TemplateServiceRegistry {
  pub fn new() -> Self {
    Self { state: Arc::new(Mutex::new(State::default())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  #[doc(hidden)]
  pub fn identity_key(&self) -> usize {
    Arc::as_ptr(&self.state) as usize
  }
  pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
    lock(&self.state).entries.values().cloned().collect()
  }
  pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let listeners: Vec<_> = {
      let mut st = lock(&self.state);
      st.entries.insert(id, Arc::clone(&svc));
      st.listeners.values().cloned().collect()
    };
    for cb in listeners {
      cb(TemplateServiceEvent::Added(Arc::clone(&svc)));
    }
    id
  }
  pub fn unregister(&self, id: u64) {
    let Some(svc) = lock(&self.state).entries.remove(&id) else { return };
    let archived: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
    let listeners: Vec<_> = {
      let mut st = lock(&self.state);
      if !st.entries.values().any(|a| Arc::ptr_eq(&a.cache(), &svc.cache())) {
        for e in archived {
          st.archived_ledger.append(e.kind, e.payload_hash);
        }
      }
      st.listeners.values().cloned().collect()
    };
    for cb in listeners {
      cb(TemplateServiceEvent::Removed(Arc::clone(&svc)));
    }
  }
  pub fn subscribe<F: Fn(TemplateServiceEvent) + Send + Sync + 'static>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>) {
    let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let active = {
      let mut st = lock(&self.state);
      st.listeners.insert(sub_id, Arc::new(cb));
      st.entries.values().cloned().collect()
    };
    let state = Arc::clone(&self.state);
    (
      active,
      Box::new(move || {
        lock(&state).listeners.remove(&sub_id);
      }),
    )
  }
  fn snapshot_unified_ledger(&self, root_cache: Option<Arc<std::sync::RwLock<cordis_template::TemplateCache>>>) -> Option<cordis_integrity::IntegrityLedger> {
    let (active, archived) = {
      let st = lock(&self.state);
      (st.entries.values().cloned().collect::<Vec<_>>(), st.archived_ledger.clone())
    };
    let (mut seen, mut deduped) = (std::collections::HashSet::with_capacity(active.len() + 1), Vec::with_capacity(active.len() + 1));
    for c in root_cache.into_iter().chain(active.into_iter().map(|s| s.cache())) {
      if seen.insert(Arc::as_ptr(&c) as usize) {
        deduped.push(c);
      }
    }
    if archived.is_empty() && deduped.is_empty() {
      return None;
    }
    let mut merged = cordis_integrity::IntegrityLedger::new();
    for e in archived.iter() {
      merged.append(e.kind.clone(), e.payload_hash);
    }
    for c in deduped {
      for e in read(&c).ledger().iter() {
        merged.append(e.kind.clone(), e.payload_hash);
      }
    }
    Some(merged)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_confined_sidecar_manifest(wasm_path: &std::path::Path, base_dir: Option<&std::path::Path>) -> Result<Option<(std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, String> {
  use std::path::Path;
  let (canon_base, target): (std::path::PathBuf, &Path) = match base_dir {
    Some(base) => {
      let canon = std::fs::canonicalize(base).map_err(|e| format!("failed to canonicalize wasm sidecar base directory {}: {e}", base.display()))?;
      let target = if !wasm_path.is_absolute() || wasm_path.starts_with(&canon) {
        wasm_path
      } else if let Ok(rel) = wasm_path.strip_prefix(base) {
        rel
      } else {
        wasm_path
      };
      (canon, target)
    }
    None => {
      let parent = parent_dir_or_dot(wasm_path);
      let canon = std::fs::canonicalize(parent).map_err(|e| format!("failed to canonicalize wasm sidecar directory {}: {e}", parent.display()))?;
      let name = wasm_path.file_name().ok_or_else(|| format!("wasm path {} has no file name", wasm_path.display()))?;
      (canon, Path::new(name))
    }
  };
  cordis_package_wasm::load_wasm_sidecar_manifest_confined(target, Some(&canon_base), MAX_MANIFEST_FILE_BYTES).map_err(|e| e.to_string())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Clone, Copy)]
enum F {
  Str,
  Bool,
  U0,
  U1,
  Port,
  AnyObj,
  StrArr,
  StrMap,
  StrOrArr,
  Inject,
  Enum(&'static [&'static str]),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl F {
  fn ty(self) -> SchemaType {
    let s = || SchemaType::String { min_len: None, max_len: None, one_of: None };
    let sa = || SchemaType::Array { items: Box::new(s()), max_items: None };
    match self {
      Self::Str => s(),
      Self::Bool => SchemaType::Boolean,
      Self::U0 => SchemaType::Integer { min: Some(0), max: None },
      Self::U1 => SchemaType::Integer { min: Some(1), max: None },
      Self::Port => SchemaType::Integer { min: Some(0), max: Some(65535) },
      Self::AnyObj => SchemaType::object().lenient().build(),
      Self::StrArr => sa(),
      Self::StrMap => SchemaType::Map { values: Box::new(s()) },
      Self::StrOrArr => SchemaType::Union { variants: vec![s(), sa()] },
      Self::Inject => SchemaType::Union { variants: vec![s(), sa(), SchemaType::object().lenient().build()] },
      Self::Enum(vs) => SchemaType::String { min_len: None, max_len: None, one_of: Some(vs.iter().map(|&v| v.to_owned()).collect()) },
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
/// Static, target-independent [`SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static SchemaType {
  static SCHEMA: LazyLock<SchemaType> = LazyLock::new(|| {
    let s = || F::Str.ty();
    let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true };
    let opt = |t| SchemaType::Optional { inner: Box::new(t) };
    let limits = Rt::add_opt(
      SchemaType::object().field("max_event_hops", opt(SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true }), false),
      concat!(
        "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions ",
        "max_provided_services maxProvidedServices max_routes_per_plugin max_head_hooks_per_plugin ", "max_active_timers min_timer_interval_ms event_queue_capacity max_concurrent_instances ",
        "max_table_elements max_instances max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline"
      ),
      u,
    )
    .build();
    let wasi = Rt::add_opt(
      Rt::add_opt(
        SchemaType::object().field("stdio_mode", opt(F::Enum(&["drop", "bounded_logger"]).ty()), false).field("env", opt(F::StrMap.ty()), false).field("args", opt(F::StrArr.ty()), false),
        "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock",
        || SchemaType::Boolean,
      ),
      "max_stdio_line_bytes max_stdio_buffer_bytes",
      u,
    )
    .build();
    let sig = Rt::add_opt(SchemaType::object().field("algorithm", s(), true).field("signature", s(), true), "public_key publicKey", s).build();
    let b = SchemaType::object().field("inject", opt(F::Inject.ty()), false).field("limits", opt(limits), false).field("wasi", opt(wasi), false).field("signature", opt(sig), false);
    let b = Rt::add_opt(
      b,
      "events allowed_events allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides",
      || F::StrOrArr.ty(),
    );
    let b = Rt::add_opt(b, "max_provided_services maxProvidedServices", u);
    let b = Rt::add_opt(b, "fs_root fsRoot profile blake3 expected_blake3", s);
    Rt::add_opt(b, "config_schema configSchema", || F::AnyObj.ty()).build()
  });
  &SCHEMA
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn builtin_config_schema(service: Option<&str>) -> Result<(&'static SchemaType, &'static str, &'static str), String> {
  let s = Rt::builtin_schemas();
  match service {
    None => Ok((&s[0], "cordis.yml", "Cordis application configuration schema")),
    Some("@cordisjs/server" | "server") => Ok((&s[1], "@cordisjs/server", "Cordis HTTP server service configuration")),
    Some("@cordisjs/http" | "http") => Ok((&s[2], "@cordisjs/http", "Cordis HTTP client service configuration")),
    Some("@cordisjs/env" | "env") => Ok((&s[3], "@cordisjs/env", "Cordis environment service configuration")),
    Some("@cordisjs/template" | "template") => Ok((&s[4], "@cordisjs/template", "Cordis template service configuration")),
    Some("wasm-manifest" | "manifest") => Ok((decl_wasm_manifest_schema(), "wasm-manifest", "Declarative WASM plugin manifest configuration")),
    Some(other) => Err(format!("unknown service `{other}` for schema export")),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
// ── Declarative manifest parsing & config lowering ──────────────────────
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum StringOrVec {
  One(String),
  Many(Vec<String>),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl StringOrVec {
  fn into_set(self) -> HashSet<String> {
    let items = match self {
      Self::One(s) => vec![s],
      Self::Many(v) => v,
    };
    items.into_iter().filter_map(|s| (!s.trim().is_empty()).then(|| s.trim().to_owned())).collect()
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum InjectMapVal {
  Bool(bool),
  Null,
  Other(serde::de::IgnoredAny),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum InjectSpec {
  List(StringOrVec),
  Map(HashMap<String, InjectMapVal>),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl InjectSpec {
  fn into_set(self) -> HashSet<String> {
    match self {
      Self::List(l) => l.into_set(),
      Self::Map(m) => m.into_iter().filter(|(_, v)| !matches!(v, InjectMapVal::Bool(false) | InjectMapVal::Null)).filter_map(|(k, _)| (!k.trim().is_empty()).then(|| k.trim().to_owned())).collect(),
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
  Rt::resolve_decl_wasm_manifest_with_sidecar(decl, None)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn config_value_to_wire(value: &ConfigValue) -> Result<WireConfigValue, CoreError> {
  Rt::convert_config_value(value, 0)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_decl_wasm_config(spec: &str, cfg: Option<&ConfigValue>, schema: &WasmConfigSchema) -> Result<(), CoreError> {
  schema.validate_config_value(spec, cfg).map_err(|e| Rt::merr(spec, e))
}
// ── Runtime WASM plugin table & spawner ─────────────────────────────────
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl TableInner {
  fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
    if let Some((_, refs)) = self.by_path.get_mut(path)
      && *refs > 1
    {
      *refs -= 1;
      return None;
    }
    let (p, _) = self.by_path.remove(path)?;
    let _ = self.ledger.append_postcard("include.wasm.unload", &(p.path.to_string_lossy().into_owned(), p.digest));
    Some(p)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl WasmPluginTable {
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    lock(&self.inner).ledger.verify()
  }
  fn ledger_snapshot(&self) -> IntegrityLedger {
    lock(&self.inner).ledger.clone()
  }
  pub fn all(&self) -> Vec<ActiveWasmPlugin> {
    lock(&self.inner).by_path.values().map(|(p, _)| p.clone()).collect()
  }
  pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
    if let Some((p, _)) = lock(&self.inner).by_path.get(path) {
      return Some(p.clone());
    }
    let canon = std::fs::canonicalize(path).ok()?;
    lock(&self.inner).by_path.get(&canon).map(|(p, _)| p.clone())
  }
  fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
    let mut st = lock(&self.inner);
    let p = st.by_fiber.remove(&fiber_id)?;
    st.evict(&p)
  }
  fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
    let mut st = lock(&self.inner);
    let path = plugin.path.clone();
    let rec = (path.to_string_lossy().into_owned(), plugin.digest, plugin.signer_key_id);
    let _ = st.ledger.append_postcard("include.wasm.load", &rec);
    if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
      if prev == path
        && let Some((slot, _)) = st.by_path.get_mut(&path)
      {
        *slot = plugin;
        return;
      }
      st.evict(&prev);
    }
    st.by_path
      .entry(path)
      .and_modify(|(slot, refs)| {
        *slot = plugin.clone();
        *refs += 1;
      })
      .or_insert((plugin, 1));
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type PrevalidatedWasmMap = Arc<Mutex<HashMap<(Option<String>, String), (PathBuf, WasmPluginManifest)>>>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
type VerifiedBootWasmMap = Arc<Mutex<HashMap<PathBuf, (WasmPluginManifest, Arc<Vec<u8>>)>>>;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl WasmSpawnerState {
  pub fn new(loader: Option<WasmPluginLoader>, base_dir: Option<PathBuf>, preloaded_manifests: Arc<HashMap<String, WasmPluginManifest>>) -> Self {
    let cell = loader.map_or_else(tokio::sync::OnceCell::new, tokio::sync::OnceCell::from);
    Self {
      loader: Arc::new(cell),
      profile: WasmResourceProfile::Minimal,
      plugins: WasmPluginTable::default(),
      base_dir,
      preloaded_manifests,
      prevalidated: Arc::new(Mutex::new(HashMap::new())),
      verified_boot: Arc::new(Mutex::new(HashMap::new())),
    }
  }
  fn with_verified_boot(self, verified: HashMap<PathBuf, (WasmPluginManifest, Arc<Vec<u8>>)>) -> Self {
    *lock(&self.verified_boot) = verified;
    self
  }
  pub async fn ensure_loader_async(&self) -> Result<WasmPluginLoader, CoreError> {
    let profile = self.profile;
    self
      .loader
      .get_or_try_init(|| async move {
        tokio::task::spawn_blocking(move || WasmPluginLoader::with_profile(profile))
          .await
          .map_err(|e| Rt::cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?
          .map_err(|e| Rt::cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))
      })
      .await
      .cloned()
  }
  pub fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
    if let Some(l) = self.loader.get() {
      return Ok(l.clone());
    }
    let l = WasmPluginLoader::with_profile(self.profile).map_err(|e| Rt::cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
    let _ = self.loader.set(l);
    self.loader.get().cloned().ok_or_else(|| Rt::cerr("WASM_LOADER_INIT_FAILED: loader cell empty"))
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn resolve_wasm_manifest_for_path(
  path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>,
) -> Result<WasmPluginManifest, (&'static str, String)> {
  Rt::resolve_wasm_manifest_with_sidecar_override(path, name, decl, base_dir, loader, preloaded, None)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Deserialize)]
#[serde(untagged)]
enum FsPermsSpec {
  Null(()),
  One(String),
  Many(Vec<String>),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl FsPermsSpec {
  fn into_perms(self) -> Result<FsPermissionSet, CoreError> {
    let one = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
      "read" | "r" => Ok(FsPermissionSet::READ),
      "write" | "w" => Ok(FsPermissionSet::WRITE),
      "watch" => Ok(FsPermissionSet::WATCH),
      "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
      "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
      "all" | "*" => Ok(FsPermissionSet::ALL),
      "none" => Ok(FsPermissionSet::NONE),
      o => Err(Rt::fserr(format!("unknown permission `{o}`"))),
    };
    match self {
      Self::Null(()) => Ok(FsPermissionSet::ALL),
      Self::One(s) => one(&s),
      Self::Many(items) => items.iter().try_fold(FsPermissionSet::NONE, |acc, s| Ok(acc | one(s)?)),
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Deserialize)]
#[serde(untagged)]
enum FsInterceptSpec {
  Null(()),
  Root(String),
  Obj(FsInterceptObjectSpec),
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
  let obj = match Rt::deserialize_config_value::<FsInterceptSpec>(spec, false, false).map_err(|e| Rt::fserr(e.to_string()))? {
    FsInterceptSpec::Null(()) => return Ok(FsIntercept::unrestricted()),
    FsInterceptSpec::Root(root) => {
      let url = Rt::norm_fs_dir(&root)?;
      return Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url));
    }
    FsInterceptSpec::Obj(obj) => obj,
  };
  let base_url = obj.base_url.as_deref().map(Rt::norm_fs_dir).transpose()?;
  if obj.deny_all == Some(true) {
    return Ok(Rt::deny_with_base(base_url));
  }
  let norm_pfx = |raw: &str| -> Result<String, CoreError> {
    let t = raw.trim();
    if t.is_empty() || cordis_fs::is_scheme_only(t) || t.contains("://") { Ok(t.to_owned()) } else { Ok(Rt::norm_fs_dir(t)?.as_str().to_owned()) }
  };
  let has_explicit_perms = obj.permissions.is_some() || obj.readonly == Some(true);
  let perms = match obj.permissions {
    Some(p) => p.into_perms()?,
    None if obj.readonly == Some(true) => FsPermissionSet::READ_WATCH,
    None => FsPermissionSet::ALL,
  };
  let (mut icpt, has_base) = (FsIntercept::unrestricted(), base_url.is_some());
  if let Some(url) = base_url {
    icpt = icpt.with_base_url(url);
  }
  if let Some(s) = obj.root {
    let url = Rt::norm_fs_dir(&s)?;
    icpt = icpt.with_rule(url.as_str(), perms);
    if !has_base {
      icpt = icpt.with_base_url(url);
    }
  }
  if let Some(s) = obj.prefix {
    icpt = icpt.with_rule(norm_pfx(&s)?, perms);
  }
  if let Some(s) = obj.scheme.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    icpt = icpt.with_scheme(s, perms);
  }
  let has_explicit_rules = obj.rules.is_some();
  for rule in obj.rules.unwrap_or_default() {
    icpt = icpt.with_rule(norm_pfx(&rule.prefix)?, rule.permissions.map_or(Ok(perms), FsPermsSpec::into_perms)?);
  }
  if icpt.is_unrestricted() {
    if has_explicit_rules || (has_explicit_perms && perms.is_empty()) {
      return Ok(Rt::deny_with_base(icpt.base_url().cloned()));
    }
    if has_explicit_perms {
      icpt = icpt.with_rule("", perms);
    }
  }
  Ok(icpt)
}
#[cfg(all(feature = "runtime", feature = "template", not(target_arch = "wasm32")))]
pub fn parse_template_intercept(spec: &ConfigValue) -> Result<TemplateInterceptMeta, CoreError> {
  #[derive(Deserialize)]
  #[serde(deny_unknown_fields)]
  struct TplObj {
    namespace: Option<String>,
    required: Option<bool>,
  }
  let raw = match spec {
    ConfigValue::String(ns) => ns.clone(),
    ConfigValue::Object(_) => {
      let o: TplObj = Rt::deserialize_config_value(spec, false, false).map_err(|e| Rt::tplerr(e.to_string()))?;
      match (o.namespace, o.required) {
        (Some(ns), _) => ns,
        (None, Some(_)) => return Ok(TemplateInterceptMeta { namespace: None }),
        (None, None) => return Err(Rt::tplerr("namespace must be a non-empty string")),
      }
    }
    _ => return Err(Rt::tplerr(format!("expected string or object, got {}", spec.kind()))),
  };
  let ns = raw.trim();
  ensure(!(ns.is_empty()), || Rt::tplerr("namespace must not be empty"))?;
  validate_rel_path(ns, "namespace").map_err(|e| Rt::tplerr(e.to_string()))?;
  ensure(Path::new(ns).components().any(|c| matches!(c, Component::Normal(_))), || Rt::tplerr("invalid namespace path"))?;
  Ok(TemplateInterceptMeta { namespace: Some(ns.to_owned()) })
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_wasm_manifest_file(path: &Path) -> Result<WasmPluginManifest, String> {
  let b = cordis_fs::read_bounded_bytes(path, MAX_MANIFEST_FILE_BYTES).map_err(|e| format!("read manifest {}: {e}", path.display()))?;
  let is_json = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("json"));
  let m: WasmPluginManifest = if is_json {
    serde_json::from_slice(&b).map_err(|e| format!("invalid JSON manifest {}: {e}", path.display()))?
  } else {
    cordis_package_wasm::decode_postcard(&b).map_err(|e| format!("invalid postcard manifest {}: {e}", path.display()))?
  };
  m.validate().map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
  Ok(m)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl PluginCeilingAcc {
  fn merge_manifest(&mut self, m: &WasmPluginManifest) {
    self.inject.extend(m.inject.iter().cloned());
    self.events.extend(m.allowed_events.iter().cloned());
    self.outbound_hosts.extend(m.allowed_outbound_hosts.iter().cloned());
    self.env.extend(m.allowed_env.iter().cloned());
    self.kv_stores.extend(m.allowed_kv_stores.iter().cloned());
    self.variables.extend(m.allowed_variables.iter().cloned());
    self.provides.extend(m.allowed_provides.iter().cloned());
  }
  fn into_capability_set(mut self, env_allow: &HashSet<&str>) -> Result<cordis_package_wasm::WasmCapabilitySet, String> {
    self.env.retain(|k| env_allow.contains(k.as_str()));
    let mut caps = cordis_package_wasm::WasmCapabilitySet::deny_all()
      .with_allowed_inject(self.inject)
      .with_allowed_events(self.events)
      .with_allowed_env(self.env)
      .with_allowed_kv_stores(self.kv_stores)
      .with_allowed_variables(self.variables)
      .with_allowed_provides(self.provides);
    if !self.outbound_hosts.is_empty() {
      caps = caps.with_allowed_outbound_hosts(self.outbound_hosts).map_err(|e| e.to_string())?;
    }
    Ok(caps)
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_worker_wasm_capabilities(
  wasm_inject: &[String], env_allow_list: &[String], effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>, verified_sidecars: &[(Option<String>, WasmPluginManifest)],
) -> Result<cordis_package_wasm::WasmCapabilityCeilingPolicy, String> {
  let cli_inject: Vec<String> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect();
  let env_allow: HashSet<&str> = env_allow_list.iter().map(String::as_str).map(str::trim).filter(|s| !s.is_empty()).collect();
  let mut per_plugin: HashMap<String, PluginCeilingAcc> = HashMap::new();
  let mut merge_for_key = |k: &str, m: &WasmPluginManifest, add_cli_inject: bool| {
    if !k.is_empty() {
      let entry = per_plugin.entry(k.to_owned()).or_default();
      entry.merge_manifest(m);
      if add_cli_inject && m.signature.is_none() {
        entry.inject.extend(cli_inject.iter().cloned());
      }
    }
  };
  for item in effective_tree {
    let _ = Rt::walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, _es, disabled| -> Result<(), ()> {
      if !disabled && let Ok(m) = parse_decl_wasm_manifest(decl) {
        merge_for_key(m.name.trim(), &m, true);
      }
      Ok(())
    });
  }
  for (id_key, m) in wasm_manifests {
    for k in [m.name.trim(), id_key.trim()] {
      merge_for_key(k, m, true);
    }
  }
  for (decl_key, sidecar) in verified_sidecars {
    let sidecar_name = sidecar.name.trim();
    if let Some(dk) = decl_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
      merge_for_key(dk, sidecar, false);
      if !sidecar_name.is_empty() && sidecar_name != dk {
        merge_for_key(sidecar_name, sidecar, false);
      }
    } else {
      merge_for_key(sidecar_name, sidecar, false);
    }
  }
  let mut ceilings = HashMap::with_capacity(per_plugin.len());
  for (plugin, acc) in per_plugin {
    ceilings.insert(plugin, acc.into_capability_set(&env_allow)?);
  }
  Ok(cordis_package_wasm::WasmCapabilityCeilingPolicy::per_plugin(ceilings))
}
pub const DEFAULT_WASM_BUILD_TARGET: &str = "wasm32-wasip2";
pub const DEFAULT_WIT_WORLD: &str = "plugin";
pub const SUPPORTED_WIT_WORLDS: &[&str] = &["plugin", "wasi-http"];
pub const SECRET_KEY_FILE_VERSION: u16 = 1;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub const DEFAULT_IGNORED_WATCH_DIRS: &[&str] =
  &["target", ".git", ".hg", ".svn", "dist", "build", "out", "gen", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache"];
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_err!(PluginPolicyError, |s, f| write!(f, "plugin policy violation for {:?}: {}", s.path, s.reason));
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Default for BuildRunOptions {
  fn default() -> Self {
    Self { target: DEFAULT_WASM_BUILD_TARGET.into(), world: None, release: false, jobs: None, sign_key: None }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginToolchain {
  Auto,
  Rust,
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl PluginToolchain {
  pub fn parse(raw: &str) -> Result<Self, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
      "auto" => Ok(Self::Auto),
      "rust" | "rs" | "cargo" => Ok(Self::Rust),
      o => Err(format!(
        "unsupported plugin toolchain \"{o}\" (built-in presets: auto, rust; \
       for other languages, configure an explicit `build: [...]` command in cordis.yml)"
      )),
    }
  }
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Auto => "auto",
      Self::Rust => "rust",
    }
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl_disp! { PluginToolchain => |self, f| f.write_str(self.as_str()); }
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_wit_world(raw: &str) -> Result<&'static str, String> {
  match raw.trim() {
    "plugin" => Ok("plugin"),
    "wasi-http" => Ok("wasi-http"),
    o => Err(format!("unsupported WIT world \"{o}\" (expected: {})", SUPPORTED_WIT_WORLDS.join(", "))),
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_wasm_plugin_path(path: &str) -> Result<(), PluginPolicyError> {
  let t = path.trim();
  let perr = |r: String| PluginPolicyError { path: path.into(), reason: r };
  if t.is_empty() {
    Err(perr("plugin path cannot be empty".into()))
  } else if let Some(ext) = find_forbidden_native_extension(t) {
    Err(perr(format!("native plugin/addon ({ext}) is forbidden; only .wasm plugins are allowed")))
  } else if !is_wasm_path(t) {
    Err(perr("only .wasm plugin modules are supported".into()))
  } else {
    Ok(())
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl PluginBuildConfig {
  pub fn validate(&self) -> Result<(), PluginPolicyError> {
    let perr = |r: &str| PluginPolicyError { path: self.output.clone(), reason: r.into() };
    ensure(!(self.source.trim().is_empty()), || perr("plugin build `source` path cannot be empty"))?;
    validate_wasm_plugin_path(&self.output)?;
    if let Some(ref a) = self.artifact {
      validate_wasm_plugin_path(a)?;
    }
    if let Some(ref w) = self.world {
      validate_wit_world(w).map_err(|r| perr(&r))?;
    }
    ensure(!(self.sign_key.as_deref().is_some_and(|s| s.trim().is_empty())), || perr("plugin build `sign_key` path cannot be empty"))?;
    ensure(!(self.build.first().is_some_and(|p| p.trim().is_empty())), || perr("plugin build command program (argv[0]) cannot be empty"))?;
    Ok(())
  }
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn resolve_wasm_signing_plugin_name(wasm_path: &Path, explicit_override: Option<&str>, explicit_id: Option<&str>) -> Option<String> {
  explicit_override
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .map(String::from)
    .or_else(|| load_confined_sidecar_manifest(wasm_path, None).ok().flatten().map(|(_, m)| m.name).filter(|s| !s.trim().is_empty()))
    .or_else(|| explicit_id.map(str::trim).filter(|s| !s.is_empty()).map(String::from))
    .or_else(|| wasm_path.file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from))
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn validate_secret_key_permissions(path: &Path) -> Result<(), String> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("inspect secret key {}: {e}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    ensure(!(mode & 0o077 != 0), || format!("refusing to load secret key {} with overly permissive mode {:04o} (must not be group/world-accessible; run `chmod 600`)", path.display(), mode))?;
  }
  #[cfg(not(unix))]
  let _ = path;
  Ok(())
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_secret_key(p: &Path) -> Result<MlDsa65SecretKey, String> {
  Rt::decode_secret_key(&Zeroizing::new(read_bounded_bytes(p, MAX_KEY_FILE_BYTES).map_err(|e| format!("read secret key: {e}"))?), p)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub async fn load_secret_key_async(p: &Path) -> Result<MlDsa65SecretKey, String> {
  let raw = read_bounded_bytes_async(p, MAX_KEY_FILE_BYTES).await.map_err(|e| format!("read secret key: {e}"))?;
  Rt::decode_secret_key(&Zeroizing::new(raw), p)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn write_file_atomic(p: &Path, b: &[u8], lbl: &str) -> std::result::Result<(), String> {
  Rt::write_file_atomic_with_mode(p, b, 0o644, lbl, true)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
pub fn load_trust_store_from_paths(paths: &[String], base: Option<&Path>) -> Result<cordis_package_wasm::TrustStore, String> {
  let mut store = cordis_package_wasm::TrustStore::new();
  for raw in paths {
    let res = match base {
      Some(b) => cordis_fs::resolve_relative_path(b, raw),
      None => PathBuf::from(raw),
    };
    store.try_extend_from(cordis_package_wasm::TrustStore::load_from_path(&res).map_err(|e| format!("load trust key: {e}"))?).map_err(|e| format!("merge trust store: {e}"))?;
  }
  Ok(store)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub use {
  cordis_package_wasm::{is_forbidden_native_extension, is_wasm_path, wire::services::server::POSTCARD_CONTENT_TYPE},
  cordis_server::sse::SSE_CONTENT_TYPE,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(50);
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_millis(250);
pub const DEFAULT_MAX_PENDING: usize = 256;
pub const DEFAULT_CHANNEL_CAPACITY: usize = 256;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub fn is_css_path(path: &str) -> bool {
  let clean = path.split(['#', '?']).next().unwrap_or(path).trim();
  let name = clean.rsplit(['/', '\\']).next().unwrap_or(clean).as_bytes();
  !clean.ends_with(['/', '\\']) && name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".css")
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub_structs! {
  #[derive(Debug, Clone)] pub struct HmrConfig { debounce: Duration, max_wait: Duration, max_pending: usize, channel_capacity: usize }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct ReloadError { phase: ReloadErrorPhase, plugin_name: String, path: String, message: String, #[serde(default)] fiber_ids: Vec<u64> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrEventEnvelope { seq: u64, timestamp_ms: u64, event: ReloadEvent }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrReloadRequest { paths: Vec<String> }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] pub struct HmrReloadResponse { results: Vec<ReloadEvent> }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl Default for HmrConfig {
  fn default() -> Self {
    Self { debounce: DEFAULT_DEBOUNCE, max_wait: DEFAULT_MAX_WAIT, max_pending: DEFAULT_MAX_PENDING, channel_capacity: DEFAULT_CHANNEL_CAPACITY }
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
#[derive(Debug)]
pub enum HmrError {
  ForbiddenNativeExtension(PathBuf),
  Fs(FsError),
  WasmHost(WasmHostError),
  Invalid(String),
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl_err!(HmrError, s => {
  Self::ForbiddenNativeExtension(p) => |f: &mut fmt::Formatter<'_>| write!(f, "forbidden native ext: {}", p.display()),
  Self::Fs(e) => |f: &mut fmt::Formatter<'_>| write!(f, "fs error: {e}"),
  Self::WasmHost(e) => |f: &mut fmt::Formatter<'_>| write!(f, "wasm host error: {e}"),
  Self::Invalid(msg) => |f: &mut fmt::Formatter<'_>| f.write_str(msg),
});
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadErrorPhase {
  Compile,
  SettleRollback,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl_disp! { ReloadError => |self, f| write!(f, "[{:?}:{}] {}", self.phase, self.plugin_name, self.message); }
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReloadEvent {
  Connected { latest_seq: u64 },
  FullReload { reason: String },
  Reloaded { path: String, plugin_name: String, replaced_fibers: usize },
  Failed { path: String, error: ReloadError },
  Skipped { path: String, reason: String },
  Custom { event: String, payload: String },
  CssUpdated { path: String, href: String, timestamp_ms: u64 },
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl ReloadEvent {
  pub const fn event_type(&self) -> &'static str {
    match self {
      Self::Connected { .. } => "connected",
      Self::FullReload { .. } => "full-reload",
      Self::Reloaded { .. } => "reloaded",
      Self::Failed { .. } => "failed",
      Self::Skipped { .. } => "skipped",
      Self::Custom { .. } => "custom",
      Self::CssUpdated { .. } => "css-update",
    }
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Change {
  Wasm(PathBuf),
  WasmSig(PathBuf),
  WasmManifest(PathBuf),
  Css(PathBuf, String),
  #[cfg(feature = "template")]
  Template(PathBuf),
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr", feature = "template"))]
struct TrackedTemplateCache {
  cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>,
  registry_refs: usize,
  watchers: HashMap<usize, cordis_template::TemplateWatcher>,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl Drop for Inner {
  fn drop(&mut self) {
    self.dispose();
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl Inner {
  fn dispose(&self) {
    #[cfg(feature = "template")]
    {
      let reg_unsubs = std::mem::take(&mut *lock(&self.template_registry_unsubs));
      for (_, unsub) in reg_unsubs {
        unsub();
      }
      let drained = std::mem::take(&mut *lock(&self.template_caches));
      for (_, entry) in drained {
        for (_, tw) in entry.watchers {
          tw.dispose();
        }
      }
    }
    let watches = std::mem::take(&mut *lock(&self.watches));
    for (w, _, unsub) in watches {
      unsub();
      w.dispose();
    }
    if let Some((_, _, t)) = lock(&self.debounce).take() {
      t.abort();
    }
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl WasmHmr {
  #[cfg(feature = "template")]
  fn watcher_roots(watcher: &Watcher, cached_canon: Option<&Path>) -> (PathBuf, PathBuf) {
    match watcher.url().to_file_path() {
      Ok(p) => {
        let raw = WasmHmr::normalize_watch_path(&p);
        let canonical = cached_canon.map(Self::normalize_watch_path).unwrap_or_else(|| raw.clone());
        (raw, canonical)
      }
      Err(()) => {
        let raw = WasmHmr::normalize_watch_path(&PathBuf::from(watcher.url().path()));
        (raw.clone(), raw)
      }
    }
  }
  #[cfg(feature = "template")]
  fn normalize_watch_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
      if !matches!(comp, std::path::Component::CurDir) {
        out.push(comp);
      }
    }
    out
  }
  pub fn new(ctx: Context, loader: WasmPluginLoader, config: HmrConfig) -> Self {
    let (events_tx, _) = broadcast::channel(config.channel_capacity.max(1));
    Self {
      inner: Arc::new(Inner {
        ctx,
        loader,
        config,
        plugins: Mutex::new(HashMap::new()),
        reload_lock: AsyncMutex::new(()),
        events_tx,
        next_seq: AtomicU64::new(0),
        watches: Mutex::new(Vec::new()),
        #[cfg(feature = "template")]
        template_caches: Mutex::new(HashMap::new()),
        #[cfg(feature = "template")]
        template_registry_unsubs: Mutex::new(HashMap::new()),
        debounce: Mutex::new(None),
      }),
    }
  }
  pub fn with_defaults(ctx: Context, loader: WasmPluginLoader) -> Self {
    Self::new(ctx, loader, HmrConfig::default())
  }
  pub fn dispose(&self) {
    self.inner.dispose();
  }
  pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
    self.inner.events_tx.subscribe()
  }
  pub fn latest_seq(&self) -> u64 {
    self.inner.next_seq.load(Ordering::Relaxed)
  }
  pub fn register(&self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>) -> Result<PathBuf, HmrError> {
    self.register_with_reload_context(path, component, manifest, observer, None)
  }
  pub fn register_with_reload_context(
    &self, path: impl AsRef<Path>, component: CoreComponent, manifest: WasmPluginManifest, observer: Option<WasmPluginObserver>, reload_context: Option<WasmDeclReloadContext>,
  ) -> Result<PathBuf, HmrError> {
    let p = path.as_ref();
    let s = p.to_string_lossy();
    ensure(!(is_forbidden_native_extension(&s)), || HmrError::ForbiddenNativeExtension(p.to_path_buf()))?;
    ensure(is_wasm_path(&s), || HmrError::Invalid(format!("only .wasm: {}", p.display())))?;
    let l = &self.inner.loader;
    manifest.validate().map_err(HmrError::WasmHost)?;
    let limits = l.resolve_manifest_limits(&manifest).map_err(HmrError::WasmHost)?;
    l.resolve_manifest_wasi_policy(&manifest).map_err(HmrError::WasmHost)?;
    l.resolve_manifest_fs_root(&manifest).map_err(HmrError::WasmHost)?;
    let existing_key = lock(&self.inner.plugins).get_key_value(p).map(|(k, _)| k.clone());
    let key = existing_key.unwrap_or_else(|| Self::canon(p));
    let digest = Self::hash_bounded_file(&key, limits.max_wasm_module_bytes).unwrap_or(Blake3Hash::ZERO);
    let sig_digest = Self::hash_sidecar(&key);
    let manifest_digest = Self::hash_manifest_sidecar(&key);
    lock(&self.inner.plugins).insert(key.clone(), Entry { component, generation: 1, manifest: Arc::new(manifest), observer, digest, sig_digest, manifest_digest, reload_context });
    Ok(key)
  }
  pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
    let p = path.as_ref();
    if lock(&self.inner.plugins).remove(p).is_some() {
      return true;
    }
    let c = Self::canon(p);
    c != p && lock(&self.inner.plugins).remove(&c).is_some()
  }
  pub fn get_component(&self, path: impl AsRef<Path>) -> Option<CoreComponent> {
    self.find(path.as_ref()).map(|(_, e)| e.component)
  }
  pub fn component_generation(&self, path: impl AsRef<Path>) -> Option<u64> {
    self.find(path.as_ref()).map(|(_, e)| e.generation)
  }
  pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
    self.find(path.as_ref()).and_then(|(_, e)| e.observer)
  }
  pub fn manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
    self.find(path.as_ref()).map(|(_, e)| e.manifest)
  }
  fn find(&self, p: &Path) -> Option<(PathBuf, Entry)> {
    if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
      return Some((k.clone(), v.clone()));
    }
    let c = Self::canon(p);
    lock(&self.inner.plugins).get_key_value(&c).map(|(k, v)| (k.clone(), v.clone()))
  }
  async fn find_async(&self, p: &Path) -> Option<(PathBuf, Entry)> {
    if let Some((k, v)) = lock(&self.inner.plugins).get_key_value(p) {
      return Some((k.clone(), v.clone()));
    }
    let owned = p.to_path_buf();
    let c = tokio::task::spawn_blocking(move || Self::canon(&owned)).await.unwrap_or_else(|_| p.to_path_buf());
    lock(&self.inner.plugins).get_key_value(&c).map(|(k, v)| (k.clone(), v.clone()))
  }
  pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
    let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
    let env = HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
    let _ = self.inner.events_tx.send(env.clone());
    env
  }
  pub fn publish_custom_event(&self, event: impl Into<String>, payload: impl Into<String>) -> Result<HmrEventEnvelope, HmrError> {
    let (event, payload) = (event.into(), payload.into());
    let ok = !event.is_empty() && event.len() <= 128 && event.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'));
    if !ok || payload.len() > 64 * 1024 {
      return Err(HmrError::Invalid(format!("invalid custom event: {event:?}")));
    }
    Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
  }
  fn ensure_debounce_sender(&self) -> (mpsc::Sender<Change>, Arc<AtomicBool>) {
    let mut slot = lock(&self.inner.debounce);
    match slot.as_ref() {
      Some((tx, ov, t)) if !t.is_finished() && !tx.is_closed() => (tx.clone(), Arc::clone(ov)),
      _ => {
        let cap = self.inner.config.channel_capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let ov = Arc::new(AtomicBool::new(false));
        let t = tokio::spawn(Self::debounce_loop(Arc::downgrade(&self.inner), rx, Arc::clone(&ov), self.inner.config.clone()));
        *slot = Some((tx.clone(), Arc::clone(&ov), t));
        (tx, ov)
      }
    }
  }
  fn watch_dir_options(&self) -> WatchOptions {
    let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| {
      let norm = rel.replace('\\', "/");
      let t = norm.trim_start_matches("./").trim_start_matches('/');
      if t.split('/').any(Rt::is_default_ignored_watch_dir) {
        return false;
      }
      if is_dir {
        return true;
      }
      if t.is_empty() {
        return false;
      }
      #[cfg(feature = "template")]
      if cordis_template::is_template_path(Path::new(t)) {
        return true;
      }
      is_css_path(t)
        || is_wasm_path(t)
        || t.strip_suffix(".sig").or_else(|| t.strip_suffix(".SIG")).is_some_and(is_wasm_path)
        || t.rsplit('/').next().and_then(Self::sidecar_manifest_wasm_name).is_some()
    }));
    let debounce_ms = u64::try_from(self.inner.config.debounce.as_millis()).unwrap_or(u64::MAX);
    let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40).min(debounce_ms.max(1));
    WatchOptions { filter: Some(filter), debounce_ms: Some(fs_debounce_ms) }
  }
  fn finish_watch_dir(&self, watcher: Arc<Watcher>, root: Option<PathBuf>) -> Arc<Watcher> {
    let (tx, overflow) = self.ensure_debounce_sender();
    let weak = Arc::downgrade(&self.inner);
    let closure_root = root.clone();
    let unsub = watcher.on_change(move |url| {
      let Some(inner) = weak.upgrade() else { return };
      if url.scheme() != "file" {
        WasmHmr { inner }.publish_event(ReloadEvent::Skipped { path: url.to_string(), reason: "non-file:// URL".into() });
        return;
      }
      let Ok(mut p) = url.to_file_path() else {
        return;
      };
      let mut is_sig = false;
      let mut is_manifest = false;
      if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
        if let Some(stem) = fname.strip_suffix(".sig").or_else(|| fname.strip_suffix(".SIG")).filter(|s| is_wasm_path(s)) {
          p = p.with_file_name(stem);
          is_sig = true;
        } else if let Some(wasm_name) = Self::sidecar_manifest_wasm_name(fname) {
          p = p.with_file_name(wasm_name);
          is_manifest = true;
        }
      }
      let c = Self::canon(&p);
      let ch = if is_css_path(&c.to_string_lossy()) {
        let rel = closure_root.as_deref().and_then(|r| c.strip_prefix(r).ok()).unwrap_or_else(|| c.file_name().map(Path::new).unwrap_or(&c));
        let href = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        Change::Css(c, href)
      } else if is_sig {
        Change::WasmSig(c)
      } else if is_manifest {
        Change::WasmManifest(c)
      } else if is_wasm_path(&c.to_string_lossy()) {
        Change::Wasm(c)
      } else {
        return;
      };
      if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ch) {
        overflow.store(true, Ordering::Release);
      }
    });
    lock(&self.inner.watches).push((Arc::clone(&watcher), root, unsub));
    #[cfg(feature = "template")]
    {
      if let Some(tpl_svc) = self.inner.ctx.get_service::<cordis_template::TemplateService>() {
        self.attach_template_watcher(Arc::clone(&watcher), tpl_svc.cache());
      }
      self.attach_existing_template_caches_to_watcher(&watcher);
    }
    watcher
  }
  pub fn watch_dir(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
    let input = dir.into();
    let root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok()).map(|p| Self::canon(&p));
    let watcher = fs.watch_with(input, self.watch_dir_options()).map_err(HmrError::Fs)?;
    Ok(self.finish_watch_dir(watcher, root))
  }
  pub async fn watch_dir_async(&self, fs: &Fs, dir: impl Into<PathInput>) -> Result<Arc<Watcher>, HmrError> {
    let input = dir.into();
    let raw_root = fs.resolve(input.clone()).ok().filter(|u| u.scheme() == "file").and_then(|u| u.to_file_path().ok());
    let root = match raw_root {
      Some(p) => tokio::task::spawn_blocking(move || Self::canon(&p)).await.ok(),
      None => None,
    };
    let watcher = fs.watch_async_with(input, self.watch_dir_options()).await.map_err(HmrError::Fs)?;
    Ok(self.finish_watch_dir(watcher, root))
  }
  #[cfg(feature = "template")]
  fn template_invalidation_listener(&self, watcher: &Watcher) -> cordis_template::InvalidationListener {
    let (tx, overflow) = self.ensure_debounce_sender();
    let wptr = std::ptr::from_ref(watcher) as usize;
    let cached = lock(&self.inner.watches).iter().find(|(w, _, _)| Arc::as_ptr(w) as usize == wptr).and_then(|(_, r, _)| r.clone());
    let (raw_root, canonical_root) = WasmHmr::watcher_roots(watcher, cached.as_deref());
    Arc::new(move |inv| {
      let norm_path = WasmHmr::normalize_watch_path(&inv.path);
      let rel = norm_path.strip_prefix(&canonical_root).or_else(|_| norm_path.strip_prefix(&raw_root)).unwrap_or(&norm_path);
      if rel.components().any(|c| c.as_os_str().to_str().is_some_and(Rt::is_default_ignored_watch_dir)) {
        return;
      }
      if inv.invalidated.is_empty() && !cordis_template::is_template_path(&inv.path) {
        return;
      }
      if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(Change::Template(inv.path)) {
        overflow.store(true, Ordering::Release);
      }
    })
  }
  #[cfg(feature = "template")]
  fn attach_template_watchers(&self, items: impl IntoIterator<Item = (usize, Arc<Watcher>, Arc<std::sync::RwLock<cordis_template::TemplateCache>>)>) {
    let mut stale = Vec::new();
    for (cache_key, watcher, cache) in items {
      let watcher_key = Arc::as_ptr(&watcher) as usize;
      let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), cache, Some(self.template_invalidation_listener(&watcher)));
      let mut map = lock(&self.inner.template_caches);
      if let Some(entry) = map.get_mut(&cache_key) {
        if let Some(prev) = entry.watchers.insert(watcher_key, tw) {
          stale.push(prev);
        }
      } else {
        stale.push(tw);
      }
    }
    stale.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  #[cfg(feature = "template")]
  fn attach_existing_template_caches_to_watcher(&self, watcher: &Arc<Watcher>) {
    let wkey = Arc::as_ptr(watcher) as usize;
    let caches: Vec<_> = lock(&self.inner.template_caches).iter().filter(|(_, e)| !e.watchers.contains_key(&wkey)).map(|(&k, e)| (k, Arc::clone(&e.cache))).collect();
    self.attach_template_watchers(caches.into_iter().map(|(k, c)| (k, Arc::clone(watcher), c)));
  }
  #[cfg(feature = "template")]
  fn on_template_cache_added(&self, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
    let ckey = Arc::as_ptr(&cache) as usize;
    let needs_attach = {
      let mut map = lock(&self.inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) => {
          let z = e.registry_refs == 0;
          e.registry_refs = e.registry_refs.saturating_add(1);
          z
        }
        None => {
          map.insert(ckey, TrackedTemplateCache { cache: Arc::clone(&cache), registry_refs: 1, watchers: HashMap::new() });
          true
        }
      }
    };
    if !needs_attach {
      return;
    }
    let existing: HashSet<usize> = lock(&self.inner.template_caches).get(&ckey).map(|e| e.watchers.keys().copied().collect()).unwrap_or_default();
    let watchers: Vec<Arc<Watcher>> = lock(&self.inner.watches).iter().filter(|(w, _, _)| !existing.contains(&(Arc::as_ptr(w) as usize))).map(|(w, _, _)| Arc::clone(w)).collect();
    self.attach_template_watchers(watchers.into_iter().map(|w| (ckey, w, Arc::clone(&cache))));
  }
  #[cfg(feature = "template")]
  fn on_template_cache_removed(&self, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
    let ckey = Arc::as_ptr(&cache) as usize;
    let to_dispose = {
      let mut map = lock(&self.inner.template_caches);
      match map.get_mut(&ckey) {
        Some(e) if e.registry_refs > 1 => {
          e.registry_refs -= 1;
          Vec::new()
        }
        Some(e) if e.registry_refs == 1 => map.remove(&ckey).map(|e| e.watchers.into_values().collect()).unwrap_or_default(),
        _ => Vec::new(),
      }
    };
    to_dispose.iter().for_each(cordis_template::TemplateWatcher::dispose);
  }
  #[cfg(feature = "template")]
  pub fn bind_template_registry(&self, registry: &TemplateServiceRegistry) {
    let reg_key = registry.identity_key();
    if lock(&self.inner.template_registry_unsubs).contains_key(&reg_key) {
      return;
    }
    let weak = Arc::downgrade(&self.inner);
    let (initial, unsub) = registry.subscribe(move |ev| {
      let Some(inner) = weak.upgrade() else { return };
      let hmr = WasmHmr { inner };
      match ev {
        TemplateServiceEvent::Added(svc) => hmr.on_template_cache_added(svc.cache()),
        TemplateServiceEvent::Removed(svc) => hmr.on_template_cache_removed(svc.cache()),
      }
    });
    let dup = {
      let mut unsubs = lock(&self.inner.template_registry_unsubs);
      if let std::collections::hash_map::Entry::Vacant(v) = unsubs.entry(reg_key) {
        v.insert(unsub);
        None
      } else {
        Some(unsub)
      }
    };
    if let Some(unsub) = dup {
      return unsub();
    }
    initial.into_iter().for_each(|svc| self.on_template_cache_added(svc.cache()));
  }
  #[cfg(feature = "template")]
  pub fn attach_template_watcher(&self, watcher: Arc<Watcher>, cache: Arc<std::sync::RwLock<cordis_template::TemplateCache>>) {
    let (ckey, wkey) = (Arc::as_ptr(&cache) as usize, Arc::as_ptr(&watcher) as usize);
    if lock(&self.inner.template_caches).get(&ckey).is_some_and(|e| e.watchers.contains_key(&wkey)) {
      return;
    }
    let tw = cordis_template::TemplateWatcher::attach(Arc::clone(&watcher), Arc::clone(&cache), Some(self.template_invalidation_listener(&watcher)));
    let prev = lock(&self.inner.template_caches).entry(ckey).or_insert_with(|| TrackedTemplateCache { cache, registry_refs: 0, watchers: HashMap::new() }).watchers.insert(wkey, tw);
    if let Some(old) = prev {
      old.dispose();
    }
  }
  #[cfg(feature = "template")]
  pub fn attach_child_template_watchers<I: IntoIterator<Item = cordis_core::Fiber>>(&self, watcher: &Arc<Watcher>, children: I) -> usize {
    let root_key = self.inner.ctx.get_service::<cordis_template::TemplateService>().map(|svc| Arc::as_ptr(&svc.cache()) as usize);
    let (wkey, mut seen) = (Arc::as_ptr(watcher) as usize, HashSet::<usize>::new());
    for fiber in children {
      if let Some(svc) = fiber.ctx().get_service::<cordis_template::TemplateService>() {
        let cache = svc.cache();
        let ckey = Arc::as_ptr(&cache) as usize;
        let attached = lock(&self.inner.template_caches).get(&ckey).is_some_and(|e| e.watchers.contains_key(&wkey));
        if !attached && root_key != Some(ckey) && seen.insert(ckey) {
          self.attach_template_watcher(Arc::clone(watcher), cache);
        }
      }
    }
    seen.len()
  }
  pub async fn reload_path(&self, path: impl AsRef<Path>) -> ReloadEvent {
    let _g = self.inner.reload_lock.lock().await;
    let ev = self.reload_one(path.as_ref(), false).await;
    self.publish_event(ev).event
  }
  pub async fn reload_paths(&self, paths: &[String]) -> Vec<ReloadEvent> {
    let _g = self.inner.reload_lock.lock().await;
    let targets = if paths.is_empty() {
      let mut ks: Vec<_> = lock(&self.inner.plugins).keys().cloned().collect();
      ks.sort();
      ks
    } else {
      paths.iter().map(PathBuf::from).collect()
    };
    let canonicalized = tokio::task::spawn_blocking(move || targets.into_iter().map(|raw| (Self::canon(&raw), raw)).collect::<Vec<_>>()).await.unwrap_or_default();
    let (mut seen, mut out) = (HashSet::new(), Vec::with_capacity(canonicalized.len()));
    for (c, raw) in canonicalized {
      let ev = if !seen.insert(c) { ReloadEvent::Skipped { path: raw.to_string_lossy().into_owned(), reason: "duplicate".into() } } else { self.reload_one(&raw, false).await };
      out.push(self.publish_event(ev).event);
    }
    out
  }
  async fn reload_one(&self, raw: &Path, skip_unchanged: bool) -> ReloadEvent {
    let s = raw.to_string_lossy().into_owned();
    if is_forbidden_native_extension(&s) || !is_wasm_path(&s) {
      return ReloadEvent::Skipped { path: s, reason: "non-.wasm or forbidden ext".into() };
    }
    let Some((key, e)) = self.find_async(raw).await else { return ReloadEvent::Skipped { path: s, reason: "not registered".into() } };
    let pstr = key.to_string_lossy().into_owned();
    let (loader, comps) = (&self.inner.loader, self.inner.ctx.components());
    let fallback_name = Some(e.manifest.name.trim()).filter(|n| !n.is_empty()).unwrap_or("wasm-plugin").to_owned();
    let mk_err = |name: &str, phase, message, fiber_ids| ReloadEvent::Failed { path: pstr.clone(), error: ReloadError { phase, plugin_name: name.to_owned(), path: pstr.clone(), message, fiber_ids } };
    let (prep_key, prep_loader, prep_fallback, prep_rc, prep_manifest) = (key.clone(), loader.clone(), fallback_name.clone(), e.reload_context.clone(), Arc::clone(&e.manifest));
    let prep_res = tokio::task::spawn_blocking(move || {
      let (cur_sig, cur_man, sidecar_base) = (Self::hash_sidecar(&prep_key), Self::hash_manifest_sidecar(&prep_key), non_empty_parent(&prep_key));
      let resolved = if let Some(ref rc) = prep_rc {
        resolve_wasm_manifest_for_path(&prep_key, &prep_fallback, &rc.decl, rc.base_dir.as_deref().or(sidecar_base), Some(&prep_loader), rc.preloaded_manifest.as_ref())
          .map(Arc::new)
          .map_err(|er| format!("{}: {}", er.0, er.1))
      } else {
        match load_confined_sidecar_manifest(&prep_key, sidecar_base) {
          Ok(Some((_, loaded))) => prep_loader
            .resolve_manifest_limits(&loaded)
            .and_then(|_| prep_loader.resolve_manifest_wasi_policy(&loaded))
            .and_then(|_| prep_loader.resolve_manifest_fs_root(&loaded))
            .map(|_| Arc::new(loaded))
            .map_err(|er| er.to_string()),
          Ok(None) => Ok(prep_manifest),
          Err(er) => Err(er),
        }
      };
      (cur_sig, cur_man, resolved)
    })
    .await;
    let Ok((cur_sig_digest, cur_manifest_digest, resolved_manifest)) = prep_res else {
      return mk_err(&fallback_name, ReloadErrorPhase::Compile, format!("reload preparation task failed: {}", prep_res.unwrap_err()), vec![]);
    };
    let (sig_unchanged, manifest_unchanged) = (cur_sig_digest == e.sig_digest, cur_manifest_digest == e.manifest_digest);
    let effective_manifest = match resolved_manifest {
      Ok(m) => m,
      Err(message) => {
        if !manifest_unchanged && let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
          slot.manifest_digest = Some(Blake3Hash::ZERO);
        }
        return mk_err(&fallback_name, ReloadErrorPhase::Compile, message, vec![]);
      }
    };
    let name = Some(effective_manifest.name.trim()).filter(|n| !n.is_empty()).map_or(fallback_name, str::to_owned);
    let skip = (skip_unchanged && sig_unchanged && manifest_unchanged && e.digest != Blake3Hash::ZERO).then_some(e.digest);
    let comp = match loader.compile(WasmSource::File(key.clone()), CompileOptions { manifest: Some((*effective_manifest).clone()), skip_if_digest: skip, ..CompileOptions::default() }).await {
      Ok(Some(c)) => c,
      Ok(None) => return ReloadEvent::Skipped { path: pstr, reason: "artifact digest unchanged".into() },
      Err(er) => {
        if (!sig_unchanged || !manifest_unchanged)
          && let Some(slot) = lock(&self.inner.plugins).get_mut(&key)
        {
          if !sig_unchanged {
            slot.sig_digest = Some(Blake3Hash::ZERO);
          }
          if !manifest_unchanged {
            slot.manifest_digest = Some(Blake3Hash::ZERO);
          }
        }
        return mk_err(&name, ReloadErrorPhase::Compile, er.to_string(), vec![]);
      }
    };
    let (digest, obs) = (comp.digest(), e.observer.as_ref().map(|_| WasmPluginObserver::new()));
    let nc = match loader.into_component(comp, ComponentOptions { manifest: Some((*effective_manifest).clone()), observer: obs.clone(), ..ComponentOptions::default() }) {
      Ok(nc) => nc,
      Err(er) => return mk_err(&name, ReloadErrorPhase::Compile, er.to_string(), vec![]),
    };
    let new_inject = match &e.reload_context {
      Some(rc) => merge_component_inject(&loader.resolve_manifest_inject(&effective_manifest), rc.decl_inject.clone()),
      None => merge_component_inject(nc.inject_deps(), e.component.inject_deps().clone()),
    };
    let new_comp = nc.with_inject(new_inject);
    let fibers = match comps.try_replace(&e.component, new_comp.clone()) {
      Ok(fibers) => fibers,
      Err(er) => return mk_err(&name, ReloadErrorPhase::Compile, er.to_string(), vec![]),
    };
    let snaps = join_all(fibers.iter().map(|f| f.settle())).await;
    let (mut ids, mut msgs) = (Vec::new(), Vec::new());
    for (f, s) in fibers.iter().zip(snaps) {
      if !matches!(s, FiberSnapshot::Active) {
        ids.push(f.id());
        msgs.push(format!("fiber #{}: {s:?}", f.id()));
      }
    }
    if !ids.is_empty() {
      let rest = comps.replace(&new_comp, e.component);
      let _ = join_all(rest.iter().map(|f| f.settle())).await;
      return mk_err(&name, ReloadErrorPhase::SettleRollback, msgs.join("; "), ids);
    }
    if let Some(slot) = lock(&self.inner.plugins).get_mut(&key) {
      (slot.component, slot.generation, slot.manifest, slot.observer, slot.digest, slot.sig_digest, slot.manifest_digest) =
        (new_comp, slot.generation + 1, effective_manifest, obs, digest, cur_sig_digest, cur_manifest_digest);
    }
    ReloadEvent::Reloaded { path: pstr, plugin_name: name, replaced_fibers: fibers.len() }
  }
  async fn debounce_loop(hmr: Weak<Inner>, rx: mpsc::Receiver<Change>, overflow: Arc<AtomicBool>, cfg: HmrConfig) {
    let deb = WatchDebouncer::with_limits(cfg.debounce, cfg.max_wait, cfg.max_pending);
    run_debounced_channel_loop(rx, overflow, deb, move |batch| {
      let hmr = hmr.clone();
      async move {
        let Some(inner) = hmr.upgrade() else { return false };
        let h = WasmHmr { inner };
        let _g = h.inner.reload_lock.lock().await;
        if batch.overflowed {
          let mut keys: Vec<PathBuf> = lock(&h.inner.plugins).keys().cloned().collect();
          keys.sort();
          for p in keys {
            let ev = h.reload_one(&p, false).await;
            h.publish_event(ev);
          }
          h.publish_event(ReloadEvent::FullReload { reason: "watch queue overflow".into() });
        } else {
          #[cfg(feature = "template")]
          let mut template_paths: Vec<PathBuf> = Vec::new();
          for ch in batch.items {
            match ch {
              Change::Wasm(p) | Change::WasmSig(p) | Change::WasmManifest(p) => {
                let ev = h.reload_one(&p, true).await;
                h.publish_event(ev);
              }
              Change::Css(p, href) => {
                h.publish_event(ReloadEvent::CssUpdated { path: p.to_string_lossy().into_owned(), href, timestamp_ms: now_epoch_ms() });
              }
              #[cfg(feature = "template")]
              Change::Template(p) => template_paths.push(p),
            }
          }
          #[cfg(feature = "template")]
          if !template_paths.is_empty() {
            let reason = if template_paths.len() == 1 {
              format!("template invalidated: {}", template_paths[0].display())
            } else {
              format!("{} templates invalidated (including {})", template_paths.len(), template_paths[0].display())
            };
            h.publish_event(ReloadEvent::FullReload { reason });
          }
        }
        true
      }
    })
    .await;
  }
  fn hash_bounded_file(path: &Path, max_bytes: usize) -> Option<Blake3Hash> {
    cordis_fs::read_bounded_bytes(path, max_bytes).ok().map(|b| blake3_hash(&b))
  }
  fn hash_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    Self::hash_bounded_file(&wasm_signature_sidecar_path(wasm_path), MAX_SIGNATURE_FILE_BYTES)
  }
  fn hash_manifest_sidecar(wasm_path: &Path) -> Option<Blake3Hash> {
    Self::hash_bounded_file(&cordis_package_wasm::find_wasm_sidecar_manifest(wasm_path)?, MAX_MANIFEST_FILE_BYTES)
  }
  fn sidecar_manifest_wasm_name(file_name: &str) -> Option<String> {
    let stem = file_name.len().checked_sub(9).filter(|&i| file_name[i..].eq_ignore_ascii_case(".postcard")).map(|i| &file_name[..i])?;
    if is_wasm_path(stem) {
      return Some(stem.to_owned());
    }
    stem.len().checked_sub(9).filter(|&i| i > 0 && stem[i..].eq_ignore_ascii_case(".manifest")).map(|i| format!("{}.wasm", &stem[..i]))
  }
  fn canon(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
  }
}
pub const HMR_RELOAD_ROUTE: &str = "/hmr/reload";
pub const HMR_EVENTS_ROUTE: &str = "/hmr/events";
pub const HMR_CLIENT_ROUTE: &str = "/hmr/client.js";
pub const HMR_SESSION_COOKIE_NAME: &str = "cordis_hmr_session";
pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";
pub const MAX_HMR_RELOAD_PATHS: usize = 256;
pub const MAX_HMR_RELOAD_PATH_LEN: usize = 4096;
pub const MAX_HMR_SSE_SUBSCRIBERS: usize = 64;
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
pub const fn loopback_bind_addr(port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
priv_structs! {
  #[derive(Clone)] struct Entry { component: CoreComponent, generation: u64, manifest: Arc<WasmPluginManifest>, observer: Option<WasmPluginObserver>, digest: Blake3Hash, sig_digest: Option<Blake3Hash>, manifest_digest: Option<Blake3Hash>, reload_context: Option<WasmDeclReloadContext> }
  struct Inner { ctx: Context, loader: WasmPluginLoader, config: HmrConfig, plugins: Mutex<HashMap<PathBuf, Entry>>, reload_lock: AsyncMutex<()>, events_tx: broadcast::Sender<HmrEventEnvelope>, next_seq: AtomicU64, watches: Mutex<Vec<(Arc<Watcher>, Option<PathBuf>, Box<dyn FnOnce() + Send>)>>, #[cfg(feature = "template")] template_caches: Mutex<HashMap<usize, TrackedTemplateCache>>, #[cfg(feature = "template")] template_registry_unsubs: Mutex<HashMap<usize, Box<dyn FnOnce() + Send>>>, debounce: Mutex<Option<(mpsc::Sender<Change>, Arc<AtomicBool>, JoinHandle<()>)>> }
  #[derive(Clone)] pub struct WasmHmr { inner: Arc<Inner> }
  #[derive(Clone)] pub struct HmrHttpControl { hmr: WasmHmr, auth_token: Arc<str>, auth_digest: Blake3Hash, events_cookie_token: Arc<str>, events_cookie_digest: Blake3Hash, sse_permits: Arc<tokio::sync::Semaphore> }
  pub struct HmrServerHandle { addr: SocketAddr, ctx: Context, server: Server }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl HmrHttpControl {
  const CLIENT_JS: &str = include_str!("../assets/hmr_client.js");
  fn random_hex_token_32() -> Result<String, HmrError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| HmrError::Invalid(format!("OS CSPRNG unavailable for HMR token generation: {e}")))?;
    Ok(encode_hex_lower(&bytes))
  }
  pub fn try_new(hmr: WasmHmr) -> Result<Self, HmrError> {
    Self::try_with_token(hmr, Self::random_hex_token_32()?)
  }
  pub fn try_with_token(hmr: WasmHmr, token: impl Into<String>) -> Result<Self, HmrError> {
    let token = token.into();
    let auth_digest = blake3_hash(token.as_bytes());
    let events_cookie_token = if token.is_empty() { String::new() } else { Self::random_hex_token_32()? };
    let events_cookie_digest = blake3_hash(events_cookie_token.as_bytes());
    Ok(Self {
      hmr,
      auth_token: Arc::from(token),
      auth_digest,
      events_cookie_token: Arc::from(events_cookie_token),
      events_cookie_digest,
      sse_permits: Arc::new(tokio::sync::Semaphore::new(MAX_HMR_SSE_SUBSCRIBERS)),
    })
  }
  pub fn with_max_sse_subscribers(mut self, max: usize) -> Self {
    self.sse_permits = Arc::new(tokio::sync::Semaphore::new(max));
    self
  }
  pub fn new(hmr: WasmHmr) -> Self {
    Self::try_new(hmr).expect("OS CSPRNG unavailable for HMR token generation")
  }
  pub fn with_token(hmr: WasmHmr, token: impl Into<String>) -> Self {
    Self::try_with_token(hmr, token).expect("OS CSPRNG unavailable for HMR session cookie token generation")
  }
  pub fn auth_token(&self) -> &str {
    &self.auth_token
  }
  pub fn mount(&self, ctx: &Context, server: &Server) -> Result<Arc<cordis_server::FallbackHandle>, ServerError> {
    let ctrl = self.clone();
    server.fallback(
      ctx,
      async_middleware(move |req, res, _next| {
        let ctrl = ctrl.clone();
        async move {
          ctrl.handle_request(&req, &res).await?;
          Ok(None)
        }
      }),
    )
  }
  pub async fn handle_request(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    res.status(200);
    if !Self::is_valid_loopback_request(req) {
      res.status(403).text("forbidden");
      return Ok(());
    }
    match (req.method(), req.path()) {
      ("GET" | "HEAD", HMR_CLIENT_ROUTE) => return self.handle_client_js(req, res, req.method() == "HEAD"),
      ("GET", HMR_EVENTS_ROUTE) if self.has_bearer(req) || self.has_cookie(req) => self.handle_events(req, res),
      ("POST", HMR_RELOAD_ROUTE) if self.has_bearer(req) => return self.handle_reload(req, res).await,
      _ if !self.has_bearer(req) => {
        res.status(401).text("unauthorized");
      }
      _ => {
        res.status(404).text("not found");
      }
    }
    Ok(())
  }
  fn verify_digest(expected_non_empty: bool, expected_digest: Blake3Hash, tok: &str) -> bool {
    expected_non_empty && !tok.is_empty() && expected_digest == blake3_hash(tok.as_bytes())
  }
  fn has_bearer(&self, req: &Request) -> bool {
    Self::single_hdr(req, "authorization", 4096).is_some_and(|raw| {
      let s = raw.trim();
      s.len() >= 7 && s.is_char_boundary(7) && s[..7].eq_ignore_ascii_case("bearer ") && Self::verify_digest(!self.auth_token.is_empty(), self.auth_digest, s[7..].trim_start())
    })
  }
  fn has_cookie(&self, req: &Request) -> bool {
    let (mut bytes, mut pairs, mut cookies) = (0usize, 0usize, HashMap::new());
    for raw in req.headers().get_all("cookie") {
      bytes += raw.len();
      pairs += raw.split(';').filter(|s| s.contains('=')).count();
      if bytes > 4096 || pairs > 64 {
        return false;
      }
      parse_cookie_header_into(raw, &mut cookies);
    }
    cookies.get(HMR_SESSION_COOKIE_NAME).is_some_and(|tok| Self::verify_digest(!self.events_cookie_token.is_empty(), self.events_cookie_digest, tok))
  }
  fn handle_client_js(&self, req: &Request, res: &Response, head: bool) -> Result<(), ServerError> {
    if self.auth_token.is_empty() || self.events_cookie_token.is_empty() {
      res.status(401).text("unauthorized");
      return Ok(());
    }
    let opts = CookieOptions::new().with_path(HMR_EVENTS_ROUTE).with_same_site(SameSite::Strict);
    res.set_header("cache-control", "no-store");
    if res.set_cookie(HMR_SESSION_COOKIE_NAME, &self.events_cookie_token, &opts).is_err() {
      res.status(500).text("invalid cookie");
      return Ok(());
    }
    if head {
      Self::apply_cors(res, req);
      res.no_content();
    } else {
      res.set_header("content-type", JS_CONTENT_TYPE).bytes(Self::CLIENT_JS.as_bytes());
    }
    Ok(())
  }
  async fn handle_reload(&self, req: &Request, res: &Response) -> Result<(), ServerError> {
    let fail = |code: u16, msg: String| {
      res.status(code).text(msg);
      Ok(())
    };
    if !Self::single_hdr(req, "content-type", 256).and_then(|r| r.split(';').next()).is_some_and(|m| m.trim().eq_ignore_ascii_case(POSTCARD_CONTENT_TYPE)) {
      return fail(415, "requires application/x-postcard".into());
    }
    let body = match req.bytes().await {
      Ok(b) => b,
      Err(e) => return fail(400, e.to_string()),
    };
    let parsed = if body.is_empty() {
      HmrReloadRequest::default()
    } else {
      match decode_postcard::<HmrReloadRequest>(&body) {
        Ok(v) => v,
        Err(e) => return fail(400, e.to_string()),
      }
    };
    if parsed.paths.len() > MAX_HMR_RELOAD_PATHS {
      return fail(400, format!("too many reload paths (max {MAX_HMR_RELOAD_PATHS})"));
    }
    if parsed.paths.iter().any(|p| p.len() > MAX_HMR_RELOAD_PATH_LEN) {
      return fail(400, format!("reload path exceeds maximum length of {MAX_HMR_RELOAD_PATH_LEN} bytes"));
    }
    res.postcard(&HmrReloadResponse { results: self.hmr.reload_paths(&parsed.paths).await })?;
    Ok(())
  }
  fn handle_events(&self, req: &Request, res: &Response) {
    let Ok(permit) = Arc::clone(&self.sse_permits).try_acquire_owned() else {
      Self::apply_cors(res, req);
      res.status(429).text("too many HMR event subscribers");
      return;
    };
    let (rx, seq) = (self.hmr.subscribe(), self.hmr.latest_seq());
    let body = stream::unfold((true, rx, seq, permit), |(first, mut rx, mut s, permit)| async move {
      let mk = |seq, event| HmrEventEnvelope { seq, timestamp_ms: now_epoch_ms(), event };
      let env = if first {
        mk(s, ReloadEvent::Connected { latest_seq: s })
      } else {
        match rx.recv().await {
          Ok(env) => {
            s = env.seq;
            env
          }
          Err(RecvError::Lagged(n)) => mk(s, ReloadEvent::FullReload { reason: format!("lagged {n}") }),
          Err(RecvError::Closed) => return None,
        }
      };
      Some((Self::encode_sse(&env), (false, rx, s, permit)))
    });
    Self::apply_cors(res, req);
    res.sse(body);
  }
  fn apply_cors(res: &Response, req: &Request) {
    if let Some(o) = Self::single_hdr(req, "origin", 128).map(str::trim).filter(|o| Self::is_loopback(o, false)) {
      res.set_header("access-control-allow-origin", o).set_header("access-control-allow-credentials", "true").set_header("vary", "Origin");
    }
  }
  fn is_valid_loopback_request(req: &Request) -> bool {
    if !Self::single_hdr(req, "host", 128).is_some_and(|h| {
      let h = h.trim();
      !h.is_empty() && !h.contains(['/', '?', '#', '@', '\\']) && Self::is_loopback(&format!("http://{h}"), false)
    }) {
      return false;
    }
    let allow_ss = matches!((req.method(), req.path()), ("GET" | "HEAD", HMR_CLIENT_ROUTE) | ("GET", HMR_EVENTS_ROUTE));
    let (mut saw_ss, mut sfs_count) = (false, 0usize);
    for t in req.headers().get_all("sec-fetch-site") {
      sfs_count += 1;
      if sfs_count > 1 || t.len() > 32 {
        return false;
      }
      match t.trim().to_ascii_lowercase().as_str() {
        "same-origin" | "none" => {}
        "same-site" if allow_ss => saw_ss = true,
        _ => return false,
      }
    }
    [("origin", 128, false), ("referer", 2048, true)].into_iter().all(|(n, max, ap)| req.headers().get_all(n).into_iter().all(|s| s.len() <= max && Self::is_loopback(s.trim(), ap)))
      && (!saw_ss || req.headers().has("origin") || req.headers().has("referer"))
  }
  fn is_loopback(raw: &str, allow_path: bool) -> bool {
    let Some(url) = (!raw.contains('\\')).then(|| Url::parse(raw).ok()).flatten() else { return false };
    if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() || url.port() == Some(0) {
      return false;
    }
    let after = raw.get(url.scheme().len() + 3..).unwrap_or("");
    if after.split(['/', '?', '#']).next().unwrap_or("").contains('@') {
      return false;
    }
    let ok = match url.host() {
      Some(Host::Domain(h)) => h.eq_ignore_ascii_case("localhost"),
      Some(Host::Ipv4(Ipv4Addr::LOCALHOST)) => after.starts_with("127.0.0.1"),
      Some(Host::Ipv6(std::net::Ipv6Addr::LOCALHOST)) => after.starts_with("[::1]"),
      _ => false,
    };
    ok && (allow_path || (url.path() == "/" && url.query().is_none() && url.fragment().is_none() && !raw.ends_with(['/', ':', '?', '#'])))
  }
  fn single_hdr<'a>(req: &'a Request, name: &str, max: usize) -> Option<&'a str> {
    let vals = req.headers().get_all(name);
    (vals.len() == 1 && vals[0].len() <= max).then(|| vals[0])
  }
  fn encode_sse(env: &HmrEventEnvelope) -> Result<SseEvent, ServerError> {
    let event = serde_json::to_value(&env.event).ok().and_then(|v| v.as_object().and_then(|m| m.values().next().cloned())).unwrap_or(serde_json::Value::Null);
    let data = serde_json::json!({ "seq": env.seq, "timestamp_ms": env.timestamp_ms, "type": env.event.event_type(), "event": event }).to_string();
    Ok(SseEvent::new().id(env.seq.to_string())?.event(env.event.event_type())?.data(data))
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "hmr"))]
impl HmrServerHandle {
  pub fn addr(&self) -> SocketAddr {
    self.addr
  }
  pub async fn start(port: u16, ctrl: HmrHttpControl) -> Result<Self, String> {
    let ctx = Context::new();
    let cfg = ServerConfig { host: "127.0.0.1".into(), port, compression: CompressionConfig::disabled(), workers: Some(1), ..ServerConfig::default() };
    let server = Server::start(&ctx, cfg).await.map_err(|e| format!("bind HMR server on {}: {e}", loopback_bind_addr(port)))?;
    if let Err(e) = ctrl.mount(&ctx, &server) {
      server.close().await;
      let _ = ctx.fiber().dispose().await;
      return Err(format!("mount HMR routes: {e}"));
    }
    Ok(Self { addr: loopback_bind_addr(server.port()), ctx, server })
  }
  pub async fn shutdown(self) {
    self.server.close().await;
    let _ = self.ctx.fiber().dispose().await;
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
type BuildResult<T> = std::result::Result<T, BuildError>;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub const DEFAULT_BUILD_CMD_TIMEOUT: Duration = Duration::from_secs(600);
pub const MAX_CMD_OUTPUT_BYTES: usize = 1024 * 1024;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub async fn run_command_bounded(cmd: &mut tokio::process::Command, prog: &str, timeout: Duration, max_output_bytes: usize) -> BuildResult<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
  cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
  let mut child = cmd.spawn().map_err(|e| Bld::bmsg(format!("spawn `{prog}`: {e}")))?;
  let stdout = child.stdout.take().ok_or_else(|| Bld::bmsg(format!("spawn `{prog}`: missing stdout pipe")))?;
  let stderr = child.stderr.take().ok_or_else(|| Bld::bmsg(format!("spawn `{prog}`: missing stderr pipe")))?;
  let fut = async {
    let (out_res, err_res, wait_res) = tokio::join!(Bld::read_stream_bounded(stdout, max_output_bytes), Bld::read_stream_bounded(stderr, max_output_bytes), child.wait());
    Ok::<_, std::io::Error>((wait_res?, out_res?, err_res?))
  };
  match tokio::time::timeout(timeout, fut).await {
    Ok(Ok(triple)) => Ok(triple),
    Ok(Err(e)) => Err(Bld::bmsg(format!("run `{prog}`: {e}"))),
    Err(_) => {
      let _ = child.kill().await;
      let _ = child.wait().await;
      Err(Bld::bmsg(format!("command `{prog}` timed out after {}ms", timeout.as_millis())))
    }
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
  Policy(PluginPolicyError),
  Message(String),
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
impl_err!(BuildError, s => {
  Self::Policy(e) => |f: &mut std::fmt::Formatter<'_>| write!(f, "{e}"),
  Self::Message(m) => |f: &mut std::fmt::Formatter<'_>| f.write_str(m),
});
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
impl_from_err!(BuildError; PluginPolicyError => Policy);
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub_structs! {
  #[derive(Debug, Clone)]
  pub struct ResolvedPluginBuild {
    id: String, explicit_id: Option<String>, source_dir: PathBuf, toolchain: PluginToolchain, sign_key_path: Option<PathBuf>,
    watch_ignore: Vec<String>, ignore_dirs: Vec<String>, watch_extensions: Vec<String>, output_path: PathBuf, artifact_path: Option<PathBuf>,
    command_steps: Vec<Vec<String>>, uses_default_cargo: bool, uses_preset_build: bool, target: String, release: bool,
  }
  #[derive(Debug, Clone)] pub struct PluginBuildSuccess { id: String, output_path: PathBuf, bytes: usize, duration_ms: u64, signed: bool }
  #[derive(Debug, Clone, Default)] pub struct BuildSummary { outcomes: Vec<PluginBuildOutcome> }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
impl ResolvedPluginBuild {
  pub fn command_steps(&self) -> &[Vec<String>] {
    &self.command_steps
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
impl BuildSummary {
  pub fn all_succeeded(&self) -> bool {
    self.outcomes.iter().all(|o| matches!(o, PluginBuildOutcome::Success(_)))
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[derive(Debug, Clone)]
pub enum PluginBuildOutcome {
  Success(PluginBuildSuccess),
  Failed { id: String, error: BuildError },
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
priv_structs! {
  struct DevWatchContext { fs: Fs, _fs_mount: cordis_fs::MountGuard, tx: mpsc::Sender<DevWatchEvent>, rx: mpsc::Receiver<DevWatchEvent>, overflow: Arc<AtomicBool>, fs_debounce_ms: u64, plugin_ws: EnvWatchGuard, config_ws: EnvWatchGuard }
  #[derive(serde::Deserialize)] struct CargoMetadata { packages: Vec<CargoMetaPackage>, workspace_root: PathBuf }
  #[derive(serde::Deserialize)] struct CargoMetaPackage { name: String, manifest_path: PathBuf, #[serde(default)] targets: Vec<CargoMetaTarget>, #[serde(default)] dependencies: Vec<CargoMetaDep> }
  #[derive(serde::Deserialize)] struct CargoMetaTarget { name: String, #[serde(default)] kind: Vec<String> }
  #[derive(serde::Deserialize)] struct CargoMetaDep { name: String, path: Option<PathBuf> }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn detect_plugin_toolchain(dir: &Path) -> Option<PluginToolchain> {
  dir.join("Cargo.toml").is_file().then_some(PluginToolchain::Rust)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn resolve_plugin_toolchain(cfg: Option<PluginToolchain>, dir: &Path) -> BuildResult<PluginToolchain> {
  match cfg {
    Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(dir)
      .ok_or_else(|| Bld::bmsg(format!("unable to auto-detect plugin toolchain in `{}`; specify `toolchain: rust` or configure an explicit `build: [...]` command in cordis.yml", dir.display()))),
    Some(tc) => Ok(tc),
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn preset_build_steps(tc: PluginToolchain, target: &str, release: bool) -> Vec<Vec<String>> {
  match tc {
    PluginToolchain::Auto | PluginToolchain::Rust => vec![Bld::argv(&format!("cargo build --target {target}{}", if release { " --release" } else { "" }))],
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn preset_required_binaries(tc: PluginToolchain) -> Vec<String> {
  let mut bins = Vec::new();
  for step in preset_build_steps(tc, "wasm32-wasip2", false) {
    if let Some(prog) = step.first()
      && !bins.iter().any(|b| b == prog)
    {
      bins.push(prog.clone());
    }
  }
  bins
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn matches_source_watch_path_with_filters(rel_path: &str, _tc: PluginToolchain, extra_ext: &[String], extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> bool {
  let Some(t) = Bld::allowed_watch_rel(rel_path, extra_ignore, ignore_matcher) else { return false };
  let p = Path::new(&t);
  if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| matches!(n, "Cargo.toml" | "Cargo.lock")) {
    return true;
  }
  let Some(ext) = p.extension().and_then(|e| e.to_str()) else { return false };
  matches!(ext.to_ascii_lowercase().as_str(), "rs" | "toml" | "wit") || extra_ext.iter().any(|e| e.trim().trim_start_matches('.').eq_ignore_ascii_case(ext))
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
/// Fail-closed pre-build gate for Rust plugin sources powered by `cargo metadata --no-deps`,
/// enforcing `.cargo/config`, `build.rs`, `proc-macro`, symlink, and path-traversal containment.
pub fn validate_rust_plugin_source(dir: &Path, id: &str) -> BuildResult<()> {
  Bld::validate_rust_plugin_source_with_artifact(dir, id).map(|_| ())
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn is_allowed_preset_compiler(program: &str) -> bool {
  matches!(program, "cargo")
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn validate_polyglot_plugin_source(spec: &ResolvedPluginBuild, steps: &[Vec<String>]) -> BuildResult<()> {
  let pol = |r: String| BuildError::Policy(PluginPolicyError { path: format!("{} ({})", spec.id, spec.source_dir.display()), reason: r });
  for step in steps {
    let Some(prog) = step.first() else {
      return Err(pol("preset build step cannot be empty".into()));
    };
    if prog.contains('/') || prog.contains('\\') || !is_allowed_preset_compiler(prog) {
      return Err(pol(format!("preset build command {prog:?} is not an allowed bare host compiler binary; set an explicit `build: [...]` in cordis.yml for custom tools")));
    }
  }
  let root = std::fs::canonicalize(&spec.source_dir).map_err(|e| pol(format!("cannot canonicalize plugin source dir: {e}")))?;
  ensure(root.is_dir(), || pol("plugin source path is not a directory".into()))?;
  for rel in ["wit", "wit/world.wit", "cordis-plugin.wit", "wit/cordis-plugin.wit"] {
    let cand = spec.source_dir.join(rel);
    if std::fs::symlink_metadata(&cand).is_ok() {
      canonicalize_under_canon_root(&root, &cand, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("WIT path `{rel}` escapes plugin source directory")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("WIT path `{rel}` unreadable: {err}")),
      })?;
    }
  }
  Ok(())
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn atomic_write_wasm(dest: &Path, bytes: &[u8]) -> BuildResult<()> {
  validate_wasm_component_header(Some(dest), bytes).map_err(|e| Bld::bctx("invalid WASM component", e))?;
  write_file_atomic(dest, bytes, "wasm artifact").map_err(Bld::bmsg)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn resolve_plugin_builds(base: &Path, cfgs: &[PluginBuildConfig], opts: &BuildRunOptions) -> BuildResult<Vec<ResolvedPluginBuild>> {
  let join = |p: &str| resolve_relative_path(base, p);
  cfgs
    .iter()
    .enumerate()
    .map(|(i, c)| {
      c.validate()?;
      let (source_dir, output_path) = (join(&c.source), join(&c.output));
      let _ = validate_wit_world(c.world.as_deref().or(opts.world.as_deref()).unwrap_or(DEFAULT_WIT_WORLD)).map_err(Bld::bmsg)?;
      let (tc, steps, def_cargo, preset) = if c.build.is_empty() {
        let tc = resolve_plugin_toolchain(c.toolchain, &source_dir)?;
        let st = preset_build_steps(tc, &opts.target, opts.release);
        (tc, st, matches!(tc, PluginToolchain::Auto | PluginToolchain::Rust), true)
      } else {
        let tc = match c.toolchain {
          Some(PluginToolchain::Auto) | None => detect_plugin_toolchain(&source_dir).unwrap_or(PluginToolchain::Auto),
          Some(tc) => tc,
        };
        (tc, vec![c.build.clone()], false, false)
      };
      let explicit_id = c.id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(String::from);
      let id = explicit_id.clone().unwrap_or_else(|| format!("plugin-{i}"));
      Ok(ResolvedPluginBuild {
        id,
        explicit_id,
        source_dir,
        toolchain: tc,
        sign_key_path: c.sign_key.as_deref().or(opts.sign_key.as_deref()).map(join),
        watch_ignore: c.watch_ignore.clone(),
        ignore_dirs: c.ignore_dirs.clone(),
        watch_extensions: c.watch_extensions.clone(),
        output_path,
        artifact_path: c.artifact.as_deref().map(join),
        command_steps: steps,
        uses_default_cargo: def_cargo,
        uses_preset_build: preset,
        target: opts.target.clone(),
        release: opts.release,
      })
    })
    .collect()
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
type ResolvedBuildStep = (PathBuf, String, Vec<String>);
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
type PreparedBuildPlan = (Option<PathBuf>, Option<String>, Vec<ResolvedBuildStep>);
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub async fn build_single_plugin_with_signing_and_env(
  spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildResult<PluginBuildSuccess> {
  Bld::build_single_plugin_with_timeout(spec, cli_key, env_map, DEFAULT_BUILD_CMD_TIMEOUT, MAX_CMD_OUTPUT_BYTES).await
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub async fn build_all_plugins_with_signing_and_env(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>,
) -> BuildSummary {
  let sem = Arc::new(Semaphore::new(jobs.unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get())).max(1)));
  let shared_env = env_map.map(|m| Arc::new(m.clone()));
  let hs: Vec<_> = specs
    .iter()
    .cloned()
    .map(|spec| {
      let (sem, key, env) = (Arc::clone(&sem), cli_key.clone(), shared_env.clone());
      tokio::spawn(async move {
        let Ok(_p) = sem.acquire_owned().await else {
          return PluginBuildOutcome::Failed { id: spec.id, error: Bld::bmsg("build semaphore closed") };
        };
        let step_env = if spec.uses_preset_build { None } else { env.as_deref() };
        match build_single_plugin_with_signing_and_env(&spec, key, step_env).await {
          Ok(ok) => PluginBuildOutcome::Success(ok),
          Err(error) => PluginBuildOutcome::Failed { id: spec.id, error },
        }
      })
    })
    .collect();
  let mut outcomes = Vec::with_capacity(hs.len());
  for h in hs {
    outcomes.push(h.await.unwrap_or_else(|e| PluginBuildOutcome::Failed { id: "<task>".into(), error: Bld::bmsg(e) }));
  }
  BuildSummary { outcomes }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder", feature = "hmr"))]
pub fn sync_hmr_wasm_plugins(hmr: &WasmHmr, plugins: &WasmPluginTable) {
  for p in plugins.all() {
    if hmr.get_component(&p.path).is_none() {
      let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
    }
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder", feature = "hmr"))]
pub fn format_hmr_reload_event(event: &ReloadEvent) -> Option<(bool, String)> {
  match event {
    ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Some((false, format!("HMR reloaded {plugin_name} ({path}, {replaced_fibers} fiber(s))"))),
    ReloadEvent::Failed { path, error } => Some((true, format!("HMR reload failed [{:?}:{}] ({path}): {}", error.phase, error.plugin_name, error.message))),
    _ => None,
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[doc(hidden)]
pub fn format_build_summary_lines(sum: &BuildSummary, quiet: bool, color_stdout: bool, color_stderr: bool) -> (Vec<String>, Vec<String>) {
  let (mut stdout_lines, mut stderr_lines) = (Vec::new(), Vec::new());
  for o in &sum.outcomes {
    match o {
      PluginBuildOutcome::Success(s) if !quiet => {
        let label = if color_stdout { "\x1b[32mBuilt\x1b[0m" } else { "Built" };
        stdout_lines.push(format!("{label} {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }));
      }
      PluginBuildOutcome::Success(_) => {}
      PluginBuildOutcome::Failed { id, error } => {
        let label = if color_stderr { format!("\x1b[1;31mFailed to build {id}:\x1b[0m") } else { format!("Failed to build {id}:") };
        stderr_lines.push(format!("{label} {error}"));
      }
    }
  }
  (stdout_lines, stderr_lines)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[derive(Default)]
pub struct BuildExec<'a> {
  pub cli_env: Option<&'a CliEnvResult>,
  pub process_env: Option<&'a BTreeMap<String, String>>,
  pub output: CliOutputOptions,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[derive(Default)]
pub struct DevExec<'a> {
  pub cli_env: Option<&'a CliEnvResult>,
  pub process_env: Option<&'a BTreeMap<String, String>>,
  pub output: CliOutputOptions,
  pub ready: Option<tokio::sync::oneshot::Sender<()>>,
  pub shortcut_rx: Option<mpsc::Receiver<DevShortcut>>,
  pub enable_tty_shortcuts: bool,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub async fn run_build(opts: &BuildOptions, exec: BuildExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> BuildResult<i32> {
  let owned_env;
  let env = match exec.cli_env {
    Some(e) => e,
    None => {
      owned_env = Bld::load_env_async(&opts.path, &opts.env, exec.process_env).await?;
      &owned_env
    }
  };
  let (env_prefix, config_overrides, output) = (opts.env.env_prefix.as_deref(), opts.config_overrides.as_slice(), exec.output);
  let (mut specs, key) = Bld::prepare_builds_async(&opts.path, &opts.build, env, env_prefix, config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = Bld::select_plugin_ids(&specs, &opts.plugins, &opts.path)?;
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  if specs.is_empty() {
    if opts.json {
      println!("{}", Bld::format_build_summary_json(&BuildSummary::default())?);
    } else if !output.quiet {
      println!("No plugin builds configured in {}", opts.path);
    }
    return Ok(0);
  }
  let emit = |sum: &BuildSummary| -> BuildResult<()> {
    if opts.json {
      println!("{}", Bld::format_build_summary_json(sum)?);
    } else {
      Bld::print_build_summary_with_output(sum, output);
    }
    Ok(())
  };
  let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env.loaded.env.as_map())).await;
  emit(&sum)?;
  if !opts.watch {
    return Ok(i32::from(!sum.all_succeeded()));
  }
  let win = Duration::from_millis(DEFAULT_DEV_DEBOUNCE_MS.max(10));
  let mut wctx = Bld::start_watch_context(&specs, &opts.path, DEFAULT_DEV_DEBOUNCE_MS).await?;
  let mut deb = WatchDebouncer::with_limits(win, win.saturating_mul(4), specs.len().max(1));
  tokio::pin!(shutdown);
  loop {
    let batch = tokio::select! {
      () = &mut shutdown => break,
      b = next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => match b { Some(b) => b, None => break }
    };
    let overflowed = batch.overflowed || wctx.overflow.swap(false, Ordering::AcqRel);
    let mut dirty = Vec::new();
    if let Some((new_specs, new_ws, changed)) = Bld::reload_and_rewatch_specs(
      &batch.items,
      overflowed,
      &opts.path,
      &opts.build,
      &opts.env,
      env.loaded.env.as_map(),
      config_overrides,
      &opts.plugins,
      &wctx.fs,
      wctx.fs_debounce_ms,
      &wctx.tx,
      &wctx.overflow,
      &specs,
      "cordis build --watch",
    )
    .await
    {
      (specs, wctx.plugin_ws) = (new_specs, new_ws);
      dirty.extend(changed);
    }
    Bld::collect_dirty_specs(&specs, &batch.items, overflowed, &mut dirty);
    if !dirty.is_empty() {
      emit(&build_all_plugins_with_signing_and_env(&dirty, opts.build.jobs, key.clone(), Some(env.loaded.env.as_map())).await)?;
    }
  }
  drop(wctx);
  Ok(0)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DevWatchEvent {
  Plugin(String),
  ConfigReload,
  RebuildAll,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevShortcut {
  Help,
  Rebuild,
  ShowUrls,
  OpenBrowser,
  ClearScreen,
  Quit,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn should_enable_dev_shortcuts(stdin_is_tty: bool, quiet: bool) -> bool {
  stdin_is_tty && !quiet
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn parse_dev_shortcut(line: &str) -> Option<DevShortcut> {
  let [b] = line.trim().as_bytes() else { return None };
  match b.to_ascii_lowercase() {
    b'h' | b'?' => Some(DevShortcut::Help),
    b'r' => Some(DevShortcut::Rebuild),
    b'u' => Some(DevShortcut::ShowUrls),
    b'o' => Some(DevShortcut::OpenBrowser),
    b'c' => Some(DevShortcut::ClearScreen),
    b'q' => Some(DevShortcut::Quit),
    _ => None,
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn format_dev_shortcut_help() -> &'static str {
  "Shortcuts (press key + Enter):\n  h  show shortcut help\n  r  trigger full rebuild and HMR reload\n  u  show active server and HMR URLs\n  o  open in browser\n  c  clear screen\n  q  quit"
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn format_dev_urls(server_url: Option<&str>, hmr_url: Option<&str>) -> String {
  format!("Server: {}\nHMR:    {}", server_url.unwrap_or("not running"), hmr_url.unwrap_or("disabled"))
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn browser_open_command(url: &str) -> (&'static str, Vec<String>) {
  #[cfg(target_os = "macos")]
  return ("open", vec![url.to_owned()]);
  #[cfg(target_os = "windows")]
  return ("cmd", vec!["/C".into(), "start".into(), String::new(), url.to_owned()]);
  #[cfg(not(any(target_os = "macos", target_os = "windows")))]
  ("xdg-open", vec![url.to_owned()])
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[doc(hidden)]
pub fn diff_plugin_specs(prev: &[ResolvedPluginBuild], next: &[ResolvedPluginBuild]) -> (bool, Vec<ResolvedPluginBuild>) {
  let mut prev_by_id: HashMap<&str, Vec<&ResolvedPluginBuild>> = HashMap::with_capacity(prev.len());
  for ps in prev {
    prev_by_id.entry(ps.id.as_str()).or_default().push(ps);
  }
  let changed: Vec<ResolvedPluginBuild> = next.iter().filter(|ns| !prev_by_id.get(ns.id.as_str()).is_some_and(|group| group.iter().any(|ps| Bld::plugin_build_eq(ps, ns)))).cloned().collect();
  (prev.len() != next.len() || !changed.is_empty(), changed)
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn reload_dev_specs_on_watch_batch(
  batch_items: &[DevWatchEvent], overflowed: bool, config_path: &str, build_opts: &BuildRunOptions, env_opts: &EnvLoadOptions, env_map: &BTreeMap<String, String>,
  config_overrides: &[(String, String)], plugins_filter: &[String],
) -> Option<BuildResult<Vec<ResolvedPluginBuild>>> {
  if !overflowed && !batch_items.contains(&DevWatchEvent::ConfigReload) {
    return None;
  }
  let (cp, bo, eo, em, ov, pl) = (config_path.to_owned(), build_opts.clone(), env_opts.clone(), env_map.clone(), config_overrides.to_vec(), plugins_filter.to_vec());
  Some(tokio::task::spawn_blocking(move || Bld::reload_dev_specs(&cp, &bo, &eo, &em, &ov, &pl)).await.map_err(|e| Bld::bctx("reload dev specs task failed", e)).and_then(|r| r))
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub fn format_dev_readiness_banner(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize) -> String {
  format!("cordis dev ready (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
pub async fn run_dev(mut opts: DevOptions, exec: DevExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> BuildResult<i32> {
  let owned_env;
  let env = match exec.cli_env {
    Some(e) => e,
    None => {
      owned_env = Bld::load_env_async(&opts.config.path, &opts.env, exec.process_env).await?;
      &owned_env
    }
  };
  let (output, ready) = (exec.output, exec.ready);
  let shortcut_rx =
    exec.shortcut_rx.or_else(|| (exec.enable_tty_shortcuts && should_enable_dev_shortcuts(std::io::IsTerminal::is_terminal(&std::io::stdin()), output.quiet)).then(Bld::spawn_tty_shortcut_reader));
  #[cfg(not(feature = "hmr"))]
  ensure(!opts.hmr_port_explicit, || {
    Bld::bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port))
  })?;
  if output.quiet && opts.config.log_level.is_none() {
    opts.config.log_level = Some("error".to_owned());
  }
  opts.config.mode = opts.config.mode.or_else(|| Some(env.mode.clone()));
  let (mut specs, mut key) = Bld::prepare_builds_async(&opts.config.path, &opts.build, env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = Bld::select_plugin_ids(&specs, &opts.plugins, &opts.config.path)?;
    if !opts.config.allow_unsigned_wasm {
      let (specs_check, selected_owned, cfg_check) = (specs.clone(), selected.iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>(), opts.config.clone());
      tokio::task::spawn_blocking(move || Bld::check_unselected_signed(&specs_check, &selected_owned.iter().map(String::as_str).collect(), &cfg_check))
        .await
        .map_err(|e| Bld::bctx("verify unselected plugin signatures task failed", e))??;
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  let mut extra_trust_keys = Vec::new();
  if key.is_none() && !opts.config.allow_unsigned_wasm {
    let kp = tokio::task::spawn_blocking(MlDsa65Keypair::generate)
      .await
      .map_err(|e| Bld::bctx("generate ephemeral dev signing key task failed", e))?
      .map_err(|e| Bld::bctx("generate ephemeral dev signing key", e))?;
    extra_trust_keys.push(kp.public_key().clone());
    key = Some(Arc::new(kp.secret_key().clone()));
  }
  let (env_map, win) = (env.loaded.env.as_map(), Duration::from_millis(opts.debounce_ms.max(10)));
  let max_wait = win.saturating_mul(4);
  let DevWatchContext { fs, _fs_mount, tx, mut rx, overflow, fs_debounce_ms, mut plugin_ws, config_ws } = Bld::start_watch_context(&specs, &opts.config.path, opts.debounce_ms).await?;
  tokio::pin!(shutdown);
  if !opts.skip_build && !specs.is_empty() {
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
    Bld::print_build_summary_with_output(&sum, output);
    if !sum.all_succeeded() {
      let mut failed: HashSet<String> = sum.outcomes.iter().zip(specs.iter()).filter(|&(o, _)| matches!(o, PluginBuildOutcome::Failed { .. })).map(|(_, sp)| sp.id.clone()).collect();
      eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
      let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
      while !failed.is_empty() {
        let batch = tokio::select! {
          () = &mut shutdown => return Ok(1),
          b = next_debounced_batch(&mut rx, &overflow, &mut deb) => match b { Some(b) => b, None => return Ok(1) }
        };
        let overflowed = batch.overflowed || overflow.swap(false, Ordering::AcqRel);
        let mut reloaded_cfg = false;
        if let Some((new_specs, new_ws, _)) = Bld::reload_and_rewatch_specs(
          &batch.items, overflowed, &opts.config.path, &opts.build, &opts.config.env, env_map, &opts.config.config_overrides, &opts.plugins, &fs, fs_debounce_ms, &tx, &overflow, &specs, "cordis dev",
        )
        .await
        {
          (specs, plugin_ws, reloaded_cfg) = (new_specs, new_ws, true);
          failed = specs.iter().map(|sp| sp.id.clone()).collect();
          if specs.is_empty() {
            break;
          }
        }
        let rebuild: Vec<ResolvedPluginBuild> = if reloaded_cfg || overflowed {
          specs.clone()
        } else {
          let mut wanted = failed.clone();
          batch.items.into_iter().for_each(|ev| {
            if let DevWatchEvent::Plugin(id) = ev {
              wanted.insert(id);
            }
          });
          specs.iter().filter(|sp| wanted.contains(&sp.id)).cloned().collect()
        };
        if rebuild.is_empty() {
          continue;
        }
        let rsum = build_all_plugins_with_signing_and_env(&rebuild, opts.build.jobs, key.clone(), Some(env_map)).await;
        Bld::print_build_summary_with_output(&rsum, output);
        for (sp, o) in rebuild.iter().zip(rsum.outcomes.iter()) {
          if matches!(o, PluginBuildOutcome::Success(_)) {
            failed.remove(&sp.id);
          } else {
            failed.insert(sp.id.clone());
          }
        }
      }
    }
  }
  let svc = build_logger(&opts.config).map_err(Bld::bmsg)?;
  let rt = NativeRuntime::boot(&opts.config, &svc.logger("cordis"), BootOptions { preloaded_env: Some(env), extra_trust_keys: &extra_trust_keys, ..Default::default() }).await.map_err(Bld::bmsg)?;
  #[cfg(feature = "hmr")]
  let (hmr, hmr_server) = if !opts.no_hmr {
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
    #[cfg(feature = "template")]
    hmr.bind_template_registry(rt.template_services());
    Bld::sync_hmr_wasm_plugins_async(&hmr, &rt.include().wasm_plugins()).await;
    let raw_dirs: Vec<PathBuf> = std::iter::once(parent_dir_or_dot(Path::new(&opts.config.path)).to_path_buf())
      .chain(rt.include().wasm_plugins().all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf)))
      .collect();
    let mut candidates: Vec<PathBuf> = tokio::task::spawn_blocking(move || raw_dirs.into_iter().filter_map(|d| std::fs::canonicalize(&d).ok()).collect()).await.unwrap_or_default();
    candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    let mut watched = HashSet::with_capacity(candidates.len());
    for dir in candidates {
      if !dir.ancestors().any(|a| watched.contains(a))
        && let Ok(url) = Url::from_directory_path(&dir)
        && let Ok(watcher) = hmr.watch_dir_async(&fs, url).await
      {
        #[cfg(feature = "template")]
        let _ = hmr.attach_child_template_watchers(&watcher, rt.include().children().into_iter().map(|(_, f)| f));
        #[cfg(not(feature = "template"))]
        let _ = watcher;
        watched.insert(dir);
      }
    }
    let srv_res = match HmrHttpControl::try_new(hmr.clone()).map_err(Bld::bmsg) {
      Ok(ctrl) => HmrServerHandle::start(opts.hmr_port, ctrl).await.map_err(Bld::bmsg),
      Err(e) => Err(e),
    };
    let Ok(srv) = srv_res else {
      hmr.dispose();
      rt.shutdown().await;
      return Err(srv_res.err().unwrap());
    };
    if !output.quiet {
      println!("HMR server listening on http://{}", srv.addr());
    }
    (Some(hmr), Some(srv))
  } else {
    (None, None)
  };
  #[cfg(not(feature = "hmr"))]
  if !opts.no_hmr {
    eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
  }
  #[cfg(feature = "hmr")]
  let (hmr_url, hmr_fallback) = (hmr_server.as_ref().map(|srv| format!("http://{}", srv.addr())), "disabled");
  #[cfg(not(feature = "hmr"))]
  let (hmr_url, hmr_fallback): (Option<String>, &str) = (None, if opts.no_hmr { "disabled" } else { "unavailable" });
  let hmr_status = hmr_url.as_deref().unwrap_or(hmr_fallback);
  let active_mode = opts.config.mode.as_deref().unwrap_or(&env.mode);
  if !output.quiet {
    println!("{}", Bld::format_dev_readiness_banner_with_color(active_mode, &opts.config.path, hmr_status, specs.len(), output.color.should_color_stdout()));
    if shortcut_rx.is_some() {
      println!("press h + enter to show help");
    }
  }
  let bg_cfg =
    Arc::new((opts.config.path.clone(), opts.build.clone(), opts.config.env.clone(), opts.config.config_overrides.clone(), opts.plugins.clone(), fs.clone(), tx.clone(), Arc::clone(&overflow)));
  let bg_state = Arc::new(std::sync::Mutex::new((specs, plugin_ws)));
  let (bg_state_main, kc, jobs, live_env, initial_len, ov_task) =
    (Arc::clone(&bg_state), key, opts.build.jobs, rt.live_env(), bg_state.lock().unwrap_or_else(|e| e.into_inner()).0.len().max(1), Arc::clone(&overflow));
  #[cfg(feature = "hmr")]
  let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
  #[cfg(not(feature = "hmr"))]
  let no_hmr_bg = opts.no_hmr;
  let task = tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(win, max_wait, initial_len);
    run_debounced_channel_loop(rx, ov_task, deb, move |batch| {
      let (bg_state, bg_cfg, kc, live_env) = (Arc::clone(&bg_state), Arc::clone(&bg_cfg), kc.clone(), live_env.clone());
      #[cfg(feature = "hmr")]
      let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
      async move {
        let mut dirty = Vec::new();
        let overflowed = batch.overflowed || bg_cfg.7.swap(false, Ordering::AcqRel);
        let cur_specs = bg_state.lock().unwrap_or_else(|e| e.into_inner()).0.clone();
        if let Some((new_specs, new_ws, changed)) = Bld::reload_and_rewatch_specs(
          &batch.items,
          overflowed,
          &bg_cfg.0,
          &bg_cfg.1,
          &bg_cfg.2,
          live_env.snapshot().as_ref(),
          &bg_cfg.3,
          &bg_cfg.4,
          &bg_cfg.5,
          fs_debounce_ms,
          &bg_cfg.6,
          &bg_cfg.7,
          &cur_specs,
          "cordis dev",
        )
        .await
        {
          let mut guard = bg_state.lock().unwrap_or_else(|e| e.into_inner());
          (guard.0, guard.1) = (new_specs, new_ws);
          dirty.extend(changed);
        }
        Bld::collect_dirty_specs(&bg_state.lock().unwrap_or_else(|e| e.into_inner()).0, &batch.items, overflowed, &mut dirty);
        if !dirty.is_empty() {
          let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(live_env.snapshot().as_ref())).await;
          Bld::print_build_summary_with_output(&sum, output);
          #[cfg(feature = "hmr")]
          if let Some(ref hmr_bg) = hmr_bg {
            let mut rebuilt = Vec::new();
            for (o, sp) in sum.outcomes.iter().zip(dirty.iter()) {
              match o {
                PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                PluginBuildOutcome::Failed { id, error } => {
                  let out_path = sp.output_path.clone();
                  let path = tokio::task::spawn_blocking(move || std::fs::canonicalize(&out_path))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map_or_else(|| sp.output_path.to_string_lossy().into_owned(), |p| p.to_string_lossy().into_owned());
                  let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                    path: path.clone(),
                    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: vec![] },
                  });
                  Bld::log_hmr_reload_events(std::slice::from_ref(&ev.event), output);
                }
              }
            }
            if !rebuilt.is_empty() {
              Bld::sync_hmr_wasm_plugins_async(hmr_bg, &include_bg.wasm_plugins()).await;
              Bld::log_hmr_reload_events(&hmr_bg.reload_paths(&rebuilt).await, output);
            }
          }
          #[cfg(not(feature = "hmr"))]
          if !no_hmr_bg && sum.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(_))) {
            eprintln!("cordis dev warning: plugin(s) rebuilt, but HMR is unavailable in this build (missing `hmr` feature); restart `cordis` to apply changes or rebuild with `--features hmr`");
          }
        }
        true
      }
    })
    .await;
  });
  if let Some(tx) = ready {
    let _ = tx.send(());
  }
  if let Some(mut sc_rx) = shortcut_rx {
    loop {
      tokio::select! {
        () = &mut shutdown => break,
        ev = sc_rx.recv() => match ev {
          Some(DevShortcut::Help) => println!("{}", format_dev_shortcut_help()),
          Some(DevShortcut::ShowUrls) => println!("{}", format_dev_urls(Bld::active_dev_server_url(&rt).as_deref(), hmr_url.as_deref())),
          Some(DevShortcut::ClearScreen) => { let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[2J\x1b[H").and_then(|_| std::io::Write::flush(&mut std::io::stdout())); }
          Some(DevShortcut::OpenBrowser) => match Bld::active_dev_server_url(&rt).or_else(|| hmr_url.clone()) {
            Some(url) => {
              let (prog, args) = browser_open_command(&url);
              if let Err(e) = tokio::process::Command::new(prog).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
                eprintln!("cordis dev: failed to open `{url}` with `{prog}`: {e}");
              }
            }
            None => println!("cordis dev: no active server or HMR URL to open"),
          },
          Some(DevShortcut::Rebuild) => {
            if !output.quiet { println!("cordis dev: triggering full rebuild and HMR reload..."); }
            if !bg_state_main.lock().unwrap_or_else(|e| e.into_inner()).0.is_empty() {
              if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(DevWatchEvent::RebuildAll) { overflow.store(true, Ordering::Release); }
            } else {
              #[cfg(feature = "hmr")]
              if let Some(ref hmr) = hmr {
                let paths: Vec<_> = rt.include().wasm_plugins().all().into_iter().map(|p| p.path.to_string_lossy().into_owned()).collect();
                if !paths.is_empty() {
                  Bld::sync_hmr_wasm_plugins_async(hmr, &rt.include().wasm_plugins()).await;
                  Bld::log_hmr_reload_events(&hmr.reload_paths(&paths).await, output);
                }
              }
            }
          }
          Some(DevShortcut::Quit) => break,
          None => { shutdown.await; break; }
        }
      }
    }
  } else {
    shutdown.await;
  }
  task.abort();
  drop(config_ws);
  #[cfg(feature = "hmr")]
  {
    if let Some(srv) = hmr_server {
      srv.shutdown().await;
    }
    if let Some(hmr) = hmr {
      hmr.dispose();
    }
  }
  rt.shutdown().await;
  Ok(0)
}
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
struct Rt;
#[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
impl Rt {
  fn is_default_ignored_watch_dir(seg: &str) -> bool {
    static SET: std::sync::LazyLock<std::collections::HashSet<&'static str>> = std::sync::LazyLock::new(|| DEFAULT_IGNORED_WATCH_DIRS.iter().copied().collect());
    SET.contains(seg)
  }
  #[cfg(feature = "template")]
  fn tplerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.template: {m}"))
  }
  #[cfg(feature = "server")]
  fn reg_async<F, Fut>(map: &ComponentMap, name: &'static str, f: F)
  where
    F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
  {
    let f = Arc::new(f);
    map.register(
      name,
      CoreComponent::from_executor(Arc::new(move |ctx, raw| {
        let f = Arc::clone(&f);
        Box::pin(async move {
          let d = raw.downcast::<ConfigValue>().map_err(|_| CoreError::custom(format!("{name} config mismatch")))?;
          f(ctx, d).await
        })
      }))
      .with_name(name),
    );
  }
  fn format_invalid_choice(subject: &str, input: &str, valid: &[&str], prefix: &str) -> String {
    let hint = format_did_you_mean(input, valid, prefix);
    format!("{subject} `{input}` (expected one of: {}).{hint}", valid.join(", "))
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
          let &o = idx.by_short.get(&ch).ok_or_else(|| syn(spec.name, Rt::unknown_short_opt_msg(spec, ch)))?;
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
      ensure(!(h.contains(':')), || syn(cmd, format!("invalid `--listen` address `{raw}`: wrap IPv6 addresses in brackets like `[::1]:8080`")))?;
      (h, p)
    };
    let host = host.trim();
    ensure(!(host.is_empty()), || syn(cmd, format!("invalid `--listen` address `{raw}`: host cannot be empty")))?;
    let port = port_str.trim().parse::<u16>().map_err(|_| syn(cmd, format!("invalid `--listen` port `{port_str}` in `{raw}`")))?;
    Ok((host.to_owned(), port))
  }
  fn apply_bind_overrides(cmd: &str, p: &Parsed, overrides: &mut Vec<(String, String)>) -> Result<(), CliError> {
    if let Some(raw) = p.opt("listen") {
      let (host, port) = Rt::parse_listen_addr(cmd, raw)?;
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
      ensure(matches!(l.as_str(), "trace" | "debug" | "info" | "warn" | "error" | "silent"), || syn(cmd, Rt::format_invalid_choice("invalid log level", lvl, LL.values, "")))?;
      c.log_level = Some(l);
    }
    if let Some(fmt) = p.opt("log-format") {
      c.log_format = Some(match fmt.to_ascii_lowercase().as_str() {
        "pretty" | "text" => OutputFormat::Pretty,
        "json" => OutputFormat::Json,
        _ => return Err(syn(cmd, Rt::format_invalid_choice("invalid log format", fmt, LF.values, ""))),
      });
    }
    c.log_file = p.sopt("log-file").or(c.log_file);
    if let Some(r) = p.opt("log-rotate") {
      c.log_rotate = Some(validate_log_rotate_spec(r).map_err(|e| syn(cmd, e))?);
    }
    if let Some(mf) = p.opt("log-max-files") {
      c.log_max_files = Some(Rt::posint(cmd, "log-max-files", mf)?);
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
      c.wasm_profile = Some(match pr.to_ascii_lowercase().as_str() {
        "minimal" | "strict" => WasmResourceProfile::Minimal,
        "standard" | "balanced" => WasmResourceProfile::Standard,
        "polyglot" | "permissive" => WasmResourceProfile::Polyglot,
        _ => return Err(syn(cmd, Rt::format_invalid_choice("invalid wasm profile", pr, WP.values, ""))),
      });
    }
    c.wasm_plugins = p.wasm(cmd, c.wasm_plugins)?;
    c.wasm_manifests.extend(p.list("wasm-manifest"));
    c.wasm_inject.extend(p.list("wasm-inject"));
    c.env_allow.extend(p.list("env-allow"));
    c.trust_keys.extend(p.list("trust-key"));
    c.config_overrides = Rt::merge_overrides(c.config_overrides, p, cmd)?;
    Rt::apply_bind_overrides(cmd, p, &mut c.config_overrides)?;
    Ok(c)
  }
  fn scaffold_status(res: ScaffoldRes) -> i32 {
    if let Err(e) = res {
      eprintln!("error {e}");
      1
    } else {
      0
    }
  }
  fn scaffold_prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<String> {
    print!("{msg}");
    let _ = std::io::stdout().flush();
    let mut s = String::new();
    (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
  }
  fn scaffold_run_inner<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> ScaffoldRes {
    use {BuiltinTemplate::*, TargetState::*};
    ensure(!(a.forced && a.ignore_existing), || "cannot use --force and --ignore-existing together")?;
    println!("\n  create {}  v{}\n", o.name, o.version);
    let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
    let name = match a.project.as_deref() {
      Some(p) => p.to_owned(),
      None if a.yes => def,
      None => {
        let l = Rt::scaffold_prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?;
        Some(l.trim()).filter(|s| !s.is_empty()).map_or(def, str::to_owned)
      }
    };
    ensure(!(name.is_empty() || name.bytes().any(|b| b == 0)), || "invalid project name")?;
    let root = if name == "." { cwd.into() } else { cwd.join(&name) };
    let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
    let tpl = Rt::pick_tpl(&a, &o, r)?;
    let st = match std::fs::symlink_metadata(&root) {
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => NotFound,
      Err(e) => return Err(e.into()),
      Ok(m) if m.is_symlink() => return Err("refusing symlink target".into()),
      Ok(m) if m.is_dir() => {
        if std::fs::read_dir(&root)?.any(|e| !e.is_ok_and(|e| e.file_name().eq_ignore_ascii_case(".git"))) {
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
      File => match Rt::scaffold_prompt("Remove existing files and continue? (Y/n) ", "pass --force", r)?.trim().to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => false,
        _ => return Ok(()),
      },
      NonEmptyDir => {
        println!("  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue");
        loop {
          match Rt::scaffold_prompt("Select an action [1-3] (1): ", "pass --force or --ignore-existing", r)?.trim().to_ascii_lowercase().as_str() {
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
    const NO_GIT: &str = "requested `--git`, but `git` was not found on PATH; omit `--git`";
    let git_ok = !a.git || std::process::Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success());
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
      return ensure(git_ok, || NO_GIT.into());
    }
    ensure(git_ok, || NO_GIT)?;
    prepare_dir(&root, cwd, proj, &st, ign)?;
    println!("  Scaffolding {} project in {proj} ...", tpl.name());
    write_template_files(&root, proj, tpl, ign)?;
    println!("  Done.\n");
    if a.git {
      println!("  Initializing git repository ...");
      let out = std::process::Command::new("git").arg("init").current_dir(&root).output()?;
      ensure(out.status.success(), || String::from_utf8_lossy(&out.stderr).trim().to_owned())?;
      println!("  Done.\n");
    }
    let cd = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty()).map_or(String::new(), |p| format!("  cd {}\n", p.display()));
    let (id, sk, pk) = (to_valid_cargo_name(proj).replace('-', "_"), DEFAULT_SECRET_KEY_PATH, DEFAULT_PUBLIC_KEY_PATH);
    match tpl {
      RustApp => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
      WasmPlugin => print!(
        "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n  cordis keygen\n  cordis build --release --sign-key {sk}\n  cordis run --trust-key {pk}\n  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n\n"
      ),
    }
    Ok(())
  }
  fn pick_tpl<R: BufRead>(a: &CreateArgs, o: &ScaffoldOptions, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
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
      let raw = Rt::scaffold_prompt(&msg, &eof, r)?;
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
  fn build_env_config(opts: &EnvLoadOptions) -> EnvConfig {
    EnvConfig { mode: opts.mode.clone(), env_file_path: opts.env_files.clone(), ..EnvConfig::default() }
  }
  fn resolve_env_base_dir(config_path: &str) -> std::path::PathBuf {
    cordis_fs::non_empty_parent(std::path::Path::new(config_path)).map_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from(".")), std::path::Path::to_path_buf)
  }
  fn disabled_optional_features() -> Vec<&'static str> {
    COMPILED_FEATURES[2..].iter().filter(|&&(_, on)| !on).map(|&(name, _)| name).collect()
  }
  fn record_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, source: &str, out: &mut OriginMap) {
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos_path.push(PathSegment::Key(k.clone()));
          Rt::record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        for (i, val) in xs.iter().enumerate() {
          pos_path.push(PathSegment::Index(i));
          Rt::record_leaf_origins(val, pos_path, source, out);
          pos_path.pop();
        }
      }
      _ if !pos_path.is_empty() => {
        out.insert(pos_path.clone(), source.to_owned());
      }
      _ => {}
    }
  }
  fn push_issue(issues: &mut Vec<InterpolationIssue>, key: &str, path: &[PathSegment], msg: impl Into<String>) {
    issues.push(InterpolationIssue { key: key.to_owned(), path: path.to_vec(), message: msg.into(), location: None });
  }
  fn interpolate_walk<E: EnvLookup>(
    v: &ConfigValue, env: &E, path: &mut Vec<PathSegment>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
  ) -> ConfigValue {
    if depth >= MAX_INTERPOLATION_DEPTH {
      Rt::push_issue(issues, "", path, "interpolation recursion depth limit exceeded");
      return ConfigValue::Null;
    }
    match v {
      ConfigValue::String(s) if s.as_bytes().contains(&b'$') => {
        let mut used_vars = Vec::new();
        let mut resolved = String::with_capacity(s.len());
        let mut interp = Interp { env, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
        expand_template(s, &mut resolved, depth, &mut interp);
        if !used_vars.is_empty()
          && let Some(pv) = pos_vars
          && !path.is_empty()
        {
          pv.insert(path.clone(), used_vars);
        }
        ConfigValue::String(resolved)
      }
      ConfigValue::Array(items) => ConfigValue::Array(
        items
          .iter()
          .enumerate()
          .map(|(idx, item)| {
            path.push(PathSegment::Index(idx));
            let val = Rt::interpolate_walk(item, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            path.pop();
            val
          })
          .collect(),
      ),
      ConfigValue::Object(entries) => ConfigValue::object(
        entries
          .iter()
          .map(|(k, v)| {
            path.push(PathSegment::Key(k.clone()));
            let val = Rt::interpolate_walk(v, env, path, issues, pos_vars.as_deref_mut(), depth + 1);
            let key = match path.pop() {
              Some(PathSegment::Key(k)) => k,
              _ => k.clone(),
            };
            (key, val)
          })
          .collect::<Vec<_>>(),
      ),
      _ => v.clone(),
    }
  }
  fn is_var(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b[0].is_ascii_alphabetic() || b[0] == b'_') && b[1..].iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
  }
  fn resolve_pos_path_mut<'a>(mut cur: &'a mut ConfigValue, pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    for seg in pos_path {
      cur = match (cur, seg) {
        (ConfigValue::Array(xs), PathSegment::Index(i)) => xs.get_mut(*i)?,
        (ConfigValue::Object(o), PathSegment::Key(k)) => o.get_mut(k)?,
        _ => return None,
      };
    }
    Some(cur)
  }
  fn resolve_items_pos_path_mut<'a>(items: &'a mut [ConfigValue], pos_path: &[PathSegment]) -> Option<&'a mut ConfigValue> {
    let (PathSegment::Index(first), rest) = (pos_path.first()?, &pos_path[1..]) else { return None };
    Rt::resolve_pos_path_mut(items.get_mut(*first)?, rest)
  }
  fn resolve_obj_key(obj: &ConfigObject, seg: &str, lowercase_new: bool) -> String {
    if obj.contains_key(seg) {
      seg.to_owned()
    } else if let Some((k, _)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(seg)) {
      k.clone()
    } else if lowercase_new {
      seg.to_ascii_lowercase()
    } else {
      seg.to_owned()
    }
  }
  fn remove_leaf_origins(v: &ConfigValue, pos_path: &mut Vec<PathSegment>, file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
    if !pos_path.is_empty() {
      file_origins.remove(pos_path);
      env_origins.remove(pos_path);
    }
    match v {
      ConfigValue::Object(es) => {
        for (k, val) in es {
          pos_path.push(PathSegment::Key(k.clone()));
          Rt::remove_leaf_origins(val, pos_path, file_origins, env_origins);
          pos_path.pop();
        }
      }
      ConfigValue::Array(xs) => {
        for (i, val) in xs.iter().enumerate() {
          pos_path.push(PathSegment::Index(i));
          Rt::remove_leaf_origins(val, pos_path, file_origins, env_origins);
          pos_path.pop();
        }
      }
      _ => {}
    }
  }
  fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, prev: Option<&ConfigValue>, value: &ConfigValue) {
    if let Some(o) = origins.as_mut() {
      if let Some(old) = prev {
        Rt::remove_leaf_origins(old, pos_path, o.file_origins, o.env_origins);
      }
      Rt::record_leaf_origins(value, pos_path, o.source, o.file_origins);
    }
  }
  fn set_nested_value(root: &mut ConfigValue, segments: &[&str], value: ConfigValue, lowercase_new: bool, allow_array_index: bool, mut origins: Option<OriginTrack<'_>>) -> Option<Vec<String>> {
    if segments.is_empty() {
      return None;
    }
    let (mut resolved_keys, mut pos_path, mut cur) = (Vec::with_capacity(segments.len()), origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
    for (idx, seg) in segments.iter().enumerate() {
      let is_last = idx + 1 == segments.len();
      match cur {
        ConfigValue::Object(obj) => {
          let key = Rt::resolve_obj_key(obj, seg, lowercase_new);
          resolved_keys.push(key.clone());
          if origins.is_some() {
            pos_path.push(PathSegment::Key(key.clone()));
          }
          if is_last {
            Rt::apply_origin_leaf(&mut origins, &mut pos_path, obj.get(&key), &value);
            obj.insert(key, value);
            return Some(resolved_keys);
          }
          if !obj.contains_key(&key) {
            obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new()));
          }
          cur = obj.get_mut(&key)?;
          if !allow_array_index {
            cur.as_object_mut()?;
          }
        }
        ConfigValue::Array(xs) if allow_array_index => {
          let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
          resolved_keys.push(i.to_string());
          if origins.is_some() {
            pos_path.push(PathSegment::Index(i));
          }
          if is_last {
            Rt::apply_origin_leaf(&mut origins, &mut pos_path, Some(&xs[i]), &value);
            xs[i] = value;
            return Some(resolved_keys);
          }
          cur = xs.get_mut(i)?;
        }
        _ => return None,
      }
    }
    None
  }
  fn is_reserved_or_existing_field(decl: &ConfigValue, first: &str) -> bool {
    DECL_RESERVED_FIELDS.iter().any(|f| f.eq_ignore_ascii_case(first)) || decl.as_object_ref().is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)))
  }
  fn format_canonical_path(decl_id: &str, keys: &[String]) -> String {
    let mut out = String::with_capacity(decl_id.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>());
    out.push_str(decl_id);
    for key in keys {
      out.push('.');
      out.push_str(key);
    }
    out
  }
  fn set_decl_field(
    decl: &mut ConfigValue, segs: &[&str], value: ConfigValue, into_config: bool, lowercase_new: bool, allow_array_index: bool, origins: Option<OriginTrack<'_>>,
  ) -> Option<Vec<String>> {
    if into_config {
      let mut path = Vec::with_capacity(segs.len() + 1);
      path.push("config");
      path.extend_from_slice(segs);
      Rt::set_nested_value(decl, &path, value, lowercase_new, allow_array_index, origins)
    } else {
      Rt::set_nested_value(decl, segs, value, lowercase_new, allow_array_index, origins)
    }
  }
  fn apply_cli_overrides_to_items(
    items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
  ) -> Vec<(String, String)> {
    if items.is_empty() || overrides.is_empty() {
      return Vec::new();
    }
    let index = DeclPosIndex::build(items, &[]);
    let mut applied = Vec::with_capacity(overrides.len());
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if segs.len() < 2 || segs[1].eq_ignore_ascii_case("id") {
        continue;
      }
      let idx_pos;
      let pos: &[PathSegment] = if let Some(i) = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()) {
        idx_pos = [PathSegment::Index(i)];
        &idx_pos
      } else if let Some(p) = index.get_ci(segs[0]) {
        p
      } else {
        continue;
      };
      let Some(target) = Rt::resolve_items_pos_path_mut(items, pos) else { continue };
      let decl_id = target.spec_id().unwrap_or(segs[0]).to_owned();
      let track = origins.as_mut().map(|(fo, eo)| OriginTrack { base_pos: pos, source: "cli", file_origins: fo, env_origins: eo });
      let into_cfg = !Rt::is_reserved_or_existing_field(target, segs[1]);
      if let Some(keys) = Rt::set_decl_field(target, &segs[1..], parse_val(raw_val), into_cfg, false, true, track) {
        applied.push((Rt::format_canonical_path(&decl_id, &keys), raw_key.clone()));
      }
    }
    applied
  }
  fn is_numeric_index_collision(id: &str, idx: usize, len: usize) -> bool {
    id.parse::<usize>().is_ok_and(|n| n < len && n != idx && n.to_string() == id)
  }
  fn array_spec_id_counts(xs: &[ConfigValue]) -> HashMap<&str, usize> {
    let mut counts = HashMap::with_capacity(xs.len());
    for id in xs.iter().filter_map(ConfigValue::spec_id) {
      *counts.entry(id).or_insert(0) += 1;
    }
    counts
  }
  fn array_semantic_segment(item: &ConfigValue, idx: usize, len: usize, counts: &HashMap<&str, usize>) -> String {
    match item.spec_id() {
      Some(id) if counts.get(id) == Some(&1) && !Rt::is_numeric_index_collision(id, idx, len) => id.to_owned(),
      _ => idx.to_string(),
    }
  }
  fn array_semantic_segment_single(xs: &[ConfigValue], item: &ConfigValue, idx: usize) -> String {
    match item.spec_id() {
      Some(id) if xs.iter().enumerate().all(|(i, other)| i == idx || other.spec_id() != Some(id)) && !Rt::is_numeric_index_collision(id, idx, xs.len()) => id.to_owned(),
      _ => idx.to_string(),
    }
  }
  fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
    xs.iter()
      .enumerate()
      .find(|(_, it)| it.spec_id() == Some(seg))
      .or_else(|| xs.iter().enumerate().find(|(_, it)| it.spec_name() == Some(seg)))
      .or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
  }
  fn collect_diff_leaf_refs<'a>(v: &'a ConfigValue, prefix: &str, pos: &mut Vec<PathSegment>, out: &mut Vec<DiffLeafRef<'a>>) {
    let next_p = |seg: &str| if prefix.is_empty() { seg.to_owned() } else { format!("{prefix}.{seg}") };
    match v {
      ConfigValue::Object(es) if !es.is_empty() => {
        for (k, val) in es {
          pos.push(PathSegment::Key(k.clone()));
          Rt::collect_diff_leaf_refs(val, &next_p(k), pos, out);
          pos.pop();
        }
      }
      ConfigValue::Array(xs) if !xs.is_empty() => {
        let counts = Rt::array_spec_id_counts(xs);
        for (i, val) in xs.iter().enumerate() {
          pos.push(PathSegment::Index(i));
          Rt::collect_diff_leaf_refs(val, &next_p(&Rt::array_semantic_segment(val, i, xs.len(), &counts)), pos, out);
          pos.pop();
        }
      }
      other if !prefix.is_empty() => out.push(DiffLeafRef { path: prefix.to_owned(), positional_path: pos.clone(), value: other }),
      _ => {}
    }
  }
  fn parse_scalar(s: &str, yaml_extras: bool) -> ConfigValue {
    match s {
      "" | "~" | "null" | "Null" | "NULL" => ConfigValue::Null,
      "true" | "True" | "TRUE" => ConfigValue::Bool(true),
      "false" | "False" | "FALSE" => ConfigValue::Bool(false),
      ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" if yaml_extras => ConfigValue::Float(f64::INFINITY),
      "-.inf" | "-.Inf" | "-.INF" if yaml_extras => ConfigValue::Float(f64::NEG_INFINITY),
      ".nan" | ".NaN" | ".NAN" if yaml_extras => ConfigValue::Float(f64::NAN),
      _ => {
        let int_val = if yaml_extras {
          s.strip_prefix("0x").and_then(|h| i64::from_str_radix(h, 16).ok()).or_else(|| s.strip_prefix("0o").and_then(|o| i64::from_str_radix(o, 8).ok())).or_else(|| s.parse().ok())
        } else {
          s.parse().ok()
        };
        if let Some(v) = int_val {
          return ConfigValue::Int(v);
        }
        if s.contains(['.', 'e', 'E'])
          && let Ok(v) = s.parse::<f64>()
          && v.is_finite()
        {
          return ConfigValue::Float(v);
        }
        ConfigValue::String(s.to_owned())
      }
    }
  }
  fn scalar_key(val: &ConfigValue) -> String {
    match val {
      ConfigValue::String(s) => s.clone(),
      ConfigValue::Int(i) => i.to_string(),
      ConfigValue::Float(f) => f.to_string(),
      ConfigValue::Bool(b) => b.to_string(),
      _ => String::new(),
    }
  }
  fn apply_merge(target: &mut ConfigObject, val: &ConfigValue) {
    let mut merge = |map: &ConfigObject| {
      for (k, v) in map {
        if !target.contains_key(k) {
          target.insert(k.clone(), v.clone());
        }
      }
    };
    match val {
      ConfigValue::Object(m) => merge(m),
      ConfigValue::Array(items) => items.iter().filter_map(ConfigValue::as_object_ref).for_each(merge),
      _ => {}
    }
  }
  fn push_val(val: ConfigValue, stack: &mut [Frame], root: &mut Option<ConfigValue>) {
    match stack.last_mut() {
      Some(Frame::Seq(items, ..)) => items.push(val),
      Some(Frame::Map(entries, pk, ..)) => match pk.take() {
        Some((k, m)) => entries.push((k, val, m)),
        None => *pk = Some((Rt::scalar_key(&val), val.as_str() == Some("<<"))),
      },
      None => *root = Some(val),
    }
  }
  fn subtree_node_count(val: &ConfigValue, cap: usize) -> usize {
    fn walk(v: &ConfigValue, acc: &mut usize, cap: usize) {
      if *acc >= cap {
        return;
      }
      *acc += 1;
      match v {
        ConfigValue::Array(a) => {
          for item in a {
            walk(item, acc, cap);
            if *acc >= cap {
              return;
            }
          }
        }
        ConfigValue::Object(m) => {
          for (_, item) in m {
            walk(item, acc, cap);
            if *acc >= cap {
              return;
            }
          }
        }
        _ => {}
      }
    }
    let mut count = 0usize;
    walk(val, &mut count, cap);
    count
  }
  fn tag_sfx(tag: Option<&saphyr_parser::Tag>) -> Option<&str> {
    tag.filter(|t| t.handle == "!" || t.handle == "tag:yaml.org,2002:").map(|t| t.suffix.as_str())
  }
  fn parse_top_level_array(filename: &str, content: &str) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
    let mut doc = parse_yaml(content);
    let fname = (!filename.is_empty()).then(|| filename.to_owned());
    if !doc.errors.is_empty() {
      doc.errors.iter_mut().for_each(|e| e.filename = fname.clone());
      return Err(doc.errors);
    }
    match doc.value {
      ConfigValue::Array(items) => Ok(items),
      _ => {
        let (line, col) = doc.root_pos.unwrap_or((1, 1));
        let mut err = YamlError::new("config file must be a top-level array", line, col);
        err.filename = fname;
        Err(vec![err])
      }
    }
  }
  fn format_yaml_errors(file: &str, errs: &[YamlError]) -> String {
    errs.iter().map(|e| format!("{file}:{}:{}: {}", e.line, e.column, e.message)).collect::<Vec<_>>().join("; ")
  }
  fn index_entries<'a>(list: &'a [ConfigValue], index: &mut HashMap<&'a str, Cow<'a, ConfigValue>>) {
    for entry in list {
      if let Some(id) = entry.spec_id() {
        index.insert(id, Cow::Borrowed(entry));
      }
      if let Some(children) = group_members(entry) {
        Rt::index_entries(children, index);
      }
    }
  }
  fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut HashMap<String, Vec<usize>>) {
    for (i, item) in list.iter().enumerate() {
      prefix.push(start_offset + i);
      if let Some(id) = item.spec_id() {
        index.entry(id.to_owned()).or_insert_with(|| prefix.clone());
      }
      if let Some(members) = group_members(item) {
        Rt::index_entry_paths(members, prefix, 0, index);
      }
      prefix.pop();
    }
  }
  fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut HashMap<String, Vec<usize>>) {
    let mut stack: Vec<&[ConfigValue]> = vec![list];
    while let Some(items) = stack.pop() {
      for item in items {
        if let Some(id) = item.spec_id()
          && index.get(id).is_some_and(|p| p.len() > group_path.len() && p.starts_with(group_path))
        {
          index.remove(id);
        }
        if let Some(members) = group_members(item) {
          stack.push(members);
        }
      }
    }
  }
  fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
    let (&first, rest) = path.split_first()?;
    let mut cur = list.get_mut(first)?;
    for &idx in rest {
      cur = Rt::group_members_mut(cur)?.get_mut(idx)?;
    }
    Some(cur)
  }
  fn resolve_patch_target<'a>(
    out: &'a mut [ConfigValue], id_index: &HashMap<String, Vec<usize>>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
  ) -> Option<(Vec<usize>, &'a mut ConfigValue)> {
    let Some(path) = id_index.get(id).cloned() else {
      warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
      return None;
    };
    let Some(entry) = Rt::entry_by_path_mut(out, &path) else {
      warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
      return None;
    };
    if let Some(e) = exp
      && entry.spec_name() != Some(e)
    {
      warnings.push(DiagnosticWarning::new("patch name mismatch for %C: expected %C", vec![id.to_owned(), e.to_owned()]));
      return None;
    }
    Some((path, entry))
  }
  fn lookup_winning_file<'a>(file_origins: &'a OriginMap, pos_path: &[PathSegment]) -> &'a str {
    file_origins.get(pos_path).map_or("base", String::as_str)
  }
  fn env_origins_for_path<'a>(env_origins: &'a OriginMap, pos_path: &[PathSegment]) -> Option<&'a str> {
    env_origins.get(pos_path).map(String::as_str)
  }
  fn format_path_segments(segs: &[PathSegment]) -> String {
    let mut out = String::new();
    for seg in segs {
      if !out.is_empty() {
        out.push('.');
      }
      match seg {
        PathSegment::Key(k) => out.push_str(k),
        PathSegment::Index(i) => {
          let _ = write!(out, "{i}");
        }
      }
    }
    out
  }
  fn format_env_source(src: &EnvValueSource) -> String {
    match src {
      EnvValueSource::File { file, line } => format!("{file}:{line}"),
      EnvValueSource::ProcessEnv => "process.env".to_owned(),
    }
  }
  fn apply_prefixed_env_to_items(
    items: &mut [ConfigValue], env_map: &HashMap<String, String>, prefix: &str, sources: &BTreeMap<String, EnvValueSource>, root_prefix: &[PathSegment], env_origins: &mut OriginMap,
  ) {
    let bound = bind_prefixed_env(items, env_map, prefix, DEFAULT_ENV_SEPARATOR);
    if bound.is_empty() {
      return;
    }
    let index = DeclPosIndex::build(items, root_prefix);
    for (canonical, var_name) in bound {
      let src = sources.get(&var_name).map_or_else(|| "process.env".to_owned(), Rt::format_env_source);
      let (mut pos_path, rest) = canonical.split_once('.').and_then(|(id, r)| index.get_exact(id).map(|p| (p.to_vec(), r))).unwrap_or_else(|| (root_prefix.to_vec(), canonical.as_str()));
      pos_path.extend(rest.split('.').filter(|s| !s.is_empty()).map(|s| PathSegment::Key(s.to_owned())));
      env_origins.insert(pos_path, format!("EnvPrefixed({var_name} via {src})"));
    }
  }
  fn apply_cli_overrides_with_origins(value: &mut ConfigValue, overrides: &[(String, String)], file_origins: &mut OriginMap, env_origins: &mut OriginMap) {
    if let ConfigValue::Array(items) = value {
      let _ = Rt::apply_cli_overrides_to_items(items, overrides, Some((file_origins, env_origins)), parse_cli_config_value);
      return;
    }
    for (raw_key, raw_val) in overrides {
      let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
      if !segs.is_empty() {
        let _ = Rt::set_nested_value(value, &segs, parse_cli_config_value(raw_val), false, true, Some(OriginTrack { base_pos: &[], source: "cli", file_origins, env_origins }));
      }
    }
  }
  fn apply_env_and_overrides_to_value(
    merged: &ConfigValue, env_map: &BTreeMap<String, String>, env_sources: Option<&BTreeMap<String, EnvValueSource>>, env_prefix: Option<&str>, env_separator: &str,
    cli_overrides: &[(String, String)], file_origins: Option<&mut OriginMap>,
  ) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
    let (mut pos_vars, mut path, mut issues) = (HashMap::new(), Vec::new(), Vec::new());
    let mut resolved = Rt::interpolate_walk(merged, env_map, &mut path, &mut issues, env_sources.map(|_| &mut pos_vars), 0);
    ensure(issues.is_empty(), || issues)?;
    let mut env_origins: OriginMap = match env_sources {
      Some(sources) => pos_vars
        .into_iter()
        .filter_map(|(p, vars)| {
          let srcs: Vec<String> = vars.iter().filter_map(|v| sources.get(v).map(Rt::format_env_source)).collect();
          (!srcs.is_empty()).then(|| (p, srcs.join(", ")))
        })
        .collect(),
      None => HashMap::new(),
    };
    if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty()) {
      let target = match &mut resolved {
        ConfigValue::Array(items) => Some((items.as_mut_slice(), None)),
        ConfigValue::Object(obj) => obj.get_mut("plugins").and_then(ConfigValue::as_array_mut).map(|items| (items.as_mut_slice(), Some(PathSegment::Key("plugins".to_owned())))),
        _ => None,
      };
      if let Some((items, root_seg)) = target {
        let env_hash: HashMap<String, String> = env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        if let Some(sources) = env_sources {
          Rt::apply_prefixed_env_to_items(items, &env_hash, prefix, sources, root_seg.as_slice(), &mut env_origins);
        } else {
          let _ = bind_prefixed_env(items, &env_hash, prefix, env_separator);
        }
      }
    }
    if !cli_overrides.is_empty() {
      match file_origins {
        Some(fo) => Rt::apply_cli_overrides_with_origins(&mut resolved, cli_overrides, fo, &mut env_origins),
        None => {
          if let ConfigValue::Array(items) = &mut resolved {
            let _ = bind_cli_overrides(items, cli_overrides);
          }
        }
      }
    }
    Ok((resolved, env_origins))
  }
  fn group_members_mut(value: &mut ConfigValue) -> Option<&mut Vec<ConfigValue>> {
    (value.spec_name() == Some(GROUP_NAME)).then(|| value.get_mut("config")?.as_array_mut()).flatten()
  }
  fn fmt_path(path: &[PathSegment]) -> String {
    path.iter().fold(String::from("$"), |mut out, s| {
      match s {
        PathSegment::Key(k) => out.push_str(&format!(".{k}")),
        PathSegment::Index(i) => out.push_str(&format!("[{i}]")),
      }
      out
    })
  }
  fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
    let prev_map: HashMap<&str, &ConfigValue> = prev.iter().filter_map(|d| d.spec_id().map(|id| (id, d))).collect();
    let mut actions = Vec::new();
    let mut next_ids = HashSet::with_capacity(next.len());
    for d in next {
      let Some(id) = d.spec_id() else { continue };
      next_ids.insert(id);
      match prev_map.get(id) {
        None => actions.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
        Some(o) if *o != d => actions.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }),
        Some(_) => {}
      }
    }
    actions.extend(prev.iter().filter_map(ConfigValue::spec_id).filter(|id| !next_ids.contains(id)).map(|id| GroupAction::Remove { id: id.to_owned() }));
    actions
  }
  fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
  }
  fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(decls.len());
    for id in decls.iter().filter_map(Rt::decl_id).filter(|s| !s.is_empty()) {
      *counts.entry(id).or_default() += 1;
    }
    let mut issues = Vec::new();
    for (i, d) in decls.iter().enumerate() {
      if d.as_object().is_none() {
        issues.push(format!("declaration must be an object (at {i})"));
      } else if let Some(msg) = match Rt::decl_id(d) {
        None | Some("") => Some(format!("id is required (at {i}.id)")),
        Some(id) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
        _ => None,
      } {
        issues.push(msg);
      }
    }
    if issues.is_empty() { Ok(()) } else { Err(CoreError::custom(format!("invalid group config: {}", issues.join("; ")))) }
  }
  fn is_decl_disabled(d: &ConfigValue) -> bool {
    matches!(d.get("disabled"), Some(ConfigValue::Bool(true)))
  }
  fn extract_group_items_slice(d: &ConfigValue) -> &[ConfigValue] {
    d.get("config").and_then(ConfigValue::as_array).unwrap_or(&[])
  }
  fn parse_decl_inject(decl: &ConfigValue) -> Result<Inject, CoreError> {
    let Some(raw) = decl.get("inject") else { return Ok(Inject::empty()) };
    let mut inject = Inject::empty();
    match raw {
      ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(n.clone()),
      ConfigValue::Array(items) => {
        for n in items.iter().filter_map(ConfigValue::as_str) {
          if !n.is_empty() {
            inject = inject.with_name(n.to_owned());
          }
        }
      }
      ConfigValue::Object(entries) => {
        for (svc, raw_spec) in entries {
          if svc.is_empty() {
            continue;
          }
          let optional = matches!(raw_spec, ConfigValue::Object(_) if matches!(raw_spec.get("required"), Some(ConfigValue::Bool(false))));
          match raw_spec {
            ConfigValue::Bool(false) | ConfigValue::Null => {}
            ConfigValue::Bool(true) => inject = inject.with_name(svc.clone()),
            ConfigValue::Object(obj) if optional && obj.iter().all(|(k, _)| k == "required") => {
              inject = inject.optional_name(svc.clone());
            }
            other if svc == Fs::NAME => {
              let meta = parse_fs_intercept(other)?;
              inject = if optional { inject.optional_named_meta(svc.clone(), meta) } else { inject.with_named_meta(svc.clone(), meta) };
            }
            other if svc == TEMPLATE_SERVICE_NAME => {
              #[cfg(feature = "template")]
              {
                let meta = parse_template_intercept(other)?;
                inject = if optional { inject.optional_named_meta(svc.clone(), meta) } else { inject.with_named_meta(svc.clone(), meta) };
              }
              #[cfg(not(feature = "template"))]
              {
                let _ = other;
                return Err(Rt::cerr("built-in service `std:template` is not enabled in this build"));
              }
            }
            other => {
              inject = if optional { inject.optional_named_meta(svc.clone(), other.clone()) } else { inject.with_named_meta(svc.clone(), other.clone()) };
            }
          }
        }
      }
      _ => {}
    }
    Ok(inject)
  }
  fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
    let entries = match decl.get("isolate") {
      None | Some(ConfigValue::Null) => return Ok(base_ctx.clone()),
      Some(ConfigValue::Object(e)) => e,
      Some(o) => return Err(Rt::cerr(format!("isolate must be object, got {}", o.kind()))),
    };
    let mut batch = Vec::with_capacity(entries.len());
    for (svc, raw_t) in entries {
      if svc.is_empty() {
        continue;
      }
      let id = match raw_t {
        ConfigValue::Null | ConfigValue::Bool(false) => continue,
        ConfigValue::Bool(true) => *local_realms.entry(svc.clone()).or_default(),
        ConfigValue::String(l) if !l.trim().is_empty() => *lock(global_realms).entry((svc.clone(), l.clone())).or_default(),
        ConfigValue::String(_) => return Err(Rt::cerr(format!("isolate.{svc} label empty"))),
        o => return Err(Rt::cerr(format!("isolate.{svc} invalid: {}", o.kind()))),
      };
      batch.push((svc.clone(), Some(id)));
    }
    Ok(base_ctx.isolate_named_batch(batch))
  }
  fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
    let entries = match decl.get("intercept") {
      None | Some(ConfigValue::Null) => return Ok(ctx.clone()),
      Some(ConfigValue::Object(e)) => e,
      Some(o) => return Err(Rt::cerr(format!("intercept must be object, got {}", o.kind()))),
    };
    let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
    for (svc, meta) in entries {
      if svc.is_empty() || matches!(meta, ConfigValue::Null) {
        continue;
      }
      if svc == Fs::NAME {
        batch.push((Fs::NAME.to_owned(), Arc::new(parse_fs_intercept(meta)?)));
      } else if svc == TEMPLATE_SERVICE_NAME {
        #[cfg(feature = "template")]
        batch.push((TEMPLATE_SERVICE_NAME.to_owned(), Arc::new(parse_template_intercept(meta)?)));
        #[cfg(not(feature = "template"))]
        return Err(Rt::cerr("built-in service `std:template` is not enabled in this build"));
      } else {
        batch.push((svc.clone(), Arc::new(meta.clone())));
        batch.push((svc.clone(), Arc::new(Some(meta.clone()))));
      }
    }
    Ok(ctx.intercept_named_batch(batch))
  }
  fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
    let name = Rt::decl_name(decl);
    ensure(!(cordis_package_wasm::wasm_policy::is_forbidden_native_extension(&name)), || HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")))?;
    let dis = anc_dis || Rt::is_decl_disabled(decl);
    if name == GROUP_NAME {
      for item in Rt::extract_group_items_slice(decl) {
        Rt::validate_decl_target(item, components, dis)?;
      }
      return Ok(());
    }
    if dis || components.contains(&name) {
      return Ok(());
    }
    if is_wasm_path(&name) {
      return Ok(());
    }
    if let Some(cap) = builtin_service_feature(&name)
      && !cap.enabled
    {
      return Err(HostError::new("FEATURE_DISABLED", format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {}` or `--features full-services`", cap.feature)));
    }
    Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
  }
  fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
    Arc::new(move |parent_ctx, decl| Rt::spawn_decl_fiber(parent_ctx, decl, &env))
  }
  fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
    let name = Rt::decl_name(decl);
    let inner_ctx = Rt::apply_decl_intercepts(ctx, decl)?;
    let decl_inject = Rt::parse_decl_inject(decl)?;
    let (comp, cfg): (CoreComponent, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
      let items = Rt::extract_group_items_slice(decl).to_vec();
      (Group::component(Rt::build_spec_spawner_from_env(env.clone())), Arc::new(items))
    } else if let Some(comp) = env.components.get(&name) {
      (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
    } else {
      if is_wasm_path(&name) {
        return Rt::spawn_wasm_inner_fiber(&inner_ctx, decl, &name, decl_inject, &env.wasm);
      }
      return Err(Rt::cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
    };
    let merged = merge_component_inject(comp.inject_deps(), decl_inject);
    inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
  }
  async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
    if Rt::is_decl_disabled(decl) {
      return Ok(None);
    }
    let f = Rt::spawn_inner(iso, decl, env)?;
    f.await_active().await?;
    Ok(Some(f))
  }
  fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
    Rt::validate_decl_target(&decl, &env.components, false).map_err(|e| Rt::cerr(format!("{}: {}", e.code, e.message)))?;
    let env = env.clone();
    let controller = CoreComponent::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
      let env = env.clone();
      Box::pin(async move {
        let init = Arc::unwrap_or_clone(initial_cfg);
        let (base_ctx, mut realms) = (ctx.clone(), HashMap::new());
        let iso = Rt::apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
        let inner = Rt::start_inner(&iso, &init, &env).await?;
        let state = Arc::new(Mutex::new((init, realms, inner, false)));
        let ctrl_signal = ctx.fiber().signal();
        let abort_st = Arc::clone(&state);
        ctrl_signal.on_abort(move || {
          lock(&abort_st).3 = true;
        });
        let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&state), env, base_ctx, ctrl_signal);
        let _sub = ctx.fiber().on_update(move |next_cfg, _| {
          let (u_st, u_env, u_ctx, u_sig) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone(), u_sig.clone());
          Box::pin(async move {
            let next = Arc::unwrap_or_clone(next_cfg.downcast::<ConfigValue>().map_err(|_| Rt::cerr("spec update config type mismatch"))?);
            let (old, iso) = {
              let mut st = lock(&u_st);
              if st.3 || u_sig.is_aborted() || st.0 == next {
                return Ok(());
              }
              let iso = Rt::apply_decl_isolates(&u_ctx, &next, &mut st.1, &u_env.global_realms)?;
              st.0 = next.clone();
              (st.2.take(), iso)
            };
            if let Some(prev) = old {
              let _ = prev.dispose().await;
            }
            if lock(&u_st).3 || u_sig.is_aborted() {
              return Ok(());
            }
            let started = Rt::start_inner(&iso, &next, &u_env).await?;
            let late_or_replaced = {
              let mut st = lock(&u_st);
              if st.3 || u_sig.is_aborted() { started } else { std::mem::replace(&mut st.2, started) }
            };
            if let Some(f) = late_or_replaced {
              let _ = f.dispose().await;
            }
            Ok(())
          })
        })?;
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let prev = {
              let mut st = lock(&state);
              st.3 = true;
              st.2.take()
            };
            if let Some(f) = prev {
              let _ = f.dispose().await;
            }
            Ok(())
          })
        }))
      })
    })
    .with_name(format!("spec:{}", Rt::decl_name(&decl)));
    parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
  }
  fn resolve_effective_tree(
    base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], programmatic_patches: &[PatchOptions], env: &HashMap<String, String>, env_prefix: Option<&str>, env_separator: &str,
    cli_overrides: &[(String, String)],
  ) -> Result<Vec<ConfigValue>, IncludeError> {
    let mut combined = if overlay_layers.is_empty() {
      Vec::new()
    } else {
      let slices: Vec<&[ConfigValue]> = overlay_layers.iter().map(Vec::as_slice).collect();
      overlay_layers_to_patches(base_items, &slices)
    };
    combined.extend_from_slice(programmatic_patches);
    let candidate = if combined.is_empty() { base_items.to_vec() } else { apply_patches(base_items, &combined).data };
    let env_btree: BTreeMap<String, String> = env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let (resolved, _) =
      Rt::apply_env_and_overrides_to_value(&ConfigValue::Array(candidate), &env_btree, None, env_prefix, env_separator, cli_overrides, None).map_err(LoadReconcileError::EnvInterpolation)?;
    Ok(match resolved {
      ConfigValue::Array(items) => items,
      _ => Vec::new(),
    })
  }
  fn validate_and_diff(prev: &[ConfigValue], next: Vec<ConfigValue>, components: &ComponentMap) -> Result<StagedReconcile, IncludeError> {
    let actions = Rt::diff_group(prev, &next);
    for a in &actions {
      if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
        Rt::validate_decl_target(config, components, false)?;
      }
    }
    Ok(StagedReconcile { effective_tree: next, actions })
  }
  fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
    if overlays.iter().all(Option::is_none) {
      return base;
    }
    let mut buf = [0u8; 32 + 3 * 33];
    buf[..32].copy_from_slice(base.as_bytes());
    for (i, h) in overlays.iter().enumerate() {
      if let Some(h) = h {
        buf[32 + i * 33] = 1;
        buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes());
      }
    }
    blake3_hash(&buf)
  }
  fn actions_have_wasm(actions: &[GroupAction], components: &ComponentMap) -> bool {
    fn has_wasm(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> bool {
      let (dis, name) = (anc_dis || Rt::is_decl_disabled(decl), Rt::decl_name(decl));
      if name == GROUP_NAME { Rt::extract_group_items_slice(decl).iter().any(|item| has_wasm(item, components, dis)) } else { !dis && !components.contains(&name) && is_wasm_path(&name) }
    }
    actions.iter().any(|a| matches!(a, GroupAction::Create { config, .. } | GroupAction::Update { config, .. } if has_wasm(config, components, false)))
  }
  #[allow(clippy::type_complexity)]
  fn validate_wasm_actions_sync(
    actions: &[GroupAction], base_dir: Option<&std::path::Path>, loader: Option<&cordis_package_wasm::WasmPluginLoader>, components: &ComponentMap,
    preloaded_manifests: &HashMap<String, cordis_package_wasm::WasmPluginManifest>, verified_manifests: &HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest>,
  ) -> Result<HashMap<(Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>, HostError> {
    let mut out = HashMap::new();
    let ctx = (base_dir, loader, components, preloaded_manifests, verified_manifests);
    #[allow(clippy::type_complexity)]
    fn walk(
      decl: &ConfigValue,
      ctx: (
        Option<&std::path::Path>,
        Option<&cordis_package_wasm::WasmPluginLoader>,
        &ComponentMap,
        &HashMap<String, cordis_package_wasm::WasmPluginManifest>,
        &HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest>,
      ),
      anc_dis: bool, out: &mut HashMap<(Option<String>, String), (std::path::PathBuf, cordis_package_wasm::WasmPluginManifest)>,
    ) -> Result<(), HostError> {
      let (dis, name) = (anc_dis || Rt::is_decl_disabled(decl), Rt::decl_name(decl));
      if name == GROUP_NAME {
        for item in Rt::extract_group_items_slice(decl) {
          walk(item, ctx, dis, out)?;
        }
      } else if !dis && !ctx.2.contains(&name) && is_wasm_path(&name) {
        let prepared = Rt::prepare_wasm_decl_with_verified(decl, &name, ctx.0, ctx.1, ctx.3, ctx.4).map_err(|(c, m)| HostError::new(c, m))?;
        out.insert((decl.spec_id().map(str::to_owned), name), prepared);
      }
      Ok(())
    }
    for a in actions {
      if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
        walk(config, ctx, false, &mut out)?;
      }
    }
    Ok(out)
  }
  async fn prevalidate_wasm_actions_async(actions: Vec<GroupAction>, wasm: WasmSpawnerState, components: ComponentMap) -> Result<(), HostError> {
    if !Rt::actions_have_wasm(&actions, &components) {
      return Ok(());
    }
    let loader = wasm.ensure_loader_async().await.map_err(|e| HostError::new("WASM_LOADER_INIT_FAILED", e.to_string()))?;
    let (base_dir, preloaded_manifests) = (wasm.base_dir.clone(), Arc::clone(&wasm.preloaded_manifests));
    let verified_manifests: HashMap<std::path::PathBuf, cordis_package_wasm::WasmPluginManifest> = lock(&wasm.verified_boot).iter().map(|(p, (m, _))| (p.clone(), m.clone())).collect();
    let prepared = tokio::task::spawn_blocking(move || Rt::validate_wasm_actions_sync(&actions, base_dir.as_deref(), Some(&loader), &components, &preloaded_manifests, &verified_manifests))
      .await
      .map_err(|e| HostError::new("WASM_PREVALIDATE_JOIN_ERROR", e.to_string()))??;
    if !prepared.is_empty() {
      lock(&wasm.prevalidated).extend(prepared);
    }
    Ok(())
  }
  fn yaml_str(s: &str) -> String {
    let plain = !s.is_empty()
      && s.trim() == s
      && matches!(Rt::parse_scalar(s, true), ConfigValue::String(_))
      && !s.starts_with(['-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`'])
      && !s.starts_with("0x")
      && !s.starts_with("0o")
      && s.parse::<f64>().is_err()
      && !s.ends_with(':')
      && !s.contains(": ")
      && !s.contains(" #")
      && !s.chars().any(|c| c.is_control() || matches!(c, ',' | '[' | ']' | '{' | '}'));
    if plain { s.to_owned() } else { serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")) }
  }
  fn yaml_inline(v: &ConfigValue) -> Option<String> {
    match v {
      ConfigValue::Null => Some("null".into()),
      ConfigValue::Bool(b) => Some(b.to_string()),
      ConfigValue::Int(i) => Some(i.to_string()),
      ConfigValue::Float(f) if f.is_nan() => Some(".nan".into()),
      ConfigValue::Float(f) if f.is_infinite() => Some(if f.is_sign_positive() { ".inf" } else { "-.inf" }.into()),
      ConfigValue::Float(f) => {
        let s = f.to_string();
        Some(if s.contains(['.', 'e', 'E']) { s } else { format!("{s}.0") })
      }
      ConfigValue::String(s) => Some(Rt::yaml_str(s)),
      ConfigValue::Array(a) if a.is_empty() => Some("[]".into()),
      ConfigValue::Object(m) if m.is_empty() => Some("{}".into()),
      _ => None,
    }
  }
  fn write_yaml(out: &mut String, val: &ConfigValue, indent: usize) {
    if let Some(s) = Rt::yaml_inline(val) {
      let _ = writeln!(out, "{:indent$}{s}", "");
      return;
    }
    let write_kv = |out: &mut String, pfx: &str, k: &str, v: &ConfigValue, next_ind: usize| match Rt::yaml_inline(v) {
      Some(s) => {
        let _ = writeln!(out, "{pfx}{}: {s}", Rt::yaml_str(k));
      }
      None => {
        let _ = writeln!(out, "{pfx}{}:", Rt::yaml_str(k));
        Rt::write_yaml(out, v, next_ind);
      }
    };
    match val {
      ConfigValue::Object(es) => es.iter().for_each(|(k, v)| write_kv(out, &format!("{:indent$}", ""), k, v, indent + 2)),
      ConfigValue::Array(xs) => {
        for item in xs {
          if let Some(s) = Rt::yaml_inline(item) {
            let _ = writeln!(out, "{:indent$}- {s}", "");
          } else if let ConfigValue::Object(es) = item {
            for (i, (k, v)) in es.iter().enumerate() {
              let pfx = if i == 0 { format!("{:indent$}- ", "") } else { format!("{:pad$}", "", pad = indent + 2) };
              write_kv(out, &pfx, k, v, indent + 4);
            }
          } else {
            let _ = writeln!(out, "{:indent$}-", "");
            Rt::write_yaml(out, item, indent + 2);
          }
        }
      }
      _ => {}
    }
  }
  fn fdiag(kind: &'static str, path: &str, msg: impl Into<String>) -> CheckDiagnostic {
    CheckDiagnostic { kind, severity: CheckStatus::Fail, path: Some(path.into()), message: msg.into() }
  }
  fn dcheck(name: &str, status: CheckStatus, msg: impl Into<String>) -> DoctorCheck {
    DoctorCheck { name: name.into(), status, message: msg.into() }
  }
  fn redact_config_value(v: &ConfigValue, reveal: bool) -> ConfigValue {
    if reveal {
      return v.clone();
    }
    match v {
      ConfigValue::Object(es) => {
        let m = es.iter().map(|(k, val)| {
          let rv = if is_sensitive_key(k) { ConfigValue::String(REDACTED_VALUE.into()) } else { Rt::redact_config_value(val, false) };
          (k.clone(), rv)
        });
        ConfigValue::object(m.collect::<Vec<_>>())
      }
      ConfigValue::Array(xs) => ConfigValue::Array(xs.iter().map(|x| Rt::redact_config_value(x, false)).collect()),
      other => other.clone(),
    }
  }
  fn collect_plugins<'a>(v: &'a ConfigValue, out: &mut Vec<(Option<&'a str>, &'a str, &'a ConfigValue, bool)>) {
    const KEYS: &[&str] = &["plugins", "wasm_plugins", "wasmPlugins"];
    let _ = Rt::walk_config_objects(v, KEYS, &mut |_, es, disabled| {
      if let Some(n) = es.get("name").and_then(ConfigValue::as_str)
        && n != GROUP_NAME
      {
        let cfg = es.get("config").unwrap_or(&ConfigValue::Null);
        out.push((es.get("id").and_then(ConfigValue::as_str), n, cfg, disabled));
      }
      Ok::<(), std::convert::Infallible>(())
    });
  }
  fn check_config_value(value: &ConfigValue, cfg_path: &str, diags: &mut Vec<CheckDiagnostic>) {
    if let Err(e) = extract_plugin_builds(value) {
      diags.push(Rt::fdiag("invalid_config", cfg_path, e.to_string()));
    }
    let mut entries = Vec::new();
    Rt::collect_plugins(value, &mut entries);
    for (_, name, cfg, disabled) in entries {
      if disabled {
        if cordis_package_wasm::find_forbidden_native_extension(name).is_some()
          && let Err(e) = validate_wasm_plugin_path(name)
        {
          diags.push(Rt::fdiag("plugin_policy", name, e.to_string()));
        }
        continue;
      }
      if !name.starts_with("@cordisjs/") {
        if let Err(e) = validate_wasm_plugin_path(name) {
          diags.push(Rt::fdiag("plugin_policy", name, e.to_string()));
        }
      } else if let Err(e) = validate_builtin_service_config(name, cfg) {
        let kind = if builtin_service_feature(name).is_some_and(|c| !c.enabled) { "feature_disabled" } else { "invalid_config" };
        diags.push(Rt::fdiag(kind, name, format!("{name}: {e}")));
      }
    }
  }
  fn loaded_env_files(loaded: &LoadedEnv) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut files = Vec::new();
    for src in loaded.sources.values() {
      if let EnvValueSource::File { file: p, .. } = src
        && seen.insert(p.as_str())
      {
        files.push(p.clone());
      }
    }
    files
  }
  fn build_env_doctor_check(result: Result<&CliEnvResult, &EnvError>) -> DoctorCheck {
    use CheckStatus::*;
    let (st, msg) = match result {
      Err(e) => (Fail, format!("failed to load .env files: {e}")),
      Ok(r) if r.disabled => (Pass, format!("mode={}, .env loading disabled (--no-env)", r.mode)),
      Ok(r) => {
        let (fs, w) = (Rt::loaded_env_files(&r.loaded), r.loaded.diagnostics.len());
        if fs.is_empty() {
          (Pass, format!("mode={}, no .env files found", r.mode))
        } else {
          let warn = if w > 0 { format!(" with {w} parse warning(s)") } else { String::new() };
          let s = if w > 0 { Warn } else { Pass };
          (s, format!("mode={}, loaded {} file(s) ({}){warn}", r.mode, fs.len(), fs.join(", ")))
        }
      }
    };
    Rt::dcheck("env", st, msg)
  }
  fn config_wasm_paths_from_value(v: &ConfigValue) -> Vec<String> {
    let mut es = Vec::new();
    Rt::collect_plugins(v, &mut es);
    es.into_iter().filter(|(_, _, _, disabled)| !disabled).map(|(_, n, _, _)| n).filter(|n| is_wasm_path(n)).map(String::from).collect()
  }
  fn collect_leaves_for_key<'a>(v: &'a ConfigValue, key: Option<&str>) -> Option<Vec<DiffLeafRef<'a>>> {
    let mut leaves = Vec::new();
    match key {
      Some(k) => {
        let (val, sem, mut pos) = lookup_config_key_with_paths(v, k)?;
        Rt::collect_diff_leaf_refs(val, &sem, &mut pos, &mut leaves);
      }
      None => Rt::collect_diff_leaf_refs(v, "", &mut Vec::new(), &mut leaves),
    }
    Some(leaves)
  }
  fn diff_resolved_configs(active: &ResolvedConfig, target: &ResolvedConfig, key: Option<&str>, reveal: bool, show_origins: bool) -> ConfigValue {
    let (red_a, red_b) = (Rt::redact_config_value(&active.value, reveal), Rt::redact_config_value(&target.value, reveal));
    let leaves_a = Rt::collect_leaves_for_key(&red_a, key).unwrap_or_default();
    let leaves_b = Rt::collect_leaves_for_key(&red_b, key).unwrap_or_default();
    let map_a: HashMap<&str, &DiffLeafRef<'_>> = leaves_a.iter().map(|l| (l.path.as_str(), l)).collect();
    let map_b: HashMap<&str, &DiffLeafRef<'_>> = leaves_b.iter().map(|l| (l.path.as_str(), l)).collect();
    let format_side = |res: &ResolvedConfig, leaf: &DiffLeafRef<'_>| {
      if !show_origins {
        return leaf.value.clone();
      }
      let mut f = vec![("value".into(), leaf.value.clone()), ("origin".into(), ConfigValue::String(Rt::lookup_winning_file(&res.file_origins, &leaf.positional_path).into()))];
      if let Some(e) = Rt::env_origins_for_path(&res.env_origins, &leaf.positional_path) {
        f.push(("env_origin".into(), ConfigValue::String(e.into())));
      }
      ConfigValue::object(f)
    };
    let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
    for lb in &leaves_b {
      match map_a.get(lb.path.as_str()) {
        None => added.push((lb.path.clone(), format_side(target, lb))),
        Some(la) if la.value != lb.value => {
          let mut f = vec![("from".into(), la.value.clone()), ("to".into(), lb.value.clone())];
          if show_origins {
            f.push(("from_origin".into(), ConfigValue::String(Rt::lookup_winning_file(&active.file_origins, &la.positional_path).into())));
            f.push(("to_origin".into(), ConfigValue::String(Rt::lookup_winning_file(&target.file_origins, &lb.positional_path).into())));
            if let Some(ea) = Rt::env_origins_for_path(&active.env_origins, &la.positional_path) {
              f.push(("from_env_origin".into(), ConfigValue::String(ea.into())));
            }
            if let Some(eb) = Rt::env_origins_for_path(&target.env_origins, &lb.positional_path) {
              f.push(("to_env_origin".into(), ConfigValue::String(eb.into())));
            }
          }
          changed.push((lb.path.clone(), ConfigValue::object(f)));
        }
        Some(_) => {}
      }
    }
    for la in &leaves_a {
      if !map_b.contains_key(la.path.as_str()) {
        removed.push((la.path.clone(), format_side(active, la)));
      }
    }
    ConfigValue::object(vec![
      ("from_mode".into(), ConfigValue::String(active.mode.clone())),
      ("to_mode".into(), ConfigValue::String(target.mode.clone())),
      ("added".into(), ConfigValue::object(added)),
      ("removed".into(), ConfigValue::object(removed)),
      ("changed".into(), ConfigValue::object(changed)),
    ])
  }
  fn encode_config_output(val: &ConfigValue, fmt: ConfigFormat) -> Result<ConfigOutput, String> {
    match fmt {
      ConfigFormat::Yaml => Ok(ConfigOutput::Text(dump_yaml(val))),
      ConfigFormat::Json => Ok(ConfigOutput::Text(dump_json(val))),
      ConfigFormat::Postcard => cordis_integrity::codec::encode_postcard(val).map(ConfigOutput::Binary).map_err(|e| e.to_string()),
    }
  }
  fn build_info_report(o: &InfoOptions, env_res: Option<&CliEnvResult>, penv: &BTreeMap<String, String>) -> InfoReport {
    let (mut mode, env_files_loaded) = match env_res {
      Some(r) => (r.mode.clone(), Rt::loaded_env_files(&r.loaded)),
      None => (resolve_effective_mode(&o.env, penv), Vec::new()),
    };
    let resolved = env_res.and_then(|er| resolve_config_sync(Path::new(&o.config_path), er, o.env.env_prefix.as_deref(), &o.config_overrides).ok());
    if o.env.mode.is_none()
      && let Some(ref res) = resolved
      && let Some(m) = lookup_config_key(&res.value, "mode").and_then(ConfigValue::as_str).map(str::trim).filter(|s| !s.is_empty())
    {
      mode = m.to_owned();
    }
    let log_level = o
      .log_level
      .clone()
      .or_else(|| {
        resolved.as_ref().and_then(|res| ["log_level", "logLevel", "logger.level"].into_iter().find_map(|k| lookup_config_key(&res.value, k)).and_then(ConfigValue::as_str).map(str::to_owned))
      })
      .unwrap_or_else(|| "info".into());
    InfoReport { version: CORDIS_VERSION.into(), config_path: o.config_path.clone(), mode, log_level, wasm_policy: WASM_POLICY_STATUS.into(), features: compiled_features(), env_files_loaded }
  }
  #[allow(clippy::type_complexity)]
  fn run_check_or_doctor_load(
    path: &Path, ps: &str, env_res: Result<&CliEnvResult, &EnvError>, env_prefix: Option<&str>, cli_overrides: &[(String, String)],
  ) -> Result<(ConfigValue, Option<String>, Vec<YamlError>), (bool, String)> {
    if let Ok(er) = env_res {
      resolve_config_sync(path, er, env_prefix, cli_overrides).map(|r| (r.value, Some(r.mode), Vec::new())).map_err(|e| (false, e))
    } else {
      let raw = read_bounded_string(path, MAX_CONFIG_FILE_BYTES).map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, format!("read {ps}: {e}")))?;
      let doc = parse_yaml(&raw);
      Ok((doc.value, None, doc.errors))
    }
  }
  fn read_valid_wasm(p: &Path) -> Result<Vec<u8>, String> {
    let b = read_bounded_bytes(p, MAX_WASM_FILE_BYTES).map_err(|e| format!("read wasm: {e}"))?;
    validate_wasm_component_header(Some(p), &b).map_err(|e| format!("invalid WASM component: {e}"))?;
    Ok(b)
  }
  fn emit_schema_output(schema: String, out_path: Option<&str>) -> Result<String, String> {
    let Some(p) = out_path else { return Ok(schema) };
    write_file_atomic(Path::new(p), schema.as_bytes(), "schema")?;
    Ok(format!("Wrote JSON Schema to {p} ({} bytes)", schema.len()))
  }
  fn default_manifest_output_path(input: &Path) -> PathBuf {
    let s = input.to_string_lossy();
    PathBuf::from(format!("{}.manifest", s.strip_suffix(".manifest.json").or_else(|| s.strip_suffix(".json")).unwrap_or(&s)))
  }
  fn check_len(len: usize, max: usize) -> Result<(), IpcError> {
    if len == 0 {
      Err(IpcError::EmptyFrame)
    } else if len > max {
      Err(IpcError::FrameTooLarge { len, max })
    } else {
      Ok(())
    }
  }
  fn exit_status_signal(status: &std::process::ExitStatus) -> Option<SignalKind> {
    #[cfg(unix)]
    {
      use SignalKind::*;
      use std::os::unix::process::ExitStatusExt;
      status.signal().and_then(|n| match n {
        1 => Some(SigHup),
        2 => Some(SigInt),
        4 => Some(SigIll),
        6 => Some(SigAbrt),
        8 => Some(SigFpe),
        9 => Some(SigKill),
        11 => Some(SigSegv),
        15 => Some(SigTerm),
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
        10 => Some(SigBus),
        #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
        7 => Some(SigBus),
        #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
        17 => Some(SigStop),
        #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly")))]
        19 => Some(SigStop),
        _ => None,
      })
    }
    #[cfg(not(unix))]
    {
      let _ = status;
      None
    }
  }
  fn ce(ctx: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("{ctx}: {e}"))
  }
  fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
    ctx.provide_named(k, Arc::new(v)).map(|_| ())
  }
  fn decode_cv<T: Default + serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, String> {
    if matches!(v, ConfigValue::Null) { Ok(T::default()) } else { Rt::extract_config::<T>(v).map_err(|e| e.to_string()) }
  }
  fn emit_log(logger: &Logger, target: &str, level: u8, message: String, fields: Vec<(String, String)>) {
    let mut ch = if fields.is_empty() { logger.clone() } else { logger.child(fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
    let t = target.trim();
    if !t.is_empty() {
      ch.name = t.to_owned();
    }
    let args = vec![message.into()];
    match level {
      0 => ch.error(args),
      1 => ch.warn(args),
      2 => ch.info(args),
      3 => ch.debug(args),
      _ => ch.trace(args),
    }
  }
  fn sync_disposer<R>(f: impl FnOnce() -> R + Send + 'static) -> Result<EffectOutput, CoreError> {
    Ok(EffectOutput::sync(move || {
      let _ = f();
      Ok(())
    }))
  }
  fn register_wasm_rpc_bridges(
    ctx: &Context, logger: &Logger, env_allow: &[String], initial_env: Option<Arc<BTreeMap<String, String>>>, allow_loopback_http: bool,
  ) -> Result<RegisteredWasmBridges, CoreError> {
    let allow: HashSet<String> = env_allow.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(ToOwned::to_owned).collect();
    let var_allow = allow.clone();
    let live_env: LiveEnvMap = Arc::new(RwLock::new(initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect()))));
    let (kv, ev, route_registry) = (wasm_bridges::KvStore::new(), Arc::clone(&live_env), wasm_bridges::ServerRouteRegistry::new());
    let variables = wasm_bridges::VariablesStore::new().with_provider(move |_, k| var_allow.contains(k).then(|| read(&ev).get(k).cloned()).flatten());
    let lt = logger.clone();
    Rt::pn(
      ctx,
      cordis_package_wasm::wire::services::SERVICE_LOGGER,
      wasm_bridges::logger_rpc_service_with_sink(move |e| {
        use cordis_package_wasm::wire::services::logger::LogLevel::*;
        let lvl = match e.level {
          Error => 0,
          Warn => 1,
          Info => 2,
          Debug => 3,
          Trace => 4,
        };
        Rt::emit_log(&lt, &e.target, lvl, e.message, e.fields);
      }),
    )?;
    let er = Arc::clone(&live_env);
    let env_svc = wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned());
    Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_ENV, env_svc)?;
    Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_KV, wasm_bridges::kv_rpc_service(kv))?;
    Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables))?;
    #[cfg(feature = "server")]
    Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
    #[cfg(feature = "timer")]
    Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
    #[cfg(feature = "http")]
    let http_bridge = {
      let bridge = LateBindingHttpBridge::new();
      if let Ok(fb) = Http::register(ctx, HttpConfig::default()) {
        let pol = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
        bridge.set_fallback(Arc::new(wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), pol)));
      }
      Rt::pn(ctx, cordis_package_wasm::wire::services::SERVICE_HTTP, bridge.as_rpc_service())?;
      bridge
    };
    #[cfg(not(feature = "http"))]
    let _ = allow_loopback_http;
    Ok(RegisteredWasmBridges {
      live_env,
      route_registry,
      #[cfg(feature = "http")]
      http_bridge,
    })
  }
  fn reg_sync<F>(map: &ComponentMap, name: &'static str, f: F)
  where
    F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
  {
    map.register(name, CoreComponent::with_config::<ConfigValue, _>(f).with_name(name));
  }
  fn collect_confined_env_watch_targets(cfg_dir: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>, logger: &Logger) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
    if env_options.no_env {
      return (Vec::new(), HashMap::new());
    }
    let candidates = if !env_options.env_files.is_empty() {
      env_options.env_files.clone()
    } else {
      let Ok(c) = resolve_cli_env_files(env_options, process_env) else { return (Vec::new(), HashMap::new()) };
      c
    };
    let Ok(cfg_canon) = std::fs::canonicalize(cfg_dir) else { return (Vec::new(), HashMap::new()) };
    let (mut watched, mut by_dir) = (Vec::new(), HashMap::<PathBuf, HashSet<String>>::new());
    for raw in candidates {
      if raw.as_bytes().contains(&0) {
        logger.warn(vec![format!("skipping .env watcher candidate containing NUL byte: {raw:?}").into()]);
        continue;
      }
      let trimmed = raw.trim();
      if trimmed.is_empty() {
        continue;
      }
      let p = Path::new(trimmed);
      if has_traversal_or_abs(p) {
        logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: path must be relative to config directory").into()]);
        continue;
      }
      let joined = cfg_dir.join(p);
      let parent = non_empty_parent(&joined).unwrap_or(cfg_dir);
      let parent_canon = match canonicalize_under_canon_root(&cfg_canon, parent, true) {
        Ok(c) => c,
        Err(ConfineError::Escapes) => {
          logger.warn(vec![format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", cfg_canon.display()).into()]);
          continue;
        }
        Err(_) => continue,
      };
      if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
        by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned());
        watched.push(parent_canon.join(name));
      }
    }
    (watched, by_dir)
  }
  async fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<(Arc<Watcher>, Box<dyn FnOnce() + Send>)>, Option<mpsc::Receiver<()>>) {
    if by_dir.is_empty() {
      return (Vec::new(), None);
    }
    let ((tx, rx), mut handles) = (mpsc::channel::<()>(1), Vec::new());
    for (dir, names) in by_dir {
      let Ok(url) = Url::from_directory_path(&dir) else { continue };
      let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| matches_env_watch_path(&names, rel, is_dir)));
      if let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter) }).await {
        let tx_c = tx.clone();
        let unsub = w.on_change(move |_| {
          let _ = tx_c.try_send(());
        });
        handles.push((w, unsub));
      }
    }
    if handles.is_empty() { (Vec::new(), None) } else { (handles, Some(rx)) }
  }
  fn spawn_env_watcher_task(rx: mpsc::Receiver<()>, w: Arc<EnvWatchCtx>) -> JoinHandle<()> {
    tokio::spawn(async move {
      let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
      run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_| {
        let w = Arc::clone(&w);
        async move {
          let (cfg_str, env_opts, penv) = (w.cfg_str.clone(), w.env_opts.clone(), Arc::clone(&w.penv));
          match tokio::task::spawn_blocking(move || load_cli_env_for_config(&cfg_str, &env_opts, Some(&penv))).await {
            Ok(Ok(res)) => {
              let next_map = Arc::new(res.loaded.env.as_map().clone());
              let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
              let prev_map = std::mem::replace(&mut *cordis_core::lock::write(&w.live_env), next_map);
              match w.include.refresh_with_env(Arc::new(ienv)).await {
                Ok(()) => w.env_reload.reload_all().await,
                Err(err) => {
                  *cordis_core::lock::write(&w.live_env) = prev_map;
                  w.logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
                }
              }
            }
            Ok(Err(err)) => w.logger.error(vec![format!("failed to reload .env files: {err}").into()]),
            Err(err) => w.logger.error(vec![format!("failed to reload .env files: task failed: {err}").into()]),
          }
          true
        }
      })
      .await;
    })
  }
  fn config_value_to_json(val: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> serde_json::Value {
    match val {
      ConfigValue::Null => serde_json::Value::Null,
      ConfigValue::Bool(b) => serde_json::Value::Bool(*b),
      ConfigValue::Int(i) => serde_json::Value::Number((*i).into()),
      ConfigValue::Float(f) => serde_json::Number::from_f64(*f).map_or(serde_json::Value::Null, serde_json::Value::Number),
      ConfigValue::String(s) => serde_json::Value::String(s.clone()),
      ConfigValue::Array(xs) => serde_json::Value::Array(xs.iter().map(|x| Rt::config_value_to_json(x, normalize_keys, skip_null_fields)).collect()),
      ConfigValue::Object(obj) => {
        let mut map = serde_json::Map::with_capacity(obj.len());
        for (k, v) in obj.iter() {
          let key = if normalize_keys { Rt::normalize_key(k).into_owned() } else { k.clone() };
          if skip_null_fields && matches!(v, ConfigValue::Null) {
            map.remove(&key);
          } else {
            map.insert(key, Rt::config_value_to_json(v, normalize_keys, skip_null_fields));
          }
        }
        serde_json::Value::Object(map)
      }
    }
  }
  fn deserialize_config_value<T: serde::de::DeserializeOwned>(v: &ConfigValue, normalize_keys: bool, skip_null_fields: bool) -> Result<T, serde_json::Error> {
    serde_json::from_value(Rt::config_value_to_json(v, normalize_keys, skip_null_fields))
  }
  fn extract_config<T: serde::de::DeserializeOwned>(v: &ConfigValue) -> Result<T, serde_json::Error> {
    Rt::deserialize_config_value(v, true, false)
  }
  fn normalize_key(k: &str) -> std::borrow::Cow<'_, str> {
    if !k.as_bytes().first().is_some_and(u8::is_ascii_lowercase) || !k.bytes().any(|b| b.is_ascii_uppercase()) {
      return std::borrow::Cow::Borrowed(k);
    }
    let mut out = String::with_capacity(k.len() + 4);
    for (i, ch) in k.chars().enumerate() {
      if ch.is_ascii_uppercase() {
        if i > 0 && !out.ends_with('_') {
          out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
      } else {
        out.push(ch);
      }
    }
    std::borrow::Cow::Owned(out)
  }
  fn obj_table(mut b: ObjectBuilder, fields: &[(&str, F)]) -> ObjectBuilder {
    for &(spec, ty) in fields {
      if spec.contains(':') {
        for entry in spec.split('\n').map(str::trim).filter(|s| !s.is_empty()) {
          let (k, desc) = entry.split_once(':').unwrap_or((entry, ""));
          let (k, req) = k.strip_suffix('!').map_or((k, false), |k| (k, true));
          b = b.field(k, ty.ty(), req);
          if !desc.is_empty() {
            b = b.with_description(desc);
          }
        }
      } else {
        for k in spec.split_whitespace() {
          b = b.field(k, ty.ty(), false);
        }
      }
    }
    b
  }
  fn add_opt(mut b: ObjectBuilder, keys: &str, ty: impl Fn() -> SchemaType) -> ObjectBuilder {
    for k in keys.split_whitespace() {
      b = b.field(k, SchemaType::Optional { inner: Box::new(ty()) }, false);
    }
    b
  }
  fn builtin_schemas() -> &'static [SchemaType; 5] {
    static SCHEMAS: LazyLock<[SchemaType; 5]> = LazyLock::new(|| {
      let arr_of = |t: SchemaType| SchemaType::Array { items: Box::new(t), max_items: None };
      let plugin_spec = Rt::obj_table(
        SchemaType::object().lenient(),
        &[
          ("id:Unique plugin instance identifier\nname!:Built-in @cordisjs/* service name or .wasm plugin path\nfs_root:Confined filesystem root for WASM plugin", F::Str),
          ("disabled:Disable this plugin entry", F::Bool),
          ("config:Plugin or service configuration object\nlimits:WASM resource limit overrides\nwasi:WASI capability policy", F::AnyObj),
          ("inject:Host services injected into the plugin", F::Inject),
          ("profile", F::Enum(&["minimal", "standard", "polyglot"])),
        ],
      )
      .build();
      let plugin_build = Rt::obj_table(
        SchemaType::object().lenient(),
        &[
          ("source!:Plugin source directory\nsign_key:ML-DSA-65 signing secret key path\noutput!:Output .wasm artifact path\nartifact:Intermediate built .wasm artifact path", F::Str),
          ("id", F::Str),
          ("toolchain", F::Enum(&["auto", "rust"])),
          ("world", F::Enum(&["plugin", "wasi-http"])),
          ("watch watch_ignore ignore_dirs watch_extensions build", F::StrOrArr),
        ],
      )
      .build();
      let cordis_yml = SchemaType::object()
        .lenient()
        .field("plugins", arr_of(plugin_spec.clone()), false)
        .with_description("Plugin and service declarations")
        .field("wasm_plugins", arr_of(plugin_spec), false)
        .with_description("WASM plugin declarations")
        .field("builds", arr_of(plugin_build.clone()), false)
        .with_description("WASM plugin build targets")
        .field("plugin_builds", arr_of(plugin_build), false)
        .with_description("WASM plugin build targets")
        .build();
      let server = Rt::obj_table(
        SchemaType::object().lenient().field_with_default("host", F::Str.ty(), ConfigValue::String("127.0.0.1".into())).with_description("Bind host address"),
        &[
          ("port:Bind TCP port\nmax_port:Upper port bound for fallback", F::Port),
          ("public_url:Externally visible base URL", F::Str),
          ("body_limit:Maximum request body size in bytes", F::U0),
          ("force_close_connections:Force-close connections on shutdown\nreturn_503_on_closing:Return HTTP 503 while shutting down", F::Bool),
          ("workers:HTTP worker thread count", F::U1),
          ("compression:Response compression settings\nsecurity_headers:HTTP security response header policy\nhealth:Liveness and readiness probe configuration\ntls:TLS certificate and key configuration", F::AnyObj),
          ("request_id_header", F::Str),
          ("error_format", F::Enum(&["json", "text", "html"])),
          ("close_timeout_ms max_payload heartbeat_interval_ms heartbeat_timeout_ms keep_alive_ms client_request_timeout_ms request_timeout_ms max_connections max_header_bytes", F::U0),
        ],
      )
      .build();
      let http = Rt::obj_table(
        SchemaType::object().lenient(),
        &[
          ("base_url:Default base URL for outbound requests", F::Str),
          ("headers:Default request headers", F::StrMap),
          ("timeout:Total request timeout in milliseconds\nconnect_timeout:TCP connect timeout in milliseconds", F::U0),
          ("retry:Retry policy configuration\ntls:Outbound TLS configuration", F::AnyObj),
          ("block_private_ips:SSRF protection blocking private IP ranges\nallow_loopback:Permit requests to loopback addresses", F::Bool),
          ("redirect", F::Enum(&["follow", "error", "manual"])),
          ("auto_decompress keep_alive", F::Bool),
          ("max_decompression_ratio", F::U1),
          ("proxy_agent", F::Str),
          ("no_proxy", F::StrArr),
          ("headers_timeout body_timeout max_redirects max_body_bytes max_sse_event_bytes", F::U0),
        ],
      )
      .build();
      let env = Rt::obj_table(
        SchemaType::object().lenient(),
        &[
          ("mode:Environment mode name (e.g. development, production)\nenv_dir:Directory containing .env files", F::Str),
          ("env_file_path:Explicit .env file paths\nenv_prefix:Allowed environment variable prefixes", F::StrArr),
        ],
      )
      .build();
      let template = Rt::obj_table(
        SchemaType::object(),
        &[
          ("max_fuel:Maximum VM execution fuel per render\nmax_depth:Maximum template nesting/call depth\nmax_loop_iterations:Maximum loop iterations per render\nmax_allocations:Maximum heap allocations per render\nmax_artifacts:Maximum compiled templates retained in cache\nmax_source_bytes:Maximum template source file size in bytes\nmax_scoped_per_shard:Maximum scoped compiled templates per cache shard\nmax_concurrent_renders:Maximum concurrent template renders", F::U1),
          ("render_permit_timeout_ms:Maximum wait time in milliseconds for a render permit (0 fails fast)", F::U0),
        ],
      )
      .build();
      [cordis_yml, server, http, env, template]
    });
    &SCHEMAS
  }
  fn herr(c: &'static str, m: impl std::fmt::Display) -> (&'static str, String) {
    (c, m.to_string())
  }
  fn decl_name(decl: &ConfigValue) -> String {
    decl.get("name").and_then(ConfigValue::as_str).unwrap_or("").to_owned()
  }
  fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
  }
  fn merr(s: &str, m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid wasm manifest for `{s}`: {m}"))
  }
  fn parse_field_schema(v: &ConfigValue) -> Result<WasmConfigFieldSchema, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct FieldObj {
      r#type: String,
      #[serde(default)]
      required: bool,
      #[serde(default)]
      secret: bool,
      #[serde(default)]
      default: Option<serde_json::Value>,
    }
    let parse_ty = |s: &str| WasmConfigFieldType::parse(s).ok_or_else(|| format!("unknown config_schema field type `{}`", s.trim().to_ascii_lowercase()));
    match v {
      ConfigValue::String(s) => Ok(WasmConfigFieldSchema::optional(parse_ty(s)?)),
      ConfigValue::Object(o) => {
        let f: FieldObj = Rt::deserialize_config_value(v, false, false).map_err(|e| format!("config_schema field: {e}"))?;
        let ty = parse_ty(&f.r#type)?;
        let mut schema = if f.required { WasmConfigFieldSchema::required(ty) } else { WasmConfigFieldSchema::optional(ty) };
        schema.secret = f.secret;
        schema.default = o.get("default").cloned();
        let _ = f.default;
        Ok(schema)
      }
      _ => Err("expected type string or field schema object".into()),
    }
  }
  fn parse_config_schema(v: &ConfigValue) -> Result<WasmConfigSchema, String> {
    let obj = v.as_object_ref().ok_or_else(|| "config_schema must be an object".to_owned())?;
    let mut schema = WasmConfigSchema::new();
    if let Some(fields) = obj.get("fields").and_then(ConfigValue::as_object_ref) {
      if let Some(strict) = obj.get("strict") {
        schema.strict = strict.as_bool().ok_or_else(|| "config_schema `strict` must be a boolean".to_owned())?;
      }
      for (k, fv) in fields {
        schema.fields.insert(k.clone(), Rt::parse_field_schema(fv)?);
      }
    } else {
      for (k, entry) in obj {
        match entry {
          ConfigValue::Bool(b) if k == "strict" => schema.strict = *b,
          ConfigValue::Bool(_) => return Err(format!("config_schema field `{k}`: expected type string or field schema object")),
          other => _ = schema.fields.insert(k.clone(), Rt::parse_field_schema(other).map_err(|e| format!("config_schema field `{k}`: {e}"))?),
        }
      }
    }
    Ok(schema)
  }
  fn resolve_decl_wasm_manifest_with_sidecar(decl: &ConfigValue, sidecar: Option<(PathBuf, WasmPluginManifest)>) -> Result<WasmPluginManifest, CoreError> {
    let spec = Rt::decl_name(decl);
    let logical = decl.spec_id().map(str::trim).filter(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| {
      if is_wasm_path(&spec) {
        Path::new(strip_query_and_fragment(&spec)).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(String::from).unwrap_or_else(|| spec.clone())
      } else {
        spec.clone()
      }
    });
    let (mut m, signed, sc_path) = match sidecar {
      Some((p, m)) => {
        let s = m.signature.is_some();
        (m, s, Some(p))
      }
      None => (WasmPluginManifest::new(logical.clone()), false, None),
    };
    let overlay: DeclManifestOverlay =
      if matches!(decl, ConfigValue::Object(_)) { Rt::deserialize_config_value(decl, false, false).map_err(|e| Rt::merr(&spec, e.to_string()))? } else { DeclManifestOverlay::default() };
    let profile = overlay.profile.map(|s| WasmResourceProfile::parse(&s).ok_or_else(|| Rt::merr(&spec, format!("unknown profile `{s}`")))).transpose()?;
    let limits: Option<WasmManifestLimits> =
      decl.get("limits").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| Rt::deserialize_config_value(v, true, true).map_err(|e| Rt::merr(&spec, e.to_string()))).transpose()?;
    let wasi: Option<WasmWasiPolicy> =
      decl.get("wasi").filter(|v| !matches!(v, ConfigValue::Null)).map(|v| Rt::deserialize_config_value(v, false, true).map_err(|e| Rt::merr(&spec, e.to_string()))).transpose()?;
    let config_schema =
      decl.get("config_schema").or_else(|| decl.get("configSchema")).filter(|v| !matches!(v, ConfigValue::Null)).map(|v| Rt::parse_config_schema(v).map_err(|e| Rt::merr(&spec, e))).transpose()?;
    let deny = |k: &str| {
      let p = sc_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
      Rt::merr(&spec, format!("inline `{k}` cannot alter signed sidecar {p}"))
    };
    let set = |k, v: Option<HashSet<String>>, dst: &mut HashSet<String>| -> Result<(), CoreError> {
      if let Some(v) = v {
        ensure(!(signed && v != *dst), || deny(k))?;
        if !signed {
          *dst = v;
        }
      }
      Ok(())
    };
    set("inject", overlay.inject.map(InjectSpec::into_set), &mut m.inject)?;
    if !signed && decl.get("intercept").and_then(ConfigValue::as_object).is_some_and(|o| o.iter().any(|(k, _)| k == "std:template" || k == "template")) {
      m.inject.insert("std:template".to_owned());
    }
    set("events", overlay.events.map(StringOrVec::into_set), &mut m.allowed_events)?;
    set("allowed_outbound_hosts", overlay.allowed_outbound_hosts.map(StringOrVec::into_set), &mut m.allowed_outbound_hosts)?;
    set("allowed_env", overlay.allowed_env.map(StringOrVec::into_set), &mut m.allowed_env)?;
    set("allowed_kv_stores", overlay.allowed_kv_stores.map(StringOrVec::into_set), &mut m.allowed_kv_stores)?;
    set("allowed_variables", overlay.allowed_variables.map(StringOrVec::into_set), &mut m.allowed_variables)?;
    set("allowed_provides", overlay.allowed_provides.map(StringOrVec::into_set), &mut m.allowed_provides)?;
    macro_rules! opt {
      ($k:expr, $val:expr => $dst:expr; $fill:expr) => {
        if let Some(v) = $val {
          ensure(!(signed && $dst.as_ref() != Some(&v) && !($fill && $dst.is_none())), || deny($k))?;
          $dst = Some(v);
        }
      };
    }
    opt!("fs_root", overlay.fs_root => m.fs_root; false);
    opt!("profile", profile => m.profile; false);
    opt!("limits", limits => m.limits; false);
    if let Some(v) = overlay.max_provided_services {
      let existing = m.limits.as_ref().and_then(|l| l.max_provided_services);
      ensure(!(signed && existing != Some(v)), || deny("max_provided_services"))?;
      m.limits.get_or_insert_with(Default::default).max_provided_services = Some(v);
    }
    opt!("wasi", wasi => m.wasi; false);
    opt!("config_schema", config_schema => m.config_schema; false);
    opt!("signature", overlay.signature => m.signature; false);
    if let Some(raw) = overlay.blake3 {
      parse_blake3_hex(&raw).map_err(|e| Rt::merr(&spec, e))?;
      opt!("blake3", Some(raw.trim().to_ascii_lowercase()) => m.expected_blake3; true);
    }
    if m.name.trim().is_empty() {
      m.name = logical;
    }
    m.validate().map_err(|e| Rt::merr(&spec, e))?;
    Ok(m)
  }
  fn convert_config_value(val: &ConfigValue, depth: usize) -> Result<WireConfigValue, CoreError> {
    ensure(!(depth > cordis_package_wasm::wire::config::MAX_CONFIG_DECODE_DEPTH), || CoreError::custom("WASM config exceeds depth limit"))?;
    match val {
      ConfigValue::Null => Ok(WireConfigValue::Null),
      ConfigValue::Bool(b) => Ok(WireConfigValue::Bool(*b)),
      ConfigValue::Int(i) => Ok(WireConfigValue::Int(*i)),
      ConfigValue::Float(f) => Ok(WireConfigValue::Float(*f)),
      ConfigValue::String(s) => Ok(WireConfigValue::String(s.clone())),
      ConfigValue::Array(items) => Ok(WireConfigValue::Array(items.iter().map(|it| Rt::convert_config_value(it, depth + 1)).collect::<Result<_, _>>()?)),
      ConfigValue::Object(entries) => Ok(WireConfigValue::Object(entries.iter().map(|(k, v)| Ok((k.clone(), Rt::convert_config_value(v, depth + 1)?))).collect::<Result<_, CoreError>>()?)),
    }
  }
  fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
    canonicalize_confined(base, path, false).map_err(|e| match e {
      ConfineError::BaseIo(io) => format!("canonicalize {}: {io}", base.display()),
      ConfineError::TargetIo(io) => format!("canonicalize `{label}`: {io}"),
      ConfineError::Escapes => format!("`{label}` escapes {}", base.display()),
    })
  }
  fn resolve_confined_wasm_path(spec: &str, base_dir: Option<&Path>) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(spec).trim();
    let Some(base) = base_dir else {
      return if clean.starts_with("file://") {
        Url::parse(clean).map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?.to_file_path().map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
      } else {
        Ok(PathBuf::from(clean))
      };
    };
    let is_file = clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:");
    let p = Path::new(clean);
    ensure(!(clean.is_empty() || clean.contains('\0') || is_file || p.is_absolute()), || format!("wasm `{spec}` must be relative to {}", base.display()))?;
    ensure(!(has_traversal_or_abs(p)), || format!("wasm `{spec}` escapes {}", base.display()))?;
    ensure(p.components().any(|c| matches!(c, Component::Normal(_))), || format!("wasm `{spec}` has no file component"))?;
    Rt::ensure_confined(&base.join(clean), base, spec)
  }
  fn resolve_wasm_manifest_with_sidecar_override(
    path: &Path, name: &str, decl: &ConfigValue, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded: Option<&WasmPluginManifest>, verified_sidecar: Option<&WasmPluginManifest>,
  ) -> Result<WasmPluginManifest, (&'static str, String)> {
    let disk_sidecar =
      if let Some(vs) = verified_sidecar { Some((path.to_path_buf(), vs.clone())) } else { load_confined_sidecar_manifest(path, base_dir).map_err(|e| Rt::herr("INVALID_WASM_MANIFEST", e))? };
    let effective_sidecar = match (disk_sidecar, preloaded) {
      (Some((sp, sc)), Some(pm)) => {
        if sc.signature.is_some() {
          ensure(!(*pm != sc), || Rt::herr("INVALID_WASM_MANIFEST", format!("manifest for `{name}` cannot alter signed sidecar {}", sp.display())))?;
          Some((sp, sc))
        } else {
          Some((PathBuf::from("<cli-manifest>"), pm.clone()))
        }
      }
      (Some(sc), None) => Some(sc),
      (None, Some(pm)) => Some((PathBuf::from("<cli-manifest>"), pm.clone())),
      (None, None) => None,
    };
    let manifest = Rt::resolve_decl_wasm_manifest_with_sidecar(decl, effective_sidecar).map_err(|e| Rt::herr("INVALID_WASM_MANIFEST", e))?;
    if let Some(ref s) = manifest.config_schema {
      validate_decl_wasm_config(name, decl.get("config"), s).map_err(|e| Rt::herr("INVALID_WASM_CONFIG", e))?;
    }
    if let Some(l) = loader {
      let pe = |e| Rt::herr("WASM_POLICY_DENIED", e);
      l.resolve_manifest_limits(&manifest).map_err(pe)?;
      l.resolve_manifest_wasi_policy(&manifest).map_err(pe)?;
      l.resolve_manifest_fs_root(&manifest).map_err(pe)?;
    }
    Ok(manifest)
  }
  fn prepare_wasm_decl(
    decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
  ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
    let empty = HashMap::new();
    Rt::prepare_wasm_decl_with_verified(decl, name, base_dir, loader, preloaded_manifests, &empty)
  }
  fn prepare_wasm_decl_with_verified(
    decl: &ConfigValue, name: &str, base_dir: Option<&Path>, loader: Option<&WasmPluginLoader>, preloaded_manifests: &HashMap<String, WasmPluginManifest>,
    verified_manifests: &HashMap<PathBuf, WasmPluginManifest>,
  ) -> Result<(PathBuf, WasmPluginManifest), (&'static str, String)> {
    let path = Rt::resolve_confined_wasm_path(name, base_dir).map_err(|e| Rt::herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
    let preloaded = decl.spec_id().and_then(|id| preloaded_manifests.get(id));
    let verified = verified_manifests.get(&path);
    let manifest = Rt::resolve_wasm_manifest_with_sidecar_override(&path, name, decl, base_dir, loader, preloaded, verified)?;
    Ok((path, manifest))
  }
  fn fserr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("invalid intercept.fs: {m}"))
  }
  fn norm_fs_dir(raw: &str) -> Result<Url, CoreError> {
    let t = raw.trim();
    ensure(!(t.is_empty()), || Rt::fserr("empty path"))?;
    let mut url = resolve_path(PathInput::from(t), None).map_err(|e| Rt::fserr(format!("invalid path `{t}`: {e}")))?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
      let p = format!("{}/", url.path());
      url.set_path(&p);
    }
    Ok(url)
  }
  fn deny_with_base(base: Option<Url>) -> FsIntercept {
    let mut d = FsIntercept::deny_all();
    if let Some(u) = base {
      d = d.with_base_url(u);
    }
    d
  }
  fn walk_config_objects<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
    fn inner<'a, E>(v: &'a ConfigValue, extra_keys: &[&str], anc_disabled: bool, visit: &mut impl FnMut(&'a ConfigValue, &'a cordis_spec::ConfigObject, bool) -> Result<(), E>) -> Result<(), E> {
      match v {
        ConfigValue::Array(xs) => xs.iter().try_for_each(|i| inner(i, extra_keys, anc_disabled, visit)),
        ConfigValue::Object(es) => {
          let disabled = anc_disabled || matches!(es.get("disabled"), Some(ConfigValue::Bool(true)));
          if es.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group")
            && let Some(sub) = es.get("config")
          {
            inner(sub, extra_keys, disabled, visit)?;
          }
          for &k in extra_keys {
            if let Some(sub) = es.get(k) {
              inner(sub, extra_keys, disabled, visit)?;
            }
          }
          visit(v, es, disabled)
        }
        _ => Ok(()),
      }
    }
    inner(v, extra_keys, false, visit)
  }
  fn profile_rank(p: cordis_package_wasm::WasmResourceProfile) -> u8 {
    match p {
      cordis_package_wasm::WasmResourceProfile::Minimal => 0,
      cordis_package_wasm::WasmResourceProfile::Standard => 1,
      cordis_package_wasm::WasmResourceProfile::Polyglot => 2,
    }
  }
  fn load_verified_sidecar(
    cfg_dir: &Path, canon_cfg_dir: Option<&Path>, raw: &str, trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize,
  ) -> Option<(PathBuf, WasmPluginManifest, Arc<Vec<u8>>)> {
    let store = trust_store?;
    let canon_dir = canon_cfg_dir?;
    let wp = cordis_fs::resolve_relative_path(cfg_dir, raw);
    let (_, sidecar) = load_confined_sidecar_manifest(&wp, Some(cfg_dir)).ok().flatten()?;
    let sig = sidecar.signature.as_ref()?;
    let raw_rel = if !wp.is_absolute() {
      wp.as_path()
    } else if let Ok(r) = wp.strip_prefix(canon_dir) {
      r
    } else if let Ok(r) = wp.strip_prefix(cfg_dir) {
      r
    } else {
      return None;
    };
    let rel_wasm = cordis_fs::normalize_confined_rel_path(raw_rel)?;
    if rel_wasm.as_os_str().is_empty() {
      return None;
    }
    let anchor = cordis_fs::open_dir_nofollow(canon_dir).ok()?;
    let wasm_bytes = cordis_package_wasm::read_regular_file_relative_bounded_io(&anchor, &rel_wasm, &wp, max_wasm_bytes).ok()?;
    cordis_package_wasm::verify_wasm_envelope(store, &wasm_bytes, sig, None, Some(&sidecar)).ok()?;
    let canon_wasm = std::fs::canonicalize(canon_dir.join(&rel_wasm)).unwrap_or_else(|_| canon_dir.join(&rel_wasm));
    Some((canon_wasm, sidecar, Arc::new(wasm_bytes)))
  }
  fn collect_verified_sidecars(
    wasm_plugins: &[String], cfg_dir: &Path, effective_tree: &[ConfigValue], trust_store: Option<&cordis_package_wasm::TrustStore>, max_wasm_bytes: usize,
  ) -> Vec<VerifiedWasmSidecar> {
    if trust_store.is_none() {
      return Vec::new();
    }
    let Ok(canon_cfg_dir) = std::fs::canonicalize(cfg_dir) else {
      return Vec::new();
    };
    let mut verified = Vec::new();
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      if let Some((path, manifest, bytes)) = Rt::load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), raw, trust_store, max_wasm_bytes) {
        let decl_key = Path::new(raw).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned).or_else(|| Some(format!("cli-wasm-{idx}")));
        verified.push(VerifiedWasmSidecar { decl_key, path, manifest, bytes });
      }
    }
    for item in effective_tree {
      let _ = Rt::walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |decl, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(name) = es.get("name").and_then(ConfigValue::as_str)
          && cordis_package_wasm::is_wasm_path(name)
          && let Some((path, manifest, bytes)) = Rt::load_verified_sidecar(cfg_dir, Some(&canon_cfg_dir), name, trust_store, max_wasm_bytes)
        {
          let decl_key = decl
            .spec_id()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| Path::new(name).file_stem().and_then(|s| s.to_str()).filter(|s| !s.trim().is_empty()).map(str::to_owned));
          verified.push(VerifiedWasmSidecar { decl_key, path, manifest, bytes });
        }
        Ok(())
      });
    }
    verified
  }
  fn resolve_worker_wasm_profile(
    explicit: Option<cordis_package_wasm::WasmResourceProfile>, effective_tree: &[ConfigValue], wasm_manifests: &HashMap<String, WasmPluginManifest>,
    verified_sidecars: &[(Option<String>, WasmPluginManifest)],
  ) -> cordis_package_wasm::WasmResourceProfile {
    if let Some(p) = explicit {
      return p;
    }
    let mut highest = cordis_package_wasm::WasmResourceProfile::Minimal;
    for m in wasm_manifests.values().chain(verified_sidecars.iter().map(|(_, m)| m)) {
      if let Some(p) = m.profile
        && Rt::profile_rank(p) > Rt::profile_rank(highest)
      {
        highest = p;
      }
    }
    for item in effective_tree {
      let _ = Rt::walk_config_objects(item, &["plugins", "wasm_plugins", "wasmPlugins"], &mut |_, es, disabled| -> Result<(), ()> {
        if !disabled
          && let Some(raw) = es.get("profile").and_then(ConfigValue::as_str)
          && let Some(p) = cordis_package_wasm::WasmResourceProfile::parse(raw)
          && Rt::profile_rank(p) > Rt::profile_rank(highest)
        {
          highest = p;
        }
        Ok(())
      });
    }
    highest
  }
  fn build_cli_wasm_inserts(
    wasm_plugins: &[String], wasm_manifests: &[String], wasm_inject: &[String], base_dir: &Path, cfg_dir: &Path,
  ) -> Result<(Vec<ConfigValue>, HashMap<String, WasmPluginManifest>), String> {
    let (mut manifests, mut manifests_by_name) = (Vec::with_capacity(wasm_manifests.len()), HashMap::with_capacity(wasm_manifests.len()));
    for raw in wasm_manifests {
      let manifest = load_wasm_manifest_file(&cordis_fs::resolve_relative_path(base_dir, raw))?;
      ensure(manifest.name.is_empty() || manifests_by_name.insert(manifest.name.clone(), manifests.len()).is_none(), || format!("duplicate --wasm-manifest name {:?}", manifest.name))?;
      manifests.push(manifest);
    }
    let trimmed_inject: Vec<&str> = wasm_inject.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if wasm_plugins.is_empty() {
      let mut typed = HashMap::with_capacity(manifests.len());
      for (idx, mut m) in manifests.into_iter().enumerate() {
        let name = m.name.trim();
        ensure(!name.is_empty(), || {
          format!("unnamed --wasm-manifest {:?} cannot match any cordis.yml plugin without a non-empty `name`", wasm_manifests.get(idx).map_or("<unnamed>", String::as_str))
        })?;
        if m.signature.is_none() {
          m.inject.extend(trimmed_inject.iter().map(|&s| s.to_owned()));
        }
        typed.insert(name.to_owned(), m);
      }
      return Ok((Vec::new(), typed));
    }
    let (mut used, mut matched_indices) = (vec![false; manifests.len()], vec![None; wasm_plugins.len()]);
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      if let Some(&m_idx) = Path::new(raw).file_stem().and_then(|s| s.to_str()).and_then(|st| manifests_by_name.get(st))
        && !used[m_idx]
      {
        (used[m_idx], matched_indices[idx]) = (true, Some(m_idx));
      }
    }
    if manifests.len() == wasm_plugins.len() {
      let mut rem = used.iter().enumerate().filter_map(|(i, &u)| (!u).then_some(i)).collect::<Vec<_>>().into_iter();
      for slot in matched_indices.iter_mut().filter(|s| s.is_none()) {
        if let Some(m_idx) = rem.next() {
          (used[m_idx], *slot) = (true, Some(m_idx));
        }
      }
    }
    if let Some(u) = used.iter().position(|&u| !u) {
      let label = if manifests[u].name.is_empty() { wasm_manifests.get(u).map_or("<unnamed>", String::as_str) } else { manifests[u].name.as_str() };
      return Err(format!("unmatched --wasm-manifest {label:?} does not match any --wasm plugin"));
    }
    let (canon_cfg_dir, mut inserts, mut typed) = (std::fs::canonicalize(cfg_dir).ok(), Vec::with_capacity(wasm_plugins.len()), HashMap::new());
    for (idx, raw) in wasm_plugins.iter().enumerate() {
      let p = Path::new(raw);
      let specifier = (p.is_absolute())
        .then(|| {
          canon_cfg_dir.as_deref().and_then(|cb| cordis_fs::canonicalize_under_canon_root(cb, p, true).ok().and_then(|cp| cp.strip_prefix(cb).ok().map(|r| r.to_string_lossy().replace('\\', "/"))))
        })
        .flatten()
        .unwrap_or_else(|| raw.clone());
      let matched = matched_indices[idx].map(|m_idx| &manifests[m_idx]);
      let plugin_id = matched.filter(|m| !m.name.is_empty()).map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
      let mut fields = vec![("id".into(), ConfigValue::String(plugin_id.clone())), ("name".into(), ConfigValue::String(specifier))];
      let push_inject = |fields: &mut Vec<(String, ConfigValue)>, mut base: Vec<String>| {
        let mut seen: HashSet<String> = base.iter().cloned().collect();
        base.extend(trimmed_inject.iter().filter(|&&svc| seen.insert(svc.to_owned())).map(|&svc| svc.to_owned()));
        if !base.is_empty() {
          fields.push(("inject".into(), ConfigValue::Array(base.into_iter().map(ConfigValue::String).collect())));
        }
      };
      if let Some(m) = matched {
        let mut manifest = m.clone();
        if !trimmed_inject.is_empty() {
          if manifest.signature.is_some() {
            let mut base: Vec<String> = manifest.inject.iter().cloned().collect();
            base.sort();
            push_inject(&mut fields, base);
          } else {
            manifest.inject.extend(trimmed_inject.iter().map(|&s| s.to_owned()));
          }
        }
        typed.insert(plugin_id, manifest);
      } else {
        push_inject(&mut fields, Vec::new());
      }
      inserts.push(ConfigValue::object(fields));
    }
    Ok((inserts, typed))
  }
  fn spawn_wasm_inner_fiber(inner_ctx: &cordis_core::Context, decl: &ConfigValue, name: &str, decl_inject: Inject, wasm: &WasmSpawnerState) -> Result<cordis_core::Fiber, CoreError> {
    use cordis_core::{EffectOutput, FiberOptions};
    use cordis_package_wasm::{CompileOptions, ComponentOptions, WasmPluginAbiVersion, WasmPluginConfig, WasmSource};
    let loader = wasm.loader()?;
    let (path, manifest) = match lock(&wasm.prevalidated).remove(&(decl.spec_id().map(str::to_owned), name.to_owned())) {
      Some(pre) => pre,
      None => Rt::prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader), &wasm.preloaded_manifests).map_err(|(c, m)| Rt::cerr(format!("{c}: {m}")))?,
    };
    let pre_verified_bytes = (!manifest.name.trim().is_empty()).then(|| lock(&wasm.verified_boot).get(&path).map(|(_, b)| Arc::clone(b))).flatten();
    let manifest = Arc::new(manifest);
    let preloaded_manifest = decl.spec_id().and_then(|id| wasm.preloaded_manifests.get(id)).cloned();
    let inject = merge_component_inject(&loader.resolve_manifest_inject(&manifest), decl_inject.clone());
    let shared = Arc::new((path, manifest, loader, wasm.plugins.clone(), inject.clone(), preloaded_manifest, decl_inject, wasm.base_dir.clone(), pre_verified_bytes));
    let wrapper = CoreComponent::from_executor(Arc::new(move |ctx, raw_cfg| {
      let shared = Arc::clone(&shared);
      Box::pin(async move {
        let (path, manifest, loader, table, child_inject, preloaded_manifest, decl_inject, base_dir, pre_verified_bytes) = &*shared;
        let cur = raw_cfg.downcast::<ConfigValue>().map_err(|_| Rt::cerr("wasm config mismatch"))?;
        if matches!(cur.get("disabled"), Some(ConfigValue::Bool(true))) {
          return Ok(EffectOutput::None);
        }
        let source = match pre_verified_bytes {
          Some(bytes) => WasmSource::Bytes { name: manifest.name.clone(), bytes: (**bytes).clone() },
          None => WasmSource::File(path.clone()),
        };
        let compiled = loader
          .compile(source, CompileOptions { manifest: Some((**manifest).clone()), ..Default::default() })
          .await
          .map_err(|e| Rt::cerr(format!("WASM_COMPILE_FAILED: {e}")))?
          .ok_or_else(|| Rt::cerr("WASM_COMPILE_FAILED: unexpected cache skip"))?;
        let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
        let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
          (WasmPluginAbiVersion::V1_0_0, Some(v)) => WasmPluginConfig::from_value(&config_value_to_wire(v)?).map_err(|e| Rt::cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
          _ => WasmPluginConfig::empty(),
        };
        let observer = WasmPluginObserver::new();
        let component = loader
          .into_component(compiled, ComponentOptions { manifest: Some((**manifest).clone()), observer: Some(observer.clone()), ..Default::default() })
          .map_err(|e| Rt::cerr(format!("WASM_POLICY_DENIED: {e}")))?
          .with_inject(child_inject.clone());
        let child = ctx.use_component_with(component.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
        child.await_active().await?;
        let fid = ctx.fiber().id();
        let reload_context = Some(WasmDeclReloadContext { decl: (*cur).clone(), preloaded_manifest: preloaded_manifest.clone(), decl_inject: decl_inject.clone(), base_dir: base_dir.clone() });
        table.record_for_fiber(fid, ActiveWasmPlugin { path: path.clone(), component, manifest: Arc::clone(manifest), observer, digest, signer_key_id, reload_context });
        let tbl = table.clone();
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            let _ = child.dispose().await;
            let _ = tbl.remove_by_fiber(fid);
            Ok(())
          })
        }))
      })
    }))
    .with_name(format!("wasm:{name}"))
    .with_inject(inject);
    inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
  }
  fn de_str_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
      One(String),
      Many(Vec<String>),
      Null,
    }
    Ok(match OneOrMany::deserialize(d)? {
      OneOrMany::One(s) => vec![s],
      OneOrMany::Many(v) => v,
      OneOrMany::Null => Vec::new(),
    })
  }
  fn decode_secret_key(b: &Zeroizing<Vec<u8>>, p: &Path) -> Result<MlDsa65SecretKey, String> {
    if b.len() == ML_DSA_65_SECRET_KEY_LEN {
      return MlDsa65SecretKey::try_from_slice(b).map_err(|e| format!("invalid raw secret key: {e}"));
    }
    let env: SecretKeyFileEnvelope = decode_postcard(b).map_err(|e| format!("invalid secret key envelope: {e}"))?;
    ensure(!(env.version != SECRET_KEY_FILE_VERSION), || format!("unsupported secret key version {} in {}", env.version, p.display()))?;
    MlDsa65SecretKey::try_from_slice(&env.secret_key_bytes).map_err(|e| format!("invalid secret key: {e}"))
  }
  fn random_temp_sibling(p: &Path) -> std::result::Result<PathBuf, String> {
    let mut r = [0u8; 16];
    getrandom::fill(&mut r).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let hex = cordis_integrity::codec::encode_hex_lower(&r);
    let name = format!(".{}.tmp.{hex}", p.file_name().and_then(|n| n.to_str()).unwrap_or("key"));
    Ok(non_empty_parent(p).map_or_else(|| PathBuf::from(&name), |d| d.join(&name)))
  }
  fn create_and_write_file(p: &Path, b: &[u8], mode: u32, lbl: &str) -> std::result::Result<(), String> {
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
  fn write_file_atomic_with_mode(p: &Path, b: &[u8], mode: u32, lbl: &str, force: bool) -> std::result::Result<(), String> {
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
    let tmp = Rt::random_temp_sibling(p)?;
    Rt::create_and_write_file(&tmp, b, mode, "temp key")?;
    std::fs::rename(&tmp, p).map_err(|e| {
      let _ = std::fs::remove_file(&tmp);
      format!("replace {lbl}: {e}")
    })
  }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
struct Bld;
#[cfg(all(not(target_arch = "wasm32"), feature = "builder"))]
impl Bld {
  #[cfg(feature = "hmr")]
  fn log_hmr_reload_events(events: &[ReloadEvent], output: CliOutputOptions) {
    let (c_out, c_err) = (output.color.should_color_stdout(), output.color.should_color_stderr());
    for (is_err, line) in events.iter().filter_map(format_hmr_reload_event) {
      if is_err {
        if c_err { eprintln!("\x1b[1;31m{line}\x1b[0m") } else { eprintln!("{line}") }
      } else if !output.quiet {
        if c_out { println!("\x1b[32m{line}\x1b[0m") } else { println!("{line}") }
      }
    }
  }
  #[cfg(feature = "hmr")]
  async fn sync_hmr_wasm_plugins_async(hmr: &WasmHmr, plugins: &WasmPluginTable) {
    let (hmr, plugins) = (hmr.clone(), plugins.clone());
    let _ = tokio::task::spawn_blocking(move || sync_hmr_wasm_plugins(&hmr, &plugins)).await;
  }
  fn check_plugin_build_toolchains(cfg_val: &ConfigValue, base: &Path, penv: &BTreeMap<String, String>, target: Option<&str>, checks: &mut Vec<DoctorCheck>) {
    use CheckStatus::*;
    let builds = match extract_plugin_builds(cfg_val) {
      Ok(b) => b,
      Err(e) => return checks.push(Rt::dcheck("builds", Fail, e.to_string())),
    };
    let target_triple = target.map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_WASM_BUILD_TARGET);
    for (i, build) in builds.iter().enumerate() {
      let name = format!("toolchain:{}", build.id.as_deref().unwrap_or(&format!("plugin-{i}")));
      let src = resolve_rel(base, &build.source);
      if let Some(prog) = build.build.first() {
        let ok = Bld::find_executable(prog, &src, penv).is_some();
        checks.push(Rt::dcheck(&name, if ok { Pass } else { Fail }, if ok { format!("custom build command ready ({prog})") } else { format!("missing custom build binary `{prog}` in PATH") }));
        continue;
      }
      let tc = match resolve_plugin_toolchain(build.toolchain, &src) {
        Ok(tc) => tc,
        Err(e) => {
          checks.push(Rt::dcheck(&name, Fail, e.to_string()));
          continue;
        }
      };
      let req = preset_required_binaries(tc);
      let missing: Vec<&str> = req.iter().filter(|p| Bld::find_executable(p, &src, penv).is_none()).map(String::as_str).collect();
      if !missing.is_empty() {
        checks.push(Rt::dcheck(&name, Fail, format!("toolchain={tc} missing required tool(s): {}", missing.join(", "))));
      } else if tc == PluginToolchain::Rust {
        match Bld::check_rust_wasm_target(&src, penv, target_triple) {
          Ok(_) => checks.push(Rt::dcheck(&name, Pass, format!("toolchain={tc} ready ({}, target={target_triple})", req.join(", ")))),
          Err(msg) => checks.push(Rt::dcheck(&name, Fail, format!("toolchain={tc} {msg}"))),
        }
      } else {
        checks.push(Rt::dcheck(&name, Pass, format!("toolchain={tc} ready ({})", req.join(", "))));
      }
    }
  }
  fn check_rust_wasm_target(src: &Path, penv: &BTreeMap<String, String>, target: &str) -> Result<String, String> {
    let rustc_bin = Bld::find_executable("rustc", src, penv).ok_or_else(|| format!("missing required tool `rustc` in PATH to verify target `{target}`"))?;
    let out = std::process::Command::new(&rustc_bin)
      .args(["--print", "sysroot"])
      .env_clear()
      .envs(penv)
      .output()
      .map_err(|e| format!("failed to execute `{}` --print sysroot: {e} (ensure `{target}` is installed via `rustup target add {target}`)", rustc_bin.display()))?;
    if !out.status.success() {
      let detail = String::from_utf8_lossy(&out.stderr);
      let d = detail.trim();
      return Err(format!(
        "`rustc --print sysroot` exited with {}{}; ensure target `{target}` is installed (`rustup target add {target}`)",
        out.status,
        if d.is_empty() { String::new() } else { format!(": {d}") }
      ));
    }
    let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    ensure(!(sysroot.is_empty()), || format!("`rustc --print sysroot` returned empty output; ensure target `{target}` is installed (`rustup target add {target}`)"))?;
    if Path::new(&sysroot).join("lib").join("rustlib").join(target).is_dir() {
      Ok(sysroot)
    } else {
      Err(format!("missing Rust target `{target}` in sysroot `{sysroot}`; run `rustup target add {target}`"))
    }
  }
  fn find_executable(prog: &str, source_dir: &Path, penv: &BTreeMap<String, String>) -> Option<PathBuf> {
    let with_exe = |p: PathBuf| -> Option<PathBuf> {
      if p.is_file() {
        return Some(p);
      }
      let ext = std::env::consts::EXE_SUFFIX;
      (!ext.is_empty() && !prog.ends_with(ext)).then(|| PathBuf::from(format!("{}{ext}", p.display()))).filter(|q| q.is_file())
    };
    if prog.contains(['/', '\\']) {
      return with_exe(resolve_rel(source_dir, prog));
    }
    penv.get("PATH").filter(|s| !s.is_empty()).and_then(|pv| std::env::split_paths(pv).find_map(|d| with_exe(d.join(prog))))
  }
  const PRESET_BUILD_HOST_ENV_ALLOWLIST: &[&str] =
    &["PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "SYSTEMROOT", "WINDIR", "RUSTUP_HOME", "CARGO_TARGET_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR"];
  const CARGO_METADATA_TIMEOUT: Duration = Duration::from_secs(30);
  const MAX_PLUGIN_MANIFESTS: usize = 128;
  fn host_cargo_target_dir() -> Option<std::ffi::OsString> {
    std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty())
  }
  fn resolve_cargo_target_root(spec: &ResolvedPluginBuild, env_map: Option<&BTreeMap<String, String>>) -> PathBuf {
    let raw = if spec.uses_preset_build {
      Bld::host_cargo_target_dir().map(PathBuf::from)
    } else {
      env_map.and_then(|m| m.get("CARGO_TARGET_DIR")).filter(|v| !v.is_empty()).map(PathBuf::from).or_else(|| Bld::host_cargo_target_dir().map(PathBuf::from))
    };
    raw.map(|p| resolve_relative_path(&spec.source_dir, p)).unwrap_or_else(|| spec.source_dir.join("target"))
  }
  fn preset_build_host_env() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    Bld::PRESET_BUILD_HOST_ENV_ALLOWLIST.iter().filter_map(|&k| std::env::var_os(k).filter(|v| k != "CARGO_TARGET_DIR" || !v.is_empty()).map(|v| (k, v)))
  }
  async fn read_stream_bounded<R: tokio::io::AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
      let n = reader.read(&mut chunk).await?;
      if n == 0 {
        break;
      }
      if out.len() < max_bytes {
        let take = n.min(max_bytes - out.len());
        out.extend_from_slice(&chunk[..take]);
      }
    }
    Ok(out)
  }
  fn argv(s: &str) -> Vec<String> {
    s.split_whitespace().map(ToString::to_string).collect()
  }
  fn run_cargo_metadata(manifest_path: &Path) -> std::result::Result<CargoMetadata, String> {
    let fut = async {
      let cargo = std::env::var_os("CARGO").filter(|v| !v.is_empty()).unwrap_or_else(|| "cargo".into());
      let mut cmd = tokio::process::Command::new(cargo);
      cmd.env_clear().envs(Bld::preset_build_host_env()).args(["metadata", "--no-deps", "--format-version", "1", "--manifest-path"]).arg(manifest_path);
      let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, "cargo metadata", Bld::CARGO_METADATA_TIMEOUT, MAX_CMD_OUTPUT_BYTES * 4).await.map_err(|e| e.to_string())?;
      ensure(status.success(), || format!("cargo metadata failed: {}", String::from_utf8_lossy(&err_bytes).trim()))?;
      serde_json::from_slice(&out_bytes).map_err(|e| format!("parse cargo metadata JSON: {e}"))
    };
    match tokio::runtime::Handle::try_current() {
      Ok(h) => h.block_on(fut),
      Err(_) => tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| format!("tokio runtime: {e}"))?.block_on(fut),
    }
  }
  fn wasm_filename_from_pkg(pkg: &CargoMetaPackage) -> Option<String> {
    let name = pkg.targets.iter().find(|t| t.kind.iter().any(|k| k == "cdylib" || k == "lib")).map(|t| t.name.as_str()).unwrap_or(pkg.name.as_str()).trim();
    (!name.is_empty()).then(|| format!("{}.wasm", name.replace('-', "_")))
  }
  fn allowed_watch_rel(rel_path: &str, extra_ignore: &HashSet<String>, ignore_matcher: Option<&GlobMatcher>) -> Option<String> {
    let norm = rel_path.replace('\\', "/");
    let t = norm.trim_start_matches("./").trim_start_matches('/');
    (!t.is_empty() && !t.split('/').any(|s| Rt::is_default_ignored_watch_dir(s) || extra_ignore.contains(s)) && !ignore_matcher.is_some_and(|m| m.is_match(t))).then(|| t.to_owned())
  }
  fn try_source_watch_filter(tc: PluginToolchain, extra_ext: Vec<String>, extra_ignore: HashSet<String>, watch_ignore: &[String]) -> BuildResult<WatchFilter> {
    let m = (!watch_ignore.is_empty()).then(|| GlobMatcher::try_new(watch_ignore).map_err(|e| Bld::bctx("invalid watch_ignore glob", e))).transpose()?;
    Ok(WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
      if is_dir { Bld::allowed_watch_rel(rel, &extra_ignore, m.as_ref()).is_some() } else { matches_source_watch_path_with_filters(rel, tc, &extra_ext, &extra_ignore, m.as_ref()) }
    })))
  }
  fn check_no_cargo_config(dir: &Path, lbl: &str, pol: &impl Fn(String) -> BuildError) -> BuildResult<()> {
    let cargo_dir = match cordis_fs::open_dir_nofollow(&dir.join(".cargo")) {
      Ok(d) => d,
      Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
      Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => {
        if cordis_fs::open_dir_nofollow(dir).and_then(|d| d.symlink_metadata(".cargo")).is_ok_and(|m| !m.file_type().is_symlink()) {
          return Ok(());
        }
        return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}")));
      }
      Err(_) => return Err(pol(format!("forbidden symlinked `.cargo` in {lbl}"))),
    };
    for (name, rel) in [("config.toml", ".cargo/config.toml"), ("config", ".cargo/config")] {
      ensure(!(cargo_dir.symlink_metadata(name).is_ok()), || pol(format!("forbidden Cargo config `{rel}` in {lbl}")))?;
    }
    Ok(())
  }
  fn collect_override_paths_from_toml(text: &str, include_ws_deps: bool) -> Vec<(String, String)> {
    let Ok(val) = toml::from_str::<toml::Value>(text) else { return Vec::new() };
    let mut out = Vec::new();
    let push_tbl = |tbl: &toml::map::Map<String, toml::Value>, pfx: &str, out: &mut Vec<(String, String)>| {
      for (k, v) in tbl {
        if let Some(p) = v.get("path").and_then(toml::Value::as_str) {
          out.push((format!("{pfx} `{k}`"), p.to_owned()));
        }
      }
    };
    if let Some(patches) = val.get("patch").and_then(toml::Value::as_table) {
      for (src, tbl) in patches {
        if let Some(t) = tbl.as_table() {
          push_tbl(t, &format!("patch.{src}"), &mut out);
        }
      }
    }
    if let Some(rep) = val.get("replace").and_then(toml::Value::as_table) {
      push_tbl(rep, "replace", &mut out);
    }
    if include_ws_deps && let Some(ws_deps) = val.get("workspace").and_then(|w| w.get("dependencies")).and_then(toml::Value::as_table) {
      push_tbl(ws_deps, "workspace.dependencies", &mut out);
    }
    out
  }
  fn verified_local_cordis_sdk_dep(root: &Path, dep_raw: &Path, home: Option<&Path>) -> Option<(PathBuf, PathBuf)> {
    let canon_dep = std::fs::canonicalize(dep_raw).ok()?;
    if !canon_dep.is_dir() {
      return None;
    }
    let mpath = canonicalize_under_canon_root(&canon_dep, &canon_dep.join("Cargo.toml"), true).ok()?;
    let text = cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).ok()?;
    let val: toml::Value = toml::from_str(&text).ok()?;
    if val.get("package").and_then(|p| p.get("name")).and_then(toml::Value::as_str) != Some("cordis-package-sdk") {
      return None;
    }
    for anc in root.ancestors().skip(1) {
      if home == Some(anc) {
        break;
      }
      if canon_dep.starts_with(anc)
        && let Ok(am) = canonicalize_under_canon_root(anc, &anc.join("Cargo.toml"), true)
        && let Ok(at) = cordis_fs::read_bounded_string_nofollow(&am, MAX_CONFIG_FILE_BYTES)
        && toml::from_str::<toml::Value>(&at).ok().and_then(|v| v.get("workspace").cloned()).is_some()
      {
        return Some((anc.to_path_buf(), canon_dep));
      }
    }
    None
  }
  fn validate_rust_plugin_source_with_artifact(dir: &Path, id: &str) -> BuildResult<Option<String>> {
    let pol = |reason: String| BuildError::Policy(PluginPolicyError { path: format!("{id} ({})", dir.display()), reason });
    let root = std::fs::canonicalize(dir).map_err(|e| pol(format!("cannot canonicalize source dir: {e}")))?;
    ensure(root.is_dir(), || pol("source path is not a directory".into()))?;
    let home = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok());
    Bld::check_no_cargo_config(&root, &format!("crate `{}`", root.display()), &pol)?;
    for anc in root.ancestors().skip(1) {
      if home.as_deref() == Some(anc) {
        break;
      }
      Bld::check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
    }
    let inside = |base: &Path, t: &Path, lbl: &str, root_lbl: &str| -> BuildResult<PathBuf> {
      canonicalize_under_canon_root(base, t, true).map_err(|e| match e {
        ConfineError::Escapes => pol(format!("{lbl} escapes {root_lbl}")),
        ConfineError::BaseIo(err) | ConfineError::TargetIo(err) => pol(format!("{lbl} unreadable: {err}")),
      })
    };
    let root_manifest = inside(&root, &root.join("Cargo.toml"), &format!("crate `{}` Cargo.toml", root.display()), "crate root")?;
    let root_toml = cordis_fs::read_bounded_string_nofollow(&root_manifest, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))?;
    let meta = Bld::run_cargo_metadata(&root_manifest).map_err(pol)?;
    let ws_root = std::fs::canonicalize(&meta.workspace_root).unwrap_or_else(|_| meta.workspace_root.clone());
    let (enclosing_ws, mut pkg_by_dir) = (ws_root != root, HashMap::<PathBuf, CargoMetaPackage>::with_capacity(meta.packages.len()));
    let (confinement_root, scope_label) = if enclosing_ws { (ws_root.as_path(), "workspace root") } else { (root.as_path(), "plugin root") };
    let index_pkgs = |pkgs: Vec<CargoMetaPackage>, map: &mut HashMap<PathBuf, CargoMetaPackage>| {
      for pkg in pkgs {
        if let Some(p) = pkg.manifest_path.parent() {
          map.entry(std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())).or_insert(pkg);
        }
      }
    };
    index_pkgs(meta.packages, &mut pkg_by_dir);
    let (mut visited, mut queue, mut allowed_sdk_ws) = (HashSet::new(), VecDeque::from([root.clone()]), None::<PathBuf>);
    if !enclosing_ws {
      queue.extend(pkg_by_dir.keys().filter(|&d| *d != root).cloned());
    } else if let Ok(ws_m) = inside(confinement_root, &ws_root.join("Cargo.toml"), "workspace Cargo.toml", scope_label)
      && let Ok(ws_text) = cordis_fs::read_bounded_string_nofollow(&ws_m, MAX_CONFIG_FILE_BYTES)
    {
      for (dlbl, dp) in Bld::collect_override_paths_from_toml(&ws_text, false) {
        queue.push_back(inside(confinement_root, &ws_root.join(&dp), &format!("workspace {dlbl}"), scope_label)?);
      }
    }
    while let Some(cdir) = queue.pop_front() {
      if !visited.insert(cdir.clone()) {
        continue;
      }
      ensure(visited.len() <= Bld::MAX_PLUGIN_MANIFESTS, || pol(format!("exceeds {} manifests", Bld::MAX_PLUGIN_MANIFESTS)))?;
      let lbl = format!("crate `{}`", cdir.display());
      let active_confinement: PathBuf = if cdir.starts_with(confinement_root) {
        confinement_root.to_path_buf()
      } else if let Some(ref sdk_ws) = allowed_sdk_ws
        && cdir.starts_with(sdk_ws)
      {
        sdk_ws.clone()
      } else {
        return Err(pol(format!("{lbl} escapes {scope_label}")));
      };
      Bld::check_no_cargo_config(&cdir, &lbl, &pol)?;
      for anc in cdir.ancestors().skip(1).take_while(|a| a.starts_with(&active_confinement)) {
        Bld::check_no_cargo_config(anc, &format!("ancestor `{}`", anc.display()), &pol)?;
        if anc == active_confinement {
          break;
        }
      }
      ensure(cordis_fs::open_dir_nofollow(&cdir).map_err(|e| pol(format!("{lbl} unreadable: {e}")))?.symlink_metadata("build.rs").is_err(), || pol(format!("build.rs is forbidden in {lbl}")))?;
      let mpath = inside(&cdir, &cdir.join("Cargo.toml"), &format!("{lbl} Cargo.toml"), "crate root")?;
      let text = if cdir == root { root_toml.clone() } else { cordis_fs::read_bounded_string_nofollow(&mpath, MAX_CONFIG_FILE_BYTES).map_err(|e| pol(e.to_string()))? };
      if !pkg_by_dir.contains_key(&cdir) {
        index_pkgs(Bld::run_cargo_metadata(&mpath).map_err(pol)?.packages, &mut pkg_by_dir);
      }
      if let Some(pkg) = pkg_by_dir.get(&cdir) {
        for tgt in &pkg.targets {
          ensure(!tgt.kind.iter().any(|k| k == "custom-build"), || pol(format!("custom package.build is forbidden in {lbl}")))?;
          ensure(!tgt.kind.iter().any(|k| k == "proc-macro"), || pol(format!("proc-macro crates are forbidden in {lbl}")))?;
        }
        let dep_paths = pkg
          .dependencies
          .iter()
          .filter_map(|d| d.path.as_ref().map(|p| (format!("dependency `{}`", d.name), p.clone())))
          .chain(Bld::collect_override_paths_from_toml(&text, cdir == root).into_iter().map(|(dlbl, dp)| (dlbl, cdir.join(dp))));
        for (dlbl, dep_raw) in dep_paths {
          let c = match canonicalize_under_canon_root(&active_confinement, &dep_raw, true) {
            Ok(c) => c,
            Err(ConfineError::Escapes) if active_confinement == confinement_root => {
              let Some((sdk_ws, sdk_dir)) = Bld::verified_local_cordis_sdk_dep(&root, &dep_raw, home.as_deref()) else { return Err(pol(format!("{dlbl} escapes {scope_label}"))) };
              allowed_sdk_ws = Some(sdk_ws);
              sdk_dir
            }
            Err(ConfineError::Escapes) => return Err(pol(format!("{dlbl} escapes {scope_label}"))),
            Err(ConfineError::BaseIo(err) | ConfineError::TargetIo(err)) => return Err(pol(format!("{dlbl} unreadable: {err}"))),
          };
          if !visited.contains(&c) {
            queue.push_back(c);
          }
        }
      } else {
        for (dlbl, dp) in Bld::collect_override_paths_from_toml(&text, cdir == root) {
          let c = inside(&active_confinement, &cdir.join(dp), &dlbl, scope_label)?;
          if !visited.contains(&c) {
            queue.push_back(c);
          }
        }
      }
    }
    Ok(pkg_by_dir.get(&root).and_then(Bld::wasm_filename_from_pkg))
  }
  fn atomic_write_wasm_signature(dest: &Path, env: &WasmSignedEnvelope) -> BuildResult<PathBuf> {
    let sp = wasm_signature_sidecar_path(dest);
    write_file_atomic(&sp, &encode_wasm_envelope(env).map_err(Bld::bmsg)?, "wasm signature").map_err(Bld::bmsg)?;
    Ok(sp)
  }
  async fn build_single_plugin_with_timeout(
    spec: &ResolvedPluginBuild, cli_key: Option<Arc<MlDsa65SecretKey>>, env_map: Option<&BTreeMap<String, String>>, cmd_timeout: Duration, max_output_bytes: usize,
  ) -> BuildResult<PluginBuildSuccess> {
    let start = Instant::now();
    let (prep_spec, prep_env) = (spec.clone(), env_map.cloned());
    let (cargo_target_root, expected_wasm_name, resolved_steps) = tokio::task::spawn_blocking(move || -> BuildResult<PreparedBuildPlan> {
      if prep_spec.uses_preset_build {
        validate_polyglot_plugin_source(&prep_spec, prep_spec.command_steps())?;
      }
      let expected_wasm_name = if prep_spec.uses_default_cargo { Bld::validate_rust_plugin_source_with_artifact(&prep_spec.source_dir, &prep_spec.id)? } else { None };
      if let Some(dir) = non_empty_parent(&prep_spec.output_path) {
        std::fs::create_dir_all(dir).map_err(|e| Bld::bctx("create output dir", e))?;
      }
      let cargo_target_root = prep_spec.uses_default_cargo.then(|| Bld::resolve_cargo_target_root(&prep_spec, prep_env.as_ref()));
      let steps = prep_spec.command_steps().iter().filter_map(|s| s.split_first().map(|(p, a)| (PathBuf::from(p), p.clone(), a.to_vec()))).collect();
      Ok((cargo_target_root, expected_wasm_name, steps))
    })
    .await
    .map_err(|e| Bld::bmsg(format!("build preparation task failed: {e}")))??;
    for (resolved_prog, prog, args) in resolved_steps {
      let mut cmd = tokio::process::Command::new(&resolved_prog);
      cmd.args(&args).current_dir(&spec.source_dir);
      if spec.uses_preset_build {
        cmd.env_clear().envs(Bld::preset_build_host_env());
      } else if let Some(env) = env_map {
        for (k, v) in env {
          if is_dangerous_env_key(k) {
            if std::env::var_os(k).as_deref() != Some(std::ffi::OsStr::new(v)) {
              eprintln!("cordis warning: build skipping dangerous env key `{k}`");
            }
          } else {
            cmd.env(k, v);
          }
        }
      }
      if spec.uses_default_cargo
        && prog == "cargo"
        && let Some(ref target_root) = cargo_target_root
      {
        cmd.env("CARGO_TARGET_DIR", target_root);
      }
      let (status, out_bytes, err_bytes) = run_command_bounded(&mut cmd, &prog, cmd_timeout, max_output_bytes).await?;
      if !status.success() {
        let (e, o) = (String::from_utf8_lossy(&err_bytes), String::from_utf8_lossy(&out_bytes));
        let detail = [e.trim(), o.trim()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\n");
        let detail = if detail.is_empty() { status.to_string() } else { detail };
        return Err(Bld::bmsg(format!("plugin {:?} failed (`{prog}`): {detail}", spec.id)));
      }
    }
    let post_spec = spec.clone();
    let (byte_len, signed) = tokio::task::spawn_blocking(move || -> BuildResult<(usize, bool)> {
      let src = if post_spec.artifact_path.is_some() {
        post_spec.artifact_path.clone()
      } else if post_spec.uses_default_cargo {
        let dir =
          cargo_target_root.as_deref().ok_or_else(|| Bld::bmsg("cargo target root missing for default cargo build"))?.join(&post_spec.target).join(if post_spec.release { "release" } else { "debug" });
        let artifact = match expected_wasm_name {
          Some(n) => {
            let p = dir.join(&n);
            p.is_file().then_some(p).ok_or_else(|| Bld::bmsg(format!("expected .wasm artifact `{n}` for {:?} not found in {}", post_spec.id, dir.display())))?
          }
          None => std::fs::read_dir(&dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("wasm"))
            .ok_or_else(|| Bld::bmsg(format!("no .wasm artifact for {:?} in {}", post_spec.id, dir.display())))?,
        };
        Some(artifact)
      } else {
        None
      };
      let read_path = src.as_deref().unwrap_or(&post_spec.output_path);
      let bytes = cordis_fs::read_bounded_bytes(read_path, MAX_WASM_FILE_BYTES).map_err(|e| Bld::bctx(if src.is_some() { "read artifact" } else { "read output" }, e))?;
      if src.is_some() {
        atomic_write_wasm(&post_spec.output_path, &bytes)?;
      } else {
        validate_wasm_component_header(Some(&post_spec.output_path), &bytes).map_err(Bld::bmsg)?;
      }
      let sk = match (&post_spec.sign_key_path, cli_key) {
        (Some(p), _) => {
          validate_secret_key_permissions(p).map_err(Bld::bmsg)?;
          Some(Arc::new(load_secret_key(p).map_err(Bld::bmsg)?))
        }
        (None, k) => k,
      };
      let signed = sk.is_some();
      if let Some(key) = sk {
        let plugin_name = resolve_wasm_signing_plugin_name(&post_spec.output_path, None, post_spec.explicit_id.as_deref());
        Bld::atomic_write_wasm_signature(&post_spec.output_path, &sign_wasm_artifact(&key, &bytes, plugin_name, None).map_err(Bld::bmsg)?)?;
      }
      Ok((bytes.len(), signed))
    })
    .await
    .map_err(|e| Bld::bmsg(format!("build finalization task failed: {e}")))??;
    Ok(PluginBuildSuccess { id: spec.id.clone(), output_path: spec.output_path.clone(), bytes: byte_len, duration_ms: start.elapsed().as_millis() as u64, signed })
  }
  fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
  }
  fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
  }
  fn prepare_builds(
    path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let p = Path::new(path);
    let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(Bld::bmsg)?;
    let specs = resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)?;
    let key = opts
      .sign_key
      .as_deref()
      .map(|k| {
        let kp = Path::new(k);
        validate_secret_key_permissions(kp)?;
        load_secret_key(kp).map(Arc::new)
      })
      .transpose()
      .map_err(Bld::bmsg)?;
    Ok((specs, key))
  }
  fn print_build_summary_with_output(sum: &BuildSummary, output: CliOutputOptions) {
    let (stdout_lines, stderr_lines) = format_build_summary_lines(sum, output.quiet, output.color.should_color_stdout(), output.color.should_color_stderr());
    for line in stdout_lines {
      println!("{line}");
    }
    for line in stderr_lines {
      eprintln!("{line}");
    }
  }
  fn format_build_summary_json(sum: &BuildSummary) -> BuildResult<String> {
    #[derive(serde::Serialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum Outcome<'a> {
      Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
      Failed { id: &'a str, error: String },
    }
    #[derive(serde::Serialize)]
    struct Summary<'a> {
      ok: bool,
      outcomes: Vec<Outcome<'a>>,
    }
    let outcomes = sum
      .outcomes
      .iter()
      .map(|o| match o {
        PluginBuildOutcome::Success(s) => Outcome::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
        PluginBuildOutcome::Failed { id, error } => Outcome::Failed { id, error: error.to_string() },
      })
      .collect();
    serde_json::to_string_pretty(&Summary { ok: sum.all_succeeded(), outcomes }).map_err(Bld::bmsg)
  }
  fn select_plugin_ids<'a>(specs: &[ResolvedPluginBuild], plugins: &'a [String], config_path: &str) -> BuildResult<HashSet<&'a str>> {
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected = HashSet::with_capacity(plugins.len());
    for raw in plugins {
      let id = raw.trim();
      ensure(!(id.is_empty()), || Bld::bmsg("`--plugin` filter cannot be empty"))?;
      if !available.contains(id) {
        let mut known: Vec<&str> = available.iter().copied().collect();
        known.sort_unstable();
        return Err(Bld::bmsg(format!("unknown plugin `{id}` in `{config_path}` (configured: {})", if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
      }
      selected.insert(id);
    }
    Ok(selected)
  }
  async fn load_env_async(path: &str, env_opts: &EnvLoadOptions, env_map: Option<&BTreeMap<String, String>>) -> BuildResult<CliEnvResult> {
    let (path, env_opts, env_map) = (path.to_owned(), env_opts.clone(), env_map.cloned());
    tokio::task::spawn_blocking(move || load_cli_env_for_config(&path, &env_opts, env_map.as_ref()))
      .await
      .map_err(|e| Bld::bctx("env load task failed", e))?
      .map_err(|e| Bld::bctx("failed to load .env files", e))
  }
  async fn prepare_builds_async(
    path: &str, build_opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> BuildResult<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let (path, build_opts, env_owned, prefix_owned, overrides_owned) = (path.to_owned(), build_opts.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec());
    tokio::task::spawn_blocking(move || Bld::prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned)).await.map_err(|e| Bld::bctx("prepare builds task failed", e))?
  }
  fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &WorkerConfig) -> BuildResult<()> {
    let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
    if unselected.is_empty() {
      return Ok(());
    }
    let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths(&cfg.trust_keys, Some(&base_dir)).map_err(Bld::bmsg)).transpose()?;
    let unsigned: Vec<&str> = unselected
      .iter()
      .filter(|u| {
        !store.as_ref().is_some_and(|st| {
          let wb = read_bounded_bytes(&u.output_path, MAX_WASM_FILE_BYTES).ok();
          let sb = read_bounded_bytes(&wasm_signature_sidecar_path(&u.output_path), MAX_SIGNATURE_FILE_BYTES).ok();
          wb.zip(sb).and_then(|(w, s)| decode_wasm_envelope(&s).ok().and_then(|e| verify_wasm_envelope(st, &w, &e, None, None).ok())).is_some()
        })
      })
      .map(|u| u.id.as_str())
      .collect();
    if unsigned.is_empty() {
      Ok(())
    } else {
      Err(Bld::bmsg(format!(
        "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
         remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
        unsigned.join(", ")
      )))
    }
  }
  fn active_dev_server_url(rt: &NativeRuntime) -> Option<String> {
    #[cfg(feature = "server")]
    {
      let srv = rt.ctx().get_named::<cordis_server::Server>("std:server")?;
      let (mut host, mut scheme) = ("127.0.0.1".to_owned(), "http");
      for decl in rt.include().effective_tree() {
        if decl.spec_name() == Some("@cordisjs/server")
          && let Some(cfg) = decl.get("config")
        {
          if let Some(h) = cfg.get("host").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            host = h.to_owned();
          }
          if cfg.get("tls").is_some_and(|v| !matches!(v, ConfigValue::Null)) {
            scheme = "https";
          }
          break;
        }
      }
      let display_host = match host.as_str() {
        "0.0.0.0" => "127.0.0.1".to_owned(),
        "::" | "[::]" => "[::1]".to_owned(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_owned(),
      };
      Some(format!("{scheme}://{display_host}:{}", srv.port()))
    }
    #[cfg(not(feature = "server"))]
    {
      let _ = rt;
      None
    }
  }
  fn spawn_tty_shortcut_reader() -> mpsc::Receiver<DevShortcut> {
    let (tx, rx) = mpsc::channel(16);
    let _ = std::thread::Builder::new().name("cordis-dev-tty".into()).spawn(move || {
      use std::io::BufRead;
      let stdin = std::io::stdin();
      let mut locked = stdin.lock();
      let mut line = String::new();
      while let Ok(n) = locked.read_line(&mut line) {
        if n == 0 {
          break;
        }
        if let Some(sc) = parse_dev_shortcut(&line)
          && tx.blocking_send(sc).is_err()
        {
          break;
        }
        line.clear();
      }
    });
    rx
  }
  async fn start_watch_context(specs: &[ResolvedPluginBuild], config_path: &str, debounce_ms: u64) -> BuildResult<DevWatchContext> {
    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(Bld::bmsg)?;
    let (tx, rx) = mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024));
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40);
    let plugin_ws = Bld::spawn_plugin_watchers(&fs, specs, fs_debounce_ms, &tx, &overflow).await?;
    let config_ws = Bld::spawn_config_watcher(&fs, config_path, fs_debounce_ms, &tx, &overflow).await;
    Ok(DevWatchContext { fs, _fs_mount, tx, rx, overflow, fs_debounce_ms, plugin_ws, config_ws })
  }
  fn collect_dirty_specs(specs: &[ResolvedPluginBuild], items: &[DevWatchEvent], overflowed: bool, dirty: &mut Vec<ResolvedPluginBuild>) {
    let mut seen: HashSet<String> = dirty.iter().map(|d| d.id.clone()).collect();
    let mut push_unique = |sp: &ResolvedPluginBuild| {
      if seen.insert(sp.id.clone()) {
        dirty.push(sp.clone());
      }
    };
    if overflowed || items.contains(&DevWatchEvent::RebuildAll) {
      specs.iter().for_each(&mut push_unique);
    } else {
      let by_id: HashMap<&str, &ResolvedPluginBuild> = specs.iter().map(|sp| (sp.id.as_str(), sp)).collect();
      for ev in items {
        if let DevWatchEvent::Plugin(id) = ev
          && let Some(&sp) = by_id.get(id.as_str())
        {
          push_unique(sp);
        }
      }
    }
  }
  fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
    (&a.id, &a.source_dir, a.toolchain, &a.sign_key_path, &a.watch_ignore, &a.ignore_dirs, &a.watch_extensions, &a.output_path, &a.artifact_path, &a.command_steps, &a.target, a.release)
      == (&b.id, &b.source_dir, b.toolchain, &b.sign_key_path, &b.watch_ignore, &b.ignore_dirs, &b.watch_extensions, &b.output_path, &b.artifact_path, &b.command_steps, &b.target, b.release)
  }
  fn format_dev_readiness_banner_with_color(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize, use_color: bool) -> String {
    if use_color {
      format!("\x1b[32mcordis dev ready\x1b[0m (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
    } else {
      format_dev_readiness_banner(mode, config_path, hmr_status, watched_plugins)
    }
  }
  async fn push_dir_watcher(ws: &mut EnvWatchGuard, fs: &Fs, dir: &Path, fs_debounce_ms: u64, filter: WatchFilter, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), event: DevWatchEvent) {
    if let Ok(url) = Url::from_directory_path(dir)
      && let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter) }).await
    {
      let (tx_i, ov_i) = (sink.0.clone(), Arc::clone(sink.1));
      let unsub = w.on_change(move |_| {
        if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(event.clone()) {
          ov_i.store(true, Ordering::Release);
        }
      });
      ws.0.push((w, unsub));
    }
  }
  async fn spawn_plugin_watchers(fs: &Fs, specs: &[ResolvedPluginBuild], fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> BuildResult<EnvWatchGuard> {
    let dirs: Vec<PathBuf> = specs.iter().map(|sp| sp.source_dir.clone()).collect();
    let canonicals = tokio::task::spawn_blocking(move || dirs.into_iter().map(|d| std::fs::canonicalize(&d).ok()).collect::<Vec<_>>())
      .await
      .map_err(|e| Bld::bctx("canonicalize plugin watch dirs task failed", e))?;
    let mut ws = EnvWatchGuard(Vec::new());
    for (sp, canon) in specs.iter().zip(canonicals) {
      if let Some(canon) = canon {
        let filter = Bld::try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
        Bld::push_dir_watcher(&mut ws, fs, &canon, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::Plugin(sp.id.clone())).await;
      }
    }
    Ok(ws)
  }
  fn is_matching_config_file(rel: &str, file_name: &str, stem: &str) -> bool {
    let base = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    if base == file_name {
      return true;
    }
    !stem.is_empty() && base.strip_prefix(stem).is_some_and(|rest| rest.starts_with('.') && (rest.ends_with(".yml") || rest.ends_with(".yaml") || rest.ends_with(".json")))
  }
  async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> EnvWatchGuard {
    let mut ws = EnvWatchGuard(Vec::new());
    let cfg = Path::new(config_path);
    let file_name = cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned();
    let stem = cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned();
    let parent = parent_dir_or_dot(cfg).to_path_buf();
    if let Some(canon_dir) = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten() {
      let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| !is_dir && Bld::is_matching_config_file(rel, &file_name, &stem)));
      Bld::push_dir_watcher(&mut ws, fs, &canon_dir, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::ConfigReload).await;
    }
    ws
  }
  fn reload_dev_specs(
    config_path: &str, build_opts: &BuildRunOptions, env_opts: &EnvLoadOptions, env_map: &BTreeMap<String, String>, config_overrides: &[(String, String)], plugins_filter: &[String],
  ) -> BuildResult<Vec<ResolvedPluginBuild>> {
    let env_res = load_cli_env_for_config(config_path, env_opts, Some(env_map)).map_err(|e| Bld::bctx("failed to load .env files", e))?;
    let (mut specs, _) = Bld::prepare_builds(config_path, build_opts, &env_res, env_opts.env_prefix.as_deref(), config_overrides)?;
    if !plugins_filter.is_empty() {
      let selected = Bld::select_plugin_ids(&specs, plugins_filter, config_path)?;
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    Ok(specs)
  }
  #[allow(clippy::too_many_arguments)]
  async fn reload_and_rewatch_specs(
    batch_items: &[DevWatchEvent], overflowed: bool, config_path: &str, build_opts: &BuildRunOptions, env_opts: &EnvLoadOptions, env_map: &BTreeMap<String, String>,
    config_overrides: &[(String, String)], plugins_filter: &[String], fs: &Fs, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>,
    current_specs: &[ResolvedPluginBuild], log_prefix: &str,
  ) -> Option<(Vec<ResolvedPluginBuild>, EnvWatchGuard, Vec<ResolvedPluginBuild>)> {
    match reload_dev_specs_on_watch_batch(batch_items, overflowed, config_path, build_opts, env_opts, env_map, config_overrides, plugins_filter).await? {
      Ok(new_specs) => {
        let (changed_any, changed) = diff_plugin_specs(current_specs, &new_specs);
        if !changed_any {
          return None;
        }
        match Bld::spawn_plugin_watchers(fs, &new_specs, fs_debounce_ms, tx, overflow).await {
          Ok(new_ws) => Some((new_specs, new_ws, changed)),
          Err(e) => {
            eprintln!("{log_prefix}: failed to update plugin watchers after config reload: {e}");
            None
          }
        }
      }
      Err(e) => {
        eprintln!("{log_prefix}: failed to reload build specs from {config_path}: {e}");
        None
      }
    }
  }
}
