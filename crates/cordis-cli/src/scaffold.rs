use crate::{
  CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_HTTP_WIT_FILES, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, SUPPORTED_TEMPLATE_NAMES,
  cli::{CliOutputOptions, find_closest_match},
  ensure,
};
use serde::{Deserialize, Serialize};
use std::{
  io::{BufRead, Write as _},
  path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TemplateFile {
  pub path: &'static str,
  pub contents: &'static str,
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
  #[serde(skip)]
  pub output: CliOutputOptions,
}

const fn tf(path: &'static str, contents: &'static str) -> TemplateFile {
  TemplateFile { path, contents }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuiltinTemplate {
  RustApp,
  WasmPlugin,
  WasiHttp,
  WasiCloud,
}
pub const BUILTIN_TEMPLATES: &[BuiltinTemplate] = &[BuiltinTemplate::RustApp, BuiltinTemplate::WasmPlugin, BuiltinTemplate::WasiHttp, BuiltinTemplate::WasiCloud];
const META: &[(&str, &str, &[TemplateFile])] = &[
  (
    "rust-app",
    "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)",
    &[
      tf("rust-toolchain.toml", include_str!("../templates/rust-app/rust-toolchain.toml")),
      tf("Cargo.toml", include_str!("../templates/rust-app/Cargo.toml.tmpl")),
      tf("src/lib.rs", include_str!("../templates/rust-app/src/lib.rs")),
      tf("src/main.rs", include_str!("../templates/rust-app/src/main.rs")),
      tf("tests/health_tests.rs", include_str!("../templates/rust-app/tests/health_tests.rs")),
      tf("cordis.yml", include_str!("../templates/rust-app/cordis.yml")),
      tf(".gitignore", include_str!("../templates/rust-app/gitignore.tmpl")),
      tf("README.md", include_str!("../templates/rust-app/README.md")),
    ],
  ),
  (
    "wasm-plugin",
    "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)",
    &[
      tf("rust-toolchain.toml", include_str!("../templates/wasm-plugin/rust-toolchain.toml")),
      tf("Cargo.toml", include_str!("../templates/wasm-plugin/Cargo.toml.tmpl")),
      tf("cordis.yml", include_str!("../templates/wasm-plugin/cordis.yml")),
      tf("src/lib.rs", include_str!("../templates/wasm-plugin/src/lib.rs")),
      tf("tests/plugin_tests.rs", include_str!("../templates/wasm-plugin/tests/plugin_tests.rs")),
      tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT),
      tf(".gitignore", include_str!("../templates/wasm-plugin/gitignore.tmpl")),
      tf("README.md", include_str!("../templates/wasm-plugin/README.md")),
    ],
  ),
  (
    "wasi-http",
    "Cordis Rust WASI HTTP proxy plugin (wasi:http/proxy, wasm32-wasip2, declarative HTTP routes)",
    &[
      tf("rust-toolchain.toml", include_str!("../templates/wasi-http/rust-toolchain.toml")),
      tf("Cargo.toml", include_str!("../templates/wasi-http/Cargo.toml.tmpl")),
      tf("cordis.yml", include_str!("../templates/wasi-http/cordis.yml")),
      tf("src/lib.rs", include_str!("../templates/wasi-http/src/lib.rs")),
      tf("tests/http_tests.rs", include_str!("../templates/wasi-http/tests/http_tests.rs")),
      tf("wit/proxy.wit", CANONICAL_WASI_HTTP_WIT_FILES[0].1),
      tf("wit/deps/clocks/clocks.wit", CANONICAL_WASI_HTTP_WIT_FILES[1].1),
      tf("wit/deps/io/io.wit", CANONICAL_WASI_HTTP_WIT_FILES[2].1),
      tf(".gitignore", include_str!("../templates/wasi-http/gitignore.tmpl")),
      tf("README.md", include_str!("../templates/wasi-http/README.md")),
    ],
  ),
  (
    "wasi-cloud",
    "Cordis Rust WASI Cloud plugin (cordis:wasi-cloud, wasm32-wasip2, keyvalue/config/logging)",
    &[
      tf("rust-toolchain.toml", include_str!("../templates/wasi-cloud/rust-toolchain.toml")),
      tf("Cargo.toml", include_str!("../templates/wasi-cloud/Cargo.toml.tmpl")),
      tf("cordis.yml", include_str!("../templates/wasi-cloud/cordis.yml")),
      tf("src/lib.rs", include_str!("../templates/wasi-cloud/src/lib.rs")),
      tf("tests/cloud_tests.rs", include_str!("../templates/wasi-cloud/tests/cloud_tests.rs")),
      tf("wit/world.wit", CANONICAL_WASI_CLOUD_WIT_FILES[0].1),
      tf("wit/deps/config-draft/store.wit", CANONICAL_WASI_CLOUD_WIT_FILES[1].1),
      tf("wit/deps/config-rc1/store.wit", CANONICAL_WASI_CLOUD_WIT_FILES[2].1),
      tf("wit/deps/keyvalue-draft/keyvalue.wit", CANONICAL_WASI_CLOUD_WIT_FILES[3].1),
      tf("wit/deps/keyvalue-draft2/keyvalue.wit", CANONICAL_WASI_CLOUD_WIT_FILES[4].1),
      tf("wit/deps/logging-draft/logging.wit", CANONICAL_WASI_CLOUD_WIT_FILES[5].1),
      tf(".gitignore", include_str!("../templates/wasi-cloud/gitignore.tmpl")),
      tf("README.md", include_str!("../templates/wasi-cloud/README.md")),
    ],
  ),
];
impl BuiltinTemplate {
  pub fn from_name(n: &str) -> Option<Self> {
    match n.trim().to_ascii_lowercase().as_str() {
      "rust-app" => Some(Self::RustApp),
      "wasm-plugin" => Some(Self::WasmPlugin),
      "wasi-http" | "wasi-http-plugin" => Some(Self::WasiHttp),
      "wasi-cloud" | "wasi-cloud-plugin" => Some(Self::WasiCloud),
      _ => None,
    }
  }
  pub const fn name(self) -> &'static str {
    META[self as usize].0
  }
  pub const fn description(self) -> &'static str {
    META[self as usize].1
  }
  pub const fn files(self) -> &'static [TemplateFile] {
    META[self as usize].2
  }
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
  let path = Path::new(p);
  ensure(!(p.is_empty() || p.bytes().any(|b| matches!(b, 0 | b'\\')) || cordis_fs::has_traversal_or_abs(path)), err)?;
  let mut clean = PathBuf::new();
  for c in path.components() {
    if let Component::Normal(s) = c {
      ensure(!s.eq_ignore_ascii_case(".git"), err)?;
      clean.push(s);
    }
  }
  (!clean.as_os_str().is_empty()).then_some(clean).ok_or_else(err)
}
pub fn format_unknown_template_error(tpl: &str) -> String {
  let q = tpl.to_ascii_lowercase();
  let names: Vec<&str> = BUILTIN_TEMPLATES.iter().map(|t| t.name()).collect();
  let h = (q.len() >= 2).then(|| find_closest_match(&q, &names)).flatten().map(|n| format!(" Did you mean \"{n}\"? "));
  format!("unknown template \"{tpl}\".{}Supported templates: {SUPPORTED_TEMPLATE_NAMES}", h.as_deref().unwrap_or(" "))
}
impl Default for ScaffoldOptions {
  fn default() -> Self {
    Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into(), output: CliOutputOptions::default() }
  }
}
type ScaffoldRes<T = ()> = Result<T, Box<dyn std::error::Error>>;
#[doc(hidden)]
pub enum TargetState {
  NotFound,
  EmptyDir,
  NonEmptyDir,
  File,
}

pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
  let c = o.output.color.should_color_stderr();
  scaffold_status(scaffold_run_inner(o, a, cwd, &mut std::io::stdin().lock()), c)
}
#[doc(hidden)]
pub fn run_scaffold_with_args_reader<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  scaffold_status(scaffold_run_inner(o, a, cwd, r), c)
}
fn scaffold_status(res: ScaffoldRes, color_err: bool) -> i32 {
  res.err().map_or(0, |e| {
    eprintln!("{} {e}", if color_err { "\x1b[1;31merror\x1b[0m" } else { "error" });
    1
  })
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
#[doc(hidden)]
pub fn write_template_files(root: &Path, proj: &str, tpl: BuiltinTemplate, ign: bool) -> Result<(), String> {
  let mut log = Vec::new();
  let res = (|| -> ScaffoldRes {
    let canon_root = std::fs::canonicalize(root)?;
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    for f in tpl.files() {
      let rel = validate_template_rel_path(f.path)?;
      let mut cur = canon_root.clone();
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
      let rendered = f.contents.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id);
      let target = canon_root.join(&rel);
      match cordis_fs::open_file_nofollow_in(&canon_root, &rel, cordis_fs::SafeOpenOptions::write_create_new()) {
        Ok(mut file) => {
          file.write_all(rendered.as_bytes())?;
          log.push((target, false));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match std::fs::symlink_metadata(&target) {
          Ok(m) if m.is_symlink() => return Err("refusing symlink".into()),
          Ok(m) if ign && m.is_file() => continue,
          Ok(_) if ign => return Err("expected file".into()),
          Ok(_) => {
            crate::signing::write_file_atomic(&target, rendered.as_bytes(), "template file")?;
            log.push((target, false));
          }
          Err(err) => return Err(err.into()),
        },
        Err(e) => return Err(e.into()),
      }
    }
    Ok(())
  })();
  if res.is_err() {
    log.iter().rev().for_each(|(p, dir)| _ = if *dir { std::fs::remove_dir(p) } else { std::fs::remove_file(p) });
  }
  res.map_err(|e| e.to_string())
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
  let (quiet, c_out) = (o.output.quiet, o.output.color.should_color_stdout());
  let say = |msg: &str| _ = (!quiet).then(|| println!("{msg}"));
  say(&if c_out { format!("\n  \x1b[1;36mcreate {}\x1b[0m  v{}\n", o.name, o.version) } else { format!("\n  create {}  v{}\n", o.name, o.version) });
  let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
  let name = match a.project.as_deref() {
    Some(p) => p.to_owned(),
    None if a.yes => def,
    None => {
      let l = scaffold_prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?;
      Some(l.trim()).filter(|s| !s.is_empty()).map_or(def, str::to_owned)
    }
  };
  ensure(!(name.is_empty() || name.bytes().any(|b| b == 0)), || "invalid project name")?;
  let root = if name == "." { cwd.into() } else { cwd.join(&name) };
  let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
  let tpl = pick_tpl(&a, &o, r)?;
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
    File => match scaffold_prompt("Remove existing files and continue? (Y/n) ", "pass --force", r)?.trim().to_ascii_lowercase().as_str() {
      "" | "y" | "yes" => false,
      _ => return Ok(()),
    },
    NonEmptyDir => {
      println!("  Target directory \"{proj}\" is not empty.\n  1) Cancel operation\n  2) Remove existing files and continue\n  3) Ignore files and continue");
      loop {
        match scaffold_prompt("Select an action [1-3] (1): ", "pass --force or --ignore-existing", r)?.trim().to_ascii_lowercase().as_str() {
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
  say(&format!("  Scaffolding {} project in {proj} ...", tpl.name()));
  write_template_files(&root, proj, tpl, ign)?;
  let done_label = if c_out { "\x1b[32mDone.\x1b[0m" } else { "Done." };
  say(&format!("  {done_label}\n"));
  if a.git {
    say("  Initializing git repository ...");
    let out = std::process::Command::new("git").arg("init").current_dir(&root).output()?;
    ensure(out.status.success(), || String::from_utf8_lossy(&out.stderr).trim().to_owned())?;
    say(&format!("  {done_label}\n"));
  }
  if quiet {
    return Ok(());
  }
  let cd = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty()).map_or(String::new(), |p| format!("  cd {}\n", p.display()));
  let (id, sk, pk) = (to_valid_cargo_name(proj).replace('-', "_"), DEFAULT_SECRET_KEY_PATH, DEFAULT_PUBLIC_KEY_PATH);
  match tpl {
    RustApp => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
    WasmPlugin => print!(
      "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n  cordis keygen\n  cordis build --release --sign-key {sk}\n  cordis run --trust-key {pk}\n  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n\n"
    ),
    WasiHttp | WasiCloud => {
      let w = tpl.name();
      print!(
        "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n  cordis wit export --world {w} --out ./wit\n  cordis keygen\n  cordis build --release --world {w} --sign-key {sk}\n  cordis run --trust-key {pk}\n\n"
      );
    }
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
    let raw = scaffold_prompt(&msg, &eof, r)?;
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
