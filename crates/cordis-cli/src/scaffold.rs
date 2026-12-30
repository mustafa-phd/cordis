use crate::cli::{CliOutputOptions, find_closest_match};
use crate::{CANONICAL_CORDIS_PLUGIN_WIT, CANONICAL_WASI_CLOUD_WIT_FILES, CANONICAL_WASI_HTTP_WIT_FILES, DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, SUPPORTED_TEMPLATE_NAMES, ensure};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write as _};
use std::path::{Component, Path, PathBuf};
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
macro_rules! common_tpl_files {
  ($dir:literal, $($extra:expr),* $(,)?) => {
    &[
      tf("rust-toolchain.toml", include_str!(concat!("../templates/", $dir, "/rust-toolchain.toml"))),
      tf("Cargo.toml", include_str!(concat!("../templates/", $dir, "/Cargo.toml.tmpl"))),
      tf("cordis.yml", include_str!(concat!("../templates/", $dir, "/cordis.yml"))),
      tf("src/lib.rs", include_str!(concat!("../templates/", $dir, "/src/lib.rs"))),
      $($extra,)*
      tf(".gitignore", include_str!(concat!("../templates/", $dir, "/gitignore.tmpl"))),
      tf("README.md", include_str!(concat!("../templates/", $dir, "/README.md"))),
    ]
  };
}
const META: &[(&str, &str, &[TemplateFile])] = &[
  (
    "rust-app",
    "Cordis Rust app (cordis-core, cordis-server, ntex, tokio, serde, futures-util, postcard)",
    common_tpl_files!("rust-app", tf("src/main.rs", include_str!("../templates/rust-app/src/main.rs")), tf("tests/health_tests.rs", include_str!("../templates/rust-app/tests/health_tests.rs")),),
  ),
  (
    "wasm-plugin",
    "Cordis Rust WASM Component Model plugin (cordis:plugin@1.0.0, cordis-package-sdk, wasm32-wasip2, postcard)",
    common_tpl_files!("wasm-plugin", tf("tests/plugin_tests.rs", include_str!("../templates/wasm-plugin/tests/plugin_tests.rs")), tf("wit/cordis-plugin.wit", CANONICAL_CORDIS_PLUGIN_WIT),),
  ),
  (
    "wasi-http",
    "Cordis Rust WASI HTTP proxy plugin (wasi:http/proxy, wasm32-wasip2, declarative HTTP routes)",
    common_tpl_files!(
      "wasi-http",
      tf("tests/http_tests.rs", include_str!("../templates/wasi-http/tests/http_tests.rs")),
      tf("wit/proxy.wit", CANONICAL_WASI_HTTP_WIT_FILES[0].1),
      tf("wit/deps/clocks/clocks.wit", CANONICAL_WASI_HTTP_WIT_FILES[1].1),
      tf("wit/deps/io/io.wit", CANONICAL_WASI_HTTP_WIT_FILES[2].1),
    ),
  ),
  (
    "wasi-cloud",
    "Cordis Rust WASI Cloud plugin (cordis:wasi-cloud, wasm32-wasip2, keyvalue/config/logging)",
    common_tpl_files!(
      "wasi-cloud",
      tf("tests/cloud_tests.rs", include_str!("../templates/wasi-cloud/tests/cloud_tests.rs")),
      tf("wit/world.wit", CANONICAL_WASI_CLOUD_WIT_FILES[0].1),
      tf("wit/deps/config-draft/store.wit", CANONICAL_WASI_CLOUD_WIT_FILES[1].1),
      tf("wit/deps/config-rc1/store.wit", CANONICAL_WASI_CLOUD_WIT_FILES[2].1),
      tf("wit/deps/keyvalue-draft/keyvalue.wit", CANONICAL_WASI_CLOUD_WIT_FILES[3].1),
      tf("wit/deps/keyvalue-draft2/keyvalue.wit", CANONICAL_WASI_CLOUD_WIT_FILES[4].1),
      tf("wit/deps/logging-draft/logging.wit", CANONICAL_WASI_CLOUD_WIT_FILES[5].1),
    ),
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
  name
    .trim()
    .bytes()
    .map(|b| b.to_ascii_lowercase())
    .for_each(|b| if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' { out.push(b as char) } else { _ = (!out.is_empty() && !out.ends_with('-')).then(|| out.push('-')) });
  match out.trim_matches(['-', '_']) {
    "" => "cordis-app".into(),
    t if t.as_bytes()[0].is_ascii_digit() => format!("cordis-{t}"),
    t => t.into(),
  }
}
pub fn validate_template_rel_path(p: &str) -> Result<PathBuf, String> {
  let (err, path) = (|| format!("unsafe template path \"{p}\""), Path::new(p));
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
  run_scaffold_with_args_reader(o, a, cwd, &mut std::io::stdin().lock())
}
#[doc(hidden)]
pub fn run_scaffold_with_args_reader<R: BufRead>(o: ScaffoldOptions, a: CreateArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  scaffold_run_inner(&o, &a, cwd, r).err().map_or(0, |e| (eprintln!("{} {e}", if c { "\x1b[1;31merror\x1b[0m" } else { "error" }), 1).1)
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
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_dir_all_nofollow, open_leaf_nofollow_in_dir, step_or_create_dir};
  (|| -> ScaffoldRes {
    match st {
      TargetState::NotFound => _ = create_dir_all_nofollow(r, true)?,
      TargetState::File => {
        let parent = r.parent().filter(|parent| !parent.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let leaf = r.file_name().ok_or("invalid scaffold target path")?;
        let parent_dir = cordis_fs::open_dir_leaf_nofollow(parent)?;
        let _ = open_leaf_nofollow_in_dir(&parent_dir, leaf, SafeOpenOptions::read_only())?;
        parent_dir.remove_file(leaf)?;
        let _ = step_or_create_dir(&parent_dir, leaf, Some(None))?;
      }
      TargetState::NonEmptyDir if !ign => {
        ensure_safe_overwrite_target(r, cwd, p)?;
        let root_dir = cordis_fs::open_dir_leaf_nofollow(r)?;
        for e in root_dir.entries()? {
          let e = e?;
          let name = e.file_name();
          if !name.eq_ignore_ascii_case(".git") {
            let ft = e.file_type()?;
            if ft.is_dir() && !ft.is_symlink() {
              root_dir.remove_dir_all(&name)?;
            } else {
              root_dir.remove_file(&name)?;
            }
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
  use cordis_integrity::fs_confinement::{SafeOpenOptions, create_temp_file, is_eloop, open_leaf_nofollow_in_dir, step_or_create_dir_status};
  use std::sync::atomic::{AtomicU64, Ordering};
  static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);
  let root_dir = cordis_fs::open_dir_leaf_nofollow(root).map_err(|e| if is_eloop(&e) { "refusing symlink target".to_owned() } else { e.to_string() })?;
  let mut log: Vec<(PathBuf, bool)> = Vec::new();
  let res = (|| -> ScaffoldRes {
    let cargo = to_valid_cargo_name(proj);
    let id = cargo.replace('-', "_");
    for f in tpl.files() {
      let rel = validate_template_rel_path(f.path)?;
      let mut cur_dir = root_dir.try_clone()?;
      let mut cur_rel = PathBuf::new();
      for c in rel.parent().into_iter().flat_map(Path::components) {
        if let Component::Normal(comp) = c {
          cur_rel.push(comp);
          let (next_dir, created) = step_or_create_dir_status(&cur_dir, comp, Some(None)).map_err(|e| -> Box<dyn std::error::Error> {
            if is_eloop(&e) {
              "refusing symlinked directory".into()
            } else if e.kind() == std::io::ErrorKind::NotADirectory || e.kind() == std::io::ErrorKind::AlreadyExists {
              "expected directory".into()
            } else {
              e.into()
            }
          })?;
          if created {
            log.push((cur_rel.clone(), true));
          }
          cur_dir = next_dir;
        }
      }
      let leaf = rel.file_name().ok_or("invalid template file path")?;
      let rendered = f.contents.replace("{{project_name}}", &cargo).replace("{{crate_name}}", &id);
      match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::write_create_new()) {
        Ok(mut file) => {
          file.write_all(rendered.as_bytes())?;
          log.push((rel, false));
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => match open_leaf_nofollow_in_dir(&cur_dir, leaf, SafeOpenOptions::read_only()) {
          Ok(_) if ign => continue,
          Ok(_) => {
            let pid = std::process::id();
            let (mut tmp, guard) = create_temp_file(&cur_dir, 16, Some(0o644), true, || format!(".cordis-tpl-{pid}-{}", NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed)))?;
            tmp.write_all(rendered.as_bytes())?;
            drop(tmp);
            guard.commit(leaf, false)?;
            log.push((rel, false));
          }
          Err(err) => {
            if is_eloop(&err) || cur_dir.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
              return Err("refusing symlink".into());
            }
            if ign {
              return Err("expected file".into());
            }
            return Err(err.into());
          }
        },
        Err(e) => return Err(if is_eloop(&e) { "refusing symlink".into() } else { e.into() }),
      }
    }
    Ok(())
  })();
  if res.is_err() {
    for (rel, is_dir) in log.iter().rev() {
      let _ = if *is_dir { root_dir.remove_dir(rel) } else { root_dir.remove_file(rel) };
    }
  }
  res.map_err(|e| e.to_string())
}
fn scaffold_prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<String> {
  (print!("{msg}"), _ = std::io::stdout().flush());
  let mut s = String::new();
  (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
}
fn normalize_target_path(p: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  for c in p.components() {
    match c {
      Component::CurDir => {}
      Component::ParentDir => {
        if matches!(out.components().next_back(), Some(Component::Normal(_))) {
          out.pop();
        } else if !out.has_root() {
          out.push(c);
        }
      }
      _ => out.push(c),
    }
  }
  if out.as_os_str().is_empty() { PathBuf::from(".") } else { out }
}
fn scaffold_run_inner<R: BufRead>(o: &ScaffoldOptions, a: &CreateArgs, cwd: &Path, r: &mut R) -> ScaffoldRes {
  use {BuiltinTemplate::*, TargetState::*};
  ensure(!(a.forced && a.ignore_existing), || "cannot use --force and --ignore-existing together")?;
  let (quiet, c_out) = (o.output.quiet, o.output.color.should_color_stdout());
  let say = |msg: &str| _ = (!quiet).then(|| println!("{msg}"));
  say(&if c_out { format!("\n  \x1b[1;36mcreate {}\x1b[0m  v{}\n", o.name, o.version) } else { format!("\n  create {}  v{}\n", o.name, o.version) });
  let def = format!("{}-app", if o.name.is_empty() { "cordis" } else { &o.name });
  let name = match a.project.as_deref() {
    Some(p) => p.to_owned(),
    None if a.yes => def,
    None => Some(scaffold_prompt(&format!("Project name ({def}): "), "pass name or --yes", r)?.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or(def),
  };
  ensure(!(name.is_empty() || name.bytes().any(|b| b == 0)), || "invalid project name")?;
  let root = normalize_target_path(&if name == "." { cwd.to_path_buf() } else { cwd.join(&name) });
  let (proj, tpl) = (root.file_name().and_then(|s| s.to_str()).unwrap_or(&name), pick_tpl(a, o, r)?);
  let st = match cordis_integrity::fs_confinement::open_path_nofollow(&root) {
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => NotFound,
    Err(e) if cordis_integrity::fs_confinement::is_eloop(&e) || (e.kind() == std::io::ErrorKind::InvalidInput && e.to_string().contains("symlink")) => {
      return Err("refusing symlink target".into());
    }
    Err(e) => return Err(e.into()),
    Ok(cordis_integrity::fs_confinement::PathTarget::Dir(dir)) => {
      if dir.entries()?.any(|e| !e.is_ok_and(|e| e.file_name().eq_ignore_ascii_case(".git"))) {
        NonEmptyDir
      } else {
        EmptyDir
      }
    }
    Ok(cordis_integrity::fs_confinement::PathTarget::File(_)) => File,
  };
  let ign = match st {
    File if a.ignore_existing => return Err("not a directory; --ignore-existing".into()),
    File if a.yes && !a.forced && !a.dry_run => return Err("not a directory; pass --force".into()),
    NonEmptyDir if a.forced => (ensure_safe_overwrite_target(&root, cwd, proj)?, false).1,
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
          "2" | "remove" | "overwrite" | "y" | "yes" => break (ensure_safe_overwrite_target(&root, cwd, proj)?, false).1,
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
    tpl.files().iter().try_for_each(|f| validate_template_rel_path(f.path).map(|_| println!("    - {pre}{sep}{}", f.path)))?;
    a.git.then(|| println!("  Planned git: {}", if git_ok { "git init" } else { "unavailable\n" }));
    return ensure(git_ok, || NO_GIT.into());
  }
  ensure(git_ok, || NO_GIT)?;
  _ = (prepare_dir(&root, cwd, proj, &st, ign)?, say(&format!("  Scaffolding {} project in {proj} ...", tpl.name())), write_template_files(&root, proj, tpl, ign)?);
  let done_label = if c_out { "\x1b[32mDone.\x1b[0m" } else { "Done." };
  say(&format!("  {done_label}\n"));
  if a.git {
    say("  Initializing git repository ...");
    let out = std::process::Command::new("git").arg("init").current_dir(&root).output()?;
    ensure(out.status.success(), || String::from_utf8_lossy(&out.stderr).trim().to_owned())?;
    say(&format!("  {done_label}\n"));
  }
  let false = quiet else { return Ok(()) };
  let cd = root.strip_prefix(cwd).ok().filter(|p| !p.as_os_str().is_empty()).map_or(String::new(), |p| format!("  cd {}\n", p.display()));
  let (id, sk, pk) = (to_valid_cargo_name(proj).replace('-', "_"), DEFAULT_SECRET_KEY_PATH, DEFAULT_PUBLIC_KEY_PATH);
  match tpl {
    RustApp => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
    _ => {
      let (w, extra) = match tpl {
        WasmPlugin => ("", format!("  cordis run --wasm ./target/wasm32-wasip2/release/{id}.wasm --trust-key {pk}\n")),
        _ => (tpl.name(), String::new()),
      };
      let (wit_line, world_arg) = if w.is_empty() { (String::new(), String::new()) } else { (format!("  cordis wit export --world {w} --out ./wit\n"), format!(" --world {w}")) };
      print!(
        "  Next steps:\n\n{cd}  cargo test\n  cordis dev\n  cordis check\n  cordis doctor\n\
         {wit_line}  cordis keygen\n  cordis build --release{world_arg} --sign-key {sk}\n  cordis run --trust-key {pk}\n{extra}\n"
      );
    }
  }
  Ok(())
}
fn pick_tpl<R: BufRead>(a: &CreateArgs, o: &ScaffoldOptions, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  let t = a.template.as_deref().unwrap_or("").trim();
  let true = t.is_empty() else { return BuiltinTemplate::from_name(t).ok_or_else(|| format_unknown_template_error(t).into()) };
  let false = a.yes else { return Ok(BuiltinTemplate::from_name(&o.template).unwrap_or(BuiltinTemplate::RustApp)) };
  println!("Select a template:");
  BUILTIN_TEMPLATES.iter().enumerate().for_each(|(i, &t)| println!("  {}) {:<18} - {}", i + 1, t.name(), t.description()));
  let (eof, msg) = (format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes"), format!("Template [1-{} or name] (rust-app): ", BUILTIN_TEMPLATES.len()));
  loop {
    let raw = scaffold_prompt(&msg, &eof, r)?;
    let t = raw.trim();
    let false = t.is_empty() else { return Ok(BuiltinTemplate::RustApp) };
    if let Some(tpl) = BUILTIN_TEMPLATES.get(t.parse::<usize>().unwrap_or(0).wrapping_sub(1)).copied().or_else(|| BuiltinTemplate::from_name(t)) {
      return Ok(tpl);
    }
    eprintln!("Invalid template selection.");
  }
}
