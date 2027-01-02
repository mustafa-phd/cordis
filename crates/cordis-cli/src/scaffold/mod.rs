mod fs_ops;
mod git_fetch;
mod templates;
mod yaml_merge;

pub use fs_ops::{TargetState, ensure_safe_overwrite_target, prepare_dir, to_valid_cargo_name, validate_template_rel_path, write_template_files};
pub use git_fetch::{fetch_git_template_files_with_bounds, validate_git_ref, validate_git_template_url};
pub use templates::{BUILTIN_TEMPLATES, BuiltinTemplate, PLUGIN_LANGS, PluginLang, TemplateFile, format_unknown_lang_error, format_unknown_template_error};

use crate::cli::CliOutputOptions;
use crate::{DEFAULT_PUBLIC_KEY_PATH, DEFAULT_SECRET_KEY_PATH, SUPPORTED_TEMPLATE_NAMES, ensure};
use fs_ops::{is_nofollow_symlink_err, probe_target_state, write_resolved_template_files, write_template_entries};
use git_fetch::fetch_git_template_files;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write as _};
use std::path::{Path, PathBuf};
use yaml_merge::{merge_plugin_yaml, render_add_yaml_snippet};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateArgs {
  pub dry_run: bool,
  pub forced: bool,
  pub ignore_existing: bool,
  pub git: bool,
  pub template: Option<String>,
  #[serde(default)]
  pub lang: Option<String>,
  #[serde(default)]
  pub from_git: Option<String>,
  #[serde(default)]
  pub branch: Option<String>,
  #[serde(default)]
  pub subdir: Option<String>,
  pub yes: bool,
  pub project: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddArgs {
  pub name: Option<String>,
  pub template: Option<String>,
  #[serde(default)]
  pub lang: Option<String>,
  pub output: Option<String>,
  pub file: Option<String>,
  pub yes: bool,
  pub force: bool,
  pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldOptions {
  pub name: String,
  pub version: String,
  pub template: String,
  #[serde(skip)]
  pub output: CliOutputOptions,
}

impl Default for ScaffoldOptions {
  fn default() -> Self {
    Self { name: "cordis".into(), version: env!("CARGO_PKG_VERSION").into(), template: "rust-app".into(), output: CliOutputOptions::default() }
  }
}

pub(super) type ScaffoldRes<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ADD_PLUGIN_TEMPLATES: &[BuiltinTemplate] = &[BuiltinTemplate::WasmPlugin, BuiltinTemplate::WasiHttp, BuiltinTemplate::WasiCloud, BuiltinTemplate::WasiMessagingHandler];
const ADD_OMITTED_FILES: &[&str] = &["cordis.yml", "rust-toolchain.toml", ".gitignore"];

#[allow(clippy::needless_pass_by_value)]
pub fn run_add_with_args(o: ScaffoldOptions, a: AddArgs, cwd: &Path) -> i32 {
  run_add_with_args_reader(&o, &a, cwd, &mut std::io::stdin().lock())
}

#[doc(hidden)]
pub fn run_add_with_args_reader<R: BufRead>(o: &ScaffoldOptions, a: &AddArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  add_run_inner(o, a, cwd, r).err().map_or(0, |e| (eprintln!("{} {e}", if c { "\x1b[1;31merror\x1b[0m" } else { "error" }), 1).1)
}

#[allow(clippy::needless_pass_by_value)]
pub fn run_scaffold_with_args(o: ScaffoldOptions, a: CreateArgs, cwd: &Path) -> i32 {
  run_scaffold_with_args_reader(&o, &a, cwd, &mut std::io::stdin().lock())
}

#[doc(hidden)]
pub fn run_scaffold_with_args_reader<R: BufRead>(o: &ScaffoldOptions, a: &CreateArgs, cwd: &Path, r: &mut R) -> i32 {
  let c = o.output.color.should_color_stderr();
  scaffold_run_inner(o, a, cwd, r).err().map_or(0, |e| (eprintln!("{} {e}", if c { "\x1b[1;31merror\x1b[0m" } else { "error" }), 1).1)
}

fn scaffold_prompt<R: BufRead>(msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<String> {
  (print!("{msg}"), _ = std::io::stdout().flush());
  let mut s = String::new();
  (r.read_line(&mut s)? > 0).then_some(s).ok_or_else(|| eof.into())
}

fn prompt_template_choice<R: BufRead>(header: &str, choices: &[BuiltinTemplate], default: BuiltinTemplate, msg: &str, eof: &str, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  println!("{header}");
  choices.iter().enumerate().for_each(|(i, &t)| println!("  {}) {:<18} - {}", i + 1, t.name(), t.description()));
  loop {
    let ans = scaffold_prompt(msg, eof, r)?;
    let t = ans.trim();
    if t.is_empty() {
      return Ok(default);
    }
    if let Some(tpl) = choices.get(t.parse::<usize>().unwrap_or(0).wrapping_sub(1)).copied().or_else(|| BuiltinTemplate::from_name(t).filter(|x| choices.contains(x))) {
      return Ok(tpl);
    }
    eprintln!("Invalid template selection.");
  }
}

fn pick_add_tpl<R: BufRead>(a: &AddArgs, r: &mut R) -> ScaffoldRes<BuiltinTemplate> {
  let raw = a.template.as_deref().unwrap_or("").trim();
  if !raw.is_empty() {
    let tpl = BuiltinTemplate::from_name(raw).ok_or_else(|| format_unknown_template_error(raw))?;
    ensure(tpl != BuiltinTemplate::RustApp, || "template \"rust-app\" is for standalone projects; use one of: wasm-plugin, wasi-http, wasi-cloud, wasi-messaging-handler".to_owned())?;
    return Ok(tpl);
  }
  if a.yes {
    return Ok(BuiltinTemplate::WasmPlugin);
  }
  prompt_template_choice(
    "Select a plugin template:",
    ADD_PLUGIN_TEMPLATES,
    BuiltinTemplate::WasmPlugin,
    "Template [1-4 or name] (wasm-plugin): ",
    "pass --template <wasm-plugin|wasi-http|wasi-cloud|wasi-messaging-handler> or --yes",
    r,
  )
}

fn add_run_inner<R: BufRead>(o: &ScaffoldOptions, a: &AddArgs, cwd: &Path, r: &mut R) -> ScaffoldRes {
  use TargetState::*;
  let (quiet, c_out) = (o.output.quiet, o.output.color.should_color_stdout());
  let say = |msg: &str| _ = (!quiet).then(|| println!("{msg}"));
  let manifest_path = if let Some(f) = a.file.as_deref() {
    cordis_fs::resolve_relative_path(cwd, f)
  } else {
    let discovered = PathBuf::from(crate::cli::discover_config_path(cwd));
    if discovered.is_absolute() { discovered } else { cwd.join(&discovered) }
  };
  match cordis_integrity::fs_confinement::open_path_nofollow(&manifest_path) {
    Ok(cordis_integrity::fs_confinement::PathTarget::File(_)) => {}
    Ok(cordis_integrity::fs_confinement::PathTarget::Dir(_)) => return Err(format!("manifest path \"{}\" is a directory", manifest_path.display()).into()),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
      return Err(format!("manifest not found at \"{}\"; run `cordis new` or `cordis init` first, or pass --file <path>", manifest_path.display()).into());
    }
    Err(e) if is_nofollow_symlink_err(&e) => {
      return Err(format!("refusing symlink manifest \"{}\"", manifest_path.display()).into());
    }
    Err(e) => return Err(e.into()),
  }
  let manifest_raw = cordis_fs::read_bounded_string(&manifest_path, crate::MAX_CONFIG_FILE_BYTES)?;
  let parsed = crate::yaml::parse_yaml(&manifest_raw);
  if let Some(err) = parsed.errors.first() {
    return Err(format!("failed to parse {}: {err}", manifest_path.display()).into());
  }
  let cordis_spec::value::ConfigValue::Array(items) = parsed.value else {
    return Err(format!("{} must contain a top-level YAML sequence", manifest_path.display()).into());
  };
  let raw_name = match a.name.as_deref() {
    Some(p) => p.to_owned(),
    None if a.yes => "my-plugin".to_owned(),
    None => Some(scaffold_prompt("Plugin name (my-plugin): ", "pass name or --yes", r)?.trim().to_owned()).filter(|s| !s.is_empty()).unwrap_or_else(|| "my-plugin".to_owned()),
  };
  ensure(!(raw_name.is_empty() || raw_name.bytes().any(|b| b == 0)), || "invalid plugin name")?;
  let cargo = to_valid_cargo_name(&raw_name);
  let crate_name = cargo.replace('-', "_");
  let tpl = pick_add_tpl(a, r)?;
  let lang = match a.lang.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
    Some(raw) => PluginLang::from_name(raw).ok_or_else(|| format_unknown_lang_error(raw))?,
    None => PluginLang::Rust,
  };
  if items.iter().any(|it| it.spec_id() == Some(cargo.as_str())) {
    return Err(format!("plugin id \"{cargo}\" already exists in {}", manifest_path.display()).into());
  }
  let manifest_dir = cordis_fs::parent_dir_or_dot(&manifest_path).to_path_buf();
  let rel_path = match a.output.as_deref() {
    Some(out) => validate_template_rel_path(out)?,
    None => validate_template_rel_path(&format!("plugins/{cargo}"))?,
  };
  let rel_dir = rel_path.to_string_lossy().replace('\\', "/");
  let target_dir = manifest_dir.join(&rel_path);
  let wasm_name = lang.output_wasm_rel(&rel_dir, &crate_name);
  let snippet = render_add_yaml_snippet(tpl, lang, &cargo, &wasm_name, &rel_dir, &items);
  let updated_yaml = merge_plugin_yaml(&manifest_raw, &items, &snippet, &cargo, &wasm_name, &rel_dir)?;
  let st = probe_target_state(&target_dir)?;
  match st {
    File if !a.force && !a.dry_run => return Err(format!("target \"{rel_dir}\" is a file; pass --force to replace").into()),
    NonEmptyDir if !a.force && !a.dry_run => return Err(format!("target directory \"{rel_dir}\" is not empty; pass --force to overwrite").into()),
    NonEmptyDir if a.force => ensure_safe_overwrite_target(&target_dir, &manifest_dir, &rel_dir)?,
    _ => {}
  }
  let tpl_files: Vec<TemplateFile> = lang.template_files(tpl).iter().copied().filter(|f| !ADD_OMITTED_FILES.contains(&f.path)).collect();
  if a.dry_run {
    println!("  Dry run (no files will be modified)\n  Manifest: {}\n  Template: {} (built-in offline)\n  Planned files:", manifest_path.display(), tpl.name());
    tpl_files.iter().try_for_each(|f| validate_template_rel_path(f.path).map(|_| println!("    - {rel_dir}/{}", f.path)))?;
    println!("  Planned cordis.yml entry:\n{snippet}");
    return Ok(());
  }
  let mut created_ancestors: Vec<PathBuf> = Vec::new();
  if matches!(st, NotFound) {
    let mut cur: &Path = &target_dir;
    while cur != manifest_dir && !cur.exists() {
      created_ancestors.push(cur.to_path_buf());
      let Some(p) = cur.parent() else { break };
      cur = p;
    }
  }
  prepare_dir(&target_dir, &manifest_dir, &rel_dir, &st, false)?;
  say(&format!("  Scaffolding {} plugin \"{cargo}\" in {rel_dir} ...", tpl.name()));
  if let Err(e) = write_resolved_template_files(&target_dir, &cargo, &tpl_files, false) {
    for dir in &created_ancestors {
      let _ = std::fs::remove_dir(dir);
    }
    return Err(e.into());
  }
  if let Err(e) = crate::signing::write_file_atomic(&manifest_path, updated_yaml.as_bytes(), "cordis.yml") {
    if matches!(st, NotFound) {
      let _ = std::fs::remove_dir_all(&target_dir);
      for dir in created_ancestors.iter().skip(1) {
        let _ = std::fs::remove_dir(dir);
      }
    } else if matches!(st, EmptyDir) {
      for f in &tpl_files {
        let _ = std::fs::remove_file(target_dir.join(f.path));
      }
    }
    return Err(format!("failed to update {} (rolled back scaffolded plugin): {e}", manifest_path.display()).into());
  }
  let done_label = if c_out { "\x1b[32mDone.\x1b[0m" } else { "Done." };
  say(&format!("  {done_label} Added plugin \"{cargo}\" to {}\n", manifest_path.display()));
  Ok(())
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
  let root = cordis_fs::normalize_lexical_path(&if name == "." { cwd.to_path_buf() } else { cwd.join(&name) });
  let proj = root.file_name().and_then(|s| s.to_str()).unwrap_or(&name);
  enum ResolvedSource {
    Builtin(BuiltinTemplate, PluginLang, &'static [TemplateFile]),
    Git(String, Vec<(String, Vec<u8>, bool)>),
  }
  let source = if let Some(git_url) = a.from_git.as_deref() {
    ensure(a.template.is_none(), || "cannot use `--from-git` and `--template` together")?;
    ensure(a.lang.is_none(), || "cannot use `--from-git` and `--lang` together")?;
    let files = fetch_git_template_files(git_url, a.branch.as_deref(), a.subdir.as_deref())?;
    ResolvedSource::Git(git_url.trim().to_owned(), files)
  } else {
    ensure(a.branch.is_none() && a.subdir.is_none(), || "`--branch` and `--subdir` require `--from-git <url>`")?;
    let tpl = pick_tpl(a, o, r)?;
    let lang = match a.lang.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
      Some(raw) => PluginLang::from_name(raw).ok_or_else(|| format_unknown_lang_error(raw))?,
      None => PluginLang::Rust,
    };
    ensure(lang == PluginLang::Rust || tpl != RustApp, || {
      format!("--lang \"{}\" is not supported with `--template rust-app`; use wasm-plugin, wasi-http, wasi-cloud, or wasi-messaging-handler", lang.name())
    })?;
    ResolvedSource::Builtin(tpl, lang, lang.template_files(tpl))
  };
  let st = probe_target_state(&root)?;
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
    let (pre, sep) = if name == "." { ("", "") } else { (proj, "/") };
    match &source {
      ResolvedSource::Builtin(tpl, _, tpl_files) => {
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {} (built-in offline)\n  Planned files:", tpl.name());
        tpl_files.iter().try_for_each(|f| validate_template_rel_path(f.path).map(|_| println!("    - {pre}{sep}{}", f.path)))?;
      }
      ResolvedSource::Git(url, files) => {
        println!("  Dry run (no files will be modified)\n  Target action: {act} \"{proj}\"\n  Template: {url} (git)\n  Planned files:");
        files.iter().try_for_each(|(p, _, _)| validate_template_rel_path(p).map(|_| println!("    - {pre}{sep}{p}")))?;
      }
    }
    a.git.then(|| println!("  Planned git: {}", if git_ok { "git init" } else { "unavailable\n" }));
    return ensure(git_ok, || NO_GIT.into());
  }
  ensure(git_ok, || NO_GIT)?;
  prepare_dir(&root, cwd, proj, &st, ign)?;
  match &source {
    ResolvedSource::Builtin(tpl, _, tpl_files) => {
      say(&format!("  Scaffolding {} project in {proj} ...", tpl.name()));
      write_resolved_template_files(&root, proj, tpl_files, ign)?;
    }
    ResolvedSource::Git(url, files) => {
      say(&format!("  Scaffolding project in {proj} from {url} ..."));
      write_template_entries(&root, proj, files.iter().map(|(p, b, r)| (p.as_str(), b.as_slice(), *r)), ign)?;
    }
  }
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
  match source {
    ResolvedSource::Git(_, _) => print!("  Next steps:\n\n{cd}  cordis check\n  cordis doctor\n  cordis run\n\n"),
    ResolvedSource::Builtin(RustApp, _, _) => print!("  You can build and run it with:\n\n{cd}  cargo check\n  cargo test\n  cargo run\n  cordis check\n  cordis doctor\n  cordis run\n\n"),
    ResolvedSource::Builtin(_, lang, _) if lang != PluginLang::Rust => {
      print!("  Next steps:\n\n{cd}  cordis check\n  cordis dev\n  cordis doctor\n  cordis keygen\n  cordis build --sign-key {sk}\n  cordis run --trust-key {pk}\n\n")
    }
    ResolvedSource::Builtin(tpl, _, _) => {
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
  let (eof, msg) = (format!("pass --template <{SUPPORTED_TEMPLATE_NAMES}> or --yes"), format!("Template [1-{} or name] (rust-app): ", BUILTIN_TEMPLATES.len()));
  prompt_template_choice("Select a template:", BUILTIN_TEMPLATES, BuiltinTemplate::RustApp, &msg, &eof, r)
}
