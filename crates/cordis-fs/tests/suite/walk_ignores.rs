use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, MemoryFs, WalkOptions};
use futures_util::StreamExt;
use std::sync::Arc;

fn mem_fs() -> Fs {
  let fs = Fs::new();
  fs.mount("memory:", Arc::new(MemoryFs::new())).unwrap().detach();
  fs
}

async fn write_files(fs: &Fs, files: &[(&str, &str)]) {
  for &(url, content) in files {
    if let Some((parent, _)) = url.rsplit_once('/')
      && parent.len() > "memory://".len()
    {
      let _ = fs.mkdir_all(format!("{parent}/")).await;
    }
    fs.write_file(url, content).await.unwrap();
  }
}

async fn collect_walk_rels(fs: &Fs, root: &str, opts: WalkOptions) -> Vec<String> {
  fs.walk_with(root, opts).map(Result::unwrap).map(|e| e.relative_path).collect().await
}

#[tokio::test]
async fn walk_options_defaults_serde_and_custom_filename_validation() {
  let def = WalkOptions::default();
  assert!(!def.parents);
  assert!(!def.git_exclude);
  assert!(!def.ignore);
  assert!(def.custom_ignore_filenames.is_empty());

  // Legacy JSON without the new fields must deserialize cleanly with defaults.
  let legacy: WalkOptions = serde_json::from_str(r#"{"gitignore":true,"ignore_hidden":true}"#).unwrap();
  assert!(legacy.gitignore);
  assert!(legacy.ignore_hidden);
  assert!(!legacy.parents);
  assert!(!legacy.git_exclude);
  assert!(!legacy.ignore);
  assert!(legacy.custom_ignore_filenames.is_empty());

  let fs = mem_fs();
  fs.mkdir_all("memory:///val/").await.unwrap();
  for bad in ["", ".", "..", "../.ignore", "a/b", r"a\b", "bad\0name"] {
    let opts = WalkOptions::default().add_custom_ignore_filename(bad);
    let results: Vec<_> = fs.walk_with("memory:///val/", opts).collect().await;
    assert_eq!(results.len(), 1, "expected single error for bad filename {bad:?}");
    let err = results[0].as_ref().expect_err("expected error for invalid custom ignore filename");
    assert_eq!(err.code, FsErrorCode::InvalidPath, "unexpected error code for {bad:?}: {err}");
  }
}

#[tokio::test]
async fn memory_walk_parent_ignores_git_exclude_and_precedence() {
  let fs = mem_fs();
  write_files(
    &fs,
    &[
      // Lowest precedence: .git/info/exclude at repo root.
      ("memory:///repo/.git/info/exclude", "*.log\n*.ex\npackages/app/ex_anchored.txt\n"),
      // Outermost ancestor: repo/.gitignore, .ignore, .custom1, .custom2
      ("memory:///repo/.gitignore", "!keep.log\n*.gen\n/packages/app/anchored_drop.rs\n/packages/app/anchored_negated.rs\ntarget/\n"),
      ("memory:///repo/.ignore", "!keep.gen\n*.ign\n"),
      ("memory:///repo/.custom1", "!keep.ign\n*.c1\n"),
      ("memory:///repo/.custom2", "!keep.c1\n*.c2\n"),
      // Innermost ancestor: repo/packages/.gitignore
      ("memory:///repo/packages/.gitignore", "app/pkg_anchored.txt\n!pkg_keep.ex\n"),
      // Walk root: repo/packages/app/.gitignore
      ("memory:///repo/packages/app/.gitignore", "!/anchored_negated.rs\n"),
      // Files inside repo/packages/app/
      ("memory:///repo/packages/app/src/main.rs", "fn main() {}"),
      ("memory:///repo/packages/app/drop.log", "ignored by git/info/exclude"),
      ("memory:///repo/packages/app/keep.log", "unignored by repo/.gitignore"),
      ("memory:///repo/packages/app/drop.ex", "ignored by git/info/exclude"),
      ("memory:///repo/packages/app/pkg_keep.ex", "unignored by packages/.gitignore"),
      ("memory:///repo/packages/app/ex_anchored.txt", "ignored by anchored git/info/exclude"),
      ("memory:///repo/packages/app/drop.gen", "ignored by repo/.gitignore"),
      ("memory:///repo/packages/app/keep.gen", "unignored by repo/.ignore"),
      ("memory:///repo/packages/app/drop.ign", "ignored by repo/.ignore"),
      ("memory:///repo/packages/app/keep.ign", "unignored by repo/.custom1"),
      ("memory:///repo/packages/app/drop.c1", "ignored by repo/.custom1"),
      ("memory:///repo/packages/app/keep.c1", "unignored by repo/.custom2"),
      ("memory:///repo/packages/app/drop.c2", "ignored by repo/.custom2"),
      ("memory:///repo/packages/app/anchored_drop.rs", "ignored by anchored repo/.gitignore"),
      ("memory:///repo/packages/app/anchored_negated.rs", "unignored by app/.gitignore"),
      ("memory:///repo/packages/app/pkg_anchored.txt", "ignored by anchored packages/.gitignore"),
      ("memory:///repo/packages/app/target/out.o", "ignored dir"),
    ],
  )
  .await;

  let full_opts = WalkOptions::default().ignore_hidden(true).gitignore(true).parents(true).git_exclude(true).ignore(true).custom_ignore_filenames([".custom1", ".custom2"]);
  let rels = collect_walk_rels(&fs, "memory:///repo/packages/app/", full_opts).await;

  for expected in ["src", "src/main.rs", "keep.log", "pkg_keep.ex", "keep.gen", "keep.ign", "keep.c1", "anchored_negated.rs"] {
    assert!(rels.iter().any(|p| p == expected), "expected {expected:?} in memory walk, got {rels:?}");
  }
  for skipped in ["drop.log", "drop.ex", "ex_anchored.txt", "drop.gen", "drop.ign", "drop.c1", "drop.c2", "anchored_drop.rs", "pkg_anchored.txt", "target", "target/out.o"] {
    assert!(!rels.iter().any(|p| p == skipped), "expected {skipped:?} to be ignored in memory walk, got {rels:?}");
  }

  // With parents(false), parent .gitignore is not loaded, while git_exclude(true) still loads .git/info/exclude.
  let no_parents = WalkOptions::default().ignore_hidden(true).gitignore(true).parents(false).git_exclude(true);
  let rels_np = collect_walk_rels(&fs, "memory:///repo/packages/app/", no_parents).await;
  assert!(!rels_np.iter().any(|p| p == "drop.log" || p == "keep.log"), "git_exclude should ignore *.log when parents=false: {rels_np:?}");
  assert!(rels_np.iter().any(|p| p == "anchored_drop.rs" && rels_np.iter().any(|q| q == "drop.gen")), "parent .gitignore must not apply when parents=false: {rels_np:?}");

  // Gitdir file stops upward .git discovery at the first .git file.
  write_files(
    &fs,
    &[
      ("memory:///outer/.git/info/exclude", "*.outer\n"),
      ("memory:///outer/wt/.git", "gitdir: ../real_gitdir\n"),
      ("memory:///outer/real_gitdir/info/exclude", "*.wt\n"),
      ("memory:///outer/wt/sub/keep.outer", "must not be ignored by outer repo"),
      ("memory:///outer/wt/sub/drop.wt", "ignored by gitdir worktree exclude"),
    ],
  )
  .await;
  let wt_rels = collect_walk_rels(&fs, "memory:///outer/wt/sub/", WalkOptions::default().ignore_hidden(true).git_exclude(true)).await;
  assert!(wt_rels.iter().any(|p| p == "keep.outer"), "gitdir file must stop upward .git discovery: {wt_rels:?}");
  assert!(!wt_rels.iter().any(|p| p == "drop.wt"), "gitdir worktree info/exclude must be applied: {wt_rels:?}");

  // FsPolicy restricts ancestor ignore reads to the permitted prefix.
  let restricted = fs.with_intercept(FsIntercept::allow("memory:///repo/packages/", FsPermissionSet::READ)).unwrap();
  let pol_rels = collect_walk_rels(&restricted, "memory:///repo/packages/app/", WalkOptions::default().ignore_hidden(true).gitignore(true).parents(true).git_exclude(true)).await;
  assert!(pol_rels.iter().any(|p| p == "drop.gen" && pol_rels.iter().any(|q| q == "drop.log")), "policy must block reading repo/.gitignore and repo/.git/info/exclude: {pol_rels:?}");
  assert!(!pol_rels.iter().any(|p| p == "pkg_anchored.txt"), "permitted ancestor packages/.gitignore must still apply: {pol_rels:?}");
}

#[tokio::test]
async fn composite_fs_walk_parent_ignores_and_precedence() {
  let fs = Fs::new();
  let main_mem = Arc::new(MemoryFs::new());
  let sub_mem = Arc::new(MemoryFs::new());
  fs.mount("memory:///", main_mem).unwrap().detach();
  fs.mkdir_all("memory:///repo/packages/app/submount/").await.unwrap();
  fs.mount("memory:///repo/packages/app/submount/", sub_mem).unwrap().detach();

  write_files(
    &fs,
    &[
      ("memory:///repo/.git/info/exclude", "*.ex\n"),
      ("memory:///repo/.gitignore", "!keep.ex\n*.tmp\n/packages/app/top_drop.rs\n"),
      ("memory:///repo/.ignore", "!keep.tmp\n*.ign\n"),
      ("memory:///repo/.cordisignore", "!keep.ign\n*.cordis\n"),
      ("memory:///repo/packages/app/keep.ex", "ok"),
      ("memory:///repo/packages/app/drop.ex", "drop"),
      ("memory:///repo/packages/app/keep.tmp", "ok"),
      ("memory:///repo/packages/app/drop.tmp", "drop"),
      ("memory:///repo/packages/app/keep.ign", "ok"),
      ("memory:///repo/packages/app/drop.ign", "drop"),
      ("memory:///repo/packages/app/drop.cordis", "drop"),
      ("memory:///repo/packages/app/top_drop.rs", "drop"),
      ("memory:///repo/packages/app/submount/inside.rs", "ok"),
      ("memory:///repo/packages/app/submount/inside.cordis", "drop"),
    ],
  )
  .await;

  let opts = WalkOptions::default().ignore_hidden(true).gitignore(true).parents(true).git_exclude(true).ignore(true).add_custom_ignore_filename(".cordisignore");
  let rels = collect_walk_rels(&fs, "memory:///repo/packages/app/", opts).await;

  for expected in ["keep.ex", "keep.tmp", "keep.ign", "submount", "submount/inside.rs"] {
    assert!(rels.iter().any(|p| p == expected), "expected {expected:?} in composite Fs walk, got {rels:?}");
  }
  for skipped in ["drop.ex", "drop.tmp", "drop.ign", "drop.cordis", "top_drop.rs", "submount/inside.cordis"] {
    assert!(!rels.iter().any(|p| p == skipped), "expected {skipped:?} to be ignored in composite Fs walk, got {rels:?}");
  }
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_walk_parent_ignores_git_exclude_confinement_and_leaf_glob() {
  let _hub_guard = crate::common::watch_hub_lock().read().await;
  use crate::common::{TestDir, confined_local_fs, local_fs};
  use cordis_fs::LocalFs;

  let dir = TestDir::new("local-walk-parent-ignores");
  // Outer repo above confinement boundary.
  dir.write(".git/info/exclude", "*.outer_ex\n");
  dir.write(".gitignore", "*.outer_gi\n");

  // Confined workspace root inside dir.
  dir.write("ws/.git/info/exclude", "*.log\n*.ex\npackages/app/ex_anchored.txt\n");
  dir.write("ws/.gitignore", "!keep.log\n*.gen\n/packages/app/anchored_drop.rs\ntarget/\n");
  dir.write("ws/.ignore", "!keep.gen\n*.ign\n");
  dir.write("ws/.cordisignore", "!keep.ign\n*.cordis\n");
  dir.write("ws/packages/.gitignore", "app/pkg_anchored.txt\n!pkg_keep.ex\n");
  dir.write("ws/packages/app/.cordisignore", "*.rs_drop\n");
  dir.write("ws/packages/app/src/main.rs", "fn main() {}");
  dir.write("ws/packages/app/src/skip.cordis", "ignored");
  dir.write("ws/packages/app/src/drop.ign", "ignored");
  dir.write("ws/packages/app/drop.log", "ignored");
  dir.write("ws/packages/app/keep.log", "kept");
  dir.write("ws/packages/app/drop.ex", "ignored");
  dir.write("ws/packages/app/pkg_keep.ex", "kept");
  dir.write("ws/packages/app/ex_anchored.txt", "ignored");
  dir.write("ws/packages/app/drop.gen", "ignored");
  dir.write("ws/packages/app/keep.gen", "kept");
  dir.write("ws/packages/app/keep.ign", "kept");
  dir.write("ws/packages/app/drop.cordis", "ignored");
  dir.write("ws/packages/app/anchored_drop.rs", "ignored");
  dir.write("ws/packages/app/pkg_anchored.txt", "ignored");
  dir.write("ws/packages/app/target/artifact.rs", "ignored dir");
  dir.write("ws/packages/app/outer_file.outer_gi", "outside confinement");
  dir.write("ws/packages/app/outer_file.outer_ex", "outside confinement");

  let app_url = dir.url("ws/packages/app/");
  let opts = WalkOptions::default().ignore_hidden(true).gitignore(true).parents(true).git_exclude(true).ignore(true).add_custom_ignore_filename(".cordisignore");

  // 1. Confined via FsPolicy + LocalFs::confined: stops at ws/, never reads dir/.gitignore or dir/.git/info/exclude.
  let policy_fs = confined_local_fs(&dir.url("ws/"), FsPermissionSet::READ);
  let direct_conf_fs = Fs::new();
  direct_conf_fs.mount("file:", Arc::new(LocalFs::confined(dir.join("ws")))).unwrap().detach();

  for client in [&policy_fs, &direct_conf_fs] {
    let rels: Vec<_> = client.walk_with(&app_url, opts.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;
    for expected in ["src", "src/main.rs", "keep.log", "pkg_keep.ex", "keep.gen", "keep.ign", "outer_file.outer_gi", "outer_file.outer_ex"] {
      assert!(rels.iter().any(|p| p == expected), "expected {expected:?} in confined local walk, got {rels:?}");
    }
    for skipped in ["drop.log", "drop.ex", "ex_anchored.txt", "drop.gen", "src/drop.ign", "drop.cordis", "src/skip.cordis", "anchored_drop.rs", "pkg_anchored.txt", "target", "target/artifact.rs"] {
      assert!(!rels.iter().any(|p| p == skipped), "expected {skipped:?} to be ignored in confined local walk, got {rels:?}");
    }
  }

  // 2. Unconfined walk DOES see dir/.gitignore (outer_file.outer_gi ignored), while .git/info/exclude stops at ws/.git (outer_file.outer_ex kept).
  let unconf = local_fs();
  let unconf_rels: Vec<_> = unconf.walk_with(&app_url, opts.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;
  assert!(!unconf_rels.iter().any(|p| p == "outer_file.outer_gi"), "unconfined walk should read ancestor dir/.gitignore: {unconf_rels:?}");
  assert!(unconf_rels.iter().any(|p| p == "outer_file.outer_ex"), "ws/.git must stop upward .git/info/exclude discovery: {unconf_rels:?}");

  // 3. glob_with with leaf matcher (*.rs) retains .ignore and custom ignore files inside visited directories.
  dir.write("ws/packages/app/src/.ignore", "ignored_by_dot_ignore.rs\n");
  dir.write("ws/packages/app/src/.cordisignore", "ignored_by_custom.rs\n");
  dir.write("ws/packages/app/src/ignored_by_dot_ignore.rs", "drop");
  dir.write("ws/packages/app/src/ignored_by_custom.rs", "drop");

  let glob_rels: Vec<_> = policy_fs.glob_with(&app_url, ["**/*.rs"], opts.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;
  assert_eq!(glob_rels, vec!["src/main.rs".to_owned()], "leaf glob must retain .ignore and .cordisignore: {glob_rels:?}");

  // 4. Local gitdir file support (stopping at first .git file, and respecting confinement).
  dir.write("worktree_root/.git/info/exclude", "*.outer_wt\n");
  dir.write("worktree_root/real_git/info/exclude", "*.wt_drop\n");
  dir.write("worktree_root/wt/.git", "gitdir: ../real_git\n");
  dir.write("worktree_root/wt/sub/keep.outer_wt", "kept");
  dir.write("worktree_root/wt/sub/drop.wt_drop", "dropped");
  let wt_rels: Vec<_> = unconf.walk_with(dir.url("worktree_root/wt/sub/"), WalkOptions::default().ignore_hidden(true).git_exclude(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;
  assert_eq!(wt_rels, vec!["keep.outer_wt".to_owned()], "local gitdir file must apply its exclude and stop upward search: {wt_rels:?}");
}

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
#[tokio::test]
async fn walk_git_global_respects_core_excludes_file_xdg_precedence_and_confinement() {
  use crate::common::TestDir;

  let exe = std::env::current_exe().unwrap();
  let dir = TestDir::new("walk-git-global");
  dir.write("home/.config/git/ignore", "*.xdg\n");
  dir.write("home/custom_global_ignore", "*.glob\nkeep_neg.glob\n");
  dir.write("home/.gitconfig", "[core]\n\texcludesFile = ~/custom_global_ignore # inline comment\n");
  dir.write("empty_cfg", "[core]\n\texcludesFile = \"\"\n");

  dir.write("repo/.gitignore", "!keep_neg.glob\n");
  dir.write("repo/drop.glob", "ignored globally");
  dir.write("repo/keep_neg.glob", "re-included by repo .gitignore");
  dir.write("repo/drop.xdg", "ignored by xdg");
  dir.write("repo/keep.txt", "always kept");

  let run_child = |mode: &str, extra_envs: &[(&str, &std::path::Path)]| {
    let mut cmd = std::process::Command::new(&exe);
    cmd
      .args(["--exact", "walk_ignores::walk_git_global_child_helper", "--ignored", "--nocapture"])
      .env("CORDIS_GIT_GLOBAL_TEST_MODE", mode)
      .env("CORDIS_GIT_GLOBAL_TEST_REPO", dir.join("repo"))
      .env_remove("GIT_CONFIG_GLOBAL")
      .env_remove("XDG_CONFIG_HOME")
      .env("HOME", dir.join("home"));
    for (k, v) in extra_envs {
      cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "child mode={mode} failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  };

  // 1. Default HOME/.gitconfig core.excludesFile with ~/ expansion + repo .gitignore negation + confinement isolation.
  run_child("gitconfig", &[]);
  // 2. GIT_CONFIG_GLOBAL pointing to empty excludesFile disables global ignore fallback.
  run_child("disabled", &[("GIT_CONFIG_GLOBAL", &dir.join("empty_cfg"))]);
  // 3. GIT_CONFIG_GLOBAL="" (no excludesFile configured) falls back to XDG_CONFIG_HOME/git/ignore.
  run_child("xdg", &[("GIT_CONFIG_GLOBAL", std::path::Path::new("")), ("XDG_CONFIG_HOME", &dir.join("home/.config"))]);
}

#[cfg(all(feature = "local", not(target_arch = "wasm32")))]
#[tokio::test]
#[ignore = "invoked by walk_git_global_respects_core_excludes_file_xdg_precedence_and_confinement"]
async fn walk_git_global_child_helper() {
  use crate::common::{confined_local_fs, local_fs};
  use cordis_fs::LocalFs;
  use url::Url;

  let mode = std::env::var("CORDIS_GIT_GLOBAL_TEST_MODE").unwrap();
  let repo = std::path::PathBuf::from(std::env::var("CORDIS_GIT_GLOBAL_TEST_REPO").unwrap());
  let repo_url = Url::from_directory_path(&repo).unwrap();
  let unconf = local_fs();

  let opts_global = WalkOptions::default().ignore_hidden(true).gitignore(true).git_global(true);
  let rels: Vec<_> = unconf.walk_with(&repo_url, opts_global.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;

  match mode.as_str() {
    "gitconfig" => {
      assert!(!rels.iter().any(|p| p == "drop.glob"), "core.excludesFile must ignore drop.glob: {rels:?}");
      assert!(rels.iter().any(|p| p == "keep_neg.glob"), "repo .gitignore negation must override global ignore: {rels:?}");
      assert!(rels.iter().any(|p| p == "drop.xdg"), "explicit core.excludesFile overrides default xdg ignore: {rels:?}");
      assert!(rels.iter().any(|p| p == "keep.txt"));

      // Default (git_global: false) must NOT apply global ignore.
      let default_rels: Vec<_> = unconf.walk_with(&repo_url, WalkOptions::default().ignore_hidden(true).gitignore(true)).map(Result::unwrap).map(|e| e.relative_path).collect().await;
      assert!(default_rels.iter().any(|p| p == "drop.glob"), "git_global defaults to false: {default_rels:?}");

      // Confined walks (both LocalFs::confined and FsPolicy) must NEVER read global gitignore outside confinement.
      let policy_fs = confined_local_fs(&repo_url, FsPermissionSet::READ);
      let direct_conf = Fs::new();
      direct_conf.mount("file:", Arc::new(LocalFs::confined(&repo))).unwrap().detach();
      for client in [&policy_fs, &direct_conf] {
        let conf_rels: Vec<_> = client.walk_with(&repo_url, opts_global.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;
        assert!(conf_rels.iter().any(|p| p == "drop.glob"), "confined walk must not read outside global gitignore: {conf_rels:?}");
      }
    }
    "disabled" => {
      assert!(rels.iter().any(|p| p == "drop.glob"), "empty excludesFile disables global ignore: {rels:?}");
      assert!(rels.iter().any(|p| p == "drop.xdg"), "empty excludesFile disables xdg fallback: {rels:?}");
    }
    "xdg" => {
      assert!(!rels.iter().any(|p| p == "drop.xdg"), "XDG_CONFIG_HOME/git/ignore must ignore drop.xdg: {rels:?}");
      assert!(rels.iter().any(|p| p == "drop.glob"), "xdg fallback must not read custom_global_ignore: {rels:?}");
    }
    other => panic!("unexpected mode: {other}"),
  }
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
async fn walk_git_global_security_confinement_symlink_and_fifo() {
  use crate::common::{TestDir, create_fifo};

  let exe = std::env::current_exe().unwrap();
  let dir = TestDir::new("walk-git-global-sec");
  dir.write("repo/keep.txt", "kept");
  dir.write("repo/drop.glob", "target");
  dir.write("repo/in_repo_global_ignore", "*.glob\n");

  // Host gitconfig outside confinement pointing core.excludesFile inside the confined repo.
  dir.write("outside/redirect.gitconfig", format!("[core]\n\texcludesFile = {}\n", dir.join("repo/in_repo_global_ignore").display()));
  // Real gitconfig + symlink to gitconfig.
  dir.write("outside/real.gitconfig", format!("[core]\n\texcludesFile = {}\n", dir.join("outside/real_ignore").display()));
  dir.write("outside/real_ignore", "*.glob\n");
  dir.symlink(dir.join("outside/real.gitconfig"), "outside/symlink.gitconfig");
  // Real gitconfig whose excludesFile is a symlink or FIFO.
  dir.symlink(dir.join("outside/real_ignore"), "outside/symlink_ignore");
  dir.write("outside/cfg_sym_ignore.gitconfig", format!("[core]\n\texcludesFile = {}\n", dir.join("outside/symlink_ignore").display()));
  let cfg_fifo = dir.join("outside/config.fifo");
  let ignore_fifo = dir.join("outside/ignore.fifo");
  create_fifo(&cfg_fifo);
  create_fifo(&ignore_fifo);
  dir.write("outside/cfg_fifo_ignore.gitconfig", format!("[core]\n\texcludesFile = {}\n", ignore_fifo.display()));

  let run_child = |mode: &str, git_cfg: &std::path::Path| {
    let out = std::process::Command::new(&exe)
      .args(["--exact", "walk_ignores::walk_git_global_security_child_helper", "--ignored", "--nocapture"])
      .env("CORDIS_GIT_GLOBAL_SEC_MODE", mode)
      .env("CORDIS_GIT_GLOBAL_SEC_REPO", dir.join("repo"))
      .env("GIT_CONFIG_GLOBAL", git_cfg)
      .env_remove("XDG_CONFIG_HOME")
      .env("HOME", dir.join("outside/empty_home"))
      .output()
      .unwrap();
    assert!(out.status.success(), "child mode={mode} failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
  };

  // 1. Confined walks & non-host FsWalkBackend must not open host FIFO or host redirect gitconfig.
  run_child("confined", &cfg_fifo);
  run_child("confined", &dir.join("outside/redirect.gitconfig"));

  // 2. Unconfined walks must not follow symlinked gitconfig/gitignore and must not block on FIFOs.
  run_child("unconfined_safe", &dir.join("outside/symlink.gitconfig"));
  run_child("unconfined_safe", &cfg_fifo);
  run_child("unconfined_safe", &dir.join("outside/cfg_sym_ignore.gitconfig"));
  run_child("unconfined_safe", &dir.join("outside/cfg_fifo_ignore.gitconfig"));
}

#[cfg(all(feature = "local", unix))]
#[tokio::test]
#[ignore = "invoked by walk_git_global_security_confinement_symlink_and_fifo"]
async fn walk_git_global_security_child_helper() {
  use crate::common::{confined_local_fs, local_fs};
  use cordis_fs::LocalFs;
  use url::Url;

  let mode = std::env::var("CORDIS_GIT_GLOBAL_SEC_MODE").unwrap();
  let repo = std::path::PathBuf::from(std::env::var("CORDIS_GIT_GLOBAL_SEC_REPO").unwrap());
  let repo_url = Url::from_directory_path(&repo).unwrap();
  let opts = WalkOptions::default().ignore_hidden(true).gitignore(true).git_global(true);

  match mode.as_str() {
    "confined" => {
      let policy_fs = confined_local_fs(&repo_url, FsPermissionSet::READ);
      let direct_conf = Fs::new();
      direct_conf.mount("file:", Arc::new(LocalFs::confined(&repo))).unwrap().detach();

      // Confined LocalFs with a submount forces FsWalkBackend instead of LocalWalkBackend.
      let submount_conf = Fs::new();
      submount_conf.mount("file:", Arc::new(LocalFs::confined(&repo))).unwrap().detach();
      let sub_url = repo_url.join("virtual_sub/").unwrap();
      submount_conf.mount(sub_url.as_str(), Arc::new(MemoryFs::new())).unwrap().detach();

      // Non-host MemoryFs mounted at file: also uses FsWalkBackend.
      let mem_file_fs = Fs::new();
      mem_file_fs.mount("file:", Arc::new(MemoryFs::new())).unwrap().detach();
      mem_file_fs.mkdir_all(repo_url.as_str()).await.unwrap();
      mem_file_fs.write_file(repo_url.join("drop.glob").unwrap().as_str(), "mem").await.unwrap();

      for (label, client) in [("policy", &policy_fs), ("direct_conf", &direct_conf), ("submount_conf", &submount_conf), ("mem_file", &mem_file_fs)] {
        let rels: Vec<_> = client.walk_with(&repo_url, opts.clone()).map(Result::unwrap).map(|e| e.relative_path).collect().await;
        assert!(rels.iter().any(|p| p == "drop.glob"), "{label} walk must not read host git config outside confinement: {rels:?}");
      }
    }
    "unconfined_safe" => {
      let unconf = local_fs();
      let rels: Vec<_> = unconf.walk_with(&repo_url, opts).map(Result::unwrap).map(|e| e.relative_path).collect().await;
      assert!(rels.iter().any(|p| p == "drop.glob"), "unconfined walk must reject symlink/FIFO gitconfig and gitignore: {rels:?}");
    }
    other => panic!("unexpected mode: {other}"),
  }
}

#[tokio::test]
async fn fs_walk_backend_rejects_oversized_ignore_files_without_full_read() {
  use cordis_fs::{BoxFuture, Capabilities, DirEntry, EntryType, FsError, FsProvider, FsResult, OpContext, ReadOptions, ReadResult, Stats, SupportedOps};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use url::Url;

  const MAX_IGNORE: usize = 256 * 1024;
  const CHUNK_SIZE: usize = 64 * 1024;
  const OVERSIZED_LEN: usize = 1024 * 1024;

  struct BoundedIgnoreTestProvider {
    ignore_size: usize,
    reported_size: u64,
    read_calls: Arc<AtomicUsize>,
    bytes_emitted: Arc<AtomicUsize>,
  }

  impl FsProvider for BoundedIgnoreTestProvider {
    fn capabilities(&self) -> Capabilities {
      Capabilities::default()
    }
    fn supported_ops(&self) -> SupportedOps {
      SupportedOps { read: true, stat: true, readdir: true, ..SupportedOps::default() }
    }
    fn stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
      let reported_size = self.reported_size;
      let make_stats = |entry_type, size| Stats { entry_type, size, mtime_ms: 0, atime_ms: None, birthtime_ms: None, mode: None, version: None, dev: None, ino: None };
      Box::pin(async move {
        let p = url.path();
        if p == "/tree" || p == "/tree/" {
          Ok(make_stats(EntryType::Directory, 0))
        } else if p == "/tree/.gitignore" {
          Ok(make_stats(EntryType::File, reported_size))
        } else if p == "/tree/keep.drop" {
          Ok(make_stats(EntryType::File, 4))
        } else {
          Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))
        }
      })
    }
    fn readdir_all(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
      Box::pin(async move {
        if url.path() == "/tree/" {
          Ok(vec![DirEntry { name: ".gitignore".into(), entry_type: EntryType::File }, DirEntry { name: "keep.drop".into(), entry_type: EntryType::File }])
        } else {
          Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))
        }
      })
    }
    fn read(&self, url: Url, _opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
      let total = self.ignore_size;
      let read_calls = Arc::clone(&self.read_calls);
      let bytes_emitted = Arc::clone(&self.bytes_emitted);
      Box::pin(async move {
        if url.path() != "/tree/.gitignore" {
          return Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"));
        }
        read_calls.fetch_add(1, Ordering::SeqCst);
        let stream = futures_util::stream::unfold(0usize, move |sent| {
          let bytes_emitted = Arc::clone(&bytes_emitted);
          async move {
            if sent >= total {
              return None;
            }
            let len = (total - sent).min(CHUNK_SIZE);
            let mut chunk = vec![b'#'; len];
            if sent == 0 {
              let rule = b"*.drop\n";
              let n = rule.len().min(len);
              chunk[..n].copy_from_slice(&rule[..n]);
            }
            bytes_emitted.fetch_add(len, Ordering::SeqCst);
            Some((Ok(chunk), sent + len))
          }
        });
        Ok(ReadResult { stream: Box::pin(stream), version: None })
      })
    }
  }

  let opts = WalkOptions::default().ignore_hidden(true).gitignore(true);

  // 1. Oversized ignore file where lstat reports true size -> rejected before opening/reading.
  let read_calls_a = Arc::new(AtomicUsize::new(0));
  let bytes_a = Arc::new(AtomicUsize::new(0));
  let fs_a = Fs::new();
  fs_a
    .mount(
      "custom:",
      Arc::new(BoundedIgnoreTestProvider { ignore_size: OVERSIZED_LEN, reported_size: OVERSIZED_LEN as u64, read_calls: Arc::clone(&read_calls_a), bytes_emitted: Arc::clone(&bytes_a) }),
    )
    .unwrap()
    .detach();
  let rels_a = collect_walk_rels(&fs_a, "custom:///tree/", opts.clone()).await;
  assert_eq!(rels_a, vec!["keep.drop".to_owned()], "oversized .gitignore must be skipped");
  assert_eq!(read_calls_a.load(Ordering::SeqCst), 0, "oversized .gitignore must not be opened when lstat exceeds limit");
  assert_eq!(bytes_a.load(Ordering::SeqCst), 0, "oversized .gitignore must not emit any bytes");

  // 2. Oversized ignore file where lstat lies (reports 0) -> bounded stream stops without reading full 1 MiB.
  let read_calls_b = Arc::new(AtomicUsize::new(0));
  let bytes_b = Arc::new(AtomicUsize::new(0));
  let fs_b = Fs::new();
  fs_b
    .mount("custom:", Arc::new(BoundedIgnoreTestProvider { ignore_size: OVERSIZED_LEN, reported_size: 0, read_calls: Arc::clone(&read_calls_b), bytes_emitted: Arc::clone(&bytes_b) }))
    .unwrap()
    .detach();
  let rels_b = collect_walk_rels(&fs_b, "custom:///tree/", opts.clone()).await;
  assert_eq!(rels_b, vec!["keep.drop".to_owned()], "oversized streaming .gitignore must be skipped");
  assert_eq!(read_calls_b.load(Ordering::SeqCst), 1);
  assert!(bytes_b.load(Ordering::SeqCst) <= MAX_IGNORE + CHUNK_SIZE, "bounded read must abort before reading full oversized file, got {} bytes", bytes_b.load(Ordering::SeqCst));

  // 3. Ignore file at exact 256 KiB limit is still accepted and applied.
  let read_calls_c = Arc::new(AtomicUsize::new(0));
  let bytes_c = Arc::new(AtomicUsize::new(0));
  let fs_c = Fs::new();
  fs_c
    .mount("custom:", Arc::new(BoundedIgnoreTestProvider { ignore_size: MAX_IGNORE, reported_size: MAX_IGNORE as u64, read_calls: Arc::clone(&read_calls_c), bytes_emitted: Arc::clone(&bytes_c) }))
    .unwrap()
    .detach();
  let rels_c = collect_walk_rels(&fs_c, "custom:///tree/", opts).await;
  assert!(rels_c.is_empty(), "exact-limit .gitignore must still apply: {rels_c:?}");
  assert_eq!(bytes_c.load(Ordering::SeqCst), MAX_IGNORE);
}
