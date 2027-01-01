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
