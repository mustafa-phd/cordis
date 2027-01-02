use crate::common::{TestDir, confined_local_fs, local_fs};
use crate::seeded_rng::SplitMix64;
use cordis_fs::{CopyOptions, EntryType, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsResult, MemoryFs, RemoveOptions, WalkOptions, WriteOptions};
use futures_util::TryStreamExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use url::Url;

const PATH_POOL: &[&str] = &[
  "a", "b", "c", "a/x", "a/y", "a/sub", "a/sub/f1.txt", "a/sub/f2.bin", "b/k", "b/k/deep.txt", "c/file.txt", "c/nested/inner", ".hidden", ".env", "dir with spaces", "dir with spaces/file name.txt",
  "café", "café/日本語.txt", "🦀/data.bin",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeNode {
  Dir,
  File(Vec<u8>),
}

#[derive(Debug, Clone)]
enum FsOp {
  Mkdir { path: &'static str },
  MkdirAll { path: &'static str },
  WriteBytes { path: &'static str, data: Vec<u8>, exclusive: bool, atomic: bool, append: bool },
  ReadBytes { path: &'static str },
  Stat { path: &'static str },
  Exists { path: &'static str },
  Readdir { path: &'static str },
  Rename { from: &'static str, to: &'static str },
  Remove { path: &'static str },
  RemoveAll { path: &'static str },
  RemoveWith { path: &'static str, recursive: bool, force: bool },
  Copy { from: &'static str, to: &'static str, recursive: bool, force: bool, error_on_exist: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OpOutcome {
  Unit,
  Bytes(Vec<u8>),
  Bool(bool),
  Stat { entry_type: EntryType, file_size: Option<u64> },
  Readdir(Vec<(String, EntryType)>),
  Copied(u64),
  Err(FsErrorCode),
}

fn memory_fs() -> Fs {
  let fs = Fs::new();
  std::mem::forget(fs.mount("memory:", Arc::new(MemoryFs::new())).expect("mount memory:"));
  fs
}

fn join_rel(root: &Url, rel: &str) -> Url {
  if rel.is_empty() { root.clone() } else { root.join(rel).unwrap_or_else(|e| panic!("join {root} + {rel:?}: {e}")) }
}

fn map_unit(res: FsResult<()>) -> OpOutcome {
  match res {
    Ok(()) => OpOutcome::Unit,
    Err(e) => OpOutcome::Err(e.code),
  }
}

async fn exec_op(fs: &Fs, root: &Url, op: &FsOp) -> OpOutcome {
  match op {
    FsOp::Mkdir { path } => map_unit(fs.mkdir(join_rel(root, path)).await),
    FsOp::MkdirAll { path } => map_unit(fs.mkdir_all(join_rel(root, path)).await),
    FsOp::WriteBytes { path, data, exclusive, atomic, append } => {
      let opts = WriteOptions { exclusive: *exclusive, atomic: *atomic, append: *append, ..Default::default() };
      match fs.write_file_with(join_rel(root, path), data.clone(), opts).await {
        Ok(_) => OpOutcome::Unit,
        Err(e) => OpOutcome::Err(e.code),
      }
    }
    FsOp::ReadBytes { path } => match fs.read_bytes(join_rel(root, path)).await {
      Ok(bytes) => OpOutcome::Bytes(bytes),
      Err(e) => OpOutcome::Err(e.code),
    },
    FsOp::Stat { path } => match fs.stat(join_rel(root, path)).await {
      Ok(st) => OpOutcome::Stat { entry_type: st.entry_type, file_size: (st.entry_type == EntryType::File).then_some(st.size) },
      Err(e) => OpOutcome::Err(e.code),
    },
    FsOp::Exists { path } => match fs.exists(join_rel(root, path)).await {
      Ok(b) => OpOutcome::Bool(b),
      Err(e) => OpOutcome::Err(e.code),
    },
    FsOp::Readdir { path } => match fs.readdir(join_rel(root, path)).await {
      Ok(entries) => {
        let mut items: Vec<(String, EntryType)> = entries.into_iter().map(|e| (e.name(), e.entry_type())).collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        OpOutcome::Readdir(items)
      }
      Err(e) => OpOutcome::Err(e.code),
    },
    FsOp::Rename { from, to } => map_unit(fs.rename(join_rel(root, from), join_rel(root, to)).await),
    FsOp::Remove { path } => map_unit(fs.remove(join_rel(root, path)).await),
    FsOp::RemoveAll { path } => map_unit(fs.remove_all(join_rel(root, path)).await),
    FsOp::RemoveWith { path, recursive, force } => map_unit(fs.remove_with(join_rel(root, path), RemoveOptions { recursive: *recursive, force: *force }).await),
    FsOp::Copy { from, to, recursive, force, error_on_exist } => {
      let opts = CopyOptions { recursive: *recursive, force: *force, error_on_exist: *error_on_exist, ..CopyOptions::default() };
      match fs.copy_with(join_rel(root, from), join_rel(root, to), opts).await {
        Ok(n) => OpOutcome::Copied(n),
        Err(e) => OpOutcome::Err(e.code),
      }
    }
  }
}

async fn snapshot_tree(fs: &Fs, root: &Url) -> BTreeMap<String, TreeNode> {
  let mut out = BTreeMap::new();
  let mut stack = vec![(String::new(), root.clone())];
  while let Some((rel_dir, dir_url)) = stack.pop() {
    let mut entries = fs.readdir(&dir_url).await.unwrap_or_else(|e| panic!("snapshot readdir {dir_url}: {e}"));
    entries.sort_by_key(|a| a.name());
    for entry in entries {
      let name = entry.name();
      let rel = if rel_dir.is_empty() { name.clone() } else { format!("{rel_dir}/{name}") };
      let child_url = dir_url.join(&name).expect("child url");
      match entry.entry_type() {
        EntryType::Directory => {
          out.insert(rel.clone(), TreeNode::Dir);
          let dir_child = dir_url.join(&format!("{name}/")).expect("child dir url");
          stack.push((rel, dir_child));
        }
        EntryType::File => {
          let bytes = fs.read_bytes(&child_url).await.unwrap_or_else(|e| panic!("snapshot read {child_url}: {e}"));
          out.insert(rel, TreeNode::File(bytes));
        }
        other => panic!("unexpected entry type {other:?} at {rel}"),
      }
    }
  }
  out
}

async fn walk_summary(fs: &Fs, root: &Url) -> Vec<(String, EntryType, usize)> {
  fs.walk_with(root, WalkOptions { sort: true, ..Default::default() })
    .try_collect::<Vec<_>>()
    .await
    .unwrap_or_else(|e| panic!("walk {root}: {e}"))
    .into_iter()
    .map(|e| (e.relative_path, e.entry_type, e.depth))
    .collect()
}

fn gen_op(rng: &mut SplitMix64) -> FsOp {
  match rng.next_usize(12) {
    0 => FsOp::Mkdir { path: rng.choose(PATH_POOL) },
    1 => FsOp::MkdirAll { path: rng.choose(PATH_POOL) },
    2 => {
      let append = rng.next_bool() && rng.next_bool();
      let exclusive = !append && rng.next_bool() && rng.next_bool();
      let atomic = !append && rng.next_bool();
      FsOp::WriteBytes { path: rng.choose(PATH_POOL), data: rng.gen_bytes(48), exclusive, atomic, append }
    }
    3 => FsOp::ReadBytes { path: rng.choose(PATH_POOL) },
    4 => FsOp::Stat { path: rng.choose(PATH_POOL) },
    5 => FsOp::Exists { path: rng.choose(PATH_POOL) },
    6 => {
      let path = if rng.next_usize(5) == 0 { "" } else { rng.choose(PATH_POOL) };
      FsOp::Readdir { path }
    }
    7 => FsOp::Rename { from: rng.choose(PATH_POOL), to: rng.choose(PATH_POOL) },
    8 => FsOp::Remove { path: rng.choose(PATH_POOL) },
    9 => FsOp::RemoveAll { path: rng.choose(PATH_POOL) },
    10 => FsOp::RemoveWith { path: rng.choose(PATH_POOL), recursive: rng.next_bool(), force: rng.next_bool() },
    _ => {
      let force = rng.next_bool();
      let error_on_exist = !force && rng.next_bool();
      FsOp::Copy { from: rng.choose(PATH_POOL), to: rng.choose(PATH_POOL), recursive: rng.next_bool(), force, error_on_exist }
    }
  }
}

async fn run_seeded_fs_differential(seed: u64, steps: usize) {
  let mut rng = SplitMix64::new(seed);
  let local_dir = TestDir::new(&format!("diff-{seed:016x}"));
  let local = local_fs();
  let local_root = local_dir.url("");

  let mem = memory_fs();
  let mem_root = Url::parse("memory:///ws/").expect("mem root");
  mem.mkdir_all(&mem_root).await.expect("mem mkdir_all root");

  for step in 0..steps {
    let op = gen_op(&mut rng);
    let local_out = exec_op(&local, &local_root, &op).await;
    let mem_out = exec_op(&mem, &mem_root, &op).await;
    assert_eq!(local_out, mem_out, "result mismatch at seed={seed:#018x} step={step} op={op:?}\n  local={local_out:?}\n  memory={mem_out:?}");

    let local_tree = snapshot_tree(&local, &local_root).await;
    let mem_tree = snapshot_tree(&mem, &mem_root).await;
    assert_eq!(local_tree, mem_tree, "tree state mismatch after seed={seed:#018x} step={step} op={op:?}\n  local={local_tree:?}\n  memory={mem_tree:?}");
  }

  let local_walk = walk_summary(&local, &local_root).await;
  let mem_walk = walk_summary(&mem, &mem_root).await;
  assert_eq!(local_walk, mem_walk, "final walk mismatch for seed={seed:#018x}\n  local={local_walk:?}\n  memory={mem_walk:?}");
}

#[tokio::test]
async fn differential_local_vs_memory_state_machine() {
  const SEEDS: &[u64] = &[0x0000_0000_0000_0001, 0x5eed_cafe_1234_5678, 0xdead_beef_9876_5432, 0xa11c_e550_f00d_babe, 0x1337_c0de_4242_2424, 0xffff_ffff_0000_1111];
  for &seed in SEEDS {
    run_seeded_fs_differential(seed, 80).await;
  }
}

#[tokio::test]
async fn differential_local_vs_memory_error_kind_and_traversal_parity() {
  let _hub_guard = crate::common::watch_hub_lock().read().await;
  let local_dir = TestDir::new("diff-errors");
  let local_root = local_dir.url("");
  let local = confined_local_fs(&local_root, FsPermissionSet::READ | FsPermissionSet::WRITE);

  let mem_root = Url::parse("memory:///confined/ws/").expect("mem root");
  let mem_base = memory_fs();
  mem_base.mkdir_all(&mem_root).await.expect("mem mkdir_all root");
  let mem = mem_base.with_intercept(FsIntercept::allow(mem_root.as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).expect("mem intercept");

  // Prepare baseline fixtures identically on both providers.
  for (fs, root) in [(&local, &local_root), (&mem, &mem_root)] {
    fs.mkdir_all(join_rel(root, "dir/sub")).await.expect("mkdir_all");
    fs.write_file(join_rel(root, "dir/sub/file.txt"), b"hello".to_vec()).await.expect("write file");
    fs.write_file(join_rel(root, "existing.txt"), b"v1".to_vec()).await.expect("write existing");
  }

  let error_ops: &[(&str, FsOp, FsErrorCode)] = &[
    ("read_missing", FsOp::ReadBytes { path: "does-not-exist.txt" }, FsErrorCode::NotFound),
    ("stat_missing", FsOp::Stat { path: "does-not-exist.txt" }, FsErrorCode::NotFound),
    ("remove_missing", FsOp::Remove { path: "does-not-exist.txt" }, FsErrorCode::NotFound),
    ("mkdir_missing_parent", FsOp::Mkdir { path: "no-parent/child" }, FsErrorCode::NotFound),
    ("remove_non_empty_dir", FsOp::Remove { path: "dir" }, FsErrorCode::DirectoryNotEmpty),
    ("mkdir_already_exists", FsOp::Mkdir { path: "dir" }, FsErrorCode::AlreadyExists),
    ("write_exclusive_overwrite", FsOp::WriteBytes { path: "existing.txt", data: b"v2".to_vec(), exclusive: true, atomic: false, append: false }, FsErrorCode::AlreadyExists),
    ("write_atomic_exclusive_overwrite", FsOp::WriteBytes { path: "existing.txt", data: b"v2".to_vec(), exclusive: true, atomic: true, append: false }, FsErrorCode::AlreadyExists),
    ("copy_no_force_error_on_exist", FsOp::Copy { from: "dir/sub/file.txt", to: "existing.txt", recursive: false, force: false, error_on_exist: true }, FsErrorCode::AlreadyExists),
    ("read_dir_as_file", FsOp::ReadBytes { path: "dir" }, FsErrorCode::IsADirectory),
    ("write_over_dir", FsOp::WriteBytes { path: "dir", data: b"x".to_vec(), exclusive: false, atomic: false, append: false }, FsErrorCode::IsADirectory),
    ("readdir_on_file", FsOp::Readdir { path: "existing.txt" }, FsErrorCode::NotADirectory),
    ("mkdir_under_file", FsOp::Mkdir { path: "existing.txt/child" }, FsErrorCode::NotADirectory),
    ("rename_missing_src", FsOp::Rename { from: "missing.txt", to: "target.txt" }, FsErrorCode::NotFound),
    ("rename_dir_into_descendant", FsOp::Rename { from: "dir", to: "dir/sub/moved" }, FsErrorCode::InvalidPath),
    ("copy_missing_src", FsOp::Copy { from: "missing.txt", to: "target.txt", recursive: false, force: true, error_on_exist: false }, FsErrorCode::NotFound),
  ];

  for (idx, (label, op, expected_code)) in error_ops.iter().enumerate() {
    let local_out = exec_op(&local, &local_root, op).await;
    let mem_out = exec_op(&mem, &mem_root, op).await;
    assert_eq!(local_out, OpOutcome::Err(*expected_code), "local error mismatch at case={idx} ({label}) op={op:?}");
    assert_eq!(mem_out, OpOutcome::Err(*expected_code), "memory error mismatch at case={idx} ({label}) op={op:?}");
  }

  // Path traversal and invalid URL rejection parity under confinement.
  let traversal_cases: &[(&str, &str, FsErrorCode)] = &[
    ("parent_escape", "../outside.txt", FsErrorCode::InterceptDenied),
    ("nested_parent_escape", "dir/../../outside.txt", FsErrorCode::InterceptDenied),
    ("encoded_parent_escape", "%2e%2e/outside.txt", FsErrorCode::InterceptDenied),
    ("encoded_slash", "dir%2fsub.txt", FsErrorCode::InvalidPath),
    ("query_component", "existing.txt?q=1", FsErrorCode::InvalidPath),
    ("fragment_component", "existing.txt#frag", FsErrorCode::InvalidPath),
  ];

  for (idx, (label, rel, expected_code)) in traversal_cases.iter().enumerate() {
    let local_url = local_root.join(rel).unwrap_or_else(|e| panic!("local join {rel:?}: {e}"));
    let mem_url = mem_root.join(rel).unwrap_or_else(|e| panic!("mem join {rel:?}: {e}"));

    let local_read = local.read_bytes(&local_url).await.err().map(|e| e.code);
    let mem_read = mem.read_bytes(&mem_url).await.err().map(|e| e.code);
    assert_eq!(local_read, Some(*expected_code), "local read traversal mismatch at case={idx} ({label}) rel={rel:?}");
    assert_eq!(mem_read, Some(*expected_code), "memory read traversal mismatch at case={idx} ({label}) rel={rel:?}");

    let local_write = local.write_file(&local_url, b"nope".to_vec()).await.err().map(|e| e.code);
    let mem_write = mem.write_file(&mem_url, b"nope".to_vec()).await.err().map(|e| e.code);
    assert_eq!(local_write, Some(*expected_code), "local write traversal mismatch at case={idx} ({label}) rel={rel:?}");
    assert_eq!(mem_write, Some(*expected_code), "memory write traversal mismatch at case={idx} ({label}) rel={rel:?}");
  }

  let local_tree = snapshot_tree(&local, &local_root).await;
  let mem_tree = snapshot_tree(&mem, &mem_root).await;
  assert_eq!(local_tree, mem_tree, "tree state diverged after error/traversal parity checks");
}

#[tokio::test]
async fn differential_read_link_not_a_link_parity() {
  let _hub_guard = crate::common::watch_hub_lock().read().await;
  let td = TestDir::new("diff-readlink-not-a-link");
  let local_unconfined = local_fs();
  let root_url = td.url("");
  let local_confined = confined_local_fs(&root_url, FsPermissionSet::ALL);
  let mem = memory_fs();
  let mem_root = Url::parse("memory:///root/").expect("valid memory root");

  for (fs, root) in [(&local_unconfined, &root_url), (&mem, &mem_root)] {
    fs.mkdir_all(join_rel(root, "dir")).await.unwrap();
    fs.write_file(join_rel(root, "file.txt"), b"hello".to_vec()).await.unwrap();
    fs.symlink("file.txt", join_rel(root, "good.lnk")).await.unwrap();
  }

  for (label, fs, root) in [("local_unconfined", &local_unconfined, &root_url), ("local_confined", &local_confined, &root_url), ("memory", &mem, &mem_root)] {
    assert_eq!(fs.read_link(join_rel(root, "good.lnk")).await.unwrap(), "file.txt", "{label}: valid symlink");
    assert_eq!(fs.read_link(join_rel(root, "file.txt")).await.unwrap_err().code, FsErrorCode::NotALink, "{label}: regular file");
    assert_eq!(fs.read_link(join_rel(root, "dir")).await.unwrap_err().code, FsErrorCode::NotALink, "{label}: directory");
    assert_eq!(fs.read_link(join_rel(root, "missing.txt")).await.unwrap_err().code, FsErrorCode::NotFound, "{label}: missing path");
  }

  // Confined LocalFs must still reject symlinks whose target escapes the confinement root.
  #[cfg(unix)]
  {
    let outside = td.path().parent().unwrap().join("outside-target.txt");
    std::os::unix::fs::symlink(&outside, td.join("escape.lnk")).unwrap();
    assert_eq!(local_confined.read_link(join_rel(&root_url, "escape.lnk")).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }
}
