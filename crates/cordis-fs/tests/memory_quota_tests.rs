#![forbid(unsafe_code)]
#![cfg(all(feature = "memory", not(target_arch = "wasm32")))]

use std::collections::BTreeMap;

use cordis_fs::memory::{MemoryFs, MemoryTree};
use cordis_fs::{FsErrorCode, FsProvider, TransferOptions, bytes_stream};
use url::Url;

fn mem_url(path: &str) -> Url {
  Url::parse(&format!("memory://test{path}")).expect("valid memory url")
}

#[tokio::test]
async fn memory_quota_max_entries_enforced_across_mkdir_write_populate() {
  let mem = MemoryFs::new().with_max_entries(4);

  // 1. mkdir creates 1 entry (total = 1)
  mem.mkdir(mem_url("/d1"), false).await.unwrap();

  // 2. write creates 1 entry (total = 2)
  mem.write(mem_url("/d1/a.txt"), bytes_stream(b"alpha".to_vec()), TransferOptions::default()).await.unwrap();

  // 3. write creates 1 entry (total = 3)
  mem.write(mem_url("/d1/b.txt"), bytes_stream(b"beta".to_vec()), TransferOptions::default()).await.unwrap();

  // 4. recursive mkdir needing 2 new entries exceeds limit of 4 -> atomic rejection.
  let err = mem.mkdir(mem_url("/p1/p2"), true).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  assert_eq!(mem.stat(mem_url("/p1"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // 5. write creating 1 final entry succeeds (total = 4).
  mem.write(mem_url("/d1/c.txt"), bytes_stream(b"gamma".to_vec()), TransferOptions::default()).await.unwrap();

  // 6. At full entry quota: mkdir and write (new) fail with Unknown.
  assert_eq!(mem.mkdir(mem_url("/d2"), false).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.write(mem_url("/d1/d.txt"), bytes_stream(b"delta".to_vec()), TransferOptions::default(),).await.unwrap_err().code, FsErrorCode::Unknown);

  // 7. Overwriting an existing file at full entry quota still succeeds.
  mem.write(mem_url("/d1/a.txt"), bytes_stream(b"updated".to_vec()), TransferOptions::default()).await.unwrap();

  // 8. populate that would exceed max_entries is rejected atomically.
  let mut tree = BTreeMap::new();
  tree.insert("f1.txt".to_string(), MemoryTree::bytes(b"1".to_vec()));
  tree.insert("f2.txt".to_string(), MemoryTree::bytes(b"2".to_vec()));
  let err = mem.populate("memory://test/pop", &tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);

  // 9. Removing an entry reclaims quota so a subsequent populate/write succeeds.
  mem.remove(mem_url("/d1/c.txt"), false).await.unwrap();

  let mut single = BTreeMap::new();
  single.insert("ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
  mem.populate("memory://test/", &single).unwrap();
}

#[tokio::test]
async fn memory_remove_and_rename_large_nested_subtree_o1_accounting() {
  let mem = MemoryFs::new().with_max_entries(2_111);

  // Populate a large nested tree:
  // 1 top dir ("tree") + 10 branch dirs + 100 leaf dirs + 2000 files = 2111 entries.
  // Each file is 128 bytes => 256,000 total bytes.
  let mut branches = BTreeMap::new();
  for b in 0..10usize {
    let mut subdirs = BTreeMap::new();
    for s in 0..10usize {
      let mut files = BTreeMap::new();
      for f in 0..20usize {
        files.insert(format!("f-{f:02}.bin"), MemoryTree::bytes(vec![0x5a; 128]));
      }
      subdirs.insert(format!("s-{s:02}"), MemoryTree::dir(files));
    }
    branches.insert(format!("b-{b:02}"), MemoryTree::dir(subdirs));
  }
  let mut root_map = BTreeMap::new();
  root_map.insert("tree".to_string(), MemoryTree::dir(branches));

  mem.populate("memory://test/", &root_map).unwrap();

  // At exact 2,111 entry limit, writing 1 more file or creating 1 more dir must be rejected.
  assert_eq!(mem.write(mem_url("/overflow.bin"), bytes_stream(b"x".to_vec()), TransferOptions::default()).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);

  // Rename entire large subtree -> totals must remain exact (still at 2,111 limit).
  mem.rename(mem_url("/tree"), mem_url("/moved")).await.unwrap();
  assert_eq!(mem.stat(mem_url("/tree"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-00/s-00/f-00.bin"), false).await.unwrap().size, 128);
  assert_eq!(mem.write(mem_url("/overflow.bin"), bytes_stream(b"x".to_vec()), TransferOptions::default()).await.unwrap_err().code, FsErrorCode::Unknown);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);

  // Move one branch out to top-level -> totals still exact (2,111).
  mem.rename(mem_url("/moved/b-00"), mem_url("/detached_b00")).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved/b-00"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/detached_b00/s-00/f-00.bin"), false).await.unwrap().size, 128);
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);

  // Remove the detached branch (1 branch dir + 10 leaf dirs + 200 files = 211 entries reclaimed).
  mem.remove(mem_url("/detached_b00"), true).await.unwrap();
  assert_eq!(mem.stat(mem_url("/detached_b00"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/detached_b00/s-00/f-00.bin"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // Verify exact 211 entries reclaimed: 212 new entries fail atomically, 211 succeed to exact limit.
  let probe_tree = |count: usize| -> BTreeMap<String, MemoryTree> {
    let mut files = BTreeMap::new();
    for i in 0..count - 1 {
      files.insert(format!("p-{i:03}.bin"), MemoryTree::bytes(b"p".to_vec()));
    }
    BTreeMap::from([("probe".to_string(), MemoryTree::dir(files))])
  };
  assert_eq!(mem.populate("memory://test/", &probe_tree(212)).unwrap_err().code, FsErrorCode::Unknown);
  mem.populate("memory://test/", &probe_tree(211)).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);
  mem.remove(mem_url("/probe"), true).await.unwrap();

  // Rename a file over another existing file -> reclaims 1 additional entry (212 free total).
  mem.rename(mem_url("/moved/b-01/s-00/f-00.bin"), mem_url("/moved/b-01/s-00/f-01.bin")).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-00.bin"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-01.bin"), false).await.unwrap().size, 128);
  assert_eq!(mem.populate("memory://test/", &probe_tree(213)).unwrap_err().code, FsErrorCode::Unknown);
  mem.populate("memory://test/", &probe_tree(212)).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);
  mem.remove(mem_url("/probe"), true).await.unwrap();

  // Remove the remaining large subtree recursively -> reclaims all 2,111 entries.
  mem.remove(mem_url("/moved"), true).await.unwrap();
  assert_eq!(mem.stat(mem_url("/moved"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/moved/b-01/s-00/f-01.bin"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // Full 2,111-entry tree can be populated again, and 1 more entry still hits the exact limit.
  mem.populate("memory://test/", &root_map).unwrap();
  assert_eq!(mem.mkdir(mem_url("/overflow"), false).await.unwrap_err().code, FsErrorCode::Unknown);
}

#[tokio::test]
async fn memory_populate_rejects_existing_file_ancestor_conflicts_atomically() {
  let mem = MemoryFs::new();

  mem.write(mem_url("/existing_file"), bytes_stream(b"original".to_vec()), TransferOptions::default()).await.unwrap();

  // File descendant under an existing file ancestor, preceded by a valid sibling key.
  let mut file_conflict_tree = BTreeMap::new();
  file_conflict_tree.insert("00_sibling.txt".to_string(), MemoryTree::bytes(b"should-not-be-written".to_vec()));
  file_conflict_tree.insert("existing_file/child.txt".to_string(), MemoryTree::bytes(b"conflict".to_vec()));
  let err = mem.populate("memory://test/", &file_conflict_tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_sibling.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // Directory entry colliding with an existing file, preceded by a valid sibling key.
  let mut dir_conflict_tree = BTreeMap::new();
  dir_conflict_tree.insert("00_sibling.txt".to_string(), MemoryTree::bytes(b"should-not-be-written".to_vec()));
  dir_conflict_tree.insert("existing_file".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let err = mem.populate("memory://test/", &dir_conflict_tree).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_sibling.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_populate_rejects_same_tree_file_and_dir_conflicts_atomically() {
  let mem = MemoryFs::new();

  // Case 1: File followed by a descendant file under the same path -> NotADirectory.
  let mut file_then_child = BTreeMap::new();
  file_then_child.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  file_then_child.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
  file_then_child.insert("node/child.txt".to_string(), MemoryTree::bytes(b"child".to_vec()));
  let err = mem.populate("memory://test/", &file_then_child).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_before.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // Case 2: File followed by a directory at the same path -> NotADirectory.
  let mut file_then_dir = BTreeMap::new();
  file_then_dir.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  file_then_dir.insert("node".to_string(), MemoryTree::bytes(b"file".to_vec()));
  file_then_dir.insert("node/".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let err = mem.populate("memory://test/", &file_then_dir).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);

  // Case 3: Planned directory followed by a file at the same path -> IsADirectory.
  let mut nested = BTreeMap::new();
  nested.insert("sub".to_string(), MemoryTree::Dir(BTreeMap::new()));
  let mut dir_then_file = BTreeMap::new();
  dir_then_file.insert("00_before.txt".to_string(), MemoryTree::bytes(b"before".to_vec()));
  dir_then_file.insert("dir".to_string(), MemoryTree::dir(nested));
  dir_then_file.insert("dir/sub".to_string(), MemoryTree::bytes(b"collides-with-dir".to_vec()));
  let err = mem.populate("memory://test/", &dir_then_file).unwrap_err();
  assert_eq!(err.code, FsErrorCode::IsADirectory);
  assert_eq!(mem.stat(mem_url("/00_before.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(mem.stat(mem_url("/dir"), false).await.unwrap_err().code, FsErrorCode::NotFound);
}

#[tokio::test]
async fn memory_populate_rollback_preserves_untouched_files_and_versions() {
  use cordis_fs::{ReadOptions, collect_stream};

  let mem = MemoryFs::new().with_max_entries(5).with_max_file_bytes(1024);

  // Seed an untouched file and capture its version.
  let seeded = mem.write(mem_url("/untouched.bin"), bytes_stream(vec![0xAB; 512]), TransferOptions::default()).await.unwrap();
  let orig_ver = seeded.version.unwrap();

  // 1. Rollback on max_entries quota exceeded leaves untouched file and version intact.
  let mut too_many = BTreeMap::new();
  for i in 0..6 {
    too_many.insert(format!("f{i}.txt"), MemoryTree::bytes(b"data".to_vec()));
  }
  let err = mem.populate("memory://test/", &too_many).unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);

  let st = mem.stat(mem_url("/untouched.bin"), false).await.unwrap();
  assert_eq!(st.version.as_deref(), Some(orig_ver.as_str()));
  assert_eq!(st.size, 512);
  assert_eq!(mem.stat(mem_url("/f0.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // 2. Rollback on type error leaves untouched file and earlier sibling untouched.
  let mut conflict = BTreeMap::new();
  conflict.insert("00_ok.txt".to_string(), MemoryTree::bytes(b"ok".to_vec()));
  conflict.insert("untouched.bin/sub.txt".to_string(), MemoryTree::bytes(b"bad".to_vec()));
  let err = mem.populate("memory://test/", &conflict).unwrap_err();
  assert_eq!(err.code, FsErrorCode::NotADirectory);
  assert_eq!(mem.stat(mem_url("/00_ok.txt"), false).await.unwrap_err().code, FsErrorCode::NotFound);

  // 3. Valid overwrite via populate updates byte accounting and preserves untouched file.
  let mut valid = BTreeMap::new();
  valid.insert("a.txt".to_string(), MemoryTree::bytes(b"first-version".to_vec()));
  mem.populate("memory://test/", &valid).unwrap();

  let mut overwrite = BTreeMap::new();
  overwrite.insert("a.txt".to_string(), MemoryTree::bytes(b"v2".to_vec()));
  mem.populate("memory://test/", &overwrite).unwrap();

  let rd = mem.read(mem_url("/a.txt"), ReadOptions::default()).await.unwrap();
  assert_eq!(collect_stream(rd.stream).await.unwrap(), b"v2");
  let rd_u = mem.read(mem_url("/untouched.bin"), ReadOptions::default()).await.unwrap();
  assert_eq!(collect_stream(rd_u.stream).await.unwrap(), vec![0xAB; 512]);
}

#[tokio::test]
async fn memory_write_overwrite_and_append_in_place_semantics() {
  use cordis_fs::{ReadOptions, collect_stream};

  let mem = MemoryFs::new().with_max_file_bytes(16);

  // Initial write with custom mode.
  let w1 = mem.write(mem_url("/doc.txt"), bytes_stream(b"hello".to_vec()), TransferOptions { mode: Some(0o600), ..Default::default() }).await.unwrap();
  let v1 = w1.version.unwrap();

  // Overwrite preserves previous mode when opts.mode is None and checks if_match.
  let w2 = mem.write(mem_url("/doc.txt"), bytes_stream(b"world!".to_vec()), TransferOptions { if_match: Some(v1), ..Default::default() }).await.unwrap();
  let v2 = w2.version.unwrap();
  let st2 = mem.stat(mem_url("/doc.txt"), false).await.unwrap();
  assert_eq!(st2.mode, Some(0o600));
  assert_eq!(st2.size, 6);

  // Append extends existing bytes in place and updates version.
  let w3 = mem.write(mem_url("/doc.txt"), bytes_stream(b"_appended".to_vec()), TransferOptions { append: true, if_match: Some(v2.clone()), ..Default::default() }).await.unwrap();
  let v3 = w3.version.unwrap();
  assert_ne!(v3, v2);
  let rd = mem.read(mem_url("/doc.txt"), ReadOptions::default()).await.unwrap();
  assert_eq!(collect_stream(rd.stream).await.unwrap(), b"world!_appended");

  // Append exceeding max_file_bytes (15 + 4 > 16) fails atomically without mutating file.
  let err = mem.write(mem_url("/doc.txt"), bytes_stream(b"1234".to_vec()), TransferOptions { append: true, ..Default::default() }).await.unwrap_err();
  assert_eq!(err.code, FsErrorCode::Unknown);
  let rd_after = mem.read(mem_url("/doc.txt"), ReadOptions::default()).await.unwrap();
  assert_eq!(collect_stream(rd_after.stream).await.unwrap(), b"world!_appended");
}
