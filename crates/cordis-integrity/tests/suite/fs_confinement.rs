use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_integrity::fs_confinement::{
  BoundedReadError, PathTarget, SafeOpenOptions, create_dir_all_nofollow, create_temp_file, is_eloop, open_ambient_dir, open_dir_step, open_leaf_nofollow_in_dir, open_path_nofollow,
  read_bounded_file_into, rename_noreplace, split_anchor_comps, step_or_create_dir_status, sweep_temp_files, sync_dir, walk_dirs_nofollow,
};

use crate::common_temp_dir::TempDir;

#[test]
fn split_anchor_comps_canonicalizes_temp_prefixes_and_rejects_parent_traversal() {
  let err = split_anchor_comps(Path::new(""), true, "empty path").unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidInput);

  let err = split_anchor_comps(Path::new("a/../b"), true, "empty path").unwrap_err();
  assert_eq!(err.kind(), ErrorKind::InvalidInput);

  let temp_dir = std::env::temp_dir();
  let sample_under_temp = temp_dir.join("cordis-fs-confinement-check/sub");
  let (base, comps) = split_anchor_comps(&sample_under_temp, true, "empty").unwrap();
  let canon = fs::canonicalize(&temp_dir).unwrap();
  assert_eq!(base, canon);
  assert_eq!(comps, vec![OsStr::new("cordis-fs-confinement-check"), OsStr::new("sub")]);

  #[cfg(unix)]
  {
    let sample_under_tmp = Path::new("/tmp/cordis-fs-confinement-tmp/nested");
    let (tmp_base, tmp_comps) = split_anchor_comps(sample_under_tmp, true, "empty").unwrap();
    let canon_tmp = fs::canonicalize("/tmp").unwrap();
    assert_eq!(tmp_base, canon_tmp);
    assert_eq!(tmp_comps, vec![OsStr::new("cordis-fs-confinement-tmp"), OsStr::new("nested")]);
  }
}

#[test]
fn windows_open_flags_preserve_backup_semantics_and_reparse_point() {
  let (access, flags) = SafeOpenOptions::read_only().windows_open_flags(true);
  assert_eq!(access, None);
  assert_eq!(flags, 0x0020_0000);

  let (access, flags) = SafeOpenOptions::for_set_times().windows_open_flags(true);
  assert_eq!(access, Some(0x0100));
  assert_eq!(flags, 0x0200_0000 | 0x0020_0000);

  let (access, flags) = SafeOpenOptions::for_set_times().windows_open_flags(false);
  assert_eq!(access, Some(0x0100));
  assert_eq!(flags, 0x0200_0000);
}

#[test]
fn bounded_read_enforces_exact_and_overflow_limits() {
  let tmp = TempDir::new("fs-confinement-bounded-read");
  let path = tmp.path().join("payload.bin");
  fs::write(&path, b"0123456789").unwrap();

  let dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  let mut buf = Vec::new();
  let file = open_leaf_nofollow_in_dir(&dir, OsStr::new("payload.bin"), SafeOpenOptions::read_only()).unwrap();
  read_bounded_file_into(file, 10, &mut buf).unwrap();
  assert_eq!(buf, b"0123456789");

  let file = open_leaf_nofollow_in_dir(&dir, OsStr::new("payload.bin"), SafeOpenOptions::read_only()).unwrap();
  let err = read_bounded_file_into(file, 9, &mut buf).unwrap_err();
  assert!(matches!(err, BoundedReadError::TooLarge(10)));
}

#[test]
fn temp_file_guard_cleans_up_on_drop_and_commits_atomically() {
  let tmp = TempDir::new("fs-confinement-temp-guard");
  let dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  let seq = AtomicU64::new(0);
  let next_name = || format!(".tmp.test.{}", seq.fetch_add(1, Ordering::Relaxed));

  // Uncommitted guard deletes its temp file on drop.
  let dropped_name = {
    let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
    file.write_all(b"discard-me").unwrap();
    let name = guard.temp_name().to_string();
    assert!(tmp.path().join(&name).exists());
    name
  };
  assert!(!tmp.path().join(&dropped_name).exists());

  // Exclusive commit publishes target and removes temp name.
  let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
  file.write_all(b"exclusive-payload").unwrap();
  file.sync_all().unwrap();
  drop(file);
  guard.commit(OsStr::new("target.txt"), true).unwrap();
  sync_dir(&dir).unwrap();
  assert_eq!(fs::read(tmp.path().join("target.txt")).unwrap(), b"exclusive-payload");

  // Cross-dir commit_to publishes into a subdirectory.
  let sub = walk_dirs_nofollow(dir.try_clone().unwrap(), &[OsStr::new("sub")], Some(None)).unwrap();
  let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
  file.write_all(b"moved-payload").unwrap();
  file.sync_all().unwrap();
  drop(file);
  guard.commit_to(&sub, OsStr::new("moved.txt")).unwrap();
  sync_dir(&sub).unwrap();
  assert_eq!(fs::read(tmp.path().join("sub/moved.txt")).unwrap(), b"moved-payload");
}

#[cfg(unix)]
fn assert_symlink_err(err: &std::io::Error) {
  assert!(
    is_eloop(err) || (err.kind() == ErrorKind::InvalidInput && err.to_string().contains("must not be a symlink")),
    "expected ELOOP or InvalidInput('must not be a symlink'), got kind={:?} raw={:?} msg={err}",
    err.kind(),
    err.raw_os_error()
  );
}

#[cfg(unix)]
#[test]
fn symlinks_are_rejected_in_dir_hops_leaf_opens_and_open_path_nofollow() {
  use std::os::unix::fs::symlink;

  let outside = TempDir::new("fs-confinement-sym-outside");
  fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
  let outside_sub = outside.path().join("sub");
  fs::create_dir(&outside_sub).unwrap();

  let tmp = TempDir::new("fs-confinement-sym-root");
  fs::write(tmp.path().join("real.txt"), b"real").unwrap();
  fs::create_dir(tmp.path().join("real_dir")).unwrap();
  symlink(outside.path().join("secret.txt"), tmp.path().join("leaf_link")).unwrap();
  symlink(&outside_sub, tmp.path().join("dir_link")).unwrap();

  let root_dir = open_ambient_dir(&fs::canonicalize(tmp.path()).unwrap()).unwrap();
  assert_symlink_err(&open_dir_step(&root_dir, OsStr::new("dir_link"), false).unwrap_err());
  assert_symlink_err(&open_dir_step(&root_dir, OsStr::new("dir_link"), true).unwrap_err());
  assert_symlink_err(&open_leaf_nofollow_in_dir(&root_dir, OsStr::new("leaf_link"), SafeOpenOptions::read_only()).unwrap_err());
  assert_symlink_err(&create_dir_all_nofollow(&tmp.path().join("dir_link/child"), true).unwrap_err());
  assert!(!outside_sub.join("child").exists(), "create_dir_all_nofollow must not create directories through symlink");
  assert_symlink_err(&open_path_nofollow(&tmp.path().join("leaf_link")).err().expect("expected symlink error"));
  assert_symlink_err(&open_path_nofollow(&tmp.path().join("dir_link")).err().expect("expected symlink error"));

  // Trailing separator directory checks.
  let dir_trailing = PathBuf::from(format!("{}/real_dir/", tmp.path().display()));
  assert!(matches!(open_path_nofollow(&dir_trailing).expect("expected dir"), PathTarget::Dir(_)));
  let file_trailing = PathBuf::from(format!("{}/real.txt/", tmp.path().display()));
  let trailing_err = open_path_nofollow(&file_trailing).err().expect("regular file with trailing slash must fail");
  assert_eq!(trailing_err.kind(), ErrorKind::NotADirectory, "expected NotADirectory for file with trailing slash, got: {trailing_err:?}");
  let link_trailing = PathBuf::from(format!("{}/dir_link/", tmp.path().display()));
  assert_symlink_err(&open_path_nofollow(&link_trailing).err().expect("expected symlink error"));

  match open_path_nofollow(&tmp.path().join("real.txt")).unwrap() {
    PathTarget::File(file) => {
      let mut buf = Vec::new();
      read_bounded_file_into(file, 64, &mut buf).unwrap();
      assert_eq!(buf, b"real");
    }
    PathTarget::Dir(_) => panic!("expected regular file"),
  }
}

#[cfg(unix)]
#[test]
fn fifo_is_rejected_with_invalid_data() {
  let tmp = TempDir::new("fs-confinement-fifo");
  let fifo_path = tmp.path().join("pipe.fifo");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().unwrap();
  assert!(status.success(), "mkfifo failed");

  let root_dir = open_ambient_dir(&fs::canonicalize(tmp.path()).unwrap()).unwrap();
  let leaf_err = open_leaf_nofollow_in_dir(&root_dir, OsStr::new("pipe.fifo"), SafeOpenOptions::read_only()).unwrap_err();
  assert_eq!(leaf_err.kind(), ErrorKind::InvalidInput);
  let path_err = open_path_nofollow(&fifo_path).err().expect("expected InvalidData on FIFO");
  assert_eq!(path_err.kind(), ErrorKind::InvalidData);
}

#[test]
fn step_or_create_dir_status_reports_creation_vs_existing() {
  let tmp = TempDir::new("fs-confinement-step-status");
  let root = create_dir_all_nofollow(tmp.path(), true).unwrap();

  let missing_err = step_or_create_dir_status(&root, OsStr::new("child"), None).unwrap_err();
  assert_eq!(missing_err.kind(), ErrorKind::NotFound);

  let (child, created) = step_or_create_dir_status(&root, OsStr::new("child"), Some(None)).unwrap();
  assert!(created, "creating a missing directory must report created=true");
  sync_dir(&root).unwrap();

  let (_, created_again) = step_or_create_dir_status(&root, OsStr::new("child"), Some(None)).unwrap();
  assert!(!created_again, "opening an existing directory must report created=false");

  let (_, opened_no_create) = step_or_create_dir_status(&root, OsStr::new("child"), None).unwrap();
  assert!(!opened_no_create, "opening an existing directory without create must report created=false");

  let (_, grandchild_created) = step_or_create_dir_status(&child, OsStr::new("grandchild"), Some(None)).unwrap();
  assert!(grandchild_created, "creating a nested child directory must report created=true");
  let (_, grandchild_again) = step_or_create_dir_status(&child, OsStr::new("grandchild"), Some(None)).unwrap();
  assert!(!grandchild_again, "re-opening a nested child directory must report created=false");
}

#[test]
fn temp_file_guard_exclusive_commit_refuses_existing_file_and_symlinks() {
  let tmp = TempDir::new("fs-confinement-exclusive-refuse");
  let dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  let seq = AtomicU64::new(0);
  let next_name = || format!(".tmp.excl.{}", seq.fetch_add(1, Ordering::Relaxed));

  // 1. Existing regular file is refused with AlreadyExists, untouched, and temp file is cleaned up.
  let existing = tmp.path().join("existing.txt");
  fs::write(&existing, b"original-content").unwrap();
  let temp_name = {
    let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
    file.write_all(b"replacement-attempt").unwrap();
    drop(file);
    let err = guard.commit(OsStr::new("existing.txt"), true).expect_err("exclusive commit must refuse existing file");
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    guard.temp_name().to_string()
  };
  assert_eq!(fs::read(&existing).unwrap(), b"original-content");
  assert!(!tmp.path().join(&temp_name).exists(), "failed exclusive commit must clean up temp file on drop");

  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;

    // 2. Existing live symlink is refused without modifying symlink or target.
    let target = tmp.path().join("real-target.txt");
    fs::write(&target, b"target-intact").unwrap();
    let live_link = tmp.path().join("live-link.txt");
    symlink(&target, &live_link).unwrap();

    let temp_name = {
      let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
      file.write_all(b"overwrite-link").unwrap();
      drop(file);
      let err = guard.commit(OsStr::new("live-link.txt"), true).expect_err("exclusive commit must refuse live symlink");
      assert_eq!(err.kind(), ErrorKind::AlreadyExists);
      guard.temp_name().to_string()
    };
    assert!(fs::symlink_metadata(&live_link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"target-intact");
    assert!(!tmp.path().join(&temp_name).exists());

    // 3. Existing dangling symlink is refused without creating its target.
    let missing_target = tmp.path().join("does-not-exist.txt");
    let dangling_link = tmp.path().join("dangling-link.txt");
    symlink(&missing_target, &dangling_link).unwrap();

    let temp_name = {
      let (mut file, guard) = create_temp_file(dir.try_clone().unwrap(), 8, None, true, next_name).unwrap();
      file.write_all(b"overwrite-dangling").unwrap();
      drop(file);
      let err = guard.commit(OsStr::new("dangling-link.txt"), true).expect_err("exclusive commit must refuse dangling symlink");
      assert_eq!(err.kind(), ErrorKind::AlreadyExists);
      guard.temp_name().to_string()
    };
    assert!(fs::symlink_metadata(&dangling_link).unwrap().file_type().is_symlink());
    assert!(!missing_target.exists());
    assert!(!tmp.path().join(&temp_name).exists());
  }
}

#[test]
fn temp_file_guard_concurrent_exclusive_commit_allows_single_winner() {
  use std::sync::{Arc, Barrier};

  let tmp = TempDir::new("fs-confinement-exclusive-race");
  let root_dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  let threads = 8;
  let barrier = Arc::new(Barrier::new(threads));

  let outcomes: Vec<(usize, std::io::Result<()>)> = std::thread::scope(|s| {
    let handles: Vec<_> = (0..threads)
      .map(|idx| {
        let barrier = Arc::clone(&barrier);
        let dir = root_dir.try_clone().unwrap();
        s.spawn(move || {
          let mut n = 0u64;
          let (mut file, guard) = create_temp_file(dir, 8, None, true, || {
            let name = format!(".tmp.race.{idx}.{n}");
            n += 1;
            name
          })
          .unwrap();
          file.write_all(format!("winner-{idx}").as_bytes()).unwrap();
          drop(file);
          barrier.wait();
          let res = guard.commit(OsStr::new("race-target.txt"), true);
          drop(guard);
          (idx, res)
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("thread panicked")).collect()
  });

  let mut winner_idx = None;
  for (idx, res) in outcomes {
    match res {
      Ok(()) => {
        assert!(winner_idx.is_none(), "only one concurrent exclusive commit may succeed");
        winner_idx = Some(idx);
      }
      Err(err) => assert_eq!(err.kind(), ErrorKind::AlreadyExists, "losing concurrent commit must fail with AlreadyExists"),
    }
  }
  let winner = winner_idx.expect("one concurrent exclusive commit must succeed");
  assert_eq!(fs::read(tmp.path().join("race-target.txt")).unwrap(), format!("winner-{winner}").as_bytes());

  let leftover_temps = fs::read_dir(tmp.path()).unwrap().flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(".tmp.")));
  assert!(!leftover_temps, "all losing temp files must be cleaned up on drop");
}

#[test]
fn rename_noreplace_preserves_existing_target() {
  let tmp = TempDir::new("fs-confinement-rename-noreplace");
  let dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  fs::write(tmp.path().join("src.txt"), b"new-payload").unwrap();
  fs::write(tmp.path().join("dst.txt"), b"existing-payload").unwrap();

  let err = rename_noreplace(&dir, OsStr::new("src.txt"), OsStr::new("dst.txt")).expect_err("rename_noreplace must fail when destination exists");
  assert_eq!(err.kind(), ErrorKind::AlreadyExists);
  assert_eq!(fs::read(tmp.path().join("dst.txt")).unwrap(), b"existing-payload");
  assert_eq!(fs::read(tmp.path().join("src.txt")).unwrap(), b"new-payload");

  rename_noreplace(&dir, OsStr::new("src.txt"), OsStr::new("fresh.txt")).unwrap();
  assert!(!tmp.path().join("src.txt").exists());
  assert_eq!(fs::read(tmp.path().join("fresh.txt")).unwrap(), b"new-payload");
}

#[test]
fn sweep_temp_files_removes_matching_files_only_and_never_follows_symlinks() {
  let tmp = TempDir::new("fs-confinement-sweep-temps");
  let dir = create_dir_all_nofollow(tmp.path(), true).unwrap();
  fs::write(tmp.path().join(".tmp.a"), b"orphan-a").unwrap();
  fs::write(tmp.path().join(".tmp.b"), b"orphan-b").unwrap();
  fs::write(tmp.path().join("keep.txt"), b"keep").unwrap();
  fs::create_dir(tmp.path().join(".tmp.dir")).unwrap();
  fs::write(tmp.path().join(".tmp.dir/nested.txt"), b"nested").unwrap();

  let outside = TempDir::new("fs-confinement-sweep-outside");
  let outside_file = outside.path().join("precious.txt");
  fs::write(&outside_file, b"precious").unwrap();
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside_file, tmp.path().join(".tmp.link")).unwrap();
  }

  let err = sweep_temp_files(&dir, "").expect_err("empty prefix must be rejected");
  assert_eq!(err.kind(), ErrorKind::InvalidInput);

  let removed = sweep_temp_files(&dir, ".tmp.").unwrap();
  assert_eq!(removed, 2, "should unlink only regular files .tmp.a and .tmp.b");

  assert!(!tmp.path().join(".tmp.a").exists());
  assert!(!tmp.path().join(".tmp.b").exists());
  assert!(tmp.path().join("keep.txt").exists());
  assert!(tmp.path().join(".tmp.dir/nested.txt").exists(), "sweep_temp_files must skip directories");
  #[cfg(unix)]
  assert!(fs::symlink_metadata(tmp.path().join(".tmp.link")).unwrap().file_type().is_symlink(), "sweep_temp_files must skip symlinks");
  assert_eq!(fs::read(&outside_file).unwrap(), b"precious", "sweep_temp_files must never follow symlinks");
}
