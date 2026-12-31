use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use cordis_integrity::unix_socket::{BoundUnixSocket, UnixSocketCleanup, bind_unix_listener, remove_unix_socket_if_owned};

use crate::common_temp_dir::TempDir;

fn has_stage_dirs(dir: &Path) -> bool {
  std::fs::read_dir(dir).unwrap().flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(".c")))
}

#[test]
fn bind_mode_connect_and_drop_cleanup() {
  let dir = TempDir::new("uds-bind");
  let sock_path = dir.join("app.sock");

  let bound = bind_unix_listener(&sock_path, Some(0o600)).expect("bind unix socket");
  assert!(sock_path.exists());
  assert!(!has_stage_dirs(dir.path()), "staging directory must be cleaned up after publish");
  assert_eq!(bound.path(), Some(sock_path.as_path()));
  let meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_eq!(meta.permissions().mode() & 0o777, 0o600);
  assert_eq!(bound.id(), Some((meta.dev(), meta.ino())));

  // Verify the bound listener actually accepts connections.
  let _client = UnixStream::connect(&sock_path).expect("connect to bound unix socket");
  let (_accepted, _) = bound.listener().accept().expect("accept unix connection");

  // Dropping BoundUnixSocket closes the listener and unlinks the owned socket.
  drop(bound);
  assert!(!sock_path.exists());
}

#[test]
fn bind_replaces_stale_socket_and_rejects_active_socket() {
  let dir = TempDir::new("uds-active-stale");
  let sock_path = dir.join("svc.sock");

  // 1. Stale socket (dropped listener left socket file behind) is atomically replaced.
  {
    let stale = UnixListener::bind(&sock_path).expect("bind stale listener");
    drop(stale);
  }
  assert!(sock_path.exists());

  let active = bind_unix_listener(&sock_path, Some(0o640)).expect("replace stale socket");
  let active_meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_eq!(active_meta.permissions().mode() & 0o777, 0o640);

  // 2. Active socket is rejected with AddrInUse and left untouched.
  let err = bind_unix_listener(&sock_path, Some(0o600)).expect_err("active socket must be rejected");
  assert_eq!(err.kind(), ErrorKind::AddrInUse);
  assert!(!has_stage_dirs(dir.path()));
  let after_meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_eq!((after_meta.dev(), after_meta.ino()), (active_meta.dev(), active_meta.ino()));

  drop(active);
  assert!(!sock_path.exists());
}

#[test]
fn bind_rejects_non_socket_regular_file_and_directory() {
  let dir = TempDir::new("uds-non-socket");

  let regular = dir.write_file("not-a-socket", b"keep-me");
  let err = bind_unix_listener(&regular, Some(0o600)).expect_err("regular file must be rejected");
  assert_eq!(err.kind(), ErrorKind::AlreadyExists);
  assert_eq!(std::fs::read(&regular).unwrap(), b"keep-me", "regular file must never be unlinked");
  assert!(!has_stage_dirs(dir.path()));

  let subdir = dir.create_dir("subdir");
  let err = bind_unix_listener(&subdir, Some(0o600)).expect_err("directory must be rejected");
  assert_eq!(err.kind(), ErrorKind::AlreadyExists);
  assert!(subdir.is_dir());
  assert!(!has_stage_dirs(dir.path()));

  // Path without a file_name (e.g. root `/`) is rejected as InvalidInput.
  let err = bind_unix_listener(Path::new("/"), None).expect_err("root path must be rejected");
  assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn bind_rejects_symlinks_dangling_and_pointing_to_socket() {
  let dir = TempDir::new("uds-symlink");

  // 1. Dangling symlink must be rejected without modifying it.
  let dangling = dir.join("dangling.sock");
  symlink(dir.join("missing-target"), &dangling).expect("create dangling symlink");
  let err = bind_unix_listener(&dangling, Some(0o600)).expect_err("dangling symlink must be rejected");
  assert_eq!(err.kind(), ErrorKind::AlreadyExists);
  assert!(std::fs::symlink_metadata(&dangling).unwrap().file_type().is_symlink());
  assert!(!has_stage_dirs(dir.path()));

  // 2. Symlink pointing to an existing stale socket must also be rejected via symlink_metadata.
  let target_sock = dir.join("real.sock");
  drop(UnixListener::bind(&target_sock).expect("bind real socket"));
  let link_to_sock = dir.join("link.sock");
  symlink(&target_sock, &link_to_sock).expect("create symlink to socket");
  let err = bind_unix_listener(&link_to_sock, Some(0o600)).expect_err("symlink to socket must be rejected");
  assert_eq!(err.kind(), ErrorKind::AlreadyExists);
  assert!(std::fs::symlink_metadata(&link_to_sock).unwrap().file_type().is_symlink());
  assert!(target_sock.exists());
  assert!(!has_stage_dirs(dir.path()));
}

#[test]
fn inode_replaced_unlink_safety_and_disarm_take() {
  let dir = TempDir::new("uds-inode-safety");
  let sock_path = dir.join("owned.sock");

  // Bind original socket and split into parts.
  let BoundUnixSocket { listener: orig_listener, cleanup: orig_cleanup } = bind_unix_listener(&sock_path, Some(0o600)).expect("bind original");
  let (orig_dev, orig_ino) = orig_cleanup.id().expect("armed cleanup id");

  // Externally unlink and replace the path with a new socket (different inode).
  std::fs::remove_file(&sock_path).unwrap();
  let replacement = bind_unix_listener(&sock_path, Some(0o600)).expect("bind replacement");
  let (repl_dev, repl_ino) = replacement.id().expect("replacement id");
  assert_ne!((orig_dev, orig_ino), (repl_dev, repl_ino));

  // Direct remove_unix_socket_if_owned with original (dev, ino) must NOT remove the replacement.
  assert!(!remove_unix_socket_if_owned(&sock_path, orig_dev, orig_ino));
  assert!(sock_path.exists());

  // Dropping the original listener and cleanup guard must NOT remove the replacement socket.
  drop(orig_listener);
  drop(orig_cleanup);
  assert!(sock_path.exists());
  let current_meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_eq!((current_meta.dev(), current_meta.ino()), (repl_dev, repl_ino));

  // Dropping replacement removes its own socket.
  drop(replacement);
  assert!(!sock_path.exists());

  // disarm() leaves the socket on disk; take() transfers cleanup ownership.
  let mut disarmed = bind_unix_listener(&sock_path, None).expect("bind for disarm");
  let (dev, ino) = disarmed.id().unwrap();
  disarmed.disarm();
  assert_eq!(disarmed.id(), None);
  assert_eq!(disarmed.path(), None);
  drop(disarmed);
  assert!(sock_path.exists());

  let mut manual = UnixSocketCleanup::new(sock_path.clone(), dev, ino);
  let taken = manual.take();
  assert_eq!(taken, Some((sock_path.clone(), dev, ino)));
  assert_eq!(manual.id(), None);
  drop(manual);
  assert!(sock_path.exists());
  assert!(remove_unix_socket_if_owned(&sock_path, dev, ino));
  assert!(!sock_path.exists());
}

#[test]
fn pinned_dirfd_cleanup_survives_parent_rename_and_protects_decoy_at_old_path() {
  let root = TempDir::new("uds-dirfd-swap");
  let orig_dir = root.create_dir("orig");
  let moved_dir = root.join("moved");
  let orig_sock = orig_dir.join("svc.sock");

  let bound = bind_unix_listener(&orig_sock, Some(0o600)).expect("bind in orig_dir");
  assert!(orig_sock.exists());

  // Rename orig_dir -> moved_dir and place a brand-new directory + decoy socket at orig_dir.
  std::fs::rename(&orig_dir, &moved_dir).expect("rename parent dir");
  std::fs::create_dir(&orig_dir).expect("recreate orig_dir");
  let decoy = bind_unix_listener(&orig_sock, Some(0o600)).expect("bind decoy at old path");
  let moved_sock = moved_dir.join("svc.sock");
  assert!(moved_sock.exists());
  assert!(orig_sock.exists());

  // Dropping `bound` must unlink the original socket inside `moved_dir` via its pinned dirfd
  // and leave the decoy socket at `orig_sock` completely untouched.
  drop(bound);
  assert!(!moved_sock.exists(), "pinned dirfd cleanup must unlink the socket in the moved directory");
  assert!(orig_sock.exists(), "decoy socket at old path must not be touched");

  drop(decoy);
  assert!(!orig_sock.exists());
}

#[test]
fn concurrent_bind_allows_only_one_active_listener() {
  use std::sync::{Arc, Barrier};

  let dir = TempDir::new("uds-concurrent-bind");
  let sock_path = dir.join("race.sock");
  let threads = 8;
  let barrier = Arc::new(Barrier::new(threads));

  let results: Vec<_> = std::thread::scope(|s| {
    let handles: Vec<_> = (0..threads)
      .map(|_| {
        let barrier = Arc::clone(&barrier);
        let sock_path = sock_path.clone();
        s.spawn(move || {
          barrier.wait();
          bind_unix_listener(&sock_path, Some(0o600))
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("thread panicked")).collect()
  });

  let mut winners = Vec::new();
  for res in results {
    match res {
      Ok(bound) => winners.push(bound),
      Err(err) => assert!(matches!(err.kind(), ErrorKind::AddrInUse | ErrorKind::AlreadyExists), "unexpected concurrent bind error: {err:?}"),
    }
  }
  assert_eq!(winners.len(), 1, "exactly one concurrent bind must succeed");
  let winner = winners.pop().unwrap();
  let meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_eq!(winner.id(), Some((meta.dev(), meta.ino())));
  assert!(!has_stage_dirs(dir.path()), "no staging directories may remain after concurrent binds");

  let _client = UnixStream::connect(&sock_path).expect("connect to winning listener");
  let (_accepted, _) = winner.listener().accept().expect("accept on winning listener");

  drop(winner);
  assert!(!sock_path.exists());
}

#[test]
fn concurrent_bind_recovers_stale_socket_without_overwriting_winner() {
  use std::sync::{Arc, Barrier};

  let dir = TempDir::new("uds-concurrent-stale");
  let sock_path = dir.join("stale.sock");
  {
    let stale = UnixListener::bind(&sock_path).expect("bind stale listener");
    drop(stale);
  }
  let stale_meta = std::fs::symlink_metadata(&sock_path).unwrap();
  let stale_id = (stale_meta.dev(), stale_meta.ino());

  let threads = 8;
  let barrier = Arc::new(Barrier::new(threads));

  let results: Vec<_> = std::thread::scope(|s| {
    let handles: Vec<_> = (0..threads)
      .map(|_| {
        let barrier = Arc::clone(&barrier);
        let sock_path = sock_path.clone();
        s.spawn(move || {
          barrier.wait();
          bind_unix_listener(&sock_path, Some(0o600))
        })
      })
      .collect();
    handles.into_iter().map(|h| h.join().expect("thread panicked")).collect()
  });

  let mut winners = Vec::new();
  for res in results {
    match res {
      Ok(bound) => winners.push(bound),
      Err(err) => assert!(matches!(err.kind(), ErrorKind::AddrInUse | ErrorKind::AlreadyExists), "unexpected concurrent stale recovery error: {err:?}"),
    }
  }
  assert_eq!(winners.len(), 1, "exactly one concurrent stale-socket replacement must succeed");
  let winner = winners.pop().unwrap();
  let meta = std::fs::symlink_metadata(&sock_path).unwrap();
  assert_ne!((meta.dev(), meta.ino()), stale_id, "stale socket must be replaced with a new inode");
  assert_eq!(winner.id(), Some((meta.dev(), meta.ino())));
  assert!(!has_stage_dirs(dir.path()));

  let _client = UnixStream::connect(&sock_path).expect("connect to recovered listener");
  let (_accepted, _) = winner.listener().accept().expect("accept on recovered listener");

  drop(winner);
  assert!(!sock_path.exists());
}

#[test]
fn concurrent_bind_never_overwrites_non_socket_file() {
  use std::sync::{Arc, Barrier};

  let dir = TempDir::new("uds-concurrent-file");
  let target = dir.write_file("occupied.sock", b"keep-intact");
  let threads = 6;
  let barrier = Arc::new(Barrier::new(threads));

  std::thread::scope(|s| {
    let handles: Vec<_> = (0..threads)
      .map(|_| {
        let barrier = Arc::clone(&barrier);
        let target = target.clone();
        s.spawn(move || {
          barrier.wait();
          bind_unix_listener(&target, Some(0o600))
        })
      })
      .collect();
    for h in handles {
      let err = h.join().expect("thread panicked").expect_err("non-socket target must fail");
      assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    }
  });

  assert_eq!(std::fs::read(&target).unwrap(), b"keep-intact");
  assert!(!has_stage_dirs(dir.path()));
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_proc_fd_bind_and_probe_bypass_ambient_sun_path_limit() {
  let root = TempDir::new("uds-long-path");
  let mut deep = root.path().to_path_buf();
  for i in 0..4 {
    deep.push(format!("segment_{i}_aaaaaaaaaaaaaaaaaaaa"));
  }
  std::fs::create_dir_all(&deep).expect("create deep directory");
  let sock_path = deep.join("service.sock");
  assert!(sock_path.as_os_str().len() > 108, "test path must exceed Linux sun_path limit of 108 bytes");

  // Binding succeeds via /proc/self/fd/<stage_fd>/s despite ambient path exceeding sun_path limit.
  let mut bound = bind_unix_listener(&sock_path, Some(0o600)).expect("bind via /proc/self/fd must bypass sun_path limit");
  assert!(sock_path.exists());
  assert!(!has_stage_dirs(&deep));

  // Probing active socket succeeds via /proc/self/fd/<sock_fd> and rejects with AddrInUse.
  let err = bind_unix_listener(&sock_path, Some(0o600)).expect_err("active socket at long path must be rejected");
  assert_eq!(err.kind(), ErrorKind::AddrInUse);

  // Leave a stale socket behind and verify stale recovery also works via /proc/self/fd/<sock_fd>.
  let stale_id = bound.id().unwrap();
  bound.disarm();
  drop(bound);
  assert!(sock_path.exists());

  let recovered = bind_unix_listener(&sock_path, Some(0o600)).expect("stale recovery via /proc/self/fd must succeed");
  assert_ne!(recovered.id(), Some(stale_id));
  assert!(!has_stage_dirs(&deep));

  drop(recovered);
  assert!(!sock_path.exists());
}
