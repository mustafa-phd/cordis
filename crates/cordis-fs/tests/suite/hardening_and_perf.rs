use cordis_fs::AccessMode;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use std::fmt;

#[derive(Debug)]
struct BinErr(String);

impl fmt::Display for BinErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for BinErr {}
impl ser::Error for BinErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}
impl de::Error for BinErr {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

struct NonSelfDescribingSerializer {
  out: Vec<u8>,
}

impl Serializer for &mut NonSelfDescribingSerializer {
  type Ok = ();
  type Error = BinErr;
  type SerializeSeq = ser::Impossible<(), BinErr>;
  type SerializeTuple = ser::Impossible<(), BinErr>;
  type SerializeTupleStruct = ser::Impossible<(), BinErr>;
  type SerializeTupleVariant = ser::Impossible<(), BinErr>;
  type SerializeMap = ser::Impossible<(), BinErr>;
  type SerializeStruct = ser::Impossible<(), BinErr>;
  type SerializeStructVariant = ser::Impossible<(), BinErr>;

  fn is_human_readable(&self) -> bool {
    false
  }
  fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
    self.out.push(v);
    Ok(())
  }
  fn serialize_bool(self, _: bool) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_i8(self, _: i8) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_i16(self, _: i16) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_i32(self, _: i32) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_i64(self, _: i64) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_u16(self, _: u16) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_u32(self, _: u32) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_u64(self, _: u64) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_f32(self, _: f32) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_f64(self, _: f64) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_char(self, _: char) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_str(self, _: &str) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, _: &T) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<Self::Ok, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(BinErr("unsupported".into()))
  }
}

struct NonSelfDescribingDeserializer<'de> {
  input: &'de [u8],
}

impl<'de> Deserializer<'de> for &mut NonSelfDescribingDeserializer<'de> {
  type Error = BinErr;

  fn is_human_readable(&self) -> bool {
    false
  }
  fn deserialize_any<V: de::Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
    Err(BinErr("postcard-style non-self-describing format does not support deserialize_any".into()))
  }
  fn deserialize_u8<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    let (&byte, rest) = self.input.split_first().ok_or_else(|| BinErr("unexpected EOF".into()))?;
    self.input = rest;
    visitor.visit_u8(byte)
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

#[test]
fn access_mode_non_self_describing_binary_roundtrip_and_human_readable_compat() {
  for bits in 0u8..=7 {
    let mode = AccessMode::from_bits_truncate(bits);
    let mut ser = NonSelfDescribingSerializer { out: Vec::new() };
    mode.serialize(&mut ser).expect("serialize_u8 must succeed");
    assert_eq!(ser.out, vec![bits]);

    let mut de = NonSelfDescribingDeserializer { input: &ser.out };
    let decoded = AccessMode::deserialize(&mut de).expect("non-self-describing binary deserialize must succeed");
    assert_eq!(decoded, mode);
    assert!(de.input.is_empty());
  }

  for invalid in [8u8, 15, 255] {
    let bytes = [invalid];
    let mut de = NonSelfDescribingDeserializer { input: &bytes };
    let err = AccessMode::deserialize(&mut de).expect_err("out-of-range bits must fail");
    assert!(err.0.contains("invalid access mode bits"), "unexpected error: {}", err.0);
  }

  // Human-readable JSON still supports both integer bitmasks and string names.
  assert_eq!(serde_json::from_str::<AccessMode>("0").unwrap(), AccessMode::F_OK);
  assert_eq!(serde_json::from_str::<AccessMode>("6").unwrap(), AccessMode::READ_WRITE);
  assert_eq!(serde_json::from_str::<AccessMode>("\"exists\"").unwrap(), AccessMode::F_OK);
  assert_eq!(serde_json::from_str::<AccessMode>("\"read\"").unwrap(), AccessMode::R_OK);
  assert_eq!(serde_json::from_str::<AccessMode>("\"write\"").unwrap(), AccessMode::W_OK);
  assert_eq!(serde_json::from_str::<AccessMode>("\"execute\"").unwrap(), AccessMode::X_OK);
  assert_eq!(serde_json::from_str::<AccessMode>("\"rw\"").unwrap(), AccessMode::READ_WRITE);
  assert_eq!(serde_json::from_str::<AccessMode>("\"all\"").unwrap(), AccessMode::ALL);
  assert!(serde_json::from_str::<AccessMode>("8").is_err());
  assert!(serde_json::from_str::<AccessMode>("\"bogus\"").is_err());
}

#[cfg(all(unix, feature = "local", not(target_arch = "wasm32")))]
mod local_hardening_tests {
  use crate::common::{TestDir, WatchHarness, confined_local_fs, local_fs, next_matching_event, watch_hub_lock};
  use cordis_fs::{CopyOptions, Fs, FsErrorCode, FsIntercept, FsPermissionSet, LocalFs, WalkOptions, WatchEventKind, WatchMode, WatchOptions};
  use futures_util::StreamExt;
  use std::os::unix::fs::PermissionsExt;
  use std::sync::{Arc, Mutex};
  use std::time::Duration;
  use tokio::sync::oneshot;

  #[tokio::test]
  async fn copy_single_symlink_destination_enforces_write_policy() {
    let dir = TestDir::new("copy-single-symlink-policy");
    let outside = TestDir::new("copy-single-symlink-outside");
    dir.mkdir("out");
    dir.write("src.txt", "new-payload");
    dir.write("readonly.txt", "protected-inside");
    dir.write("out/allowed_target.txt", "old-allowed");
    outside.write("secret.txt", "protected-outside");

    dir.symlink(outside.join("secret.txt"), "out/escape_link");
    dir.symlink(dir.join("readonly.txt"), "out/ro_link");
    dir.symlink(dir.join("out/allowed_target.txt"), "out/ok_link");

    let base = local_fs();
    let restricted = base.with_intercept(FsIntercept::allow(dir.url("").as_str(), FsPermissionSet::READ).with_rule(dir.url("out/").as_str(), FsPermissionSet::READ | FsPermissionSet::WRITE)).unwrap();

    // 1. Default copy to symlink escaping outside allowed write prefix must be denied.
    let err = restricted.copy(dir.url("src.txt"), dir.url("out/escape_link")).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "expected InterceptDenied, got {err:?}");
    assert_eq!(std::fs::read_to_string(outside.join("secret.txt")).unwrap(), "protected-outside");

    // 2. Default copy to symlink targeting read-only sibling outside write prefix must be denied.
    let err = restricted.copy(dir.url("src.txt"), dir.url("out/ro_link")).await.unwrap_err();
    assert_eq!(err.code, FsErrorCode::InterceptDenied, "expected InterceptDenied, got {err:?}");
    assert_eq!(std::fs::read_to_string(dir.join("readonly.txt")).unwrap(), "protected-inside");

    // 3. Default copy to symlink targeting an allowed writable path succeeds.
    let copied = restricted.copy(dir.url("src.txt"), dir.url("out/ok_link")).await.unwrap();
    assert_eq!(copied, "new-payload".len() as u64);
    assert_eq!(std::fs::read_to_string(dir.join("out/allowed_target.txt")).unwrap(), "new-payload");

    // 4. Copying a symlink source with default CopyOptions replaces destination without following it.
    dir.symlink(dir.join("out/allowed_target.txt"), "out/src_sym");
    restricted.copy_with(dir.url("out/src_sym"), dir.url("out/ro_link"), CopyOptions::default()).await.unwrap();
    assert_eq!(std::fs::read_to_string(dir.join("readonly.txt")).unwrap(), "protected-inside");
  }

  #[tokio::test]
  async fn confined_poll_covered_downgrade_drops_wider_recursive_scan() {
    let _hub_guard = watch_hub_lock().write().await;
    let dir = TestDir::new("confined-poll-covered-downgrade");
    dir.mkdir("parent/child/deep");
    dir.mkdir("outside_parent");
    dir.write("outside_parent/secret.txt", "v1");
    dir.symlink(dir.join("outside_parent/secret.txt"), "parent/child/deep/escape.txt");

    // Watcher 1: recursive confined to parent/ (narrower).
    let fs_narrow = confined_local_fs(&dir.url("parent/"), FsPermissionSet::all());
    // Watcher 2 & 3: confined to root/ (wider!).
    let fs_wide = confined_local_fs(&dir.url(""), FsPermissionSet::all());

    let poll_rec = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, mode: WatchMode::Poll, poll_interval_ms: Some(20), ..Default::default() };
    let poll_non_rec = WatchOptions { debounce_ms: Some(0), recursive: false, follow_symlinks: true, mode: WatchMode::Poll, poll_interval_ms: Some(20), ..Default::default() };

    let mut w_parent_rec = WatchHarness::start_exclusive(&fs_narrow, &dir.url("parent/"), poll_rec.clone()).await;
    let w_child_wide_rec = WatchHarness::start_exclusive(&fs_wide, &dir.url("parent/child/"), poll_rec).await;
    let mut w_child_wide_non_rec = WatchHarness::start_exclusive(&fs_wide, &dir.url("parent/child/"), poll_non_rec).await;

    // Removing the wider recursive watch while parent/ still holds a recursive watch triggers
    // a covered Downgrade on parent/child/. The stale recursive entry with confine_root=root/
    // must be replaced with a non-recursive entry, not left scanning parent/child/deep/ recursively.
    w_child_wide_rec.dispose();

    // Mutate outside_parent/secret.txt (reachable via parent/child/deep/escape.txt only if
    // the stale wider recursive entry survived!) and write fence files.
    dir.write("outside_parent/secret.txt", "v2-changed");
    dir.write("parent/child/deep/deep_fence.txt", "deep");
    dir.write("parent/child/top_fence.txt", "top");

    let mut parent_saw_escape = false;
    let parent_got_fence = next_matching_event(
      &mut w_parent_rec.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().ends_with("/escape.txt") || e.url.as_str().ends_with("/secret.txt") {
          parent_saw_escape = true;
        }
      },
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/parent/child/deep/deep_fence.txt"),
    )
    .await;
    assert!(parent_got_fence.is_some(), "parent recursive watcher must still receive deep_fence.txt");
    assert!(!parent_saw_escape, "parent narrow watcher must never receive events outside parent/");

    let mut non_rec_saw_deep = false;
    let non_rec_got_top = next_matching_event(
      &mut w_child_wide_non_rec.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().contains("/deep/") {
          non_rec_saw_deep = true;
        }
      },
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/parent/child/top_fence.txt"),
    )
    .await;
    assert!(non_rec_got_top.is_some(), "non-recursive child watcher must receive top_fence.txt");
    assert!(!non_rec_saw_deep, "downgraded non-recursive child watcher must not scan parent/child/deep/");

    w_child_wide_non_rec.dispose();
    w_parent_rec.dispose();
  }

  #[tokio::test]
  async fn confined_poll_mid_poll_symlink_swap_blocks_escape_and_preserves_state() {
    let _hub_guard = watch_hub_lock().write().await;
    let dir = TestDir::new("confined-poll-symlink-swap");
    let outside = TestDir::new("confined-poll-symlink-swap-outside");
    dir.mkdir("watched");
    dir.write("watched/keep.txt", "keep");
    outside.write("secret.txt", "outside-secret");

    let fs = confined_local_fs(&dir.url("watched/"), FsPermissionSet::all());
    let opts = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, mode: WatchMode::Poll, poll_interval_ms: Some(20), ..Default::default() };
    let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), opts).await;

    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = Mutex::new(Some(err_tx));
    let _err_unsub = wh.watcher.on_error(move |err| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(err);
      }
    });

    // Mid-poll symlink swap: replace watched/ with a symlink pointing outside confinement.
    std::fs::rename(dir.join("watched"), dir.join("watched_bak")).unwrap();
    dir.symlink(outside.path(), "watched");

    let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for mid-poll symlink swap error").unwrap();
    assert!(
      matches!(err.code, FsErrorCode::InterceptDenied | FsErrorCode::PermissionDenied | FsErrorCode::Unknown | FsErrorCode::InvalidPath),
      "unexpected error code on mid-poll symlink swap: {err:?}"
    );

    // Restore watched/ and create a new file to verify recovery without false mass-delete/recreate.
    std::fs::remove_file(dir.join("watched")).unwrap();
    std::fs::rename(dir.join("watched_bak"), dir.join("watched")).unwrap();
    dir.write("watched/after.txt", "recovered");

    let mut saw_keep_remove = false;
    let mut saw_keep_recreate = false;
    let mut saw_secret = false;
    let got_after = next_matching_event(
      &mut wh.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().ends_with("/keep.txt") {
          if e.kind == WatchEventKind::Remove {
            saw_keep_remove = true;
          } else if e.kind == WatchEventKind::Create {
            saw_keep_recreate = true;
          }
        }
        if e.url.as_str().ends_with("/secret.txt") {
          saw_secret = true;
        }
      },
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/after.txt"),
    )
    .await;
    assert!(got_after.is_some(), "expected recovery Create event for after.txt");
    assert!(!saw_keep_remove, "mid-poll symlink swap must not cause false Remove of keep.txt");
    assert!(!saw_keep_recreate, "mid-poll symlink swap must not cause false re-Create of keep.txt");
    assert!(!saw_secret, "mid-poll symlink swap must never leak outside secret.txt");

    wh.dispose();
  }

  #[tokio::test]
  async fn confined_poll_transient_unreadable_root_preserves_state_without_delete_storm() {
    let _hub_guard = watch_hub_lock().write().await;
    let dir = TestDir::new("confined-poll-transient-perm");
    dir.mkdir("watched");
    dir.write("watched/a.txt", "alpha");
    dir.write("watched/b.txt", "beta");

    // Verify chmod 0o000 actually blocks reads for this process (skip if running with CAP_DAC_OVERRIDE/root).
    let probe_dir = dir.join("perm_probe");
    std::fs::create_dir(&probe_dir).unwrap();
    std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let enforced = std::fs::read_dir(&probe_dir).is_err();
    let _ = std::fs::set_permissions(&probe_dir, std::fs::Permissions::from_mode(0o755));
    if !enforced {
      return;
    }

    let fs = confined_local_fs(&dir.url("watched/"), FsPermissionSet::all());
    let opts = WatchOptions { debounce_ms: Some(0), recursive: true, follow_symlinks: true, mode: WatchMode::Poll, poll_interval_ms: Some(20), ..Default::default() };
    let mut wh = WatchHarness::start_exclusive(&fs, &dir.url("watched/"), opts).await;

    let (err_tx, err_rx) = oneshot::channel();
    let err_tx = Mutex::new(Some(err_tx));
    let _err_unsub = wh.watcher.on_error(move |err| {
      if let Some(tx) = err_tx.lock().unwrap().take() {
        let _ = tx.send(err);
      }
    });

    let watched_path = dir.join("watched");
    std::fs::set_permissions(&watched_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), err_rx).await.expect("timed out waiting for transient permission error").unwrap();
    let _ = std::fs::set_permissions(&watched_path, std::fs::Permissions::from_mode(0o755));
    assert_eq!(err.code, FsErrorCode::PermissionDenied, "expected PermissionDenied, got {err:?}");

    // Create a new file after permissions are restored; prior files must NOT emit Remove or re-Create.
    dir.write("watched/c.txt", "gamma");
    let mut saw_false_delete = false;
    let mut saw_false_recreate = false;
    let got_c = next_matching_event(
      &mut wh.rx,
      Duration::from_secs(5),
      |e| {
        if e.url.as_str().ends_with("/a.txt") || e.url.as_str().ends_with("/b.txt") {
          if e.kind == WatchEventKind::Remove {
            saw_false_delete = true;
          } else if e.kind == WatchEventKind::Create {
            saw_false_recreate = true;
          }
        }
      },
      |e| e.kind == WatchEventKind::Create && e.url.as_str().ends_with("/watched/c.txt"),
    )
    .await;
    assert!(got_c.is_some(), "expected Create event for c.txt after permissions restored");
    assert!(!saw_false_delete, "transient unreadable root must not emit false Remove storm");
    assert!(!saw_false_recreate, "transient unreadable root must not emit false re-Create storm");

    wh.dispose();
  }

  async fn collect_walk_rels(fs: &Fs, url: &url::Url, opts: WalkOptions) -> Vec<(String, cordis_fs::EntryType, usize, bool)> {
    let mut items = Vec::new();
    let mut stream = fs.walk_with(url.clone(), opts);
    while let Some(res) = stream.next().await {
      let ent = res.expect("walk entry ok");
      items.push((ent.relative_path, ent.entry_type, ent.depth, ent.stat.is_some()));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)).then(a.3.cmp(&b.3)));
    items
  }

  #[tokio::test]
  async fn parallel_walk_matches_serial_walk_across_options_and_confinement() {
    let dir = TestDir::new("parallel-walk-parity");
    dir.write(".gitignore", "*.ignored\n");
    dir.write("root.rs", "fn main() {}");
    dir.write("skip.ignored", "nope");
    dir.write(".hidden_file", "hidden");
    for i in 0..8usize {
      dir.write(&format!("sub_{i}/a.rs"), "pub fn a() {}");
      dir.write(&format!("sub_{i}/b.tmp"), "temp");
      dir.write(&format!("sub_{i}/nested/deep_{i}.rs"), "pub fn deep() {}");
    }
    dir.write("sub_0/.gitignore", "nested/\n");
    dir.symlink(dir.join("sub_1"), "sym_to_sub1");
    dir.symlink(dir.join("."), "sym_cycle");

    let fs_unconfined = local_fs();
    let fs_confined = Fs::new();
    let _confined_guard = fs_confined.mount("file:///", Arc::new(LocalFs::confined(dir.path()))).unwrap();

    let root_url = dir.url("");
    let cases = vec![
      WalkOptions::default(),
      WalkOptions::default().gitignore(true).parents(true).ignore_hidden(true),
      WalkOptions { exclude: vec!["*.tmp".into()], min_depth: 2, max_depth: Some(3), include_dirs: false, stat: true, ..Default::default() },
      WalkOptions { follow_symlinks: true, ignore_hidden: true, ..Default::default() },
    ];

    for base_opts in cases {
      let serial = collect_walk_rels(&fs_unconfined, &root_url, base_opts.clone().threads(1)).await;
      let par4 = collect_walk_rels(&fs_unconfined, &root_url, base_opts.clone().threads(4)).await;
      let par_auto = collect_walk_rels(&fs_unconfined, &root_url, base_opts.clone().threads(0)).await;
      assert_eq!(par4, serial, "parallel(4) walk diverged from serial for {base_opts:?}");
      assert_eq!(par_auto, serial, "parallel(0) walk diverged from serial for {base_opts:?}");

      let conf_serial = collect_walk_rels(&fs_confined, &root_url, base_opts.clone().threads(1)).await;
      let conf_par4 = collect_walk_rels(&fs_confined, &root_url, base_opts.clone().threads(4)).await;
      assert_eq!(conf_par4, conf_serial, "confined parallel(4) walk diverged from serial for {base_opts:?}");
    }

    // max_entries bound in parallel mode.
    let limited = collect_walk_rels(&fs_unconfined, &root_url, WalkOptions { max_entries: Some(5), threads: 4, ..Default::default() }).await;
    assert_eq!(limited.len(), 5, "parallel walk must respect max_entries");

    // Early stream drop terminates cleanly without hanging.
    let mut early = fs_unconfined.walk_with(root_url.clone(), WalkOptions::default().threads(4));
    let first = early.next().await;
    assert!(first.is_some());
    drop(early);
  }
}

#[cfg(all(feature = "memory", not(target_arch = "wasm32")))]
#[tokio::test]
async fn concurrent_lock_free_mount_lookups_during_mount_churn() {
  use cordis_fs::{Fs, MemoryFs};
  use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
  };

  let fs = Fs::new();
  let mem_a = Arc::new(MemoryFs::new());
  let _guard_a = fs.mount("memory://a/", Arc::clone(&mem_a) as Arc<dyn cordis_fs::FsProvider>).unwrap();
  fs.write_file("memory://a/item.txt", "ok").await.unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(Barrier::new(5));
  let mut readers = Vec::new();
  for _ in 0..4 {
    let fs_r = fs.clone();
    let stop_r = Arc::clone(&stop);
    let b_r = Arc::clone(&barrier);
    readers.push(std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
      b_r.wait();
      let mut reads = 0usize;
      while !stop_r.load(Ordering::Acquire) || reads < 50 {
        let data = rt.block_on(fs_r.read_bytes("memory://a/item.txt")).unwrap();
        assert_eq!(data, b"ok");
        reads += 1;
      }
      reads
    }));
  }

  barrier.wait();
  for _ in 0..40 {
    let mem_b = Arc::new(MemoryFs::new());
    let g = fs.mount("memory://b/", mem_b).unwrap();
    fs.write_file("memory://b/tmp.txt", "b").await.unwrap();
    assert_eq!(fs.read_text("memory://b/tmp.txt").await.unwrap(), "b");
    drop(g);
  }
  stop.store(true, Ordering::Release);

  for h in readers {
    assert!(h.join().unwrap() >= 50);
  }
}
