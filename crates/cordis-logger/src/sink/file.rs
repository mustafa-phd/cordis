use std::collections::hash_map::RandomState;
use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::hash::{BuildHasher as _, Hasher as _};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, mpsc as std_mpsc};
use std::thread;
use std::time::Duration;

use super::native::{ConsoleBackend, FILE_WRITE_BUF_CAP, Sink};
use super::{ErrorSlot, Exporter, ExporterConfig, RotationPolicy};
use crate::format::FormatOptions;
use crate::message::Message;
use cordis_core::lock::lock;
#[cfg(unix)]
use cordis_fs::local::safe_open::CapMetadataExt as _;
use cordis_fs::local::safe_open::{
  CapDir, SafeOpenOptions, create_dir_all_nofollow_temp as create_dir_all_nofollow, has_trailing_separator, open_leaf_nofollow_in_dir, open_regular_file_in_dir, rename_noreplace, sync_dir,
};
use cordis_integrity::ascii::{DEC_DIGITS_LUT, parse_ascii_u64};

const GZIP_TEMP_ATTEMPTS: usize = 64;
const ROTATION_QUEUE_CAP: usize = 64;
static GZIP_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);
static GZIP_TEMP_SEED: LazyLock<u64> = LazyLock::new(|| {
  let mut hasher = RandomState::new().build_hasher();
  hasher.write_u32(std::process::id());
  hasher.write_u64(0x9e37_79b9_7f4a_7c15);
  hasher.finish()
});

fn next_gzip_temp_name() -> String {
  let seq = GZIP_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
  let mut z = GZIP_TEMP_SEED.wrapping_add(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  let nonce = z ^ (z >> 31);
  format!(".cordis-gz-{}-{nonce:016x}.tmp", std::process::id())
}

struct TempCleanup<'a> {
  dir: &'a CapDir,
  name: String,
  committed: bool,
}

impl Drop for TempCleanup<'_> {
  fn drop(&mut self) {
    if !self.committed {
      let _ = self.dir.remove_file(&self.name);
    }
  }
}

#[cfg(unix)]
fn same_regular_inode(dir: &CapDir, name: &OsStr, file: &File) -> bool {
  use std::os::unix::fs::MetadataExt as _;
  let (Ok(fmeta), Ok(dmeta)) = (file.metadata(), dir.symlink_metadata(name)) else {
    return false;
  };
  dmeta.is_file() && !dmeta.file_type().is_symlink() && dmeta.dev() == fmeta.dev() && dmeta.ino() == fmeta.ino()
}

fn create_gzip_temp_file(dir: &CapDir) -> io::Result<(File, TempCleanup<'_>)> {
  let opts = SafeOpenOptions::write_create_new();
  for _ in 0..GZIP_TEMP_ATTEMPTS {
    let name = next_gzip_temp_name();
    match open_leaf_nofollow_in_dir(dir, OsStr::new(&name), opts) {
      Ok(file) => {
        let mut cleanup = TempCleanup { dir, name, committed: false };
        match file.try_lock() {
          Ok(()) => {
            #[cfg(unix)]
            if !same_regular_inode(dir, OsStr::new(&cleanup.name), &file) {
              cleanup.committed = true;
              continue;
            }
            return Ok((file, cleanup));
          }
          Err(std::fs::TryLockError::WouldBlock) => {
            cleanup.committed = true;
            continue;
          }
          Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
      }
      Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
      Err(e) => return Err(e),
    }
  }
  Err(io::Error::new(io::ErrorKind::AlreadyExists, "exceeded 64 gzip temp file collision retries"))
}

fn rename_no_clobber(dir: &CapDir, from: &str, to: &str) -> io::Result<()> {
  match rename_noreplace(dir, OsStr::new(from), OsStr::new(to)) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == io::ErrorKind::Unsupported => match dir.symlink_metadata(to) {
      Err(me) if me.kind() == io::ErrorKind::NotFound => dir.rename(from, dir, to),
      Ok(_) => Err(io::Error::new(io::ErrorKind::AlreadyExists, "archive destination already exists")),
      Err(me) => Err(me),
    },
    Err(e) => Err(e),
  }
}

fn stage_gzip_archive(dir: &CapDir, src_name: &str, gz_name: &str) -> io::Result<u64> {
  let mut src = open_regular_file_in_dir(dir, OsStr::new(src_name), false)?;
  let (mut dst, mut cleanup) = create_gzip_temp_file(dir)?;
  let compressed = super::gzip::compress_to_gzip(&mut src, &mut dst)?;
  dst.flush()?;
  dst.sync_all()?;
  drop(src);
  #[cfg(not(unix))]
  drop(dst);
  rename_no_clobber(dir, &cleanup.name, gz_name)?;
  cleanup.committed = true;
  #[cfg(unix)]
  drop(dst);
  let _ = dir.remove_file(src_name);
  Ok(compressed)
}

fn cleanup_orphan_gzip_temps(dir: &CapDir) {
  let Ok(entries) = dir.entries() else { return };
  #[cfg(unix)]
  let open_opts = SafeOpenOptions::read_only();
  #[cfg(not(unix))]
  let open_opts = SafeOpenOptions { write: true, ..SafeOpenOptions::default() };
  let mut removed_any = false;
  for entry in entries.take(16_384) {
    let Ok(entry) = entry else { continue };
    let name = entry.file_name();
    if !name.to_str().is_some_and(|n| n.starts_with(".cordis-gz-") && n.ends_with(".tmp")) {
      continue;
    }
    if !dir.symlink_metadata(&name).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink()) {
      continue;
    }
    let Ok(file) = open_leaf_nofollow_in_dir(dir, &name, open_opts) else {
      continue;
    };
    if file.try_lock().is_err() {
      continue;
    }
    #[cfg(unix)]
    if !same_regular_inode(dir, &name, &file) {
      continue;
    }
    #[cfg(not(unix))]
    drop(file);
    if dir.remove_file(&name).is_ok() {
      removed_any = true;
    }
  }
  if removed_any {
    let _ = sync_dir(dir);
  }
}

fn invalid(msg: &str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg)
}
struct CachedArchive {
  stamp: [u8; 16],
  seq: u64,
  name: OsString,
  bytes: u64,
  ts_ms: u64,
}
impl CachedArchive {
  fn sort_key(&self) -> (u64, [u8; 16], u64, &OsStr) {
    (self.ts_ms, self.stamp, self.seq, self.name.as_os_str())
  }
}
fn stamp_epoch_ms(sb: &[u8]) -> Option<u64> {
  let (y, m, d) = (i64::try_from(parse_ascii_u64(&sb[0..4])?).ok()?, u32::try_from(parse_ascii_u64(&sb[5..7])?).ok()?, u32::try_from(parse_ascii_u64(&sb[8..10])?).ok()?);
  if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
    return None;
  }
  let days = cordis_integrity::days_from_civil(y, m, d);
  if cordis_integrity::civil_from_days(days) != (y, m as u8, d as u8) {
    return None;
  }
  let hour = if sb.len() >= 13 { u32::try_from(parse_ascii_u64(&sb[11..13])?).ok()? } else { 0 };
  let min = if sb.len() >= 16 { u32::try_from(parse_ascii_u64(&sb[14..16])?).ok()? } else { 0 };
  if hour >= 24 || min >= 60 {
    return None;
  }
  let secs = days.checked_mul(86_400)?.checked_add(i64::from(hour) * 3_600 + i64::from(min) * 60)?;
  u64::try_from(secs).ok()?.checked_mul(1_000)
}
fn scan_archives(dir: &CapDir, base: &str, max_entries: usize) -> io::Result<(Vec<(CachedArchive, bool)>, bool)> {
  let (mut out, mut truncated) = (Vec::new(), false);
  for (idx, entry) in dir.entries()?.take(max_entries.saturating_add(1)).enumerate() {
    let entry = entry?;
    if idx >= max_entries {
      truncated = true;
      break;
    }
    let name = entry.file_name();
    if let Some((stamp, seq, bucket_start_ms, bucket_span_ms)) = name.to_str().and_then(|n| {
      let n = n.strip_suffix(".gz").unwrap_or(n);
      let (st, sq) = n.strip_prefix(base)?.strip_prefix('.')?.split_once('.')?;
      let sb = st.as_bytes();
      if !matches!(sb.len(), 10 | 13 | 16)
        || !sb.iter().enumerate().all(|(i, &c)| if matches!(i, 4 | 7 | 10 | 13) { c == b'-' } else { c.is_ascii_digit() })
        || sq.is_empty()
        || !sq.bytes().all(|c| c.is_ascii_digit())
      {
        return None;
      }
      let bucket_start_ms = stamp_epoch_ms(sb)?;
      let bucket_span_ms = match sb.len() {
        16 => 60_000,
        13 => 3_600_000,
        _ => 86_400_000,
      };
      let mut key = [0u8; 16];
      key[..sb.len()].copy_from_slice(sb);
      parse_ascii_u64(sq.as_bytes()).map(|s| (key, s, bucket_start_ms, bucket_span_ms))
    }) {
      let is_file = entry.file_type().is_ok_and(|ft| ft.is_file());
      let bucket_end_ms = bucket_start_ms.saturating_add(bucket_span_ms);
      let (bytes, ts_ms) = if is_file {
        entry.metadata().map_or((0, bucket_start_ms), |m| {
          let ts = m
            .modified()
            .ok()
            .and_then(|t| t.into_std().duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .filter(|&mt| mt >= bucket_start_ms && mt < bucket_end_ms)
            .unwrap_or(bucket_start_ms);
          (m.len(), ts)
        })
      } else {
        (0, bucket_start_ms)
      };
      out.push((CachedArchive { stamp, seq, name, bytes, ts_ms }, is_file));
    }
  }
  Ok((out, truncated))
}
#[derive(Clone, Default)]
pub struct FileExporterConfig {
  pub path: PathBuf,
  pub exporter: ExporterConfig,
  pub rotation: RotationPolicy,
  pub compress: bool,
  pub max_files: Option<usize>,
  pub max_age: Option<Duration>,
  pub max_total_bytes: Option<u64>,
}
impl FileExporterConfig {
  pub fn new(path: impl Into<PathBuf>) -> Self {
    Self { path: path.into(), ..Self::default() }
  }
  builder_setters!(
    with_exporter_config(exporter: ExporterConfig),
    with_rotation(rotation: RotationPolicy),
    with_compress(compress: bool),
    with_max_files(max_files: Option<usize>),
    with_max_age(max_age: Option<Duration>),
    with_max_total_bytes(max_total_bytes: Option<u64>),
  );
}
#[derive(Clone, Copy)]
struct LastArchive {
  bucket: u64,
  stamp_buf: [u8; 16],
  stamp_len: usize,
  seq: u64,
}
#[derive(Clone, Copy)]
pub(super) struct BucketWindow {
  pub(super) bucket: u64,
  pub(super) start_ms: u64,
  pub(super) end_ms: u64,
  pub(super) should_rotate: bool,
}
struct ArchiveTask {
  src_name: String,
  gz_name: Option<String>,
  stamp: [u8; 16],
  seq: u64,
  archived_bytes: u64,
  ts_ms: u64,
  now_ms: u64,
  invalidate_cache: bool,
}

enum RotationTask {
  Archive(ArchiveTask),
  InvalidateAndDrain(std_mpsc::SyncSender<()>),
  Drain(std_mpsc::SyncSender<()>),
}

struct RotationState {
  dir: Arc<CapDir>,
  file_name: String,
  max_files: Option<usize>,
  max_age_ms: Option<u64>,
  max_total_bytes: Option<u64>,
  archives: Option<VecDeque<CachedArchive>>,
  archives_total_bytes: u64,
  pending: Arc<Mutex<HashSet<OsString>>>,
  last_error: Arc<ErrorSlot>,
}

impl RotationState {
  const fn has_retention(&self) -> bool {
    self.max_files.is_some() || self.max_age_ms.is_some() || self.max_total_bytes.is_some()
  }

  fn invalidate_cache(&mut self) {
    self.archives = None;
    self.archives_total_bytes = 0;
  }

  fn load_archives(&mut self, just_archived: Option<(&OsStr, u64)>) -> io::Result<bool> {
    let (entries, trunc) = scan_archives(&self.dir, &self.file_name, 16_384)?;
    let pending = lock(&self.pending).clone();
    let mut found: Vec<_> = entries
      .into_iter()
      .filter_map(|(mut a, reg)| {
        if !reg || pending.contains(&a.name) {
          return None;
        }
        if let Some((fresh_name, fresh_ts)) = just_archived
          && a.name.as_os_str() == fresh_name
        {
          a.ts_ms = fresh_ts;
        }
        Some(a)
      })
      .collect();
    found.sort_unstable_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    self.archives_total_bytes = found.iter().fold(0u64, |acc, a| acc.saturating_add(a.bytes));
    self.archives = Some(VecDeque::from(found));
    Ok(trunc)
  }

  fn prune_cached(&mut self, now_ms: u64, just_archived: Option<&(OsString, u64)>) -> io::Result<()> {
    let fresh_ref = just_archived.map(|(n, ts)| (n.as_os_str(), *ts));
    let mut rescanned = self.archives.is_none();
    let mut truncated = if self.archives.is_none() { self.load_archives(fresh_ref)? } else { false };
    let mut err = None;
    while let Some(front_name) = self.archives.as_ref().and_then(|a| {
      let front = a.front()?;
      let over_files = self.max_files.is_some_and(|lim| a.len() > lim);
      let over_bytes = self.max_total_bytes.is_some_and(|lim| self.archives_total_bytes > lim);
      let over_age = self.max_age_ms.is_some_and(|lim| now_ms.saturating_sub(front.ts_ms) > lim);
      (over_files || over_bytes || over_age).then(|| front.name.clone())
    }) {
      match self.dir.symlink_metadata(&front_name).and_then(|m| if m.is_file() { self.dir.remove_file(&front_name) } else { Ok(()) }) {
        Ok(()) => {
          if let Some(removed) = self.archives.as_mut().and_then(VecDeque::pop_front) {
            self.archives_total_bytes = self.archives_total_bytes.saturating_sub(removed.bytes);
          }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
          if !std::mem::replace(&mut rescanned, true) {
            self.invalidate_cache();
            truncated |= self.load_archives(fresh_ref)?;
          } else if let Some(removed) = self.archives.as_mut().and_then(VecDeque::pop_front) {
            self.archives_total_bytes = self.archives_total_bytes.saturating_sub(removed.bytes);
          }
        }
        Err(e) => {
          self.invalidate_cache();
          err = Some(e);
          break;
        }
      }
    }
    if truncated {
      self.invalidate_cache();
      err.get_or_insert_with(|| io::Error::other("archive scan truncated after 16384 entries"));
    }
    err.map_or(Ok(()), Err)
  }

  fn process_archive(&mut self, task: ArchiveTask) {
    lock(&self.pending).remove(OsStr::new(&task.src_name));
    if task.invalidate_cache {
      self.invalidate_cache();
    }
    let (final_name, final_bytes, mut deferred_err) = if let Some(gz_name) = task.gz_name {
      match stage_gzip_archive(&self.dir, &task.src_name, &gz_name) {
        Ok(bytes) => (OsString::from(gz_name), bytes, None),
        Err(e) => (OsString::from(task.src_name), task.archived_bytes, Some(e)),
      }
    } else {
      (OsString::from(task.src_name), task.archived_bytes, None)
    };
    if let Err(e) = sync_dir(&self.dir) {
      deferred_err.get_or_insert(e);
    }
    let arch = CachedArchive { stamp: task.stamp, seq: task.seq, name: final_name, bytes: final_bytes, ts_ms: task.ts_ms };
    let just_archived = (arch.name.clone(), arch.ts_ms);
    if let Some(archives) = self.archives.as_mut() {
      self.archives_total_bytes = self.archives_total_bytes.saturating_add(arch.bytes);
      let pos = if archives.back().is_none_or(|l| l.sort_key() <= arch.sort_key()) { archives.len() } else { archives.iter().position(|c| c.sort_key() > arch.sort_key()).unwrap_or(archives.len()) };
      archives.insert(pos, arch);
    }
    if self.has_retention()
      && let Err(e) = self.prune_cached(task.now_ms, Some(&just_archived))
    {
      deferred_err.get_or_insert(e);
    }
    if let Some(err) = deferred_err {
      self.last_error.set_err(err.to_string());
    }
  }
}

struct RotationWorker {
  tx: Option<std_mpsc::SyncSender<RotationTask>>,
  join: Option<thread::JoinHandle<()>>,
}

impl RotationWorker {
  fn spawn(mut state: RotationState) -> io::Result<Self> {
    let (tx, rx) = std_mpsc::sync_channel::<RotationTask>(ROTATION_QUEUE_CAP);
    let join = thread::Builder::new()
      .name("cordis-file-rot".to_owned())
      .spawn(move || {
        while let Ok(task) = rx.recv() {
          match task {
            RotationTask::Archive(arch) => state.process_archive(arch),
            RotationTask::InvalidateAndDrain(ack) => {
              state.invalidate_cache();
              let _ = ack.send(());
            }
            RotationTask::Drain(ack) => {
              let _ = ack.send(());
            }
          }
        }
      })
      .map_err(|e| io::Error::other(format!("failed to spawn cordis-file-rot worker: {e}")))?;
    Ok(Self { tx: Some(tx), join: Some(join) })
  }

  fn submit(&self, task: ArchiveTask) {
    if let Some(tx) = self.tx.as_ref() {
      match tx.try_send(RotationTask::Archive(task)) {
        Ok(()) => {}
        Err(std_mpsc::TrySendError::Full(msg)) => {
          let _ = tx.send(msg);
        }
        Err(std_mpsc::TrySendError::Disconnected(_)) => {}
      }
    }
  }

  fn drain(&self, invalidate: bool) {
    if let Some(tx) = self.tx.as_ref() {
      let (ack_tx, ack_rx) = std_mpsc::sync_channel(1);
      let msg = if invalidate { RotationTask::InvalidateAndDrain(ack_tx) } else { RotationTask::Drain(ack_tx) };
      if tx.send(msg).is_ok() {
        let _ = ack_rx.recv();
      }
    }
  }
}

impl Drop for RotationWorker {
  fn drop(&mut self) {
    self.tx.take();
    if let Some(h) = self.join.take() {
      let _ = h.join();
    }
  }
}

pub(super) struct FileState {
  dir: Arc<CapDir>,
  file_name: String,
  pub(super) policy: (u64, u64),
  compress: bool,
  max_files: Option<usize>,
  max_age_ms: Option<u64>,
  max_total_bytes: Option<u64>,
  file: Option<File>,
  write_buf: Vec<u8>,
  pub(super) size: u64,
  bucket: Option<u64>,
  last_write_ts: Option<u64>,
  last_archive: Option<LastArchive>,
  rotator: Option<RotationWorker>,
  inline_rot: Option<RotationState>,
  pending_archives: Arc<Mutex<HashSet<OsString>>>,
  pub(super) last_error: Arc<ErrorSlot>,
}
impl FileState {
  const fn cadence_secs(&self) -> u64 {
    if self.policy.0 == 0 { 86_400 } else { self.policy.0 / 1_000 }
  }
  fn make_rotation_state(&self) -> RotationState {
    RotationState {
      dir: Arc::clone(&self.dir),
      file_name: self.file_name.clone(),
      max_files: self.max_files,
      max_age_ms: self.max_age_ms,
      max_total_bytes: self.max_total_bytes,
      archives: None,
      archives_total_bytes: 0,
      pending: Arc::clone(&self.pending_archives),
      last_error: Arc::clone(&self.last_error),
    }
  }
  fn submit_rotation(&mut self, task: ArchiveTask) {
    lock(&self.pending_archives).insert(OsString::from(&task.src_name));
    if self.rotator.is_none() && self.inline_rot.is_none() {
      match RotationWorker::spawn(self.make_rotation_state()) {
        Ok(worker) => self.rotator = Some(worker),
        Err(_) => self.inline_rot = Some(self.make_rotation_state()),
      }
    }
    if let Some(rot) = self.rotator.as_ref() {
      rot.submit(task);
    } else if let Some(st) = self.inline_rot.as_mut() {
      st.process_archive(task);
    }
  }
  fn drain_rotations(&mut self, invalidate: bool) {
    if let Some(rot) = self.rotator.as_ref() {
      rot.drain(invalidate);
    } else if invalidate && let Some(st) = self.inline_rot.as_mut() {
      st.invalidate_cache();
    }
  }
  pub(super) fn bucket_for(&self, ts: u64) -> BucketWindow {
    let bms = self.policy.0;
    if bms == 0 {
      return BucketWindow { bucket: 0, start_ms: 0, end_ms: u64::MAX, should_rotate: false };
    }
    if let Some(c) = self.bucket {
      let b0 = c.saturating_mul(bms);
      let b1 = b0.saturating_add(bms);
      if ts >= b0 && ts < b1 {
        return BucketWindow { bucket: c, start_ms: b0, end_ms: b1.saturating_sub(1), should_rotate: false };
      }
    }
    let b = ts / bms;
    let b0 = b.saturating_mul(bms);
    BucketWindow { bucket: b, start_ms: b0, end_ms: b0.saturating_add(bms).saturating_sub(1), should_rotate: self.bucket.is_some_and(|c| b > c && self.size > 0) }
  }
  fn open_in_dir(&mut self, override_bucket: Option<u64>) -> io::Result<()> {
    let mut file = open_regular_file_in_dir(&self.dir, OsStr::new(&self.file_name), true)?;
    let mut meta = file.metadata()?;
    #[cfg(unix)]
    {
      use std::os::unix::fs::MetadataExt as _;
      if meta.nlink() > 1 {
        let (dev, ino) = (meta.dev(), meta.ino());
        let shares_archive_inode = scan_archives(&self.dir, &self.file_name, 16_384)?
          .0
          .into_iter()
          .any(|(arch, reg)| reg && self.dir.symlink_metadata(&arch.name).is_ok_and(|am| am.is_file() && am.dev() == dev && am.ino() == ino));
        if shares_archive_inode {
          drop(file);
          if let Err(e) = self.dir.remove_file(&self.file_name)
            && e.kind() != io::ErrorKind::NotFound
          {
            return Err(e);
          }
          sync_dir(&self.dir)?;
          file = open_regular_file_in_dir(&self.dir, OsStr::new(&self.file_name), true)?;
          meta = file.metadata()?;
        }
      }
    }
    let bucket = (self.policy.0 > 0)
      .then(|| {
        override_bucket.or(self.bucket).or_else(|| (meta.len() > 0).then(|| meta.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() / self.cadence_secs())).flatten())
      })
      .flatten();
    (self.file, self.size, self.bucket) = (Some(file), meta.len(), bucket);
    Ok(())
  }
  pub(super) fn flush_buf(&mut self) -> io::Result<()> {
    if !self.write_buf.is_empty()
      && let Some(file) = self.file.as_mut()
    {
      let res = file.write_all(&self.write_buf);
      self.write_buf.clear();
      return res;
    }
    Ok(())
  }
  pub(super) fn flush(&mut self, explicit: bool) -> io::Result<()> {
    let res = self.flush_buf();
    if explicit {
      self.drain_rotations(false);
    }
    res
  }
  pub(super) fn reopen(&mut self) -> io::Result<()> {
    let flush_err = self.flush_buf().err();
    self.write_buf.clear();
    self.drain_rotations(true);
    (self.file, self.size, self.bucket, self.last_write_ts, self.last_archive) = (None, 0, None, None, None);
    self.open_in_dir(None)?;
    if let Some(err) = flush_err {
      return Err(err);
    }
    self.last_error.clear();
    Ok(())
  }
  fn archive_active_file(&mut self, archive_bucket: u64, ts_ms: u64, now_ms: u64) -> io::Result<Option<ArchiveTask>> {
    let archived_bytes = match self.dir.symlink_metadata(&self.file_name) {
      Ok(m) if !m.is_file() => return Err(invalid(if m.file_type().is_symlink() { "symlinked log file" } else { "log path is not a regular file" })),
      Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(e),
      Ok(m) => m.len(),
    };
    let (sb, sl, mut seq) = match self.last_archive {
      Some(LastArchive { bucket, stamp_buf, stamp_len, seq }) if bucket == archive_bucket => (stamp_buf, stamp_len, seq.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"))?),
      _ => {
        let (days, hour, min, len) = match self.cadence_secs() {
          3_600 => (archive_bucket / 24, (archive_bucket % 24) as usize, 0, 13),
          60 => (archive_bucket / 1_440, ((archive_bucket % 1_440) / 60) as usize, (archive_bucket % 60) as usize, 16),
          _ => (archive_bucket, 0, 0, 10),
        };
        let mut buf = [0u8; 16];
        buf[..10].copy_from_slice(&super::format_ymd(days as i64).ok_or_else(|| invalid("invalid archive date"))?);
        for (off, v) in [(10, hour), (13, min)] {
          if len > off {
            buf[off..off + 3].copy_from_slice(&[b'-', DEC_DIGITS_LUT[v * 2], DEC_DIGITS_LUT[v * 2 + 1]]);
          }
        }
        (buf, len, 1)
      }
    };
    let (stamp, mut scanned) = (std::str::from_utf8(&sb[..sl]).map_err(|_| invalid("invalid archive date"))?, false);
    for _ in 0..64 {
      let cand = format!("{}.{stamp}.{seq:06}", self.file_name);
      let gz_cand = self.compress.then(|| format!("{cand}.gz"));
      let gz_exists = match gz_cand.as_deref().map(|g| self.dir.symlink_metadata(g)) {
        Some(Ok(_)) => true,
        Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => false,
        Some(Err(e)) => return Err(e),
        None => false,
      };
      let renamed = if gz_exists {
        false
      } else {
        match rename_no_clobber(&self.dir, &self.file_name, &cand) {
          Ok(()) => true,
          Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
          Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
          Err(e) => return Err(e),
        }
      };
      if renamed {
        self.last_archive = Some(LastArchive { bucket: archive_bucket, stamp_buf: sb, stamp_len: sl, seq });
        return Ok(Some(ArchiveTask { src_name: cand, gz_name: gz_cand, stamp: sb, seq, archived_bytes, ts_ms, now_ms, invalidate_cache: scanned }));
      }
      if !std::mem::replace(&mut scanned, true) {
        seq = scan_archives(&self.dir, &self.file_name, 16_384)?.0.into_iter().filter(|(a, _)| a.stamp == sb).map(|(a, _)| a.seq).max().unwrap_or(seq).max(seq);
      }
      seq = seq.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"))?;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "exceeded 64 archive collision retries"))
  }
  pub(super) fn write_batch(&mut self, ts: u64, bytes: &[u8]) -> io::Result<()> {
    let (rec_len, (bms, max_b)) = (bytes.len() as u64, self.policy);
    let over_size = max_b != u64::MAX && self.size > 0 && self.size.saturating_add(rec_len) > max_b;
    let BucketWindow { bucket: b, should_rotate: crossed, .. } = self.bucket_for(ts);
    let b = if bms == 0 { if over_size { ts / (self.cadence_secs() * 1_000) } else { 0 } } else { b };
    if bms > 0 && !crossed && self.bucket.is_none_or(|cur| b > cur) {
      self.bucket = Some(b);
    }
    let rotate = crossed || over_size;
    let mut pending_archive = None;
    if rotate {
      self.flush_buf()?;
      self.file = None;
      let archive_bucket = if bms == 0 { b } else { self.bucket.unwrap_or(b) };
      let archive_ts_ms = self.last_write_ts.unwrap_or_else(|| if crossed { archive_bucket.saturating_mul(self.cadence_secs()).saturating_mul(1_000) } else { ts });
      pending_archive = self.archive_active_file(archive_bucket, archive_ts_ms, ts)?;
      self.last_write_ts = None;
      self.open_in_dir((bms > 0).then_some(b))?;
    }
    if self.file.is_none() {
      self.open_in_dir(None)?;
    }
    if self.write_buf.len() + bytes.len() > FILE_WRITE_BUF_CAP {
      self.flush_buf()?;
    }
    if bytes.len() >= FILE_WRITE_BUF_CAP {
      self.file.as_mut().map_or(Ok(()), |f| f.write_all(bytes))?;
    } else {
      self.write_buf.extend_from_slice(bytes);
    }
    self.size = self.size.saturating_add(rec_len);
    self.last_write_ts = Some(self.last_write_ts.map_or(ts, |prev| prev.max(ts)));
    if let Some(task) = pending_archive {
      self.submit_rotation(task);
    }
    Ok(())
  }
}
pub struct FileExporter {
  config: ExporterConfig,
  backend: ConsoleBackend,
  last_error: Arc<ErrorSlot>,
}
impl FileExporter {
  pub fn new(config: FileExporterConfig) -> io::Result<Self> {
    let (cap, max_bytes, (_, bms, limit)) = (config.exporter.queue_capacity, config.exporter.queue_max_bytes, config.rotation.parts());
    if limit == Some(0) || config.max_files == Some(0) || config.max_age == Some(Duration::ZERO) || config.max_total_bytes == Some(0) || cap == 0 || max_bytes == 0 {
      return Err(invalid("rotation size, max_files, max_age, max_total_bytes, queue_capacity, and queue_max_bytes must be greater than 0"));
    }
    config.exporter.validate().map_err(invalid)?;
    let path = &config.path;
    let file_name = (!path.as_os_str().is_empty() && !has_trailing_separator(path)).then(|| path.file_name()?.to_str()).flatten().ok_or_else(|| invalid("invalid log file name"))?.to_owned();
    let dir = Arc::new(create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?);
    let last_error = Arc::default();
    let mut state = FileState {
      dir,
      file_name,
      policy: (bms, limit.unwrap_or(u64::MAX)),
      compress: config.compress,
      max_files: config.max_files,
      max_age_ms: config.max_age.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)),
      max_total_bytes: config.max_total_bytes,
      file: None,
      write_buf: Vec::with_capacity(FILE_WRITE_BUF_CAP),
      size: 0,
      bucket: None,
      last_write_ts: None,
      last_archive: None,
      rotator: None,
      inline_rot: None,
      pending_archives: Arc::new(Mutex::new(HashSet::new())),
      last_error: Arc::clone(&last_error),
    };
    cleanup_orphan_gzip_temps(&state.dir);
    state.open_in_dir(None)?;
    Ok(Self { config: config.exporter, backend: ConsoleBackend::lazy("cordis-file", 2, cap, max_bytes, Sink::File(Box::new(state))), last_error })
  }
  pub fn reopen(&self) -> io::Result<()> {
    self.backend.reopen().inspect_err(|e| self.last_error.set_err(e.to_string()))
  }
  fn write_record(&self, msg: &Arc<Message>, cfg: &ExporterConfig) -> Result<(), String> {
    self.backend.send(msg, FormatOptions::from_config(cfg), cfg.backpressure, false, &self.last_error)
  }
}
impl_exporter_boilerplate!(FileExporter);
