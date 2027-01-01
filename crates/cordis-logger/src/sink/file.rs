use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::native::{ConsoleBackend, FILE_WRITE_BUF_CAP, Sink};
use super::{ErrorSlot, Exporter, ExporterConfig, RotationPolicy};
use crate::format::FormatOptions;
use crate::message::Message;
#[cfg(unix)]
use cordis_fs::local::safe_open::CapMetadataExt as _;
use cordis_fs::local::safe_open::{CapDir, create_dir_all_nofollow_temp as create_dir_all_nofollow, has_trailing_separator, open_regular_file_in_dir, rename_noreplace, sync_dir};
use cordis_integrity::ascii::DEC_DIGITS_LUT;

fn invalid(msg: &str) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg)
}
type CachedArchive = ([u8; 16], u64, OsString);
fn scan_archives(dir: &CapDir, base: &str, max_entries: usize) -> io::Result<(Vec<(CachedArchive, bool)>, bool)> {
  let (mut out, mut truncated) = (Vec::new(), false);
  for (idx, entry) in dir.entries()?.take(max_entries.saturating_add(1)).enumerate() {
    let entry = entry?;
    if idx >= max_entries {
      truncated = true;
      break;
    }
    let name = entry.file_name();
    if let Some((stamp, seq)) = name.to_str().and_then(|n| {
      let (st, sq) = n.strip_prefix(base)?.strip_prefix('.')?.split_once('.')?;
      let sb = st.as_bytes();
      if !matches!(sb.len(), 10 | 13 | 16)
        || !sb.iter().enumerate().all(|(i, &c)| if matches!(i, 4 | 7 | 10 | 13) { c == b'-' } else { c.is_ascii_digit() })
        || sq.is_empty()
        || !sq.bytes().all(|c| c.is_ascii_digit())
      {
        return None;
      }
      let mut key = [0u8; 16];
      key[..sb.len()].copy_from_slice(sb);
      sq.parse().ok().map(|s| (key, s))
    }) {
      out.push(((stamp, seq, name), entry.file_type().is_ok_and(|ft| ft.is_file())));
    }
  }
  Ok((out, truncated))
}
#[derive(Clone, Default)]
pub struct FileExporterConfig {
  pub path: PathBuf,
  pub exporter: ExporterConfig,
  pub rotation: RotationPolicy,
  pub max_files: Option<usize>,
}
impl FileExporterConfig {
  pub fn new(path: impl Into<PathBuf>) -> Self {
    Self { path: path.into(), ..Self::default() }
  }
  builder_setters!(with_exporter_config(exporter: ExporterConfig), with_rotation(rotation: RotationPolicy), with_max_files(max_files: Option<usize>));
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
pub(super) struct FileState {
  dir: CapDir,
  file_name: String,
  pub(super) policy: (u64, u64),
  max_files: Option<usize>,
  file: Option<File>,
  write_buf: Vec<u8>,
  pub(super) size: u64,
  bucket: Option<u64>,
  last_archive: Option<LastArchive>,
  archives: Option<VecDeque<CachedArchive>>,
  pub(super) last_error: Arc<ErrorSlot>,
}
impl FileState {
  const fn cadence_secs(&self) -> u64 {
    if self.policy.0 == 0 { 86_400 } else { self.policy.0 / 1_000 }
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
          .any(|((_, _, arch_name), reg)| reg && self.dir.symlink_metadata(&arch_name).is_ok_and(|am| am.is_file() && am.dev() == dev && am.ino() == ino));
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
  pub(super) fn reopen(&mut self) -> io::Result<()> {
    self.flush_buf()?;
    (self.file, self.size, self.bucket) = (None, 0, None);
    self.open_in_dir(None)?;
    self.last_error.clear();
    Ok(())
  }
  fn archive_active_file(&mut self, archive_bucket: u64) -> io::Result<Option<(OsString, [u8; 16], u64)>> {
    match self.dir.symlink_metadata(&self.file_name) {
      Ok(m) if !m.is_file() => return Err(invalid(if m.file_type().is_symlink() { "symlinked log file" } else { "log path is not a regular file" })),
      Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(e),
      Ok(_) => {}
    }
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
      match rename_noreplace(&self.dir, OsStr::new(&self.file_name), OsStr::new(&cand)) {
        Ok(()) => {
          sync_dir(&self.dir)?;
          self.last_archive = Some(LastArchive { bucket: archive_bucket, stamp_buf: sb, stamp_len: sl, seq });
          return Ok(Some((OsString::from(cand), sb, seq)));
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => match self.dir.symlink_metadata(&cand) {
          Err(me) if me.kind() == io::ErrorKind::NotFound => {
            self.dir.rename(&self.file_name, &self.dir, &cand)?;
            sync_dir(&self.dir)?;
            self.last_archive = Some(LastArchive { bucket: archive_bucket, stamp_buf: sb, stamp_len: sl, seq });
            return Ok(Some((OsString::from(cand), sb, seq)));
          }
          Ok(_) => {}
          Err(me) => return Err(me),
        },
        Err(e) => return Err(e),
      }
      if !std::mem::replace(&mut scanned, true) {
        seq = scan_archives(&self.dir, &self.file_name, 16_384)?.0.into_iter().filter(|((d, _, _), _)| d == &sb).map(|((_, s, _), _)| s).max().unwrap_or(seq).max(seq);
      }
      seq = seq.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"))?;
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "exceeded 64 archive collision retries"))
  }
  fn prune_cached(&mut self, max_files: usize) -> io::Result<()> {
    let (archives, truncated) = match self.archives.as_mut() {
      Some(a) => (a, false),
      None => {
        let (entries, trunc) = scan_archives(&self.dir, &self.file_name, 16_384)?;
        let mut found: Vec<_> = entries.into_iter().filter_map(|(a, reg)| reg.then_some(a)).collect();
        found.sort_unstable_by_key(|a| (a.0, a.1));
        (self.archives.insert(VecDeque::from(found)), trunc)
      }
    };
    let mut err = None;
    while archives.len() > max_files
      && let Some((_, _, old)) = archives.front()
    {
      if let Err(e) = self.dir.symlink_metadata(old).and_then(|m| if m.is_file() { self.dir.remove_file(old) } else { Ok(()) })
        && e.kind() != io::ErrorKind::NotFound
      {
        err = Some(e);
        break;
      }
      archives.pop_front();
    }
    if truncated {
      self.archives = None;
      err.get_or_insert_with(|| io::Error::other("archive scan truncated after 16384 entries"));
    }
    err.map_or(Ok(()), Err)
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
    if rotate {
      self.flush_buf()?;
      self.file = None;
      if let Some((target, sb, seq)) = self.archive_active_file(if bms == 0 { b } else { self.bucket.unwrap_or(b) })?
        && let Some(archives) = self.archives.as_mut()
      {
        let pos = if archives.back().is_none_or(|l| (l.0, l.1) <= (sb, seq)) { archives.len() } else { archives.iter().position(|c| (c.0, c.1) > (sb, seq)).unwrap_or(archives.len()) };
        archives.insert(pos, (sb, seq, target));
      }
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
    if rotate && let Some(limit) = self.max_files {
      self.prune_cached(limit)?;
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
    if limit == Some(0) || config.max_files == Some(0) || cap == 0 || max_bytes == 0 {
      return Err(invalid("rotation size, max_files, queue_capacity, and queue_max_bytes must be greater than 0"));
    }
    config.exporter.validate().map_err(invalid)?;
    let path = &config.path;
    let file_name = (!path.as_os_str().is_empty() && !has_trailing_separator(path)).then(|| path.file_name()?.to_str()).flatten().ok_or_else(|| invalid("invalid log file name"))?.to_owned();
    let dir = create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?;
    let last_error = Arc::default();
    let mut state = FileState {
      dir,
      file_name,
      policy: (bms, limit.unwrap_or(u64::MAX)),
      max_files: config.max_files,
      file: None,
      write_buf: Vec::with_capacity(FILE_WRITE_BUF_CAP),
      size: 0,
      bucket: None,
      last_archive: None,
      archives: None,
      last_error: Arc::clone(&last_error),
    };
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
