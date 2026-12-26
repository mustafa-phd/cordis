use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Hourly,
  Minutely,
  Size(u64),
  DailyOrSize(u64),
  HourlyOrSize(u64),
  MinutelyOrSize(u64),
}
impl RotationPolicy {
  const UNITS: [(&str, u64); 3] = [("gb", 1024 * 1024 * 1024), ("mb", 1024 * 1024), ("kb", 1024)];
  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    let t = raw.trim();
    if let Some(p) = [("none", Self::None), ("daily", Self::Daily), ("hourly", Self::Hourly), ("minutely", Self::Minutely)].into_iter().find_map(|(k, v)| t.eq_ignore_ascii_case(k).then_some(v)) {
      return Ok(p);
    }
    let (pfx, rest) = t.split_once(':').ok_or_else(err)?;
    let s = rest.trim();
    let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    let (n, u) = (s[..split].parse::<u64>().map_err(|_| err())?, s[split..].trim());
    let mult = if u.is_empty() || u.eq_ignore_ascii_case("b") { 1 } else { Self::UNITS.iter().find_map(|&(k, m)| u.eq_ignore_ascii_case(k).then_some(m)).ok_or_else(err)? };
    let bytes = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
    [("size", Self::Size(bytes)), ("daily-or-size", Self::DailyOrSize(bytes)), ("hourly-or-size", Self::HourlyOrSize(bytes)), ("minutely-or-size", Self::MinutelyOrSize(bytes))]
      .into_iter()
      .find_map(|(k, v)| pfx.eq_ignore_ascii_case(k).then_some(v))
      .ok_or_else(err)
  }
}
impl std::str::FromStr for RotationPolicy {
  type Err = String;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    Self::parse(s)
  }
}
impl fmt::Display for RotationPolicy {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let (pfx, n) = match *self {
      Self::None => return f.write_str("none"),
      Self::Daily => return f.write_str("daily"),
      Self::Hourly => return f.write_str("hourly"),
      Self::Minutely => return f.write_str("minutely"),
      Self::Size(n) => ("size", n),
      Self::DailyOrSize(n) => ("daily-or-size", n),
      Self::HourlyOrSize(n) => ("hourly-or-size", n),
      Self::MinutelyOrSize(n) => ("minutely-or-size", n),
    };
    if let Some((u, d)) = Self::UNITS.into_iter().find(|&(_, d)| n > 0 && n.is_multiple_of(d)) { write!(f, "{pfx}:{}{u}", n / d) } else { write!(f, "{pfx}:{n}b") }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod file {
  use std::collections::VecDeque;
  use std::ffi::OsString;
  use std::fmt::Write as _;
  use std::fs::File;
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::Arc;

  use cordis_fs::local::safe_open::{CapDir, create_dir_all_nofollow_temp as create_dir_all_nofollow, has_trailing_separator, open_regular_file_in_dir};
  use cordis_integrity::ascii::DEC_DIGITS_LUT;

  use super::RotationPolicy;
  use crate::format::{FormatOptions, format_ymd};
  use crate::message::Message;
  use crate::sink::{ErrorSlot, ExporterConfig, LazyWorker, impl_config_with, impl_sink_exporter};

  const MAX_SCAN_DIR_ENTRIES: usize = 16_384;
  const MAX_ARCHIVE_RETRIES: usize = 64;

  #[derive(Clone, Copy, PartialEq, Eq)]
  #[repr(u64)]
  enum Cadence {
    Daily = 86_400,
    Hourly = 3_600,
    Minutely = 60,
  }
  impl Cadence {
    const fn from_policy(policy: RotationPolicy) -> Self {
      match policy {
        RotationPolicy::Hourly | RotationPolicy::HourlyOrSize(_) => Self::Hourly,
        RotationPolicy::Minutely | RotationPolicy::MinutelyOrSize(_) => Self::Minutely,
        _ => Self::Daily,
      }
    }
    #[inline]
    const fn bucket_ms(self) -> u64 {
      (self as u64) * 1_000
    }
    #[inline]
    const fn bucket_of_ms(self, ts_ms: u64) -> u64 {
      ts_ms / self.bucket_ms()
    }
  }

  #[inline]
  const fn policy_params(rotation: RotationPolicy, cadence: Cadence) -> (u64, u64) {
    match rotation {
      RotationPolicy::None => (0, u64::MAX),
      RotationPolicy::Daily | RotationPolicy::Hourly | RotationPolicy::Minutely => (cadence.bucket_ms(), u64::MAX),
      RotationPolicy::Size(l) => (0, l),
      RotationPolicy::DailyOrSize(l) | RotationPolicy::HourlyOrSize(l) | RotationPolicy::MinutelyOrSize(l) => (cadence.bucket_ms(), l),
    }
  }

  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }

  fn utc_stamp_bytes(cadence: Cadence, bucket: u64) -> Option<([u8; 16], usize)> {
    let (days, hour, min) = match cadence {
      Cadence::Daily => (bucket, 0, 0),
      Cadence::Hourly => (bucket / 24, (bucket % 24) as usize, 0),
      Cadence::Minutely => (bucket / 1_440, ((bucket % 1_440) / 60) as usize, (bucket % 60) as usize),
    };
    let mut buf = [0u8; 16];
    buf[..10].copy_from_slice(&format_ymd(days as i64)?);
    if cadence != Cadence::Daily {
      let hi = hour * 2;
      buf[10..13].copy_from_slice(&[b'-', DEC_DIGITS_LUT[hi], DEC_DIGITS_LUT[hi + 1]]);
    }
    if cadence == Cadence::Minutely {
      let mni = min * 2;
      buf[13..16].copy_from_slice(&[b'-', DEC_DIGITS_LUT[mni], DEC_DIGITS_LUT[mni + 1]]);
    }
    let len = match cadence {
      Cadence::Daily => 10,
      Cadence::Hourly => 13,
      Cadence::Minutely => 16,
    };
    Some((buf, len))
  }

  fn parse_archive_name(base: &str, name: &str) -> Option<([u8; 16], u64)> {
    let (stamp, seq_str) = name.strip_prefix(base)?.strip_prefix('.')?.split_once('.')?;
    let sb = stamp.as_bytes();
    let valid_stamp = matches!(sb.len(), 10 | 13 | 16) && sb.iter().enumerate().all(|(i, &c)| if matches!(i, 4 | 7 | 10 | 13) { c == b'-' } else { c.is_ascii_digit() });
    if !valid_stamp || seq_str.is_empty() || !seq_str.bytes().all(|c| c.is_ascii_digit()) {
      return None;
    }
    let mut key = [0u8; 16];
    key[..sb.len()].copy_from_slice(sb);
    Some((key, seq_str.parse().ok()?))
  }

  type CachedArchive = ([u8; 16], u64, OsString);

  fn scan_archives(dir: &CapDir, base: &str, max_entries: usize) -> io::Result<(Vec<(CachedArchive, bool)>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    for (idx, entry) in dir.entries()?.take(max_entries.saturating_add(1)).enumerate() {
      let entry = entry?;
      if idx >= max_entries {
        truncated = true;
        break;
      }
      let name = entry.file_name();
      if let Some((stamp, seq)) = name.to_str().and_then(|n| parse_archive_name(base, n)) {
        out.push(((stamp, seq, name), entry.file_type().is_ok_and(|ft| ft.is_file())));
      }
    }
    Ok((out, truncated))
  }

  fn remove_regular_archive(dir: &CapDir, name: &OsString) -> io::Result<()> {
    match dir.symlink_metadata(name) {
      Ok(m) if !m.is_file() => return Ok(()),
      Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
      Err(e) => return Err(e),
      Ok(_) => {}
    }
    match dir.remove_file(name) {
      Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
      _ => Ok(()),
    }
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
    impl_config_with!(with_exporter_config(exporter: ExporterConfig), with_rotation(rotation: RotationPolicy), with_max_files(max_files: Option<usize>));
  }

  struct FileState {
    dir: CapDir,
    file_name: OsString,
    file_name_str: String,
    cadence: Cadence,
    file: Option<BufWriter<File>>,
    size: u64,
    bucket: Option<u64>,
    last_archive_bucket: Option<u64>,
    last_stamp_bytes: [u8; 16],
    last_stamp_len: usize,
    seq: u64,
    archives: Option<VecDeque<CachedArchive>>,
    cand_buf: String,
    max_scan_entries: usize,
  }
  impl FileState {
    fn open_new(path: &Path, cadence: Cadence, max_scan_entries: usize) -> io::Result<Self> {
      let bad = || invalid("invalid log file name");
      if path.as_os_str().is_empty() || has_trailing_separator(path) {
        return Err(bad());
      }
      let file_name = path.file_name().ok_or_else(bad)?;
      let file_name_str = file_name.to_str().ok_or_else(bad)?.to_owned();
      let dir = create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?;
      let cand_buf = String::with_capacity(file_name_str.len() + 26);
      let mut state = Self {
        dir,
        file_name: file_name.to_os_string(),
        file_name_str,
        cadence,
        file: None,
        size: 0,
        bucket: None,
        last_archive_bucket: None,
        last_stamp_bytes: [0u8; 16],
        last_stamp_len: 0,
        seq: 0,
        archives: None,
        cand_buf,
        max_scan_entries,
      };
      state.open_in_dir(None)?;
      Ok(state)
    }
    fn open_in_dir(&mut self, override_bucket: Option<u64>) -> io::Result<()> {
      let file = open_regular_file_in_dir(&self.dir, &self.file_name, true)?;
      let meta = file.metadata()?;
      let size = meta.len();
      let mtime_bucket = (size > 0).then(|| meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / (self.cadence as u64))).flatten();
      (self.file, self.size, self.bucket) = (Some(BufWriter::with_capacity(128 * 1024, file)), size, override_bucket.or(self.bucket).or(mtime_bucket));
      Ok(())
    }
    #[inline]
    fn bucket_crossed(&mut self, msg_bucket: u64) -> bool {
      let crossed = self.bucket.is_some_and(|cur| msg_bucket > cur && self.size > 0);
      if !crossed && self.bucket.is_none_or(|cur| msg_bucket > cur) {
        self.bucket = Some(msg_bucket);
      }
      crossed
    }
    fn record_archived(&mut self, archive_bucket: u64, stamp_bytes: [u8; 16], stamp_len: usize, seq: u64) -> (OsString, [u8; 16], u64) {
      let cand = OsString::from(&self.cand_buf);
      (self.last_archive_bucket, self.last_stamp_bytes, self.last_stamp_len, self.seq) = (Some(archive_bucket), stamp_bytes, stamp_len, seq);
      (cand, stamp_bytes, seq)
    }
    fn archive_active_file(&mut self, archive_bucket: u64) -> io::Result<Option<(OsString, [u8; 16], u64)>> {
      match self.dir.symlink_metadata(&self.file_name) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("symlinked log file")),
        Ok(m) if !m.is_file() => return Err(invalid("log path is not a regular file")),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
      }
      let same_bucket = self.last_archive_bucket == Some(archive_bucket);
      let (stamp_bytes, stamp_len) =
        if same_bucket { (self.last_stamp_bytes, self.last_stamp_len) } else { utc_stamp_bytes(self.cadence, archive_bucket).ok_or_else(|| invalid("invalid archive date"))? };
      let stamp = std::str::from_utf8(&stamp_bytes[..stamp_len]).map_err(|_| invalid("invalid archive date"))?;
      let next_seq = |s: u64| s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"));
      let (mut seq, mut scanned, max_scan_entries) = (if same_bucket { next_seq(self.seq)? } else { 1 }, false, self.max_scan_entries);
      self.cand_buf.clear();
      let _ = write!(self.cand_buf, "{}.{stamp}.", self.file_name_str);
      let prefix_len = self.cand_buf.len();
      let advance_seq = |dir: &CapDir, base: &str, stamp_bytes: &[u8; 16], seq: u64, scanned: &mut bool| -> io::Result<u64> {
        if !*scanned {
          *scanned = true;
          let (found, _) = scan_archives(dir, base, max_scan_entries)?;
          let max_seq = found.into_iter().filter(|((d, _, _), _)| d == stamp_bytes).map(|((_, s, _), _)| s).max().unwrap_or(seq);
          next_seq(max_seq.max(seq))
        } else {
          next_seq(seq)
        }
      };
      for _ in 0..MAX_ARCHIVE_RETRIES {
        self.cand_buf.truncate(prefix_len);
        let _ = write!(self.cand_buf, "{seq:06}");
        match self.dir.hard_link(&self.file_name, &self.dir, &self.cand_buf) {
          Ok(()) => {
            if self.dir.symlink_metadata(&self.cand_buf).is_ok_and(|m| m.file_type().is_symlink() || !m.is_file()) {
              let _ = self.dir.remove_file(&self.cand_buf);
              return Err(invalid("symlinked log file"));
            }
            if let Err(e) = self.dir.remove_file(&self.file_name)
              && e.kind() != io::ErrorKind::NotFound
            {
              let _ = self.dir.remove_file(&self.cand_buf);
              return Err(e);
            }
            return Ok(Some(self.record_archived(archive_bucket, stamp_bytes, stamp_len, seq)));
          }
          Err(e) if e.kind() == io::ErrorKind::AlreadyExists => seq = advance_seq(&self.dir, &self.file_name_str, &stamp_bytes, seq, &mut scanned)?,
          Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
          Err(e) if e.kind() == io::ErrorKind::Unsupported => match self.dir.symlink_metadata(&self.cand_buf) {
            Err(me) if me.kind() == io::ErrorKind::NotFound => {
              self.dir.rename(&self.file_name, &self.dir, &self.cand_buf)?;
              return Ok(Some(self.record_archived(archive_bucket, stamp_bytes, stamp_len, seq)));
            }
            Ok(_) => seq = advance_seq(&self.dir, &self.file_name_str, &stamp_bytes, seq, &mut scanned)?,
            Err(me) => return Err(me),
          },
          Err(e) => return Err(e),
        }
      }
      Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("exceeded {MAX_ARCHIVE_RETRIES} archive collision retries")))
    }
    fn prune_cached(&mut self, max_files: usize) -> io::Result<()> {
      let mut partial;
      let (archives, truncated) = match self.archives.as_mut() {
        Some(cached) => (cached, false),
        None => {
          let (entries, truncated) = scan_archives(&self.dir, &self.file_name_str, self.max_scan_entries)?;
          let mut found: Vec<CachedArchive> = entries.into_iter().filter_map(|(a, reg)| reg.then_some(a)).collect();
          found.sort_unstable_by_key(|a| (a.0, a.1));
          let deque = VecDeque::from(found);
          if truncated {
            partial = deque;
            (&mut partial, true)
          } else {
            (self.archives.insert(deque), false)
          }
        }
      };
      while archives.len() > max_files {
        if let Some((_, _, old)) = archives.front() {
          remove_regular_archive(&self.dir, old)?;
          archives.pop_front();
        }
      }
      if truncated {
        self.archives = None;
        return Err(io::Error::other(format!("archive scan truncated after {} entries", self.max_scan_entries)));
      }
      Ok(())
    }
    fn rotate(&mut self, archive_bucket: u64, next_bucket: u64) -> io::Result<()> {
      if let Some(mut f) = self.file.take() {
        f.flush()?;
      }
      if let Some((target, stamp_bytes, seq)) = self.archive_active_file(archive_bucket)?
        && let Some(archives) = self.archives.as_mut()
      {
        let entry = (stamp_bytes, seq, target);
        let pos = if archives.back().is_none_or(|last| (last.0, last.1) <= (entry.0, entry.1)) {
          archives.len()
        } else {
          archives.iter().position(|cur| (cur.0, cur.1) > (entry.0, entry.1)).unwrap_or(archives.len())
        };
        archives.insert(pos, entry);
      }
      self.open_in_dir(Some(next_bucket))
    }
  }

  pub struct FileExporter {
    config: ExporterConfig,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    worker: LazyWorker<FileState>,
    last_error: Arc<ErrorSlot>,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      Self::new_with_scan_limit_for_test(config, MAX_SCAN_DIR_ENTRIES)
    }
    #[doc(hidden)]
    pub fn new_with_scan_limit_for_test(config: FileExporterConfig, max_scan_entries: usize) -> io::Result<Self> {
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0) | RotationPolicy::HourlyOrSize(0) | RotationPolicy::MinutelyOrSize(0))
        || config.max_files == Some(0)
        || config.exporter.queue_capacity == 0
        || config.exporter.queue_max_bytes == 0
      {
        return Err(invalid("rotation size, max_files, queue_capacity, and queue_max_bytes must be greater than 0"));
      }
      let state = FileState::open_new(&config.path, Cadence::from_policy(config.rotation), max_scan_entries)?;
      let (cap, max_bytes, bp) = (config.exporter.queue_capacity, config.exporter.queue_max_bytes, config.exporter.backpressure);
      Ok(Self { config: config.exporter, rotation: config.rotation, max_files: config.max_files, worker: LazyWorker::new("cordis-file", 2, cap, max_bytes, bp, state), last_error: Arc::default() })
    }
    fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
      let (rotation, max_files) = (self.rotation, self.max_files);
      self.worker.write_record(
        msg,
        opts,
        false,
        &self.last_error,
        move |state, first_ts, first_len| {
          let (bucket_ms, max_bytes) = policy_params(rotation, state.cadence);
          if max_bytes == u64::MAX {
            return (bucket_ms, u64::MAX);
          }
          let (cur_size, first_len) = (state.size, first_len as u64);
          let bucket_crossed = first_ts.checked_div(bucket_ms).is_some_and(|b| state.bucket.is_some_and(|cur| b > cur && cur_size > 0));
          let projected = if bucket_crossed || (cur_size > 0 && cur_size.saturating_add(first_len) > max_bytes) { first_len } else { cur_size.saturating_add(first_len) };
          (bucket_ms, max_bytes.saturating_sub(projected))
        },
        move |state, dirty, ts, _is_stderr, bytes| {
          (|| -> io::Result<()> {
            let (rec_len, (bucket_ms, max_bytes)) = (bytes.len() as u64, policy_params(rotation, state.cadence));
            let over_size = max_bytes != u64::MAX && state.size > 0 && state.size.saturating_add(rec_len) > max_bytes;
            let (rotate, b) = if bucket_ms != 0 {
              let b = state.cadence.bucket_of_ms(ts);
              (state.bucket_crossed(b) || over_size, b)
            } else {
              (over_size, if over_size { state.cadence.bucket_of_ms(ts) } else { 0 })
            };
            if rotate {
              state.rotate(state.bucket.unwrap_or(b), b)?;
              *dirty = false;
            }
            if state.file.is_none() {
              state.open_in_dir(None)?;
            }
            if let Some(file) = state.file.as_mut() {
              if let Err(e) = file.write_all(bytes) {
                let _ = file.flush();
                return Err(e);
              }
              state.size = state.size.saturating_add(rec_len);
              *dirty = true;
            }
            if rotate && let Some(limit) = max_files {
              state.prune_cached(limit)?;
            }
            Ok(())
          })()
          .map_err(|e| e.to_string())
        },
        |state| state.file.as_mut().map_or(Ok(()), BufWriter::flush),
      )
    }
  }
  impl_sink_exporter!(FileExporter, worker);
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::{FileExporter, FileExporterConfig};
