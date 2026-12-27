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
    let (err, t) = (|| format!("invalid log rotation policy \"{raw}\""), raw.trim());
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
  use crate::sink::{ErrorSlot, ExporterConfig, LazyWorker, SinkDriver, impl_config_with, impl_sink_exporter};

  const MAX_SCAN_DIR_ENTRIES: usize = 16_384;
  const MAX_ARCHIVE_RETRIES: usize = 64;
  const fn cadence_secs(policy: RotationPolicy) -> u64 {
    match policy {
      RotationPolicy::Hourly | RotationPolicy::HourlyOrSize(_) => 3_600,
      RotationPolicy::Minutely | RotationPolicy::MinutelyOrSize(_) => 60,
      _ => 86_400,
    }
  }
  const fn policy_params(rotation: RotationPolicy, cadence_secs: u64) -> (u64, u64) {
    match rotation {
      RotationPolicy::None => (0, u64::MAX),
      RotationPolicy::Daily | RotationPolicy::Hourly | RotationPolicy::Minutely => (cadence_secs * 1_000, u64::MAX),
      RotationPolicy::Size(l) => (0, l),
      RotationPolicy::DailyOrSize(l) | RotationPolicy::HourlyOrSize(l) | RotationPolicy::MinutelyOrSize(l) => (cadence_secs * 1_000, l),
    }
  }
  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }
  fn utc_stamp_bytes(cadence_secs: u64, bucket: u64) -> Option<([u8; 16], usize)> {
    let (days, hour, min, len) = match cadence_secs {
      3_600 => (bucket / 24, (bucket % 24) as usize, 0, 13),
      60 => (bucket / 1_440, ((bucket % 1_440) / 60) as usize, (bucket % 60) as usize, 16),
      _ => (bucket, 0, 0, 10),
    };
    let mut buf = [0u8; 16];
    buf[..10].copy_from_slice(&format_ymd(days as i64)?);
    if len >= 13 {
      buf[10..13].copy_from_slice(&[b'-', DEC_DIGITS_LUT[hour * 2], DEC_DIGITS_LUT[hour * 2 + 1]]);
    }
    if len == 16 {
      buf[13..16].copy_from_slice(&[b'-', DEC_DIGITS_LUT[min * 2], DEC_DIGITS_LUT[min * 2 + 1]]);
    }
    Some((buf, len))
  }
  fn parse_archive_name(base: &str, name: &str) -> Option<([u8; 16], u64)> {
    let (stamp, seq_str) = name.strip_prefix(base)?.strip_prefix('.')?.split_once('.')?;
    let sb = stamp.as_bytes();
    let valid = matches!(sb.len(), 10 | 13 | 16)
      && sb.iter().enumerate().all(|(i, &c)| if matches!(i, 4 | 7 | 10 | 13) { c == b'-' } else { c.is_ascii_digit() })
      && !seq_str.is_empty()
      && seq_str.bytes().all(|c| c.is_ascii_digit());
    let mut key = [0u8; 16];
    key[..sb.len()].copy_from_slice(sb);
    valid.then(|| Some((key, seq_str.parse().ok()?))).flatten()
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
      if let Some((stamp, seq)) = name.to_str().and_then(|n| parse_archive_name(base, n)) {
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
    impl_config_with!(with_exporter_config(exporter: ExporterConfig), with_rotation(rotation: RotationPolicy), with_max_files(max_files: Option<usize>));
  }
  struct FileState {
    dir: CapDir,
    file_name: OsString,
    file_name_str: String,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    cadence_secs: u64,
    file: Option<BufWriter<File>>,
    size: u64,
    bucket: Option<u64>,
    last_archive: Option<(u64, [u8; 16], usize, u64)>,
    archives: Option<VecDeque<CachedArchive>>,
    cand_buf: String,
    max_scan_entries: usize,
    dirty: bool,
    last_error: Arc<ErrorSlot>,
  }
  impl FileState {
    fn open_new(path: &Path, rotation: RotationPolicy, max_files: Option<usize>, max_scan_entries: usize, last_error: Arc<ErrorSlot>) -> io::Result<Self> {
      let bad = || invalid("invalid log file name");
      let file_name = (!path.as_os_str().is_empty() && !has_trailing_separator(path)).then(|| path.file_name()).flatten().ok_or_else(bad)?;
      let file_name_str = file_name.to_str().ok_or_else(bad)?.to_owned();
      let dir = create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?;
      let mut state = Self {
        dir,
        file_name: file_name.to_os_string(),
        cand_buf: String::with_capacity(file_name_str.len() + 26),
        file_name_str,
        rotation,
        max_files,
        cadence_secs: cadence_secs(rotation),
        file: None,
        size: 0,
        bucket: None,
        last_archive: None,
        archives: None,
        max_scan_entries,
        dirty: false,
        last_error,
      };
      state.open_in_dir(None)?;
      Ok(state)
    }
    fn open_in_dir(&mut self, override_bucket: Option<u64>) -> io::Result<()> {
      let file = open_regular_file_in_dir(&self.dir, &self.file_name, true)?;
      let meta = file.metadata()?;
      let size = meta.len();
      let mtime_bucket = (size > 0).then(|| meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / self.cadence_secs)).flatten();
      (self.file, self.size, self.bucket) = (Some(BufWriter::with_capacity(128 * 1024, file)), size, override_bucket.or(self.bucket).or(mtime_bucket));
      Ok(())
    }
    fn archive_active_file(&mut self, archive_bucket: u64) -> io::Result<Option<(OsString, [u8; 16], u64)>> {
      match self.dir.symlink_metadata(&self.file_name) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("symlinked log file")),
        Ok(m) if !m.is_file() => return Err(invalid("log path is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => {}
      }
      let next_seq = |s: u64| s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"));
      let (sb, sl, mut seq) = match self.last_archive {
        Some((b, sb, sl, s)) if b == archive_bucket => (sb, sl, next_seq(s)?),
        _ => {
          let (sb, sl) = utc_stamp_bytes(self.cadence_secs, archive_bucket).ok_or_else(|| invalid("invalid archive date"))?;
          (sb, sl, 1)
        }
      };
      let stamp = std::str::from_utf8(&sb[..sl]).map_err(|_| invalid("invalid archive date"))?;
      self.cand_buf.clear();
      let _ = write!(self.cand_buf, "{}.{stamp}.", self.file_name_str);
      let (prefix_len, mut scanned) = (self.cand_buf.len(), false);
      for _ in 0..MAX_ARCHIVE_RETRIES {
        self.cand_buf.truncate(prefix_len);
        let _ = write!(self.cand_buf, "{seq:06}");
        let linked = match self.dir.hard_link(&self.file_name, &self.dir, &self.cand_buf) {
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
            true
          }
          Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
          Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
          Err(e) if e.kind() == io::ErrorKind::Unsupported => match self.dir.symlink_metadata(&self.cand_buf) {
            Err(me) if me.kind() == io::ErrorKind::NotFound => {
              self.dir.rename(&self.file_name, &self.dir, &self.cand_buf)?;
              true
            }
            Ok(_) => false,
            Err(me) => return Err(me),
          },
          Err(e) => return Err(e),
        };
        if linked {
          self.last_archive = Some((archive_bucket, sb, sl, seq));
          return Ok(Some((OsString::from(&self.cand_buf), sb, seq)));
        }
        let base_seq = if !std::mem::replace(&mut scanned, true) {
          scan_archives(&self.dir, &self.file_name_str, self.max_scan_entries)?.0.into_iter().filter(|((d, _, _), _)| d == &sb).map(|((_, s, _), _)| s).max().unwrap_or(seq).max(seq)
        } else {
          seq
        };
        seq = next_seq(base_seq)?;
      }
      Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("exceeded {MAX_ARCHIVE_RETRIES} archive collision retries")))
    }
    fn prune_cached(&mut self, max_files: usize) -> io::Result<()> {
      let (mut fallback, truncated) = if self.archives.is_none() {
        let (entries, truncated) = scan_archives(&self.dir, &self.file_name_str, self.max_scan_entries)?;
        let mut found: Vec<_> = entries.into_iter().filter_map(|(a, reg)| reg.then_some(a)).collect();
        found.sort_unstable_by_key(|a| (a.0, a.1));
        if truncated {
          (VecDeque::from(found), true)
        } else {
          self.archives = Some(VecDeque::from(found));
          (VecDeque::new(), false)
        }
      } else {
        (VecDeque::new(), false)
      };
      let archives = self.archives.as_mut().unwrap_or(&mut fallback);
      while archives.len() > max_files
        && let Some((_, _, old)) = archives.front()
      {
        let r = match self.dir.symlink_metadata(old) {
          Ok(m) if m.is_file() => self.dir.remove_file(old),
          Err(e) => Err(e),
          Ok(_) => Ok(()),
        };
        if let Err(e) = r
          && e.kind() != io::ErrorKind::NotFound
        {
          return Err(e);
        }
        archives.pop_front();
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
      if let Some((target, sb, seq)) = self.archive_active_file(archive_bucket)?
        && let Some(archives) = self.archives.as_mut()
      {
        let pos = if archives.back().is_none_or(|l| (l.0, l.1) <= (sb, seq)) { archives.len() } else { archives.iter().position(|c| (c.0, c.1) > (sb, seq)).unwrap_or(archives.len()) };
        archives.insert(pos, (sb, seq, target));
      }
      self.open_in_dir(Some(next_bucket))
    }
    fn write_batch(&mut self, ts: u64, bytes: &[u8]) -> io::Result<()> {
      let (rec_len, (bucket_ms, max_bytes)) = (bytes.len() as u64, policy_params(self.rotation, self.cadence_secs));
      let over_size = max_bytes != u64::MAX && self.size > 0 && self.size.saturating_add(rec_len) > max_bytes;
      let (rotate, b) = if let Some(b) = ts.checked_div(bucket_ms) {
        let crossed = self.bucket.is_some_and(|cur| b > cur && self.size > 0);
        if !crossed && self.bucket.is_none_or(|cur| b > cur) {
          self.bucket = Some(b);
        }
        (crossed || over_size, b)
      } else {
        (over_size, if over_size { ts / (self.cadence_secs * 1_000) } else { 0 })
      };
      if rotate {
        self.rotate(self.bucket.unwrap_or(b), b)?;
        self.dirty = false;
      }
      if self.file.is_none() {
        self.open_in_dir(None)?;
      }
      if let Some(file) = self.file.as_mut() {
        if let Err(e) = file.write_all(bytes) {
          let _ = file.flush();
          return Err(e);
        }
        self.size = self.size.saturating_add(rec_len);
        self.dirty = true;
      }
      if rotate && let Some(limit) = self.max_files {
        self.prune_cached(limit)?;
      }
      Ok(())
    }
  }
  impl SinkDriver for FileState {
    fn coalesce_budget(&self, first_ts: u64, first_len: usize) -> (u64, u64) {
      let (bucket_ms, max_bytes) = policy_params(self.rotation, self.cadence_secs);
      if max_bytes == u64::MAX {
        return (bucket_ms, u64::MAX);
      }
      let (cur_size, first_len) = (self.size, first_len as u64);
      let crossed = first_ts.checked_div(bucket_ms).is_some_and(|b| self.bucket.is_some_and(|cur| b > cur && cur_size > 0));
      let projected = if crossed || (cur_size > 0 && cur_size.saturating_add(first_len) > max_bytes) { first_len } else { cur_size.saturating_add(first_len) };
      (bucket_ms, max_bytes.saturating_sub(projected))
    }
    fn write(&mut self, ts: u64, _: bool, buf: &[u8], err_gen: u32, _: Option<Arc<ErrorSlot>>) {
      match self.write_batch(ts, buf) {
        Ok(()) => self.last_error.clear_if_epoch(err_gen),
        Err(e) => self.last_error.set_err(e.to_string()),
      }
    }
    fn flush(&mut self, explicit: bool) {
      if (explicit || std::mem::take(&mut self.dirty))
        && let Some(Err(e)) = self.file.as_mut().map(BufWriter::flush)
      {
        self.last_error.set_err(e.to_string());
      }
    }
  }
  pub struct FileExporter {
    config: ExporterConfig,
    worker: LazyWorker<FileState>,
    last_error: Arc<ErrorSlot>,
  }
  impl FileExporter {
    pub fn new(config: FileExporterConfig) -> io::Result<Self> {
      Self::new_with_scan_limit_for_test(config, MAX_SCAN_DIR_ENTRIES)
    }
    #[doc(hidden)]
    pub fn new_with_scan_limit_for_test(config: FileExporterConfig, max_scan_entries: usize) -> io::Result<Self> {
      let (cap, max_bytes, bp) = (config.exporter.queue_capacity, config.exporter.queue_max_bytes, config.exporter.backpressure);
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0) | RotationPolicy::HourlyOrSize(0) | RotationPolicy::MinutelyOrSize(0))
        || config.max_files == Some(0)
        || cap == 0
        || max_bytes == 0
      {
        return Err(invalid("rotation size, max_files, queue_capacity, and queue_max_bytes must be greater than 0"));
      }
      let last_error = Arc::default();
      let state = FileState::open_new(&config.path, config.rotation, config.max_files, max_scan_entries, Arc::clone(&last_error))?;
      Ok(Self { config: config.exporter, worker: LazyWorker::new("cordis-file", 2, cap, max_bytes, bp, state), last_error })
    }
    fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
      self.worker.write_record(msg, opts, false, &self.last_error)
    }
  }
  impl_sink_exporter!(FileExporter, worker);
}
#[cfg(not(target_arch = "wasm32"))]
pub use file::{FileExporter, FileExporterConfig};
