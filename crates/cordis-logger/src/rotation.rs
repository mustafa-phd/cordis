use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RotationPolicy {
  #[default]
  None,
  Daily,
  Size(u64),
  DailyOrSize(u64),
}
impl RotationPolicy {
  const UNITS: [(&str, u64); 3] = [("gb", 1024 * 1024 * 1024), ("mb", 1024 * 1024), ("kb", 1024)];
  pub fn parse(raw: &str) -> Result<Self, String> {
    let err = || format!("invalid log rotation policy \"{raw}\"");
    let t = raw.trim();
    let (pfx, rest) = match t {
      _ if t.eq_ignore_ascii_case("none") => return Ok(Self::None),
      _ if t.eq_ignore_ascii_case("daily") => return Ok(Self::Daily),
      _ => t.split_once(':').ok_or_else(err)?,
    };
    let s = rest.trim();
    let split = s.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(s.len());
    let (n, u) = (s[..split].parse::<u64>().map_err(|_| err())?, s[split..].trim());
    let mult = if u.is_empty() || u.eq_ignore_ascii_case("b") { 1 } else { Self::UNITS.iter().find_map(|&(k, m)| u.eq_ignore_ascii_case(k).then_some(m)).ok_or_else(err)? };
    let bytes = n.checked_mul(mult).filter(|&b| b > 0).ok_or_else(err)?;
    match pfx {
      _ if pfx.eq_ignore_ascii_case("size") => Ok(Self::Size(bytes)),
      _ if pfx.eq_ignore_ascii_case("daily-or-size") => Ok(Self::DailyOrSize(bytes)),
      _ => Err(err()),
    }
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
      Self::Size(n) => ("size", n),
      Self::DailyOrSize(n) => ("daily-or-size", n),
    };
    if let Some((u, d)) = Self::UNITS.into_iter().find(|&(_, d)| n > 0 && n.is_multiple_of(d)) { write!(f, "{pfx}:{}{u}", n / d) } else { write!(f, "{pfx}:{n}b") }
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod file {
  use std::collections::VecDeque;
  use std::ffi::OsString;
  use std::fs::File;
  use std::io::{self, BufWriter, Write};
  use std::path::{Path, PathBuf};
  use std::sync::Arc;

  use cordis_fs::local::safe_open::{CapDir, create_dir_all_nofollow_temp as create_dir_all_nofollow, has_trailing_separator, open_regular_file_in_dir};
  use cordis_integrity::ascii::DEC_DIGITS_LUT;

  use super::RotationPolicy;
  use crate::format::FormatOptions;
  use crate::message::Message;
  use crate::sink::{ErrorSlot, ExporterConfig, LazyWorker, impl_sink_exporter};

  const DAY_SECS: u64 = 86_400;
  const DAY_MS: u64 = DAY_SECS * 1_000;
  const MAX_SCAN_DIR_ENTRIES: usize = 16_384;

  fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
  }

  fn utc_date_bytes(days: u64) -> Option<[u8; 10]> {
    let (y, m, d) = cordis_core::civil_from_days(days as i64);
    if !(0..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
      return None;
    }
    let (yh, yl) = (((y / 100) as usize) * 2, ((y % 100) as usize) * 2);
    let (mi, di) = ((m as usize) * 2, (d as usize) * 2);
    Some([DEC_DIGITS_LUT[yh], DEC_DIGITS_LUT[yh + 1], DEC_DIGITS_LUT[yl], DEC_DIGITS_LUT[yl + 1], b'-', DEC_DIGITS_LUT[mi], DEC_DIGITS_LUT[mi + 1], b'-', DEC_DIGITS_LUT[di], DEC_DIGITS_LUT[di + 1]])
  }

  fn parse_archive_name(base: &str, name: &str) -> Option<([u8; 10], u64)> {
    let suf = name.strip_prefix(base)?.strip_prefix('.')?;
    let b = suf.as_bytes();
    let ok = b.len() >= 12 && b[4] == b'-' && b[7] == b'-' && b[10] == b'.' && b.iter().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10) || c.is_ascii_digit());
    ok.then(|| Some((b[..10].try_into().ok()?, suf[11..].parse().ok()?)))?
  }

  type ArchiveEntry = ([u8; 10], u64, OsString, bool);
  type CachedArchive = ([u8; 10], u64, OsString);

  fn scan_archives(dir: &CapDir, base: &str) -> io::Result<Vec<ArchiveEntry>> {
    let mut out = Vec::new();
    for entry in dir.entries()?.take(MAX_SCAN_DIR_ENTRIES) {
      let entry = entry?;
      let name = entry.file_name();
      if let Some((date, seq)) = name.to_str().and_then(|n| parse_archive_name(base, n)) {
        let is_regular = entry.file_type().is_ok_and(|ft| ft.is_file());
        out.push((date, seq, name, is_regular));
      }
    }
    Ok(out)
  }

  fn remove_regular_archive(dir: &CapDir, name: &OsString) -> io::Result<()> {
    match dir.symlink_metadata(name) {
      Ok(m) if !m.is_file() => return Ok(()),
      Ok(_) => {}
      Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
      Err(e) => return Err(e),
    }
    if let Err(e) = dir.remove_file(name)
      && e.kind() != io::ErrorKind::NotFound
    {
      return Err(e);
    }
    Ok(())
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
    pub fn with_exporter_config(mut self, exporter: ExporterConfig) -> Self {
      self.exporter = exporter;
      self
    }
    pub fn with_rotation(mut self, rotation: RotationPolicy) -> Self {
      self.rotation = rotation;
      self
    }
    pub fn with_max_files(mut self, max_files: Option<usize>) -> Self {
      self.max_files = max_files;
      self
    }
  }

  struct FileState {
    dir: CapDir,
    file_name: OsString,
    file_name_str: String,
    file: Option<BufWriter<File>>,
    size: u64,
    day: Option<u64>,
    last_archive_day: Option<u64>,
    last_date_bytes: [u8; 10],
    seq: u64,
    archives: Option<VecDeque<CachedArchive>>,
  }
  impl FileState {
    fn open_new(path: &Path) -> io::Result<Self> {
      let bad = || invalid("invalid log file name");
      if path.as_os_str().is_empty() || has_trailing_separator(path) {
        return Err(bad());
      }
      let file_name = path.file_name().ok_or_else(bad)?;
      let file_name_str = file_name.to_str().ok_or_else(bad)?.to_owned();
      let dir = create_dir_all_nofollow(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")), true)?;
      let mut state = Self { dir, file_name: file_name.to_os_string(), file_name_str, file: None, size: 0, day: None, last_archive_day: None, last_date_bytes: [0u8; 10], seq: 0, archives: None };
      state.open_in_dir(None)?;
      Ok(state)
    }
    fn open_in_dir(&mut self, override_day: Option<u64>) -> io::Result<()> {
      let file = open_regular_file_in_dir(&self.dir, &self.file_name, true)?;
      let meta = file.metadata()?;
      let size = meta.len();
      let mtime_day = (size > 0).then(|| meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() / DAY_SECS)).flatten();
      (self.file, self.size, self.day) = (Some(BufWriter::with_capacity(128 * 1024, file)), size, override_day.or(self.day).or(mtime_day));
      Ok(())
    }
    fn day_crossed(&mut self, msg_day: u64) -> bool {
      let crossed = self.day.is_some_and(|cur| msg_day > cur && self.size > 0);
      if !crossed && self.day.is_none_or(|cur| msg_day > cur) {
        self.day = Some(msg_day);
      }
      crossed
    }
    fn next_archive_name(&mut self, archive_day: u64) -> io::Result<(String, [u8; 10], u64)> {
      let same_day = self.last_archive_day == Some(archive_day);
      let date_bytes = if same_day { self.last_date_bytes } else { utc_date_bytes(archive_day).ok_or_else(|| invalid("invalid archive date"))? };
      let date = std::str::from_utf8(&date_bytes).map_err(|_| invalid("invalid archive date"))?;
      let next_seq = |s: u64| s.checked_add(1).ok_or_else(|| invalid("archive sequence overflow"));
      let (mut seq, mut scanned) = (if same_day { next_seq(self.seq)? } else { 1 }, false);
      let mut cand = String::with_capacity(self.file_name_str.len() + 20);
      cand.push_str(&self.file_name_str);
      cand.push('.');
      cand.push_str(date);
      cand.push('.');
      let prefix_len = cand.len();
      loop {
        cand.truncate(prefix_len);
        use std::fmt::Write as _;
        let _ = write!(cand, "{seq:06}");
        match self.dir.symlink_metadata(&cand) {
          Err(e) if e.kind() == io::ErrorKind::NotFound => {
            (self.last_archive_day, self.last_date_bytes, self.seq) = (Some(archive_day), date_bytes, seq);
            return Ok((cand, date_bytes, seq));
          }
          Ok(_) if !scanned => {
            scanned = true;
            let max_seq = scan_archives(&self.dir, &self.file_name_str)?.into_iter().filter(|(d, _, _, _)| d == &date_bytes).map(|(_, s, _, _)| s).max().unwrap_or(seq);
            seq = next_seq(max_seq.max(seq))?;
          }
          Ok(_) => seq = next_seq(seq)?,
          Err(e) => return Err(e),
        }
      }
    }
    fn record_archive(&mut self, entry: CachedArchive) {
      let Some(archives) = self.archives.as_mut() else {
        return;
      };
      if archives.back().is_none_or(|last| (last.0, last.1) <= (entry.0, entry.1)) {
        archives.push_back(entry);
      } else {
        let pos = archives.iter().position(|cur| (cur.0, cur.1) > (entry.0, entry.1)).unwrap_or(archives.len());
        archives.insert(pos, entry);
      }
    }
    fn prune_cached(&mut self, max_files: usize) -> io::Result<()> {
      let archives = match self.archives.as_mut() {
        Some(cached) => cached,
        None => {
          let mut found: Vec<CachedArchive> = scan_archives(&self.dir, &self.file_name_str)?.into_iter().filter_map(|(d, s, n, reg)| reg.then_some((d, s, n))).collect();
          found.sort_unstable_by_key(|a| (a.0, a.1));
          self.archives.insert(VecDeque::from(found))
        }
      };
      while archives.len() > max_files {
        if let Some((_, _, old)) = archives.pop_front() {
          remove_regular_archive(&self.dir, &old)?;
        }
      }
      Ok(())
    }
    fn rotate(&mut self, archive_day: u64, next_day: u64) -> io::Result<()> {
      if let Some(mut f) = self.file.take() {
        f.flush()?;
      }
      match self.dir.symlink_metadata(&self.file_name) {
        Ok(m) if m.file_type().is_symlink() => return Err(invalid("symlinked log file")),
        Ok(m) if !m.is_file() => return Err(invalid("log path is not a regular file")),
        Ok(_) => {
          let (target, date_bytes, seq) = self.next_archive_name(archive_day)?;
          self.dir.rename(&self.file_name, &self.dir, &target)?;
          self.record_archive((date_bytes, seq, OsString::from(target)));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
      self.open_in_dir(Some(next_day))?;
      Ok(())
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
      if matches!(config.rotation, RotationPolicy::Size(0) | RotationPolicy::DailyOrSize(0)) || config.max_files == Some(0) || config.exporter.queue_capacity == 0 {
        return Err(invalid("rotation size, max_files, and queue_capacity must be greater than 0"));
      }
      let state = FileState::open_new(&config.path)?;
      let (queue_capacity, backpressure) = (config.exporter.queue_capacity, config.exporter.backpressure);
      Ok(Self {
        config: config.exporter,
        rotation: config.rotation,
        max_files: config.max_files,
        worker: LazyWorker::new("cordis-file", "file exporter", queue_capacity, backpressure, config.rotation == RotationPolicy::None, state),
        last_error: Arc::default(),
      })
    }
    pub fn last_error(&self) -> Option<String> {
      self.last_error.get()
    }
    pub fn dropped_count(&self) -> u64 {
      self.worker.dropped_count()
    }
    pub fn shutdown(&self) {
      self.worker.shutdown();
    }
    fn write_record(&self, msg: &Arc<Message>, opts: FormatOptions) -> Result<(), String> {
      let (rotation, max_files) = (self.rotation, self.max_files);
      self.worker.write_record(
        msg,
        opts,
        &self.last_error,
        move |state, dirty, ts, _is_stderr, bytes| {
          (|| -> io::Result<()> {
            let (rec_len, cur_size) = (bytes.len() as u64, state.size);
            let over_size = |l| cur_size > 0 && cur_size.saturating_add(rec_len) > l;
            let (rotate, d) = match rotation {
              RotationPolicy::None => (false, 0),
              RotationPolicy::Daily => {
                let d = ts / DAY_MS;
                (state.day_crossed(d), d)
              }
              RotationPolicy::Size(l) => {
                let rot = over_size(l);
                (rot, if rot { ts / DAY_MS } else { 0 })
              }
              RotationPolicy::DailyOrSize(l) => {
                let d = ts / DAY_MS;
                (state.day_crossed(d) || over_size(l), d)
              }
            };
            if rotate {
              state.rotate(state.day.unwrap_or(d), d)?;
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
    fn flush_sink(&self) {
      self.worker.flush();
    }
    fn shutdown_sink(&self) {
      self.worker.shutdown();
    }
  }
  impl_sink_exporter!(FileExporter);
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::{FileExporter, FileExporterConfig};
