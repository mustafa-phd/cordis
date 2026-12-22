use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::background::{BackgroundWriter, LogWriteSink, SenderCache, SettlementEvent, WriteOp};
use crate::console::utc_parts_from_millis;
use crate::pool::CachedSender;
use crate::value::LogError;

use super::{RotationPolicy, UTC_DAY_MS};

thread_local! {
    static FILE_SENDER_CACHE: RefCell<Vec<CachedSender<WriteOp<u64>>>> = const { RefCell::new(Vec::new()) };
}

pub struct RotatingFileSink {
    path: PathBuf,
    dir: PathBuf,
    file_name: String,
    rotation: RotationPolicy,
    max_files: Option<usize>,
    writer: Option<BufWriter<File>>,
    bytes_written: u64,
    current_day_bucket: Option<u64>,
    archive_seq_day: Option<u64>,
    archive_seq: u64,
}

impl RotatingFileSink {
    pub fn open(
        path: &Path,
        rotation: RotationPolicy,
        max_files: Option<usize>,
    ) -> std::io::Result<Self> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "log file path must end in a valid filename: {}",
                        path.display()
                    ),
                )
            })?
            .to_string();

        let parent = path.parent().unwrap_or_else(|| Path::new(""));
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
        let dir = if parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            parent.to_path_buf()
        };

        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let bytes_written = file.metadata()?.len();

        Ok(Self {
            path: path.to_path_buf(),
            dir,
            file_name,
            rotation,
            max_files,
            writer: Some(BufWriter::new(file)),
            bytes_written,
            current_day_bucket: None,
            archive_seq_day: None,
            archive_seq: 0,
        })
    }

    fn write_record(&mut self, bytes: &[u8], ts_ms: u64) -> std::io::Result<()> {
        let day_bucket = ts_ms / UTC_DAY_MS;
        let record_len = bytes.len() as u64;

        let should_rotate = match self.rotation {
            RotationPolicy::None => false,
            RotationPolicy::Daily => self.current_day_bucket.is_some_and(|cur| day_bucket != cur),
            RotationPolicy::Size(limit) => {
                limit > 0
                    && self.bytes_written > 0
                    && self.bytes_written.saturating_add(record_len) > limit
            }
            RotationPolicy::DailyOrSize(limit) => {
                let day_changed = self.current_day_bucket.is_some_and(|cur| day_bucket != cur);
                let size_exceeded = limit > 0
                    && self.bytes_written > 0
                    && self.bytes_written.saturating_add(record_len) > limit;
                day_changed || size_exceeded
            }
        };

        if should_rotate {
            let archive_day = self.current_day_bucket.unwrap_or(day_bucket);
            self.rotate(archive_day, day_bucket)?;
        } else if self.current_day_bucket.is_none() {
            self.current_day_bucket = Some(day_bucket);
        }

        if self.writer.is_none() {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.bytes_written = file.metadata()?.len();
            self.writer = Some(BufWriter::new(file));
        }

        let writer = self
            .writer
            .as_mut()
            .expect("writer was just ensured to be open");
        writer.write_all(bytes)?;
        self.bytes_written = self.bytes_written.saturating_add(record_len);
        Ok(())
    }

    fn rotate(&mut self, archive_day_bucket: u64, next_day_bucket: u64) -> std::io::Result<()> {
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
            drop(writer);
        }

        let date_str = format_utc_day_bucket(archive_day_bucket);
        let seq = self.next_archive_seq(archive_day_bucket, &date_str);
        let archive_name = format!("{}.{}.{:06}", self.file_name, date_str, seq);
        let archive_path = self.dir.join(archive_name);

        if self.path.exists() {
            std::fs::rename(&self.path, &archive_path)?;
        }

        if let Some(limit) = self.max_files {
            self.prune_archives(limit);
        }

        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        self.writer = Some(BufWriter::new(file));
        self.bytes_written = 0;
        self.current_day_bucket = Some(next_day_bucket);
        Ok(())
    }

    fn next_archive_seq(&mut self, archive_day_bucket: u64, date_str: &str) -> u64 {
        if self.archive_seq_day != Some(archive_day_bucket) {
            let prefix = format!("{}.{}.", self.file_name, date_str);
            let mut max_existing = 0u64;
            if let Ok(entries) = std::fs::read_dir(&self.dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str()
                        && let Some(suffix) = name.strip_prefix(&prefix)
                        && !suffix.is_empty()
                        && suffix.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(parsed) = suffix.parse::<u64>()
                    {
                        max_existing = max_existing.max(parsed);
                    }
                }
            }
            self.archive_seq_day = Some(archive_day_bucket);
            self.archive_seq = max_existing;
        }
        self.archive_seq = self.archive_seq.saturating_add(1);
        self.archive_seq
    }

    fn prune_archives(&self, limit: usize) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut archives: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && is_archive_filename(&self.file_name, name)
            {
                archives.push(name.to_string());
            }
        }
        if archives.len() <= limit {
            return;
        }
        archives.sort();
        let remove_count = archives.len() - limit;
        for name in archives.into_iter().take(remove_count) {
            let _ = std::fs::remove_file(self.dir.join(name));
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = self.writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

fn format_utc_day_bucket(day_bucket: u64) -> String {
    let ts_ms = day_bucket.saturating_mul(UTC_DAY_MS);
    let (year, month, day, _, _, _, _) = utc_parts_from_millis(ts_ms);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Checks if `candidate` matches `<base_name>.<YYYY-MM-DD>.<digits>` using O(1) ASCII validation.
fn is_archive_filename(base_name: &str, candidate: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(base_name) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('.') else {
        return false;
    };
    // Expect YYYY-MM-DD.<digits> (date is 10 ASCII bytes, followed by '.' and >= 1 ASCII digits).
    let bytes = rest.as_bytes();
    if bytes.len() < 12 {
        return false;
    }
    let date_ok = bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
        && bytes[10] == b'.';
    if !date_ok {
        return false;
    }
    bytes[11..].iter().all(u8::is_ascii_digit)
}

#[derive(Default)]
pub struct FileBatchState {
    dirty: bool,
    pending_sns: Vec<u64>,
}

impl LogWriteSink for RotatingFileSink {
    type Meta = u64;
    type BatchState = FileBatchState;

    const THREAD_NAME: &'static str = "cordis-logger-file";
    const SPAWN_PANIC_MSG: &'static str = "failed to spawn cordis-logger file writer thread";
    const QUEUE_FULL_ERR: &'static str = "file exporter queue full (backpressure): record dropped";
    const DISCONNECTED_ERR: &'static str =
        "file exporter background writer disconnected: record dropped";

    #[inline]
    fn sender_cache() -> &'static SenderCache<Self::Meta> {
        &FILE_SENDER_CACHE
    }

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        ts_ms: u64,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        match self.write_record(bytes, ts_ms) {
            Ok(()) => {
                batch.dirty = true;
                if !is_report && sn > 0 {
                    batch.pending_sns.push(sn);
                }
            }
            Err(err) => {
                if !is_report && sn > 0 {
                    events.push(SettlementEvent::Reject(sn, LogError::new(err.to_string())));
                }
            }
        }
    }

    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    ) {
        if batch.dirty || force_flush {
            let res = self.flush();
            batch.dirty = false;
            match res {
                Ok(()) => {
                    for &sn in &batch.pending_sns {
                        events.push(SettlementEvent::Resolve(sn));
                    }
                }
                Err(err) => {
                    if let Some(&first_sn) = batch.pending_sns.iter().min() {
                        events.push(SettlementEvent::Reject(
                            first_sn,
                            LogError::new(err.to_string()),
                        ));
                    }
                }
            }
            batch.pending_sns.clear();
        }
    }

    fn final_flush(&mut self) {
        let _ = self.flush();
    }
}

pub type BackgroundFileWriter = BackgroundWriter<RotatingFileSink>;
