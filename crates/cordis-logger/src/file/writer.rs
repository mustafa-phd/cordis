use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::console::utc_parts_from_millis;
use crate::exporter::ExportOutcome;
use crate::lock::lock;
use crate::pool::{
    CachedSender, NEXT_WRITER_ID, PendingRecyclerList, THREAD_SENDER_CACHE_LIMIT, WorkerRecyclers,
    current_thread_recycler, register_pending_recycler, release_format_buffer,
    worker_recycle_buffer,
};
use crate::value::LogError;

use super::{RotationPolicy, UTC_DAY_MS};

thread_local! {
    static FILE_SENDER_CACHE: RefCell<Vec<CachedSender<FileWriteOp>>> = const { RefCell::new(Vec::new()) };
}

pub(crate) enum FileWriteOp {
    Write {
        bytes: Vec<u8>,
        ts_ms: u64,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    },
    Flush(std::sync::mpsc::SyncSender<()>),
    Shutdown,
}

struct SettlementCallbacks {
    on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
    on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
}

enum SettlementEvent {
    Resolve(u64),
    Reject(u64, LogError),
}

impl SettlementEvent {
    fn sort_key(&self) -> (u64, u8) {
        match self {
            Self::Reject(sn, _) => (*sn, 0),
            Self::Resolve(sn) => (*sn, 1),
        }
    }
}

pub(crate) struct RotatingFileSink {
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
    pub(crate) fn open(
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

struct BatchSettlement {
    dirty: bool,
    pending_sns: Vec<u64>,
    events: Vec<SettlementEvent>,
}

impl BatchSettlement {
    fn new() -> Self {
        Self {
            dirty: false,
            pending_sns: Vec::new(),
            events: Vec::new(),
        }
    }

    fn apply_write(
        &mut self,
        sink: &mut RotatingFileSink,
        bytes: &[u8],
        ts_ms: u64,
        sn: u64,
        is_report: bool,
    ) {
        match sink.write_record(bytes, ts_ms) {
            Ok(()) => {
                self.dirty = true;
                if !is_report && sn > 0 {
                    self.pending_sns.push(sn);
                }
            }
            Err(err) => {
                if !is_report && sn > 0 {
                    self.events
                        .push(SettlementEvent::Reject(sn, LogError::new(err.to_string())));
                }
            }
        }
    }

    fn flush_and_settle(
        &mut self,
        sink: &mut RotatingFileSink,
        settlement: &Mutex<Option<SettlementCallbacks>>,
        has_settlement: &AtomicBool,
        force_flush: bool,
    ) {
        if self.dirty || force_flush {
            let res = sink.flush();
            self.dirty = false;
            match res {
                Ok(()) => {
                    for &sn in &self.pending_sns {
                        self.events.push(SettlementEvent::Resolve(sn));
                    }
                }
                Err(err) => {
                    if let Some(&first_sn) = self.pending_sns.iter().min() {
                        self.events.push(SettlementEvent::Reject(
                            first_sn,
                            LogError::new(err.to_string()),
                        ));
                    }
                }
            }
            self.pending_sns.clear();
        }

        if !self.events.is_empty() {
            if !has_settlement.load(Ordering::Acquire) {
                self.events.clear();
                return;
            }
            let callbacks = {
                let guard = lock(settlement);
                guard
                    .as_ref()
                    .map(|cb| (Arc::clone(&cb.on_resolve), Arc::clone(&cb.on_reject)))
            };
            if let Some((on_resolve, on_reject)) = callbacks {
                self.events.sort_by_key(SettlementEvent::sort_key);
                for event in self.events.drain(..) {
                    match event {
                        SettlementEvent::Resolve(sn) => on_resolve(sn),
                        SettlementEvent::Reject(sn, err) => on_reject(sn, err),
                    }
                }
            } else {
                self.events.clear();
            }
        }
    }
}

pub(crate) struct BackgroundFileWriter {
    id: u64,
    sender: Mutex<Option<std::sync::mpsc::SyncSender<FileWriteOp>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: AtomicU64,
    has_settlement: Arc<AtomicBool>,
    settlement: Arc<Mutex<Option<SettlementCallbacks>>>,
    shutdown_requested: Arc<AtomicBool>,
    has_pending_recyclers: Arc<AtomicBool>,
    pending_recyclers: PendingRecyclerList,
}

impl BackgroundFileWriter {
    pub(crate) fn spawn(mut sink: RotatingFileSink, capacity: usize) -> Self {
        let id = NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed);
        let cap = capacity.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<FileWriteOp>(cap);
        let has_settlement = Arc::new(AtomicBool::new(false));
        let worker_has_settlement = Arc::clone(&has_settlement);
        let settlement = Arc::new(Mutex::new(None));
        let worker_settlement = Arc::clone(&settlement);
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let worker_shutdown = Arc::clone(&shutdown_requested);
        let has_pending_recyclers = Arc::new(AtomicBool::new(false));
        let worker_has_pending_recyclers = Arc::clone(&has_pending_recyclers);
        let pending_recyclers: PendingRecyclerList = Arc::new(Mutex::new(HashMap::new()));
        let worker_pending_recyclers = Arc::clone(&pending_recyclers);

        let handle = std::thread::Builder::new()
            .name("cordis-logger-file".to_string())
            .spawn(move || {
                let mut batch = BatchSettlement::new();
                let mut recyclers = WorkerRecyclers::new();
                loop {
                    let first = match rx.try_recv() {
                        Ok(op) => op,
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            if worker_shutdown.load(Ordering::SeqCst) {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                break;
                            }
                            match rx.recv() {
                                Ok(op) => op,
                                Err(_) => {
                                    batch.flush_and_settle(
                                        &mut sink,
                                        &worker_settlement,
                                        &worker_has_settlement,
                                        true,
                                    );
                                    break;
                                }
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                true,
                            );
                            break;
                        }
                    };

                    match first {
                        FileWriteOp::Write {
                            bytes,
                            ts_ms,
                            sn,
                            is_report,
                            recycler_id,
                        } => {
                            batch.apply_write(&mut sink, &bytes, ts_ms, sn, is_report);
                            worker_recycle_buffer(
                                &mut recyclers,
                                &worker_pending_recyclers,
                                &worker_has_pending_recyclers,
                                recycler_id,
                                bytes,
                            );
                        }
                        FileWriteOp::Flush(ack) => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                false,
                            );
                            let _ = ack.send(());
                            continue;
                        }
                        FileWriteOp::Shutdown => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                true,
                            );
                            break;
                        }
                    }

                    let mut shutdown = false;
                    loop {
                        match rx.try_recv() {
                            Ok(FileWriteOp::Write {
                                bytes,
                                ts_ms,
                                sn,
                                is_report,
                                recycler_id,
                            }) => {
                                batch.apply_write(&mut sink, &bytes, ts_ms, sn, is_report);
                                worker_recycle_buffer(
                                    &mut recyclers,
                                    &worker_pending_recyclers,
                                    &worker_has_pending_recyclers,
                                    recycler_id,
                                    bytes,
                                );
                            }
                            Ok(FileWriteOp::Flush(ack)) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    false,
                                );
                                let _ = ack.send(());
                                break;
                            }
                            Ok(FileWriteOp::Shutdown) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                shutdown = true;
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Empty) => {
                                let force = worker_shutdown.load(Ordering::SeqCst);
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    force,
                                );
                                if force {
                                    shutdown = true;
                                }
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                shutdown = true;
                                break;
                            }
                        }
                    }
                    if shutdown {
                        break;
                    }
                }
                let _ = sink.flush();
            })
            .expect("failed to spawn cordis-logger file writer thread");

        Self {
            id,
            sender: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(handle)),
            dropped: AtomicU64::new(0),
            has_settlement,
            settlement,
            shutdown_requested,
            has_pending_recyclers,
            pending_recyclers,
        }
    }

    #[inline]
    fn try_send_lock_free(
        &self,
        op: FileWriteOp,
    ) -> Result<(), std::sync::mpsc::TrySendError<FileWriteOp>> {
        let writer_id = self.id;
        FILE_SENDER_CACHE.with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                if let Some(pos) = cache.iter().position(|entry| entry.writer_id == writer_id) {
                    let res = cache[pos].tx.try_send(op);
                    if matches!(res, Err(std::sync::mpsc::TrySendError::Disconnected(_))) {
                        cache.remove(pos);
                    }
                    return res;
                }
                // Cold path: clone sender once per thread per writer and register this thread's recycler.
                let cloned = lock(&self.sender).clone();
                if let Some(tx) = cloned {
                    if let Some(recycler) = current_thread_recycler() {
                        register_pending_recycler(
                            &self.pending_recyclers,
                            &self.has_pending_recyclers,
                            recycler,
                        );
                    }
                    let res = tx.try_send(op);
                    if !matches!(res, Err(std::sync::mpsc::TrySendError::Disconnected(_))) {
                        if cache.len() >= THREAD_SENDER_CACHE_LIMIT {
                            cache.remove(0);
                        }
                        cache.push(CachedSender { writer_id, tx });
                    }
                    return res;
                }
                return Err(std::sync::mpsc::TrySendError::Disconnected(op));
            }
            // Re-entrant fallback: lock sender directly.
            let guard = lock(&self.sender);
            match guard.as_ref() {
                Some(tx) => tx.try_send(op),
                None => Err(std::sync::mpsc::TrySendError::Disconnected(op)),
            }
        })
    }

    pub(crate) fn enqueue(
        &self,
        bytes: Vec<u8>,
        ts_ms: u64,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    ) -> ExportOutcome {
        if self.shutdown_requested.load(Ordering::Acquire) {
            if recycler_id != 0 {
                release_format_buffer(bytes);
            }
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return ExportOutcome::Failed(LogError::new(
                "file exporter background writer disconnected: record dropped",
            ));
        }
        let has_settlement = self.has_settlement.load(Ordering::Acquire);
        let sent = self.try_send_lock_free(FileWriteOp::Write {
            bytes,
            ts_ms,
            sn,
            is_report,
            recycler_id,
        });
        match sent {
            Ok(()) => {
                if has_settlement && !is_report && sn > 0 {
                    ExportOutcome::Pending
                } else {
                    ExportOutcome::Delivered
                }
            }
            Err(std::sync::mpsc::TrySendError::Full(op)) => {
                if let FileWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "file exporter queue full (backpressure): record dropped",
                ))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(op)) => {
                if let FileWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "file exporter background writer disconnected: record dropped",
                ))
            }
        }
    }

    pub(crate) fn flush(&self) {
        let tx = lock(&self.sender).clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(FileWriteOp::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub(crate) fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub(crate) fn attach_settlement(
        &self,
        on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
        on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
    ) {
        *lock(&self.settlement) = Some(SettlementCallbacks {
            on_resolve,
            on_reject,
        });
        self.has_settlement.store(true, Ordering::Release);
    }

    pub(crate) fn detach_settlement(&self) {
        self.has_settlement.store(false, Ordering::Release);
        *lock(&self.settlement) = None;
    }

    pub(crate) fn shutdown_and_join(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        let writer_id = self.id;
        let _ = FILE_SENDER_CACHE.try_with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                cache.retain(|entry| entry.writer_id != writer_id);
            }
        });
        if let Some(tx) = lock(&self.sender).take() {
            let _ = tx.try_send(FileWriteOp::Shutdown);
            drop(tx);
        }
        if let Some(handle) = lock(&self.worker).take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::acquire_byte_buffer;

    #[test]
    fn repeated_tls_cache_misses_across_many_file_writers_drain_pending_recyclers() {
        let dir = std::env::temp_dir().join(format!(
            "cordis-logger-file-writer-cache-miss-{}",
            NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let writer_count = THREAD_SENDER_CACHE_LIMIT + 4;
        let mut writers = Vec::with_capacity(writer_count);
        for i in 0..writer_count {
            let sink =
                RotatingFileSink::open(&dir.join(format!("w{i}.log")), RotationPolicy::None, None)
                    .expect("open file sink");
            writers.push(BackgroundFileWriter::spawn(sink, 64));
        }

        for round in 0..12 {
            for writer in &writers {
                let (mut buf, recycler_id) = acquire_byte_buffer();
                buf.extend_from_slice(format!("round-{round}\n").as_bytes());
                let outcome = writer.enqueue(buf, 1_700_000_000_000, 0, false, recycler_id);
                assert!(matches!(outcome, ExportOutcome::Delivered));
            }
        }

        for writer in &writers {
            writer.flush();
            assert!(
                lock(&writer.pending_recyclers).is_empty(),
                "pending_recyclers should be drained after flush"
            );
            assert!(!writer.has_pending_recyclers.load(Ordering::Acquire));
            writer.shutdown_and_join();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
