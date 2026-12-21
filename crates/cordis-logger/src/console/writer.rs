#[cfg(not(target_arch = "wasm32"))]
use std::cell::RefCell;
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
use crate::exporter::ExportOutcome;
#[cfg(not(target_arch = "wasm32"))]
use crate::lock::lock;
#[cfg(not(target_arch = "wasm32"))]
use crate::pool::{
    CachedSender, NEXT_WRITER_ID, PendingRecyclerList, THREAD_SENDER_CACHE_LIMIT, WorkerRecyclers,
    current_thread_recycler, register_pending_recycler, release_format_buffer,
    worker_recycle_buffer,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::value::LogError;

#[cfg(not(target_arch = "wasm32"))]
thread_local! {
    static CONSOLE_SENDER_CACHE: RefCell<Vec<CachedSender<ConsoleWriteOp>>> = const { RefCell::new(Vec::new()) };
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy)]
pub(crate) enum ConsoleStream {
    Stdout,
    Stderr,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum ConsoleWriteOp {
    Write {
        stream: ConsoleStream,
        bytes: Vec<u8>,
        sn: u64,
        is_report: bool,
        recycler_id: u64,
    },
    Flush(std::sync::mpsc::SyncSender<()>),
    Shutdown,
}

#[cfg(not(target_arch = "wasm32"))]
struct SettlementCallbacks {
    on_resolve: Arc<dyn Fn(u64) + Send + Sync>,
    on_reject: Arc<dyn Fn(u64, LogError) + Send + Sync>,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum WorkerSink {
    Stdio {
        stdout: std::io::BufWriter<std::io::Stdout>,
        stderr: std::io::BufWriter<std::io::Stderr>,
    },
    Single(std::io::BufWriter<Box<dyn Write + Send>>),
    Split {
        stdout: std::io::BufWriter<Box<dyn Write + Send>>,
        stderr: std::io::BufWriter<Box<dyn Write + Send>>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl WorkerSink {
    fn is_single(&self) -> bool {
        matches!(self, Self::Single(_))
    }

    fn write_bytes(&mut self, stream: ConsoleStream, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
            Self::Single(writer) => writer.write_all(bytes),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.write_all(bytes),
                ConsoleStream::Stderr => stderr.write_all(bytes),
            },
        }
    }

    fn flush_stream(&mut self, stream: ConsoleStream) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => match stream {
                ConsoleStream::Stdout => stdout.flush(),
                ConsoleStream::Stderr => stderr.flush(),
            },
        }
    }

    fn flush_all(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stdio { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
            Self::Single(writer) => writer.flush(),
            Self::Split { stdout, stderr } => {
                let out_res = stdout.flush();
                let err_res = stderr.flush();
                out_res.and(err_res)
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
enum SettlementEvent {
    Resolve(u64),
    Reject(u64, LogError),
}

#[cfg(not(target_arch = "wasm32"))]
impl SettlementEvent {
    fn sort_key(&self) -> (u64, u8) {
        match self {
            Self::Reject(sn, _) => (*sn, 0),
            Self::Resolve(sn) => (*sn, 1),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct BatchSettlement {
    single_dirty: bool,
    stdout_dirty: bool,
    stderr_dirty: bool,
    pending_single_sns: Vec<u64>,
    pending_stdout_sns: Vec<u64>,
    pending_stderr_sns: Vec<u64>,
    events: Vec<SettlementEvent>,
}

#[cfg(not(target_arch = "wasm32"))]
impl BatchSettlement {
    fn new() -> Self {
        Self {
            single_dirty: false,
            stdout_dirty: false,
            stderr_dirty: false,
            pending_single_sns: Vec::new(),
            pending_stdout_sns: Vec::new(),
            pending_stderr_sns: Vec::new(),
            events: Vec::new(),
        }
    }

    fn apply_write(
        &mut self,
        sink: &mut WorkerSink,
        stream: ConsoleStream,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
    ) {
        let is_single = sink.is_single();
        match sink.write_bytes(stream, bytes) {
            Ok(()) => {
                if is_single {
                    self.single_dirty = true;
                    if !is_report && sn > 0 {
                        self.pending_single_sns.push(sn);
                    }
                } else {
                    match stream {
                        ConsoleStream::Stdout => {
                            self.stdout_dirty = true;
                            if !is_report && sn > 0 {
                                self.pending_stdout_sns.push(sn);
                            }
                        }
                        ConsoleStream::Stderr => {
                            self.stderr_dirty = true;
                            if !is_report && sn > 0 {
                                self.pending_stderr_sns.push(sn);
                            }
                        }
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                if !is_report && sn > 0 {
                    self.events.push(SettlementEvent::Resolve(sn));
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

    fn settle_flush_result(
        res: std::io::Result<()>,
        pending_sns: &mut Vec<u64>,
        events: &mut Vec<SettlementEvent>,
    ) {
        match res {
            Ok(()) => {
                for &sn in pending_sns.iter() {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                for &sn in pending_sns.iter() {
                    events.push(SettlementEvent::Resolve(sn));
                }
            }
            Err(err) => {
                if let Some(&first_sn) = pending_sns.iter().min() {
                    events.push(SettlementEvent::Reject(
                        first_sn,
                        LogError::new(err.to_string()),
                    ));
                }
            }
        }
        pending_sns.clear();
    }

    fn flush_and_settle(
        &mut self,
        sink: &mut WorkerSink,
        settlement: &Mutex<Option<SettlementCallbacks>>,
        has_settlement: &AtomicBool,
        force_flush: bool,
    ) {
        if sink.is_single() {
            if self.single_dirty || force_flush {
                let res = sink.flush_all();
                self.single_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_single_sns, &mut self.events);
            }
        } else {
            if self.stdout_dirty || force_flush {
                let res = sink.flush_stream(ConsoleStream::Stdout);
                self.stdout_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_stdout_sns, &mut self.events);
            }
            if self.stderr_dirty || force_flush {
                let res = sink.flush_stream(ConsoleStream::Stderr);
                self.stderr_dirty = false;
                Self::settle_flush_result(res, &mut self.pending_stderr_sns, &mut self.events);
            }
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

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct BackgroundConsoleWriter {
    id: u64,
    sender: Mutex<Option<std::sync::mpsc::SyncSender<ConsoleWriteOp>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: AtomicU64,
    pub(crate) has_settlement: Arc<AtomicBool>,
    settlement: Arc<Mutex<Option<SettlementCallbacks>>>,
    shutdown_requested: Arc<AtomicBool>,
    has_pending_recyclers: Arc<AtomicBool>,
    pending_recyclers: PendingRecyclerList,
}

#[cfg(not(target_arch = "wasm32"))]
impl BackgroundConsoleWriter {
    pub(crate) fn spawn(mut sink: WorkerSink, capacity: usize) -> Self {
        let id = NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed);
        let cap = capacity.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<ConsoleWriteOp>(cap);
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
            .name("cordis-logger-console".to_string())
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
                        ConsoleWriteOp::Write {
                            stream,
                            bytes,
                            sn,
                            is_report,
                            recycler_id,
                        } => {
                            batch.apply_write(&mut sink, stream, &bytes, sn, is_report);
                            worker_recycle_buffer(
                                &mut recyclers,
                                &worker_pending_recyclers,
                                &worker_has_pending_recyclers,
                                recycler_id,
                                bytes,
                            );
                        }
                        ConsoleWriteOp::Flush(ack) => {
                            batch.flush_and_settle(
                                &mut sink,
                                &worker_settlement,
                                &worker_has_settlement,
                                false,
                            );
                            let _ = ack.send(());
                            continue;
                        }
                        ConsoleWriteOp::Shutdown => {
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
                            Ok(ConsoleWriteOp::Write {
                                stream,
                                bytes,
                                sn,
                                is_report,
                                recycler_id,
                            }) => {
                                batch.apply_write(&mut sink, stream, &bytes, sn, is_report);
                                worker_recycle_buffer(
                                    &mut recyclers,
                                    &worker_pending_recyclers,
                                    &worker_has_pending_recyclers,
                                    recycler_id,
                                    bytes,
                                );
                            }
                            Ok(ConsoleWriteOp::Flush(ack)) => {
                                batch.flush_and_settle(
                                    &mut sink,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    false,
                                );
                                let _ = ack.send(());
                                break;
                            }
                            Ok(ConsoleWriteOp::Shutdown) => {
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
                let _ = sink.flush_all();
            })
            .expect("failed to spawn cordis-logger console writer thread");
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
        op: ConsoleWriteOp,
    ) -> Result<(), std::sync::mpsc::TrySendError<ConsoleWriteOp>> {
        let writer_id = self.id;
        CONSOLE_SENDER_CACHE.with(|cell| {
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
        stream: ConsoleStream,
        bytes: Vec<u8>,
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
                "console exporter background writer disconnected: record dropped",
            ));
        }
        let has_settlement = self.has_settlement.load(Ordering::Acquire);
        let sent = self.try_send_lock_free(ConsoleWriteOp::Write {
            stream,
            bytes,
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
                if let ConsoleWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "console exporter queue full (backpressure): record dropped",
                ))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(op)) => {
                if let ConsoleWriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(
                    "console exporter background writer disconnected: record dropped",
                ))
            }
        }
    }

    pub(crate) fn flush(&self) {
        let tx = lock(&self.sender).clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(ConsoleWriteOp::Flush(ack_tx)).is_ok() {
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
        let _ = CONSOLE_SENDER_CACHE.try_with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                cache.retain(|entry| entry.writer_id != writer_id);
            }
        });
        if let Some(tx) = lock(&self.sender).take() {
            let _ = tx.try_send(ConsoleWriteOp::Shutdown);
            drop(tx);
        }
        if let Some(handle) = lock(&self.worker).take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::pool::acquire_byte_buffer;

    #[test]
    fn repeated_tls_cache_misses_across_many_console_writers_drain_pending_recyclers() {
        let writer_count = THREAD_SENDER_CACHE_LIMIT + 4;
        let mut writers = Vec::with_capacity(writer_count);
        for _ in 0..writer_count {
            let sink = WorkerSink::Single(std::io::BufWriter::new(Box::new(std::io::sink())));
            writers.push(BackgroundConsoleWriter::spawn(sink, 64));
        }

        for round in 0..12 {
            for writer in &writers {
                let (mut buf, recycler_id) = acquire_byte_buffer();
                buf.extend_from_slice(format!("round-{round}\n").as_bytes());
                let outcome = writer.enqueue(ConsoleStream::Stdout, buf, 0, false, recycler_id);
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
    }
}
