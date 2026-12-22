use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::exporter::ExportOutcome;
use crate::lock::lock;
use crate::pool::{
    CachedSender, NEXT_WRITER_ID, PendingRecyclerList, THREAD_SENDER_CACHE_LIMIT, WorkerRecyclers,
    current_thread_recycler, register_pending_recycler, release_format_buffer,
    worker_recycle_buffer,
};
use crate::value::LogError;

pub enum WriteOp<M> {
    Write {
        meta: M,
        bytes: Vec<u8>,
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

pub enum SettlementEvent {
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

pub type SenderCache<M> = std::thread::LocalKey<RefCell<Vec<CachedSender<WriteOp<M>>>>>;

pub trait LogWriteSink: Send + 'static {
    type Meta: Send + 'static;
    type BatchState: Default;

    const THREAD_NAME: &'static str;
    const SPAWN_PANIC_MSG: &'static str;
    const QUEUE_FULL_ERR: &'static str;
    const DISCONNECTED_ERR: &'static str;

    fn sender_cache() -> &'static SenderCache<Self::Meta>;

    fn apply_write(
        &mut self,
        batch: &mut Self::BatchState,
        meta: Self::Meta,
        bytes: &[u8],
        sn: u64,
        is_report: bool,
        events: &mut Vec<SettlementEvent>,
    );

    fn flush_batch(
        &mut self,
        batch: &mut Self::BatchState,
        force_flush: bool,
        events: &mut Vec<SettlementEvent>,
    );

    fn final_flush(&mut self);
}

fn flush_and_settle<S: LogWriteSink>(
    sink: &mut S,
    batch: &mut S::BatchState,
    events: &mut Vec<SettlementEvent>,
    settlement: &Mutex<Option<SettlementCallbacks>>,
    has_settlement: &AtomicBool,
    force_flush: bool,
) {
    sink.flush_batch(batch, force_flush, events);

    if !events.is_empty() {
        if !has_settlement.load(Ordering::Acquire) {
            events.clear();
            return;
        }
        let callbacks = {
            let guard = lock(settlement);
            guard
                .as_ref()
                .map(|cb| (Arc::clone(&cb.on_resolve), Arc::clone(&cb.on_reject)))
        };
        if let Some((on_resolve, on_reject)) = callbacks {
            events.sort_by_key(SettlementEvent::sort_key);
            for event in events.drain(..) {
                match event {
                    SettlementEvent::Resolve(sn) => on_resolve(sn),
                    SettlementEvent::Reject(sn, err) => on_reject(sn, err),
                }
            }
        } else {
            events.clear();
        }
    }
}

pub struct BackgroundWriter<S: LogWriteSink> {
    id: u64,
    sender: Mutex<Option<std::sync::mpsc::SyncSender<WriteOp<S::Meta>>>>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
    dropped: AtomicU64,
    has_settlement: Arc<AtomicBool>,
    settlement: Arc<Mutex<Option<SettlementCallbacks>>>,
    shutdown_requested: Arc<AtomicBool>,
    has_pending_recyclers: Arc<AtomicBool>,
    pending_recyclers: PendingRecyclerList,
}

impl<S: LogWriteSink> BackgroundWriter<S> {
    pub fn spawn(mut sink: S, capacity: usize) -> Self {
        let id = NEXT_WRITER_ID.fetch_add(1, Ordering::Relaxed);
        let cap = capacity.max(1);
        let (tx, rx) = std::sync::mpsc::sync_channel::<WriteOp<S::Meta>>(cap);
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
            .name(S::THREAD_NAME.to_string())
            .spawn(move || {
                let mut batch = S::BatchState::default();
                let mut events = Vec::new();
                let mut recyclers = WorkerRecyclers::new();
                loop {
                    let first = match rx.try_recv() {
                        Ok(op) => op,
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            if worker_shutdown.load(Ordering::SeqCst) {
                                flush_and_settle(
                                    &mut sink,
                                    &mut batch,
                                    &mut events,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                break;
                            }
                            match rx.recv() {
                                Ok(op) => op,
                                Err(_) => {
                                    flush_and_settle(
                                        &mut sink,
                                        &mut batch,
                                        &mut events,
                                        &worker_settlement,
                                        &worker_has_settlement,
                                        true,
                                    );
                                    break;
                                }
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            flush_and_settle(
                                &mut sink,
                                &mut batch,
                                &mut events,
                                &worker_settlement,
                                &worker_has_settlement,
                                true,
                            );
                            break;
                        }
                    };

                    match first {
                        WriteOp::Write {
                            meta,
                            bytes,
                            sn,
                            is_report,
                            recycler_id,
                        } => {
                            sink.apply_write(&mut batch, meta, &bytes, sn, is_report, &mut events);
                            worker_recycle_buffer(
                                &mut recyclers,
                                &worker_pending_recyclers,
                                &worker_has_pending_recyclers,
                                recycler_id,
                                bytes,
                            );
                        }
                        WriteOp::Flush(ack) => {
                            flush_and_settle(
                                &mut sink,
                                &mut batch,
                                &mut events,
                                &worker_settlement,
                                &worker_has_settlement,
                                false,
                            );
                            let _ = ack.send(());
                            continue;
                        }
                        WriteOp::Shutdown => {
                            flush_and_settle(
                                &mut sink,
                                &mut batch,
                                &mut events,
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
                            Ok(WriteOp::Write {
                                meta,
                                bytes,
                                sn,
                                is_report,
                                recycler_id,
                            }) => {
                                sink.apply_write(
                                    &mut batch,
                                    meta,
                                    &bytes,
                                    sn,
                                    is_report,
                                    &mut events,
                                );
                                worker_recycle_buffer(
                                    &mut recyclers,
                                    &worker_pending_recyclers,
                                    &worker_has_pending_recyclers,
                                    recycler_id,
                                    bytes,
                                );
                            }
                            Ok(WriteOp::Flush(ack)) => {
                                flush_and_settle(
                                    &mut sink,
                                    &mut batch,
                                    &mut events,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    false,
                                );
                                let _ = ack.send(());
                                break;
                            }
                            Ok(WriteOp::Shutdown) => {
                                flush_and_settle(
                                    &mut sink,
                                    &mut batch,
                                    &mut events,
                                    &worker_settlement,
                                    &worker_has_settlement,
                                    true,
                                );
                                shutdown = true;
                                break;
                            }
                            Err(std::sync::mpsc::TryRecvError::Empty) => {
                                let force = worker_shutdown.load(Ordering::SeqCst);
                                flush_and_settle(
                                    &mut sink,
                                    &mut batch,
                                    &mut events,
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
                                flush_and_settle(
                                    &mut sink,
                                    &mut batch,
                                    &mut events,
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
                sink.final_flush();
            })
            .expect(S::SPAWN_PANIC_MSG);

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
        op: WriteOp<S::Meta>,
    ) -> Result<(), std::sync::mpsc::TrySendError<WriteOp<S::Meta>>> {
        let writer_id = self.id;
        S::sender_cache().with(|cell| {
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

    pub fn enqueue(
        &self,
        meta: S::Meta,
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
            return ExportOutcome::Failed(LogError::new(S::DISCONNECTED_ERR));
        }
        let has_settlement = self.has_settlement.load(Ordering::Acquire);
        let sent = self.try_send_lock_free(WriteOp::Write {
            meta,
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
                if let WriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(S::QUEUE_FULL_ERR))
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(op)) => {
                if let WriteOp::Write {
                    bytes, recycler_id, ..
                } = op
                    && recycler_id != 0
                {
                    release_format_buffer(bytes);
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
                ExportOutcome::Failed(LogError::new(S::DISCONNECTED_ERR))
            }
        }
    }

    pub fn flush(&self) {
        let tx = lock(&self.sender).clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
            if tx.send(WriteOp::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn attach_settlement(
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

    pub fn detach_settlement(&self) {
        self.has_settlement.store(false, Ordering::Release);
        *lock(&self.settlement) = None;
    }

    pub fn shutdown_and_join(&self) {
        self.shutdown_requested.store(true, Ordering::SeqCst);
        let writer_id = self.id;
        let _ = S::sender_cache().try_with(|cell| {
            if let Ok(mut cache) = cell.try_borrow_mut() {
                cache.retain(|entry| entry.writer_id != writer_id);
            }
        });
        if let Some(tx) = lock(&self.sender).take() {
            let _ = tx.try_send(WriteOp::Shutdown);
            drop(tx);
        }
        if let Some(handle) = lock(&self.worker).take()
            && handle.thread().id() != std::thread::current().id()
        {
            let _ = handle.join();
        }
    }

    pub fn has_settlement_flag(&self) -> bool {
        self.has_settlement.load(Ordering::Acquire)
    }

    pub fn pending_recyclers_is_empty(&self) -> bool {
        lock(&self.pending_recyclers).is_empty()
    }

    pub fn has_pending_recyclers_flag(&self) -> bool {
        self.has_pending_recyclers.load(Ordering::Acquire)
    }
}
