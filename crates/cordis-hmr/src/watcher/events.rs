use std::collections::VecDeque;
use std::sync::Arc;
#[cfg(feature = "ntex")]
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "ntex")]
use ntex::util::Bytes;
use tokio::sync::broadcast;

use crate::protocol::{HmrEventEnvelope, ReloadError, ReloadEvent};

use super::types::WasmHmr;

/// Shared HMR event envelope with lazy per-wire-format encoded frame caches.
///
/// Each wire format (`SSE` and length-prefixed `postcard`) is encoded at most once on first
/// subscriber demand via [`OnceLock`], and subsequent subscribers clone the reference-counted
/// [`Bytes`] buffer in O(1) time. Unused formats are never encoded.
#[derive(Debug)]
pub(crate) struct SharedHmrEvent {
    envelope: HmrEventEnvelope,
    #[cfg(feature = "ntex")]
    sse_frame: OnceLock<Bytes>,
    #[cfg(feature = "ntex")]
    postcard_frame: OnceLock<Bytes>,
}

impl SharedHmrEvent {
    pub(crate) fn new(envelope: HmrEventEnvelope) -> Self {
        Self {
            envelope,
            #[cfg(feature = "ntex")]
            sse_frame: OnceLock::new(),
            #[cfg(feature = "ntex")]
            postcard_frame: OnceLock::new(),
        }
    }

    pub(crate) fn envelope(&self) -> &HmrEventEnvelope {
        &self.envelope
    }

    #[cfg(feature = "ntex")]
    pub(crate) fn sse_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.sse_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(feature = "ntex")]
    pub(crate) fn postcard_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.postcard_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(all(test, feature = "ntex"))]
    pub(crate) fn has_cached_sse(&self) -> bool {
        self.sse_frame.get().is_some()
    }

    #[cfg(all(test, feature = "ntex"))]
    pub(crate) fn has_cached_postcard(&self) -> bool {
        self.postcard_frame.get().is_some()
    }
}

pub(super) struct EventReplayState {
    pub(super) next_seq: u64,
    replay_capacity: usize,
    replay_buffer: VecDeque<Arc<SharedHmrEvent>>,
    pub(super) last_error: Option<ReloadError>,
}

impl EventReplayState {
    pub(super) fn new(replay_capacity: usize) -> Self {
        Self {
            next_seq: 0,
            replay_capacity,
            replay_buffer: VecDeque::with_capacity(replay_capacity.min(1024)),
            last_error: None,
        }
    }

    fn record(&mut self, event: ReloadEvent) -> Arc<SharedHmrEvent> {
        self.next_seq = self.next_seq.saturating_add(1);
        if let ReloadEvent::Failed { ref error, .. } = event {
            self.last_error = Some(error.clone());
        }
        let shared = Arc::new(SharedHmrEvent::new(HmrEventEnvelope {
            seq: self.next_seq,
            timestamp_ms: now_epoch_ms(),
            event,
        }));
        if self.replay_capacity > 0 {
            if self.replay_buffer.len() >= self.replay_capacity {
                self.replay_buffer.pop_front();
            }
            self.replay_buffer.push_back(Arc::clone(&shared));
        }
        shared
    }

    fn replay_since_shared(
        &self,
        last_event_id: Option<u64>,
    ) -> (Vec<Arc<SharedHmrEvent>>, bool, u64) {
        let latest_seq = self.next_seq;
        let Some(cursor) = last_event_id else {
            return (Vec::new(), false, latest_seq);
        };
        if cursor >= latest_seq {
            return (Vec::new(), false, latest_seq);
        }
        let Some(oldest) = self.replay_buffer.front() else {
            return (Vec::new(), true, latest_seq);
        };
        let oldest_seq = oldest.envelope().seq;
        if cursor.saturating_add(1) < oldest_seq {
            return (Vec::new(), true, latest_seq);
        }
        let start_idx = cursor.saturating_add(1).saturating_sub(oldest_seq) as usize;
        let missed = self.replay_buffer.iter().skip(start_idx).cloned().collect();
        (missed, false, latest_seq)
    }
}

impl WasmHmr {
    /// Subscribes to sequenced [`HmrEventEnvelope`] notifications.
    pub fn subscribe(&self) -> broadcast::Receiver<HmrEventEnvelope> {
        self.inner.events_tx.subscribe()
    }

    /// Atomically snapshots missed events since `last_event_id` from the bounded replay ring
    /// buffer and subscribes to live [`HmrEventEnvelope`] broadcasts without gaps.
    ///
    /// Returns `(missed_envelopes, needs_full_reload, latest_seq, live_rx)`.
    pub fn subscribe_with_replay(
        &self,
        last_event_id: Option<u64>,
    ) -> (
        Vec<HmrEventEnvelope>,
        bool,
        u64,
        broadcast::Receiver<HmrEventEnvelope>,
    ) {
        let state = self
            .inner
            .event_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.events_tx.subscribe();
        let (missed_shared, needs_full_reload, latest_seq) =
            state.replay_since_shared(last_event_id);
        let missed = missed_shared
            .into_iter()
            .map(|ev| ev.envelope().clone())
            .collect();
        (missed, needs_full_reload, latest_seq, rx)
    }

    /// Atomically snapshots missed shared events since `last_event_id` and subscribes to live
    /// [`Arc<SharedHmrEvent>`] broadcasts so HTTP subscribers share lazily cached encoded frames.
    #[cfg(feature = "ntex")]
    pub(crate) fn subscribe_shared_with_replay(
        &self,
        last_event_id: Option<u64>,
    ) -> (
        Vec<Arc<SharedHmrEvent>>,
        bool,
        u64,
        broadcast::Receiver<Arc<SharedHmrEvent>>,
    ) {
        let state = self
            .inner
            .event_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.shared_events_tx.subscribe();
        let (missed, needs_full_reload, latest_seq) = state.replay_since_shared(last_event_id);
        (missed, needs_full_reload, latest_seq, rx)
    }

    /// Records `event` in the bounded replay buffer, updates HMR status counters, and broadcasts
    /// the sequenced [`HmrEventEnvelope`] to all live subscribers (including HTTP SSE and
    /// `application/x-postcard` streams).
    pub fn publish_event(&self, event: ReloadEvent) -> HmrEventEnvelope {
        match &event {
            ReloadEvent::Reloaded { .. } => {
                self.inner.reloaded_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Failed { .. } => {
                self.inner.failed_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Skipped { .. } => {
                self.inner.skipped_count.fetch_add(1, Ordering::Relaxed);
            }
            ReloadEvent::Connected { .. } | ReloadEvent::FullReload { .. } => {}
        }
        let shared = {
            let mut state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let shared = state.record(event);
            if self.inner.shared_events_tx.receiver_count() > 0 {
                let _ = self.inner.shared_events_tx.send(Arc::clone(&shared));
            }
            if self.inner.events_tx.receiver_count() > 0 {
                let _ = self.inner.events_tx.send(shared.envelope().clone());
            }
            shared
        };
        shared.envelope().clone()
    }

    pub(super) fn emit_event(&self, event: ReloadEvent) -> ReloadEvent {
        self.publish_event(event).event
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(all(test, feature = "ntex"))]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn shared_hmr_event_caches_each_format_lazily_at_most_once() {
        let shared = Arc::new(SharedHmrEvent::new(HmrEventEnvelope {
            seq: 42,
            timestamp_ms: 1_700_000_000_000,
            event: ReloadEvent::Reloaded {
                path: "/plugins/demo.wasm".to_owned(),
                plugin_name: "demo".to_owned(),
                replaced_fibers: 1,
            },
        }));

        assert!(!shared.has_cached_sse());
        assert!(!shared.has_cached_postcard());

        let sse_encodes = Arc::new(AtomicUsize::new(0));
        let postcard_encodes = Arc::new(AtomicUsize::new(0));

        // 16 concurrent threads requesting SSE frames must encode at most once.
        let mut handles = Vec::with_capacity(16);
        for _ in 0..16 {
            let ev = Arc::clone(&shared);
            let counter = Arc::clone(&sse_encodes);
            handles.push(std::thread::spawn(move || {
                ev.sse_frame(|env| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Bytes::from(format!("id: {}\n\n", env.seq))
                })
            }));
        }
        let mut results = Vec::with_capacity(16);
        for h in handles {
            results.push(h.join().unwrap());
        }
        for frame in &results {
            assert_eq!(frame.as_ref(), b"id: 42\n\n");
        }
        assert_eq!(sse_encodes.load(Ordering::SeqCst), 1);
        assert!(shared.has_cached_sse());
        assert!(
            !shared.has_cached_postcard(),
            "unused postcard format must never encode"
        );
        assert_eq!(postcard_encodes.load(Ordering::SeqCst), 0);

        // Requesting postcard format twice encodes once and reuses cached Bytes.
        let p1 = shared.postcard_frame(|env| {
            postcard_encodes.fetch_add(1, Ordering::SeqCst);
            Bytes::from(crate::protocol::encode_postcard_frame(env).unwrap())
        });
        let p2 = shared.postcard_frame(|env| {
            postcard_encodes.fetch_add(1, Ordering::SeqCst);
            Bytes::from(crate::protocol::encode_postcard_frame(env).unwrap())
        });
        assert_eq!(p1, p2);
        assert_eq!(postcard_encodes.load(Ordering::SeqCst), 1);
        assert!(shared.has_cached_postcard());
    }
}
