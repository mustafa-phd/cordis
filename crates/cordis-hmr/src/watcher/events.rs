use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
#[cfg(feature = "ntex")]
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "ntex")]
use ntex::util::Bytes;
use tokio::sync::broadcast;

use crate::protocol::{
    HmrError, HmrEventEnvelope, ReloadError, ReloadEvent, validate_custom_event,
};

use super::reload::SKIP_REASON_DIGEST_UNCHANGED;
use super::types::WasmHmr;

/// Shared HMR event envelope with lazy per-wire-format encoded frame caches.
///
/// Each wire format (`SSE` and length-prefixed `postcard`) is encoded at most once on first
/// subscriber demand via [`OnceLock`], and subsequent subscribers clone the reference-counted
/// [`Bytes`] buffer in O(1) time. Unused formats are never encoded.
#[doc(hidden)]
#[derive(Debug)]
pub struct SharedHmrEvent {
    envelope: HmrEventEnvelope,
    #[cfg(feature = "ntex")]
    server_epoch: Option<Arc<str>>,
    #[cfg(feature = "ntex")]
    sse_frame: OnceLock<Bytes>,
    #[cfg(feature = "ntex")]
    postcard_frame: OnceLock<Bytes>,
}

impl SharedHmrEvent {
    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn new(envelope: HmrEventEnvelope) -> Self {
        Self {
            envelope,
            server_epoch: None,
            sse_frame: OnceLock::new(),
            postcard_frame: OnceLock::new(),
        }
    }

    pub(crate) fn with_epoch(envelope: HmrEventEnvelope, server_epoch: Arc<str>) -> Self {
        #[cfg(not(feature = "ntex"))]
        let _ = server_epoch;
        Self {
            envelope,
            #[cfg(feature = "ntex")]
            server_epoch: Some(server_epoch),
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
    pub(crate) fn server_epoch(&self) -> Option<&str> {
        self.server_epoch.as_deref()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn sse_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.sse_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn postcard_frame(&self, encode: impl FnOnce(&HmrEventEnvelope) -> Bytes) -> Bytes {
        self.postcard_frame
            .get_or_init(|| encode(&self.envelope))
            .clone()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn has_cached_sse(&self) -> bool {
        self.sse_frame.get().is_some()
    }

    #[cfg(feature = "ntex")]
    #[doc(hidden)]
    pub fn has_cached_postcard(&self) -> bool {
        self.postcard_frame.get().is_some()
    }
}

pub(super) struct EventReplayState {
    pub(super) next_seq: u64,
    server_epoch: Arc<str>,
    replay_capacity: usize,
    replay_buffer: VecDeque<Arc<SharedHmrEvent>>,
    active_errors: HashMap<String, ReloadError>,
    last_error_key: Option<String>,
}

impl EventReplayState {
    pub(super) fn new(replay_capacity: usize, server_epoch: Arc<str>) -> Self {
        Self {
            next_seq: 0,
            server_epoch,
            replay_capacity,
            replay_buffer: VecDeque::with_capacity(replay_capacity.min(1024)),
            active_errors: HashMap::new(),
            last_error_key: None,
        }
    }

    fn record(&mut self, event: ReloadEvent) -> Arc<SharedHmrEvent> {
        self.next_seq = self.next_seq.saturating_add(1);
        match &event {
            ReloadEvent::Failed { path, error } => {
                self.active_errors.insert(path.clone(), error.clone());
                self.last_error_key = Some(path.clone());
            }
            ReloadEvent::Reloaded { path, .. } => {
                self.remove_active_error(path);
            }
            ReloadEvent::Skipped { path, reason } if reason == SKIP_REASON_DIGEST_UNCHANGED => {
                self.remove_active_error(path);
            }
            ReloadEvent::Connected { .. }
            | ReloadEvent::FullReload { .. }
            | ReloadEvent::Skipped { .. }
            | ReloadEvent::Custom { .. }
            | ReloadEvent::CssUpdated { .. } => {}
        }
        let shared = Arc::new(SharedHmrEvent::with_epoch(
            HmrEventEnvelope {
                seq: self.next_seq,
                timestamp_ms: now_epoch_ms(),
                event,
            },
            Arc::clone(&self.server_epoch),
        ));
        if self.replay_capacity > 0 {
            if self.replay_buffer.len() >= self.replay_capacity {
                self.replay_buffer.pop_front();
            }
            self.replay_buffer.push_back(Arc::clone(&shared));
        }
        shared
    }

    pub(super) fn remove_active_error(&mut self, path: &str) {
        self.active_errors.remove(path);
        if self.last_error_key.as_deref() == Some(path) {
            self.last_error_key = None;
        }
    }

    pub(super) fn last_active_error(&self) -> Option<ReloadError> {
        if let Some(ref key) = self.last_error_key
            && let Some(err) = self.active_errors.get(key)
        {
            return Some(err.clone());
        }
        self.active_errors.values().next().cloned()
    }

    #[cfg(feature = "ntex")]
    fn active_errors_snapshot(&self) -> Vec<(String, ReloadError)> {
        let mut entries: Vec<(String, ReloadError)> = self
            .active_errors
            .iter()
            .map(|(path, err)| (path.clone(), err.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    fn replay_since_shared(
        &self,
        last_event_epoch: Option<&str>,
        last_event_id: Option<u64>,
    ) -> (Vec<Arc<SharedHmrEvent>>, bool, u64) {
        let latest_seq = self.next_seq;
        let Some(cursor) = last_event_id else {
            return (Vec::new(), false, latest_seq);
        };
        if let Some(epoch) = last_event_epoch
            && epoch != self.server_epoch.as_ref()
        {
            return (Vec::new(), true, latest_seq);
        }
        if cursor > latest_seq {
            return (Vec::new(), true, latest_seq);
        }
        if cursor == latest_seq {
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

#[cfg(feature = "ntex")]
pub(crate) struct SharedReplaySubscription {
    pub(crate) missed: Vec<Arc<SharedHmrEvent>>,
    pub(crate) needs_full_reload: bool,
    pub(crate) latest_seq: u64,
    pub(crate) active_errors: Vec<(String, ReloadError)>,
    pub(crate) rx: broadcast::Receiver<Arc<SharedHmrEvent>>,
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
            state.replay_since_shared(None, last_event_id);
        let missed = missed_shared
            .into_iter()
            .map(|ev| ev.envelope().clone())
            .collect();
        (missed, needs_full_reload, latest_seq, rx)
    }

    /// Atomically snapshots missed shared events since `(last_event_epoch, last_event_id)` (or
    /// active errors when `last_event_id` is `None`) and subscribes to live
    /// [`Arc<SharedHmrEvent>`] broadcasts so HTTP subscribers share lazily cached encoded frames.
    #[cfg(feature = "ntex")]
    pub(crate) fn subscribe_shared_with_replay(
        &self,
        last_event_epoch: Option<&str>,
        last_event_id: Option<u64>,
    ) -> SharedReplaySubscription {
        let state = self
            .inner
            .event_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rx = self.inner.shared_events_tx.subscribe();
        let (missed, needs_full_reload, latest_seq) =
            state.replay_since_shared(last_event_epoch, last_event_id);
        let active_errors = if last_event_id.is_none() {
            state.active_errors_snapshot()
        } else {
            Vec::new()
        };
        SharedReplaySubscription {
            missed,
            needs_full_reload,
            latest_seq,
            active_errors,
            rx,
        }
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
            ReloadEvent::Connected { .. }
            | ReloadEvent::FullReload { .. }
            | ReloadEvent::Custom { .. }
            | ReloadEvent::CssUpdated { .. } => {}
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

    /// Validates `event` name and `payload` size, records a [`ReloadEvent::Custom`] in the
    /// bounded replay buffer, and broadcasts the sequenced [`HmrEventEnvelope`] through
    /// [`SharedHmrEvent`] to all live subscribers (including HTTP SSE and `application/x-postcard`
    /// streams).
    pub fn publish_custom_event(
        &self,
        event: impl Into<String>,
        payload: impl Into<String>,
    ) -> Result<HmrEventEnvelope, HmrError> {
        let event = event.into();
        let payload = payload.into();
        validate_custom_event(&event, &payload)?;
        Ok(self.publish_event(ReloadEvent::Custom { event, payload }))
    }

    /// Records a [`ReloadEvent::CssUpdated`] in the bounded replay buffer and broadcasts the
    /// sequenced [`HmrEventEnvelope`] through [`SharedHmrEvent`] to all live subscribers
    /// (including HTTP SSE and `application/x-postcard` streams).
    pub fn notify_css_update(
        &self,
        path: impl Into<String>,
        href: impl Into<String>,
    ) -> HmrEventEnvelope {
        let timestamp_ms = now_epoch_ms();
        self.publish_event(ReloadEvent::CssUpdated {
            path: path.into(),
            href: href.into(),
            timestamp_ms,
        })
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
