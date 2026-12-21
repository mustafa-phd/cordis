use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::sync::broadcast;

use crate::protocol::{HmrEventEnvelope, ReloadError, ReloadEvent};

use super::types::WasmHmr;

pub(super) struct EventReplayState {
    pub(super) next_seq: u64,
    replay_capacity: usize,
    replay_buffer: VecDeque<HmrEventEnvelope>,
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

    fn record(&mut self, event: ReloadEvent) -> HmrEventEnvelope {
        self.next_seq = self.next_seq.saturating_add(1);
        if let ReloadEvent::Failed { ref error, .. } = event {
            self.last_error = Some(error.clone());
        }
        let envelope = HmrEventEnvelope {
            seq: self.next_seq,
            timestamp_ms: now_epoch_ms(),
            event,
        };
        if self.replay_capacity > 0 {
            if self.replay_buffer.len() >= self.replay_capacity {
                self.replay_buffer.pop_front();
            }
            self.replay_buffer.push_back(envelope.clone());
        }
        envelope
    }

    fn replay_since(&self, last_event_id: Option<u64>) -> (Vec<HmrEventEnvelope>, bool, u64) {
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
        if cursor.saturating_add(1) < oldest.seq {
            return (Vec::new(), true, latest_seq);
        }
        let start_idx = cursor.saturating_add(1).saturating_sub(oldest.seq) as usize;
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
        let (missed, needs_full_reload, latest_seq) = state.replay_since(last_event_id);
        (missed, needs_full_reload, latest_seq, rx)
    }

    pub(super) fn emit_event(&self, event: ReloadEvent) -> ReloadEvent {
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
        let envelope = {
            let mut state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let env = state.record(event.clone());
            let _ = self.inner.events_tx.send(env.clone());
            env
        };
        envelope.event
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
