use std::cell::RefCell;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

static NEXT_SPAN_ID: AtomicU64 = AtomicU64::new(1);

fn next_nonzero_span_id(parent: [u8; 8]) -> [u8; 8] {
    loop {
        let raw = NEXT_SPAN_ID.fetch_add(1, Ordering::Relaxed);
        if raw == 0 {
            continue;
        }
        let bytes = raw.to_be_bytes();
        if bytes != parent {
            return bytes;
        }
    }
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const fn decode_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn decode_lower_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((decode_lower_hex_nibble(hi)? << 4) | decode_lower_hex_nibble(lo)?)
}

pub(crate) fn write_hex_lower(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
}

/// Compact W3C Trace Context identifier triple (`trace_id`, `span_id`, `trace_flags`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TraceContext {
    /// 16-byte W3C trace identifier (must not be all-zero in valid `traceparent` headers).
    pub trace_id: [u8; 16],
    /// 8-byte W3C parent/span identifier (must not be all-zero in valid `traceparent` headers).
    pub span_id: [u8; 8],
    /// 8-bit W3C trace flags bitfield (bit 0 = sampled).
    pub trace_flags: u8,
}

impl TraceContext {
    /// Constructs a [`TraceContext`] from raw bytes and flags.
    pub const fn new(trace_id: [u8; 16], span_id: [u8; 8], trace_flags: u8) -> Self {
        Self {
            trace_id,
            span_id,
            trace_flags,
        }
    }

    /// Returns `true` if the W3C sampled flag (bit `0x01`) is set.
    pub const fn is_sampled(&self) -> bool {
        (self.trace_flags & 0x01) != 0
    }

    /// Formats `trace_id` as 32 lowercase hexadecimal characters.
    pub fn trace_id_hex(&self) -> String {
        let mut out = String::with_capacity(32);
        write_hex_lower(&mut out, &self.trace_id);
        out
    }

    /// Formats `span_id` as 16 lowercase hexadecimal characters.
    pub fn span_id_hex(&self) -> String {
        let mut out = String::with_capacity(16);
        write_hex_lower(&mut out, &self.span_id);
        out
    }

    /// Formats `trace_flags` as 2 lowercase hexadecimal characters.
    pub fn trace_flags_hex(&self) -> String {
        let mut out = String::with_capacity(2);
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }

    /// Parses a fixed-length 55-byte W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    ///
    /// Rejects wrong lengths, invalid separators, non-lowercase hex digits, version `ff`,
    /// all-zero `trace_id`, and all-zero `span_id`.
    pub fn parse_traceparent(header: &str) -> Option<Self> {
        let bytes = header.as_bytes();
        if bytes.len() != 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
            return None;
        }
        let version = decode_lower_hex_byte(bytes[0], bytes[1])?;
        if version == 0xff {
            return None;
        }

        let mut trace_id = [0u8; 16];
        for (i, slot) in trace_id.iter_mut().enumerate() {
            let offset = 3 + i * 2;
            *slot = decode_lower_hex_byte(bytes[offset], bytes[offset + 1])?;
        }
        if trace_id == [0u8; 16] {
            return None;
        }

        let mut span_id = [0u8; 8];
        for (i, slot) in span_id.iter_mut().enumerate() {
            let offset = 36 + i * 2;
            *slot = decode_lower_hex_byte(bytes[offset], bytes[offset + 1])?;
        }
        if span_id == [0u8; 8] {
            return None;
        }

        let trace_flags = decode_lower_hex_byte(bytes[53], bytes[54])?;
        Some(Self {
            trace_id,
            span_id,
            trace_flags,
        })
    }

    /// Derives a child [`TraceContext`] with the same `trace_id` and `trace_flags`
    /// and a fresh, non-zero 8-byte `span_id` distinct from `self.span_id` in O(1) time.
    pub fn child_span(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            span_id: next_nonzero_span_id(self.span_id),
            trace_flags: self.trace_flags,
        }
    }

    /// Formats this context as a 55-byte W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
    pub fn to_traceparent(&self) -> String {
        let mut out = String::with_capacity(55);
        out.push_str("00-");
        write_hex_lower(&mut out, &self.trace_id);
        out.push('-');
        write_hex_lower(&mut out, &self.span_id);
        out.push('-');
        write_hex_lower(&mut out, &[self.trace_flags]);
        out
    }
}

thread_local! {
    static SYNC_TRACE_CONTEXT: RefCell<Option<TraceContext>> = const { RefCell::new(None) };
}

#[cfg(not(target_arch = "wasm32"))]
tokio::task_local! {
    static ASYNC_TRACE_CONTEXT: TraceContext;
}

pub(crate) struct SyncTraceContextGuard {
    prev: Option<TraceContext>,
    _not_send_sync: PhantomData<*const ()>,
}

impl Drop for SyncTraceContextGuard {
    fn drop(&mut self) {
        let prev = self.prev.take();
        SYNC_TRACE_CONTEXT.with(|cell| {
            if let Ok(mut guard) = cell.try_borrow_mut() {
                *guard = prev;
            }
        });
    }
}

pub(crate) fn enter_sync_trace_context(ctx: TraceContext) -> SyncTraceContextGuard {
    let prev = SYNC_TRACE_CONTEXT.with(|cell| {
        cell.try_borrow_mut()
            .ok()
            .and_then(|mut guard| guard.replace(ctx))
    });
    SyncTraceContextGuard {
        prev,
        _not_send_sync: PhantomData,
    }
}

/// Runs a synchronous closure with `ctx` installed in the current thread's trace context,
/// restoring any previous synchronous context when the closure returns or unwinds.
pub fn with_sync_trace_context<R>(ctx: TraceContext, f: impl FnOnce() -> R) -> R {
    let _guard = enter_sync_trace_context(ctx);
    f()
}

/// Runs an asynchronous future with `ctx` bound to the current Tokio task in O(1) time.
#[cfg(not(target_arch = "wasm32"))]
pub async fn scope_trace_context<F>(ctx: TraceContext, fut: F) -> F::Output
where
    F: std::future::Future,
{
    ASYNC_TRACE_CONTEXT.scope(ctx, fut).await
}

/// Spawns a Tokio task with `ctx` automatically bound via [`scope_trace_context`].
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_with_trace_context<F>(ctx: TraceContext, fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(scope_trace_context(ctx, fut))
}

/// Returns the active [`TraceContext`] from the innermost synchronous thread-local scope
/// or (on native targets) active Tokio task-local scope in O(1) time.
pub fn current_trace_context() -> Option<TraceContext> {
    let sync = SYNC_TRACE_CONTEXT.with(|cell| cell.try_borrow().ok().and_then(|g| *g));
    if sync.is_some() {
        return sync;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        ASYNC_TRACE_CONTEXT.try_with(|ctx| *ctx).ok()
    }
    #[cfg(target_arch = "wasm32")]
    {
        None
    }
}
