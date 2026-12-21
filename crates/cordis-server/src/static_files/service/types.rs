use cordis_core::lock::lock;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_fs::{Fs, FsError, Stats};
use futures_util::future::{BoxFuture, Shared};
use url::Url;

use crate::{HttpRoute, ServerError};

use super::super::config::{Disposition, StaticConfig};
use super::super::glob::GlobMatcher;
use super::super::http::PrecompressedEncoding;

/// Maximum number of concurrent filesystem metadata probes per request.
pub const MAX_PROBE_CONCURRENCY: usize = 8;

/// Errors returned while registering the static file middleware.
#[derive(Debug)]
pub enum StaticError {
    /// Required `std:server` or `std:fs` service was not registered on the context.
    MissingService(String),
    /// Invalid root path configuration.
    InvalidRoot(FsError),
    /// Underlying server route registration failed.
    Server(ServerError),
}

impl fmt::Display for StaticError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingService(msg) => f.write_str(msg),
            Self::InvalidRoot(err) => write!(f, "invalid static root: {err}"),
            Self::Server(err) => write!(f, "server error: {err}"),
        }
    }
}

impl std::error::Error for StaticError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::MissingService(_) => None,
            Self::InvalidRoot(err) => Some(err),
            Self::Server(err) => Some(err),
        }
    }
}

impl From<FsError> for StaticError {
    fn from(err: FsError) -> Self {
        Self::InvalidRoot(err)
    }
}

impl From<ServerError> for StaticError {
    fn from(err: ServerError) -> Self {
        Self::Server(err)
    }
}

/// Handle returned by [`register`] for disposing the static middleware routes.
pub struct StaticHandle {
    pub(super) get_route: Arc<HttpRoute>,
    pub(super) head_route: Arc<HttpRoute>,
}

impl StaticHandle {
    /// Disposes both the `GET` and `HEAD` static file routes.
    pub fn dispose(&self) {
        self.get_route.dispose();
        self.head_route.dispose();
    }
}

pub(super) type SharedRootFuture = Shared<BoxFuture<'static, Result<Arc<Url>, FsError>>>;

pub(super) enum CanonicalRootEntry {
    Ready(Arc<Url>),
    Pending(SharedRootFuture),
}

pub(super) enum CanonicalRootLookup {
    Ready(Arc<Url>),
    Pending(SharedRootFuture),
}

pub(super) struct CanonicalRootCache {
    pub(super) next_gen: u64,
    pub(super) entry: Option<(u64, CanonicalRootEntry)>,
}

const MAX_SIDECAR_CACHE_ENTRIES: usize = 4096;
const SIDECAR_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) enum SidecarSlot {
    Unknown,
    Missing,
    Present { canonical: Url, stats: Stats },
}

#[derive(Clone)]
pub(super) struct SidecarCacheEntry {
    pub(super) base_mtime_ms: i64,
    pub(super) base_size: u64,
    pub(super) cached_at: Instant,
    pub(super) br: SidecarSlot,
    pub(super) gz: SidecarSlot,
}

impl SidecarCacheEntry {
    fn is_valid(&self, base_stats: &Stats, now: Instant) -> bool {
        self.base_mtime_ms == base_stats.mtime_ms
            && self.base_size == base_stats.size
            && now.saturating_duration_since(self.cached_at) < SIDECAR_CACHE_TTL
    }

    pub(super) fn slot(&self, enc: PrecompressedEncoding) -> &SidecarSlot {
        match enc {
            PrecompressedEncoding::Brotli => &self.br,
            PrecompressedEncoding::Gzip => &self.gz,
        }
    }

    fn set_slot(&mut self, enc: PrecompressedEncoding, slot: SidecarSlot) {
        match enc {
            PrecompressedEncoding::Brotli => self.br = slot,
            PrecompressedEncoding::Gzip => self.gz = slot,
        }
    }
}

#[derive(Default)]
pub(super) struct SidecarCache {
    entries: HashMap<String, SidecarCacheEntry>,
    order: VecDeque<String>,
}

impl SidecarCache {
    pub(super) fn get_valid(
        &self,
        key: &str,
        base_stats: &Stats,
        now: Instant,
    ) -> Option<SidecarCacheEntry> {
        let entry = self.entries.get(key)?;
        entry.is_valid(base_stats, now).then(|| entry.clone())
    }

    pub(super) fn upsert(
        &mut self,
        key: String,
        base_stats: &Stats,
        now: Instant,
        updates: &[(PrecompressedEncoding, SidecarSlot)],
    ) {
        if let Some(existing) = self.entries.get_mut(&key) {
            if !existing.is_valid(base_stats, now) {
                existing.base_mtime_ms = base_stats.mtime_ms;
                existing.base_size = base_stats.size;
                existing.br = SidecarSlot::Unknown;
                existing.gz = SidecarSlot::Unknown;
            }
            existing.cached_at = now;
            for (enc, slot) in updates {
                existing.set_slot(*enc, slot.clone());
            }
            return;
        }

        while self.entries.len() >= MAX_SIDECAR_CACHE_ENTRIES {
            let Some(oldest) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            self.entries.remove(&oldest);
        }

        let mut entry = SidecarCacheEntry {
            base_mtime_ms: base_stats.mtime_ms,
            base_size: base_stats.size,
            cached_at: now,
            br: SidecarSlot::Unknown,
            gz: SidecarSlot::Unknown,
        };
        for (enc, slot) in updates {
            entry.set_slot(*enc, slot.clone());
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, entry);
    }

    pub(super) fn invalidate(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

pub(super) struct StaticState {
    pub(super) ctx: Context,
    pub(super) fs: Fs,
    pub(super) root: Url,
    pub(super) config: StaticConfig,
    pub(super) exclude: GlobMatcher,
    pub(super) cache_control_header: Option<String>,
    pub(super) encoded_extensions: Vec<String>,
    pub(super) spa_fallback_location: Option<Url>,
    pub(super) spa_fallback_eligible: bool,
    pub(super) route_prefix: String,
    pub(super) canonical_root_cache: RwLock<CanonicalRootCache>,
    pub(super) sidecar_cache: RwLock<SidecarCache>,
}

#[derive(Clone)]
pub(super) enum ProbeOutcome {
    File { canonical: Url, stats: Stats },
    Excluded,
    Denied,
    Error(FsError),
}

pub(super) enum ResolveOutcome {
    Target { canonical: Url, stats: Stats },
    Excluded,
    Denied,
}

#[derive(Default, Clone, Copy)]
pub(super) struct ReadOptions {
    pub(super) disposition: Option<Disposition>,
    pub(super) head: bool,
    pub(super) cache: bool,
    pub(super) range: bool,
}

pub(super) struct TryFileResult {
    pub(super) response: Option<()>,
    pub(super) error: Option<FsError>,
    pub(super) excluded: bool,
    pub(super) denied: bool,
    pub(super) spa_fallback_outcome: Option<ProbeOutcome>,
}

/// Executes `tasks` with at most `limit` in-flight futures while preserving input index order.
/// When `should_stop` returns `true`, no further queued tasks are started and all already
/// in-flight tasks settle.
pub(super) async fn run_bounded<T, F, Stop>(
    tasks: Vec<F>,
    limit: usize,
    should_stop: Stop,
) -> Vec<Option<T>>
where
    T: Send + 'static,
    F: FnOnce() -> BoxFuture<'static, T> + Send + 'static,
    Stop: Fn(&[Option<T>]) -> bool + Send + Sync + 'static,
{
    let len = tasks.len();
    if len == 0 {
        return Vec::new();
    }
    if len == 1 {
        let mut iter = tasks.into_iter();
        let fut = (iter.next().unwrap())();
        return vec![Some(fut.await)];
    }

    let slots: Arc<Mutex<Vec<Option<F>>>> =
        Arc::new(Mutex::new(tasks.into_iter().map(Some).collect()));
    let results: Arc<Mutex<Vec<Option<T>>>> =
        Arc::new(Mutex::new((0..len).map(|_| None).collect()));
    let next_index = Arc::new(AtomicUsize::new(0));
    let stopped = Arc::new(AtomicBool::new(false));
    let should_stop = Arc::new(should_stop);

    let worker_count = limit.max(1).min(len);
    let mut workers = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let slots = Arc::clone(&slots);
        let results = Arc::clone(&results);
        let next_index = Arc::clone(&next_index);
        let stopped = Arc::clone(&stopped);
        let should_stop = Arc::clone(&should_stop);

        workers.push(async move {
            while !stopped.load(Ordering::Acquire) {
                let idx = next_index.fetch_add(1, Ordering::AcqRel);
                if idx >= len {
                    return;
                }
                let task = {
                    let mut guard = lock(&slots);
                    guard[idx].take()
                };
                let Some(task) = task else {
                    return;
                };
                let value = task().await;
                let mut res_guard = lock(&results);
                res_guard[idx] = Some(value);
                if !stopped.load(Ordering::Acquire) && should_stop(&res_guard) {
                    stopped.store(true, Ordering::Release);
                    return;
                }
            }
        });
    }

    futures_util::future::join_all(workers).await;
    let mut guard = lock(&results);
    std::mem::take(&mut *guard)
}
