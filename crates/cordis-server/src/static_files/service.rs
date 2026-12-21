//! Native `std:server` + `std:fs` static file middleware implementation.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use cordis_core::Context;
use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, StatOptions, Stats};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use futures_util::stream::{self, StreamExt};
use url::Url;

use crate::{
    BoxByteStream, Headers, HttpMiddleware, HttpResponseData, HttpRoute, Request, Response,
    RouteOptions, Server, ServerError, ServerLogger,
};

use super::config::{Disposition, DotfilesPolicy, StaticConfig};
use super::glob::GlobMatcher;
use super::http::{
    build_cache_control, build_redirect_location, collapse_slashes, compute_etag_with_encoding,
    decode_uri_component, encode_path, encode_uri_component, format_http_date, fs_error_status,
    has_dotfile_segment, is_fresh, is_spa_route, parse_accept_encoding, parse_range, ParsedRange,
    PrecompressedEncoding,
};
use super::mime::{content_type, create_replay_stream, probe_stream_mime, MAX_PROBE_BYTES};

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
    get_route: Arc<HttpRoute>,
    head_route: Arc<HttpRoute>,
}

impl StaticHandle {
    /// Disposes both the `GET` and `HEAD` static file routes.
    pub fn dispose(&self) {
        self.get_route.dispose();
        self.head_route.dispose();
    }
}

type SharedRootFuture = Shared<BoxFuture<'static, Result<Arc<Url>, FsError>>>;

enum CanonicalRootEntry {
    Ready(Arc<Url>),
    Pending(SharedRootFuture),
}

enum CanonicalRootLookup {
    Ready(Arc<Url>),
    Pending(SharedRootFuture),
}

struct CanonicalRootCache {
    next_gen: u64,
    entry: Option<(u64, CanonicalRootEntry)>,
}

const MAX_SIDECAR_CACHE_ENTRIES: usize = 4096;
const SIDECAR_CACHE_TTL: Duration = Duration::from_secs(5);

#[derive(Clone)]
enum SidecarSlot {
    Unknown,
    Missing,
    Present { canonical: Url, stats: Stats },
}

#[derive(Clone)]
struct SidecarCacheEntry {
    base_mtime_ms: i64,
    base_size: u64,
    cached_at: Instant,
    br: SidecarSlot,
    gz: SidecarSlot,
}

impl SidecarCacheEntry {
    fn is_valid(&self, base_stats: &Stats, now: Instant) -> bool {
        self.base_mtime_ms == base_stats.mtime_ms
            && self.base_size == base_stats.size
            && now.saturating_duration_since(self.cached_at) < SIDECAR_CACHE_TTL
    }

    fn slot(&self, enc: PrecompressedEncoding) -> &SidecarSlot {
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
struct SidecarCache {
    entries: HashMap<String, SidecarCacheEntry>,
    order: VecDeque<String>,
}

impl SidecarCache {
    fn get_valid(&self, key: &str, base_stats: &Stats, now: Instant) -> Option<SidecarCacheEntry> {
        let entry = self.entries.get(key)?;
        entry.is_valid(base_stats, now).then(|| entry.clone())
    }

    fn upsert(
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

    fn invalidate(&mut self, key: &str) {
        self.entries.remove(key);
    }
}

struct StaticState {
    ctx: Context,
    fs: Fs,
    root: Url,
    config: StaticConfig,
    exclude: GlobMatcher,
    cache_control_header: Option<String>,
    encoded_extensions: Vec<String>,
    spa_fallback_location: Option<Url>,
    spa_fallback_eligible: bool,
    route_prefix: String,
    canonical_root_cache: RwLock<CanonicalRootCache>,
    sidecar_cache: RwLock<SidecarCache>,
}

#[derive(Clone)]
enum ProbeOutcome {
    File { canonical: Url, stats: Stats },
    Excluded,
    Denied,
    Error(FsError),
}

enum ResolveOutcome {
    Target(Url),
    Excluded,
    Denied,
}

#[derive(Default, Clone, Copy)]
struct ReadOptions {
    disposition: Option<Disposition>,
    head: bool,
    cache: bool,
    range: bool,
}

struct TryFileResult {
    response: Option<()>,
    error: Option<FsError>,
    excluded: bool,
    denied: bool,
    spa_fallback_outcome: Option<ProbeOutcome>,
}

/// Executes `tasks` with at most `limit` in-flight futures while preserving input index order.
/// When `should_stop` returns `true`, no further queued tasks are started and all already
/// in-flight tasks settle.
async fn run_bounded<T, F, Stop>(tasks: Vec<F>, limit: usize, should_stop: Stop) -> Vec<Option<T>>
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
                    let mut guard = slots.lock().unwrap();
                    guard[idx].take()
                };
                let Some(task) = task else {
                    return;
                };
                let value = task().await;
                let mut res_guard = results.lock().unwrap();
                res_guard[idx] = Some(value);
                if !stopped.load(Ordering::Acquire) && should_stop(&res_guard) {
                    stopped.store(true, Ordering::Release);
                    return;
                }
            }
        });
    }

    futures_util::future::join_all(workers).await;
    let mut guard = results.lock().unwrap();
    std::mem::take(&mut *guard)
}

impl StaticState {
    fn locate(&self, path: &str, base: Option<&Url>) -> Option<Url> {
        let base = base.unwrap_or(&self.root);
        let encoded = encode_path(path);
        let mut url = base.join(&encoded).ok()?;
        let collapsed = collapse_slashes(url.path());
        url.set_path(&collapsed);
        if url.as_str().starts_with(self.root.as_str()) {
            Some(url)
        } else {
            None
        }
    }

    fn relative_path(&self, url: &Url, base: Option<&Url>) -> String {
        let base = base.unwrap_or(&self.root);
        if base.as_str().strip_suffix('/') == Some(url.as_str()) {
            return String::new();
        }
        let base_path = base.path();
        let url_path = url.path();
        let slice = url_path.get(base_path.len()..).unwrap_or("");
        let decoded = decode_uri_component(slice);
        collapse_slashes(decoded.trim_start_matches('/'))
    }

    fn is_within_root(candidate: &Url, base: &Url) -> bool {
        candidate.as_str().starts_with(base.as_str())
            || base.as_str().strip_suffix('/') == Some(candidate.as_str())
    }

    fn invalidate_canonical_root(&self, expected_gen: Option<u64>) {
        let mut cache = self.canonical_root_cache.write().unwrap();
        match expected_gen {
            None => cache.entry = None,
            Some(gen_id) => {
                if cache.entry.as_ref().is_some_and(|(g, _)| *g == gen_id) {
                    cache.entry = None;
                }
            }
        }
    }

    fn get_canonical_root(self: &Arc<Self>) -> (u64, CanonicalRootLookup) {
        {
            let cache = self.canonical_root_cache.read().unwrap();
            if let Some((gen_id, ref entry)) = cache.entry {
                return match entry {
                    CanonicalRootEntry::Ready(url) => {
                        (gen_id, CanonicalRootLookup::Ready(Arc::clone(url)))
                    }
                    CanonicalRootEntry::Pending(fut) => {
                        (gen_id, CanonicalRootLookup::Pending(fut.clone()))
                    }
                };
            }
        }
        let mut cache = self.canonical_root_cache.write().unwrap();
        if let Some((gen_id, ref entry)) = cache.entry {
            return match entry {
                CanonicalRootEntry::Ready(url) => {
                    (gen_id, CanonicalRootLookup::Ready(Arc::clone(url)))
                }
                CanonicalRootEntry::Pending(fut) => {
                    (gen_id, CanonicalRootLookup::Pending(fut.clone()))
                }
            };
        }
        cache.next_gen += 1;
        let gen_id = cache.next_gen;
        let state = Arc::clone(self);
        let fut: SharedRootFuture = Box::pin(async move {
            let resolved = state.fs.realpath(state.root.clone()).await;
            match resolved {
                Ok(mut canonical) => {
                    let mut p = collapse_slashes(canonical.path());
                    if !p.ends_with('/') {
                        p.push('/');
                    }
                    canonical.set_path(&p);
                    let arc_url = Arc::new(canonical);
                    let mut guard = state.canonical_root_cache.write().unwrap();
                    if guard.entry.as_ref().is_some_and(|(g, _)| *g == gen_id) {
                        guard.entry =
                            Some((gen_id, CanonicalRootEntry::Ready(Arc::clone(&arc_url))));
                    }
                    Ok(arc_url)
                }
                Err(err) => {
                    state.invalidate_canonical_root(Some(gen_id));
                    Err(err)
                }
            }
        })
        .boxed()
        .shared();
        cache.entry = Some((gen_id, CanonicalRootEntry::Pending(fut.clone())));
        (gen_id, CanonicalRootLookup::Pending(fut))
    }

    fn handle_fs_error(&self, error: FsError, expected_gen: Option<u64>) -> FsError {
        if fs_error_status(Some(&error)).0 == 500 {
            self.invalidate_canonical_root(expected_gen);
            if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
                logger.error(&error.to_string());
            }
        }
        error
    }

    fn check_dotfiles(&self, rel: &str) -> Option<ProbeOutcome> {
        if rel.is_empty() || !has_dotfile_segment(rel) {
            return None;
        }
        match self.config.dotfiles {
            DotfilesPolicy::Allow => None,
            DotfilesPolicy::Ignore => Some(ProbeOutcome::Excluded),
            DotfilesPolicy::Deny => Some(ProbeOutcome::Denied),
        }
    }

    fn is_blocked_path(&self, rel: &str) -> bool {
        self.check_dotfiles(rel).is_some() || self.exclude.is_match(rel)
    }

    async fn resolve_target(
        self: &Arc<Self>,
        url: &Url,
        check_exclude: bool,
    ) -> Result<ResolveOutcome, FsError> {
        let (gen_id, root_lookup) = self.get_canonical_root();
        let (root_res, target_res) = match root_lookup {
            CanonicalRootLookup::Ready(r) => (Ok(r), self.fs.realpath(url.clone()).await),
            CanonicalRootLookup::Pending(root_fut) => {
                let target_fut = self.fs.realpath(url.clone());
                futures_util::future::join(root_fut, target_fut).await
            }
        };

        let mut canonical_root = match root_res {
            Ok(r) => r,
            Err(err) => {
                let fs_err = self.handle_fs_error(err, Some(gen_id));
                if url.as_str() == self.root.as_str() {
                    self.invalidate_canonical_root(Some(gen_id));
                }
                return Err(fs_err);
            }
        };

        let mut canonical = match target_res {
            Ok(c) => c,
            Err(err) => {
                let fs_err = self.handle_fs_error(err, Some(gen_id));
                if url.as_str() == self.root.as_str() {
                    self.invalidate_canonical_root(Some(gen_id));
                }
                return Err(fs_err);
            }
        };

        let collapsed = collapse_slashes(canonical.path());
        canonical.set_path(&collapsed);

        if !Self::is_within_root(&canonical, &canonical_root) {
            // Re-verify canonical root once in case root itself is a symlink whose target changed.
            self.invalidate_canonical_root(Some(gen_id));
            let (next_gen, next_root_lookup) = self.get_canonical_root();
            let next_res = match next_root_lookup {
                CanonicalRootLookup::Ready(r) => Ok(r),
                CanonicalRootLookup::Pending(fut) => fut.await,
            };
            canonical_root = match next_res {
                Ok(r) => r,
                Err(err) => return Err(self.handle_fs_error(err, Some(next_gen))),
            };
            if !Self::is_within_root(&canonical, &canonical_root) {
                return Err(FsError::new(
                    FsErrorCode::PermissionDenied,
                    Some(url.clone()),
                    format!(
                        "canonical path {} escapes root {}",
                        canonical.as_str(),
                        canonical_root.as_str()
                    ),
                ));
            }
        }

        if check_exclude {
            let canonical_rel = self.relative_path(&canonical, Some(&canonical_root));
            match self.check_dotfiles(&canonical_rel) {
                Some(ProbeOutcome::Denied) => return Ok(ResolveOutcome::Denied),
                Some(ProbeOutcome::Excluded) => return Ok(ResolveOutcome::Excluded),
                _ => {}
            }
            if self.exclude.is_match(&canonical_rel) {
                return Ok(ResolveOutcome::Excluded);
            }
        }

        Ok(ResolveOutcome::Target(canonical))
    }

    async fn probe_candidate(self: &Arc<Self>, url: Url, check_exclude: bool) -> ProbeOutcome {
        if check_exclude {
            let rel = self.relative_path(&url, None);
            if let Some(outcome) = self.check_dotfiles(&rel) {
                return outcome;
            }
            if self.exclude.is_match(&rel) {
                return ProbeOutcome::Excluded;
            }
        }
        let target = match self.resolve_target(&url, check_exclude).await {
            Ok(ResolveOutcome::Target(t)) => t,
            Ok(ResolveOutcome::Excluded) => return ProbeOutcome::Excluded,
            Ok(ResolveOutcome::Denied) => return ProbeOutcome::Denied,
            Err(err) => return ProbeOutcome::Error(err),
        };
        let stats = match self.fs.stat(target.clone(), StatOptions::default()).await {
            Ok(s) => s,
            Err(err) => return ProbeOutcome::Error(self.handle_fs_error(err, None)),
        };
        if stats.entry_type == EntryType::Directory {
            return ProbeOutcome::Error(FsError::new(
                FsErrorCode::IsADirectory,
                Some(target.clone()),
                format!("is a directory: {}", target.as_str()),
            ));
        }
        if stats.entry_type != EntryType::File {
            return ProbeOutcome::Error(FsError::new(
                FsErrorCode::InvalidPath,
                Some(target.clone()),
                format!("not a regular file: {}", target.as_str()),
            ));
        }
        ProbeOutcome::File {
            canonical: target,
            stats,
        }
    }

    async fn probe_sidecar(
        self: &Arc<Self>,
        url: &Url,
        encoding: PrecompressedEncoding,
    ) -> SidecarSlot {
        let Ok(sibling_url) = Url::parse(&format!("{}{}", url.as_str(), encoding.extension()))
        else {
            return SidecarSlot::Missing;
        };
        let rel = self.relative_path(&sibling_url, None);
        if self.check_dotfiles(&rel).is_some() || self.exclude.is_match(&rel) {
            return SidecarSlot::Missing;
        }
        // `stat`-first short-circuit: only run full canonicalization & root containment
        // when the sidecar actually exists as a regular file.
        let stats = match self
            .fs
            .stat(sibling_url.clone(), StatOptions::default())
            .await
        {
            Ok(s) if s.entry_type == EntryType::File => s,
            _ => return SidecarSlot::Missing,
        };
        match self.resolve_target(&sibling_url, true).await {
            Ok(ResolveOutcome::Target(canonical)) => SidecarSlot::Present { canonical, stats },
            _ => SidecarSlot::Missing,
        }
    }

    async fn probe_precompressed(
        self: &Arc<Self>,
        url: &Url,
        base_stats: &Stats,
        req: &Request,
    ) -> Option<(Url, Stats, PrecompressedEncoding)> {
        let candidates = req.with_headers(|h| {
            h.get_cow("accept-encoding")
                .map(|header| parse_accept_encoding(&header))
        })?;
        if candidates.is_empty() {
            return None;
        }

        let now = Instant::now();
        let cached_entry =
            self.sidecar_cache
                .read()
                .unwrap()
                .get_valid(url.as_str(), base_stats, now);

        let mut to_probe: [Option<PrecompressedEncoding>; 2] = [None, None];
        let mut probe_len = 0usize;
        if let Some(ref entry) = cached_entry {
            for &enc in &candidates {
                if matches!(entry.slot(enc), SidecarSlot::Unknown) && probe_len < 2 {
                    to_probe[probe_len] = Some(enc);
                    probe_len += 1;
                }
            }
            if probe_len == 0 {
                for &enc in &candidates {
                    if let SidecarSlot::Present { canonical, stats } = entry.slot(enc) {
                        return Some((canonical.clone(), stats.clone(), enc));
                    }
                }
                return None;
            }
        } else {
            for &enc in candidates.iter().take(2) {
                to_probe[probe_len] = Some(enc);
                probe_len += 1;
            }
        }

        let mut probed: Vec<(PrecompressedEncoding, SidecarSlot)> = Vec::with_capacity(probe_len);
        match (to_probe[0], to_probe[1]) {
            (Some(e0), Some(e1)) => {
                let (s0, s1) = futures_util::future::join(
                    self.probe_sidecar(url, e0),
                    self.probe_sidecar(url, e1),
                )
                .await;
                probed.push((e0, s0));
                probed.push((e1, s1));
            }
            (Some(e0), None) => {
                let s0 = self.probe_sidecar(url, e0).await;
                probed.push((e0, s0));
            }
            _ => {}
        }

        let store_now = Instant::now();
        self.sidecar_cache.write().unwrap().upsert(
            url.as_str().to_owned(),
            base_stats,
            store_now,
            &probed,
        );

        for &enc in &candidates {
            if let Some((_, SidecarSlot::Present { canonical, stats })) =
                probed.iter().find(|(e, _)| *e == enc)
            {
                return Some((canonical.clone(), stats.clone(), enc));
            }
            if let Some(ref entry) = cached_entry {
                if let SidecarSlot::Present { canonical, stats } = entry.slot(enc) {
                    return Some((canonical.clone(), stats.clone(), enc));
                }
            }
        }
        None
    }

    async fn serve_file(
        self: &Arc<Self>,
        url: &Url,
        stats: &Stats,
        req: &Request,
        res: &Response,
        options: ReadOptions,
        override_status: Option<(u16, &'static str)>,
    ) -> Result<(), FsError> {
        const MAX_VERSION_MISMATCH_RETRIES: usize = 1;

        match self
            .serve_file_once(url, stats, req, res, options, override_status)
            .await
        {
            Ok(()) => Ok(()),
            Err(err) if err.code == FsErrorCode::VersionMismatch => {
                let mut last_err = err;
                for _ in 0..MAX_VERSION_MISMATCH_RETRIES {
                    self.sidecar_cache.write().unwrap().invalidate(url.as_str());
                    let fresh_stats = match self.fs.stat(url.clone(), StatOptions::default()).await
                    {
                        Ok(s) => s,
                        Err(stat_err) => return Err(self.handle_fs_error(stat_err, None)),
                    };
                    if fresh_stats.entry_type != EntryType::File {
                        let code = if fresh_stats.entry_type == EntryType::Directory {
                            FsErrorCode::IsADirectory
                        } else {
                            FsErrorCode::InvalidPath
                        };
                        return Err(FsError::new(
                            code,
                            Some(url.clone()),
                            format!("not a regular file: {}", url.as_str()),
                        ));
                    }
                    match self
                        .serve_file_once(url, &fresh_stats, req, res, options, override_status)
                        .await
                    {
                        Ok(()) => return Ok(()),
                        Err(retry_err) if retry_err.code == FsErrorCode::VersionMismatch => {
                            last_err = retry_err;
                        }
                        Err(retry_err) => return Err(self.handle_fs_error(retry_err, None)),
                    }
                }
                Err(self.handle_fs_error(last_err, None))
            }
            Err(err) => Err(self.handle_fs_error(err, None)),
        }
    }

    async fn serve_file_once(
        self: &Arc<Self>,
        url: &Url,
        stats: &Stats,
        req: &Request,
        res: &Response,
        options: ReadOptions,
        override_status: Option<(u16, &'static str)>,
    ) -> Result<(), FsError> {
        let mut headers = Headers::new();

        let raw_name = url.path().rsplit('/').next().unwrap_or("");
        let filename = decode_uri_component(raw_name);
        let known_mime = content_type(&filename);

        let is_already_compressed = {
            let lower = filename.to_ascii_lowercase();
            lower.ends_with(".br") || lower.ends_with(".gz")
        };
        let negotiable = self.config.precompressed
            && !is_already_compressed
            && !req.with_headers(|h| h.has("range"));
        let precompressed = if negotiable {
            headers.set("vary", "Accept-Encoding");
            self.probe_precompressed(url, stats, req).await
        } else {
            None
        };
        let (serve_url, serve_stats, content_encoding): (&Url, &Stats, Option<&'static str>) =
            match &precompressed {
                Some((comp_url, comp_stats, enc)) => {
                    let token = enc.content_encoding();
                    headers.set("content-encoding", token);
                    (comp_url, comp_stats, Some(token))
                }
                None => (url, stats, None),
            };

        if options.cache {
            let etag = if self.config.etag {
                let e = compute_etag_with_encoding(serve_stats, content_encoding);
                headers.set("etag", e.clone());
                Some(e)
            } else {
                None
            };
            if self.config.last_modified {
                if let Some(lm) = format_http_date(serve_stats.mtime_ms) {
                    headers.set("last-modified", lm);
                }
            }
            if let Some(cc) = &self.cache_control_header {
                headers.set("cache-control", cc.clone());
            }
            let mtime_opt = if self.config.last_modified {
                Some(serve_stats.mtime_ms)
            } else {
                None
            };
            if req.with_headers(|h| is_fresh(h, etag.as_deref(), mtime_opt)) {
                apply_headers(res, &headers);
                res.set_status(304);
                res.set_status_text("Not Modified");
                res.set_body_stream(Box::pin(stream::empty()));
                return Ok(());
            }
        }

        let mut byte_range: Option<(u64, u64)> = None;
        if options.range && self.config.accept_ranges {
            headers.set("accept-ranges", "bytes");
            let parsed_range = req.with_headers(|h| {
                h.get_cow("range")
                    .map(|range_header| parse_range(&range_header, serve_stats.size))
            });
            if let Some(parsed) = parsed_range {
                match parsed {
                    ParsedRange::Unsatisfiable => {
                        headers.set("content-range", format!("bytes */{}", serve_stats.size));
                        apply_headers(res, &headers);
                        res.set_status(416);
                        res.set_status_text("Range Not Satisfiable");
                        res.set_body_stream(Box::pin(stream::empty()));
                        return Ok(());
                    }
                    ParsedRange::Range { start, end } => {
                        byte_range = Some((start, end));
                    }
                    ParsedRange::Ignore => {}
                }
            }
        }

        let content_length = match byte_range {
            Some((start, end)) => end - start + 1,
            None => serve_stats.size,
        };
        headers.set("content-length", content_length.to_string());
        if let Some((start, end)) = byte_range {
            headers.set(
                "content-range",
                format!("bytes {start}-{end}/{}", serve_stats.size),
            );
        }
        match options.disposition {
            Some(Disposition::Attachment) => {
                headers.set(
                    "content-disposition",
                    format!(
                        "attachment; filename*=UTF-8''{}",
                        encode_uri_component(&filename)
                    ),
                );
            }
            Some(Disposition::Inline) => {
                headers.set("content-disposition", "inline");
            }
            None => {}
        }

        let (status, status_text) = override_status.unwrap_or_else(|| {
            if byte_range.is_some() {
                (206, "Partial Content")
            } else {
                (200, "OK")
            }
        });

        let base_file = self.fs.file(serve_url.clone())?;
        let file_ref = match byte_range {
            Some((start, end)) => base_file.slice(Some(start as i64), Some((end + 1) as i64)),
            None => base_file,
        };
        let if_match = serve_stats.version.clone();

        let resolved_mime =
            known_mime.or_else(|| content_encoding.map(|_| "application/octet-stream"));

        if let Some(mime) = resolved_mime {
            headers.set("content-type", mime);
            if options.head {
                apply_headers(res, &headers);
                res.set_status(status);
                res.set_status_text(status_text);
                res.set_body_stream(Box::pin(stream::empty()));
                return Ok(());
            }
            let mut fs_stream = file_ref.stream(if_match)?;
            let first_chunk = match fs_stream.next().await {
                Some(Ok(chunk)) => Some(chunk),
                Some(Err(err)) => return Err(err),
                None => None,
            };
            apply_headers(res, &headers);
            res.set_status(status);
            res.set_status_text(status_text);
            let box_stream: BoxByteStream = match first_chunk {
                Some(chunk) => {
                    let head_stream = stream::once(async move { Ok(crate::Bytes::from(chunk)) });
                    let tail_stream = fs_stream.map(|item| {
                        item.map(crate::Bytes::from)
                            .map_err(|e| ServerError::internal(e.to_string()))
                    });
                    Box::pin(head_stream.chain(tail_stream))
                }
                None => Box::pin(stream::empty()),
            };
            res.set_body_stream(box_stream);
            return Ok(());
        }

        if options.head && content_length == 0 {
            headers.set("content-type", "application/octet-stream");
            apply_headers(res, &headers);
            res.set_status(status);
            res.set_status_text(status_text);
            res.set_body_stream(Box::pin(stream::empty()));
            return Ok(());
        }

        let mut fs_stream = file_ref.stream(if_match)?;
        let first_chunk = match fs_stream.next().await {
            Some(Ok(chunk)) => Some(chunk),
            Some(Err(err)) => return Err(err),
            None => None,
        };

        let mut probe = match first_chunk {
            Some(chunk) => Some(probe_stream_mime(&mut fs_stream, chunk, MAX_PROBE_BYTES).await),
            None => None,
        };

        if !options.head {
            if let Some(err) = probe.as_mut().and_then(|p| p.error.take()) {
                drop(fs_stream);
                return Err(err);
            }
        }

        let mime = probe
            .as_ref()
            .and_then(|p| p.mime)
            .unwrap_or("application/octet-stream");
        headers.set("content-type", mime);
        apply_headers(res, &headers);
        res.set_status(status);
        res.set_status_text(status_text);

        if options.head {
            // Dropping `fs_stream` cancels the underlying provider stream immediately.
            drop(fs_stream);
            res.set_body_stream(Box::pin(stream::empty()));
            return Ok(());
        }

        match probe {
            Some(probe_res) => {
                let replay = create_replay_stream(fs_stream, probe_res);
                res.set_body_stream(replay);
            }
            None => {
                let empty: BoxByteStream = Box::pin(stream::empty());
                res.set_body_stream(empty);
            }
        }
        Ok(())
    }

    fn build_extension_candidates(&self, url: &Url) -> Vec<Url> {
        let mut candidates = Vec::with_capacity(1 + self.encoded_extensions.len());
        candidates.push(url.clone());
        for ext in &self.encoded_extensions {
            if let Ok(candidate) = Url::parse(&format!("{}{}", url.as_str(), ext)) {
                candidates.push(candidate);
            }
        }
        candidates
    }

    async fn try_file(
        self: &Arc<Self>,
        url: Url,
        req: &Request,
        res: &Response,
        is_head: bool,
        include_spa_fallback: bool,
    ) -> TryFileResult {
        let mut candidates = self.build_extension_candidates(&url);
        let ext_count = candidates.len();
        let has_spa_probe = include_spa_fallback
            && self.spa_fallback_eligible
            && self
                .spa_fallback_location
                .as_ref()
                .is_some_and(|spa| !candidates.iter().any(|c| c.as_str() == spa.as_str()));
        if has_spa_probe {
            candidates.push(self.spa_fallback_location.clone().unwrap());
        }

        let tasks: Vec<_> = candidates
            .iter()
            .cloned()
            .map(|candidate| {
                let state = Arc::clone(self);
                move || {
                    Box::pin(async move { state.probe_candidate(candidate, true).await })
                        as BoxFuture<'static, ProbeOutcome>
                }
            })
            .collect();

        let outcomes = run_bounded(tasks, MAX_PROBE_CONCURRENCY, move |results| {
            let Some(base) = results.first().and_then(|o| o.as_ref()) else {
                return false;
            };
            if matches!(base, ProbeOutcome::File { .. } | ProbeOutcome::Denied) {
                return true;
            }
            if matches!(base, ProbeOutcome::Error(err) if err.code == FsErrorCode::IsADirectory) {
                return true;
            }
            for item in results.iter().take(ext_count).skip(1) {
                let Some(ext_outcome) = item.as_ref() else {
                    return false;
                };
                if matches!(ext_outcome, ProbeOutcome::File { .. }) {
                    return true;
                }
            }
            false
        })
        .await;

        let base_outcome = outcomes[0].clone().unwrap();
        let mut err_result: Option<FsError> = None;
        let mut excluded = false;

        match base_outcome {
            ProbeOutcome::Denied => {
                return TryFileResult {
                    response: None,
                    error: None,
                    excluded: true,
                    denied: true,
                    spa_fallback_outcome: None,
                };
            }
            ProbeOutcome::Excluded => excluded = true,
            ProbeOutcome::File { canonical, stats } => {
                match self
                    .serve_file(
                        &canonical,
                        &stats,
                        req,
                        res,
                        ReadOptions {
                            disposition: self.config.disposition,
                            head: is_head,
                            cache: true,
                            range: true,
                        },
                        None,
                    )
                    .await
                {
                    Ok(()) => {
                        return TryFileResult {
                            response: Some(()),
                            error: None,
                            excluded: false,
                            denied: false,
                            spa_fallback_outcome: None,
                        };
                    }
                    Err(err) => err_result = Some(err),
                }
            }
            ProbeOutcome::Error(err) => {
                if err.code == FsErrorCode::IsADirectory {
                    return TryFileResult {
                        response: None,
                        error: Some(err),
                        excluded: false,
                        denied: false,
                        spa_fallback_outcome: if has_spa_probe {
                            outcomes.get(ext_count).cloned().flatten()
                        } else {
                            None
                        },
                    };
                }
                err_result = Some(err);
            }
        }

        for (i, candidate) in candidates.iter().enumerate().take(ext_count).skip(1) {
            let ext_outcome = match outcomes.get(i).cloned().flatten() {
                Some(o) => o,
                None => self.probe_candidate(candidate.clone(), true).await,
            };
            if let ProbeOutcome::File { canonical, stats } = ext_outcome {
                if self
                    .serve_file(
                        &canonical,
                        &stats,
                        req,
                        res,
                        ReadOptions {
                            disposition: self.config.disposition,
                            head: is_head,
                            cache: true,
                            range: true,
                        },
                        None,
                    )
                    .await
                    .is_ok()
                {
                    return TryFileResult {
                        response: Some(()),
                        error: None,
                        excluded: false,
                        denied: false,
                        spa_fallback_outcome: None,
                    };
                }
            }
        }

        TryFileResult {
            response: None,
            error: err_result,
            excluded,
            denied: false,
            spa_fallback_outcome: if has_spa_probe {
                outcomes.get(ext_count).cloned().flatten()
            } else {
                None
            },
        }
    }

    async fn handle(
        self: Arc<Self>,
        req: Request,
        res: Response,
        next: crate::RouteNext,
    ) -> Result<Option<HttpResponseData>, ServerError> {
        let is_head = req.method() == "HEAD";
        let raw_param = req.params().get("path").unwrap_or("");
        let stripped_param = raw_param.trim_start_matches('/');
        let url = self.locate(stripped_param, None);

        let mut status: u16;
        let mut status_text: &'static str;
        let mut excluded = false;
        let mut spa_fallback_outcome: Option<ProbeOutcome> = None;
        let can_spa_route =
            self.spa_fallback_eligible && url.as_ref().is_some_and(|u| is_spa_route(&req, u));

        match url {
            None => {
                status = 403;
                status_text = "Forbidden";
            }
            Some(url) if url.path().ends_with('/') => {
                (status, status_text) = fs_error_status(None);
                let rel = self.relative_path(&url, None);
                if let Some(dotfile_outcome) = self.check_dotfiles(&rel) {
                    excluded = true;
                    if matches!(dotfile_outcome, ProbeOutcome::Denied) {
                        status = 403;
                        status_text = "Forbidden";
                    }
                } else if !rel.is_empty() && self.exclude.is_match(&rel) {
                    excluded = true;
                } else {
                    struct IndexGroup {
                        valid: bool,
                        start: usize,
                        end: usize,
                    }
                    let mut groups = Vec::with_capacity(self.config.index.len());
                    let mut probe_urls = Vec::new();
                    for index in &self.config.index {
                        match self.locate(index, Some(&url)) {
                            None => groups.push(IndexGroup {
                                valid: false,
                                start: 0,
                                end: 0,
                            }),
                            Some(loc) => {
                                let start = probe_urls.len();
                                probe_urls.extend(self.build_extension_candidates(&loc));
                                groups.push(IndexGroup {
                                    valid: true,
                                    start,
                                    end: probe_urls.len(),
                                });
                            }
                        }
                    }

                    let has_spa_probe = can_spa_route
                        && self.spa_fallback_location.as_ref().is_some_and(|spa| {
                            !probe_urls.iter().any(|c| c.as_str() == spa.as_str())
                        });
                    let spa_probe_index = probe_urls.len();
                    if has_spa_probe {
                        probe_urls.push(self.spa_fallback_location.clone().unwrap());
                    }

                    let group_ranges: Vec<(bool, usize, usize)> =
                        groups.iter().map(|g| (g.valid, g.start, g.end)).collect();
                    let tasks: Vec<_> = probe_urls
                        .iter()
                        .cloned()
                        .map(|candidate| {
                            let state = Arc::clone(&self);
                            move || {
                                Box::pin(
                                    async move { state.probe_candidate(candidate, true).await },
                                )
                                    as BoxFuture<'static, ProbeOutcome>
                            }
                        })
                        .collect();

                    let outcomes = run_bounded(tasks, MAX_PROBE_CONCURRENCY, move |results| {
                        for &(valid, start, end) in &group_ranges {
                            if !valid {
                                continue;
                            }
                            let Some(base) = results.get(start).and_then(|o| o.as_ref()) else {
                                return false;
                            };
                            if matches!(base, ProbeOutcome::File { .. }) {
                                return true;
                            }
                            if matches!(base, ProbeOutcome::Error(err) if err.code == FsErrorCode::IsADirectory)
                            {
                                continue;
                            }
                            for item in results.iter().take(end).skip(start + 1) {
                                let Some(ext_outcome) = item.as_ref() else {
                                    return false;
                                };
                                if matches!(ext_outcome, ProbeOutcome::File { .. }) {
                                    return true;
                                }
                            }
                        }
                        false
                    })
                    .await;

                    let mut all_excluded = !self.config.index.is_empty();
                    let mut any_denied = false;
                    for group in &groups {
                        if !group.valid {
                            all_excluded = false;
                            continue;
                        }
                        let base_outcome = match outcomes.get(group.start).cloned().flatten() {
                            Some(o) => o,
                            None => {
                                self.probe_candidate(probe_urls[group.start].clone(), true)
                                    .await
                            }
                        };
                        let mut group_excluded = false;
                        match base_outcome {
                            ProbeOutcome::File { canonical, stats } => {
                                if self
                                    .serve_file(
                                        &canonical,
                                        &stats,
                                        &req,
                                        &res,
                                        ReadOptions {
                                            disposition: self.config.disposition,
                                            head: is_head,
                                            cache: true,
                                            range: true,
                                        },
                                        None,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    return Ok(None);
                                }
                            }
                            ProbeOutcome::Error(ref err)
                                if err.code == FsErrorCode::IsADirectory =>
                            {
                                all_excluded = false;
                                continue;
                            }
                            ProbeOutcome::Excluded => {
                                group_excluded = true;
                            }
                            ProbeOutcome::Denied => {
                                group_excluded = true;
                                any_denied = true;
                            }
                            ProbeOutcome::Error(_) => {}
                        }

                        for (i, probe_url) in probe_urls
                            .iter()
                            .enumerate()
                            .take(group.end)
                            .skip(group.start + 1)
                        {
                            let ext_outcome = match outcomes.get(i).cloned().flatten() {
                                Some(o) => o,
                                None => self.probe_candidate(probe_url.clone(), true).await,
                            };
                            if let ProbeOutcome::File { canonical, stats } = ext_outcome {
                                if self
                                    .serve_file(
                                        &canonical,
                                        &stats,
                                        &req,
                                        &res,
                                        ReadOptions {
                                            disposition: self.config.disposition,
                                            head: is_head,
                                            cache: true,
                                            range: true,
                                        },
                                        None,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    return Ok(None);
                                }
                            }
                        }
                        if !group_excluded {
                            all_excluded = false;
                        }
                    }
                    if any_denied {
                        excluded = true;
                        status = 403;
                        status_text = "Forbidden";
                    } else if all_excluded {
                        excluded = true;
                    }
                    if has_spa_probe {
                        spa_fallback_outcome = outcomes.get(spa_probe_index).cloned().flatten();
                    }
                }
            }
            Some(url) => {
                let include_spa =
                    can_spa_route && !self.is_blocked_path(&self.relative_path(&url, None));
                let attempt = self
                    .try_file(url.clone(), &req, &res, is_head, include_spa)
                    .await;
                if attempt.response.is_some() {
                    return Ok(None);
                }
                excluded = attempt.excluded;
                spa_fallback_outcome = attempt.spa_fallback_outcome;
                if attempt.denied {
                    status = 403;
                    status_text = "Forbidden";
                } else {
                    (status, status_text) = fs_error_status(attempt.error.as_ref());
                    if attempt
                        .error
                        .as_ref()
                        .is_some_and(|e| e.code == FsErrorCode::IsADirectory)
                        && self.config.redirect
                        && !req.path().ends_with('/')
                    {
                        let rel_encoded = url.path().get(self.root.path().len()..).unwrap_or("");
                        let location = build_redirect_location(&self.route_prefix, rel_encoded);
                        return Ok(Some(
                            HttpResponseData::empty(301)
                                .with_status_text("Moved Permanently")
                                .with_header("location", location),
                        ));
                    }
                }
            }
        }

        if status == 404 && !excluded && can_spa_route {
            if let Some(spa_loc) = &self.spa_fallback_location {
                let fallback_outcome = match spa_fallback_outcome {
                    Some(o) => o,
                    None => self.probe_candidate(spa_loc.clone(), true).await,
                };
                if let ProbeOutcome::File { canonical, stats } = fallback_outcome {
                    if self
                        .serve_file(
                            &canonical,
                            &stats,
                            &req,
                            &res,
                            ReadOptions {
                                disposition: None,
                                head: is_head,
                                cache: true,
                                range: true,
                            },
                            None,
                        )
                        .await
                        .is_ok()
                    {
                        return Ok(None);
                    }
                }
            }
        }

        if status == 404 && self.config.fallthrough {
            return next().await;
        }

        if let Some(error_page_path) = self.config.error_pages.get(&status) {
            if let Some(error_page_loc) = self.locate(error_page_path, None) {
                if let ProbeOutcome::File { canonical, stats } =
                    self.probe_candidate(error_page_loc, false).await
                {
                    if self
                        .serve_file(
                            &canonical,
                            &stats,
                            &req,
                            &res,
                            ReadOptions {
                                disposition: None,
                                head: is_head,
                                cache: false,
                                range: false,
                            },
                            Some((status, status_text)),
                        )
                        .await
                        .is_ok()
                    {
                        return Ok(None);
                    }
                }
            }
        }

        Ok(Some(
            HttpResponseData::empty(status).with_status_text(status_text),
        ))
    }
}

fn apply_headers(res: &Response, headers: &Headers) {
    for (k, v) in headers.iter() {
        res.set_header(k.to_owned(), v.to_owned());
    }
}

/// Registers the static file middleware (`GET {/*path}` and `HEAD {/*path}`) on `ctx`'s
/// `std:server` service, reading files from `ctx`'s `std:fs` service.
pub fn register(ctx: &Context, config: StaticConfig) -> Result<StaticHandle, StaticError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| {
        StaticError::MissingService("std:server service is not registered".to_owned())
    })?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| {
        StaticError::MissingService("std:fs service is not registered".to_owned())
    })?;

    let mut root = cordis_fs::resolve_path(config.root.as_str(), fs.base_url())?;
    let mut collapsed = collapse_slashes(root.path());
    if !collapsed.ends_with('/') {
        collapsed.push('/');
    }
    root.set_path(&collapsed);

    let exclude = GlobMatcher::new(&config.exclude);
    let cache_control_header = if config.cache_control {
        Some(build_cache_control(config.max_age, config.immutable))
    } else {
        None
    };
    let encoded_extensions = config
        .extensions
        .iter()
        .map(|ext| encode_uri_component(ext))
        .collect();
    let route_prefix = server.resolve_intercept().path.unwrap_or_default();

    let mut state = StaticState {
        ctx: ctx.clone(),
        fs: (*fs).clone(),
        root,
        config,
        exclude,
        cache_control_header,
        encoded_extensions,
        spa_fallback_location: None,
        spa_fallback_eligible: false,
        route_prefix,
        canonical_root_cache: RwLock::new(CanonicalRootCache {
            next_gen: 0,
            entry: None,
        }),
        sidecar_cache: RwLock::new(SidecarCache::default()),
    };

    if let Some(spa) = state.config.spa_fallback.clone() {
        if let Some(loc) = state.locate(&spa, None) {
            let rel = state.relative_path(&loc, None);
            state.spa_fallback_eligible = !state.is_blocked_path(&rel);
            state.spa_fallback_location = Some(loc);
        }
    }

    let shared_state = Arc::new(state);
    let get_state = Arc::clone(&shared_state);
    let get_handler: HttpMiddleware = Arc::new(move |req, res, next| {
        let state = Arc::clone(&get_state);
        Box::pin(async move { state.handle(req, res, next).await })
    });
    let head_state = Arc::clone(&shared_state);
    let head_handler: HttpMiddleware = Arc::new(move |req, res, next| {
        let state = Arc::clone(&head_state);
        Box::pin(async move { state.handle(req, res, next).await })
    });

    let get_route = server.get(ctx, "{/*path}", get_handler, RouteOptions::new())?;
    let head_route = server.head(ctx, "{/*path}", head_handler, RouteOptions::new())?;

    Ok(StaticHandle {
        get_route,
        head_route,
    })
}
