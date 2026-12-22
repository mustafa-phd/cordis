use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, EventKey};
use tokio::sync::Notify;

use crate::body::{Headers, HttpResponseData, Request, Response, generate_request_id};
use crate::error::{ServerError, default_status_message};
use crate::events::{ServerRouteCheckEvent, ServerRouteCheckPayload};
use crate::health::HealthRegistry;
use crate::openapi::OpenApiInfo;
use crate::protocol::{
    ErrorFormat, ProblemDetails, RouteDescriptor, SecurityHeadersConfig, ServerConfig,
};
use crate::route::{RouteIndex, RouteParams};
use crate::websocket::WsConfig;

use super::hooks::{MethodNotAllowedHandler, NotFoundHandler};
use super::logging::{ErrorLogEntry, RequestLogEntry, ServerLogger};
use super::routes::{HttpRoute, WsRoute};

pub(super) static NEXT_ROUTE_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_SERVER_ID: AtomicU64 = AtomicU64::new(1);
pub(super) static NEXT_FALLBACK_HANDLER_ID: AtomicU64 = AtomicU64::new(1);

type HttpSnapshotCacheSlot = Option<(u64, u64, Arc<RouteIndex<Arc<HttpRoute>>>)>;
type WsSnapshotCacheSlot = Option<(u64, u64, Arc<RouteIndex<Arc<WsRoute>>>)>;

thread_local! {
    static HTTP_INDEX_CACHE: RefCell<HttpSnapshotCacheSlot> = const { RefCell::new(None) };
    static WS_INDEX_CACHE: RefCell<WsSnapshotCacheSlot> = const { RefCell::new(None) };
}

#[doc(hidden)]
pub struct CheckedCandidates {
    checked_mask: AtomicU64,
    accepted_mask: AtomicU64,
    overflow: OnceLock<Mutex<Vec<(usize, bool)>>>,
}

impl CheckedCandidates {
    #[doc(hidden)]
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            checked_mask: AtomicU64::new(0),
            accepted_mask: AtomicU64::new(0),
            overflow: OnceLock::new(),
        }
    }

    #[inline]
    #[doc(hidden)]
    pub fn record(&self, idx: usize, accepted: bool) {
        if idx < 64 {
            let bit = 1u64 << idx;
            if accepted {
                self.accepted_mask.fetch_or(bit, Ordering::Relaxed);
            } else {
                self.accepted_mask.fetch_and(!bit, Ordering::Relaxed);
            }
            self.checked_mask.fetch_or(bit, Ordering::Release);
        } else {
            let mut guard = lock(self.overflow.get_or_init(|| Mutex::new(Vec::new())));
            if let Some((_, existing)) = guard.iter_mut().find(|(i, _)| *i == idx) {
                *existing = accepted;
            } else {
                guard.push((idx, accepted));
            }
        }
    }

    #[inline]
    #[doc(hidden)]
    pub fn get(&self, idx: usize) -> Option<bool> {
        if idx < 64 {
            let bit = 1u64 << idx;
            if (self.checked_mask.load(Ordering::Acquire) & bit) != 0 {
                Some((self.accepted_mask.load(Ordering::Relaxed) & bit) != 0)
            } else {
                None
            }
        } else {
            self.overflow.get().and_then(|m| {
                lock(m)
                    .iter()
                    .find_map(|&(checked_idx, ok)| (checked_idx == idx).then_some(ok))
            })
        }
    }
}

pub(crate) struct HttpDispatchCandidate {
    pub(super) route: Arc<HttpRoute>,
    pub(super) params: Mutex<Option<RouteParams>>,
}

pub(crate) struct HttpDispatchCandidates {
    pub(super) candidates: Vec<HttpDispatchCandidate>,
    pub(super) checked: CheckedCandidates,
}

pub(super) struct NtexRuntime {
    pub(super) server: ntex::server::Server,
    pub(super) system: ntex::rt::System,
    pub(super) thread: Option<std::thread::JoinHandle<()>>,
}

pub(super) struct ServerState {
    pub(super) id: u64,
    pub(super) ctx: Context,
    pub(super) config: ServerConfig,
    pub(super) request_id_header: Option<String>,
    pub(super) worker_count: usize,
    pub(super) host: Mutex<String>,
    pub(super) port: AtomicU16,
    pub(super) closing: AtomicBool,
    pub(super) http_routes: Mutex<BTreeMap<u64, Arc<HttpRoute>>>,
    pub(super) http_index: RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
    pub(super) http_index_version: AtomicU64,
    pub(super) ws_routes: Mutex<BTreeMap<u64, Arc<WsRoute>>>,
    pub(super) ws_index: RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
    pub(super) ws_index_version: AtomicU64,
    pub(super) runtime: Mutex<Option<NtexRuntime>>,
    pub(super) active_requests: AtomicUsize,
    pub(super) drain_notify: Notify,
    pub(super) ws_shutdown: Arc<Notify>,
    pub(super) active_heartbeats: Arc<AtomicUsize>,
    pub(super) health_registry: Arc<HealthRegistry>,
    pub(super) not_found_handlers: RwLock<Vec<(u64, NotFoundHandler)>>,
    pub(super) method_not_allowed_handlers: RwLock<Vec<(u64, MethodNotAllowedHandler)>>,
    pub(super) openapi_cache: RwLock<Option<(u64, OpenApiInfo, Vec<u8>)>>,
}

/// Resolves the `ntex` worker count from [`ServerConfig::workers`]:
/// `None` -> `std::thread::available_parallelism()` (fallback `1`), `Some(0)` -> `1`, `Some(n)` -> `n`.
pub fn resolve_worker_count(workers: Option<usize>) -> usize {
    match workers {
        None => std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1),
        Some(0) => 1,
        Some(n) => n,
    }
}

impl ServerState {
    pub(super) fn log_request_lazy(&self, build: impl FnOnce() -> RequestLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger")
            && logger.has_request_logger()
        {
            let entry = build();
            logger.log_request(&entry);
        }
    }

    pub(super) fn log_structured_error(&self, entry: &ErrorLogEntry) {
        if let Some(logger) = self.ctx.get_named::<ServerLogger>("std:logger") {
            logger.log_structured_error(entry);
        }
    }

    pub(super) fn ws_config(&self) -> WsConfig {
        WsConfig {
            max_payload: self.config.max_payload,
            heartbeat_interval_ms: self.config.heartbeat_interval_ms,
            heartbeat_timeout_ms: self.config.heartbeat_timeout_ms,
            ..WsConfig::default()
        }
    }

    pub(super) fn resolve_request_id(&self, headers: &Headers) -> (String, Option<&str>) {
        let header_name = self.request_id_header.as_deref();
        let id = header_name
            .and_then(|name| headers.get_cow(name))
            .and_then(|v| {
                if memchr::memchr2(b'\r', b'\n', v.as_bytes()).is_some() {
                    let cleaned: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
                    let trimmed = cleaned.trim();
                    if trimmed.is_empty() {
                        None
                    } else if trimmed.len() == cleaned.len() {
                        Some(cleaned)
                    } else {
                        Some(trimmed.to_owned())
                    }
                } else {
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        None
                    } else if trimmed.len() == v.len() {
                        Some(v.into_owned())
                    } else {
                        Some(trimmed.to_owned())
                    }
                }
            })
            .unwrap_or_else(generate_request_id);
        (id, header_name)
    }

    pub(super) fn http_snapshot_with_version(&self) -> (u64, Arc<RouteIndex<Arc<HttpRoute>>>) {
        let ver = self.http_index_version.load(Ordering::Acquire);
        if let Some(cached) = HTTP_INDEX_CACHE.with(|cell| {
            let borrow = cell.borrow();
            match borrow.as_ref() {
                Some((sid, cached_ver, idx)) if *sid == self.id && *cached_ver == ver => {
                    Some(Arc::clone(idx))
                }
                _ => None,
            }
        }) {
            return (ver, cached);
        }
        let (actual_ver, idx) = {
            let guard = read(&self.http_index);
            let actual_ver = self.http_index_version.load(Ordering::Acquire);
            (actual_ver, Arc::clone(&guard))
        };
        HTTP_INDEX_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((self.id, actual_ver, Arc::clone(&idx)));
        });
        (actual_ver, idx)
    }

    pub(super) fn http_snapshot(&self) -> Arc<RouteIndex<Arc<HttpRoute>>> {
        self.http_snapshot_with_version().1
    }

    pub(super) fn http_dispatch_candidates(
        &self,
        req: &Request,
    ) -> (u64, Arc<HttpDispatchCandidates>) {
        let ver = self.http_index_version.load(Ordering::Acquire);
        let cache = req.http_dispatch_cache();
        if let Some((cached_server_id, cached_ver, cached_dispatch)) = cache.get()
            && *cached_server_id == self.id
            && *cached_ver == ver
        {
            return (*cached_ver, Arc::clone(cached_dispatch));
        }
        let (actual_ver, snapshot) = self.http_snapshot_with_version();
        let candidates = snapshot
            .match_path(req.path())
            .into_iter()
            .map(|m| HttpDispatchCandidate {
                route: m.route,
                params: Mutex::new(Some(m.params)),
            })
            .collect();
        let dispatch = Arc::new(HttpDispatchCandidates {
            candidates,
            checked: CheckedCandidates::new(),
        });
        let _ = cache.set((self.id, actual_ver, Arc::clone(&dispatch)));
        (actual_ver, dispatch)
    }

    pub(super) fn ws_snapshot(&self) -> Arc<RouteIndex<Arc<WsRoute>>> {
        let ver = self.ws_index_version.load(Ordering::Acquire);
        if let Some(cached) = WS_INDEX_CACHE.with(|cell| {
            let borrow = cell.borrow();
            match borrow.as_ref() {
                Some((sid, cached_ver, idx)) if *sid == self.id && *cached_ver == ver => {
                    Some(Arc::clone(idx))
                }
                _ => None,
            }
        }) {
            return cached;
        }
        let (actual_ver, idx) = {
            let guard = read(&self.ws_index);
            let actual_ver = self.ws_index_version.load(Ordering::Acquire);
            (actual_ver, Arc::clone(&guard))
        };
        WS_INDEX_CACHE.with(|cell| {
            *cell.borrow_mut() = Some((self.id, actual_ver, Arc::clone(&idx)));
        });
        idx
    }

    pub(super) fn add_http_route_locked(
        route: &Arc<HttpRoute>,
        index_lock: &RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).add(
            Arc::clone(route),
            &route.compiled,
            route.descriptor.id as usize,
        );
        version.fetch_add(1, Ordering::Release);
    }

    pub(super) fn remove_http_route_locked(
        route_id: u64,
        index_lock: &RwLock<Arc<RouteIndex<Arc<HttpRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).remove(route_id as usize);
        version.fetch_add(1, Ordering::Release);
    }

    pub(super) fn add_ws_route_locked(
        route: &Arc<WsRoute>,
        index_lock: &RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).add(
            Arc::clone(route),
            &route.compiled,
            route.descriptor.id as usize,
        );
        version.fetch_add(1, Ordering::Release);
    }

    pub(super) fn remove_ws_route_locked(
        route_id: u64,
        index_lock: &RwLock<Arc<RouteIndex<Arc<WsRoute>>>>,
        version: &AtomicU64,
    ) {
        let mut guard = write(index_lock);
        Arc::make_mut(&mut *guard).remove(route_id as usize);
        version.fetch_add(1, Ordering::Release);
    }

    fn check_route_params_owned(
        &self,
        req: &Request,
        params: RouteParams,
        descriptor: &Arc<RouteDescriptor>,
    ) -> bool {
        let matched = req.with_match(params, None);
        let payload = ServerRouteCheckPayload {
            req: matched,
            route: Arc::clone(descriptor),
        };
        !matches!(
            self.ctx
                .events()
                .bail::<ServerRouteCheckEvent, bool>(&payload),
            Ok(Some(true))
        )
    }

    pub(super) fn check_route_params(
        &self,
        req: &Request,
        params: &RouteParams,
        descriptor: &Arc<RouteDescriptor>,
    ) -> bool {
        if !self.ctx.events().has_hooks(ServerRouteCheckEvent::NAME) {
            return true;
        }
        self.check_route_params_owned(req, params.clone(), descriptor)
    }

    pub(super) fn check_dispatch_candidate(
        &self,
        req: &Request,
        candidate: &HttpDispatchCandidate,
    ) -> bool {
        if !self.ctx.events().has_hooks(ServerRouteCheckEvent::NAME) {
            return true;
        }
        let params = lock(&candidate.params)
            .as_ref()
            .cloned()
            .unwrap_or_default();
        self.check_route_params_owned(req, params, &candidate.route.descriptor)
    }

    pub(super) fn active_not_found_handler(&self) -> Option<NotFoundHandler> {
        read(&self.not_found_handlers)
            .last()
            .map(|(_, h)| Arc::clone(h))
    }

    pub(super) fn active_method_not_allowed_handler(&self) -> Option<MethodNotAllowedHandler> {
        read(&self.method_not_allowed_handlers)
            .last()
            .map(|(_, h)| Arc::clone(h))
    }

    pub(super) fn map_error(
        &self,
        req: &Request,
        error: &ServerError,
    ) -> (HttpResponseData, u16, String) {
        if self.config.error_format == ErrorFormat::ProblemDetails {
            return self.map_error_problem_details(req, error);
        }

        #[derive(serde::Serialize)]
        struct ValidationErrorBody<'a> {
            issues: &'a [cordis_core::ValidationIssue],
        }

        #[derive(serde::Serialize)]
        struct InternalErrorBody {
            status: u16,
            message: &'static str,
        }

        match error {
            ServerError::Validation(err) => {
                let resp = HttpResponseData::json(
                    422,
                    &ValidationErrorBody {
                        issues: &err.issues,
                    },
                )
                .unwrap_or_else(|_| HttpResponseData::empty(422));
                (resp, 1008, "Policy Violation".to_owned())
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_structured_error(&ErrorLogEntry {
                        req_id: req.id().to_owned(),
                        method: req.method().to_owned(),
                        path: req.path().to_owned(),
                        status: err.status,
                        message: err.to_string(),
                    });
                }
                let mut resp = match err.to_json_bytes() {
                    Ok(body) => {
                        let mut data = HttpResponseData::new(err.status, body);
                        data.headers.set("content-type", "application/json");
                        data
                    }
                    Err(_) => HttpResponseData::empty(err.status),
                };
                if err
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    resp.headers.delete("content-type");
                }
                for (k, v) in &err.headers {
                    resp.headers.append(k.clone(), v.clone());
                }
                let ws_code = if err.status >= 500 { 1011 } else { 1008 };
                (resp, ws_code, err.to_string())
            }
            other => {
                self.log_structured_error(&ErrorLogEntry {
                    req_id: req.id().to_owned(),
                    method: req.method().to_owned(),
                    path: req.path().to_owned(),
                    status: 500,
                    message: other.to_string(),
                });
                let resp = HttpResponseData::json(
                    500,
                    &InternalErrorBody {
                        status: 500,
                        message: "Internal Server Error",
                    },
                )
                .unwrap_or_else(|_| HttpResponseData::empty(500));
                (resp, 1011, "Internal Error".to_owned())
            }
        }
    }

    fn map_error_problem_details(
        &self,
        req: &Request,
        error: &ServerError,
    ) -> (HttpResponseData, u16, String) {
        match error {
            ServerError::Validation(err) => {
                let problem = ProblemDetails::new(422, default_status_message(422))
                    .with_detail("Request validation failed")
                    .with_instance(req.path())
                    .with_code("VALIDATION_ERROR")
                    .with_issues(err.issues.clone());
                let resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(422));
                (resp, 1008, "Policy Violation".to_owned())
            }
            ServerError::Http(err) => {
                if err.status >= 500 {
                    self.log_structured_error(&ErrorLogEntry {
                        req_id: req.id().to_owned(),
                        method: req.method().to_owned(),
                        path: req.path().to_owned(),
                        status: err.status,
                        message: err.to_string(),
                    });
                }
                let mut problem =
                    ProblemDetails::new(err.status, default_status_message(err.status))
                        .with_instance(req.path());
                // Never leak internal error details on 500 ProblemDetails.
                if err.status != 500 {
                    problem = problem.with_detail(err.message.clone());
                    if let Some(ref code) = err.code {
                        problem = problem.with_code(code.clone());
                    }
                }
                let mut resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(err.status));
                if err
                    .headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                {
                    resp.headers.delete("content-type");
                }
                for (k, v) in &err.headers {
                    resp.headers.append(k.clone(), v.clone());
                }
                let ws_code = if err.status >= 500 { 1011 } else { 1008 };
                let ws_reason = if err.status == 500 {
                    "Internal Error".to_owned()
                } else {
                    err.to_string()
                };
                (resp, ws_code, ws_reason)
            }
            other => {
                self.log_structured_error(&ErrorLogEntry {
                    req_id: req.id().to_owned(),
                    method: req.method().to_owned(),
                    path: req.path().to_owned(),
                    status: 500,
                    message: other.to_string(),
                });
                // Never leak internal error details on 500 ProblemDetails.
                let problem =
                    ProblemDetails::new(500, "Internal Server Error").with_instance(req.path());
                let resp = HttpResponseData::problem_json(&problem)
                    .unwrap_or_else(|_| HttpResponseData::empty(500));
                (resp, 1011, "Internal Error".to_owned())
            }
        }
    }

    pub(super) fn handle_error(&self, req: &Request, error: &ServerError, res: &Response) {
        let (resp, _, _) = self.map_error(req, error);
        if !res.claimed() {
            res.apply(resp);
        }
    }
}

pub(super) struct ActiveRequestGuard {
    state: Arc<ServerState>,
}

impl ActiveRequestGuard {
    pub(super) fn new(state: Arc<ServerState>) -> Self {
        state.active_requests.fetch_add(1, Ordering::SeqCst);
        Self { state }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        if self.state.active_requests.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.state.drain_notify.notify_waiters();
        }
    }
}

pub(super) fn apply_security_headers(cfg: &SecurityHeadersConfig, headers: &mut Headers) {
    if !cfg.enabled {
        return;
    }
    if let Some(ref val) = cfg.x_content_type_options
        && !val.trim().is_empty()
        && !headers.has("x-content-type-options")
    {
        headers.set("x-content-type-options", val.as_str());
    }
    if let Some(ref val) = cfg.x_frame_options
        && !val.trim().is_empty()
        && !headers.has("x-frame-options")
    {
        headers.set("x-frame-options", val.as_str());
    }
    if let Some(ref val) = cfg.referrer_policy
        && !val.trim().is_empty()
        && !headers.has("referrer-policy")
    {
        headers.set("referrer-policy", val.as_str());
    }
    for (name, val) in &cfg.custom {
        if !name.trim().is_empty() && !val.trim().is_empty() && !headers.has(name) {
            headers.set(name.as_str(), val.as_str());
        }
    }
}
