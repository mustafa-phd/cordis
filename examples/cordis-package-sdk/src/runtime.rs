use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hashbrown::HashMap;
use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{
    DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode, encode_into_bounded,
};
use crate::host;

#[doc(hidden)]
pub const ENCODE_SCRATCH_INITIAL_CAPACITY: usize = 256;
#[doc(hidden)]
pub const ENCODE_SCRATCH_MAX_RETAINED_CAPACITY: usize = 4 * 1024;
const DISPATCH_IDS_MAX_RETAINED_CAPACITY: usize = 512;

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type HttpHandler = Box<
    dyn FnMut(
            crate::v2::types::HttpRequestEnvelope,
        ) -> Result<crate::v2::types::HttpResponseEnvelope, String>
        + Send,
>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

struct HttpRouteEntry {
    route_id: u64,
    handler: Option<HttpHandler>,
}

struct EventList {
    head: u64,
    tail: u64,
}

struct HandlerNode {
    event_name: String,
    handler: Option<EventHandler>,
    prev: Option<u64>,
    next: Option<u64>,
}

struct RuntimeState {
    nodes: HashMap<u64, HandlerNode>,
    event_lists: HashMap<String, EventList>,
    http_routes: HashMap<String, HttpRouteEntry>,
    http_route_ids: HashMap<u64, String>,
    disposers: Vec<DisposeCallback>,
    dispatch_ids_scratch: Vec<u64>,
}

impl RuntimeState {
    fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            event_lists: HashMap::new(),
            http_routes: HashMap::new(),
            http_route_ids: HashMap::new(),
            disposers: Vec::new(),
            dispatch_ids_scratch: Vec::new(),
        }
    }

    fn insert_http_route(&mut self, route_id: u64, event_name: &str, handler: HttpHandler) {
        if let Some(old_event) = self.http_route_ids.remove(&route_id)
            && old_event != event_name
            && self
                .http_routes
                .get(&old_event)
                .is_some_and(|entry| entry.route_id == route_id)
        {
            self.http_routes.remove(&old_event);
        }

        if let Some(previous) = self.http_routes.insert(
            event_name.to_string(),
            HttpRouteEntry {
                route_id,
                handler: Some(handler),
            },
        ) {
            self.http_route_ids.remove(&previous.route_id);
        }

        self.http_route_ids.insert(route_id, event_name.to_string());
    }

    fn unlink_http_route(&mut self, route_id: u64) -> bool {
        let Some(event_name) = self.http_route_ids.remove(&route_id) else {
            return false;
        };
        if self
            .http_routes
            .get(&event_name)
            .is_some_and(|entry| entry.route_id == route_id)
        {
            self.http_routes.remove(&event_name);
        }
        true
    }

    fn take_http_handler(&mut self, event_name: &str) -> Option<(u64, HttpHandler)> {
        let entry = self.http_routes.get_mut(event_name)?;
        let handler = entry.handler.take()?;
        Some((entry.route_id, handler))
    }

    fn unlink(&mut self, subscription_id: u64) -> bool {
        let Some(node) = self.nodes.remove(&subscription_id) else {
            return false;
        };

        if let Some(prev_id) = node.prev {
            if let Some(prev_node) = self.nodes.get_mut(&prev_id) {
                prev_node.next = node.next;
            }
        } else if let Some(next_id) = node.next {
            if let Some(list) = self.event_lists.get_mut(&node.event_name) {
                list.head = next_id;
            }
        } else {
            self.event_lists.remove(&node.event_name);
        }

        if let Some(next_id) = node.next {
            if let Some(next_node) = self.nodes.get_mut(&next_id) {
                next_node.prev = node.prev;
            }
        } else if let Some(prev_id) = node.prev
            && let Some(list) = self.event_lists.get_mut(&node.event_name)
        {
            list.tail = prev_id;
        }

        true
    }

    fn insert_handler(&mut self, id: u64, event_name: &str, handler: EventHandler) {
        if self.nodes.contains_key(&id) {
            self.unlink(id);
        }

        let key = event_name.to_string();
        let prev = if let Some(list) = self.event_lists.get_mut(&key) {
            let old_tail = list.tail;
            if let Some(tail_node) = self.nodes.get_mut(&old_tail) {
                tail_node.next = Some(id);
            }
            list.tail = id;
            Some(old_tail)
        } else {
            self.event_lists
                .insert(key.clone(), EventList { head: id, tail: id });
            None
        };

        self.nodes.insert(
            id,
            HandlerNode {
                event_name: key,
                handler: Some(handler),
                prev,
                next: None,
            },
        );
    }

    fn prepare_dispatch(&mut self, event_name: &str) -> DispatchPlan {
        let Some(list) = self.event_lists.get(event_name) else {
            return DispatchPlan::NotFound;
        };

        if list.head == list.tail {
            let id = list.head;
            let handler = self.nodes.get_mut(&id).and_then(|node| node.handler.take());
            return DispatchPlan::Single(id, handler);
        }

        let mut ids = core::mem::take(&mut self.dispatch_ids_scratch);
        ids.clear();
        let mut cursor = Some(list.head);
        while let Some(id) = cursor {
            ids.push(id);
            cursor = self.nodes.get(&id).and_then(|node| node.next);
        }
        DispatchPlan::Multiple(ids)
    }

    fn restore_dispatch_ids(&mut self, mut ids: Vec<u64>) {
        ids.clear();
        if ids.capacity() > DISPATCH_IDS_MAX_RETAINED_CAPACITY {
            ids.shrink_to(DISPATCH_IDS_MAX_RETAINED_CAPACITY);
        }
        if ids.capacity() >= self.dispatch_ids_scratch.capacity() {
            self.dispatch_ids_scratch = ids;
        }
    }
}

enum DispatchPlan {
    NotFound,
    Single(u64, Option<EventHandler>),
    Multiple(Vec<u64>),
}

mod state_cell {
    extern crate std;

    use super::{
        ENCODE_SCRATCH_INITIAL_CAPACITY, ENCODE_SCRATCH_MAX_RETAINED_CAPACITY, RuntimeState,
    };
    use alloc::vec::Vec;
    use core::cell::RefCell;

    std::thread_local! {
        static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::new());
        static ENCODE_SCRATCH: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
        RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
    }

    pub(super) fn take_encode_scratch() -> Vec<u8> {
        ENCODE_SCRATCH.with(|cell| {
            cell.borrow_mut()
                .take()
                .unwrap_or_else(|| Vec::with_capacity(ENCODE_SCRATCH_INITIAL_CAPACITY))
        })
    }

    pub(super) fn restore_encode_scratch(mut buf: Vec<u8>) {
        buf.clear();
        if buf.capacity() > ENCODE_SCRATCH_MAX_RETAINED_CAPACITY {
            buf.shrink_to(ENCODE_SCRATCH_MAX_RETAINED_CAPACITY);
        }
        ENCODE_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = Some(buf);
            }
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn reset_encode_scratch() {
        ENCODE_SCRATCH.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn encode_scratch_capacity() -> Option<usize> {
        ENCODE_SCRATCH.with(|cell| cell.borrow().as_ref().map(Vec::capacity))
    }
}

struct EncodeScratchGuard(Option<Vec<u8>>);

impl EncodeScratchGuard {
    fn take() -> Self {
        Self(Some(state_cell::take_encode_scratch()))
    }

    fn as_mut(&mut self) -> &mut Vec<u8> {
        self.0
            .as_mut()
            .expect("encode scratch buffer must exist until drop")
    }
}

impl Drop for EncodeScratchGuard {
    fn drop(&mut self) {
        if let Some(buf) = self.0.take() {
            state_cell::restore_encode_scratch(buf);
        }
    }
}

/// Resets thread-local runtime state (used by [`crate::testing::TestHarness`]).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reset() {
    state_cell::with_state(|state| {
        *state = RuntimeState::new();
    });
    state_cell::reset_encode_scratch();
}

fn on_with<T, F, S>(event_name: &str, mut handler: F, subscribe_fn: S) -> Result<u64, GuestError>
where
    T: DeserializeOwned + 'static,
    F: FnMut(T) + Send + 'static,
    S: FnOnce(&str) -> Result<u64, String>,
{
    let id = subscribe_fn(event_name).map_err(GuestError::Host)?;
    let erased: EventHandler = Box::new(move |bytes: &[u8]| {
        let value: T = decode(bytes).map_err(String::from)?;
        handler(value);
        Ok(Vec::new())
    });
    register_handler(id, event_name, erased);
    Ok(id)
}

fn on_reply_with<Req, Res, F, S>(
    event_name: &str,
    mut handler: F,
    subscribe_fn: S,
) -> Result<u64, GuestError>
where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
    S: FnOnce(&str) -> Result<u64, String>,
{
    let id = subscribe_fn(event_name).map_err(GuestError::Host)?;
    let erased: EventHandler = Box::new(move |bytes: &[u8]| {
        let req: Req = decode(bytes).map_err(String::from)?;
        let res = handler(req)?;
        encode(&res).map_err(String::from)
    });
    register_handler(id, event_name, erased);
    Ok(id)
}

fn unsubscribe_with<U>(subscription_id: u64, unsubscribe_fn: U) -> Result<(), GuestError>
where
    U: FnOnce(u64) -> Result<(), String>,
{
    state_cell::with_state(|state| {
        state.unlink(subscription_id);
    });
    unsubscribe_fn(subscription_id).map_err(GuestError::Host)
}

fn emit_with<T, E>(event_name: &str, value: &T, emit_fn: E) -> Result<(), GuestError>
where
    T: Serialize + ?Sized,
    E: FnOnce(&str, &[u8]) -> Result<(), String>,
{
    let mut scratch = EncodeScratchGuard::take();
    let buf = scratch.as_mut();
    encode_into_bounded(value, buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)?;
    emit_fn(event_name, buf).map_err(GuestError::Host)
}

/// Subscribes to `event_name` with a typed `postcard` payload handler.
///
/// Returns the host-assigned subscription ID which can later be passed to [`unsubscribe`].
pub fn on<T, F>(event_name: &str, handler: F) -> Result<u64, GuestError>
where
    T: DeserializeOwned + 'static,
    F: FnMut(T) + Send + 'static,
{
    on_with(event_name, handler, host::event_subscribe)
}

/// Subscribes to `event_name` with a typed request/response handler that returns a
/// `postcard`-encoded `Res` back to the host caller (e.g. HTTP route handlers).
pub fn on_reply<Req, Res, F>(event_name: &str, handler: F) -> Result<u64, GuestError>
where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
{
    on_reply_with(event_name, handler, host::event_subscribe)
}

fn register_handler(id: u64, event_name: &str, handler: EventHandler) {
    state_cell::with_state(|state| {
        state.insert_handler(id, event_name, handler);
    });
}

/// Removes a previously registered event subscription in O(1) time.
pub fn unsubscribe(subscription_id: u64) -> Result<(), GuestError> {
    unsubscribe_with(subscription_id, host::event_unsubscribe)
}

/// Emits a named event with a `postcard`-encoded payload.
pub fn emit<T: Serialize + ?Sized>(event_name: &str, value: &T) -> Result<(), GuestError> {
    emit_with(event_name, value, host::event_emit)
}

pub(crate) fn on_v2<T, F>(event_name: &str, handler: F) -> Result<u64, GuestError>
where
    T: DeserializeOwned + 'static,
    F: FnMut(T) + Send + 'static,
{
    on_with(event_name, handler, crate::v2::events::subscribe)
}

pub(crate) fn on_reply_v2<Req, Res, F>(event_name: &str, handler: F) -> Result<u64, GuestError>
where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
{
    on_reply_with(event_name, handler, crate::v2::events::subscribe)
}

pub(crate) fn unsubscribe_v2(subscription_id: u64) -> Result<(), GuestError> {
    unsubscribe_with(subscription_id, crate::v2::events::unsubscribe)
}

pub(crate) fn emit_v2<T: Serialize + ?Sized>(
    event_name: &str,
    value: &T,
) -> Result<(), GuestError> {
    emit_with(event_name, value, crate::v2::events::emit)
}

pub(crate) fn register_http_route_v2<F>(
    method: &str,
    path: &str,
    event_name: &str,
    handler: F,
) -> Result<u64, GuestError>
where
    F: FnMut(
            crate::v2::types::HttpRequestEnvelope,
        ) -> Result<crate::v2::types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    let route_id =
        crate::v2::server::register_route(method, path, event_name).map_err(GuestError::Host)?;
    let erased: HttpHandler = Box::new(handler);
    state_cell::with_state(|state| {
        state.insert_http_route(route_id, event_name, erased);
    });
    Ok(route_id)
}

pub(crate) fn unregister_http_route_v2(route_id: u64) -> Result<bool, GuestError> {
    state_cell::with_state(|state| {
        state.unlink_http_route(route_id);
    });
    crate::v2::server::unregister_route(route_id).map_err(GuestError::Host)
}

/// Invokes a host RPC service method declared in `Inject` with `postcard` framing.
pub fn call_service<Req, Res>(
    service_name: &str,
    method: &str,
    request: &Req,
) -> Result<Res, GuestError>
where
    Req: Serialize + ?Sized,
    Res: DeserializeOwned,
{
    let response = {
        let mut scratch = EncodeScratchGuard::take();
        let buf = scratch.as_mut();
        encode_into_bounded(request, buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)?;
        host::service_call(service_name, method, buf).map_err(GuestError::Host)?
    };
    decode(&response)
}

/// Queries whether a host service is declared in `Inject` and currently available.
pub fn has_service(service_name: &str) -> bool {
    host::has_service(service_name)
}

/// Registers a cleanup callback executed in LIFO order during `lifecycle::dispose`.
pub fn on_dispose<F: FnOnce() + Send + 'static>(cleanup: F) {
    state_cell::with_state(|state| {
        state.disposers.push(Box::new(cleanup));
    });
}

/// Decodes `config_bytes` with strict trailing-byte checking and invokes `apply`.
#[doc(hidden)]
pub fn init_with_config<C, F>(config_bytes: &[u8], apply: F) -> Result<Vec<u8>, String>
where
    C: DeserializeOwned,
    F: FnOnce(C) -> Result<(), String>,
{
    let config: C = decode(config_bytes).map_err(String::from)?;
    apply(config)?;
    Ok(Vec::new())
}

/// Dispatches an incoming host event to all handlers registered for `event_name` in O(1) lookup time.
///
/// Returns [`GuestError::HandlerNotFound`] (formatted as `Err(String)`) when no handler is
/// registered for `event_name`.
#[doc(hidden)]
pub fn dispatch_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    match state_cell::with_state(|state| state.prepare_dispatch(event_name)) {
        DispatchPlan::NotFound => Err(GuestError::HandlerNotFound(event_name.to_string()).into()),
        DispatchPlan::Single(id, maybe_handler) => {
            let Some(mut handler) = maybe_handler else {
                return Ok(Vec::new());
            };
            let result = handler(payload);
            state_cell::with_state(|state| {
                if let Some(node) = state.nodes.get_mut(&id) {
                    node.handler = Some(handler);
                }
            });
            result
        }
        DispatchPlan::Multiple(ids) => {
            let mut last_output = Ok(Vec::new());
            for &id in &ids {
                // Extract handler before invoking so callbacks may re-entrantly call `on` or `unsubscribe`.
                let maybe_handler = state_cell::with_state(|state| {
                    state
                        .nodes
                        .get_mut(&id)
                        .and_then(|node| node.handler.take())
                });
                let Some(mut handler) = maybe_handler else {
                    continue;
                };

                let result = handler(payload);

                // Restore handler only if it was not unsubscribed during its own execution.
                state_cell::with_state(|state| {
                    if let Some(node) = state.nodes.get_mut(&id) {
                        node.handler = Some(handler);
                    }
                });

                match result {
                    Ok(output) => last_output = Ok(output),
                    Err(err) => {
                        last_output = Err(err);
                        break;
                    }
                }
            }

            state_cell::with_state(|state| state.restore_dispatch_ids(ids));
            last_output
        }
    }
}

/// Dispatches an incoming `0.2.0` HTTP request to the handler registered for `event_name` in
/// O(1) lookup time, returning `404 Not Found` when no route handler is registered.
#[doc(hidden)]
pub fn dispatch_http_request(
    event_name: &str,
    request: crate::v2::types::HttpRequestEnvelope,
) -> Result<crate::v2::types::HttpResponseEnvelope, String> {
    let Some((route_id, mut handler)) =
        state_cell::with_state(|state| state.take_http_handler(event_name))
    else {
        return Ok(crate::v2::types::HttpResponseEnvelope::not_found());
    };

    let result = handler(request);

    // Restore handler only if this route was not unregistered or replaced during its own execution.
    state_cell::with_state(|state| {
        if let Some(entry) = state.http_routes.get_mut(event_name)
            && entry.route_id == route_id
        {
            entry.handler = Some(handler);
        }
    });

    result
}

fn run_disposers_with<U>(mut unsubscribe_fn: U) -> Result<(), String>
where
    U: FnMut(u64) -> Result<(), String>,
{
    let active_ids: Vec<u64> =
        state_cell::with_state(|state| state.nodes.keys().copied().collect());
    for id in active_ids {
        let _ = unsubscribe_fn(id);
    }
    let disposers = state_cell::with_state(|state| {
        state.nodes.clear();
        state.event_lists.clear();
        state.dispatch_ids_scratch.clear();
        core::mem::take(&mut state.disposers)
    });
    for cleanup in disposers.into_iter().rev() {
        cleanup();
    }
    Ok(())
}

/// Unsubscribes all active host subscriptions, clears local event tables, and executes
/// `on_dispose` callbacks in LIFO order.
#[doc(hidden)]
pub fn run_disposers() -> Result<(), String> {
    run_disposers_with(host::event_unsubscribe)
}

/// Unsubscribes all active `0.2.0` host subscriptions via `cordis:plugin/events@0.2.0`,
/// unregisters all active HTTP routes via `cordis:plugin/server@0.2.0`, clears local dispatch
/// tables, and executes `on_dispose` callbacks in LIFO order.
#[doc(hidden)]
pub fn run_disposers_v2() -> Result<(), String> {
    let active_route_ids: Vec<u64> =
        state_cell::with_state(|state| state.http_route_ids.keys().copied().collect());
    for route_id in active_route_ids {
        let _ = crate::v2::server::unregister_route(route_id);
    }
    state_cell::with_state(|state| {
        state.http_routes.clear();
        state.http_route_ids.clear();
    });
    run_disposers_with(crate::v2::events::unsubscribe)
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn encode_scratch_capacity() -> Option<usize> {
    state_cell::encode_scratch_capacity()
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn dispatch_ids_scratch_capacity() -> usize {
    state_cell::with_state(|state| state.dispatch_ids_scratch.capacity())
}
