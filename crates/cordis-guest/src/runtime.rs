use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hashbrown::HashMap;
use serde::{de::DeserializeOwned, Serialize};

use crate::codec::{decode, encode, GuestError};
use crate::host;

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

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
    disposers: Vec<DisposeCallback>,
}

impl RuntimeState {
    fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            event_lists: HashMap::new(),
            disposers: Vec::new(),
        }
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
        } else if let Some(prev_id) = node.prev {
            if let Some(list) = self.event_lists.get_mut(&node.event_name) {
                list.tail = prev_id;
            }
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

    fn event_ids(&self, event_name: &str) -> Vec<u64> {
        let mut ids = Vec::new();
        let mut cursor = self.event_lists.get(event_name).map(|list| list.head);
        while let Some(id) = cursor {
            ids.push(id);
            cursor = self.nodes.get(&id).and_then(|node| node.next);
        }
        ids
    }
}

mod state_cell {
    extern crate std;

    use super::RuntimeState;
    use core::cell::RefCell;

    std::thread_local! {
        static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::new());
    }

    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
        RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
    }
}

/// Resets thread-local runtime state (used by [`crate::testing::TestHarness`]).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reset() {
    state_cell::with_state(|state| {
        *state = RuntimeState::new();
    });
}

/// Subscribes to `event_name` with a typed `postcard` payload handler.
///
/// Returns the host-assigned subscription ID which can later be passed to [`unsubscribe`].
pub fn on<T, F>(event_name: &str, mut handler: F) -> Result<u64, GuestError>
where
    T: DeserializeOwned + 'static,
    F: FnMut(T) + Send + 'static,
{
    let id = host::event_subscribe(event_name).map_err(GuestError::Host)?;
    let erased: EventHandler = Box::new(move |bytes: &[u8]| {
        let value: T = decode(bytes).map_err(String::from)?;
        handler(value);
        Ok(Vec::new())
    });
    register_handler(id, event_name, erased);
    Ok(id)
}

/// Subscribes to `event_name` with a typed request/response handler that returns a
/// `postcard`-encoded `Res` back to the host caller (e.g. HTTP route handlers).
pub fn on_reply<Req, Res, F>(event_name: &str, mut handler: F) -> Result<u64, GuestError>
where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
{
    let id = host::event_subscribe(event_name).map_err(GuestError::Host)?;
    let erased: EventHandler = Box::new(move |bytes: &[u8]| {
        let req: Req = decode(bytes).map_err(String::from)?;
        let res = handler(req)?;
        encode(&res).map_err(String::from)
    });
    register_handler(id, event_name, erased);
    Ok(id)
}

fn register_handler(id: u64, event_name: &str, handler: EventHandler) {
    state_cell::with_state(|state| {
        state.insert_handler(id, event_name, handler);
    });
}

/// Removes a previously registered event subscription in O(1) time.
pub fn unsubscribe(subscription_id: u64) -> Result<(), GuestError> {
    state_cell::with_state(|state| {
        state.unlink(subscription_id);
    });
    host::event_unsubscribe(subscription_id).map_err(GuestError::Host)
}

/// Emits a named event with a `postcard`-encoded payload.
pub fn emit<T: Serialize + ?Sized>(event_name: &str, value: &T) -> Result<(), GuestError> {
    let payload = encode(value)?;
    host::event_emit(event_name, &payload).map_err(GuestError::Host)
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
    let payload = encode(request)?;
    let response = host::service_call(service_name, method, &payload).map_err(GuestError::Host)?;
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
    let ids = state_cell::with_state(|state| state.event_ids(event_name));

    if ids.is_empty() {
        return Err(GuestError::HandlerNotFound(event_name.to_string()).into());
    }

    let mut last_output = Vec::new();
    for id in ids {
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

        last_output = result?;
    }

    Ok(last_output)
}

/// Unsubscribes all active host subscriptions, clears local event tables, and executes
/// `on_dispose` callbacks in LIFO order.
#[doc(hidden)]
pub fn run_disposers() -> Result<(), String> {
    let active_ids: Vec<u64> =
        state_cell::with_state(|state| state.nodes.keys().copied().collect());
    for id in active_ids {
        let _ = host::event_unsubscribe(id);
    }
    let disposers = state_cell::with_state(|state| {
        state.nodes.clear();
        state.event_lists.clear();
        core::mem::take(&mut state.disposers)
    });
    for cleanup in disposers.into_iter().rev() {
        cleanup();
    }
    Ok(())
}
