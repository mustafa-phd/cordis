use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hashbrown::HashMap;
use serde::{de::DeserializeOwned, Serialize};

use crate::codec::{decode, encode, GuestError};
use crate::host;

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

struct RuntimeState {
    handlers_by_id: HashMap<u64, EventHandler>,
    event_to_ids: HashMap<String, Vec<u64>>,
    id_to_event: HashMap<u64, String>,
    disposers: Vec<DisposeCallback>,
}

impl RuntimeState {
    fn new() -> Self {
        Self {
            handlers_by_id: HashMap::new(),
            event_to_ids: HashMap::new(),
            id_to_event: HashMap::new(),
            disposers: Vec::new(),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod state_cell {
    use super::RuntimeState;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    struct WasmLock {
        locked: AtomicBool,
        value: UnsafeCell<Option<RuntimeState>>,
    }

    // SAFETY: `wasm32` component guests execute on a single thread; the atomic
    // lock additionally guards against accidental re-entrant mutable aliasing.
    unsafe impl Sync for WasmLock {}

    static RUNTIME: WasmLock = WasmLock {
        locked: AtomicBool::new(false),
        value: UnsafeCell::new(None),
    };

    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
        if RUNTIME
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            panic!("re-entrant access to cordis-guest runtime state");
        }
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                RUNTIME.locked.store(false, Ordering::Release);
            }
        }
        let _guard = Reset;
        // SAFETY: Exclusive access is guaranteed by the `AtomicBool` lock above.
        let slot = unsafe { &mut *RUNTIME.value.get() };
        let state = slot.get_or_insert_with(RuntimeState::new);
        f(state)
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
        let key = event_name.to_string();
        state.handlers_by_id.insert(id, handler);
        state.event_to_ids.entry(key.clone()).or_default().push(id);
        state.id_to_event.insert(id, key);
    });
}

/// Removes a previously registered event subscription in O(1) time.
pub fn unsubscribe(subscription_id: u64) -> Result<(), GuestError> {
    state_cell::with_state(|state| {
        state.handlers_by_id.remove(&subscription_id);
        if let Some(event_name) = state.id_to_event.remove(&subscription_id) {
            if let Some(ids) = state.event_to_ids.get_mut(&event_name) {
                ids.retain(|&id| id != subscription_id);
                if ids.is_empty() {
                    state.event_to_ids.remove(&event_name);
                }
            }
        }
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
#[doc(hidden)]
pub fn dispatch_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let ids: Vec<u64> = state_cell::with_state(|state| {
        state
            .event_to_ids
            .get(event_name)
            .cloned()
            .unwrap_or_default()
    });

    if ids.is_empty() {
        return Ok(Vec::new());
    }

    let mut last_output = Vec::new();
    for id in ids {
        // Extract handler before invoking so callbacks may re-entrantly call `on` or `unsubscribe`.
        let maybe_handler = state_cell::with_state(|state| state.handlers_by_id.remove(&id));
        let Some(mut handler) = maybe_handler else {
            continue;
        };

        let result = handler(payload);

        // Restore handler only if it was not unsubscribed during its own execution.
        state_cell::with_state(|state| {
            if state.id_to_event.contains_key(&id) {
                state.handlers_by_id.insert(id, handler);
            }
        });

        last_output = result?;
    }

    Ok(last_output)
}

/// Clears all registered event handlers and executes `on_dispose` callbacks in LIFO order.
#[doc(hidden)]
pub fn run_disposers() -> Result<(), String> {
    let disposers = state_cell::with_state(|state| {
        state.handlers_by_id.clear();
        state.event_to_ids.clear();
        state.id_to_event.clear();
        core::mem::take(&mut state.disposers)
    });
    for cleanup in disposers.into_iter().rev() {
        cleanup();
    }
    Ok(())
}
