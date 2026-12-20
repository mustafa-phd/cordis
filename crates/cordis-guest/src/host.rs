use alloc::string::String;
use alloc::vec::Vec;

#[cfg(target_arch = "wasm32")]
mod imp {
    use super::*;
    use crate::wit::cordis::plugin;

    pub(crate) fn service_call(
        service_name: &str,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        plugin::service::call(service_name, method, payload)
    }

    pub(crate) fn has_service(service_name: &str) -> bool {
        plugin::service::has_service(service_name)
    }

    pub(crate) fn event_emit(event_name: &str, payload: &[u8]) -> Result<(), String> {
        plugin::events::emit(event_name, payload)
    }

    pub(crate) fn event_subscribe(event_name: &str) -> Result<u64, String> {
        plugin::events::subscribe(event_name)
    }

    pub(crate) fn event_unsubscribe(subscription_id: u64) -> Result<(), String> {
        plugin::events::unsubscribe(subscription_id)
    }

    pub(crate) fn fs_read_file(virtual_path: &str) -> Result<Vec<u8>, String> {
        plugin::fs::read_file(virtual_path)
    }

    pub(crate) fn fs_write_file(virtual_path: &str, data: &[u8]) -> Result<(), String> {
        plugin::fs::write_file(virtual_path, data)
    }

    pub(crate) fn fs_stat(virtual_path: &str) -> Result<Vec<u8>, String> {
        plugin::fs::stat(virtual_path)
    }

    pub(crate) fn fs_read_dir(virtual_path: &str) -> Result<Vec<u8>, String> {
        plugin::fs::read_dir(virtual_path)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    extern crate std;

    use super::*;
    use crate::codec::{decode, encode, GuestError};
    use crate::fs::{DirEntry, EntryType, Stats};
    use crate::runtime;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::ToString;
    use core::cell::RefCell;
    use hashbrown::HashMap;
    use serde::{de::DeserializeOwned, Serialize};
    use std::rc::Rc;

    pub(crate) type MockServiceFn = Rc<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, String>>;

    struct MockHostState {
        services: HashMap<String, MockServiceFn>,
        emitted: Vec<(String, Vec<u8>)>,
        next_sub_id: u64,
        subscriptions: HashMap<u64, String>,
        files: HashMap<String, Vec<u8>>,
        stats: HashMap<String, Stats>,
        dirs: HashMap<String, Vec<DirEntry>>,
    }

    impl MockHostState {
        fn new() -> Self {
            Self {
                services: HashMap::new(),
                emitted: Vec::new(),
                next_sub_id: 1,
                subscriptions: HashMap::new(),
                files: HashMap::new(),
                stats: HashMap::new(),
                dirs: HashMap::new(),
            }
        }
    }

    std::thread_local! {
        static MOCK_HOST: RefCell<MockHostState> = RefCell::new(MockHostState::new());
    }

    pub(crate) fn service_call(
        service_name: &str,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let handler = MOCK_HOST.with(|cell| cell.borrow().services.get(service_name).cloned());
        match handler {
            Some(f) => f(method, payload),
            None => Err(format!(
                "capability denied: mock service \"{service_name}\" is not registered"
            )),
        }
    }

    pub(crate) fn has_service(service_name: &str) -> bool {
        MOCK_HOST.with(|cell| cell.borrow().services.contains_key(service_name))
    }

    pub(crate) fn event_emit(event_name: &str, payload: &[u8]) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            cell.borrow_mut()
                .emitted
                .push((event_name.to_string(), payload.to_vec()));
        });
        Ok(())
    }

    pub(crate) fn event_subscribe(event_name: &str) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_sub_id;
            state.next_sub_id += 1;
            state.subscriptions.insert(id, event_name.to_string());
            Ok(id)
        })
    }

    pub(crate) fn event_unsubscribe(subscription_id: u64) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let removed = cell.borrow_mut().subscriptions.remove(&subscription_id);
            match removed {
                Some(_) => Ok(()),
                None => Err(format!("unknown subscription id {subscription_id}")),
            }
        })
    }

    pub(crate) fn fs_read_file(virtual_path: &str) -> Result<Vec<u8>, String> {
        MOCK_HOST.with(|cell| {
            cell.borrow()
                .files
                .get(virtual_path)
                .cloned()
                .ok_or_else(|| format!("NotFound: {virtual_path}"))
        })
    }

    pub(crate) fn fs_write_file(virtual_path: &str, data: &[u8]) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            state.files.insert(virtual_path.to_string(), data.to_vec());
            state.stats.insert(
                virtual_path.to_string(),
                Stats {
                    entry_type: EntryType::File,
                    size: data.len() as u64,
                    mtime_ms: 0,
                    mode: Some(0o644),
                    ino: None,
                    dev: None,
                    version: None,
                },
            );
        });
        Ok(())
    }

    pub(crate) fn fs_stat(virtual_path: &str) -> Result<Vec<u8>, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            let stats = state
                .stats
                .get(virtual_path)
                .cloned()
                .or_else(|| {
                    state.files.get(virtual_path).map(|bytes| Stats {
                        entry_type: EntryType::File,
                        size: bytes.len() as u64,
                        mtime_ms: 0,
                        mode: Some(0o644),
                        ino: None,
                        dev: None,
                        version: None,
                    })
                })
                .ok_or_else(|| format!("NotFound: {virtual_path}"))?;
            encode(&stats).map_err(String::from)
        })
    }

    pub(crate) fn fs_read_dir(virtual_path: &str) -> Result<Vec<u8>, String> {
        MOCK_HOST.with(|cell| {
            let entries = cell
                .borrow()
                .dirs
                .get(virtual_path)
                .cloned()
                .ok_or_else(|| format!("NotFound: {virtual_path}"))?;
            encode(&entries).map_err(String::from)
        })
    }

    /// Native host test harness for unit-testing Cordis WASM plugins via `cargo test`.
    ///
    /// Uses thread-local storage so parallel unit tests are completely isolated.
    /// Dropping [`TestHarness`] clears both mock host state and guest runtime handlers.
    pub struct TestHarness {
        _private: (),
    }

    impl Default for TestHarness {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TestHarness {
        /// Creates a fresh isolated [`TestHarness`], resetting thread-local host and runtime state.
        pub fn new() -> Self {
            Self::reset_all();
            Self { _private: () }
        }

        fn reset_all() {
            MOCK_HOST.with(|cell| {
                *cell.borrow_mut() = MockHostState::new();
            });
            runtime::reset();
        }

        /// Registers a raw `postcard` mock host service handler.
        pub fn mock_service<F>(&self, service_name: &str, handler: F) -> &Self
        where
            F: Fn(&str, &[u8]) -> Result<Vec<u8>, String> + 'static,
        {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut()
                    .services
                    .insert(service_name.to_string(), Rc::new(handler));
            });
            self
        }

        /// Registers a typed single-method mock host service that decodes `Req` with strict
        /// trailing-byte checking and encodes `Res` with `postcard`.
        pub fn mock_service_typed<Req, Res, F>(
            &self,
            service_name: &str,
            expected_method: &str,
            handler: F,
        ) -> &Self
        where
            Req: DeserializeOwned + 'static,
            Res: Serialize + 'static,
            F: Fn(Req) -> Result<Res, String> + 'static,
        {
            let expected = expected_method.to_string();
            let handler = Box::new(handler);
            self.mock_service(service_name, move |method, payload| {
                if method != expected {
                    return Err(format!("unknown method \"{method}\""));
                }
                let req: Req = decode(payload).map_err(String::from)?;
                let res = handler(req)?;
                encode(&res).map_err(String::from)
            })
        }

        /// Seeds a virtual file in the mock filesystem.
        pub fn seed_file(&self, path: &str, data: impl Into<Vec<u8>>) -> &Self {
            let bytes = data.into();
            let _ = fs_write_file(path, &bytes);
            self
        }

        /// Reads a file from the mock filesystem.
        pub fn read_file(&self, path: &str) -> Option<Vec<u8>> {
            MOCK_HOST.with(|cell| cell.borrow().files.get(path).cloned())
        }

        /// Seeds explicit [`Stats`] metadata for a virtual path.
        pub fn seed_stat(&self, path: &str, stats: Stats) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().stats.insert(path.to_string(), stats);
            });
            self
        }

        /// Seeds directory entries for a virtual directory path.
        pub fn seed_dir(&self, path: &str, entries: Vec<DirEntry>) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().dirs.insert(path.to_string(), entries);
            });
            self
        }

        /// Returns all `(event_name, raw_payload)` pairs emitted by the guest so far.
        pub fn emitted_events(&self) -> Vec<(String, Vec<u8>)> {
            MOCK_HOST.with(|cell| cell.borrow().emitted.clone())
        }

        /// Decodes all emitted events matching `event_name` as `T`.
        pub fn emitted_events_typed<T: DeserializeOwned>(
            &self,
            event_name: &str,
        ) -> Result<Vec<T>, GuestError> {
            let raw: Vec<Vec<u8>> = MOCK_HOST.with(|cell| {
                cell.borrow()
                    .emitted
                    .iter()
                    .filter(|(name, _)| name == event_name)
                    .map(|(_, payload)| payload.clone())
                    .collect()
            });
            raw.into_iter().map(|bytes| decode(&bytes)).collect()
        }

        /// Clears all captured emitted events.
        pub fn clear_emitted_events(&self) {
            MOCK_HOST.with(|cell| cell.borrow_mut().emitted.clear());
        }

        /// Returns currently active `(subscription_id, event_name)` subscriptions.
        pub fn subscriptions(&self) -> Vec<(u64, String)> {
            MOCK_HOST.with(|cell| {
                cell.borrow()
                    .subscriptions
                    .iter()
                    .map(|(&id, name)| (id, name.clone()))
                    .collect()
            })
        }

        /// Dispatches a synthetic raw `postcard` event to registered guest handlers.
        pub fn dispatch_event(&self, event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
            runtime::dispatch_event(event_name, payload)
        }

        /// Encodes `value` with `postcard` and dispatches it to registered guest handlers.
        pub fn dispatch_event_typed<T: Serialize + ?Sized>(
            &self,
            event_name: &str,
            value: &T,
        ) -> Result<Vec<u8>, String> {
            let bytes = encode(value).map_err(String::from)?;
            runtime::dispatch_event(event_name, &bytes)
        }

        /// Initializes a function-based plugin (`plugin!(Config, apply)`) with a typed config.
        pub fn init_plugin<C, F>(&self, config: &C, apply: F) -> Result<Vec<u8>, String>
        where
            C: Serialize + DeserializeOwned,
            F: FnOnce(C) -> Result<(), String>,
        {
            let bytes = encode(config).map_err(String::from)?;
            runtime::init_with_config::<C, F>(&bytes, apply)
        }

        /// Runs all registered `on_dispose` callbacks and clears guest handlers.
        pub fn dispose_plugin(&self) -> Result<(), String> {
            runtime::run_disposers()
        }
    }

    impl Drop for TestHarness {
        fn drop(&mut self) {
            Self::reset_all();
        }
    }
}

pub(crate) use imp::{
    event_emit, event_subscribe, event_unsubscribe, fs_read_dir, fs_read_file, fs_stat,
    fs_write_file, has_service, service_call,
};

#[cfg(not(target_arch = "wasm32"))]
pub use imp::TestHarness;
