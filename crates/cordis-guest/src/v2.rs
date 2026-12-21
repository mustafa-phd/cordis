//! Typed `cordis:plugin@0.2.0` Component Model guest bindings and helpers.
//!
//! On `wasm32` targets with `feature = "runtime"`, every submodule re-exports the
//! `wit-bindgen`-generated typed interfaces directly from `cordis:plugin@0.2.0` with
//! zero `postcard` serialization or duplicated struct mirrors for built-in capabilities.
//!
//! On native targets (or without `feature = "runtime"`), matching `#![no_std]` + `alloc`
//! types and stub functions are exposed so crates depending on `cordis_guest::v2` compile
//! and type-check cleanly across all targets.

use crate::{ConfigSchema, String, Vec};

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
pub use crate::wit_v2::cordis::plugin::{
    env, events, fs, http, kv, logger, package_manager, server, service, ssr, timer, types,
    variables,
};

/// Native fallback types and stubs for `cordis:plugin@0.2.0` on non-`wasm32` targets.
#[cfg(not(all(feature = "runtime", target_arch = "wasm32")))]
mod native_stubs {
    use crate::{String, Vec};

    pub mod types {
        use super::{String, Vec};

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct Header {
            pub name: String,
            pub value: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct KeyValue {
            pub key: String,
            pub value: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ConfigField {
            pub key: String,
            pub node: u32,
        }

        #[derive(Debug, Clone, PartialEq)]
        pub enum ConfigValue {
            NullVal,
            BoolVal(bool),
            IntVal(i64),
            FloatVal(f64),
            StringVal(String),
            ArrayVal(Vec<u32>),
            ObjectVal(Vec<ConfigField>),
        }

        #[derive(Debug, Clone, PartialEq)]
        pub struct ConfigEntry {
            pub key: String,
            pub value: ConfigValue,
            pub nodes: Vec<ConfigValue>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct HttpRequestEnvelope {
            pub method: String,
            pub url: String,
            pub path: String,
            pub query: Vec<KeyValue>,
            pub headers: Vec<Header>,
            pub params: Vec<KeyValue>,
            pub body: Vec<u8>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct HttpResponseEnvelope {
            pub status: u16,
            pub status_text: String,
            pub headers: Vec<Header>,
            pub body: Vec<u8>,
        }
    }

    pub mod fs {
        use super::{String, Vec};

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum EntryType {
            File,
            Directory,
            Symlink,
            Other,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct Stats {
            pub entry_type: EntryType,
            pub size: u64,
            pub mtime_ms: i64,
            pub mode: Option<u32>,
            pub ino: Option<u64>,
            pub dev: Option<u64>,
            pub version: Option<String>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct DirEntry {
            pub name: String,
            pub entry_type: EntryType,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum WatchEventKind {
            Create,
            Modify,
            Remove,
            Any,
            CreateDir,
            RemoveDir,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct WatchEvent {
            pub path: String,
            pub kind: WatchEventKind,
        }

        pub fn read_file(_virtual_path: &str) -> Result<Vec<u8>, String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn write_file(_virtual_path: &str, _data: &[u8]) -> Result<(), String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn stat(_virtual_path: &str) -> Result<Stats, String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn read_dir(_virtual_path: &str) -> Result<Vec<DirEntry>, String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn mkdir(_virtual_path: &str, _recursive: bool) -> Result<(), String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn remove(_virtual_path: &str, _recursive: bool, _force: bool) -> Result<(), String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn rename(_from_path: &str, _to_path: &str) -> Result<(), String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn watch(_virtual_path: &str, _event_name: &str) -> Result<u64, String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }

        pub fn unwatch(_watch_id: u64) -> Result<(), String> {
            Err(String::from(
                "cordis:plugin@0.2.0 host requires wasm32 runtime",
            ))
        }
    }
}

#[cfg(not(all(feature = "runtime", target_arch = "wasm32")))]
pub use native_stubs::{fs, types};

/// Trait-based lifecycle interface for typed `cordis:plugin@0.2.0` WASM plugins exported via
/// [`crate::export_plugin_v2!`].
pub trait CordisPluginV2 {
    /// Optionally declares a typed configuration schema validated by the host before `init`.
    fn schema() -> Option<ConfigSchema> {
        None
    }

    /// Initializes the plugin with typed declarative configuration entries (no `postcard` decode).
    fn init(config: Vec<types::ConfigEntry>) -> Result<Vec<u8>, String>;

    /// Handles an incoming custom binary event payload.
    fn on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let _ = (event_name, payload);
        Ok(Vec::new())
    }

    /// Handles an incoming typed HTTP request routed via `cordis:plugin/server@0.2.0`.
    fn on_http_request(
        event_name: &str,
        request: types::HttpRequestEnvelope,
    ) -> Result<types::HttpResponseEnvelope, String> {
        let _ = (event_name, request);
        Ok(types::HttpResponseEnvelope {
            status: 404,
            status_text: String::from("Not Found"),
            headers: Vec::new(),
            body: Vec::new(),
        })
    }

    /// Handles an incoming typed filesystem watch event routed via `cordis:plugin/fs@0.2.0`.
    fn on_fs_watch(event_name: &str, event: fs::WatchEvent) -> Result<(), String> {
        let _ = (event_name, event);
        Ok(())
    }

    /// Cleans up plugin state before the Wasmtime store is dropped.
    fn dispose() -> Result<(), String> {
        Ok(())
    }
}

/// Looks up a top-level typed configuration entry by key.
pub fn find_config_entry<'a>(
    entries: &'a [types::ConfigEntry],
    key: &str,
) -> Option<&'a types::ConfigEntry> {
    entries.iter().find(|entry| entry.key == key)
}

#[doc(hidden)]
pub fn __schema_trait_plugin_v2<P: CordisPluginV2>() -> Result<Vec<u8>, String> {
    match P::schema() {
        Some(schema) => crate::codec::encode(&schema).map_err(String::from),
        None => Ok(Vec::new()),
    }
}
