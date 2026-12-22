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

    #[cfg(not(feature = "runtime"))]
    const NO_RUNTIME_ERR: &str = "cordis-guest runtime feature is disabled";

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

    pub mod service {
        use super::{String, Vec};

        pub fn call(service_name: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::service_call(service_name, method, payload)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (service_name, method, payload);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn has_service(service_name: &str) -> bool {
            #[cfg(feature = "runtime")]
            {
                crate::host::has_service(service_name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = service_name;
                false
            }
        }
    }

    pub mod events {
        use super::String;

        pub fn emit(event_name: &str, payload: &[u8]) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::event_emit(event_name, payload)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (event_name, payload);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn subscribe(event_name: &str) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::event_subscribe(event_name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = event_name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn unsubscribe(subscription_id: u64) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::event_unsubscribe(subscription_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = subscription_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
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

        pub fn read_file(virtual_path: &str) -> Result<Vec<u8>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_read_file(virtual_path)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = virtual_path;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn write_file(virtual_path: &str, data: &[u8]) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_write_file(virtual_path, data)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (virtual_path, data);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn stat(virtual_path: &str) -> Result<Stats, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_fs_stat(virtual_path)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = virtual_path;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn read_dir(virtual_path: &str) -> Result<Vec<DirEntry>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_fs_read_dir(virtual_path)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = virtual_path;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn mkdir(virtual_path: &str, recursive: bool) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_mkdir(virtual_path, recursive)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (virtual_path, recursive);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn remove(virtual_path: &str, recursive: bool, force: bool) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_remove(virtual_path, recursive, force)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (virtual_path, recursive, force);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn rename(from_path: &str, to_path: &str) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_rename(from_path, to_path)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (from_path, to_path);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn watch(virtual_path: &str, event_name: &str) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_watch(virtual_path, event_name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (virtual_path, event_name);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn unwatch(watch_id: u64) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::fs_unwatch(watch_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = watch_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod http {
        use super::{String, Vec};

        pub type Header = super::types::Header;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct HttpRequest {
            pub method: String,
            pub url: String,
            pub headers: Vec<Header>,
            pub body: Vec<u8>,
            pub timeout_ms: Option<u64>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct HttpResponse {
            pub status: u16,
            pub headers: Vec<Header>,
            pub body: Vec<u8>,
        }

        pub fn request(req: &HttpRequest) -> Result<HttpResponse, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_http_request(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod timer {
        use super::{String, Vec};

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ScheduleTimerRequest {
            pub delay_ms: u64,
            pub event_name: String,
            pub payload: Vec<u8>,
            pub repeat: bool,
        }

        pub fn schedule(req: &ScheduleTimerRequest) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_schedule(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn cancel(timer_id: u64) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_cancel(timer_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = timer_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod logger {
        use super::{String, Vec};

        pub type KeyValue = super::types::KeyValue;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum LogLevel {
            Error,
            Warn,
            Info,
            Debug,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct LogEntry {
            pub level: LogLevel,
            pub target: String,
            pub message: String,
            pub fields: Vec<KeyValue>,
        }

        pub fn log(entry: &LogEntry) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_logger_log(entry)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = entry;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod env {
        use super::{String, Vec};

        pub fn get(key: &str) -> Result<Option<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_env_get(key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = key;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_keys() -> Result<Vec<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_env_list_keys()
            }
            #[cfg(not(feature = "runtime"))]
            {
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod server {
        use super::String;

        pub fn register_route(method: &str, path: &str, event_name: &str) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_server_register_route(method, path, event_name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (method, path, event_name);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn unregister_route(route_id: u64) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_server_unregister_route(route_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = route_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod ssr {
        use super::{String, Vec};

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct MetaElement {
            pub name: String,
            pub content: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct LinkElement {
            pub rel: String,
            pub href: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum HeadElement {
            Meta(MetaElement),
            Link(LinkElement),
            Style(String),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum FragmentBody {
            Text(String),
            Markup(String),
            Error(String),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderFragmentRequest {
            pub fragment: String,
            pub path: String,
            pub props: Vec<u8>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderFragmentResponse {
            pub head: Vec<HeadElement>,
            pub body: FragmentBody,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderTemplateRequest {
            pub template_id: String,
            pub props: Vec<u8>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderTemplateResponse {
            pub html: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum SlotProviderSource {
            Text(String),
            Event(String),
        }

        pub fn render_fragment(
            req: &RenderFragmentRequest,
        ) -> Result<RenderFragmentResponse, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_render_fragment(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn register_head_hook(event_name: &str, priority: i32) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_register_head_hook(event_name, priority)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (event_name, priority);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn unregister_head_hook(hook_id: u64) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_unregister_head_hook(hook_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = hook_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn render_template(
            req: &RenderTemplateRequest,
        ) -> Result<RenderTemplateResponse, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_render_template(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn register_slot_provider(
            slot_name: &str,
            source: &SlotProviderSource,
            priority: i32,
        ) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_register_slot_provider(slot_name, source, priority)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (slot_name, source, priority);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn unregister_slot_provider(slot_id: u64) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_ssr_unregister_slot_provider(slot_id)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = slot_id;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod package_manager {
        use super::{String, Vec};

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct PackageInfo {
            pub name: String,
            pub version: Option<String>,
            pub resolution: String,
            pub local: bool,
            pub realpath: String,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct AgentInfo {
            pub name: String,
            pub version: Option<String>,
        }

        pub fn get(name: &str) -> Result<Option<PackageInfo>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_pm_get(name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_packages() -> Result<Vec<PackageInfo>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_pm_list_packages()
            }
            #[cfg(not(feature = "runtime"))]
            {
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn resolve(specifier: &str, from_dir: Option<&str>) -> Result<Option<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_pm_resolve(specifier, from_dir)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (specifier, from_dir);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn agent() -> Result<AgentInfo, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_pm_agent()
            }
            #[cfg(not(feature = "runtime"))]
            {
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod kv {
        use super::{String, Vec};

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct VersionedValue {
            pub value: Vec<u8>,
            pub version: u64,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct CasResult {
            pub swapped: bool,
            pub version: u64,
        }

        pub fn get(store: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_get(store, key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn set(store: &str, key: &str, value: &[u8]) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_set(store, key, value)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key, value);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn set_with_ttl(
            store: &str,
            key: &str,
            value: &[u8],
            ttl_ms: u64,
        ) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_set_with_ttl(store, key, value, ttl_ms)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key, value, ttl_ms);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn delete(store: &str, key: &str) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_delete(store, key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn exists(store: &str, key: &str) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_exists(store, key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_keys(store: &str) -> Result<Vec<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_list_keys(store)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = store;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_keys_prefix(store: &str, prefix: &str) -> Result<Vec<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_list_keys_prefix(store, prefix)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, prefix);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn increment(
            store: &str,
            key: &str,
            delta: i64,
            ttl_ms: Option<u64>,
        ) -> Result<i64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_increment(store, key, delta, ttl_ms)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key, delta, ttl_ms);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn get_with_version(store: &str, key: &str) -> Result<Option<VersionedValue>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_get_with_version(store, key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn compare_and_swap(
            store: &str,
            key: &str,
            expected_version: Option<u64>,
            value: &[u8],
            ttl_ms: Option<u64>,
        ) -> Result<CasResult, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_compare_and_swap(store, key, expected_version, value, ttl_ms)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, key, expected_version, value, ttl_ms);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }

    pub mod variables {
        use super::{String, Vec};

        pub fn get(key: &str) -> Result<Option<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_variables_get(key)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = key;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_keys() -> Result<Vec<String>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_variables_list_keys()
            }
            #[cfg(not(feature = "runtime"))]
            {
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }
    }
}

#[cfg(not(all(feature = "runtime", target_arch = "wasm32")))]
pub use native_stubs::{
    env, events, fs, http, kv, logger, package_manager, server, service, ssr, timer, types,
    variables,
};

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
