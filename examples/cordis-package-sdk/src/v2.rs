//! Typed `cordis:plugin@0.2.0` Component Model guest bindings and helpers.
//!
//! On `wasm32` targets with `feature = "runtime"`, every submodule re-exports the
//! `wit-bindgen`-generated typed interfaces directly from `cordis:plugin@0.2.0` with
//! zero `postcard` serialization or duplicated struct mirrors for built-in capabilities.
//!
//! On native targets (or without `feature = "runtime"`), matching `#![no_std]` + `alloc`
//! types and stub functions are exposed so crates depending on `cordis_package_sdk::v2` compile
//! and type-check cleanly across all targets.

use crate::{ConfigSchema, String, Vec};

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
pub use crate::wit_v2::cordis::plugin::{
    env, events, fs, http, kv, logger, server, service, ssr, timer, types, variables,
};

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
pub use crate::wit_v2::exports::cordis::plugin::config_schema;

/// Native fallback types and stubs for `cordis:plugin@0.2.0` on non-`wasm32` targets.
#[cfg(not(all(feature = "runtime", target_arch = "wasm32")))]
mod native_stubs {
    use crate::{String, Vec};

    #[cfg(not(feature = "runtime"))]
    const NO_RUNTIME_ERR: &str = "cordis-package-sdk runtime feature is disabled";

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
            let _ = payload;
            #[cfg(feature = "runtime")]
            {
                Err(alloc::format!(
                    "host service \"{service_name}.{method}\" is only available on wasm32 targets"
                ))
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (service_name, method);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn has_service(service_name: &str) -> bool {
            let _ = service_name;
            false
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

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ConflictPolicy {
            Reject,
            Replace,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct CronSchedule {
            pub expression: String,
            pub utc_offset_secs: i32,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum NamedTimerKind {
            Timeout(u64),
            Interval(u64),
            Cron(CronSchedule),
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct NamedTimerInfo {
            pub name: String,
            pub timer_id: u64,
            pub kind: NamedTimerKind,
            pub next_run_utc_ms: Option<i64>,
            pub paused: bool,
            pub last_run_utc_ms: Option<i64>,
            pub run_count: u64,
            pub skipped_count: u64,
            pub running: bool,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ScheduleCronRequest {
            pub expression: String,
            pub utc_offset_secs: i32,
            pub event_name: String,
            pub payload: Vec<u8>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ScheduleNamedTimerRequest {
            pub name: String,
            pub kind: NamedTimerKind,
            pub policy: ConflictPolicy,
            pub event_name: String,
            pub payload: Vec<u8>,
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

        pub fn schedule_cron(req: &ScheduleCronRequest) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_schedule_cron(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn schedule_named(req: &ScheduleNamedTimerRequest) -> Result<u64, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_schedule_named(req)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = req;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn pause_named(name: &str) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_pause_named(name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn resume_named(name: &str) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_resume_named(name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn cancel_named(name: &str) -> Result<bool, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_cancel_named(name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn get_named(name: &str) -> Result<Option<NamedTimerInfo>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_get_named(name)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = name;
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn list_named() -> Result<Vec<NamedTimerInfo>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_timer_list_named()
            }
            #[cfg(not(feature = "runtime"))]
            {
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

        pub type ConfigEntry = super::types::ConfigEntry;

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct PageInfo {
            pub path: String,
            pub title: String,
        }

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

        #[derive(Debug, Clone, PartialEq)]
        pub struct RenderFragmentRequest {
            pub fragment: String,
            pub path: String,
            pub props: Vec<ConfigEntry>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct RenderFragmentResponse {
            pub head: Vec<HeadElement>,
            pub body: FragmentBody,
        }

        #[derive(Debug, Clone, PartialEq)]
        pub struct RenderTemplateRequest {
            pub template_id: String,
            pub props: Vec<ConfigEntry>,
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

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ListKeysPageResult {
            pub keys: Vec<String>,
            pub list_complete: bool,
            pub cursor: Option<String>,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct SetManyEntry {
            pub key: String,
            pub value: Vec<u8>,
            pub ttl_ms: Option<u64>,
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

        pub fn list_keys_page(
            store: &str,
            prefix: Option<&str>,
            cursor: Option<&str>,
            limit: Option<u32>,
        ) -> Result<ListKeysPageResult, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_list_keys_page(store, prefix, cursor, limit)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, prefix, cursor, limit);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn get_many(store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_get_many(store, keys)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, keys);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn set_many(store: &str, entries: &[SetManyEntry]) -> Result<(), String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_set_many(store, entries)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, entries);
                Err(String::from(super::NO_RUNTIME_ERR))
            }
        }

        pub fn delete_many(store: &str, keys: &[String]) -> Result<Vec<bool>, String> {
            #[cfg(feature = "runtime")]
            {
                crate::host::v2_kv_delete_many(store, keys)
            }
            #[cfg(not(feature = "runtime"))]
            {
                let _ = (store, keys);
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

    pub mod config_schema {
        use super::{String, Vec};

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ConfigFieldType {
            StringType,
            IntType,
            FloatType,
            NumberType,
            BoolType,
            ArrayType,
            ObjectType,
            AnyType,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ConfigFieldSchema {
            pub name: String,
            pub field_type: ConfigFieldType,
            pub required: bool,
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct ConfigSchema {
            pub fields: Vec<ConfigFieldSchema>,
            pub strict: bool,
        }
    }
}

#[cfg(not(all(feature = "runtime", target_arch = "wasm32")))]
pub use native_stubs::{
    config_schema, env, events, fs, http, kv, logger, server, service, ssr, timer, types, variables,
};

impl types::HttpRequestEnvelope {
    /// Returns the first header value matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    }

    /// Returns the first query parameter value matching `key`.
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|kv| kv.key == key)
            .map(|kv| kv.value.as_str())
    }

    /// Returns the named route parameter value matching `key`.
    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|kv| kv.key == key)
            .map(|kv| kv.value.as_str())
    }

    /// Interprets the raw request body bytes as a UTF-8 string slice.
    pub fn body_str(&self) -> Result<&str, core::str::Utf8Error> {
        core::str::from_utf8(&self.body)
    }

    /// Decodes the request body from binary `postcard` bytes bounded by
    /// [`crate::DEFAULT_MAX_WIRE_PAYLOAD_BYTES`], rejecting trailing bytes.
    pub fn body_postcard<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::GuestError> {
        self.body_postcard_bounded(crate::DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
    }

    /// Decodes the request body from binary `postcard` bytes bounded by `max_bytes`,
    /// rejecting trailing bytes.
    pub fn body_postcard_bounded<T: serde::de::DeserializeOwned>(
        &self,
        max_bytes: usize,
    ) -> Result<T, crate::GuestError> {
        crate::codec::decode_bounded(&self.body, max_bytes)
    }
}

impl types::HttpResponseEnvelope {
    /// Constructs a response with an explicit status code, `application/x-postcard`
    /// content type, and raw body bytes.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: alloc::vec![types::Header {
                name: String::from("content-type"),
                value: String::from(crate::POSTCARD_CONTENT_TYPE),
            }],
            body,
        }
    }

    /// Constructs a `200 OK` response carrying a bounded `postcard`-encoded value.
    pub fn ok_postcard<T: serde::Serialize + ?Sized>(value: &T) -> Result<Self, crate::GuestError> {
        Ok(Self {
            status: 200,
            status_text: String::new(),
            headers: alloc::vec![types::Header {
                name: String::from("content-type"),
                value: String::from(crate::POSTCARD_CONTENT_TYPE),
            }],
            body: crate::codec::encode(value)?,
        })
    }

    /// Creates a `200 OK` UTF-8 text response envelope.
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            status_text: String::new(),
            headers: alloc::vec![types::Header {
                name: String::from("content-type"),
                value: String::from("text/plain;charset=UTF-8"),
            }],
            body: body.into().into_bytes(),
        }
    }

    /// Creates a `200 OK` binary response envelope with `application/octet-stream` content type.
    pub fn bytes(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            status_text: String::new(),
            headers: alloc::vec![types::Header {
                name: String::from("content-type"),
                value: String::from("application/octet-stream"),
            }],
            body: body.into(),
        }
    }

    /// Creates a response envelope with the given status code and empty headers and body.
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Creates a `404 Not Found` response envelope with empty headers and body.
    pub fn not_found() -> Self {
        Self {
            status: 404,
            status_text: String::from("Not Found"),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Creates a response envelope with the given status and raw body bytes (without default headers).
    pub fn with_status(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Vec::new(),
            body,
        }
    }

    /// Sets the HTTP status reason phrase on this response envelope.
    pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
        self.status_text = status_text.into();
        self
    }

    /// Appends a response header to this envelope.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push(types::Header {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    /// Sets or replaces the `content-type` response header (matched ASCII case-insensitively).
    pub fn content_type(mut self, value: impl Into<String>) -> Self {
        let value = value.into();
        if let Some(existing) = self
            .headers
            .iter_mut()
            .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        {
            existing.value = value;
        } else {
            self.headers.push(types::Header {
                name: String::from("content-type"),
                value,
            });
        }
        self
    }

    /// Encodes `value` into bounded `postcard` bytes as the response body and sets
    /// `content-type` to `application/x-postcard`.
    pub fn postcard_body<T: serde::Serialize + ?Sized>(
        mut self,
        value: &T,
    ) -> Result<Self, crate::GuestError> {
        self.body = crate::codec::encode(value)?;
        Ok(self.content_type(crate::POSTCARD_CONTENT_TYPE))
    }
}

/// Default event name prefix used for `0.2.0` HTTP routes (`http:route:<METHOD> <path>`).
pub const HTTP_ROUTE_EVENT_PREFIX: &str = "http:route:";

/// Formats the canonical `0.2.0` HTTP route event name (`http:route:<METHOD> <path>`).
pub fn route_event_name(method: &str, path: &str) -> String {
    crate::format!(
        "{HTTP_ROUTE_EVENT_PREFIX}{} {path}",
        method.to_ascii_uppercase()
    )
}

/// Registers an HTTP route with `cordis:plugin/server@0.2.0` and binds `handler` in the O(1)
/// guest HTTP dispatch table under [`route_event_name(method, path)`].
#[cfg(feature = "runtime")]
pub fn route<F>(method: &str, path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    let event_name = route_event_name(method, path);
    route_with_event(method, path, &event_name, handler)
}

/// Registers an HTTP route with `cordis:plugin/server@0.2.0` using an explicit `event_name` and
/// binds `handler` in the O(1) guest HTTP dispatch table.
#[cfg(feature = "runtime")]
pub fn route_with_event<F>(
    method: &str,
    path: &str,
    event_name: &str,
    handler: F,
) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    crate::runtime::register_http_route_v2(method, path, event_name, handler)
}

/// Unregisters a previously registered `0.2.0` HTTP route from both the guest O(1) dispatch table
/// and the host `cordis:plugin/server@0.2.0` service.
#[cfg(feature = "runtime")]
pub fn unregister_route(route_id: u64) -> Result<bool, crate::GuestError> {
    crate::runtime::unregister_http_route_v2(route_id)
}

/// Registers a `GET` HTTP route in the `0.2.0` guest HTTP router.
#[cfg(feature = "runtime")]
pub fn get<F>(path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    route("GET", path, handler)
}

/// Registers a `POST` HTTP route in the `0.2.0` guest HTTP router.
#[cfg(feature = "runtime")]
pub fn post<F>(path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    route("POST", path, handler)
}

/// Registers a `PUT` HTTP route in the `0.2.0` guest HTTP router.
#[cfg(feature = "runtime")]
pub fn put<F>(path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    route("PUT", path, handler)
}

/// Registers a `DELETE` HTTP route in the `0.2.0` guest HTTP router.
#[cfg(feature = "runtime")]
pub fn delete<F>(path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    route("DELETE", path, handler)
}

/// Registers a `PATCH` HTTP route in the `0.2.0` guest HTTP router.
#[cfg(feature = "runtime")]
pub fn patch<F>(path: &str, handler: F) -> Result<u64, crate::GuestError>
where
    F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
        + Send
        + 'static,
{
    route("PATCH", path, handler)
}

#[cfg(feature = "runtime")]
fn join_route_path(prefix: &str, path: &str) -> String {
    let trimmed_prefix = prefix.trim_end_matches('/');
    if trimmed_prefix.is_empty() {
        return String::from(path);
    }
    if path.is_empty() || path == "/" {
        return String::from(trimmed_prefix);
    }
    if path.starts_with('/') {
        crate::format!("{trimmed_prefix}{path}")
    } else {
        crate::format!("{trimmed_prefix}/{path}")
    }
}

/// Lightweight `0.2.0` guest HTTP router builder backed by the runtime O(1) dispatch table.
///
/// Supports an optional path prefix and tracks registered route IDs for grouped cleanup.
#[cfg(feature = "runtime")]
#[derive(Debug, Default)]
pub struct HttpRouter {
    prefix: String,
    route_ids: Vec<u64>,
}

#[cfg(feature = "runtime")]
impl HttpRouter {
    /// Creates a new [`HttpRouter`] with no path prefix.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new [`HttpRouter`] that prepends `prefix` to every registered route path.
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            route_ids: Vec::new(),
        }
    }

    /// Registers an HTTP route for `(method, path)` and records its host-assigned route ID.
    pub fn route<F>(
        &mut self,
        method: &str,
        path: &str,
        handler: F,
    ) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        let full_path = join_route_path(&self.prefix, path);
        let id = route(method, &full_path, handler)?;
        self.route_ids.push(id);
        Ok(id)
    }

    /// Registers an HTTP route with an explicit `event_name` and records its route ID.
    pub fn route_with_event<F>(
        &mut self,
        method: &str,
        path: &str,
        event_name: &str,
        handler: F,
    ) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        let full_path = join_route_path(&self.prefix, path);
        let id = route_with_event(method, &full_path, event_name, handler)?;
        self.route_ids.push(id);
        Ok(id)
    }

    /// Registers a `GET` route under this router.
    pub fn get<F>(&mut self, path: &str, handler: F) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        self.route("GET", path, handler)
    }

    /// Registers a `POST` route under this router.
    pub fn post<F>(&mut self, path: &str, handler: F) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        self.route("POST", path, handler)
    }

    /// Registers a `PUT` route under this router.
    pub fn put<F>(&mut self, path: &str, handler: F) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        self.route("PUT", path, handler)
    }

    /// Registers a `DELETE` route under this router.
    pub fn delete<F>(&mut self, path: &str, handler: F) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        self.route("DELETE", path, handler)
    }

    /// Registers a `PATCH` route under this router.
    pub fn patch<F>(&mut self, path: &str, handler: F) -> Result<u64, crate::GuestError>
    where
        F: FnMut(types::HttpRequestEnvelope) -> Result<types::HttpResponseEnvelope, String>
            + Send
            + 'static,
    {
        self.route("PATCH", path, handler)
    }

    /// Unregisters a single route ID and removes it from this router's tracked list.
    pub fn unregister_route(&mut self, route_id: u64) -> Result<bool, crate::GuestError> {
        self.route_ids.retain(|&id| id != route_id);
        unregister_route(route_id)
    }

    /// Returns the slice of route IDs registered through this router.
    pub fn route_ids(&self) -> &[u64] {
        &self.route_ids
    }

    /// Unregisters every route registered through this router and clears its tracked list.
    pub fn unregister_all(&mut self) -> Result<(), crate::GuestError> {
        let ids = core::mem::take(&mut self.route_ids);
        let mut first_err = None;
        for id in ids {
            if let Err(err) = unregister_route(id)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Maximum nesting depth permitted while traversing arena-indexed [`types::ConfigEntry`] trees.
///
/// Prevents stack overflow or infinite loops when decoding cyclic or excessively deep config arenas.
pub const MAX_CONFIG_DEPTH: usize = 32;

/// Subscribes to `event_name` via `cordis:plugin/events@0.2.0` with a typed `postcard` payload
/// handler dispatched in O(1) lookup time by [`CordisPluginV2::on_event`].
#[cfg(feature = "runtime")]
pub fn on<T, F>(event_name: &str, handler: F) -> Result<u64, crate::GuestError>
where
    T: serde::de::DeserializeOwned + 'static,
    F: FnMut(T) + Send + 'static,
{
    crate::runtime::on_v2(event_name, handler)
}

/// Subscribes to `event_name` via `cordis:plugin/events@0.2.0` with a typed request/response
/// handler that returns a `postcard`-encoded `Res` back to the host caller.
#[cfg(feature = "runtime")]
pub fn on_reply<Req, Res, F>(event_name: &str, handler: F) -> Result<u64, crate::GuestError>
where
    Req: serde::de::DeserializeOwned + 'static,
    Res: serde::Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
{
    crate::runtime::on_reply_v2(event_name, handler)
}

/// Removes a previously registered `0.2.0` event subscription in O(1) time via
/// `cordis:plugin/events@0.2.0`.
#[cfg(feature = "runtime")]
pub fn unsubscribe(subscription_id: u64) -> Result<(), crate::GuestError> {
    crate::runtime::unsubscribe_v2(subscription_id)
}

/// Emits a named event with a `postcard`-encoded payload via `cordis:plugin/events@0.2.0`.
#[cfg(feature = "runtime")]
pub fn emit<T: serde::Serialize + ?Sized>(
    event_name: &str,
    value: &T,
) -> Result<(), crate::GuestError> {
    crate::runtime::emit_v2(event_name, value)
}

/// Registers a cleanup callback executed in LIFO order by [`CordisPluginV2::dispose`].
#[cfg(feature = "runtime")]
pub fn on_dispose<F: FnOnce() + Send + 'static>(cleanup: F) {
    crate::runtime::on_dispose(cleanup);
}

/// Decodes a slice of `0.2.0` [`types::ConfigEntry`] items directly into any
/// `serde::de::DeserializeOwned` type using a bounds-checked, depth-bounded `#![no_std]`
/// Serde deserializer.
pub fn decode_config<T: serde::de::DeserializeOwned>(
    entries: &[types::ConfigEntry],
) -> Result<T, crate::GuestError> {
    T::deserialize(ConfigEntriesDeserializer { entries })
}

/// Owned dynamic configuration value node stored inside [`ConfigMap`].
#[cfg(feature = "runtime")]
#[derive(Debug, Clone, PartialEq)]
pub enum ConfigNode {
    /// Null / empty value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// 64-bit signed integer value.
    Int(i64),
    /// 64-bit floating-point value.
    Float(f64),
    /// UTF-8 string value.
    String(String),
    /// Ordered list of child values.
    Array(Vec<ConfigNode>),
    /// Nested O(1) key-value map.
    Object(ConfigMap),
}

#[cfg(feature = "runtime")]
impl ConfigNode {
    /// Returns `true` if this node is [`ConfigNode::Null`].
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns the boolean value if this node is [`ConfigNode::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns the `i64` value if this node is [`ConfigNode::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Returns the `f64` value if this node is [`ConfigNode::Float`] or [`ConfigNode::Int`].
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    /// Returns the string slice if this node is [`ConfigNode::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the child slice if this node is [`ConfigNode::Array`].
    pub fn as_array(&self) -> Option<&[ConfigNode]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the nested [`ConfigMap`] if this node is [`ConfigNode::Object`].
    pub fn as_object(&self) -> Option<&ConfigMap> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

/// O(1) dynamic configuration map backed by `hashbrown::HashMap`.
///
/// Can be used directly as `type Config = v2::ConfigMap;` on [`CordisPluginV2`] when a plugin
/// needs dynamic key access without defining a fixed struct.
#[cfg(feature = "runtime")]
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConfigMap {
    entries: hashbrown::HashMap<String, ConfigNode>,
}

#[cfg(feature = "runtime")]
impl ConfigMap {
    /// Creates an empty [`ConfigMap`].
    pub fn new() -> Self {
        Self {
            entries: hashbrown::HashMap::new(),
        }
    }

    /// Returns the [`ConfigNode`] for `key` in O(1) average time.
    pub fn get(&self, key: &str) -> Option<&ConfigNode> {
        self.entries.get(key)
    }

    /// Returns `true` if `key` exists in this map in O(1) average time.
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    /// Returns the number of entries in this map.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if this map contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over all `(key, value)` pairs in this map.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ConfigNode)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Iterates over all keys in this map.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    /// Looks up a boolean value by `key` in O(1) time.
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(ConfigNode::as_bool)
    }

    /// Looks up an `i64` value by `key` in O(1) time.
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(ConfigNode::as_i64)
    }

    /// Looks up an `f64` value by `key` in O(1) time.
    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(ConfigNode::as_f64)
    }

    /// Looks up a string slice by `key` in O(1) time.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(ConfigNode::as_str)
    }

    /// Looks up an array slice by `key` in O(1) time.
    pub fn get_array(&self, key: &str) -> Option<&[ConfigNode]> {
        self.get(key).and_then(ConfigNode::as_array)
    }

    /// Looks up a nested [`ConfigMap`] by `key` in O(1) time.
    pub fn get_object(&self, key: &str) -> Option<&ConfigMap> {
        self.get(key).and_then(ConfigNode::as_object)
    }
}

#[cfg(feature = "runtime")]
impl<'de> serde::Deserialize<'de> for ConfigNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ConfigNodeVisitor;

        impl<'de> serde::de::Visitor<'de> for ConfigNodeVisitor {
            type Value = ConfigNode;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a Cordis v2 configuration value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(ConfigNode::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(ConfigNode::Int(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                i64::try_from(v)
                    .map(ConfigNode::Int)
                    .map_err(|_| E::custom("unsigned integer overflows i64"))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(ConfigNode::Float(v))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ConfigNode::String(String::from(v)))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(ConfigNode::String(v))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ConfigNode::Null)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(ConfigNode::Null)
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                <ConfigNode as serde::Deserialize>::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(ConfigNode::Array(items))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = hashbrown::HashMap::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((k, v)) = map.next_entry::<String, ConfigNode>()? {
                    entries.insert(k, v);
                }
                Ok(ConfigNode::Object(ConfigMap { entries }))
            }
        }

        deserializer.deserialize_any(ConfigNodeVisitor)
    }
}

#[cfg(feature = "runtime")]
impl<'de> serde::Deserialize<'de> for ConfigMap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ConfigMapVisitor;

        impl<'de> serde::de::Visitor<'de> for ConfigMapVisitor {
            type Value = ConfigMap;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a map of Cordis v2 configuration entries")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = hashbrown::HashMap::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((k, v)) = map.next_entry::<String, ConfigNode>()? {
                    entries.insert(k, v);
                }
                Ok(ConfigMap { entries })
            }
        }

        deserializer.deserialize_map(ConfigMapVisitor)
    }
}

/// Raw `0.2.0` configuration wrapper exposing the underlying [`types::ConfigEntry`] list.
///
/// Use `type Config = v2::RawConfig;` on [`CordisPluginV2`] when a plugin needs direct access
/// to the raw arena-indexed [`types::ConfigEntry`] values while still benefiting from
/// bounds-checked, depth-bounded deserialization validation.
#[derive(Debug, Clone, Default)]
pub struct RawConfig {
    /// Raw top-level configuration entries in received order.
    pub entries: Vec<types::ConfigEntry>,
}

impl RawConfig {
    /// Returns the underlying slice of [`types::ConfigEntry`] values.
    pub fn entries(&self) -> &[types::ConfigEntry] {
        &self.entries
    }

    /// Consumes this wrapper and returns the owned `Vec<types::ConfigEntry>`.
    pub fn into_entries(self) -> Vec<types::ConfigEntry> {
        self.entries
    }

    /// Looks up a top-level entry by key.
    pub fn get(&self, key: &str) -> Option<&types::ConfigEntry> {
        find_config_entry(&self.entries, key)
    }

    /// Returns the number of top-level entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if there are no top-level entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Decodes the raw entries into a typed `serde::de::DeserializeOwned` value.
    pub fn decode<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::GuestError> {
        decode_config(&self.entries)
    }
}

struct RawConfigTree {
    value: types::ConfigValue,
    nodes: Vec<types::ConfigValue>,
}

impl RawConfigTree {
    fn append_child(&mut self, child: RawConfigTree) -> Result<u32, &'static str> {
        let base = self.nodes.len();
        let node_idx = u32::try_from(base).map_err(|_| "config arena exceeds u32 capacity")?;
        let offset = u32::try_from(base + 1).map_err(|_| "config arena exceeds u32 capacity")?;
        let shifted_root = shift_config_value_indices(child.value, offset)?;
        self.nodes.push(shifted_root);
        for node in child.nodes {
            self.nodes.push(shift_config_value_indices(node, offset)?);
        }
        Ok(node_idx)
    }
}

fn shift_config_value_indices(
    value: types::ConfigValue,
    offset: u32,
) -> Result<types::ConfigValue, &'static str> {
    match value {
        types::ConfigValue::ArrayVal(mut indices) => {
            for idx in &mut indices {
                *idx = idx
                    .checked_add(offset)
                    .ok_or("config arena index overflow")?;
            }
            Ok(types::ConfigValue::ArrayVal(indices))
        }
        types::ConfigValue::ObjectVal(mut fields) => {
            for field in &mut fields {
                field.node = field
                    .node
                    .checked_add(offset)
                    .ok_or("config arena index overflow")?;
            }
            Ok(types::ConfigValue::ObjectVal(fields))
        }
        scalar => Ok(scalar),
    }
}

impl<'de> serde::Deserialize<'de> for RawConfigTree {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RawTreeVisitor;

        impl<'de> serde::de::Visitor<'de> for RawTreeVisitor {
            type Value = RawConfigTree;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a raw Cordis v2 configuration value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::BoolVal(v),
                    nodes: Vec::new(),
                })
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::IntVal(v),
                    nodes: Vec::new(),
                })
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                let i = i64::try_from(v)
                    .map_err(|_| E::custom("unsigned integer overflows i64 in raw config"))?;
                Ok(RawConfigTree {
                    value: types::ConfigValue::IntVal(i),
                    nodes: Vec::new(),
                })
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::FloatVal(v),
                    nodes: Vec::new(),
                })
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::StringVal(String::from(v)),
                    nodes: Vec::new(),
                })
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::StringVal(v),
                    nodes: Vec::new(),
                })
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::NullVal,
                    nodes: Vec::new(),
                })
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(RawConfigTree {
                    value: types::ConfigValue::NullVal,
                    nodes: Vec::new(),
                })
            }

            fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                <RawConfigTree as serde::Deserialize>::deserialize(deserializer)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut tree = RawConfigTree {
                    value: types::ConfigValue::NullVal,
                    nodes: Vec::new(),
                };
                let mut indices = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(child) = seq.next_element::<RawConfigTree>()? {
                    let idx = tree.append_child(child).map_err(serde::de::Error::custom)?;
                    indices.push(idx);
                }
                tree.value = types::ConfigValue::ArrayVal(indices);
                Ok(tree)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut tree = RawConfigTree {
                    value: types::ConfigValue::NullVal,
                    nodes: Vec::new(),
                };
                let mut fields = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((key, child)) = map.next_entry::<String, RawConfigTree>()? {
                    let node = tree.append_child(child).map_err(serde::de::Error::custom)?;
                    fields.push(types::ConfigField { key, node });
                }
                tree.value = types::ConfigValue::ObjectVal(fields);
                Ok(tree)
            }
        }

        deserializer.deserialize_any(RawTreeVisitor)
    }
}

impl<'de> serde::Deserialize<'de> for RawConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct RawConfigVisitor;

        impl<'de> serde::de::Visitor<'de> for RawConfigVisitor {
            type Value = RawConfig;

            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("a map of raw Cordis v2 configuration entries")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((key, tree)) = map.next_entry::<String, RawConfigTree>()? {
                    entries.push(types::ConfigEntry {
                        key,
                        value: tree.value,
                        nodes: tree.nodes,
                    });
                }
                Ok(RawConfig { entries })
            }
        }

        deserializer.deserialize_map(RawConfigVisitor)
    }
}

// ── #![no_std] Serde Deserializer for &[types::ConfigEntry] ─────────────────

struct ConfigEntriesDeserializer<'de> {
    entries: &'de [types::ConfigEntry],
}

impl<'de> serde::de::Deserializer<'de> for ConfigEntriesDeserializer<'de> {
    type Error = crate::GuestError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_map(EntriesMapAccess {
            entries: self.entries,
            index: 0,
            current: None,
        })
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        if self.entries.is_empty() {
            visitor.visit_unit()
        } else {
            Err(crate::GuestError::ConfigDecode(crate::format!(
                "expected empty config for unit type, found {} entries",
                self.entries.len()
            )))
        }
    }

    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        if self.entries.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf seq tuple tuple_struct map struct enum identifier
    }
}

struct EntriesMapAccess<'de> {
    entries: &'de [types::ConfigEntry],
    index: usize,
    current: Option<&'de types::ConfigEntry>,
}

impl<'de> serde::de::MapAccess<'de> for EntriesMapAccess<'de> {
    type Error = crate::GuestError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: serde::de::DeserializeSeed<'de>,
    {
        let Some(entry) = self.entries.get(self.index) else {
            return Ok(None);
        };
        self.index += 1;
        self.current = Some(entry);
        seed.deserialize(serde::de::IntoDeserializer::into_deserializer(
            entry.key.as_str(),
        ))
        .map(Some)
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let entry = self.current.take().ok_or_else(|| {
            crate::GuestError::ConfigDecode(String::from("map value requested before key"))
        })?;
        seed.deserialize(ConfigValueDeserializer {
            value: &entry.value,
            nodes: &entry.nodes,
            depth: 0,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.entries.len().saturating_sub(self.index))
    }
}

struct ConfigValueDeserializer<'de> {
    value: &'de types::ConfigValue,
    nodes: &'de [types::ConfigValue],
    depth: usize,
}

impl<'de> ConfigValueDeserializer<'de> {
    fn check_next_depth(&self) -> Result<usize, crate::GuestError> {
        let next = self.depth + 1;
        if next > MAX_CONFIG_DEPTH {
            return Err(crate::GuestError::ConfigDecode(crate::format!(
                "config nesting depth exceeds maximum of {MAX_CONFIG_DEPTH}"
            )));
        }
        Ok(next)
    }

    fn lookup_node(&self, idx: u32) -> Result<&'de types::ConfigValue, crate::GuestError> {
        self.nodes.get(idx as usize).ok_or_else(|| {
            crate::GuestError::ConfigDecode(crate::format!(
                "config arena node index {idx} out of bounds (arena len {})",
                self.nodes.len()
            ))
        })
    }
}

macro_rules! deserialize_int_method {
    ($fn_name:ident, $ty:ty, $visit:ident) => {
        fn $fn_name<V>(self, visitor: V) -> Result<V::Value, Self::Error>
        where
            V: serde::de::Visitor<'de>,
        {
            match self.value {
                types::ConfigValue::IntVal(i) => {
                    let converted = <$ty>::try_from(*i).map_err(|_| {
                        crate::GuestError::ConfigDecode(crate::format!(
                            "integer {i} out of range for {}",
                            stringify!($ty)
                        ))
                    })?;
                    visitor.$visit(converted)
                }
                _ => self.deserialize_any(visitor),
            }
        }
    };
}

impl<'de> serde::de::Deserializer<'de> for ConfigValueDeserializer<'de> {
    type Error = crate::GuestError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::NullVal => visitor.visit_unit(),
            types::ConfigValue::BoolVal(b) => visitor.visit_bool(*b),
            types::ConfigValue::IntVal(i) => visitor.visit_i64(*i),
            types::ConfigValue::FloatVal(f) => visitor.visit_f64(*f),
            types::ConfigValue::StringVal(s) => visitor.visit_borrowed_str(s.as_str()),
            types::ConfigValue::ArrayVal(indices) => {
                let next_depth = self.check_next_depth()?;
                visitor.visit_seq(ArraySeqAccess {
                    indices: indices.as_slice(),
                    nodes: self.nodes,
                    pos: 0,
                    depth: next_depth,
                })
            }
            types::ConfigValue::ObjectVal(fields) => {
                let next_depth = self.check_next_depth()?;
                visitor.visit_map(ObjectMapAccess {
                    fields: fields.as_slice(),
                    nodes: self.nodes,
                    pos: 0,
                    current_node: None,
                    depth: next_depth,
                })
            }
        }
    }

    deserialize_int_method!(deserialize_i8, i8, visit_i8);
    deserialize_int_method!(deserialize_i16, i16, visit_i16);
    deserialize_int_method!(deserialize_i32, i32, visit_i32);
    deserialize_int_method!(deserialize_i64, i64, visit_i64);
    deserialize_int_method!(deserialize_i128, i128, visit_i128);
    deserialize_int_method!(deserialize_u8, u8, visit_u8);
    deserialize_int_method!(deserialize_u16, u16, visit_u16);
    deserialize_int_method!(deserialize_u32, u32, visit_u32);
    deserialize_int_method!(deserialize_u64, u64, visit_u64);
    deserialize_int_method!(deserialize_u128, u128, visit_u128);

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::FloatVal(f) => visitor.visit_f32(*f as f32),
            types::ConfigValue::IntVal(i) => visitor.visit_f32(*i as f32),
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::FloatVal(f) => visitor.visit_f64(*f),
            types::ConfigValue::IntVal(i) => visitor.visit_f64(*i as f64),
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::StringVal(s) => {
                let mut chars = s.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) => visitor.visit_char(c),
                    _ => Err(crate::GuestError::ConfigDecode(crate::format!(
                        "expected single-character string, got {:?}",
                        s
                    ))),
                }
            }
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::NullVal => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::NullVal => visitor.visit_unit(),
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_unit_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::StringVal(s) => {
                visitor.visit_enum(serde::de::IntoDeserializer::into_deserializer(s.as_str()))
            }
            types::ConfigValue::ObjectVal(fields) if fields.len() == 1 => {
                let next_depth = self.check_next_depth()?;
                let field = &fields[0];
                let node = self.lookup_node(field.node)?;
                visitor.visit_enum(SingleFieldEnumAccess {
                    variant: field.key.as_str(),
                    value: node,
                    nodes: self.nodes,
                    depth: next_depth,
                })
            }
            _ => Err(crate::GuestError::ConfigDecode(String::from(
                "expected string or single-entry object for enum value",
            ))),
        }
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self.value {
            types::ConfigValue::StringVal(s) => visitor.visit_borrowed_bytes(s.as_bytes()),
            _ => self.deserialize_any(visitor),
        }
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        self.deserialize_bytes(visitor)
    }

    serde::forward_to_deserialize_any! {
        bool str string seq tuple tuple_struct map struct identifier ignored_any
    }
}

struct ArraySeqAccess<'de> {
    indices: &'de [u32],
    nodes: &'de [types::ConfigValue],
    pos: usize,
    depth: usize,
}

impl<'de> serde::de::SeqAccess<'de> for ArraySeqAccess<'de> {
    type Error = crate::GuestError;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: serde::de::DeserializeSeed<'de>,
    {
        let Some(&idx) = self.indices.get(self.pos) else {
            return Ok(None);
        };
        self.pos += 1;
        let node = self.nodes.get(idx as usize).ok_or_else(|| {
            crate::GuestError::ConfigDecode(crate::format!(
                "config arena node index {idx} out of bounds (arena len {})",
                self.nodes.len()
            ))
        })?;
        seed.deserialize(ConfigValueDeserializer {
            value: node,
            nodes: self.nodes,
            depth: self.depth,
        })
        .map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.indices.len().saturating_sub(self.pos))
    }
}

struct ObjectMapAccess<'de> {
    fields: &'de [types::ConfigField],
    nodes: &'de [types::ConfigValue],
    pos: usize,
    current_node: Option<u32>,
    depth: usize,
}

impl<'de> serde::de::MapAccess<'de> for ObjectMapAccess<'de> {
    type Error = crate::GuestError;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: serde::de::DeserializeSeed<'de>,
    {
        let Some(field) = self.fields.get(self.pos) else {
            return Ok(None);
        };
        self.pos += 1;
        self.current_node = Some(field.node);
        seed.deserialize(serde::de::IntoDeserializer::into_deserializer(
            field.key.as_str(),
        ))
        .map(Some)
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let idx = self.current_node.take().ok_or_else(|| {
            crate::GuestError::ConfigDecode(String::from("object value requested before key"))
        })?;
        let node = self.nodes.get(idx as usize).ok_or_else(|| {
            crate::GuestError::ConfigDecode(crate::format!(
                "config arena node index {idx} out of bounds (arena len {})",
                self.nodes.len()
            ))
        })?;
        seed.deserialize(ConfigValueDeserializer {
            value: node,
            nodes: self.nodes,
            depth: self.depth,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.fields.len().saturating_sub(self.pos))
    }
}

struct SingleFieldEnumAccess<'de> {
    variant: &'de str,
    value: &'de types::ConfigValue,
    nodes: &'de [types::ConfigValue],
    depth: usize,
}

impl<'de> serde::de::EnumAccess<'de> for SingleFieldEnumAccess<'de> {
    type Error = crate::GuestError;
    type Variant = SingleFieldVariantAccess<'de>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: serde::de::DeserializeSeed<'de>,
    {
        let variant = seed.deserialize(
            serde::de::IntoDeserializer::<crate::GuestError>::into_deserializer(self.variant),
        )?;
        Ok((
            variant,
            SingleFieldVariantAccess {
                value: self.value,
                nodes: self.nodes,
                depth: self.depth,
            },
        ))
    }
}

struct SingleFieldVariantAccess<'de> {
    value: &'de types::ConfigValue,
    nodes: &'de [types::ConfigValue],
    depth: usize,
}

impl<'de> serde::de::VariantAccess<'de> for SingleFieldVariantAccess<'de> {
    type Error = crate::GuestError;

    fn unit_variant(self) -> Result<(), Self::Error> {
        match self.value {
            types::ConfigValue::NullVal => Ok(()),
            _ => Err(crate::GuestError::ConfigDecode(String::from(
                "expected null for unit enum variant",
            ))),
        }
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: serde::de::DeserializeSeed<'de>,
    {
        seed.deserialize(ConfigValueDeserializer {
            value: self.value,
            nodes: self.nodes,
            depth: self.depth,
        })
    }

    fn tuple_variant<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        serde::de::Deserializer::deserialize_seq(
            ConfigValueDeserializer {
                value: self.value,
                nodes: self.nodes,
                depth: self.depth,
            },
            visitor,
        )
    }

    fn struct_variant<V>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        serde::de::Deserializer::deserialize_map(
            ConfigValueDeserializer {
                value: self.value,
                nodes: self.nodes,
                depth: self.depth,
            },
            visitor,
        )
    }
}

/// Trait-based lifecycle interface for typed `cordis:plugin@0.2.0` WASM plugins exported via
/// [`crate::export_plugin_v2!`].
pub trait CordisPluginV2 {
    /// Plugin configuration decoded directly from `0.2.0` [`types::ConfigEntry`] values during
    /// `lifecycle.init`.
    ///
    /// Use a `#[derive(Deserialize)]` struct for typed config, [`ConfigMap`] for O(1) dynamic
    /// key lookups, or [`RawConfig`] for raw [`types::ConfigEntry`] access.
    type Config: serde::de::DeserializeOwned;

    /// Optionally declares a typed configuration schema validated by the host before `init`.
    fn schema() -> Option<ConfigSchema> {
        None
    }

    /// Initializes the plugin with its decoded configuration.
    fn init(config: Self::Config) -> Result<Vec<u8>, String>;

    /// Handles an incoming custom binary event payload.
    ///
    /// Defaults to dispatching O(1) handlers registered via [`on`] or [`on_reply`].
    fn on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        #[cfg(feature = "runtime")]
        {
            crate::runtime::dispatch_event(event_name, payload)
        }
        #[cfg(not(feature = "runtime"))]
        {
            let _ = (event_name, payload);
            Err(String::from(
                "cordis-package-sdk runtime feature is disabled",
            ))
        }
    }

    /// Handles an incoming typed HTTP request routed via `cordis:plugin/server@0.2.0`.
    ///
    /// Defaults to dispatching O(1) handlers registered via [`route`], [`get`], [`post`], [`put`],
    /// [`delete`], [`patch`], or [`HttpRouter`], returning `404 Not Found` when unregistered or
    /// when `feature = "runtime"` is disabled.
    fn on_http_request(
        event_name: &str,
        request: types::HttpRequestEnvelope,
    ) -> Result<types::HttpResponseEnvelope, String> {
        #[cfg(feature = "runtime")]
        {
            crate::runtime::dispatch_http_request(event_name, request)
        }
        #[cfg(not(feature = "runtime"))]
        {
            let _ = (event_name, request);
            Ok(types::HttpResponseEnvelope::not_found())
        }
    }

    /// Handles an incoming typed filesystem watch event routed via `cordis:plugin/fs@0.2.0`.
    fn on_fs_watch(event_name: &str, event: fs::WatchEvent) -> Result<(), String> {
        let _ = (event_name, event);
        Ok(())
    }

    /// Handles an incoming typed SSR `<head>` hook callback routed via `cordis:plugin/ssr@0.2.0`.
    fn on_ssr_head(event_name: &str, page: ssr::PageInfo) -> Result<Vec<ssr::HeadElement>, String> {
        let _ = (event_name, page);
        Ok(Vec::new())
    }

    /// Handles an incoming typed SSR layout slot callback routed via `cordis:plugin/ssr@0.2.0`.
    fn on_ssr_slot(
        event_name: &str,
        slot_name: &str,
        props: Vec<types::ConfigEntry>,
    ) -> Result<String, String> {
        let _ = (event_name, slot_name, props);
        Ok(String::new())
    }

    /// Cleans up plugin state before the Wasmtime store is dropped.
    ///
    /// Defaults to unsubscribing active `0.2.0` event handlers and running all [`on_dispose`]
    /// callbacks in LIFO order.
    fn dispose() -> Result<(), String> {
        #[cfg(feature = "runtime")]
        {
            crate::runtime::run_disposers_v2()
        }
        #[cfg(not(feature = "runtime"))]
        {
            Ok(())
        }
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
pub fn __init_trait_plugin_v2<P: CordisPluginV2>(
    config: &[types::ConfigEntry],
) -> Result<Vec<u8>, String> {
    let decoded: P::Config = decode_config(config).map_err(String::from)?;
    P::init(decoded)
}

#[doc(hidden)]
pub fn init_with_config<C, F>(config: &[types::ConfigEntry], apply: F) -> Result<Vec<u8>, String>
where
    C: serde::de::DeserializeOwned,
    F: FnOnce(C) -> Result<(), String>,
{
    let decoded: C = decode_config(config).map_err(String::from)?;
    apply(decoded)?;
    Ok(Vec::new())
}

#[doc(hidden)]
pub fn __schema_trait_plugin_v2<P: CordisPluginV2>()
-> Result<Option<config_schema::ConfigSchema>, String> {
    Ok(P::schema().map(|schema| {
        let fields = schema
            .fields
            .into_iter()
            .map(|(name, spec)| {
                let field_type = match spec.field_type {
                    crate::ConfigFieldType::String => config_schema::ConfigFieldType::StringType,
                    crate::ConfigFieldType::Int => config_schema::ConfigFieldType::IntType,
                    crate::ConfigFieldType::Float => config_schema::ConfigFieldType::FloatType,
                    crate::ConfigFieldType::Number => config_schema::ConfigFieldType::NumberType,
                    crate::ConfigFieldType::Bool => config_schema::ConfigFieldType::BoolType,
                    crate::ConfigFieldType::Array => config_schema::ConfigFieldType::ArrayType,
                    crate::ConfigFieldType::Object => config_schema::ConfigFieldType::ObjectType,
                    crate::ConfigFieldType::Any => config_schema::ConfigFieldType::AnyType,
                };
                config_schema::ConfigFieldSchema {
                    name,
                    field_type,
                    required: spec.required,
                }
            })
            .collect();
        config_schema::ConfigSchema {
            fields,
            strict: schema.strict,
        }
    }))
}
