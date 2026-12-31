//! Shared `postcard` wire DTOs and `SERVICE_*` constants for built-in Cordis host services.
pub const SERVICE_FS: &str = "fs";
pub const SERVICE_HTTP: &str = "http";
pub const SERVICE_TIMER: &str = "timer";
pub const SERVICE_LOGGER: &str = "logger";
pub const SERVICE_ENV: &str = "env";
pub const SERVICE_SERVER: &str = "server";
pub const SERVICE_SSR: &str = "ssr";
pub const SERVICE_KV: &str = "kv";
pub const SERVICE_VARIABLES: &str = "variables";
pub const BUILTIN_SERVICES: &[&str] = &[SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES];
pub mod http;
pub mod server;
#[cfg(feature = "ssr")]
pub mod ssr {
  use alloc::string::String;
  use alloc::vec::Vec;
  pub use cordis_ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};
  use serde::{Deserialize, Serialize};
  wire_dto! {
    RenderFragmentRequest { fragment: String, path: String, props: Vec<u8> };
    RenderFragmentResponse { head: Vec<HeadElement>, body: FragmentBody };
    RegisterHeadHookRequest { event_name: String, priority: i32 };
    RenderTemplateResponse { html: String, nonce: Option<String> };
  }
  wire_dto! {
    copy RegisterHeadHookResponse { hook_id: u64 };
    copy RegisterSlotProviderResponse { slot_id: u64 };
    copy RegisterTemplateHelperResponse { helper_id: u64 };
  }
  pub type UnregisterHeadHookRequest = RegisterHeadHookResponse;
  pub type UnregisterHeadHookResponse = super::server::UnregisterRouteResponse;
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum SlotProviderSource {
    Text(String),
    Event(String),
    FragmentEvent(String),
  }
  wire_dto! {
    RenderTemplateRequest { template_id: String, props: Vec<u8> };
    RegisterSlotProviderRequest { slot_name: String, source: SlotProviderSource, priority: i32 };
    RegisterTemplateHelperRequest { helper_name: String, event_name: String };
  }
  pub type UnregisterSlotProviderRequest = RegisterSlotProviderResponse;
  pub type UnregisterSlotProviderResponse = super::server::UnregisterRouteResponse;
  pub type UnregisterTemplateHelperRequest = RegisterTemplateHelperResponse;
  pub type UnregisterTemplateHelperResponse = super::server::UnregisterRouteResponse;
}
pub mod timer {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub enum ConflictPolicy {
    #[default]
    Reject,
    Replace,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub enum NamedTimerKind {
    Timeout { delay_ms: u64 },
    Interval { delay_ms: u64 },
    Cron { expression: String, utc_offset_secs: i32 },
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WireTimerKind {
    After,
    Every,
    Cron,
    Custom,
  }
  wire_dto! {
    copy ScheduleTimerResponse { timer_id: u64 };
    copy CancelTimerResponse { cancelled: bool };
    copy PauseNamedTimerResponse { paused: bool };
    copy ResumeNamedTimerResponse { resumed: bool };
    copy TriggerTimerResponse { triggered: bool };
    copy ActiveTimerCountResponse { count: u64 };
    copy NextRunsRequest { timer_id: u64, count: u32 };
  }
  wire_dto! {
    ScheduleTimerRequest { delay_ms: u64, event_name: String, payload: Vec<u8>, repeat: bool };
    NamedTimerRequest { name: String };
    GetNamedTimerResponse { info: Option<NamedTimerInfo> };
    ListNamedTimersResponse { timers: Vec<NamedTimerInfo> };
    NamedTimerInfo { name: String, timer_id: u64, kind: NamedTimerKind, next_run_utc_ms: Option<i64>, paused: bool, last_run_utc_ms: Option<i64>, run_count: u64, skipped_count: u64, running: bool };
    TimerInfo { timer_id: u64, name: Option<String>, kind: WireTimerKind, active: bool, paused: bool, running: bool, next_run_utc_ms: Option<i64>, previous_run_utc_ms: Option<i64>, runs: u64 };
    GetTimerResponse { info: Option<TimerInfo> };
    ListTimersResponse { timers: Vec<TimerInfo> };
    NextRunsResponse { timestamps_utc_ms: Vec<i64> };
    ScheduleCronRequest { expression: String, utc_offset_secs: i32, event_name: String, payload: Vec<u8> };
    ScheduleNamedTimerRequest { name: String, kind: NamedTimerKind, policy: ConflictPolicy, event_name: String, payload: Vec<u8> };
  }
  pub type CancelTimerRequest = ScheduleTimerResponse;
  pub type TimerIdRequest = ScheduleTimerResponse;
  pub type PauseTimerResponse = PauseNamedTimerResponse;
  pub type ResumeTimerResponse = ResumeNamedTimerResponse;
}
pub mod env {
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};
  wire_dto! {
    EnvGetRequest { key: String };
    EnvGetResponse { value: Option<String> };
    EnvListResponse { keys: Vec<String> };
  }
  wire_dto! {
    copy EnvGetRequestRef<'a> { key: &'a str };
    copy EnvGetResponseRef<'a> { value: Option<&'a str> };
  }
  wire_dto! {
    ser EnvListResponseRef<'a> { keys: &'a [&'a str] };
  }
}
pub mod kv {
  use crate::wire::codec::{BorrowedBytes, BorrowedOptBytes, BorrowedOptBytesSlice, BorrowedStrSlice};
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum KvCasResult {
    Swapped { version: u64 },
    Conflict { current_version: Option<u64> },
  }
  wire_dto! {
    KvGetRequest { store: String, key: String };
    KvSetRequest { store: String, key: String, value: Vec<u8> };
    KvGetResponse { value: Option<Vec<u8>> };
    KvListKeysRequest { store: String };
    KvListKeysPrefixRequest { store: String, prefix: String };
    KvListKeysPageRequest { store: String, prefix: Option<String>, cursor: Option<String>, limit: Option<u32> };
    KvListKeysPageResponse { keys: Vec<String>, next_cursor: Option<String> };
    KvSetWithTtlRequest { store: String, key: String, value: Vec<u8>, ttl_ms: u64 };
    KvIncrementRequest { store: String, key: String, delta: i64, ttl_ms: Option<u64> };
    KvVersionedValue { value: Vec<u8>, version: u64 };
    KvGetVersionedResponse { entry: Option<KvVersionedValue> };
    KvCompareAndSwapRequest { store: String, key: String, expected_version: Option<u64>, value: Vec<u8>, ttl_ms: Option<u64> };
    KvGetManyRequest { store: String, keys: Vec<String> };
    KvGetManyResponse { values: Vec<Option<Vec<u8>>> };
    KvSetEntry { key: String, value: Vec<u8>, ttl_ms: Option<u64> };
    KvSetManyRequest { store: String, entries: Vec<KvSetEntry> };
    KvDeleteManyRequest { store: String, keys: Vec<String> };
  }
  wire_dto! {
    copy KvDeleteResponse { deleted: bool };
    copy KvExistsResponse { exists: bool };
    copy KvIncrementResponse { value: i64 };
    copy KvCompareAndSwapResponse { result: KvCasResult };
    copy KvDeleteManyResponse { deleted: u32 };
  }
  pub type KvDeleteRequest = KvGetRequest;
  pub type KvExistsRequest = KvGetRequest;
  pub type KvGetVersionedRequest = KvGetRequest;
  pub type KvListKeysResponse = super::env::EnvListResponse;
  wire_dto! {
    copy KvGetRequestRef<'a> { store: &'a str, key: &'a str };
    copy KvListKeysRequestRef<'a> { store: &'a str };
    copy KvListKeysPrefixRequestRef<'a> { store: &'a str, prefix: &'a str };
    copy KvListKeysPageRequestRef<'a> { store: &'a str, prefix: Option<&'a str>, cursor: Option<&'a str>, limit: Option<u32> };
    copy KvIncrementRequestRef<'a> { store: &'a str, key: &'a str, delta: i64, ttl_ms: Option<u64> };
  }
  pub type KvDeleteRequestRef<'a> = KvGetRequestRef<'a>;
  pub type KvExistsRequestRef<'a> = KvGetRequestRef<'a>;
  pub type KvGetVersionedRequestRef<'a> = KvGetRequestRef<'a>;
  wire_dto! {
    ser KvSetRequestRef<'a> { store: &'a str, key: &'a str, value: BorrowedBytes<'a> };
    ser KvSetWithTtlRequestRef<'a> { store: &'a str, key: &'a str, value: BorrowedBytes<'a>, ttl_ms: u64 };
    ser KvGetResponseRef<'a> { value: BorrowedOptBytes<'a> };
    ser KvVersionedValueRef<'a> { value: BorrowedBytes<'a>, version: u64 };
    ser KvGetVersionedResponseRef<'a> { entry: Option<KvVersionedValueRef<'a>> };
    ser KvCompareAndSwapRequestRef<'a> { store: &'a str, key: &'a str, expected_version: Option<u64>, value: BorrowedBytes<'a>, ttl_ms: Option<u64> };
  }
  wire_dto! {
    #[serde(bound(serialize = ""))] ser_only KvGetManyResponseRef<'a, T: AsRef<[u8]>> { values: BorrowedOptBytesSlice<'a, T> };
    #[serde(bound(serialize = ""))] ser_only KvGetManyRequestRef<'a, K: AsRef<str>> { store: &'a str, keys: BorrowedStrSlice<'a, K> };
    #[serde(bound(serialize = ""))] ser_only KvDeleteManyRequestRef<'a, K: AsRef<str>> { store: &'a str, keys: BorrowedStrSlice<'a, K> };
    ser_only KvSetManyRequestRef<'a> { store: &'a str, entries: &'a [KvSetEntry] };
  }
}
pub mod logger {
  pub use crate::wire::HostLogLevel;
  use alloc::string::String;
  use alloc::vec::Vec;
  use serde::{Deserialize, Serialize};
  #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
  #[repr(u8)]
  pub enum LogLevel {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
  }
  wire_dto! {
    LogEntry { level: LogLevel, target: String, message: String, fields: Vec<(String, String)> };
  }
  wire_dto! {
    ser_only LogEntryRef<'a, F: Serialize> { level: LogLevel, target: &'a str, message: &'a str, fields: F };
  }
  macro_rules! log_entry_levels {
    ($($fn_name:ident => $lvl:ident),+ $(,)?) => {
      $(pub fn $fn_name(target: impl Into<String>, message: impl Into<String>) -> Self { Self::new(LogLevel::$lvl, target, message) })+
    };
  }
  impl LogEntry {
    pub fn new(level: LogLevel, target: impl Into<String>, message: impl Into<String>) -> Self {
      Self { level, target: target.into(), message: message.into(), fields: Vec::new() }
    }
    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
      self.fields.push((key.into(), value.into()));
      self
    }
    log_entry_levels!(error => Error, warn => Warn, info => Info, debug => Debug, trace => Trace);
    pub fn fields<I: IntoIterator<Item = (K, V)>, K: Into<String>, V: Into<String>>(mut self, fields: I) -> Self {
      self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
      self
    }
  }
}
pub mod variables {
  pub type VariableGetRequest = super::env::EnvGetRequest;
  pub type VariableGetResponse = super::env::EnvGetResponse;
  pub type VariableListKeysResponse = super::env::EnvListResponse;
  pub type VariableGetRequestRef<'a> = super::env::EnvGetRequestRef<'a>;
  pub type VariableGetResponseRef<'a> = super::env::EnvGetResponseRef<'a>;
  pub type VariableListKeysResponseRef<'a> = super::env::EnvListResponseRef<'a>;
}
