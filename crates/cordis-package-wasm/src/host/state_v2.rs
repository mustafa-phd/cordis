use super::rpc::{TypedBridge, WasmRpcService};
use super::state::WasmStoreState;
use super::v2::cordis::plugin as wit_v2;
use super::v2_convert::{
    estimate_wit_config_entries_bytes, from_wit_conflict_policy, from_wit_named_timer_kind,
    to_wit_named_timer_info, wit_config_entries_to_template_props_bytes,
};
use crate::abi::{
    AgentInfoResponse, CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse,
    EnvListResponse, FsWatchEvent, FsWatchEventKind, GetNamedTimerResponse, GetPackageRequest,
    GetPackageResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse,
    KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteRequest, KvDeleteResponse,
    KvExistsRequest, KvExistsResponse, KvGetRequest, KvGetResponse, KvGetWithVersionRequest,
    KvGetWithVersionResponse, KvIncrementRequest, KvIncrementResponse, KvListKeysPrefixRequest,
    KvListKeysRequest, KvListKeysResponse, KvSetRequest, KvSetWithTtlRequest,
    ListNamedTimersResponse, ListPackagesResponse, LogRpcLevel, LogRpcRequest, NamedTimerInfo,
    NamedTimerKind, NamedTimerRequest, PauseNamedTimerResponse, RegisterHeadHookRequest,
    RegisterHeadHookResponse, RegisterRouteRequest, RegisterRouteResponse,
    RegisterSlotProviderRequest, RegisterSlotProviderResponse, RenderFragmentRequest,
    RenderFragmentResponse, RenderTemplateRequest, RenderTemplateResponse, ResolvePackageRequest,
    ResolvePackageResponse, ResumeNamedTimerResponse, SERVICE_ENV, SERVICE_HTTP, SERVICE_KV,
    SERVICE_LOGGER, SERVICE_PACKAGE_MANAGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER,
    SERVICE_VARIABLES, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest,
    ScheduleTimerResponse, SlotProviderSource, SsrFragmentBody, SsrHeadElement,
    UnregisterHeadHookRequest, UnregisterHeadHookResponse, UnregisterRouteRequest,
    UnregisterRouteResponse, UnregisterSlotProviderRequest, UnregisterSlotProviderResponse,
    VariableGetRequest, VariableGetResponse, VariableListKeysResponse, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, decode_postcard, encode_postcard,
};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;

fn convert_entry_type(entry_type: cordis_fs::EntryType) -> wit_v2::fs::EntryType {
    match entry_type {
        cordis_fs::EntryType::File => wit_v2::fs::EntryType::File,
        cordis_fs::EntryType::Directory => wit_v2::fs::EntryType::Directory,
        cordis_fs::EntryType::Symlink => wit_v2::fs::EntryType::Symlink,
        cordis_fs::EntryType::Other => wit_v2::fs::EntryType::Other,
    }
}

pub(crate) fn to_wit_config_value(value: &WasmConfigValue) -> wit_v2::types::ConfigValue {
    match value {
        WasmConfigValue::Null => wit_v2::types::ConfigValue::NullVal,
        WasmConfigValue::Bool(b) => wit_v2::types::ConfigValue::BoolVal(*b),
        WasmConfigValue::Int(i) => wit_v2::types::ConfigValue::IntVal(*i),
        WasmConfigValue::Float(f) => wit_v2::types::ConfigValue::FloatVal(*f),
        WasmConfigValue::String(s) => wit_v2::types::ConfigValue::StringVal(s.clone()),
        WasmConfigValue::Array(indices) => wit_v2::types::ConfigValue::ArrayVal(indices.clone()),
        WasmConfigValue::Object(fields) => wit_v2::types::ConfigValue::ObjectVal(
            fields
                .iter()
                .map(|WasmConfigField { key, node }| wit_v2::types::ConfigField {
                    key: key.clone(),
                    node: *node,
                })
                .collect(),
        ),
    }
}

pub(crate) fn to_wit_config_entries(
    entries: &[WasmConfigEntry],
) -> Vec<wit_v2::types::ConfigEntry> {
    entries
        .iter()
        .map(|entry| wit_v2::types::ConfigEntry {
            key: entry.key.clone(),
            value: to_wit_config_value(&entry.value),
            nodes: entry.nodes.iter().map(to_wit_config_value).collect(),
        })
        .collect()
}

pub(crate) fn to_wit_http_request(req: &HttpRequestEnvelope) -> wit_v2::types::HttpRequestEnvelope {
    wit_v2::types::HttpRequestEnvelope {
        method: req.method.clone(),
        url: req.url.clone(),
        path: req.path.clone(),
        query: req
            .query
            .iter()
            .map(|(k, v)| wit_v2::types::KeyValue {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        headers: req
            .headers
            .iter()
            .map(|(n, v)| wit_v2::types::Header {
                name: n.clone(),
                value: v.clone(),
            })
            .collect(),
        params: req
            .params
            .iter()
            .map(|(k, v)| wit_v2::types::KeyValue {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
        body: req.body.clone(),
    }
}

pub(crate) fn from_wit_http_response(
    resp: wit_v2::types::HttpResponseEnvelope,
) -> HttpResponseEnvelope {
    HttpResponseEnvelope {
        status: resp.status,
        status_text: resp.status_text,
        headers: resp
            .headers
            .into_iter()
            .map(|h| (h.name, h.value))
            .collect(),
        body: resp.body,
    }
}

pub(crate) fn to_wit_watch_event(event: &FsWatchEvent) -> wit_v2::fs::WatchEvent {
    let kind = match event.kind {
        FsWatchEventKind::Create => wit_v2::fs::WatchEventKind::Create,
        FsWatchEventKind::Modify => wit_v2::fs::WatchEventKind::Modify,
        FsWatchEventKind::Remove => wit_v2::fs::WatchEventKind::Remove,
        FsWatchEventKind::Any => wit_v2::fs::WatchEventKind::Any,
        FsWatchEventKind::CreateDir => wit_v2::fs::WatchEventKind::CreateDir,
        FsWatchEventKind::RemoveDir => wit_v2::fs::WatchEventKind::RemoveDir,
    };
    wit_v2::fs::WatchEvent {
        path: event.path.clone(),
        kind,
    }
}

fn estimate_string_list_bytes(items: &[String]) -> usize {
    items
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

fn estimate_named_timer_info_bytes(info: &NamedTimerInfo) -> usize {
    let kind_bytes = match &info.kind {
        NamedTimerKind::Timeout { .. } | NamedTimerKind::Interval { .. } => 8,
        NamedTimerKind::Cron { expression, .. } => expression.len().saturating_add(4),
    };
    info.name
        .len()
        .saturating_add(kind_bytes)
        .saturating_add(32)
}

#[cfg(feature = "package-manager-bridge")]
fn estimate_package_info_bytes(pkg: &crate::abi::PackageInfo) -> usize {
    pkg.name
        .len()
        .saturating_add(pkg.version.as_deref().map_or(0, str::len))
        .saturating_add(pkg.resolution.len())
        .saturating_add(pkg.realpath.len())
        .saturating_add(1)
}

#[cfg(feature = "ssr-bridge")]
fn estimate_render_fragment_response_bytes(resp: &RenderFragmentResponse) -> usize {
    let head_bytes = resp.head.iter().fold(0usize, |acc, el| {
        let len = match el {
            SsrHeadElement::Meta { name, content } => name.len().saturating_add(content.len()),
            SsrHeadElement::Link { rel, href } => rel.len().saturating_add(href.len()),
            SsrHeadElement::Style(css) => css.len(),
        };
        acc.saturating_add(len)
    });
    let body_bytes = match &resp.body {
        SsrFragmentBody::Text(t) => t.len(),
        SsrFragmentBody::Markup(m) => m.len(),
        SsrFragmentBody::Error(e) => e.len(),
    };
    head_bytes.saturating_add(body_bytes)
}

impl WasmStoreState {
    async fn call_resolved_typed_bridge<Req, Resp>(
        &mut self,
        service: &WasmRpcService,
        method: &'static str,
        req: &Req,
    ) -> Result<Resp, String>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let payload = encode_postcard(req).map_err(|err| err.to_string())?;
        self.check_payload_size(payload.len())?;
        let response_bytes = service
            .call_with_arc_context(&self.caller_context, method, payload)
            .await?;
        self.check_payload_size(response_bytes.len())?;
        decode_postcard(&response_bytes).map_err(|err| err.to_string())
    }
}

impl wit_v2::types::Host for WasmStoreState {}

impl wit_v2::service::Host for WasmStoreState {
    async fn call(
        &mut self,
        service_name: String,
        method: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        self.call_service_impl(service_name, &method, payload).await
    }

    async fn has_service(&mut self, service_name: String) -> bool {
        self.has_service_impl(service_name)
    }
}

impl wit_v2::events::Host for WasmStoreState {
    async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.emit_event_impl(event_name, payload)
    }

    async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
        self.subscribe_event_impl(event_name)
    }

    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        self.unsubscribe_event_impl(subscription_id)
    }
}

impl wit_v2::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        self.fs_read_file_impl(virtual_path).await
    }

    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        self.fs_write_file_impl(virtual_path, data).await
    }

    async fn stat(&mut self, virtual_path: String) -> Result<wit_v2::fs::Stats, String> {
        let stats = self.fs_stat_raw_impl(virtual_path).await?;
        Ok(wit_v2::fs::Stats {
            entry_type: convert_entry_type(stats.entry_type),
            size: stats.size,
            mtime_ms: stats.mtime_ms,
            mode: stats.mode,
            ino: stats.ino,
            dev: stats.dev,
            version: stats.version,
        })
    }

    async fn read_dir(
        &mut self,
        virtual_path: String,
    ) -> Result<Vec<wit_v2::fs::DirEntry>, String> {
        let entries = self.fs_read_dir_raw_impl(virtual_path).await?;
        Ok(entries
            .into_iter()
            .map(|entry| wit_v2::fs::DirEntry {
                name: entry.name,
                entry_type: convert_entry_type(entry.entry_type),
            })
            .collect())
    }

    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        self.fs_mkdir_impl(virtual_path, recursive).await
    }

    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        self.fs_remove_impl(virtual_path, recursive, force).await
    }

    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        self.fs_rename_impl(from_path, to_path).await
    }

    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        self.fs_watch_v2_impl(virtual_path, event_name).await
    }

    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.fs_unwatch_impl(watch_id)
    }
}

impl wit_v2::http::Host for WasmStoreState {
    async fn request(
        &mut self,
        req: wit_v2::http::HttpRequest,
    ) -> Result<wit_v2::http::HttpResponse, String> {
        let estimated = req
            .method
            .len()
            .saturating_add(req.url.len())
            .saturating_add(req.body.len())
            .saturating_add(req.headers.iter().fold(0usize, |acc, h| {
                acc.saturating_add(h.name.len())
                    .saturating_add(h.value.len())
            }));
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_HTTP)?;
        let rpc_req = HttpRpcRequest {
            method: req.method,
            url: req.url,
            headers: req.headers.into_iter().map(|h| (h.name, h.value)).collect(),
            body: req.body,
            timeout_ms: req.timeout_ms,
        };
        let resp: HttpRpcResponse =
            if let Some(TypedBridge::Http(handler)) = service.typed_bridge() {
                let resp = handler(Arc::clone(&self.caller_context), rpc_req).await?;
                let resp_bytes = resp.body.len().saturating_add(
                    resp.headers.iter().fold(0usize, |acc, (k, v)| {
                        acc.saturating_add(k.len()).saturating_add(v.len())
                    }),
                );
                self.check_payload_size(resp_bytes)?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "request", &rpc_req)
                    .await?
            };
        Ok(wit_v2::http::HttpResponse {
            status: resp.status,
            headers: resp
                .headers
                .into_iter()
                .map(|(name, value)| wit_v2::types::Header { name, value })
                .collect(),
            body: resp.body,
        })
    }
}

impl wit_v2::timer::Host for WasmStoreState {
    async fn schedule(&mut self, req: wit_v2::timer::ScheduleTimerRequest) -> Result<u64, String> {
        let estimated = req
            .event_name
            .len()
            .saturating_add(req.payload.len())
            .saturating_add(9);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleTimerRequest {
            delay_ms: req.delay_ms,
            event_name: req.event_name,
            payload: req.payload,
            repeat: req.repeat,
        };
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.schedule)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn cancel(&mut self, timer_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.cancel)(&self.caller_context, timer_id);
        }
        let rpc_req = CancelTimerRequest { timer_id };
        let resp: CancelTimerResponse = self
            .call_resolved_typed_bridge(&service, "cancel", &rpc_req)
            .await?;
        Ok(resp.cancelled)
    }

    async fn schedule_cron(
        &mut self,
        req: wit_v2::timer::ScheduleCronRequest,
    ) -> Result<u64, String> {
        let estimated = req
            .expression
            .len()
            .saturating_add(req.event_name.len())
            .saturating_add(req.payload.len())
            .saturating_add(4);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleCronRequest {
            expression: req.expression,
            utc_offset_secs: req.utc_offset_secs,
            event_name: req.event_name,
            payload: req.payload,
        };
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.schedule_cron)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule_cron", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn schedule_named(
        &mut self,
        req: wit_v2::timer::ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        let kind_bytes = match &req.kind {
            wit_v2::timer::NamedTimerKind::Timeout(_)
            | wit_v2::timer::NamedTimerKind::Interval(_) => 8,
            wit_v2::timer::NamedTimerKind::Cron(c) => c.expression.len().saturating_add(4),
        };
        let estimated = req
            .name
            .len()
            .saturating_add(kind_bytes)
            .saturating_add(req.event_name.len())
            .saturating_add(req.payload.len())
            .saturating_add(1);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        let rpc_req = ScheduleNamedTimerRequest {
            name: req.name,
            kind: from_wit_named_timer_kind(req.kind),
            policy: from_wit_conflict_policy(req.policy),
            event_name: req.event_name,
            payload: req.payload,
        };
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.schedule_named)(&self.caller_context, rpc_req);
        }
        let resp: ScheduleTimerResponse = self
            .call_resolved_typed_bridge(&service, "schedule_named", &rpc_req)
            .await?;
        Ok(resp.timer_id)
    }

    async fn pause_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.pause_named)(&self.caller_context, &name);
        }
        let rpc_req = NamedTimerRequest { name };
        let resp: PauseNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "pause_named", &rpc_req)
            .await?;
        Ok(resp.paused)
    }

    async fn resume_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.resume_named)(&self.caller_context, &name);
        }
        let rpc_req = NamedTimerRequest { name };
        let resp: ResumeNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "resume_named", &rpc_req)
            .await?;
        Ok(resp.resumed)
    }

    async fn cancel_named(&mut self, name: String) -> Result<bool, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            return (bridge.cancel_named)(&self.caller_context, &name);
        }
        let rpc_req = NamedTimerRequest { name };
        let resp: CancelTimerResponse = self
            .call_resolved_typed_bridge(&service, "cancel_named", &rpc_req)
            .await?;
        Ok(resp.cancelled)
    }

    async fn get_named(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::timer::NamedTimerInfo>, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            let info = (bridge.get_named)(&self.caller_context, name)?;
            if let Some(ref info) = info {
                self.check_payload_size(estimate_named_timer_info_bytes(info))?;
            }
            return Ok(info.map(to_wit_named_timer_info));
        }
        let rpc_req = NamedTimerRequest { name };
        let resp: GetNamedTimerResponse = self
            .call_resolved_typed_bridge(&service, "get_named", &rpc_req)
            .await?;
        Ok(resp.info.map(to_wit_named_timer_info))
    }

    async fn list_named(&mut self) -> Result<Vec<wit_v2::timer::NamedTimerInfo>, String> {
        let service = self.resolve_service(SERVICE_TIMER)?;
        if let Some(TypedBridge::Timer(bridge)) = service.typed_bridge() {
            let timers = (bridge.list_named)(&self.caller_context)?;
            let resp_bytes = timers.iter().fold(0usize, |acc, info| {
                acc.saturating_add(estimate_named_timer_info_bytes(info))
            });
            self.check_payload_size(resp_bytes)?;
            return Ok(timers.into_iter().map(to_wit_named_timer_info).collect());
        }
        let resp: ListNamedTimersResponse = self
            .call_resolved_typed_bridge(&service, "list_named", &())
            .await?;
        Ok(resp
            .timers
            .into_iter()
            .map(to_wit_named_timer_info)
            .collect())
    }
}

impl wit_v2::logger::Host for WasmStoreState {
    async fn log(&mut self, entry: wit_v2::logger::LogEntry) -> Result<(), String> {
        let estimated = entry
            .target
            .len()
            .saturating_add(entry.message.len())
            .saturating_add(entry.fields.iter().fold(0usize, |acc, kv| {
                acc.saturating_add(kv.key.len())
                    .saturating_add(kv.value.len())
            }));
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_LOGGER)?;
        let level = match entry.level {
            wit_v2::logger::LogLevel::Error => LogRpcLevel::Error,
            wit_v2::logger::LogLevel::Warn => LogRpcLevel::Warn,
            wit_v2::logger::LogLevel::Info => LogRpcLevel::Info,
            wit_v2::logger::LogLevel::Debug => LogRpcLevel::Debug,
        };
        let rpc_req = LogRpcRequest {
            level,
            target: entry.target,
            message: entry.message,
            fields: entry
                .fields
                .into_iter()
                .map(|kv| (kv.key, kv.value))
                .collect(),
        };
        if let Some(TypedBridge::Logger(handler)) = service.typed_bridge() {
            handler(&self.caller_context, rpc_req);
            return Ok(());
        }
        let (): () = self
            .call_resolved_typed_bridge(&service, "log", &rpc_req)
            .await?;
        Ok(())
    }
}

impl wit_v2::env::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        self.check_payload_size(key.len())?;
        let service = self.resolve_service(SERVICE_ENV)?;
        if let Some(TypedBridge::Env(bridge)) = service.typed_bridge() {
            let value = (bridge.get)(&self.caller_context, &key)?;
            if let Some(ref value) = value {
                self.check_payload_size(value.len())?;
            }
            return Ok(value);
        }
        let rpc_req = EnvGetRequest { key };
        let resp: EnvGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &rpc_req)
            .await?;
        Ok(resp.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        let service = self.resolve_service(SERVICE_ENV)?;
        if let Some(TypedBridge::Env(bridge)) = service.typed_bridge() {
            let keys = (bridge.list)(&self.caller_context)?;
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: EnvListResponse = self
            .call_resolved_typed_bridge(&service, "list", &())
            .await?;
        Ok(resp.keys)
    }
}

impl wit_v2::server::Host for WasmStoreState {
    async fn register_route(
        &mut self,
        method: String,
        path: String,
        event_name: String,
    ) -> Result<u64, String> {
        let estimated = method
            .len()
            .saturating_add(path.len())
            .saturating_add(event_name.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_SERVER)?;
        if let Some(TypedBridge::Server(registry)) = service.typed_bridge() {
            return registry.register_validated_for_caller(
                &self.caller_context,
                method,
                path,
                event_name,
            );
        }
        let rpc_req = RegisterRouteRequest {
            method,
            path,
            event_name,
        };
        let resp: RegisterRouteResponse = self
            .call_resolved_typed_bridge(&service, "register_route", &rpc_req)
            .await?;
        Ok(resp.route_id)
    }

    async fn unregister_route(&mut self, route_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SERVER)?;
        if let Some(TypedBridge::Server(registry)) = service.typed_bridge() {
            return registry.unregister_for_caller(&self.caller_context, route_id);
        }
        let rpc_req = UnregisterRouteRequest { route_id };
        let resp: UnregisterRouteResponse = self
            .call_resolved_typed_bridge(&service, "unregister_route", &rpc_req)
            .await?;
        Ok(resp.removed)
    }
}

impl wit_v2::ssr::Host for WasmStoreState {
    async fn render_fragment(
        &mut self,
        req: wit_v2::ssr::RenderFragmentRequest,
    ) -> Result<wit_v2::ssr::RenderFragmentResponse, String> {
        let pre_estimated = req
            .fragment
            .len()
            .saturating_add(req.path.len())
            .saturating_add(estimate_wit_config_entries_bytes(&req.props));
        self.check_payload_size(pre_estimated)?;
        let max_payload_bytes = self.caller_context.max_payload_bytes();
        let props_bytes =
            wit_config_entries_to_template_props_bytes(&req.props, max_payload_bytes)?;
        self.check_payload_size(props_bytes.len())?;
        let post_estimated = req
            .fragment
            .len()
            .saturating_add(req.path.len())
            .saturating_add(props_bytes.len());
        self.check_payload_size(post_estimated)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        let rpc_req = RenderFragmentRequest {
            fragment: req.fragment,
            path: req.path,
            props: props_bytes,
        };
        #[cfg(feature = "ssr-bridge")]
        let resp: RenderFragmentResponse =
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_fragment_typed(rpc_req).await?;
                self.check_payload_size(estimate_render_fragment_response_bytes(&resp))?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "render_fragment", &rpc_req)
                    .await?
            };
        #[cfg(not(feature = "ssr-bridge"))]
        let resp: RenderFragmentResponse = self
            .call_resolved_typed_bridge(&service, "render_fragment", &rpc_req)
            .await?;
        let head = resp
            .head
            .into_iter()
            .map(|el| match el {
                SsrHeadElement::Meta { name, content } => {
                    wit_v2::ssr::HeadElement::Meta(wit_v2::ssr::MetaElement { name, content })
                }
                SsrHeadElement::Link { rel, href } => {
                    wit_v2::ssr::HeadElement::Link(wit_v2::ssr::LinkElement { rel, href })
                }
                SsrHeadElement::Style(css) => wit_v2::ssr::HeadElement::Style(css),
            })
            .collect();
        let body = match resp.body {
            SsrFragmentBody::Text(t) => wit_v2::ssr::FragmentBody::Text(t),
            SsrFragmentBody::Markup(m) => wit_v2::ssr::FragmentBody::Markup(m),
            SsrFragmentBody::Error(e) => wit_v2::ssr::FragmentBody::Error(e),
        };
        Ok(wit_v2::ssr::RenderFragmentResponse { head, body })
    }

    async fn register_head_hook(
        &mut self,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        let estimated = event_name.len().saturating_add(4);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.register_head_hook_for_caller(
                &self.caller_context,
                event_name,
                priority,
            );
        }
        let rpc_req = RegisterHeadHookRequest {
            event_name,
            priority,
        };
        let resp: RegisterHeadHookResponse = self
            .call_resolved_typed_bridge(&service, "register_head_hook", &rpc_req)
            .await?;
        Ok(resp.hook_id)
    }

    async fn unregister_head_hook(&mut self, hook_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.unregister_head_hook_for_caller(&self.caller_context, hook_id);
        }
        let rpc_req = UnregisterHeadHookRequest { hook_id };
        let resp: UnregisterHeadHookResponse = self
            .call_resolved_typed_bridge(&service, "unregister_head_hook", &rpc_req)
            .await?;
        Ok(resp.removed)
    }

    async fn render_template(
        &mut self,
        req: wit_v2::ssr::RenderTemplateRequest,
    ) -> Result<wit_v2::ssr::RenderTemplateResponse, String> {
        let pre_estimated = req
            .template_id
            .len()
            .saturating_add(estimate_wit_config_entries_bytes(&req.props));
        self.check_payload_size(pre_estimated)?;
        let max_payload_bytes = self.caller_context.max_payload_bytes();
        let props_bytes =
            wit_config_entries_to_template_props_bytes(&req.props, max_payload_bytes)?;
        self.check_payload_size(props_bytes.len())?;
        let post_estimated = req.template_id.len().saturating_add(props_bytes.len());
        self.check_payload_size(post_estimated)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        let rpc_req = RenderTemplateRequest {
            template_id: req.template_id,
            props: props_bytes,
        };
        #[cfg(feature = "ssr-bridge")]
        let resp: RenderTemplateResponse =
            if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
                let resp = bridge.render_template_typed(rpc_req).await?;
                self.check_payload_size(resp.html.len())?;
                resp
            } else {
                self.call_resolved_typed_bridge(&service, "render_template", &rpc_req)
                    .await?
            };
        #[cfg(not(feature = "ssr-bridge"))]
        let resp: RenderTemplateResponse = self
            .call_resolved_typed_bridge(&service, "render_template", &rpc_req)
            .await?;
        Ok(wit_v2::ssr::RenderTemplateResponse { html: resp.html })
    }

    async fn register_slot_provider(
        &mut self,
        slot_name: String,
        source: wit_v2::ssr::SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        let (source_len, rpc_source) = match source {
            wit_v2::ssr::SlotProviderSource::Text(t) => (t.len(), SlotProviderSource::Text(t)),
            wit_v2::ssr::SlotProviderSource::Event(e) => (e.len(), SlotProviderSource::Event(e)),
        };
        let estimated = slot_name.len().saturating_add(source_len).saturating_add(4);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.register_slot_provider_for_caller(
                &self.caller_context,
                slot_name,
                rpc_source,
                priority,
            );
        }
        let rpc_req = RegisterSlotProviderRequest {
            slot_name,
            source: rpc_source,
            priority,
        };
        let resp: RegisterSlotProviderResponse = self
            .call_resolved_typed_bridge(&service, "register_slot_provider", &rpc_req)
            .await?;
        Ok(resp.slot_id)
    }

    async fn unregister_slot_provider(&mut self, slot_id: u64) -> Result<bool, String> {
        self.check_payload_size(8)?;
        let service = self.resolve_service(SERVICE_SSR)?;
        #[cfg(feature = "ssr-bridge")]
        if let Some(TypedBridge::Ssr(bridge)) = service.typed_bridge() {
            return bridge.unregister_slot_provider_for_caller(&self.caller_context, slot_id);
        }
        let rpc_req = UnregisterSlotProviderRequest { slot_id };
        let resp: UnregisterSlotProviderResponse = self
            .call_resolved_typed_bridge(&service, "unregister_slot_provider", &rpc_req)
            .await?;
        Ok(resp.removed)
    }
}

impl wit_v2::package_manager::Host for WasmStoreState {
    async fn get(
        &mut self,
        name: String,
    ) -> Result<Option<wit_v2::package_manager::PackageInfo>, String> {
        self.check_payload_size(name.len())?;
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(bridge)) = service.typed_bridge() {
            let pkg = (bridge.get)(name).await?;
            if let Some(ref p) = pkg {
                self.check_payload_size(estimate_package_info_bytes(p))?;
            }
            return Ok(pkg.map(|p| wit_v2::package_manager::PackageInfo {
                name: p.name,
                version: p.version,
                resolution: p.resolution,
                local: p.local,
                realpath: p.realpath,
            }));
        }
        let rpc_req = GetPackageRequest { name };
        let resp: GetPackageResponse = self
            .call_resolved_typed_bridge(&service, "get", &rpc_req)
            .await?;
        Ok(resp.package.map(|p| wit_v2::package_manager::PackageInfo {
            name: p.name,
            version: p.version,
            resolution: p.resolution,
            local: p.local,
            realpath: p.realpath,
        }))
    }

    async fn list_packages(&mut self) -> Result<Vec<wit_v2::package_manager::PackageInfo>, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(bridge)) = service.typed_bridge() {
            let packages = (bridge.list)().await?;
            let resp_bytes = packages.iter().fold(0usize, |acc, p| {
                acc.saturating_add(estimate_package_info_bytes(p))
            });
            self.check_payload_size(resp_bytes)?;
            return Ok(packages
                .into_iter()
                .map(|p| wit_v2::package_manager::PackageInfo {
                    name: p.name,
                    version: p.version,
                    resolution: p.resolution,
                    local: p.local,
                    realpath: p.realpath,
                })
                .collect());
        }
        let resp: ListPackagesResponse = self
            .call_resolved_typed_bridge(&service, "list", &())
            .await?;
        Ok(resp
            .packages
            .into_iter()
            .map(|p| wit_v2::package_manager::PackageInfo {
                name: p.name,
                version: p.version,
                resolution: p.resolution,
                local: p.local,
                realpath: p.realpath,
            })
            .collect())
    }

    async fn resolve(
        &mut self,
        specifier: String,
        from_dir: Option<String>,
    ) -> Result<Option<String>, String> {
        let estimated = specifier
            .len()
            .saturating_add(from_dir.as_ref().map_or(0, String::len));
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(bridge)) = service.typed_bridge() {
            let resolved = (bridge.resolve)(specifier, from_dir).await?;
            if let Some(ref path) = resolved {
                self.check_payload_size(path.len())?;
            }
            return Ok(resolved);
        }
        let rpc_req = ResolvePackageRequest {
            specifier,
            from_dir,
        };
        let resp: ResolvePackageResponse = self
            .call_resolved_typed_bridge(&service, "resolve", &rpc_req)
            .await?;
        Ok(resp.resolved_path)
    }

    async fn agent(&mut self) -> Result<wit_v2::package_manager::AgentInfo, String> {
        let service = self.resolve_service(SERVICE_PACKAGE_MANAGER)?;
        #[cfg(feature = "package-manager-bridge")]
        if let Some(TypedBridge::PackageManager(bridge)) = service.typed_bridge() {
            let resp = (bridge.agent)().await?;
            let resp_bytes = resp
                .name
                .len()
                .saturating_add(resp.version.as_ref().map_or(0, String::len));
            self.check_payload_size(resp_bytes)?;
            return Ok(wit_v2::package_manager::AgentInfo {
                name: resp.name,
                version: resp.version,
            });
        }
        let resp: AgentInfoResponse = self
            .call_resolved_typed_bridge(&service, "agent", &())
            .await?;
        Ok(wit_v2::package_manager::AgentInfo {
            name: resp.name,
            version: resp.version,
        })
    }
}

impl wit_v2::kv::Host for WasmStoreState {
    async fn get(&mut self, store: String, key: String) -> Result<Option<Vec<u8>>, String> {
        let estimated = store.len().saturating_add(key.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let value = kv.get(&store, &key);
            if let Some(ref v) = value {
                self.check_payload_size(v.len())?;
            }
            return Ok(value);
        }
        let rpc_req = KvGetRequest { store, key };
        let resp: KvGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &rpc_req)
            .await?;
        Ok(resp.value)
    }

    async fn set(&mut self, store: String, key: String, value: Vec<u8>) -> Result<(), String> {
        let estimated = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.set(&store, key, value);
        }
        let rpc_req = KvSetRequest { store, key, value };
        let (): () = self
            .call_resolved_typed_bridge(&service, "set", &rpc_req)
            .await?;
        Ok(())
    }

    async fn set_with_ttl(
        &mut self,
        store: String,
        key: String,
        value: Vec<u8>,
        ttl_ms: u64,
    ) -> Result<(), String> {
        let estimated = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(8);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.set_with_ttl(&store, key, value, ttl_ms);
        }
        let rpc_req = KvSetWithTtlRequest {
            store,
            key,
            value,
            ttl_ms,
        };
        let (): () = self
            .call_resolved_typed_bridge(&service, "set_with_ttl", &rpc_req)
            .await?;
        Ok(())
    }

    async fn delete(&mut self, store: String, key: String) -> Result<bool, String> {
        let estimated = store.len().saturating_add(key.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return Ok(kv.delete(&store, &key));
        }
        let rpc_req = KvDeleteRequest { store, key };
        let resp: KvDeleteResponse = self
            .call_resolved_typed_bridge(&service, "delete", &rpc_req)
            .await?;
        Ok(resp.deleted)
    }

    async fn exists(&mut self, store: String, key: String) -> Result<bool, String> {
        let estimated = store.len().saturating_add(key.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return Ok(kv.exists(&store, &key));
        }
        let rpc_req = KvExistsRequest { store, key };
        let resp: KvExistsResponse = self
            .call_resolved_typed_bridge(&service, "exists", &rpc_req)
            .await?;
        Ok(resp.exists)
    }

    async fn list_keys(&mut self, store: String) -> Result<Vec<String>, String> {
        self.check_payload_size(store.len())?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, None);
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let rpc_req = KvListKeysRequest { store };
        let resp: KvListKeysResponse = self
            .call_resolved_typed_bridge(&service, "list_keys", &rpc_req)
            .await?;
        Ok(resp.keys)
    }

    async fn list_keys_prefix(
        &mut self,
        store: String,
        prefix: String,
    ) -> Result<Vec<String>, String> {
        let estimated = store.len().saturating_add(prefix.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let keys = kv.list_keys(&store, Some(prefix.as_str()));
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let rpc_req = KvListKeysPrefixRequest { store, prefix };
        let resp: KvListKeysResponse = self
            .call_resolved_typed_bridge(&service, "list_keys_prefix", &rpc_req)
            .await?;
        Ok(resp.keys)
    }

    async fn increment(
        &mut self,
        store: String,
        key: String,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        let estimated = store.len().saturating_add(key.len()).saturating_add(16);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            return kv.increment(&store, key, delta, ttl_ms);
        }
        let rpc_req = KvIncrementRequest {
            store,
            key,
            delta,
            ttl_ms,
        };
        let resp: KvIncrementResponse = self
            .call_resolved_typed_bridge(&service, "increment", &rpc_req)
            .await?;
        Ok(resp.value)
    }

    async fn get_with_version(
        &mut self,
        store: String,
        key: String,
    ) -> Result<Option<wit_v2::kv::VersionedValue>, String> {
        let estimated = store.len().saturating_add(key.len());
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let entry = kv.get_with_version(&store, &key);
            if let Some(ref e) = entry {
                self.check_payload_size(e.value.len().saturating_add(8))?;
            }
            return Ok(entry.map(|e| wit_v2::kv::VersionedValue {
                value: e.value,
                version: e.version,
            }));
        }
        let rpc_req = KvGetWithVersionRequest { store, key };
        let resp: KvGetWithVersionResponse = self
            .call_resolved_typed_bridge(&service, "get_with_version", &rpc_req)
            .await?;
        Ok(resp.entry.map(|e| wit_v2::kv::VersionedValue {
            value: e.value,
            version: e.version,
        }))
    }

    async fn compare_and_swap(
        &mut self,
        store: String,
        key: String,
        expected_version: Option<u64>,
        value: Vec<u8>,
        ttl_ms: Option<u64>,
    ) -> Result<wit_v2::kv::CasResult, String> {
        let estimated = store
            .len()
            .saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(16);
        self.check_payload_size(estimated)?;
        let service = self.resolve_service(SERVICE_KV)?;
        if let Some(TypedBridge::Kv(kv)) = service.typed_bridge() {
            self.caller_context.check_kv_store(&store)?;
            let resp = kv.compare_and_swap(&store, key, expected_version, value, ttl_ms)?;
            return Ok(wit_v2::kv::CasResult {
                swapped: resp.swapped,
                version: resp.version,
            });
        }
        let rpc_req = KvCompareAndSwapRequest {
            store,
            key,
            expected_version,
            value,
            ttl_ms,
        };
        let resp: KvCompareAndSwapResponse = self
            .call_resolved_typed_bridge(&service, "compare_and_swap", &rpc_req)
            .await?;
        Ok(wit_v2::kv::CasResult {
            swapped: resp.swapped,
            version: resp.version,
        })
    }
}

impl wit_v2::variables::Host for WasmStoreState {
    async fn get(&mut self, key: String) -> Result<Option<String>, String> {
        self.check_payload_size(key.len())?;
        let service = self.resolve_service(SERVICE_VARIABLES)?;
        if let Some(TypedBridge::Variables(store)) = service.typed_bridge() {
            self.caller_context.check_variable(&key)?;
            let value = store.get(self.caller_context.plugin_name(), &key);
            if let Some(ref v) = value {
                self.check_payload_size(v.len())?;
            }
            return Ok(value);
        }
        let rpc_req = VariableGetRequest { key };
        let resp: VariableGetResponse = self
            .call_resolved_typed_bridge(&service, "get", &rpc_req)
            .await?;
        Ok(resp.value)
    }

    async fn list_keys(&mut self) -> Result<Vec<String>, String> {
        let service = self.resolve_service(SERVICE_VARIABLES)?;
        if let Some(TypedBridge::Variables(store)) = service.typed_bridge() {
            let keys = match self.caller_context.allowed_variables() {
                Some(allowed) => {
                    store.keys_for_plugin_allowed(self.caller_context.plugin_name(), allowed)
                }
                None => store.keys_for_plugin(self.caller_context.plugin_name()),
            };
            self.check_payload_size(estimate_string_list_bytes(&keys))?;
            return Ok(keys);
        }
        let resp: VariableListKeysResponse = self
            .call_resolved_typed_bridge(&service, "list_keys", &())
            .await?;
        Ok(resp.keys)
    }
}
