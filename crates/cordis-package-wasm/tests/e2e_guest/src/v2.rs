use std::cell::RefCell;

use cordis_package_sdk::v2::types::{
    ConfigValue, Header, HttpRequestEnvelope, HttpResponseEnvelope,
};
use cordis_package_sdk::v2::{self, CordisPluginV2};
use cordis_package_sdk::{ConfigFieldType, ConfigSchema, export_plugin_v2};

thread_local! {
    static WATCH_EVENTS: RefCell<Vec<(String, String, &'static str)>> =
        const { RefCell::new(Vec::new()) };
}

struct E2ePluginV2;

fn watch_kind_str(kind: v2::fs::WatchEventKind) -> &'static str {
    match kind {
        v2::fs::WatchEventKind::Create => "create",
        v2::fs::WatchEventKind::Modify => "modify",
        v2::fs::WatchEventKind::Remove => "remove",
        v2::fs::WatchEventKind::Any => "any",
        v2::fs::WatchEventKind::CreateDir => "create-dir",
        v2::fs::WatchEventKind::RemoveDir => "remove-dir",
    }
}

fn format_config_value(value: &ConfigValue, nodes: &[ConfigValue]) -> String {
    match value {
        ConfigValue::NullVal => "null".to_owned(),
        ConfigValue::BoolVal(b) => b.to_string(),
        ConfigValue::IntVal(i) => i.to_string(),
        ConfigValue::FloatVal(f) => f.to_string(),
        ConfigValue::StringVal(s) => s.clone(),
        ConfigValue::ArrayVal(indices) => {
            let parts: Vec<String> = indices
                .iter()
                .filter_map(|&idx| nodes.get(idx as usize))
                .map(|node| format_config_value(node, nodes))
                .collect();
            format!("[{}]", parts.join(","))
        }
        ConfigValue::ObjectVal(fields) => {
            let parts: Vec<String> = fields
                .iter()
                .filter_map(|f| {
                    nodes
                        .get(f.node as usize)
                        .map(|node| format!("{}={}", f.key, format_config_value(node, nodes)))
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

impl CordisPluginV2 for E2ePluginV2 {
    type Config = v2::RawConfig;

    fn schema() -> Option<ConfigSchema> {
        Some(
            ConfigSchema::new()
                .with_field("greeting", ConfigFieldType::String, false)
                .with_field("retries", ConfigFieldType::Int, false)
                .with_field("mount_route", ConfigFieldType::String, false),
        )
    }

    fn init(config: v2::RawConfig) -> Result<Vec<u8>, String> {
        let mut summary_parts = Vec::with_capacity(config.len());
        let mut mount_route: Option<String> = None;

        for entry in config.entries() {
            let formatted = format_config_value(&entry.value, &entry.nodes);
            if entry.key == "mount_route"
                && let ConfigValue::StringVal(path) = &entry.value
            {
                mount_route = Some(path.clone());
            }
            summary_parts.push(format!("{}={formatted}", entry.key));
        }

        if let Some(path) = mount_route {
            let _ = v2::server::register_route("GET", &path, "http:v2_item")?;
        }

        Ok(summary_parts.join(";").into_bytes())
    }

    fn on_http_request(
        event_name: &str,
        request: HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, String> {
        let id = request
            .params
            .iter()
            .find(|kv| kv.key == "id")
            .map(|kv| kv.value.as_str())
            .unwrap_or("none");
        let body = format!(
            "v2:{event_name}:{} {} id={id} body={}",
            request.method,
            request.path,
            String::from_utf8_lossy(&request.body)
        );
        Ok(HttpResponseEnvelope {
            status: 200,
            status_text: "OK".to_owned(),
            headers: vec![Header {
                name: "x-cordis-abi".to_owned(),
                value: "0.2.0".to_owned(),
            }],
            body: body.into_bytes(),
        })
    }

    fn on_fs_watch(event_name: &str, event: v2::fs::WatchEvent) -> Result<(), String> {
        WATCH_EVENTS.with(|slot| {
            slot.borrow_mut().push((
                event_name.to_owned(),
                event.path,
                watch_kind_str(event.kind),
            ));
        });
        Ok(())
    }

    fn on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        match event_name {
            "cmd:fs_workflow" => {
                v2::fs::mkdir("v2work/nested", true)?;
                v2::fs::write_file("v2work/nested/draft.txt", b"typed-v2-fs")?;
                v2::fs::rename("v2work/nested/draft.txt", "v2work/nested/final.txt")?;
                let content = v2::fs::read_file("v2work/nested/final.txt")?;
                let meta = v2::fs::stat("v2work/nested/final.txt")?;
                let entries = v2::fs::read_dir("v2work/nested")?;
                let names: Vec<String> = entries
                    .into_iter()
                    .map(|e| format!("{}:{:?}", e.name, e.entry_type))
                    .collect();
                v2::fs::remove("v2work/nested/final.txt", false, false)?;
                let still_exists = v2::fs::stat("v2work/nested/final.txt").is_ok();
                v2::fs::remove("v2work", true, false)?;
                Ok(format!(
                    "content={};size={};type={:?};entries={};exists={still_exists}",
                    String::from_utf8_lossy(&content),
                    meta.size,
                    meta.entry_type,
                    names.join(",")
                )
                .into_bytes())
            }
            "cmd:fs_write" => {
                v2::fs::write_file("oversized.bin", payload)?;
                Ok(b"ok".to_vec())
            }
            "cmd:fs_watch" => {
                let id = v2::fs::watch(".", "fs:watch")?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:fs_unwatch" => {
                let id_str = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id: u64 = id_str
                    .parse()
                    .map_err(|e: core::num::ParseIntError| e.to_string())?;
                v2::fs::unwatch(id)?;
                Ok(b"ok".to_vec())
            }
            "cmd:take_watch_events" => {
                let events = WATCH_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
                let lines: Vec<String> = events
                    .into_iter()
                    .map(|(ev, path, kind)| format!("{ev}:{kind}:{path}"))
                    .collect();
                Ok(lines.join("\n").into_bytes())
            }
            "cmd:logger" => {
                let msg = String::from_utf8_lossy(payload).into_owned();
                v2::logger::log(&v2::logger::LogEntry {
                    level: v2::logger::LogLevel::Info,
                    target: "e2e_v2".to_owned(),
                    message: msg,
                    fields: vec![v2::types::KeyValue {
                        key: "abi".to_owned(),
                        value: "0.2.0".to_owned(),
                    }],
                })?;
                Ok(b"logged".to_vec())
            }
            "cmd:env_get" => {
                let key = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let val = v2::env::get(key)?;
                Ok(val.unwrap_or_default().into_bytes())
            }
            "cmd:env_list" => {
                let keys = v2::env::list_keys()?;
                Ok(keys.join(",").into_bytes())
            }
            "cmd:server_register" => {
                let path = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id = v2::server::register_route("GET", path, "http:v2_item")?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:http_request" => {
                let url = String::from_utf8_lossy(payload).into_owned();
                let resp = v2::http::request(&v2::http::HttpRequest {
                    method: "GET".to_owned(),
                    url,
                    headers: Vec::new(),
                    body: Vec::new(),
                    timeout_ms: Some(1_000),
                })?;
                Ok(format!("{}:{}", resp.status, String::from_utf8_lossy(&resp.body)).into_bytes())
            }
            "cmd:http_request_body" => {
                let resp = v2::http::request(&v2::http::HttpRequest {
                    method: "POST".to_owned(),
                    url: "http://127.0.0.1/test".to_owned(),
                    headers: Vec::new(),
                    body: payload.to_vec(),
                    timeout_ms: Some(1_000),
                })?;
                Ok(format!("{}", resp.status).into_bytes())
            }
            "cmd:timer_schedule" => {
                let id = v2::timer::schedule(&v2::timer::ScheduleTimerRequest {
                    delay_ms: 50,
                    event_name: "timer:tick".to_owned(),
                    payload: payload.to_vec(),
                    repeat: false,
                })?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:kv_set" => {
                v2::kv::set("default", "greeting", payload)?;
                Ok(b"ok".to_vec())
            }
            "cmd:kv_get" => {
                let val = v2::kv::get("default", "greeting")?;
                Ok(val.unwrap_or_default())
            }
            "cmd:variables_get" => {
                let key = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let val = v2::variables::get(key)?;
                Ok(val.unwrap_or_default().into_bytes())
            }
            "cmd:ssr_render_template" => {
                let resp = v2::ssr::render_template(&v2::ssr::RenderTemplateRequest {
                    template_id: "tpl".to_owned(),
                    props: payload.to_vec(),
                })?;
                Ok(resp.html.into_bytes())
            }
            "cmd:pm_get" => {
                let name = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let info = v2::package_manager::get(name)?;
                Ok(info.map(|p| p.name).unwrap_or_default().into_bytes())
            }
            "cmd:service_call" => v2::service::call("custom_svc", "echo", payload),
            "cmd:events_emit" => {
                v2::events::emit("custom:event", payload)?;
                Ok(b"ok".to_vec())
            }
            other => Err(format!("unknown v2 command: {other}")),
        }
    }
}

export_plugin_v2!(E2ePluginV2);
