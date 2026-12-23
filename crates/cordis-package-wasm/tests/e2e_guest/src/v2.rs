use std::cell::RefCell;

use cordis_package_sdk::http::HttpResponse as HttpRpcResponse;
use cordis_package_sdk::ssr::{
    FragmentBody as SsrFragmentBody, HeadElement as SsrHeadElement, RenderFragmentResponse,
};
use cordis_package_sdk::v2::types::{
    ConfigEntry, ConfigField, ConfigValue, Header, HttpRequestEnvelope, HttpResponseEnvelope,
};
use cordis_package_sdk::v2::{self, CordisPluginV2};
use cordis_package_sdk::{
    ConfigFieldType, ConfigSchema, decode as decode_postcard, encode as encode_postcard,
    export_plugin_v2,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct FsEscapeRequest {
    op: String,
    path: String,
    target: String,
}

thread_local! {
    static WATCH_EVENTS: RefCell<Vec<(String, String, &'static str)>> =
        const { RefCell::new(Vec::new()) };
    static TIMER_EVENTS: RefCell<Vec<(String, String)>> =
        const { RefCell::new(Vec::new()) };
    static CUSTOM_EVENTS: RefCell<Vec<(String, String)>> =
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
        #[cfg(feature = "v2-strict-schema")]
        {
            Some(
                ConfigSchema::new()
                    .with_field("api_key", ConfigFieldType::String, true)
                    .with_field("retries", ConfigFieldType::Int, false)
                    .with_strict(true),
            )
        }
        #[cfg(not(feature = "v2-strict-schema"))]
        {
            Some(
                ConfigSchema::new()
                    .with_field("greeting", ConfigFieldType::String, false)
                    .with_field("retries", ConfigFieldType::Int, false)
                    .with_field("mount_route", ConfigFieldType::String, false),
            )
        }
    }

    fn init(config: v2::RawConfig) -> Result<Vec<u8>, String> {
        let mut summary_parts = Vec::with_capacity(config.len());
        let mut mount_route: Option<String> = None;
        let mut mount_init_route = false;
        let mut init_route_path: Option<String> = None;
        let mut register_ssr_hook = false;

        for entry in config.entries() {
            let formatted = format_config_value(&entry.value, &entry.nodes);
            match (entry.key.as_str(), &entry.value) {
                ("mount_route", ConfigValue::StringVal(path)) => mount_route = Some(path.clone()),
                ("mount_init_route", ConfigValue::BoolVal(b)) => mount_init_route = *b,
                ("init_route_path", ConfigValue::StringVal(path)) => {
                    init_route_path = Some(path.clone())
                }
                ("register_ssr_hook", ConfigValue::BoolVal(b)) => register_ssr_hook = *b,
                _ => {}
            }
            summary_parts.push(format!("{}={formatted}", entry.key));
        }

        if let Some(path) = mount_route {
            let _ = v2::server::register_route("GET", &path, "http:v2_item")?;
        }
        if mount_init_route && let Some(path) = init_route_path {
            let _ = v2::server::register_route("GET", &path, "http:init_item")?;
        }
        if register_ssr_hook {
            let _ = v2::ssr::register_head_hook("ssr:head", 10)?;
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
        match event_name {
            "http:init_item" => Ok(HttpResponseEnvelope {
                status: 200,
                status_text: "OK".to_owned(),
                headers: vec![Header {
                    name: "x-wasm-e2e".to_owned(),
                    value: "init-route".to_owned(),
                }],
                body: format!("item:{id}").into_bytes(),
            }),
            "http:dynamic_post" => Ok(HttpResponseEnvelope {
                status: 201,
                status_text: "Created".to_owned(),
                headers: vec![Header {
                    name: "x-wasm-e2e".to_owned(),
                    value: "dynamic-route".to_owned(),
                }],
                body: request.body,
            }),
            _ => {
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
        }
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

    fn on_ssr_head(
        event_name: &str,
        page: v2::ssr::PageInfo,
    ) -> Result<Vec<v2::ssr::HeadElement>, String> {
        match event_name {
            "ssr:head" => Ok(vec![v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                name: "x-guest-path".to_owned(),
                content: page.path,
            })]),
            "ssr:v2_head_empty" => Ok(Vec::new()),
            "ssr:v2_head_exact" => Ok(vec![
                v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                    name: "k1".to_owned(),
                    content: "v1".to_owned(),
                }),
                v2::ssr::HeadElement::Link(v2::ssr::LinkElement {
                    rel: "canonical".to_owned(),
                    href: "https://ex.test/a".to_owned(),
                }),
                v2::ssr::HeadElement::Style("body{margin:0;p:1}".to_owned()),
            ]),
            "ssr:v2_head_oversized" => Ok(vec![
                v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                    name: "ok".to_owned(),
                    content: "1".to_owned(),
                }),
                v2::ssr::HeadElement::Style("a".repeat(256)),
            ]),
            "ssr:v2_head_valid_p1" => Ok(vec![v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                name: "p1".to_owned(),
                content: "ok1".to_owned(),
            })]),
            "ssr:v2_head_valid_p3" => Ok(vec![v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                name: "p3".to_owned(),
                content: "ok3".to_owned(),
            })]),
            ev if ev.starts_with("rpc:") => {
                let rest = &ev["rpc:".len()..];
                let (svc, method) = rest
                    .split_once(':')
                    .ok_or_else(|| format!("malformed rpc head event: {ev}"))?;
                let req = encode_postcard(&(page.path, page.title)).map_err(|e| e.to_string())?;
                let resp = v2::service::call(svc, method, &req)?;
                let elems: Vec<SsrHeadElement> =
                    decode_postcard(&resp).map_err(|e| e.to_string())?;
                Ok(elems
                    .into_iter()
                    .map(|e| match e {
                        SsrHeadElement::Meta { name, content } => {
                            v2::ssr::HeadElement::Meta(v2::ssr::MetaElement { name, content })
                        }
                        SsrHeadElement::Link { rel, href } => {
                            v2::ssr::HeadElement::Link(v2::ssr::LinkElement { rel, href })
                        }
                        SsrHeadElement::Style(css) => v2::ssr::HeadElement::Style(css),
                    })
                    .collect())
            }
            _ => Ok(vec![
                v2::ssr::HeadElement::Meta(v2::ssr::MetaElement {
                    name: "x-v2-hook".to_owned(),
                    content: format!("{event_name}:{}:{}", page.path, page.title),
                }),
                v2::ssr::HeadElement::Link(v2::ssr::LinkElement {
                    rel: "canonical".to_owned(),
                    href: format!("https://example.test{}", page.path),
                }),
                v2::ssr::HeadElement::Style(".v2-head{display:block}".to_owned()),
            ]),
        }
    }

    fn on_ssr_slot(
        event_name: &str,
        slot_name: &str,
        props: Vec<ConfigEntry>,
    ) -> Result<String, String> {
        match event_name {
            "ssr:v2_slot_exact" => {
                Ok("<b>exact-v2-slot-payload-0123456789abcdef012</b>".to_owned())
            }
            "ssr:v2_slot_oversized" => Ok("x".repeat(256)),
            _ => {
                let mut parts = Vec::with_capacity(props.len());
                for entry in &props {
                    let formatted = format_config_value(&entry.value, &entry.nodes);
                    parts.push(format!("{}={formatted}", entry.key));
                }
                Ok(format!(
                    "<b>slot:{event_name}:{slot_name}:{}</b>",
                    parts.join(",")
                ))
            }
        }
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
            "cmd:http_post_echo" => {
                let raw = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let (url, body) = raw
                    .split_once('|')
                    .ok_or_else(|| "expected url|body payload".to_owned())?;
                let resp = v2::http::request(&v2::http::HttpRequest {
                    method: "POST".to_owned(),
                    url: url.to_owned(),
                    headers: vec![Header {
                        name: "x-guest-abi".to_owned(),
                        value: "0.2.0".to_owned(),
                    }],
                    body: body.as_bytes().to_vec(),
                    timeout_ms: Some(2_000),
                })?;
                let echo_hdr = resp
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("x-loopback-echo"))
                    .map(|h| h.value.as_str())
                    .unwrap_or("");
                Ok(format!(
                    "{}|{echo_hdr}|{}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                )
                .into_bytes())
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
            "cmd:timer_schedule_and_cancel" => {
                let short_id = v2::timer::schedule(&v2::timer::ScheduleTimerRequest {
                    delay_ms: 35,
                    event_name: "timer:tick".to_owned(),
                    payload: b"fired-tick".to_vec(),
                    repeat: false,
                })?;
                let long_id = v2::timer::schedule(&v2::timer::ScheduleTimerRequest {
                    delay_ms: 120,
                    event_name: "timer:cancelled".to_owned(),
                    payload: b"must-not-fire".to_vec(),
                    repeat: false,
                })?;
                let cancelled = v2::timer::cancel(long_id)?;
                let cancel_again = v2::timer::cancel(long_id)?;
                Ok(format!(
                    "short={short_id};long={long_id};cancelled={cancelled};cancel_again={cancel_again}"
                )
                .into_bytes())
            }
            "timer:tick" | "timer:cancelled" => {
                let msg = String::from_utf8_lossy(payload).into_owned();
                TIMER_EVENTS.with(|slot| {
                    slot.borrow_mut().push((event_name.to_owned(), msg));
                });
                Ok(Vec::new())
            }
            "cmd:take_timer_events" => {
                let events = TIMER_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
                let lines: Vec<String> = events
                    .into_iter()
                    .map(|(ev, body)| format!("{ev}:{body}"))
                    .collect();
                Ok(lines.join("\n").into_bytes())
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
                    props: vec![ConfigEntry {
                        key: "raw".to_owned(),
                        value: ConfigValue::StringVal(
                            String::from_utf8_lossy(payload).into_owned(),
                        ),
                        nodes: Vec::new(),
                    }],
                })?;
                Ok(resp.html.into_bytes())
            }
            "cmd:ssr_render_nested_template" => {
                let resp = v2::ssr::render_template(&v2::ssr::RenderTemplateRequest {
                    template_id: "user-card".to_owned(),
                    props: vec![
                        ConfigEntry {
                            key: "user".to_owned(),
                            value: ConfigValue::ObjectVal(vec![
                                ConfigField {
                                    key: "name".to_owned(),
                                    node: 0,
                                },
                                ConfigField {
                                    key: "roles".to_owned(),
                                    node: 1,
                                },
                            ]),
                            nodes: vec![
                                ConfigValue::StringVal("Ada".to_owned()),
                                ConfigValue::ArrayVal(vec![2, 3]),
                                ConfigValue::StringVal("admin".to_owned()),
                                ConfigValue::StringVal("editor".to_owned()),
                            ],
                        },
                        ConfigEntry {
                            key: "active".to_owned(),
                            value: ConfigValue::BoolVal(true),
                            nodes: Vec::new(),
                        },
                    ],
                })?;
                Ok(resp.html.into_bytes())
            }
            "cmd:ssr_render_fragment" => {
                let label = String::from_utf8_lossy(payload).into_owned();
                let resp = v2::ssr::render_fragment(&v2::ssr::RenderFragmentRequest {
                    fragment: "v2-card".to_owned(),
                    path: "/v2/home".to_owned(),
                    props: vec![
                        ConfigEntry {
                            key: "label".to_owned(),
                            value: ConfigValue::StringVal(label),
                            nodes: Vec::new(),
                        },
                        ConfigEntry {
                            key: "count".to_owned(),
                            value: ConfigValue::IntVal(7),
                            nodes: Vec::new(),
                        },
                    ],
                })?;
                let body = match resp.body {
                    v2::ssr::FragmentBody::Text(t) => format!("text:{t}"),
                    v2::ssr::FragmentBody::Markup(m) => format!("markup:{m}"),
                    v2::ssr::FragmentBody::Error(e) => format!("error:{e}"),
                };
                Ok(format!("head={};body={body}", resp.head.len()).into_bytes())
            }
            "cmd:ssr_register_head_hook" => {
                let id = v2::ssr::register_head_hook("ssr:v2_head", 10)?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:ssr_unregister_head_hook" => {
                let id_str = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id: u64 = id_str
                    .parse()
                    .map_err(|e: core::num::ParseIntError| e.to_string())?;
                let removed = v2::ssr::unregister_head_hook(id)?;
                Ok(removed.to_string().into_bytes())
            }
            "cmd:ssr_register_mixed_head_hooks" => {
                v2::ssr::register_head_hook("ssr:v2_head_valid_p3", 30)?;
                v2::ssr::register_head_hook("ssr:v2_head_oversized", 20)?;
                v2::ssr::register_head_hook("ssr:v2_head_valid_p1", 10)?;
                Ok(b"ok".to_vec())
            }
            "cmd:ssr_register_slot_provider" => {
                let id = v2::ssr::register_slot_provider(
                    "sidebar",
                    &v2::ssr::SlotProviderSource::Event("ssr:v2_slot".to_owned()),
                    10,
                )?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:ssr_unregister_slot_provider" => {
                let id_str = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id: u64 = id_str
                    .parse()
                    .map_err(|e: core::num::ParseIntError| e.to_string())?;
                let removed = v2::ssr::unregister_slot_provider(id)?;
                Ok(removed.to_string().into_bytes())
            }
            "cmd:ssr_register_bounded_slot_providers" => {
                v2::ssr::register_slot_provider(
                    "slot_ok",
                    &v2::ssr::SlotProviderSource::Event("ssr:v2_slot_exact".to_owned()),
                    10,
                )?;
                v2::ssr::register_slot_provider(
                    "slot_big",
                    &v2::ssr::SlotProviderSource::Event("ssr:v2_slot_oversized".to_owned()),
                    10,
                )?;
                Ok(b"ok".to_vec())
            }
            "cmd:timer_workflow" => {
                let cron_id = v2::timer::schedule_cron(&v2::timer::ScheduleCronRequest {
                    expression: "0 * * * *".to_owned(),
                    utc_offset_secs: 0,
                    event_name: "timer:tick".to_owned(),
                    payload: b"cron".to_vec(),
                })?;
                let first_id = v2::timer::schedule_named(&v2::timer::ScheduleNamedTimerRequest {
                    name: "job-a".to_owned(),
                    kind: v2::timer::NamedTimerKind::Timeout(60_000),
                    event_name: "timer:tick".to_owned(),
                    payload: b"first".to_vec(),
                    policy: v2::timer::ConflictPolicy::Reject,
                })?;
                let reject_err = v2::timer::schedule_named(&v2::timer::ScheduleNamedTimerRequest {
                    name: "job-a".to_owned(),
                    kind: v2::timer::NamedTimerKind::Timeout(60_000),
                    event_name: "timer:tick".to_owned(),
                    payload: b"dup".to_vec(),
                    policy: v2::timer::ConflictPolicy::Reject,
                })
                .is_err();
                let replaced_id =
                    v2::timer::schedule_named(&v2::timer::ScheduleNamedTimerRequest {
                        name: "job-a".to_owned(),
                        kind: v2::timer::NamedTimerKind::Interval(60_000),
                        event_name: "timer:tick".to_owned(),
                        payload: b"second".to_vec(),
                        policy: v2::timer::ConflictPolicy::Replace,
                    })?;
                let paused = v2::timer::pause_named("job-a")?;
                let info_paused = v2::timer::get_named("job-a")?
                    .ok_or_else(|| "expected job-a after pause".to_owned())?;
                let resumed = v2::timer::resume_named("job-a")?;
                let listed = v2::timer::list_named()?;
                let listed_ok = listed.iter().any(|item| {
                    item.name == "job-a" && !item.paused && item.timer_id == replaced_id
                });
                let cancelled_named = v2::timer::cancel_named("job-a")?;
                let gone_after_cancel = v2::timer::get_named("job-a")?.is_none();
                let cancelled_cron = v2::timer::cancel(cron_id)?;
                Ok(format!(
                    "cron={cron_id};first={first_id};replaced={replaced_id};reject_err={reject_err};paused={paused};info_paused={};resumed={resumed};listed_ok={listed_ok};cancelled_named={cancelled_named};gone={gone_after_cancel};cancelled_cron={cancelled_cron}",
                    info_paused.paused
                )
                .into_bytes())
            }
            "cmd:timer_named_reject" => {
                let name = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id = v2::timer::schedule_named(&v2::timer::ScheduleNamedTimerRequest {
                    name: name.to_owned(),
                    kind: v2::timer::NamedTimerKind::Timeout(60_000),
                    event_name: "timer:tick".to_owned(),
                    payload: Vec::new(),
                    policy: v2::timer::ConflictPolicy::Reject,
                })?;
                Ok(id.to_string().into_bytes())
            }
            "cmd:service_call" => v2::service::call("custom_svc", "echo", payload),
            "cmd:service_workflow" => {
                let has_custom = v2::service::has_service("custom_svc");
                let has_missing = v2::service::has_service("missing_svc");
                let reply = v2::service::call("custom_svc", "transform", payload)?;
                Ok(format!(
                    "has_custom={has_custom};has_missing={has_missing};reply={}",
                    String::from_utf8_lossy(&reply)
                )
                .into_bytes())
            }
            "cmd:events_subscribe" => {
                let ev = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let sub_id = v2::events::subscribe(ev)?;
                Ok(sub_id.to_string().into_bytes())
            }
            "cmd:events_unsubscribe" => {
                let id_str = core::str::from_utf8(payload).map_err(|e| e.to_string())?;
                let id: u64 = id_str
                    .parse()
                    .map_err(|e: core::num::ParseIntError| e.to_string())?;
                v2::events::unsubscribe(id)?;
                Ok(b"ok".to_vec())
            }
            "cmd:events_emit" => {
                v2::events::emit("custom:event", payload)?;
                Ok(b"ok".to_vec())
            }
            "custom:event" => {
                let msg = String::from_utf8_lossy(payload).into_owned();
                CUSTOM_EVENTS.with(|slot| {
                    slot.borrow_mut().push((event_name.to_owned(), msg));
                });
                Ok(Vec::new())
            }
            "cmd:take_custom_events" => {
                let events = CUSTOM_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
                let lines: Vec<String> = events
                    .into_iter()
                    .map(|(ev, body)| format!("{ev}:{body}"))
                    .collect();
                Ok(lines.join("\n").into_bytes())
            }
            "cmd:http_get" => {
                let url: String = decode_postcard(payload).map_err(|e| e.to_string())?;
                let resp = v2::http::request(&v2::http::HttpRequest {
                    method: "GET".to_owned(),
                    url,
                    headers: Vec::new(),
                    body: Vec::new(),
                    timeout_ms: Some(2_000),
                })?;
                let out = HttpRpcResponse {
                    status: resp.status,
                    headers: resp
                        .headers
                        .into_iter()
                        .map(|h| (h.name, h.value))
                        .collect(),
                    body: resp.body,
                };
                encode_postcard(&out).map_err(|e| e.to_string())
            }
            "cmd:ssr_render" => {
                let (fragment, path, title): (String, String, String) =
                    decode_postcard(payload).map_err(|e| e.to_string())?;
                let resp = v2::ssr::render_fragment(&v2::ssr::RenderFragmentRequest {
                    fragment,
                    path,
                    props: vec![ConfigEntry {
                        key: "title".to_owned(),
                        value: ConfigValue::StringVal(title),
                        nodes: Vec::new(),
                    }],
                })?;
                let out = RenderFragmentResponse {
                    body: match resp.body {
                        v2::ssr::FragmentBody::Text(t) => SsrFragmentBody::Text(t),
                        v2::ssr::FragmentBody::Markup(m) => SsrFragmentBody::Markup(m),
                        v2::ssr::FragmentBody::Error(e) => SsrFragmentBody::Error(e),
                    },
                    head: Vec::new(),
                };
                encode_postcard(&out).map_err(|e| e.to_string())
            }
            "cmd:mount_dynamic" => {
                let (method, path, ev): (String, String, String) =
                    decode_postcard(payload).map_err(|e| e.to_string())?;
                let id = v2::server::register_route(&method, &path, &ev)?;
                encode_postcard(&id).map_err(|e| e.to_string())
            }
            "cmd:unmount_route" => {
                let id: u64 = decode_postcard(payload).map_err(|e| e.to_string())?;
                let removed = v2::server::unregister_route(id)?;
                encode_postcard(&removed).map_err(|e| e.to_string())
            }
            "cmd:fs_escape" => {
                let req: FsEscapeRequest = decode_postcard(payload).map_err(|e| e.to_string())?;
                match req.op.as_str() {
                    "mkdir" => v2::fs::mkdir(&req.path, true)?,
                    "remove" => v2::fs::remove(&req.path, true, false)?,
                    "rename" => v2::fs::rename(&req.path, &req.target)?,
                    "watch" => {
                        let _ = v2::fs::watch(&req.path, "fs:watch")?;
                    }
                    other => return Err(format!("unknown fs_escape op: {other}")),
                }
                Ok(Vec::new())
            }
            other => Err(format!("unknown v2 command: {other}")),
        }
    }
}

export_plugin_v2!(E2ePluginV2);
