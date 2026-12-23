#![cfg(all(feature = "runtime", not(target_arch = "wasm32")))]

use std::cell::RefCell;
use std::sync::{Arc, Barrier};
use std::thread;

use cordis_package_sdk::testing::TestHarness;
use cordis_package_sdk::v2::{
    CordisPluginV2, env, events, fs, http, kv, logger, server, service, ssr, timer, types,
    variables,
};
use cordis_package_sdk::{
    ConfigFieldType, ConfigSchema, Deserialize, Serialize, decode, encode, export_plugin_v2,
};

thread_local! {
    static V2_PLUGIN_STATE: RefCell<V2PluginState> = RefCell::new(V2PluginState::default());
}

#[derive(Default)]
struct V2PluginState {
    prefix: String,
    watch_events: Vec<(String, String, fs::WatchEventKind)>,
    disposed: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CustomEventPayload {
    action: String,
    count: u32,
}

#[derive(Debug, Deserialize)]
struct FullV2Config {
    prefix: String,
    #[serde(default)]
    mount_path: Option<String>,
}

struct FullV2Plugin;

impl CordisPluginV2 for FullV2Plugin {
    type Config = FullV2Config;

    fn schema() -> Option<ConfigSchema> {
        Some(
            ConfigSchema::new()
                .with_field("prefix", ConfigFieldType::String, true)
                .with_field("mount_path", ConfigFieldType::String, false)
                .with_strict(true),
        )
    }

    fn init(config: FullV2Config) -> Result<Vec<u8>, String> {
        let prefix = config.prefix;

        V2_PLUGIN_STATE.with(|slot| {
            let mut st = slot.borrow_mut();
            st.prefix = prefix.clone();
            st.watch_events.clear();
            st.disposed = false;
        });

        if let Some(mount_path) = config.mount_path {
            server::register_route("GET", &mount_path, "http:v2_item")?;
        }

        let _ = fs::watch("content", "fs:content_changed")?;
        logger::log(&logger::LogEntry {
            level: logger::LogLevel::Info,
            target: String::from("full_v2_plugin"),
            message: format!("initialized with prefix={prefix}"),
            fields: vec![types::KeyValue {
                key: String::from("abi"),
                value: String::from("0.2.0"),
            }],
        })?;
        Ok(prefix.into_bytes())
    }

    fn on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        let decoded: CustomEventPayload = decode(payload).map_err(String::from)?;
        kv::set("events", &decoded.action, &decoded.count.to_le_bytes())?;
        events::emit(
            "v2:event_handled",
            &encode(&format!("{event_name}:{}", decoded.action)).map_err(String::from)?,
        )?;
        encode(&(decoded.count + 1)).map_err(String::from)
    }

    fn on_http_request(
        event_name: &str,
        request: types::HttpRequestEnvelope,
    ) -> Result<types::HttpResponseEnvelope, String> {
        let prefix = V2_PLUGIN_STATE.with(|slot| slot.borrow().prefix.clone());
        let id = request
            .params
            .iter()
            .find(|p| p.key == "id")
            .map(|p| p.value.as_str())
            .unwrap_or("none");
        let cached = kv::get("items", id)?.unwrap_or_else(|| b"miss".to_vec());
        let body = format!(
            "{prefix}:{event_name}:{} {} id={id} kv={}",
            request.method,
            request.path,
            String::from_utf8_lossy(&cached)
        );
        Ok(types::HttpResponseEnvelope {
            status: 200,
            status_text: String::from("OK"),
            headers: vec![types::Header {
                name: String::from("x-cordis-abi"),
                value: String::from("0.2.0"),
            }],
            body: body.into_bytes(),
        })
    }

    fn on_fs_watch(event_name: &str, event: fs::WatchEvent) -> Result<(), String> {
        V2_PLUGIN_STATE.with(|slot| {
            slot.borrow_mut().watch_events.push((
                event_name.to_string(),
                event.path.clone(),
                event.kind,
            ));
        });
        events::emit("v2:watch_seen", event.path.as_bytes())
    }

    fn on_ssr_head(event_name: &str, page: ssr::PageInfo) -> Result<Vec<ssr::HeadElement>, String> {
        Ok(vec![ssr::HeadElement::Meta(ssr::MetaElement {
            name: String::from(event_name),
            content: format!("{}:{}", page.path, page.title),
        })])
    }

    fn on_ssr_slot(
        event_name: &str,
        slot_name: &str,
        props: Vec<types::ConfigEntry>,
    ) -> Result<String, String> {
        let label = props
            .iter()
            .find(|e| e.key == "label")
            .and_then(|e| match &e.value {
                types::ConfigValue::StringVal(s) => Some(s.as_str()),
                _ => None,
            })
            .unwrap_or("empty");
        Ok(format!("{event_name}:{slot_name}:{label}"))
    }

    fn dispose() -> Result<(), String> {
        V2_PLUGIN_STATE.with(|slot| {
            slot.borrow_mut().disposed = true;
        });
        events::emit("v2:disposed", b"bye")
    }
}

export_plugin_v2!(FullV2Plugin);

#[test]
fn v2_fs_all_nine_functions_operate_on_mock_filesystem() {
    let harness = TestHarness::new();

    // Missing file/dir errors are genuine mock FS errors.
    assert!(fs::read_file("missing.txt").is_err());
    assert!(fs::stat("missing.txt").is_err());
    assert!(fs::read_dir("missing_dir").is_err());
    assert!(fs::rename("missing.txt", "dst.txt").is_err());
    assert!(fs::remove("missing.txt", false, false).is_err());

    // 1. mkdir (recursive + duplicate error when recursive=false)
    fs::mkdir("work/nested", true).unwrap();
    assert!(fs::mkdir("work/nested", false).is_err());
    fs::mkdir("work/nested", true).unwrap();

    // 2. write_file + 3. read_file
    fs::write_file("work/nested/draft.txt", b"typed-v2-fs").unwrap();
    assert_eq!(
        fs::read_file("work/nested/draft.txt").unwrap(),
        b"typed-v2-fs"
    );
    assert_eq!(
        harness.read_file("work/nested/draft.txt").unwrap(),
        b"typed-v2-fs"
    );

    // 4. rename (file)
    fs::rename("work/nested/draft.txt", "work/nested/final.txt").unwrap();
    assert!(fs::read_file("work/nested/draft.txt").is_err());
    assert_eq!(
        fs::read_file("work/nested/final.txt").unwrap(),
        b"typed-v2-fs"
    );

    // 5. stat (file & directory & seeded v2 stat)
    let file_stat = fs::stat("work/nested/final.txt").unwrap();
    assert_eq!(file_stat.entry_type, fs::EntryType::File);
    assert_eq!(file_stat.size, 11);
    let dir_stat = fs::stat("work/nested").unwrap();
    assert_eq!(dir_stat.entry_type, fs::EntryType::Directory);

    harness.seed_stat_v2(
        "virtual.link",
        fs::Stats {
            entry_type: fs::EntryType::Symlink,
            size: 0,
            mtime_ms: 1234,
            mode: Some(0o777),
            ino: Some(42),
            dev: Some(1),
            version: Some(String::from("v1")),
        },
    );
    let link_stat = fs::stat("virtual.link").unwrap();
    assert_eq!(link_stat.entry_type, fs::EntryType::Symlink);
    assert_eq!(link_stat.version.as_deref(), Some("v1"));

    // 6. read_dir (dynamic from mkdir+write_file AND explicitly seeded v2 dir)
    let entries = fs::read_dir("work/nested").unwrap();
    assert_eq!(
        entries,
        vec![fs::DirEntry {
            name: String::from("final.txt"),
            entry_type: fs::EntryType::File,
        }]
    );

    harness.seed_dir_v2(
        "seeded",
        vec![fs::DirEntry {
            name: String::from("a.bin"),
            entry_type: fs::EntryType::File,
        }],
    );
    assert_eq!(
        fs::read_dir("seeded").unwrap(),
        vec![fs::DirEntry {
            name: String::from("a.bin"),
            entry_type: fs::EntryType::File,
        }]
    );

    // Directory rename moves nested files too.
    fs::rename("work", "archive").unwrap();
    assert_eq!(
        fs::read_file("archive/nested/final.txt").unwrap(),
        b"typed-v2-fs"
    );

    // 7. remove (single file, force on missing, recursive directory)
    fs::remove("archive/nested/final.txt", false, false).unwrap();
    assert!(fs::stat("archive/nested/final.txt").is_err());
    fs::remove("archive/nested/missing.txt", false, true).unwrap();
    fs::remove("archive", true, false).unwrap();
    assert!(fs::stat("archive").is_err());

    // 8. watch & 9. unwatch
    let watch_id = fs::watch("content", "fs:changed").unwrap();
    assert_eq!(
        harness.watches(),
        vec![(
            watch_id,
            String::from("content"),
            String::from("fs:changed")
        )]
    );
    fs::unwatch(watch_id).unwrap();
    assert!(harness.watches().is_empty());
    assert!(fs::unwatch(watch_id).is_err());
}

#[test]
fn v2_all_remaining_capability_modules_round_trip() {
    let harness = TestHarness::new();

    // 1. kv
    harness.seed_kv("cache", "alpha", b"1".to_vec());
    kv::set("cache", "beta", b"2").unwrap();
    kv::set("cache", "app:one", b"3").unwrap();
    kv::set("cache", "app:two", b"4").unwrap();
    assert_eq!(kv::get("cache", "alpha").unwrap(), Some(b"1".to_vec()));
    assert_eq!(harness.get_kv("cache", "beta"), Some(b"2".to_vec()));
    assert!(kv::exists("cache", "beta").unwrap());
    assert!(!kv::exists("cache", "missing").unwrap());
    assert_eq!(
        kv::list_keys("cache").unwrap(),
        vec!["alpha", "app:one", "app:two", "beta"]
    );
    assert_eq!(
        harness.kv_keys("cache"),
        vec!["alpha", "app:one", "app:two", "beta"]
    );
    assert_eq!(
        kv::list_keys_prefix("cache", "app:").unwrap(),
        vec!["app:one", "app:two"]
    );
    assert!(kv::delete("cache", "alpha").unwrap());
    assert!(!kv::delete("cache", "alpha").unwrap());

    // 2. variables
    harness
        .seed_variable("region", "us-west")
        .seed_variable("tier", "pro");
    assert_eq!(
        variables::get("region").unwrap(),
        Some(String::from("us-west"))
    );
    assert_eq!(variables::get("unset").unwrap(), None);
    assert_eq!(harness.get_variable("tier").as_deref(), Some("pro"));
    assert_eq!(variables::list_keys().unwrap(), vec!["region", "tier"]);

    // 3. env (allowlist enforced)
    harness
        .seed_env("PUBLIC_URL", "https://cordis.dev")
        .allow_env_key("OPTIONAL_FLAG");
    assert_eq!(
        env::get("PUBLIC_URL").unwrap(),
        Some(String::from("https://cordis.dev"))
    );
    assert_eq!(env::get("OPTIONAL_FLAG").unwrap(), None);
    assert!(env::get("SECRET_KEY").is_err());
    assert_eq!(
        env::list_keys().unwrap(),
        vec!["OPTIONAL_FLAG", "PUBLIC_URL"]
    );

    // 4. http (exact seeded response + fallback mock + request capture)
    harness
        .seed_http_response(
            "GET",
            "https://api.example.invalid/status",
            http::HttpResponse {
                status: 200,
                headers: vec![http::Header {
                    name: String::from("x-source"),
                    value: String::from("seeded"),
                }],
                body: b"healthy".to_vec(),
            },
        )
        .mock_http(|req| {
            Ok(http::HttpResponse {
                status: 201,
                headers: Vec::new(),
                body: format!("echo:{} {}", req.method, req.url).into_bytes(),
            })
        });

    let seeded_resp = http::request(&http::HttpRequest {
        method: String::from("get"),
        url: String::from("https://api.example.invalid/status"),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: Some(500),
    })
    .unwrap();
    assert_eq!(seeded_resp.status, 200);
    assert_eq!(seeded_resp.body, b"healthy");

    let fallback_resp = http::request(&http::HttpRequest {
        method: String::from("POST"),
        url: String::from("https://api.example.invalid/items"),
        headers: Vec::new(),
        body: b"payload".to_vec(),
        timeout_ms: None,
    })
    .unwrap();
    assert_eq!(fallback_resp.status, 201);
    assert_eq!(
        fallback_resp.body,
        b"echo:POST https://api.example.invalid/items"
    );
    assert_eq!(harness.http_requests().len(), 2);
    harness.clear_http_requests();
    assert!(harness.http_requests().is_empty());

    // 5. logger
    logger::log(&logger::LogEntry {
        level: logger::LogLevel::Warn,
        target: String::from("v2_test"),
        message: String::from("low disk"),
        fields: vec![logger::KeyValue {
            key: String::from("free_mb"),
            value: String::from("12"),
        }],
    })
    .unwrap();
    assert_eq!(harness.logs().len(), 1);
    assert_eq!(harness.logs()[0].level, logger::LogLevel::Warn);
    assert_eq!(harness.logs()[0].message, "low disk");
    harness.clear_logs();
    assert!(harness.logs().is_empty());

    // 6. timer (basic + cron + named)
    let tid = timer::schedule(&timer::ScheduleTimerRequest {
        delay_ms: 250,
        event_name: String::from("timer:ping"),
        payload: b"tick".to_vec(),
        repeat: true,
    })
    .unwrap();
    assert_eq!(harness.timers().len(), 1);
    assert_eq!(harness.timers()[0].0, tid);
    assert!(harness.timers()[0].1.repeat);
    assert!(timer::cancel(tid).unwrap());
    assert!(!timer::cancel(tid).unwrap());
    assert!(harness.timers().is_empty());

    let cron_id = timer::schedule_cron(&timer::ScheduleCronRequest {
        expression: String::from("*/5 * * * *"),
        utc_offset_secs: 0,
        event_name: String::from("timer:cron"),
        payload: b"cron".to_vec(),
    })
    .unwrap();
    assert!(timer::cancel(cron_id).unwrap());

    let named_id = timer::schedule_named(&timer::ScheduleNamedTimerRequest {
        name: String::from("sync-job"),
        kind: timer::NamedTimerKind::Interval(1_000),
        policy: timer::ConflictPolicy::Reject,
        event_name: String::from("timer:sync"),
        payload: Vec::new(),
    })
    .unwrap();
    assert!(
        timer::schedule_named(&timer::ScheduleNamedTimerRequest {
            name: String::from("sync-job"),
            kind: timer::NamedTimerKind::Timeout(500),
            policy: timer::ConflictPolicy::Reject,
            event_name: String::from("timer:sync"),
            payload: Vec::new(),
        })
        .is_err()
    );
    let replaced_id = timer::schedule_named(&timer::ScheduleNamedTimerRequest {
        name: String::from("sync-job"),
        kind: timer::NamedTimerKind::Cron(timer::CronSchedule {
            expression: String::from("0 * * * *"),
            utc_offset_secs: 3600,
        }),
        policy: timer::ConflictPolicy::Replace,
        event_name: String::from("timer:sync"),
        payload: Vec::new(),
    })
    .unwrap();
    assert_ne!(replaced_id, named_id);
    assert!(timer::pause_named("sync-job").unwrap());
    let info = timer::get_named("sync-job").unwrap().expect("named info");
    assert_eq!(info.timer_id, replaced_id);
    assert!(info.paused);
    assert!(timer::resume_named("sync-job").unwrap());
    assert!(!timer::get_named("sync-job").unwrap().unwrap().paused);
    let listed = timer::list_named().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "sync-job");
    assert!(timer::cancel_named("sync-job").unwrap());
    assert!(!timer::cancel_named("sync-job").unwrap());
    assert!(timer::get_named("sync-job").unwrap().is_none());
    assert!(timer::list_named().unwrap().is_empty());

    // 7. server
    let rid = server::register_route("POST", "/v2/hook", "http:hook").unwrap();
    assert_eq!(
        harness.routes(),
        vec![(
            rid,
            String::from("POST"),
            String::from("/v2/hook"),
            String::from("http:hook"),
        )]
    );
    assert!(server::unregister_route(rid).unwrap());
    assert!(!server::unregister_route(rid).unwrap());
    assert!(harness.routes().is_empty());

    // 8. ssr
    harness
        .seed_ssr_fragment(
            "hero",
            ssr::RenderFragmentResponse {
                head: vec![
                    ssr::HeadElement::Meta(ssr::MetaElement {
                        name: String::from("description"),
                        content: String::from("Hero"),
                    }),
                    ssr::HeadElement::Link(ssr::LinkElement {
                        rel: String::from("stylesheet"),
                        href: String::from("/hero.css"),
                    }),
                    ssr::HeadElement::Style(String::from("h1{color:red}")),
                ],
                body: ssr::FragmentBody::Markup(String::from("<h1>Hero</h1>")),
            },
        )
        .mock_ssr_template(|req| {
            let title = req
                .props
                .iter()
                .find(|entry| entry.key == "title")
                .and_then(|entry| match &entry.value {
                    types::ConfigValue::StringVal(s) => Some(s.as_str()),
                    _ => None,
                })
                .ok_or_else(|| String::from("missing title prop"))?;
            Ok(ssr::RenderTemplateResponse {
                html: format!("<main id=\"{}\">{title}</main>", req.template_id),
            })
        });

    let frag = ssr::render_fragment(&ssr::RenderFragmentRequest {
        fragment: String::from("hero"),
        path: String::from("/"),
        props: Vec::new(),
    })
    .unwrap();
    assert_eq!(frag.head.len(), 3);
    assert_eq!(
        frag.body,
        ssr::FragmentBody::Markup(String::from("<h1>Hero</h1>"))
    );

    let tpl = ssr::render_template(&ssr::RenderTemplateRequest {
        template_id: String::from("layout"),
        props: vec![types::ConfigEntry {
            key: String::from("title"),
            value: types::ConfigValue::StringVal(String::from("Welcome")),
            nodes: Vec::new(),
        }],
    })
    .unwrap();
    assert_eq!(tpl.html, "<main id=\"layout\">Welcome</main>");

    let hook_id = ssr::register_head_hook("ssr:head", 5).unwrap();
    assert_eq!(
        harness.ssr_head_hooks(),
        vec![(hook_id, String::from("ssr:head"), 5)]
    );
    assert!(ssr::unregister_head_hook(hook_id).unwrap());
    assert!(harness.ssr_head_hooks().is_empty());

    let slot_id = ssr::register_slot_provider(
        "sidebar",
        &ssr::SlotProviderSource::Event(String::from("slot:sidebar")),
        10,
    )
    .unwrap();
    assert_eq!(
        harness.ssr_slot_providers(),
        vec![(
            slot_id,
            String::from("sidebar"),
            ssr::SlotProviderSource::Event(String::from("slot:sidebar")),
            10,
        )]
    );
    assert!(ssr::unregister_slot_provider(slot_id).unwrap());
    assert!(harness.ssr_slot_providers().is_empty());

    // 9. service (native stub returns unavailable after v0.1.0 mock removal)
    assert!(!service::has_service("custom_svc"));
    assert!(service::call("custom_svc", "upper", b"payload").is_err());

    // 11. events
    let sub_id = events::subscribe("custom:topic").unwrap();
    assert_eq!(
        harness.subscriptions(),
        vec![(sub_id, String::from("custom:topic"))]
    );
    events::emit("custom:topic", &encode(&99u32).unwrap()).unwrap();
    let emitted: Vec<u32> = harness.emitted_events_typed("custom:topic").unwrap();
    assert_eq!(emitted, vec![99]);
    events::unsubscribe(sub_id).unwrap();
    assert!(harness.subscriptions().is_empty());
}

#[test]
fn cordis_plugin_v2_lifecycle_drivers_execute_end_to_end() {
    let harness = TestHarness::new();
    harness.seed_kv("items", "42", b"widget".to_vec());

    // schema (typed WIT config-schema record)
    let schema = harness
        .schema_v2::<FullV2Plugin>()
        .expect("schema must exist");
    assert!(schema.strict);
    let wit_schema = harness
        .schema_v2_wit::<FullV2Plugin>()
        .unwrap()
        .expect("wit schema must exist");
    assert!(wit_schema.strict);
    assert_eq!(wit_schema.fields.len(), 2);
    assert!(
        wit_schema
            .fields
            .iter()
            .any(|f| f.name == "prefix" && f.required)
    );

    // init
    let init_out = harness
        .init_v2::<FullV2Plugin>(vec![
            types::ConfigEntry {
                key: String::from("prefix"),
                value: types::ConfigValue::StringVal(String::from("v2demo")),
                nodes: Vec::new(),
            },
            types::ConfigEntry {
                key: String::from("mount_path"),
                value: types::ConfigValue::StringVal(String::from("/items/:id")),
                nodes: Vec::new(),
            },
        ])
        .unwrap();
    assert_eq!(init_out, b"v2demo");
    assert_eq!(harness.routes().len(), 1);
    assert_eq!(harness.watches().len(), 1);
    assert_eq!(harness.logs().len(), 1);

    // on_event_v2_typed
    let reply_bytes = harness
        .on_event_v2_typed::<FullV2Plugin, _>(
            "job:run",
            &CustomEventPayload {
                action: String::from("sync"),
                count: 5,
            },
        )
        .unwrap();
    assert_eq!(decode::<u32>(&reply_bytes).unwrap(), 6);
    assert_eq!(
        harness.get_kv("events", "sync"),
        Some(5u32.to_le_bytes().to_vec())
    );
    let handled: Vec<String> = harness.emitted_events_typed("v2:event_handled").unwrap();
    assert_eq!(handled, vec![String::from("job:run:sync")]);

    // on_http_request_v2
    let http_resp = harness
        .on_http_request_v2::<FullV2Plugin>(
            "http:v2_item",
            types::HttpRequestEnvelope {
                method: String::from("GET"),
                url: String::from("http://localhost/items/42"),
                path: String::from("/items/42"),
                query: Vec::new(),
                headers: Vec::new(),
                params: vec![types::KeyValue {
                    key: String::from("id"),
                    value: String::from("42"),
                }],
                body: Vec::new(),
            },
        )
        .unwrap();
    assert_eq!(http_resp.status, 200);
    assert_eq!(http_resp.status_text, "OK");
    assert_eq!(
        String::from_utf8(http_resp.body).unwrap(),
        "v2demo:http:v2_item:GET /items/42 id=42 kv=widget"
    );

    // on_ssr_head_v2 & on_ssr_slot_v2
    let head_els = harness
        .on_ssr_head_v2::<FullV2Plugin>(
            "ssr:head",
            ssr::PageInfo {
                path: String::from("/docs"),
                title: String::from("Docs"),
            },
        )
        .unwrap();
    assert_eq!(
        head_els,
        vec![ssr::HeadElement::Meta(ssr::MetaElement {
            name: String::from("ssr:head"),
            content: String::from("/docs:Docs"),
        })]
    );
    let slot_out = harness
        .on_ssr_slot_v2::<FullV2Plugin>(
            "slot:sidebar",
            "sidebar",
            vec![types::ConfigEntry {
                key: String::from("label"),
                value: types::ConfigValue::StringVal(String::from("Nav")),
                nodes: Vec::new(),
            }],
        )
        .unwrap();
    assert_eq!(slot_out, "slot:sidebar:sidebar:Nav");

    // on_fs_watch_v2
    harness
        .on_fs_watch_v2::<FullV2Plugin>(
            "fs:content_changed",
            fs::WatchEvent {
                path: String::from("content/post.md"),
                kind: fs::WatchEventKind::Modify,
            },
        )
        .unwrap();
    V2_PLUGIN_STATE.with(|slot| {
        let st = slot.borrow();
        assert_eq!(st.watch_events.len(), 1);
        assert_eq!(st.watch_events[0].0, "fs:content_changed");
        assert_eq!(st.watch_events[0].1, "content/post.md");
        assert_eq!(st.watch_events[0].2, fs::WatchEventKind::Modify);
    });

    // dispose_v2
    harness.dispose_v2::<FullV2Plugin>().unwrap();
    V2_PLUGIN_STATE.with(|slot| assert!(slot.borrow().disposed));
    assert!(
        harness
            .emitted_events()
            .iter()
            .any(|(name, body)| name == "v2:disposed" && body == b"bye")
    );
}

#[test]
fn harness_resets_v2_state_on_new_and_drop() {
    {
        let harness = TestHarness::new();
        harness
            .seed_kv("s", "k", b"v".to_vec())
            .seed_variable("var", "val")
            .seed_env("ENV_K", "env_v")
            .seed_file("temp.txt", b"data".to_vec());
        server::register_route("GET", "/tmp", "http:tmp").unwrap();
        timer::schedule(&timer::ScheduleTimerRequest {
            delay_ms: 10,
            event_name: String::from("t"),
            payload: Vec::new(),
            repeat: false,
        })
        .unwrap();
        logger::log(&logger::LogEntry {
            level: logger::LogLevel::Info,
            target: String::from("t"),
            message: String::from("m"),
            fields: Vec::new(),
        })
        .unwrap();
    }

    // After Drop, a fresh harness must observe completely clean state.
    let fresh = TestHarness::new();
    assert_eq!(kv::get("s", "k").unwrap(), None);
    assert_eq!(variables::get("var").unwrap(), None);
    assert!(env::get("ENV_K").is_err());
    assert!(fs::read_file("temp.txt").is_err());
    assert!(fresh.routes().is_empty());
    assert!(fresh.timers().is_empty());
    assert!(fresh.logs().is_empty());
}

#[test]
fn parallel_threads_have_isolated_v2_mock_state() {
    const THREADS: usize = 6;
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|idx| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                let harness = TestHarness::new();
                let tag = format!("worker-{idx}");

                harness
                    .seed_kv("shared", "who", tag.as_bytes().to_vec())
                    .seed_variable("who", tag.clone())
                    .seed_env("WORKER", tag.clone())
                    .seed_file("who.txt", tag.as_bytes().to_vec())
                    .seed_http_response(
                        "GET",
                        "https://example.invalid/who",
                        http::HttpResponse {
                            status: 200,
                            headers: Vec::new(),
                            body: tag.as_bytes().to_vec(),
                        },
                    );
                server::register_route("GET", &format!("/{tag}"), "http:who").unwrap();
                logger::log(&logger::LogEntry {
                    level: logger::LogLevel::Debug,
                    target: tag.clone(),
                    message: tag.clone(),
                    fields: Vec::new(),
                })
                .unwrap();

                // Synchronize all threads so their state overlaps in time.
                barrier.wait();

                assert_eq!(
                    kv::get("shared", "who").unwrap(),
                    Some(tag.as_bytes().to_vec())
                );
                assert_eq!(variables::get("who").unwrap(), Some(tag.clone()));
                assert_eq!(env::get("WORKER").unwrap(), Some(tag.clone()));
                assert_eq!(fs::read_file("who.txt").unwrap(), tag.as_bytes());
                let resp = http::request(&http::HttpRequest {
                    method: String::from("GET"),
                    url: String::from("https://example.invalid/who"),
                    headers: Vec::new(),
                    body: Vec::new(),
                    timeout_ms: None,
                })
                .unwrap();
                assert_eq!(resp.body, tag.as_bytes());
                assert_eq!(harness.routes().len(), 1);
                assert_eq!(harness.routes()[0].2, format!("/{tag}"));
                assert_eq!(harness.logs().len(), 1);
                assert_eq!(harness.logs()[0].message, tag);
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("worker thread must not panic");
    }
}

#[test]
fn v2_kv_ttl_increment_and_compare_and_swap_round_trip() {
    let _harness = TestHarness::new();

    kv::set_with_ttl("cache", "ephemeral", b"val", 20).unwrap();
    assert_eq!(
        kv::get("cache", "ephemeral").unwrap(),
        Some(b"val".to_vec())
    );
    assert!(kv::exists("cache", "ephemeral").unwrap());

    assert_eq!(kv::increment("cache", "hits", 2, Some(5_000)).unwrap(), 2);
    assert_eq!(kv::increment("cache", "hits", 3, None).unwrap(), 5);

    let ver = kv::get_with_version("cache", "hits").unwrap().unwrap();
    assert_eq!(ver.value, b"5");
    assert!(ver.version >= 1);

    let stale = kv::compare_and_swap("cache", "hits", Some(ver.version + 1), b"99", None).unwrap();
    assert!(!stale.swapped);
    assert_eq!(stale.version, ver.version);

    let ok = kv::compare_and_swap("cache", "hits", Some(ver.version), b"10", None).unwrap();
    assert!(ok.swapped);
    assert!(ok.version > ver.version);
    assert_eq!(kv::get("cache", "hits").unwrap(), Some(b"10".to_vec()));

    std::thread::sleep(std::time::Duration::from_millis(35));
    assert_eq!(kv::get("cache", "ephemeral").unwrap(), None);
    assert!(!kv::exists("cache", "ephemeral").unwrap());
}

#[test]
fn v2_kv_list_keys_page_and_batch_ops_round_trip() {
    let _harness = TestHarness::new();

    kv::set_many(
        "batch",
        &[
            kv::SetManyEntry {
                key: String::from("item:1"),
                value: b"v1".to_vec(),
                ttl_ms: None,
            },
            kv::SetManyEntry {
                key: String::from("item:2"),
                value: b"v2".to_vec(),
                ttl_ms: Some(60_000),
            },
            kv::SetManyEntry {
                key: String::from("item:3"),
                value: b"v3".to_vec(),
                ttl_ms: None,
            },
            kv::SetManyEntry {
                key: String::from("other:1"),
                value: b"o1".to_vec(),
                ttl_ms: None,
            },
        ],
    )
    .unwrap();

    let got = kv::get_many(
        "batch",
        &[
            String::from("item:3"),
            String::from("missing"),
            String::from("item:1"),
        ],
    )
    .unwrap();
    assert_eq!(got, vec![Some(b"v3".to_vec()), None, Some(b"v1".to_vec())]);

    let p1 = kv::list_keys_page("batch", Some("item:"), None, Some(2)).unwrap();
    assert_eq!(p1.keys, vec!["item:1", "item:2"]);
    assert!(!p1.list_complete);
    assert_eq!(p1.cursor.as_deref(), Some("item:2"));

    let p2 = kv::list_keys_page("batch", Some("item:"), p1.cursor.as_deref(), Some(2)).unwrap();
    assert_eq!(p2.keys, vec!["item:3"]);
    assert!(p2.list_complete);
    assert!(p2.cursor.is_none());

    // Delete item:2 via set_many ttl_ms = Some(0), then delete_many remaining.
    kv::set_many(
        "batch",
        &[kv::SetManyEntry {
            key: String::from("item:2"),
            value: Vec::new(),
            ttl_ms: Some(0),
        }],
    )
    .unwrap();
    let del = kv::delete_many(
        "batch",
        &[
            String::from("item:2"),
            String::from("item:1"),
            String::from("item:3"),
        ],
    )
    .unwrap();
    assert_eq!(del, vec![false, true, true]);

    // Batch size > 100 rejected.
    let too_many: Vec<String> = (0..101).map(|i| format!("k{i}")).collect();
    assert!(kv::get_many("batch", &too_many).is_err());
    assert!(kv::delete_many("batch", &too_many).is_err());
    assert!(kv::list_keys_page("batch", None, None, Some(0)).is_err());
}
