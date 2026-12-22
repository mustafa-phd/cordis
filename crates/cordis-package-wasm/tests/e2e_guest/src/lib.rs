#![forbid(unsafe_code)]

#[cfg(all(feature = "v2", target_arch = "wasm32"))]
mod v2;

#[cfg(not(feature = "v2"))]
mod v1 {
    use std::cell::RefCell;

    use cordis_package_sdk::fs::{self, WatchEvent};
    use cordis_package_sdk::prelude::*;
    use cordis_package_sdk::services::{http, package_manager, server, ssr};

    thread_local! {
        static WATCH_EVENTS: RefCell<Vec<WatchEvent>> = const { RefCell::new(Vec::new()) };
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct E2eConfig {
        pub mount_init_route: bool,
        pub init_route_path: String,
        pub register_ssr_hook: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsWorkflowSummary {
        pub content: Vec<u8>,
        pub size: u64,
        pub dir_entries: Vec<String>,
        pub removed_exists: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct FsEscapeRequest {
        pub op: String,
        pub path: String,
        pub target: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PmQueryResponse {
        pub list: Vec<package_manager::PackageInfo>,
        pub found: Option<package_manager::PackageInfo>,
        pub resolved: Option<String>,
    }

    fn apply(config: E2eConfig) -> Result<(), String> {
        if config.mount_init_route {
            server::register_route("GET", &config.init_route_path, "http:init_item")
                .map_err(|err| err.to_string())?;
        }
        if config.register_ssr_hook {
            ssr::register_head_hook("ssr:head", 10).map_err(|err| err.to_string())?;
        }

        on_reply("http:init_item", |req: server::HttpRequestEnvelope| {
            let id = req
                .params
                .get("id")
                .cloned()
                .unwrap_or_else(|| "missing".to_string());
            let mut resp = server::HttpResponseEnvelope::text(format!("item:{id}"));
            resp.headers
                .push(("x-wasm-e2e".to_string(), "init-route".to_string()));
            Ok(resp)
        })?;

        on_reply("http:dynamic_post", |req: server::HttpRequestEnvelope| {
            let mut resp = server::HttpResponseEnvelope::with_status(201, req.body);
            resp.headers
                .push(("x-wasm-e2e".to_string(), "dynamic-route".to_string()));
            Ok(resp)
        })?;

        on_reply(
            "cmd:mount_dynamic",
            |(method, path, event_name): (String, String, String)| {
                server::register_route(&method, &path, &event_name).map_err(|err| err.to_string())
            },
        )?;

        on_reply("cmd:unmount_route", |route_id: u64| {
            server::unregister_route(route_id).map_err(|err| err.to_string())
        })?;

        on_reply("cmd:http_get", |url: String| {
            http::get(&url).map_err(|err| err.to_string())
        })?;

        on_reply(
            "cmd:ssr_render",
            |(fragment, path, props): (String, String, String)| {
                ssr::render_fragment(&fragment, &path, &props).map_err(|err| err.to_string())
            },
        )?;

        on_reply("ssr:head", |(path, _title): (String, String)| {
            Ok(vec![ssr::HeadElement::Meta {
                name: "x-guest-path".to_string(),
                content: path,
            }])
        })?;

        on_reply("cmd:pm_query", |pkg_name: String| {
            let list = package_manager::list().map_err(|err| err.to_string())?;
            let found = package_manager::get(&pkg_name).map_err(|err| err.to_string())?;
            let resolved =
                package_manager::resolve(&pkg_name, None).map_err(|err| err.to_string())?;
            Ok(PmQueryResponse {
                list,
                found,
                resolved,
            })
        })?;

        on_reply("cmd:fs_workflow", |(): ()| {
            fs::mkdir("work/nested", true).map_err(|err| err.to_string())?;
            fs::write_file("work/nested/draft.txt", b"hello-wit-fs")
                .map_err(|err| err.to_string())?;
            fs::rename("work/nested/draft.txt", "work/nested/final.txt")
                .map_err(|err| err.to_string())?;
            let content = fs::read_file("work/nested/final.txt").map_err(|err| err.to_string())?;
            let meta = fs::stat("work/nested/final.txt").map_err(|err| err.to_string())?;
            let dir_entries: Vec<String> = fs::read_dir("work/nested")
                .map_err(|err| err.to_string())?
                .into_iter()
                .map(|entry| entry.name)
                .collect();
            fs::remove("work/nested/final.txt", false, false).map_err(|err| err.to_string())?;
            let removed_exists = fs::stat("work/nested/final.txt").is_ok();
            fs::remove("work", true, false).map_err(|err| err.to_string())?;
            Ok(FsWorkflowSummary {
                content,
                size: meta.size,
                dir_entries,
                removed_exists,
            })
        })?;

        on_reply("cmd:fs_watch", |(path, event_name): (String, String)| {
            fs::watch(&path, &event_name).map_err(|err| err.to_string())
        })?;

        on_reply("cmd:fs_unwatch", |watch_id: u64| {
            fs::unwatch(watch_id).map_err(|err| err.to_string())
        })?;

        on("fs:watch", |event: WatchEvent| {
            WATCH_EVENTS.with(|slot| slot.borrow_mut().push(event));
        })?;

        on_reply("cmd:take_watch_events", |(): ()| {
            let events = WATCH_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
            Ok(events)
        })?;

        on_reply("cmd:fs_escape", |req: FsEscapeRequest| {
            let res = match req.op.as_str() {
                "mkdir" => fs::mkdir(&req.path, true),
                "remove" => fs::remove(&req.path, true, true),
                "rename" => fs::rename(&req.path, &req.target),
                "watch" => fs::watch(&req.path, "fs:watch").map(|_| ()),
                other => return Err(format!("unknown fs op: {other}")),
            };
            res.map_err(|err| err.to_string())
        })?;

        Ok(())
    }

    plugin!(E2eConfig, apply);
}
