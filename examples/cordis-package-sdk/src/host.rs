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

    pub(crate) fn fs_mkdir(virtual_path: &str, recursive: bool) -> Result<(), String> {
        plugin::fs::mkdir(virtual_path, recursive)
    }

    pub(crate) fn fs_remove(
        virtual_path: &str,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        plugin::fs::remove(virtual_path, recursive, force)
    }

    pub(crate) fn fs_rename(from_path: &str, to_path: &str) -> Result<(), String> {
        plugin::fs::rename(from_path, to_path)
    }

    pub(crate) fn fs_watch(virtual_path: &str, event_name: &str) -> Result<u64, String> {
        plugin::fs::watch(virtual_path, event_name)
    }

    pub(crate) fn fs_unwatch(watch_id: u64) -> Result<(), String> {
        plugin::fs::unwatch(watch_id)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    extern crate std;

    use super::*;
    use crate::ConfigSchema;
    use crate::codec::{GuestError, decode, encode};
    use crate::fs::{DirEntry, EntryType, Stats};
    use crate::runtime;
    use crate::v2::{self, CordisPluginV2};
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::ToString;
    use core::cell::RefCell;
    use hashbrown::{HashMap, HashSet};
    use serde::{Serialize, de::DeserializeOwned};
    use std::rc::Rc;

    pub(crate) type MockServiceFn = Rc<dyn Fn(&str, &[u8]) -> Result<Vec<u8>, String>>;
    pub(crate) type MockMethodFn = Rc<dyn Fn(&[u8]) -> Result<Vec<u8>, String>>;
    type MockHttpFn = Rc<dyn Fn(&v2::http::HttpRequest) -> Result<v2::http::HttpResponse, String>>;
    type MockSsrFragmentFn = Rc<
        dyn Fn(&v2::ssr::RenderFragmentRequest) -> Result<v2::ssr::RenderFragmentResponse, String>,
    >;
    type MockSsrTemplateFn = Rc<
        dyn Fn(&v2::ssr::RenderTemplateRequest) -> Result<v2::ssr::RenderTemplateResponse, String>,
    >;

    struct MockKvEntry {
        value: Vec<u8>,
        expires_at_ms: Option<u64>,
        version: u64,
    }

    impl MockKvEntry {
        fn is_expired(&self, now_ms: u64) -> bool {
            self.expires_at_ms.is_some_and(|exp| now_ms >= exp)
        }
    }

    fn mock_now_utc_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    struct MockHostState {
        services: HashMap<String, MockServiceFn>,
        service_methods: HashMap<(String, String), MockMethodFn>,
        registered_services: HashSet<String>,
        emitted: Vec<(String, Vec<u8>)>,
        next_sub_id: u64,
        subscriptions: HashMap<u64, String>,
        next_watch_id: u64,
        watches: HashMap<u64, (String, String)>,
        files: HashMap<String, Vec<u8>>,
        stats: HashMap<String, Stats>,
        dirs: HashMap<String, Vec<DirEntry>>,
        seeded_dirs: HashSet<String>,
        // v2 capability state (all O(1) hashbrown lookups)
        kv_stores: HashMap<String, HashMap<String, MockKvEntry>>,
        next_kv_version: u64,
        variables: HashMap<String, String>,
        env_allowed: HashSet<String>,
        env_vars: HashMap<String, String>,
        http_handler: Option<MockHttpFn>,
        http_responses: HashMap<(String, String), v2::http::HttpResponse>,
        http_requests: Vec<v2::http::HttpRequest>,
        logs: Vec<v2::logger::LogEntry>,
        next_timer_id: u64,
        timers: HashMap<u64, v2::timer::ScheduleTimerRequest>,
        cron_timers: HashMap<u64, v2::timer::ScheduleCronRequest>,
        named_timers: HashMap<String, v2::timer::NamedTimerInfo>,
        next_route_id: u64,
        server_routes: HashMap<u64, (String, String, String)>,
        next_ssr_hook_id: u64,
        ssr_head_hooks: HashMap<u64, (String, i32)>,
        next_ssr_slot_id: u64,
        ssr_slot_providers: HashMap<u64, (String, v2::ssr::SlotProviderSource, i32)>,
        ssr_fragment_handler: Option<MockSsrFragmentFn>,
        ssr_fragments: HashMap<String, v2::ssr::RenderFragmentResponse>,
        ssr_template_handler: Option<MockSsrTemplateFn>,
        ssr_templates: HashMap<String, v2::ssr::RenderTemplateResponse>,
        packages: HashMap<String, v2::package_manager::PackageInfo>,
        package_resolutions: HashMap<(String, Option<String>), String>,
        package_agent: Option<v2::package_manager::AgentInfo>,
    }

    impl MockHostState {
        fn new() -> Self {
            Self {
                services: HashMap::new(),
                service_methods: HashMap::new(),
                registered_services: HashSet::new(),
                emitted: Vec::new(),
                next_sub_id: 1,
                subscriptions: HashMap::new(),
                next_watch_id: 1,
                watches: HashMap::new(),
                files: HashMap::new(),
                stats: HashMap::new(),
                dirs: HashMap::new(),
                seeded_dirs: HashSet::new(),
                kv_stores: HashMap::new(),
                next_kv_version: 0,
                variables: HashMap::new(),
                env_allowed: HashSet::new(),
                env_vars: HashMap::new(),
                http_handler: None,
                http_responses: HashMap::new(),
                http_requests: Vec::new(),
                logs: Vec::new(),
                next_timer_id: 1,
                timers: HashMap::new(),
                cron_timers: HashMap::new(),
                named_timers: HashMap::new(),
                next_route_id: 1,
                server_routes: HashMap::new(),
                next_ssr_hook_id: 1,
                ssr_head_hooks: HashMap::new(),
                next_ssr_slot_id: 1,
                ssr_slot_providers: HashMap::new(),
                ssr_fragment_handler: None,
                ssr_fragments: HashMap::new(),
                ssr_template_handler: None,
                ssr_templates: HashMap::new(),
                packages: HashMap::new(),
                package_resolutions: HashMap::new(),
                package_agent: None,
            }
        }
    }

    std::thread_local! {
        static MOCK_HOST: RefCell<MockHostState> = RefCell::new(MockHostState::new());
    }

    fn to_v2_entry_type(entry_type: EntryType) -> v2::fs::EntryType {
        match entry_type {
            EntryType::File => v2::fs::EntryType::File,
            EntryType::Directory => v2::fs::EntryType::Directory,
            EntryType::Symlink => v2::fs::EntryType::Symlink,
            EntryType::Other => v2::fs::EntryType::Other,
        }
    }

    fn from_v2_entry_type(entry_type: v2::fs::EntryType) -> EntryType {
        match entry_type {
            v2::fs::EntryType::File => EntryType::File,
            v2::fs::EntryType::Directory => EntryType::Directory,
            v2::fs::EntryType::Symlink => EntryType::Symlink,
            v2::fs::EntryType::Other => EntryType::Other,
        }
    }

    fn to_v2_stats(stats: Stats) -> v2::fs::Stats {
        v2::fs::Stats {
            entry_type: to_v2_entry_type(stats.entry_type),
            size: stats.size,
            mtime_ms: stats.mtime_ms,
            mode: stats.mode,
            ino: stats.ino,
            dev: stats.dev,
            version: stats.version,
        }
    }

    fn from_v2_stats(stats: v2::fs::Stats) -> Stats {
        Stats {
            entry_type: from_v2_entry_type(stats.entry_type),
            size: stats.size,
            mtime_ms: stats.mtime_ms,
            mode: stats.mode,
            ino: stats.ino,
            dev: stats.dev,
            version: stats.version,
        }
    }

    fn to_v2_dir_entry(entry: DirEntry) -> v2::fs::DirEntry {
        v2::fs::DirEntry {
            name: entry.name,
            entry_type: to_v2_entry_type(entry.entry_type),
        }
    }

    fn from_v2_dir_entry(entry: v2::fs::DirEntry) -> DirEntry {
        DirEntry {
            name: entry.name,
            entry_type: from_v2_entry_type(entry.entry_type),
        }
    }

    fn resolve_stat(state: &MockHostState, virtual_path: &str) -> Result<Stats, String> {
        state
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
            .or_else(|| {
                state.dirs.get(virtual_path).map(|_| Stats {
                    entry_type: EntryType::Directory,
                    size: 0,
                    mtime_ms: 0,
                    mode: Some(0o755),
                    ino: None,
                    dev: None,
                    version: None,
                })
            })
            .ok_or_else(|| format!("NotFound: {virtual_path}"))
    }

    fn resolve_dir_entries(
        state: &MockHostState,
        virtual_path: &str,
    ) -> Result<Vec<DirEntry>, String> {
        if state.seeded_dirs.contains(virtual_path)
            && let Some(entries) = state.dirs.get(virtual_path)
        {
            return Ok(entries.clone());
        }

        let normalized = virtual_path.trim_end_matches('/');
        if !state.dirs.contains_key(virtual_path) && normalized != "." && !normalized.is_empty() {
            return Err(format!("NotFound: {virtual_path}"));
        }

        let prefix = if normalized == "." || normalized.is_empty() {
            String::new()
        } else {
            format!("{normalized}/")
        };

        let mut seen: HashMap<String, EntryType> = HashMap::new();
        for key in state.dirs.keys() {
            if let Some(rest) = key.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
                && rest != "."
            {
                seen.insert(rest.to_string(), EntryType::Directory);
            }
        }
        for key in state.files.keys() {
            if let Some(rest) = key.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                seen.insert(rest.to_string(), EntryType::File);
            }
        }

        let mut entries: Vec<DirEntry> = seen
            .into_iter()
            .map(|(name, entry_type)| DirEntry { name, entry_type })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub(crate) fn service_call(
        service_name: &str,
        method: &str,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let method_key = (service_name.to_string(), method.to_string());
        let (method_handler, service_handler, is_registered) = MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            (
                state.service_methods.get(&method_key).cloned(),
                state.services.get(service_name).cloned(),
                state.registered_services.contains(service_name),
            )
        });
        if let Some(f) = method_handler {
            return f(payload);
        }
        if let Some(f) = service_handler {
            return f(method, payload);
        }
        if is_registered {
            Err(format!(
                "unknown method \"{method}\" on service \"{service_name}\""
            ))
        } else {
            Err(format!(
                "capability denied: mock service \"{service_name}\" is not registered"
            ))
        }
    }

    pub(crate) fn has_service(service_name: &str) -> bool {
        MOCK_HOST.with(|cell| cell.borrow().registered_services.contains(service_name))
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
            let stats = resolve_stat(&state, virtual_path)?;
            encode(&stats).map_err(String::from)
        })
    }

    pub(crate) fn v2_fs_stat(virtual_path: &str) -> Result<v2::fs::Stats, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            resolve_stat(&state, virtual_path).map(to_v2_stats)
        })
    }

    pub(crate) fn fs_read_dir(virtual_path: &str) -> Result<Vec<u8>, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            let entries = resolve_dir_entries(&state, virtual_path)?;
            encode(&entries).map_err(String::from)
        })
    }

    pub(crate) fn v2_fs_read_dir(virtual_path: &str) -> Result<Vec<v2::fs::DirEntry>, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            resolve_dir_entries(&state, virtual_path)
                .map(|entries| entries.into_iter().map(to_v2_dir_entry).collect())
        })
    }

    fn insert_dir_entry(state: &mut MockHostState, dir_path: &str) {
        state.dirs.entry(dir_path.to_string()).or_default();
        state
            .stats
            .entry(dir_path.to_string())
            .or_insert_with(|| Stats {
                entry_type: EntryType::Directory,
                size: 0,
                mtime_ms: 0,
                mode: Some(0o755),
                ino: None,
                dev: None,
                version: None,
            });
    }

    pub(crate) fn fs_mkdir(virtual_path: &str, recursive: bool) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            if state.dirs.contains_key(virtual_path) {
                if recursive {
                    return Ok(());
                }
                return Err(format!("AlreadyExists: {virtual_path}"));
            }
            if recursive {
                let mut current = String::new();
                for segment in virtual_path.split('/') {
                    if segment.is_empty() {
                        continue;
                    }
                    if !current.is_empty() {
                        current.push('/');
                    }
                    current.push_str(segment);
                    insert_dir_entry(&mut state, &current);
                }
            }
            insert_dir_entry(&mut state, virtual_path);
            Ok(())
        })
    }

    pub(crate) fn fs_remove(
        virtual_path: &str,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let removed_file = state.files.remove(virtual_path).is_some();
            let removed_dir = state.dirs.remove(virtual_path).is_some();
            state.seeded_dirs.remove(virtual_path);
            state.stats.remove(virtual_path);
            if recursive {
                let prefix = format!("{}/", virtual_path.trim_end_matches('/'));
                state.files.retain(|k, _| !k.starts_with(&prefix));
                state.dirs.retain(|k, _| !k.starts_with(&prefix));
                state.seeded_dirs.retain(|k| !k.starts_with(&prefix));
                state.stats.retain(|k, _| !k.starts_with(&prefix));
            }
            if removed_file || removed_dir || force {
                Ok(())
            } else {
                Err(format!("NotFound: {virtual_path}"))
            }
        })
    }

    pub(crate) fn fs_rename(from_path: &str, to_path: &str) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            if let Some(bytes) = state.files.remove(from_path) {
                let stat = state.stats.remove(from_path);
                state.files.insert(to_path.to_string(), bytes);
                if let Some(s) = stat {
                    state.stats.insert(to_path.to_string(), s);
                }
                return Ok(());
            }
            if let Some(entries) = state.dirs.remove(from_path) {
                let was_seeded = state.seeded_dirs.remove(from_path);
                let stat = state.stats.remove(from_path);
                state.dirs.insert(to_path.to_string(), entries);
                if was_seeded {
                    state.seeded_dirs.insert(to_path.to_string());
                }
                if let Some(s) = stat {
                    state.stats.insert(to_path.to_string(), s);
                }
                let from_prefix = format!("{}/", from_path.trim_end_matches('/'));
                let to_prefix = format!("{}/", to_path.trim_end_matches('/'));

                let nested_files: Vec<(String, Vec<u8>)> = state
                    .files
                    .extract_if(|k, _| k.starts_with(&from_prefix))
                    .collect();
                for (k, v) in nested_files {
                    if let Some(suffix) = k.strip_prefix(&from_prefix) {
                        state.files.insert(format!("{to_prefix}{suffix}"), v);
                    }
                }
                let nested_dirs: Vec<(String, Vec<DirEntry>)> = state
                    .dirs
                    .extract_if(|k, _| k.starts_with(&from_prefix))
                    .collect();
                for (k, v) in nested_dirs {
                    if let Some(suffix) = k.strip_prefix(&from_prefix) {
                        state.dirs.insert(format!("{to_prefix}{suffix}"), v);
                    }
                }
                let nested_seeded: Vec<String> = state
                    .seeded_dirs
                    .extract_if(|k| k.starts_with(&from_prefix))
                    .collect();
                for k in nested_seeded {
                    if let Some(suffix) = k.strip_prefix(&from_prefix) {
                        state.seeded_dirs.insert(format!("{to_prefix}{suffix}"));
                    }
                }
                let nested_stats: Vec<(String, Stats)> = state
                    .stats
                    .extract_if(|k, _| k.starts_with(&from_prefix))
                    .collect();
                for (k, v) in nested_stats {
                    if let Some(suffix) = k.strip_prefix(&from_prefix) {
                        state.stats.insert(format!("{to_prefix}{suffix}"), v);
                    }
                }
                return Ok(());
            }
            Err(format!("NotFound: {from_path}"))
        })
    }

    pub(crate) fn fs_watch(virtual_path: &str, event_name: &str) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_watch_id;
            state.next_watch_id += 1;
            state
                .watches
                .insert(id, (virtual_path.to_string(), event_name.to_string()));
            Ok(id)
        })
    }

    pub(crate) fn fs_unwatch(watch_id: u64) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let removed = cell.borrow_mut().watches.remove(&watch_id);
            match removed {
                Some(_) => Ok(()),
                None => Err(format!("unknown watch id {watch_id}")),
            }
        })
    }

    // ── v2 capability host bridges ─────────────────────────────────────────

    pub(crate) fn v2_http_request(
        req: &v2::http::HttpRequest,
    ) -> Result<v2::http::HttpResponse, String> {
        let key = (req.method.to_ascii_uppercase(), req.url.clone());
        let (seeded, handler) = MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            state.http_requests.push(req.clone());
            (
                state.http_responses.get(&key).cloned(),
                state.http_handler.clone(),
            )
        });
        if let Some(resp) = seeded {
            return Ok(resp);
        }
        if let Some(handler) = handler {
            return handler(req);
        }
        Err(format!(
            "no mock HTTP handler registered for {} {}",
            req.method, req.url
        ))
    }

    pub(crate) fn v2_timer_schedule(req: &v2::timer::ScheduleTimerRequest) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_timer_id;
            state.next_timer_id += 1;
            state.timers.insert(id, req.clone());
            Ok(id)
        })
    }

    pub(crate) fn v2_timer_cancel(timer_id: u64) -> Result<bool, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let removed = state.timers.remove(&timer_id).is_some()
                || state.cron_timers.remove(&timer_id).is_some();
            if removed {
                return Ok(true);
            }
            let named_key = state
                .named_timers
                .iter()
                .find_map(|(k, v)| (v.timer_id == timer_id).then(|| k.clone()));
            if let Some(key) = named_key {
                state.named_timers.remove(&key);
                return Ok(true);
            }
            Ok(false)
        })
    }

    pub(crate) fn v2_timer_schedule_cron(
        req: &v2::timer::ScheduleCronRequest,
    ) -> Result<u64, String> {
        if req.expression.trim().is_empty() {
            return Err(String::from("invalid cron expression: empty"));
        }
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_timer_id;
            state.next_timer_id += 1;
            state.cron_timers.insert(id, req.clone());
            Ok(id)
        })
    }

    pub(crate) fn v2_timer_schedule_named(
        req: &v2::timer::ScheduleNamedTimerRequest,
    ) -> Result<u64, String> {
        if req.name.is_empty() {
            return Err(String::from("timer name must not be empty"));
        }
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            if state.named_timers.contains_key(&req.name)
                && req.policy == v2::timer::ConflictPolicy::Reject
            {
                return Err(format!("named timer \"{}\" already exists", req.name));
            }
            let id = state.next_timer_id;
            state.next_timer_id += 1;
            let info = v2::timer::NamedTimerInfo {
                name: req.name.clone(),
                timer_id: id,
                kind: req.kind.clone(),
                next_run_utc_ms: Some(mock_now_utc_ms() as i64),
                paused: false,
                last_run_utc_ms: None,
                run_count: 0,
                skipped_count: 0,
                running: false,
            };
            state.named_timers.insert(req.name.clone(), info);
            Ok(id)
        })
    }

    pub(crate) fn v2_timer_pause_named(name: &str) -> Result<bool, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let Some(info) = state.named_timers.get_mut(name) else {
                return Ok(false);
            };
            info.paused = true;
            Ok(true)
        })
    }

    pub(crate) fn v2_timer_resume_named(name: &str) -> Result<bool, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let Some(info) = state.named_timers.get_mut(name) else {
                return Ok(false);
            };
            info.paused = false;
            Ok(true)
        })
    }

    pub(crate) fn v2_timer_cancel_named(name: &str) -> Result<bool, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow_mut().named_timers.remove(name).is_some()))
    }

    pub(crate) fn v2_timer_get_named(
        name: &str,
    ) -> Result<Option<v2::timer::NamedTimerInfo>, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow().named_timers.get(name).cloned()))
    }

    pub(crate) fn v2_timer_list_named() -> Result<Vec<v2::timer::NamedTimerInfo>, String> {
        MOCK_HOST.with(|cell| {
            let mut timers: Vec<_> = cell.borrow().named_timers.values().cloned().collect();
            timers.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(timers)
        })
    }

    pub(crate) fn v2_logger_log(entry: &v2::logger::LogEntry) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            cell.borrow_mut().logs.push(entry.clone());
        });
        Ok(())
    }

    pub(crate) fn v2_env_get(key: &str) -> Result<Option<String>, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            if !state.env_allowed.contains(key) {
                return Err(format!(
                    "capability denied: env key \"{key}\" is not allowlisted"
                ));
            }
            Ok(state.env_vars.get(key).cloned())
        })
    }

    pub(crate) fn v2_env_list_keys() -> Result<Vec<String>, String> {
        MOCK_HOST.with(|cell| {
            let mut keys: Vec<String> = cell.borrow().env_allowed.iter().cloned().collect();
            keys.sort();
            Ok(keys)
        })
    }

    pub(crate) fn v2_server_register_route(
        method: &str,
        path: &str,
        event_name: &str,
    ) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_route_id;
            state.next_route_id += 1;
            state.server_routes.insert(
                id,
                (method.to_string(), path.to_string(), event_name.to_string()),
            );
            Ok(id)
        })
    }

    pub(crate) fn v2_server_unregister_route(route_id: u64) -> Result<bool, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow_mut().server_routes.remove(&route_id).is_some()))
    }

    pub(crate) fn v2_ssr_render_fragment(
        req: &v2::ssr::RenderFragmentRequest,
    ) -> Result<v2::ssr::RenderFragmentResponse, String> {
        let (seeded, handler) = MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            (
                state.ssr_fragments.get(&req.fragment).cloned(),
                state.ssr_fragment_handler.clone(),
            )
        });
        if let Some(resp) = seeded {
            return Ok(resp);
        }
        if let Some(handler) = handler {
            return handler(req);
        }
        Err(format!(
            "no mock SSR fragment handler registered for \"{}\"",
            req.fragment
        ))
    }

    pub(crate) fn v2_ssr_register_head_hook(
        event_name: &str,
        priority: i32,
    ) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_ssr_hook_id;
            state.next_ssr_hook_id += 1;
            state
                .ssr_head_hooks
                .insert(id, (event_name.to_string(), priority));
            Ok(id)
        })
    }

    pub(crate) fn v2_ssr_unregister_head_hook(hook_id: u64) -> Result<bool, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow_mut().ssr_head_hooks.remove(&hook_id).is_some()))
    }

    pub(crate) fn v2_ssr_render_template(
        req: &v2::ssr::RenderTemplateRequest,
    ) -> Result<v2::ssr::RenderTemplateResponse, String> {
        let (seeded, handler) = MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            (
                state.ssr_templates.get(&req.template_id).cloned(),
                state.ssr_template_handler.clone(),
            )
        });
        if let Some(resp) = seeded {
            return Ok(resp);
        }
        if let Some(handler) = handler {
            return handler(req);
        }
        Err(format!(
            "no mock SSR template handler registered for \"{}\"",
            req.template_id
        ))
    }

    pub(crate) fn v2_ssr_register_slot_provider(
        slot_name: &str,
        source: &v2::ssr::SlotProviderSource,
        priority: i32,
    ) -> Result<u64, String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let id = state.next_ssr_slot_id;
            state.next_ssr_slot_id += 1;
            state
                .ssr_slot_providers
                .insert(id, (slot_name.to_string(), source.clone(), priority));
            Ok(id)
        })
    }

    pub(crate) fn v2_ssr_unregister_slot_provider(slot_id: u64) -> Result<bool, String> {
        MOCK_HOST.with(|cell| {
            Ok(cell
                .borrow_mut()
                .ssr_slot_providers
                .remove(&slot_id)
                .is_some())
        })
    }

    pub(crate) fn v2_pm_get(
        name: &str,
    ) -> Result<Option<v2::package_manager::PackageInfo>, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow().packages.get(name).cloned()))
    }

    pub(crate) fn v2_pm_list_packages() -> Result<Vec<v2::package_manager::PackageInfo>, String> {
        MOCK_HOST.with(|cell| {
            let mut pkgs: Vec<_> = cell.borrow().packages.values().cloned().collect();
            pkgs.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(pkgs)
        })
    }

    pub(crate) fn v2_pm_resolve(
        specifier: &str,
        from_dir: Option<&str>,
    ) -> Result<Option<String>, String> {
        MOCK_HOST.with(|cell| {
            let state = cell.borrow();
            let exact = (specifier.to_string(), from_dir.map(ToString::to_string));
            if let Some(resolved) = state.package_resolutions.get(&exact) {
                return Ok(Some(resolved.clone()));
            }
            if from_dir.is_some() {
                let fallback = (specifier.to_string(), None);
                return Ok(state.package_resolutions.get(&fallback).cloned());
            }
            Ok(None)
        })
    }

    pub(crate) fn v2_pm_agent() -> Result<v2::package_manager::AgentInfo, String> {
        MOCK_HOST.with(|cell| {
            cell.borrow()
                .package_agent
                .clone()
                .ok_or_else(|| String::from("no mock package manager agent configured"))
        })
    }

    pub(crate) fn v2_kv_get(store: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            Ok(cell
                .borrow()
                .kv_stores
                .get(store)
                .and_then(|map| map.get(key))
                .filter(|entry| !entry.is_expired(now_ms))
                .map(|entry| entry.value.clone()))
        })
    }

    pub(crate) fn v2_kv_set(store: &str, key: &str, value: &[u8]) -> Result<(), String> {
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            state.next_kv_version = state.next_kv_version.saturating_add(1).max(1);
            let version = state.next_kv_version;
            state
                .kv_stores
                .entry(store.to_string())
                .or_default()
                .insert(
                    key.to_string(),
                    MockKvEntry {
                        value: value.to_vec(),
                        expires_at_ms: None,
                        version,
                    },
                );
        });
        Ok(())
    }

    pub(crate) fn v2_kv_set_with_ttl(
        store: &str,
        key: &str,
        value: &[u8],
        ttl_ms: u64,
    ) -> Result<(), String> {
        let expires_at_ms = Some(mock_now_utc_ms().saturating_add(ttl_ms));
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            state.next_kv_version = state.next_kv_version.saturating_add(1).max(1);
            let version = state.next_kv_version;
            state
                .kv_stores
                .entry(store.to_string())
                .or_default()
                .insert(
                    key.to_string(),
                    MockKvEntry {
                        value: value.to_vec(),
                        expires_at_ms,
                        version,
                    },
                );
        });
        Ok(())
    }

    pub(crate) fn v2_kv_delete(store: &str, key: &str) -> Result<bool, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            Ok(cell
                .borrow_mut()
                .kv_stores
                .get_mut(store)
                .and_then(|map| map.remove(key))
                .is_some_and(|entry| !entry.is_expired(now_ms)))
        })
    }

    pub(crate) fn v2_kv_exists(store: &str, key: &str) -> Result<bool, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            Ok(cell
                .borrow()
                .kv_stores
                .get(store)
                .and_then(|map| map.get(key))
                .is_some_and(|entry| !entry.is_expired(now_ms)))
        })
    }

    pub(crate) fn v2_kv_list_keys(store: &str) -> Result<Vec<String>, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            let mut keys: Vec<String> = cell
                .borrow()
                .kv_stores
                .get(store)
                .map(|map| {
                    map.iter()
                        .filter(|(_, entry)| !entry.is_expired(now_ms))
                        .map(|(k, _)| k.clone())
                        .collect()
                })
                .unwrap_or_default();
            keys.sort();
            Ok(keys)
        })
    }

    pub(crate) fn v2_kv_list_keys_prefix(store: &str, prefix: &str) -> Result<Vec<String>, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            let mut keys: Vec<String> = cell
                .borrow()
                .kv_stores
                .get(store)
                .map(|map| {
                    map.iter()
                        .filter(|(k, entry)| k.starts_with(prefix) && !entry.is_expired(now_ms))
                        .map(|(k, _)| k.clone())
                        .collect()
                })
                .unwrap_or_default();
            keys.sort();
            Ok(keys)
        })
    }

    pub(crate) fn v2_kv_increment(
        store: &str,
        key: &str,
        delta: i64,
        ttl_ms: Option<u64>,
    ) -> Result<i64, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let (current, existing_exp) = match state
                .kv_stores
                .get(store)
                .and_then(|map| map.get(key))
                .filter(|entry| !entry.is_expired(now_ms))
            {
                Some(entry) => {
                    let parsed = core::str::from_utf8(&entry.value)
                        .ok()
                        .and_then(|s| s.parse::<i64>().ok())
                        .ok_or_else(|| {
                            format!("kv key \"{key}\" in store \"{store}\" is not a valid integer")
                        })?;
                    (parsed, entry.expires_at_ms)
                }
                None => (0i64, None),
            };
            let next_val = current.checked_add(delta).ok_or_else(|| {
                format!("kv increment overflow for key \"{key}\" in store \"{store}\"")
            })?;
            let expires_at_ms = match ttl_ms {
                Some(t) => Some(now_ms.saturating_add(t)),
                None => existing_exp,
            };
            state.next_kv_version = state.next_kv_version.saturating_add(1).max(1);
            let version = state.next_kv_version;
            state
                .kv_stores
                .entry(store.to_string())
                .or_default()
                .insert(
                    key.to_string(),
                    MockKvEntry {
                        value: next_val.to_string().into_bytes(),
                        expires_at_ms,
                        version,
                    },
                );
            Ok(next_val)
        })
    }

    pub(crate) fn v2_kv_get_with_version(
        store: &str,
        key: &str,
    ) -> Result<Option<v2::kv::VersionedValue>, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            Ok(cell
                .borrow()
                .kv_stores
                .get(store)
                .and_then(|map| map.get(key))
                .filter(|entry| !entry.is_expired(now_ms))
                .map(|entry| v2::kv::VersionedValue {
                    value: entry.value.clone(),
                    version: entry.version,
                }))
        })
    }

    pub(crate) fn v2_kv_compare_and_swap(
        store: &str,
        key: &str,
        expected_version: Option<u64>,
        value: &[u8],
        ttl_ms: Option<u64>,
    ) -> Result<v2::kv::CasResult, String> {
        let now_ms = mock_now_utc_ms();
        MOCK_HOST.with(|cell| {
            let mut state = cell.borrow_mut();
            let current_version = state
                .kv_stores
                .get(store)
                .and_then(|map| map.get(key))
                .filter(|entry| !entry.is_expired(now_ms))
                .map(|entry| entry.version);
            if current_version != expected_version {
                return Ok(v2::kv::CasResult {
                    swapped: false,
                    version: current_version.unwrap_or(0),
                });
            }
            state.next_kv_version = state.next_kv_version.saturating_add(1).max(1);
            let version = state.next_kv_version;
            state
                .kv_stores
                .entry(store.to_string())
                .or_default()
                .insert(
                    key.to_string(),
                    MockKvEntry {
                        value: value.to_vec(),
                        expires_at_ms: ttl_ms.map(|t| now_ms.saturating_add(t)),
                        version,
                    },
                );
            Ok(v2::kv::CasResult {
                swapped: true,
                version,
            })
        })
    }

    pub(crate) fn v2_variables_get(key: &str) -> Result<Option<String>, String> {
        MOCK_HOST.with(|cell| Ok(cell.borrow().variables.get(key).cloned()))
    }

    pub(crate) fn v2_variables_list_keys() -> Result<Vec<String>, String> {
        MOCK_HOST.with(|cell| {
            let mut keys: Vec<String> = cell.borrow().variables.keys().cloned().collect();
            keys.sort();
            Ok(keys)
        })
    }

    /// Native host test harness for unit-testing Cordis WASM plugins via `cargo test`.
    ///
    /// Uses thread-local storage so parallel unit tests are completely isolated.
    /// Dropping [`TestHarness`] clears both mock host state (`0.1.0` and `0.2.0`) and guest
    /// runtime handlers.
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

        /// Registers a raw `postcard` mock host service handler (used as a fallback when no
        /// per-method handler was registered via [`Self::mock_service_typed`]).
        pub fn mock_service<F>(&self, service_name: &str, handler: F) -> &Self
        where
            F: Fn(&str, &[u8]) -> Result<Vec<u8>, String> + 'static,
        {
            MOCK_HOST.with(|cell| {
                let mut state = cell.borrow_mut();
                state.registered_services.insert(service_name.to_string());
                state
                    .services
                    .insert(service_name.to_string(), Rc::new(handler));
            });
            self
        }

        /// Registers a typed per-method mock host service handler that decodes `Req` with strict
        /// trailing-byte checking and encodes `Res` with `postcard`.
        ///
        /// Multiple calls for different methods on the same `service_name` compose cleanly
        /// without overwriting previously registered methods.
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
            let handler = Box::new(handler);
            let method_fn: MockMethodFn = Rc::new(move |payload| {
                let req: Req = decode(payload).map_err(String::from)?;
                let res = handler(req)?;
                encode(&res).map_err(String::from)
            });
            MOCK_HOST.with(|cell| {
                let mut state = cell.borrow_mut();
                state.registered_services.insert(service_name.to_string());
                state.service_methods.insert(
                    (service_name.to_string(), expected_method.to_string()),
                    method_fn,
                );
            });
            self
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

        /// Seeds explicit `0.2.0` [`v2::fs::Stats`] metadata for a virtual path.
        pub fn seed_stat_v2(&self, path: &str, stats: v2::fs::Stats) -> &Self {
            self.seed_stat(path, from_v2_stats(stats))
        }

        /// Seeds directory entries for a virtual directory path.
        pub fn seed_dir(&self, path: &str, entries: Vec<DirEntry>) -> &Self {
            MOCK_HOST.with(|cell| {
                let mut state = cell.borrow_mut();
                state.dirs.insert(path.to_string(), entries);
                state.seeded_dirs.insert(path.to_string());
            });
            self
        }

        /// Seeds `0.2.0` directory entries for a virtual directory path.
        pub fn seed_dir_v2(&self, path: &str, entries: Vec<v2::fs::DirEntry>) -> &Self {
            self.seed_dir(path, entries.into_iter().map(from_v2_dir_entry).collect())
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

        /// Returns currently active `(watch_id, virtual_path, event_name)` filesystem watches.
        pub fn watches(&self) -> Vec<(u64, String, String)> {
            MOCK_HOST.with(|cell| {
                let mut watches: Vec<_> = cell
                    .borrow()
                    .watches
                    .iter()
                    .map(|(&id, (path, event))| (id, path.clone(), event.clone()))
                    .collect();
                watches.sort_by_key(|(id, _, _)| *id);
                watches
            })
        }

        // ── v2 capability seeders and inspectors ───────────────────────────

        /// Seeds a value in a `0.2.0` KV store.
        pub fn seed_kv(&self, store: &str, key: &str, value: impl Into<Vec<u8>>) -> &Self {
            let bytes = value.into();
            let _ = v2_kv_set(store, key, &bytes);
            self
        }

        /// Reads a value from a `0.2.0` KV store.
        pub fn get_kv(&self, store: &str, key: &str) -> Option<Vec<u8>> {
            v2_kv_get(store, key).ok().flatten()
        }

        /// Lists all keys currently stored in a `0.2.0` KV store (sorted).
        pub fn kv_keys(&self, store: &str) -> Vec<String> {
            v2_kv_list_keys(store).unwrap_or_default()
        }

        /// Seeds a `0.2.0` runtime variable.
        pub fn seed_variable(&self, key: &str, value: impl Into<String>) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut()
                    .variables
                    .insert(key.to_string(), value.into());
            });
            self
        }

        /// Reads a `0.2.0` runtime variable.
        pub fn get_variable(&self, key: &str) -> Option<String> {
            MOCK_HOST.with(|cell| cell.borrow().variables.get(key).cloned())
        }

        /// Allowlists and seeds a `0.2.0` environment variable.
        pub fn seed_env(&self, key: &str, value: impl Into<String>) -> &Self {
            MOCK_HOST.with(|cell| {
                let mut state = cell.borrow_mut();
                state.env_allowed.insert(key.to_string());
                state.env_vars.insert(key.to_string(), value.into());
            });
            self
        }

        /// Allowlists a `0.2.0` environment variable key without setting a value (`Ok(None)`).
        pub fn allow_env_key(&self, key: &str) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().env_allowed.insert(key.to_string());
            });
            self
        }

        /// Seeds an exact `(method, url)` outbound HTTP mock response for `v2::http::request`.
        pub fn seed_http_response(
            &self,
            method: &str,
            url: &str,
            response: v2::http::HttpResponse,
        ) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut()
                    .http_responses
                    .insert((method.to_ascii_uppercase(), url.to_string()), response);
            });
            self
        }

        /// Registers a fallback mock handler for `v2::http::request`.
        pub fn mock_http<F>(&self, handler: F) -> &Self
        where
            F: Fn(&v2::http::HttpRequest) -> Result<v2::http::HttpResponse, String> + 'static,
        {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().http_handler = Some(Rc::new(handler));
            });
            self
        }

        /// Returns all outbound `v2::http::HttpRequest`s recorded so far.
        pub fn http_requests(&self) -> Vec<v2::http::HttpRequest> {
            MOCK_HOST.with(|cell| cell.borrow().http_requests.clone())
        }

        /// Clears all recorded outbound `v2::http::HttpRequest`s.
        pub fn clear_http_requests(&self) {
            MOCK_HOST.with(|cell| cell.borrow_mut().http_requests.clear());
        }

        /// Returns all structured `v2::logger::LogEntry` items captured so far.
        pub fn logs(&self) -> Vec<v2::logger::LogEntry> {
            MOCK_HOST.with(|cell| cell.borrow().logs.clone())
        }

        /// Clears all captured `v2::logger::LogEntry` items.
        pub fn clear_logs(&self) {
            MOCK_HOST.with(|cell| cell.borrow_mut().logs.clear());
        }

        /// Returns currently active `(timer_id, ScheduleTimerRequest)` entries sorted by ID.
        pub fn timers(&self) -> Vec<(u64, v2::timer::ScheduleTimerRequest)> {
            MOCK_HOST.with(|cell| {
                let mut timers: Vec<_> = cell
                    .borrow()
                    .timers
                    .iter()
                    .map(|(&id, req)| (id, req.clone()))
                    .collect();
                timers.sort_by_key(|(id, _)| *id);
                timers
            })
        }

        /// Returns currently registered `(route_id, method, path, event_name)` HTTP routes.
        pub fn routes(&self) -> Vec<(u64, String, String, String)> {
            MOCK_HOST.with(|cell| {
                let mut routes: Vec<_> = cell
                    .borrow()
                    .server_routes
                    .iter()
                    .map(|(&id, (method, path, event))| {
                        (id, method.clone(), path.clone(), event.clone())
                    })
                    .collect();
                routes.sort_by_key(|(id, _, _, _)| *id);
                routes
            })
        }

        /// Seeds a mock response for `v2::ssr::render_fragment` keyed by `fragment` name.
        pub fn seed_ssr_fragment(
            &self,
            fragment: &str,
            response: v2::ssr::RenderFragmentResponse,
        ) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut()
                    .ssr_fragments
                    .insert(fragment.to_string(), response);
            });
            self
        }

        /// Registers a fallback mock handler for `v2::ssr::render_fragment`.
        pub fn mock_ssr_fragment<F>(&self, handler: F) -> &Self
        where
            F: Fn(
                    &v2::ssr::RenderFragmentRequest,
                ) -> Result<v2::ssr::RenderFragmentResponse, String>
                + 'static,
        {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().ssr_fragment_handler = Some(Rc::new(handler));
            });
            self
        }

        /// Seeds a mock response for `v2::ssr::render_template` keyed by `template_id`.
        pub fn seed_ssr_template(
            &self,
            template_id: &str,
            response: v2::ssr::RenderTemplateResponse,
        ) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut()
                    .ssr_templates
                    .insert(template_id.to_string(), response);
            });
            self
        }

        /// Registers a fallback mock handler for `v2::ssr::render_template`.
        pub fn mock_ssr_template<F>(&self, handler: F) -> &Self
        where
            F: Fn(
                    &v2::ssr::RenderTemplateRequest,
                ) -> Result<v2::ssr::RenderTemplateResponse, String>
                + 'static,
        {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().ssr_template_handler = Some(Rc::new(handler));
            });
            self
        }

        /// Returns currently registered `(hook_id, event_name, priority)` SSR head hooks.
        pub fn ssr_head_hooks(&self) -> Vec<(u64, String, i32)> {
            MOCK_HOST.with(|cell| {
                let mut hooks: Vec<_> = cell
                    .borrow()
                    .ssr_head_hooks
                    .iter()
                    .map(|(&id, (event, priority))| (id, event.clone(), *priority))
                    .collect();
                hooks.sort_by_key(|(id, _, _)| *id);
                hooks
            })
        }

        /// Returns currently registered `(slot_id, slot_name, source, priority)` SSR slot providers.
        pub fn ssr_slot_providers(&self) -> Vec<(u64, String, v2::ssr::SlotProviderSource, i32)> {
            MOCK_HOST.with(|cell| {
                let mut slots: Vec<_> = cell
                    .borrow()
                    .ssr_slot_providers
                    .iter()
                    .map(|(&id, (name, source, priority))| {
                        (id, name.clone(), source.clone(), *priority)
                    })
                    .collect();
                slots.sort_by_key(|(id, _, _, _)| *id);
                slots
            })
        }

        /// Seeds package metadata for `v2::package_manager::get` and `list_packages`.
        pub fn seed_package(&self, info: v2::package_manager::PackageInfo) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().packages.insert(info.name.clone(), info);
            });
            self
        }

        /// Seeds a module resolution mapping for `v2::package_manager::resolve`.
        pub fn seed_package_resolution(
            &self,
            specifier: &str,
            from_dir: Option<&str>,
            resolved: impl Into<String>,
        ) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().package_resolutions.insert(
                    (specifier.to_string(), from_dir.map(ToString::to_string)),
                    resolved.into(),
                );
            });
            self
        }

        /// Seeds the package manager agent metadata for `v2::package_manager::agent`.
        pub fn seed_package_agent(&self, agent: v2::package_manager::AgentInfo) -> &Self {
            MOCK_HOST.with(|cell| {
                cell.borrow_mut().package_agent = Some(agent);
            });
            self
        }

        // ── 0.1.0 lifecycle helpers ────────────────────────────────────────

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

        // ── 0.2.0 CordisPluginV2 lifecycle drivers ─────────────────────────

        /// Queries a [`CordisPluginV2`] implementation's optional [`ConfigSchema`].
        pub fn schema_v2<P: CordisPluginV2>(&self) -> Option<ConfigSchema> {
            P::schema()
        }

        /// Converts a [`CordisPluginV2`] implementation's optional [`ConfigSchema`] into the
        /// typed `0.2.0` WIT [`v2::config_schema::ConfigSchema`] record matching `config-schema.schema`.
        pub fn schema_v2_wit<P: CordisPluginV2>(
            &self,
        ) -> Result<Option<v2::config_schema::ConfigSchema>, String> {
            v2::__schema_trait_plugin_v2::<P>()
        }

        /// Drives [`CordisPluginV2::init`] with typed `0.2.0` configuration entries.
        pub fn init_v2<P: CordisPluginV2>(
            &self,
            config: Vec<v2::types::ConfigEntry>,
        ) -> Result<Vec<u8>, String> {
            v2::__init_trait_plugin_v2::<P>(&config)
        }

        /// Drives [`CordisPluginV2::on_event`] with a raw binary event payload.
        pub fn on_event_v2<P: CordisPluginV2>(
            &self,
            event_name: &str,
            payload: &[u8],
        ) -> Result<Vec<u8>, String> {
            P::on_event(event_name, payload)
        }

        /// Encodes `value` with `postcard` and drives [`CordisPluginV2::on_event`].
        pub fn on_event_v2_typed<P: CordisPluginV2, T: Serialize + ?Sized>(
            &self,
            event_name: &str,
            value: &T,
        ) -> Result<Vec<u8>, String> {
            let bytes = encode(value).map_err(String::from)?;
            P::on_event(event_name, &bytes)
        }

        /// Drives [`CordisPluginV2::on_http_request`] with a typed HTTP request envelope.
        pub fn on_http_request_v2<P: CordisPluginV2>(
            &self,
            event_name: &str,
            request: v2::types::HttpRequestEnvelope,
        ) -> Result<v2::types::HttpResponseEnvelope, String> {
            P::on_http_request(event_name, request)
        }

        /// Drives [`CordisPluginV2::on_fs_watch`] with a typed filesystem watch event.
        pub fn on_fs_watch_v2<P: CordisPluginV2>(
            &self,
            event_name: &str,
            event: v2::fs::WatchEvent,
        ) -> Result<(), String> {
            P::on_fs_watch(event_name, event)
        }

        /// Drives [`CordisPluginV2::on_ssr_head`] with typed page info.
        pub fn on_ssr_head_v2<P: CordisPluginV2>(
            &self,
            event_name: &str,
            page: v2::ssr::PageInfo,
        ) -> Result<Vec<v2::ssr::HeadElement>, String> {
            P::on_ssr_head(event_name, page)
        }

        /// Drives [`CordisPluginV2::on_ssr_slot`] with typed `list<config-entry>` props.
        pub fn on_ssr_slot_v2<P: CordisPluginV2>(
            &self,
            event_name: &str,
            slot_name: &str,
            props: Vec<v2::types::ConfigEntry>,
        ) -> Result<String, String> {
            P::on_ssr_slot(event_name, slot_name, props)
        }

        /// Drives [`CordisPluginV2::dispose`].
        pub fn dispose_v2<P: CordisPluginV2>(&self) -> Result<(), String> {
            P::dispose()
        }
    }

    impl Drop for TestHarness {
        fn drop(&mut self) {
            Self::reset_all();
        }
    }
}

pub(crate) use imp::{
    event_emit, event_subscribe, event_unsubscribe, fs_mkdir, fs_read_dir, fs_read_file, fs_remove,
    fs_rename, fs_stat, fs_unwatch, fs_watch, fs_write_file, has_service, service_call,
};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use imp::{
    v2_env_get, v2_env_list_keys, v2_fs_read_dir, v2_fs_stat, v2_http_request,
    v2_kv_compare_and_swap, v2_kv_delete, v2_kv_exists, v2_kv_get, v2_kv_get_with_version,
    v2_kv_increment, v2_kv_list_keys, v2_kv_list_keys_prefix, v2_kv_set, v2_kv_set_with_ttl,
    v2_logger_log, v2_pm_agent, v2_pm_get, v2_pm_list_packages, v2_pm_resolve,
    v2_server_register_route, v2_server_unregister_route, v2_ssr_register_head_hook,
    v2_ssr_register_slot_provider, v2_ssr_render_fragment, v2_ssr_render_template,
    v2_ssr_unregister_head_hook, v2_ssr_unregister_slot_provider, v2_timer_cancel,
    v2_timer_cancel_named, v2_timer_get_named, v2_timer_list_named, v2_timer_pause_named,
    v2_timer_resume_named, v2_timer_schedule, v2_timer_schedule_cron, v2_timer_schedule_named,
    v2_variables_get, v2_variables_list_keys,
};

#[cfg(not(target_arch = "wasm32"))]
pub use imp::TestHarness;
