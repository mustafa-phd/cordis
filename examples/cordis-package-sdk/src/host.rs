use alloc::string::String;
#[cfg(not(target_arch = "wasm32"))]
use alloc::vec::Vec;

#[cfg(target_arch = "wasm32")]
mod imp {
  use super::*;
  use crate::wit_v2::cordis::plugin;

  pub(crate) fn event_emit(event_name: &str, payload: &[u8]) -> Result<(), String> {
    plugin::events::emit(event_name, payload)
  }

  pub(crate) fn event_subscribe(event_name: &str) -> Result<u64, String> {
    plugin::events::subscribe(event_name)
  }

  pub(crate) fn event_unsubscribe(subscription_id: u64) -> Result<(), String> {
    plugin::events::unsubscribe(subscription_id)
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  extern crate std;

  use super::*;
  use crate::ConfigSchema;
  use crate::codec::{GuestError, decode, encode};
  use crate::runtime;
  use crate::v2::{self, CordisPluginV2};
  use alloc::format;
  use alloc::string::ToString;
  use core::cell::RefCell;
  use hashbrown::{HashMap, HashSet};
  use serde::{Serialize, de::DeserializeOwned};
  use std::rc::Rc;

  type MockHttpFn = Rc<dyn Fn(&v2::http::HttpRequest) -> Result<v2::http::HttpResponse, String>>;
  type MockSsrFragmentFn = Rc<dyn Fn(&v2::ssr::RenderFragmentRequest) -> Result<v2::ssr::RenderFragmentResponse, String>>;
  type MockSsrTemplateFn = Rc<dyn Fn(&v2::ssr::RenderTemplateRequest) -> Result<v2::ssr::RenderTemplateResponse, String>>;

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
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)).unwrap_or(0)
  }

  struct MockHostState {
    emitted: Vec<(String, Vec<u8>)>,
    next_sub_id: u64,
    subscriptions: HashMap<u64, String>,
    next_watch_id: u64,
    watches: HashMap<u64, (String, String)>,
    files: HashMap<String, Vec<u8>>,
    stats: HashMap<String, v2::fs::Stats>,
    dirs: HashMap<String, Vec<v2::fs::DirEntry>>,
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
  }

  impl MockHostState {
    fn new() -> Self {
      Self {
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
      }
    }

    fn kv_get_live(&self, store: &str, key: &str, now_ms: u64) -> Option<&MockKvEntry> {
      self.kv_stores.get(store).and_then(|map| map.get(key)).filter(|entry| !entry.is_expired(now_ms))
    }

    fn kv_put(&mut self, store: &str, key: String, value: Vec<u8>, expires_at_ms: Option<u64>) -> u64 {
      self.next_kv_version = self.next_kv_version.saturating_add(1).max(1);
      let version = self.next_kv_version;
      self.kv_stores.entry(store.to_string()).or_default().insert(key, MockKvEntry { value, expires_at_ms, version });
      version
    }
  }

  std::thread_local! {
      static MOCK_HOST: RefCell<MockHostState> = RefCell::new(MockHostState::new());
  }

  fn with_host<R>(f: impl FnOnce(&MockHostState) -> R) -> R {
    MOCK_HOST.with(|cell| f(&cell.borrow()))
  }

  fn with_host_mut<R>(f: impl FnOnce(&mut MockHostState) -> R) -> R {
    MOCK_HOST.with(|cell| f(&mut cell.borrow_mut()))
  }

  fn alloc_id(counter: &mut u64) -> u64 {
    let id = *counter;
    *counter += 1;
    id
  }

  fn check_kv_batch_size(op: &str, len: usize) -> Result<(), String> {
    if len > crate::services::kv::MAX_KV_BATCH_SIZE {
      return Err(format!("kv {op} batch size ({len}) exceeds maximum ({})", crate::services::kv::MAX_KV_BATCH_SIZE));
    }
    Ok(())
  }

  fn set_named_timer_paused(name: &str, paused: bool) -> Result<bool, String> {
    with_host_mut(|state| {
      let Some(info) = state.named_timers.get_mut(name) else {
        return Ok(false);
      };
      info.paused = paused;
      Ok(true)
    })
  }

  macro_rules! host_alloc_insert {
    ($(pub(crate) fn $name:ident($($arg:ident: $arg_ty:ty),*) -> Result<u64, String> { $counter:ident, $map:ident => $val:expr })*) => {
      $(
        pub(crate) fn $name($($arg: $arg_ty),*) -> Result<u64, String> {
          with_host_mut(|state| {
            let id = alloc_id(&mut state.$counter);
            state.$map.insert(id, $val);
            Ok(id)
          })
        }
      )*
    };
  }

  macro_rules! host_remove_bool {
    ($(pub(crate) fn $name:ident($key:ident: $key_ty:ty) -> Result<bool, String> { $map:ident, $lookup:expr })*) => {
      $(
        pub(crate) fn $name($key: $key_ty) -> Result<bool, String> {
          with_host_mut(|state| Ok(state.$map.remove($lookup).is_some()))
        }
      )*
    };
  }

  macro_rules! host_ssr_render {
    ($(pub(crate) fn $name:ident($req:ident: &$req_ty:ty) -> Result<$res_ty:ty, String> { $map:ident, $handler:ident, $field:ident, $label:literal })*) => {
      $(
        pub(crate) fn $name($req: &$req_ty) -> Result<$res_ty, String> {
          let (seeded, handler) = with_host(|state| (state.$map.get(&$req.$field).cloned(), state.$handler.clone()));
          if let Some(resp) = seeded {
            return Ok(resp);
          }
          if let Some(handler) = handler {
            return handler($req);
          }
          Err(format!("no mock SSR {} handler registered for \"{}\"", $label, $req.$field))
        }
      )*
    };
  }

  macro_rules! rename_prefix_map {
    ($map:expr, $from_prefix:expr, $to_prefix:expr) => {
      let moved: Vec<_> = $map.extract_if(|k, _| k.starts_with($from_prefix)).collect();
      for (k, v) in moved {
        if let Some(suffix) = k.strip_prefix($from_prefix) {
          $map.insert(format!("{}{suffix}", $to_prefix), v);
        }
      }
    };
  }

  fn resolve_stat(state: &MockHostState, virtual_path: &str) -> Result<v2::fs::Stats, String> {
    state
      .stats
      .get(virtual_path)
      .cloned()
      .or_else(|| {
        state.files.get(virtual_path).map(|bytes| v2::fs::Stats { entry_type: v2::fs::EntryType::File, size: bytes.len() as u64, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None })
      })
      .or_else(|| state.dirs.get(virtual_path).map(|_| v2::fs::Stats { entry_type: v2::fs::EntryType::Directory, size: 0, mtime_ms: 0, mode: Some(0o755), ino: None, dev: None, version: None }))
      .ok_or_else(|| format!("NotFound: {virtual_path}"))
  }

  fn resolve_dir_entries(state: &MockHostState, virtual_path: &str) -> Result<Vec<v2::fs::DirEntry>, String> {
    if state.seeded_dirs.contains(virtual_path)
      && let Some(entries) = state.dirs.get(virtual_path)
    {
      return Ok(entries.clone());
    }

    let normalized = virtual_path.trim_end_matches('/');
    if !state.dirs.contains_key(virtual_path) && normalized != "." && !normalized.is_empty() {
      return Err(format!("NotFound: {virtual_path}"));
    }

    let prefix = if normalized == "." || normalized.is_empty() { String::new() } else { format!("{normalized}/") };

    let mut seen: HashMap<String, v2::fs::EntryType> = HashMap::new();
    for key in state.dirs.keys() {
      if let Some(rest) = key.strip_prefix(&prefix)
        && !rest.is_empty()
        && !rest.contains('/')
        && rest != "."
      {
        seen.insert(rest.to_string(), v2::fs::EntryType::Directory);
      }
    }
    for key in state.files.keys() {
      if let Some(rest) = key.strip_prefix(&prefix)
        && !rest.is_empty()
        && !rest.contains('/')
      {
        seen.insert(rest.to_string(), v2::fs::EntryType::File);
      }
    }

    let mut entries: Vec<v2::fs::DirEntry> = seen.into_iter().map(|(name, entry_type)| v2::fs::DirEntry { name, entry_type }).collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
  }

  pub(crate) fn event_emit(event_name: &str, payload: &[u8]) -> Result<(), String> {
    with_host_mut(|state| state.emitted.push((event_name.to_string(), payload.to_vec())));
    Ok(())
  }

  pub(crate) fn event_unsubscribe(subscription_id: u64) -> Result<(), String> {
    with_host_mut(|state| state.subscriptions.remove(&subscription_id).map(|_| ()).ok_or_else(|| format!("unknown subscription id {subscription_id}")))
  }

  pub(crate) fn fs_read_file(virtual_path: &str) -> Result<Vec<u8>, String> {
    with_host(|state| state.files.get(virtual_path).cloned().ok_or_else(|| format!("NotFound: {virtual_path}")))
  }

  pub(crate) fn fs_write_file(virtual_path: &str, data: &[u8]) -> Result<(), String> {
    with_host_mut(|state| {
      state.files.insert(virtual_path.to_string(), data.to_vec());
      state.stats.insert(virtual_path.to_string(), v2::fs::Stats { entry_type: v2::fs::EntryType::File, size: data.len() as u64, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None });
    });
    Ok(())
  }

  pub(crate) fn v2_fs_stat(virtual_path: &str) -> Result<v2::fs::Stats, String> {
    with_host(|state| resolve_stat(state, virtual_path))
  }

  pub(crate) fn v2_fs_read_dir(virtual_path: &str) -> Result<Vec<v2::fs::DirEntry>, String> {
    with_host(|state| resolve_dir_entries(state, virtual_path))
  }

  fn insert_dir_entry(state: &mut MockHostState, dir_path: &str) {
    state.dirs.entry(dir_path.to_string()).or_default();
    state.stats.entry(dir_path.to_string()).or_insert_with(|| v2::fs::Stats { entry_type: v2::fs::EntryType::Directory, size: 0, mtime_ms: 0, mode: Some(0o755), ino: None, dev: None, version: None });
  }

  pub(crate) fn fs_mkdir(virtual_path: &str, recursive: bool) -> Result<(), String> {
    with_host_mut(|state| {
      if state.dirs.contains_key(virtual_path) {
        return if recursive { Ok(()) } else { Err(format!("AlreadyExists: {virtual_path}")) };
      }
      if recursive {
        let mut current = String::new();
        for segment in virtual_path.split('/').filter(|s| !s.is_empty()) {
          if !current.is_empty() {
            current.push('/');
          }
          current.push_str(segment);
          insert_dir_entry(state, &current);
        }
      }
      insert_dir_entry(state, virtual_path);
      Ok(())
    })
  }

  pub(crate) fn fs_remove(virtual_path: &str, recursive: bool, force: bool) -> Result<(), String> {
    with_host_mut(|state| {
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
      if removed_file || removed_dir || force { Ok(()) } else { Err(format!("NotFound: {virtual_path}")) }
    })
  }

  pub(crate) fn fs_rename(from_path: &str, to_path: &str) -> Result<(), String> {
    with_host_mut(|state| {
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

        rename_prefix_map!(state.files, &from_prefix, &to_prefix);
        rename_prefix_map!(state.dirs, &from_prefix, &to_prefix);
        rename_prefix_map!(state.stats, &from_prefix, &to_prefix);
        let nested_seeded: Vec<String> = state.seeded_dirs.extract_if(|k| k.starts_with(&from_prefix)).collect();
        for k in nested_seeded {
          if let Some(suffix) = k.strip_prefix(&from_prefix) {
            state.seeded_dirs.insert(format!("{to_prefix}{suffix}"));
          }
        }
        return Ok(());
      }
      Err(format!("NotFound: {from_path}"))
    })
  }

  pub(crate) fn fs_unwatch(watch_id: u64) -> Result<(), String> {
    with_host_mut(|state| state.watches.remove(&watch_id).map(|_| ()).ok_or_else(|| format!("unknown watch id {watch_id}")))
  }

  // ── v2 capability host bridges ─────────────────────────────────────────

  host_alloc_insert! {
    pub(crate) fn event_subscribe(event_name: &str) -> Result<u64, String> { next_sub_id, subscriptions => event_name.to_string() }
    pub(crate) fn fs_watch(virtual_path: &str, event_name: &str) -> Result<u64, String> { next_watch_id, watches => (virtual_path.to_string(), event_name.to_string()) }
    pub(crate) fn v2_timer_schedule(req: &v2::timer::ScheduleTimerRequest) -> Result<u64, String> { next_timer_id, timers => req.clone() }
    pub(crate) fn v2_server_register_route(method: &str, path: &str, event_name: &str) -> Result<u64, String> { next_route_id, server_routes => (method.to_string(), path.to_string(), event_name.to_string()) }
    pub(crate) fn v2_ssr_register_head_hook(event_name: &str, priority: i32) -> Result<u64, String> { next_ssr_hook_id, ssr_head_hooks => (event_name.to_string(), priority) }
    pub(crate) fn v2_ssr_register_slot_provider(slot_name: &str, source: &v2::ssr::SlotProviderSource, priority: i32) -> Result<u64, String> { next_ssr_slot_id, ssr_slot_providers => (slot_name.to_string(), source.clone(), priority) }
  }

  host_remove_bool! {
    pub(crate) fn v2_timer_cancel_named(name: &str) -> Result<bool, String> { named_timers, name }
    pub(crate) fn v2_server_unregister_route(route_id: u64) -> Result<bool, String> { server_routes, &route_id }
    pub(crate) fn v2_ssr_unregister_head_hook(hook_id: u64) -> Result<bool, String> { ssr_head_hooks, &hook_id }
    pub(crate) fn v2_ssr_unregister_slot_provider(slot_id: u64) -> Result<bool, String> { ssr_slot_providers, &slot_id }
  }

  host_ssr_render! {
    pub(crate) fn v2_ssr_render_fragment(req: &v2::ssr::RenderFragmentRequest) -> Result<v2::ssr::RenderFragmentResponse, String> { ssr_fragments, ssr_fragment_handler, fragment, "fragment" }
    pub(crate) fn v2_ssr_render_template(req: &v2::ssr::RenderTemplateRequest) -> Result<v2::ssr::RenderTemplateResponse, String> { ssr_templates, ssr_template_handler, template_id, "template" }
  }

  pub(crate) fn v2_http_request(req: &v2::http::HttpRequest) -> Result<v2::http::HttpResponse, String> {
    let key = (req.method.to_ascii_uppercase(), req.url.clone());
    let (seeded, handler) = with_host_mut(|state| {
      state.http_requests.push(req.clone());
      (state.http_responses.get(&key).cloned(), state.http_handler.clone())
    });
    if let Some(resp) = seeded {
      return Ok(resp);
    }
    if let Some(handler) = handler {
      return handler(req);
    }
    Err(format!("no mock HTTP handler registered for {} {}", req.method, req.url))
  }

  pub(crate) fn v2_timer_cancel(timer_id: u64) -> Result<bool, String> {
    with_host_mut(|state| {
      if state.timers.remove(&timer_id).is_some() || state.cron_timers.remove(&timer_id).is_some() {
        return Ok(true);
      }
      if let Some(key) = state.named_timers.iter().find_map(|(k, v)| (v.timer_id == timer_id).then(|| k.clone())) {
        state.named_timers.remove(&key);
        return Ok(true);
      }
      Ok(false)
    })
  }

  pub(crate) fn v2_timer_schedule_cron(req: &v2::timer::ScheduleCronRequest) -> Result<u64, String> {
    if req.expression.trim().is_empty() {
      return Err(String::from("invalid cron expression: empty"));
    }
    with_host_mut(|state| {
      let id = alloc_id(&mut state.next_timer_id);
      state.cron_timers.insert(id, req.clone());
      Ok(id)
    })
  }

  pub(crate) fn v2_timer_schedule_named(req: &v2::timer::ScheduleNamedTimerRequest) -> Result<u64, String> {
    if req.name.is_empty() {
      return Err(String::from("timer name must not be empty"));
    }
    with_host_mut(|state| {
      if state.named_timers.contains_key(&req.name) && req.policy == v2::timer::ConflictPolicy::Reject {
        return Err(format!("named timer \"{}\" already exists", req.name));
      }
      let id = alloc_id(&mut state.next_timer_id);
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
    set_named_timer_paused(name, true)
  }

  pub(crate) fn v2_timer_resume_named(name: &str) -> Result<bool, String> {
    set_named_timer_paused(name, false)
  }

  pub(crate) fn v2_timer_get_named(name: &str) -> Result<Option<v2::timer::NamedTimerInfo>, String> {
    with_host(|state| Ok(state.named_timers.get(name).cloned()))
  }

  pub(crate) fn v2_timer_list_named() -> Result<Vec<v2::timer::NamedTimerInfo>, String> {
    with_host(|state| {
      let mut timers: Vec<_> = state.named_timers.values().cloned().collect();
      timers.sort_by(|a, b| a.name.cmp(&b.name));
      Ok(timers)
    })
  }

  pub(crate) fn v2_logger_log(entry: &v2::logger::LogEntry) -> Result<(), String> {
    with_host_mut(|state| state.logs.push(entry.clone()));
    Ok(())
  }

  pub(crate) fn v2_env_get(key: &str) -> Result<Option<String>, String> {
    with_host(|state| {
      if !state.env_allowed.contains(key) {
        return Err(format!("capability denied: env key \"{key}\" is not allowlisted"));
      }
      Ok(state.env_vars.get(key).cloned())
    })
  }

  pub(crate) fn v2_env_list_keys() -> Result<Vec<String>, String> {
    with_host(|state| {
      let mut keys: Vec<String> = state.env_allowed.iter().cloned().collect();
      keys.sort();
      Ok(keys)
    })
  }

  pub(crate) fn v2_kv_get(store: &str, key: &str) -> Result<Option<Vec<u8>>, String> {
    let now_ms = mock_now_utc_ms();
    with_host(|state| Ok(state.kv_get_live(store, key, now_ms).map(|entry| entry.value.clone())))
  }

  pub(crate) fn v2_kv_set(store: &str, key: &str, value: &[u8]) -> Result<(), String> {
    with_host_mut(|state| {
      state.kv_put(store, key.to_string(), value.to_vec(), None);
    });
    Ok(())
  }

  pub(crate) fn v2_kv_set_with_ttl(store: &str, key: &str, value: &[u8], ttl_ms: u64) -> Result<(), String> {
    let expires_at_ms = Some(mock_now_utc_ms().saturating_add(ttl_ms));
    with_host_mut(|state| {
      state.kv_put(store, key.to_string(), value.to_vec(), expires_at_ms);
    });
    Ok(())
  }

  pub(crate) fn v2_kv_delete(store: &str, key: &str) -> Result<bool, String> {
    let now_ms = mock_now_utc_ms();
    with_host_mut(|state| Ok(state.kv_stores.get_mut(store).and_then(|map| map.remove(key)).is_some_and(|entry| !entry.is_expired(now_ms))))
  }

  pub(crate) fn v2_kv_exists(store: &str, key: &str) -> Result<bool, String> {
    let now_ms = mock_now_utc_ms();
    with_host(|state| Ok(state.kv_get_live(store, key, now_ms).is_some()))
  }

  pub(crate) fn v2_kv_list_keys(store: &str) -> Result<Vec<String>, String> {
    v2_kv_list_keys_prefix(store, "")
  }

  pub(crate) fn v2_kv_list_keys_prefix(store: &str, prefix: &str) -> Result<Vec<String>, String> {
    let now_ms = mock_now_utc_ms();
    with_host(|state| {
      let mut keys: Vec<String> =
        state.kv_stores.get(store).map(|map| map.iter().filter(|(k, entry)| k.starts_with(prefix) && !entry.is_expired(now_ms)).map(|(k, _)| k.clone()).collect()).unwrap_or_default();
      keys.sort();
      Ok(keys)
    })
  }

  pub(crate) fn v2_kv_list_keys_page(store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>) -> Result<v2::kv::ListKeysPageResult, String> {
    let page_limit = match limit {
      Some(0) => return Err(String::from("kv list_keys_page limit must be at least 1")),
      Some(n) => (n as usize).min(crate::services::kv::MAX_KV_LIST_PAGE_LIMIT),
      None => crate::services::kv::DEFAULT_KV_LIST_PAGE_LIMIT,
    };
    let now_ms = mock_now_utc_ms();
    with_host(|state| {
      let mut matching: Vec<String> = state
        .kv_stores
        .get(store)
        .map(|map| {
          map
            .iter()
            .filter(|(k, entry)| !entry.is_expired(now_ms) && prefix.is_none_or(|p| p.is_empty() || k.starts_with(p)) && cursor.is_none_or(|c| k.as_str() > c))
            .map(|(k, _)| k.clone())
            .collect()
        })
        .unwrap_or_default();
      matching.sort();
      let has_more = matching.len() > page_limit;
      matching.truncate(page_limit);
      let next_cursor = if has_more { matching.last().cloned() } else { None };
      Ok(v2::kv::ListKeysPageResult { keys: matching, list_complete: !has_more, cursor: next_cursor })
    })
  }

  pub(crate) fn v2_kv_get_many(store: &str, keys: &[String]) -> Result<Vec<Option<Vec<u8>>>, String> {
    check_kv_batch_size("get_many", keys.len())?;
    let now_ms = mock_now_utc_ms();
    with_host(|state| {
      let map = state.kv_stores.get(store);
      Ok(keys.iter().map(|k| map.and_then(|m| m.get(k)).filter(|entry| !entry.is_expired(now_ms)).map(|entry| entry.value.clone())).collect())
    })
  }

  pub(crate) fn v2_kv_set_many(store: &str, entries: &[v2::kv::SetManyEntry]) -> Result<(), String> {
    check_kv_batch_size("set_many", entries.len())?;
    for entry in entries {
      if entry.key.is_empty() {
        return Err(String::from("kv key must be non-empty"));
      }
    }
    let now_ms = mock_now_utc_ms();
    with_host_mut(|state| {
      for entry in entries {
        if entry.ttl_ms == Some(0) {
          if let Some(map) = state.kv_stores.get_mut(store) {
            map.remove(&entry.key);
          }
          continue;
        }
        state.kv_put(store, entry.key.clone(), entry.value.clone(), entry.ttl_ms.map(|t| now_ms.saturating_add(t)));
      }
    });
    Ok(())
  }

  pub(crate) fn v2_kv_delete_many(store: &str, keys: &[String]) -> Result<Vec<bool>, String> {
    check_kv_batch_size("delete_many", keys.len())?;
    let now_ms = mock_now_utc_ms();
    with_host_mut(|state| {
      let Some(map) = state.kv_stores.get_mut(store) else {
        return Ok(crate::vec![false; keys.len()]);
      };
      Ok(keys.iter().map(|k| map.remove(k).is_some_and(|entry| !entry.is_expired(now_ms))).collect())
    })
  }

  pub(crate) fn v2_kv_increment(store: &str, key: &str, delta: i64, ttl_ms: Option<u64>) -> Result<i64, String> {
    let now_ms = mock_now_utc_ms();
    with_host_mut(|state| {
      let (current, existing_exp) = match state.kv_get_live(store, key, now_ms) {
        Some(entry) => {
          let parsed = core::str::from_utf8(&entry.value).ok().and_then(|s| s.parse::<i64>().ok()).ok_or_else(|| format!("kv key \"{key}\" in store \"{store}\" is not a valid integer"))?;
          (parsed, entry.expires_at_ms)
        }
        None => (0i64, None),
      };
      let next_val = current.checked_add(delta).ok_or_else(|| format!("kv increment overflow for key \"{key}\" in store \"{store}\""))?;
      let expires_at_ms = ttl_ms.map(|t| now_ms.saturating_add(t)).or(existing_exp);
      state.kv_put(store, key.to_string(), next_val.to_string().into_bytes(), expires_at_ms);
      Ok(next_val)
    })
  }

  pub(crate) fn v2_kv_get_with_version(store: &str, key: &str) -> Result<Option<v2::kv::VersionedValue>, String> {
    let now_ms = mock_now_utc_ms();
    with_host(|state| Ok(state.kv_get_live(store, key, now_ms).map(|entry| v2::kv::VersionedValue { value: entry.value.clone(), version: entry.version })))
  }

  pub(crate) fn v2_kv_compare_and_swap(store: &str, key: &str, expected_version: Option<u64>, value: &[u8], ttl_ms: Option<u64>) -> Result<v2::kv::CasResult, String> {
    let now_ms = mock_now_utc_ms();
    with_host_mut(|state| {
      let current_version = state.kv_get_live(store, key, now_ms).map(|entry| entry.version);
      if current_version != expected_version {
        return Ok(v2::kv::CasResult { swapped: false, version: current_version.unwrap_or(0) });
      }
      let version = state.kv_put(store, key.to_string(), value.to_vec(), ttl_ms.map(|t| now_ms.saturating_add(t)));
      Ok(v2::kv::CasResult { swapped: true, version })
    })
  }

  pub(crate) fn v2_variables_get(key: &str) -> Result<Option<String>, String> {
    with_host(|state| Ok(state.variables.get(key).cloned()))
  }

  pub(crate) fn v2_variables_list_keys() -> Result<Vec<String>, String> {
    with_host(|state| {
      let mut keys: Vec<String> = state.variables.keys().cloned().collect();
      keys.sort();
      Ok(keys)
    })
  }

  /// Native host test harness for unit-testing `cordis:plugin@0.2.0` WASM plugins via `cargo test`.
  ///
  /// Uses thread-local storage so parallel unit tests are completely isolated.
  /// Dropping [`TestHarness`] clears both mock host state and guest runtime handlers.
  pub struct TestHarness {
    _private: (),
  }

  impl Default for TestHarness {
    fn default() -> Self {
      Self::new()
    }
  }

  macro_rules! harness_vec_accessors {
    ($(#[doc = $get_doc:literal] $get:ident, #[doc = $clr_doc:literal] $clr:ident => $field:ident: $item:ty;)*) => {
      $(
        #[doc = $get_doc]
        pub fn $get(&self) -> Vec<$item> {
          with_host(|state| state.$field.clone())
        }

        #[doc = $clr_doc]
        pub fn $clr(&self) {
          with_host_mut(|state| state.$field.clear());
        }
      )*
    };
  }

  macro_rules! harness_mock_handlers {
    ($(#[doc = $doc:literal] $name:ident($req:ty => $res:ty) => $field:ident;)*) => {
      $(
        #[doc = $doc]
        pub fn $name<F>(&self, handler: F) -> &Self
        where
          F: Fn(&$req) -> Result<$res, String> + 'static,
        {
          with_host_mut(|state| state.$field = Some(Rc::new(handler)));
          self
        }
      )*
    };
  }

  macro_rules! harness_sorted_tables {
    ($(#[doc = $doc:literal] $name:ident -> Vec<$out:ty> { $field:ident, |$id:pat_param, $val:pat_param| $map_expr:expr })*) => {
      $(
        #[doc = $doc]
        pub fn $name(&self) -> Vec<$out> {
          with_host(|state| {
            let mut items: Vec<$out> = state.$field.iter().map(|(&$id, $val)| $map_expr).collect();
            items.sort_by_key(|item| item.0);
            items
          })
        }
      )*
    };
  }

  macro_rules! harness_v2_forwards {
    ($(#[doc = $doc:literal] $name:ident => $method:ident($($arg:ident: $arg_ty:ty),*) -> $ret:ty;)*) => {
      $(
        #[doc = $doc]
        pub fn $name<P: CordisPluginV2>(&self, $($arg: $arg_ty),*) -> $ret {
          P::$method($($arg),*)
        }
      )*
    };
  }

  impl TestHarness {
    /// Creates a fresh isolated [`TestHarness`], resetting thread-local host and runtime state.
    pub fn new() -> Self {
      Self::reset_all();
      Self { _private: () }
    }

    fn reset_all() {
      with_host_mut(|state| *state = MockHostState::new());
      runtime::reset();
    }

    /// Seeds a virtual file in the mock filesystem.
    pub fn seed_file(&self, path: &str, data: impl Into<Vec<u8>>) -> &Self {
      let bytes = data.into();
      let _ = fs_write_file(path, &bytes);
      self
    }

    /// Reads a file from the mock filesystem.
    pub fn read_file(&self, path: &str) -> Option<Vec<u8>> {
      with_host(|state| state.files.get(path).cloned())
    }

    /// Seeds explicit `0.2.0` [`v2::fs::Stats`] metadata for a virtual path.
    pub fn seed_stat_v2(&self, path: &str, stats: v2::fs::Stats) -> &Self {
      with_host_mut(|state| state.stats.insert(path.to_string(), stats));
      self
    }

    /// Seeds `0.2.0` directory entries for a virtual directory path.
    pub fn seed_dir_v2(&self, path: &str, entries: Vec<v2::fs::DirEntry>) -> &Self {
      with_host_mut(|state| {
        state.dirs.insert(path.to_string(), entries);
        state.seeded_dirs.insert(path.to_string());
      });
      self
    }

    harness_vec_accessors! {
      /// Returns all `(event_name, raw_payload)` pairs emitted by the guest so far.
      emitted_events,
      /// Clears all captured emitted events.
      clear_emitted_events => emitted: (String, Vec<u8>);

      /// Returns all outbound `v2::http::HttpRequest`s recorded so far.
      http_requests,
      /// Clears all recorded outbound `v2::http::HttpRequest`s.
      clear_http_requests => http_requests: v2::http::HttpRequest;

      /// Returns all structured `v2::logger::LogEntry` items captured so far.
      logs,
      /// Clears all captured `v2::logger::LogEntry` items.
      clear_logs => logs: v2::logger::LogEntry;
    }

    /// Decodes all emitted events matching `event_name` as `T`.
    pub fn emitted_events_typed<T: DeserializeOwned>(&self, event_name: &str) -> Result<Vec<T>, GuestError> {
      let raw: Vec<Vec<u8>> = with_host(|state| state.emitted.iter().filter(|(name, _)| name == event_name).map(|(_, payload)| payload.clone()).collect());
      raw.into_iter().map(|bytes| decode(&bytes)).collect()
    }

    /// Returns currently active `(subscription_id, event_name)` subscriptions.
    pub fn subscriptions(&self) -> Vec<(u64, String)> {
      with_host(|state| state.subscriptions.iter().map(|(&id, name)| (id, name.clone())).collect())
    }

    harness_sorted_tables! {
      /// Returns currently active `(watch_id, virtual_path, event_name)` filesystem watches.
      watches -> Vec<(u64, String, String)> { watches, |id, (path, event)| (id, path.clone(), event.clone()) }
      /// Returns currently active `(timer_id, ScheduleTimerRequest)` entries sorted by ID.
      timers -> Vec<(u64, v2::timer::ScheduleTimerRequest)> { timers, |id, req| (id, req.clone()) }
      /// Returns currently registered `(route_id, method, path, event_name)` HTTP routes.
      routes -> Vec<(u64, String, String, String)> { server_routes, |id, (method, path, event)| (id, method.clone(), path.clone(), event.clone()) }
      /// Returns currently registered `(hook_id, event_name, priority)` SSR head hooks.
      ssr_head_hooks -> Vec<(u64, String, i32)> { ssr_head_hooks, |id, (event, priority)| (id, event.clone(), *priority) }
      /// Returns currently registered `(slot_id, slot_name, source, priority)` SSR slot providers.
      ssr_slot_providers -> Vec<(u64, String, v2::ssr::SlotProviderSource, i32)> { ssr_slot_providers, |id, (name, source, priority)| (id, name.clone(), source.clone(), *priority) }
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
      with_host_mut(|state| state.variables.insert(key.to_string(), value.into()));
      self
    }

    /// Reads a `0.2.0` runtime variable.
    pub fn get_variable(&self, key: &str) -> Option<String> {
      with_host(|state| state.variables.get(key).cloned())
    }

    /// Allowlists and seeds a `0.2.0` environment variable.
    pub fn seed_env(&self, key: &str, value: impl Into<String>) -> &Self {
      with_host_mut(|state| {
        state.env_allowed.insert(key.to_string());
        state.env_vars.insert(key.to_string(), value.into());
      });
      self
    }

    /// Allowlists a `0.2.0` environment variable key without setting a value (`Ok(None)`).
    pub fn allow_env_key(&self, key: &str) -> &Self {
      with_host_mut(|state| state.env_allowed.insert(key.to_string()));
      self
    }

    /// Seeds an exact `(method, url)` outbound HTTP mock response for `v2::http::request`.
    pub fn seed_http_response(&self, method: &str, url: &str, response: v2::http::HttpResponse) -> &Self {
      with_host_mut(|state| state.http_responses.insert((method.to_ascii_uppercase(), url.to_string()), response));
      self
    }

    /// Seeds a mock response for `v2::ssr::render_fragment` keyed by `fragment` name.
    pub fn seed_ssr_fragment(&self, fragment: &str, response: v2::ssr::RenderFragmentResponse) -> &Self {
      with_host_mut(|state| state.ssr_fragments.insert(fragment.to_string(), response));
      self
    }

    /// Seeds a mock response for `v2::ssr::render_template` keyed by `template_id`.
    pub fn seed_ssr_template(&self, template_id: &str, response: v2::ssr::RenderTemplateResponse) -> &Self {
      with_host_mut(|state| state.ssr_templates.insert(template_id.to_string(), response));
      self
    }

    harness_mock_handlers! {
      /// Registers a fallback mock handler for `v2::http::request`.
      mock_http(v2::http::HttpRequest => v2::http::HttpResponse) => http_handler;
      /// Registers a fallback mock handler for `v2::ssr::render_fragment`.
      mock_ssr_fragment(v2::ssr::RenderFragmentRequest => v2::ssr::RenderFragmentResponse) => ssr_fragment_handler;
      /// Registers a fallback mock handler for `v2::ssr::render_template`.
      mock_ssr_template(v2::ssr::RenderTemplateRequest => v2::ssr::RenderTemplateResponse) => ssr_template_handler;
    }

    // ── Event dispatch helpers ─────────────────────────────────────────

    /// Dispatches a synthetic raw `postcard` event to registered guest handlers.
    pub fn dispatch_event(&self, event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      runtime::dispatch_event(event_name, payload)
    }

    /// Encodes `value` with `postcard` and dispatches it to registered guest handlers.
    pub fn dispatch_event_typed<T: Serialize + ?Sized>(&self, event_name: &str, value: &T) -> Result<Vec<u8>, String> {
      let bytes = encode(value).map_err(String::from)?;
      runtime::dispatch_event(event_name, &bytes)
    }

    // ── 0.2.0 CordisPluginV2 lifecycle drivers ─────────────────────────

    /// Converts a [`CordisPluginV2`] implementation's optional [`ConfigSchema`] into the
    /// typed `0.2.0` WIT [`v2::config_schema::ConfigSchema`] record matching `config-schema.schema`.
    pub fn schema_v2_wit<P: CordisPluginV2>(&self) -> Result<Option<v2::config_schema::ConfigSchema>, String> {
      v2::__schema_trait_plugin_v2::<P>()
    }

    /// Drives [`CordisPluginV2::init`] with typed `0.2.0` configuration entries.
    pub fn init_v2<P: CordisPluginV2>(&self, config: Vec<v2::types::ConfigEntry>) -> Result<Vec<u8>, String> {
      v2::__init_trait_plugin_v2::<P>(&config)
    }

    /// Encodes `value` with `postcard` and drives [`CordisPluginV2::on_event`].
    pub fn on_event_v2_typed<P: CordisPluginV2, T: Serialize + ?Sized>(&self, event_name: &str, value: &T) -> Result<Vec<u8>, String> {
      let bytes = encode(value).map_err(String::from)?;
      P::on_event(event_name, &bytes)
    }

    harness_v2_forwards! {
      /// Queries a [`CordisPluginV2`] implementation's optional [`ConfigSchema`].
      schema_v2 => schema() -> Option<ConfigSchema>;
      /// Drives [`CordisPluginV2::on_event`] with a raw binary event payload.
      on_event_v2 => on_event(event_name: &str, payload: &[u8]) -> Result<Vec<u8>, String>;
      /// Drives [`CordisPluginV2::on_http_request`] with a typed HTTP request envelope.
      on_http_request_v2 => on_http_request(event_name: &str, request: v2::types::HttpRequestEnvelope) -> Result<v2::types::HttpResponseEnvelope, String>;
      /// Drives [`CordisPluginV2::on_fs_watch`] with a typed filesystem watch event.
      on_fs_watch_v2 => on_fs_watch(event_name: &str, event: v2::fs::WatchEvent) -> Result<(), String>;
      /// Drives [`CordisPluginV2::on_ssr_head`] with typed page info.
      on_ssr_head_v2 => on_ssr_head(event_name: &str, page: v2::ssr::PageInfo) -> Result<Vec<v2::ssr::HeadElement>, String>;
      /// Drives [`CordisPluginV2::on_ssr_slot`] with typed `list<config-entry>` props.
      on_ssr_slot_v2 => on_ssr_slot(event_name: &str, slot_name: &str, props: Vec<v2::types::ConfigEntry>) -> Result<String, String>;
      /// Drives [`CordisPluginV2::dispose`].
      dispose_v2 => dispose() -> Result<(), String>;
    }
  }

  impl Drop for TestHarness {
    fn drop(&mut self) {
      Self::reset_all();
    }
  }
}

pub(crate) use imp::{event_emit, event_subscribe, event_unsubscribe};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use imp::{
  fs_mkdir, fs_read_file, fs_remove, fs_rename, fs_unwatch, fs_watch, fs_write_file, v2_env_get, v2_env_list_keys, v2_fs_read_dir, v2_fs_stat, v2_http_request, v2_kv_compare_and_swap, v2_kv_delete,
  v2_kv_delete_many, v2_kv_exists, v2_kv_get, v2_kv_get_many, v2_kv_get_with_version, v2_kv_increment, v2_kv_list_keys, v2_kv_list_keys_page, v2_kv_list_keys_prefix, v2_kv_set, v2_kv_set_many,
  v2_kv_set_with_ttl, v2_logger_log, v2_server_register_route, v2_server_unregister_route, v2_ssr_register_head_hook, v2_ssr_register_slot_provider, v2_ssr_render_fragment, v2_ssr_render_template,
  v2_ssr_unregister_head_hook, v2_ssr_unregister_slot_provider, v2_timer_cancel, v2_timer_cancel_named, v2_timer_get_named, v2_timer_list_named, v2_timer_pause_named, v2_timer_resume_named,
  v2_timer_schedule, v2_timer_schedule_cron, v2_timer_schedule_named, v2_variables_get, v2_variables_list_keys,
};

#[cfg(not(target_arch = "wasm32"))]
pub use imp::TestHarness;
