use super::*;

pub(super) fn fmt_path(path: &[PathSegment]) -> String {
  path.iter().fold(String::from("$"), |mut out, s| {
    let _ = match s {
      PathSegment::Key(k) => fmt::Write::write_fmt(&mut out, format_args!(".{k}")),
      PathSegment::Index(i) => fmt::Write::write_fmt(&mut out, format_args!("[{i}]")),
    };
    out
  })
}
pub(super) fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
  let false = prev.is_empty() else { return next.iter().filter_map(|d| d.spec_id().map(|id| GroupAction::Create { id: id.to_owned(), config: d.clone() })).collect() };
  let false = prev == next else { return Vec::new() };
  let mut prev_map: FxHashMap<&str, (usize, &ConfigValue)> = FxHashMap::with_capacity_and_hasher(prev.len(), Default::default());
  prev.iter().enumerate().filter_map(|(idx, d)| d.spec_id().map(|id| (id, (idx, d)))).for_each(|(id, v)| _ = prev_map.insert(id, v));
  let (mut matched, mut rest) = (vec![false; prev.len()], Vec::new());
  for d in next {
    let Some(id) = d.spec_id() else { continue };
    match prev_map.get(id) {
      None => rest.push(GroupAction::Create { id: id.to_owned(), config: d.clone() }),
      Some(&(slot, o)) => _ = (matched[slot] = true, (o != d).then(|| rest.push(GroupAction::Update { id: id.to_owned(), config: d.clone() }))),
    }
  }
  let mut actions: Vec<GroupAction> = prev.iter().enumerate().filter(|&(idx, _)| !matched[idx]).filter_map(|(_, d)| d.spec_id().map(|id| GroupAction::Remove { id: id.to_owned() })).collect();
  (actions.extend(rest), actions).1
}
pub(super) fn ensure_valid(decls: &[ConfigValue]) -> Result<(), CoreError> {
  let mut seen: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(decls.len(), Default::default());
  let false = decls.iter().all(|d| d.as_object_ref().and_then(|o| o.get("id")).and_then(ConfigValue::as_str).is_some_and(|id| !id.is_empty() && seen.insert(id))) else { return Ok(()) };
  let mut counts: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(decls.len(), Default::default());
  decls.iter().filter_map(ConfigValue::spec_id).filter(|s| !s.is_empty()).for_each(|id| *counts.entry(id).or_default() += 1);
  let issues: Vec<String> = decls
    .iter()
    .enumerate()
    .filter_map(|(i, d)| match (d.as_object_ref(), d.spec_id()) {
      (None, _) => Some(format!("declaration must be an object (at {i})")),
      (_, None | Some("")) => Some(format!("id is required (at {i}.id)")),
      (_, Some(id)) if counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
      _ => None,
    })
    .collect();
  Err(CoreError::custom(format!("invalid group config: {}", issues.join("; "))))
}
enum BuiltinIntercept {
  Fs(cordis_fs::FsIntercept),
  Logger(cordis_logger::LoggerIntercept),
  #[cfg(feature = "template")]
  Template(cordis_template::TemplateInterceptMeta),
  #[cfg(feature = "server")]
  Server(cordis_server::ServerIntercept),
  #[cfg(feature = "http")]
  Http(Box<cordis_http::HttpConfig>),
}
#[cfg(any(feature = "server", feature = "http"))]
fn strip_required_key(meta: &ConfigValue) -> std::borrow::Cow<'_, ConfigValue> {
  if let ConfigValue::Object(entries) = meta
    && entries.contains_key("required")
  {
    let mut filtered = cordis_spec::ConfigObject::with_capacity(entries.len().saturating_sub(1));
    for (k, v) in entries {
      if k != "required" {
        filtered.insert(k.clone(), v.clone());
      }
    }
    return std::borrow::Cow::Owned(ConfigValue::Object(filtered));
  }
  std::borrow::Cow::Borrowed(meta)
}
fn parse_builtin_intercept(canon: &str, meta: &ConfigValue) -> Result<Option<BuiltinIntercept>, (&'static str, String)> {
  match canon {
    s if s == Fs::NAME => parse_fs_intercept(meta).map(|m| Some(BuiltinIntercept::Fs(m))).map_err(|e| ("INVALID_CONFIG", e.to_string())),
    s if s == LoggerService::NAME => parse_logger_intercept(meta).map(|m| Some(BuiltinIntercept::Logger(m))).map_err(|e| ("INVALID_CONFIG", e.to_string())),
    s if s == TEMPLATE_SERVICE_NAME => {
      #[cfg(feature = "template")]
      return parse_template_intercept(meta).map(|m| Some(BuiltinIntercept::Template(m))).map_err(|e| ("INVALID_CONFIG", e.to_string()));
      #[cfg(not(feature = "template"))]
      {
        let _ = meta;
        Err(("FEATURE_DISABLED", feature_disabled_msg("std:template", Some("template"))))
      }
    }
    s if s == SERVER_SERVICE_NAME => {
      #[cfg(feature = "server")]
      {
        let clean = strip_required_key(meta);
        crate::runtime::decode_cv::<cordis_server::ServerIntercept>(&clean).map(|m| Some(BuiltinIntercept::Server(m))).map_err(|e| ("INVALID_CONFIG", e))
      }
      #[cfg(not(feature = "server"))]
      {
        let _ = meta;
        Err(("FEATURE_DISABLED", feature_disabled_msg("std:server", Some("server"))))
      }
    }
    s if s == HTTP_SERVICE_NAME => {
      #[cfg(feature = "http")]
      {
        let clean = strip_required_key(meta);
        let cfg = crate::runtime::decode_cv::<cordis_http::HttpConfig>(&clean).map_err(|e| ("INVALID_CONFIG", e))?;
        cordis_http::validate_http_config(&cfg).map_err(|e| ("INVALID_CONFIG", e.to_string()))?;
        Ok(Some(BuiltinIntercept::Http(Box::new(cfg))))
      }
      #[cfg(not(feature = "http"))]
      {
        let _ = meta;
        Err(("FEATURE_DISABLED", feature_disabled_msg("std:http", Some("http"))))
      }
    }
    _ => Ok(None),
  }
}
fn parse_decl_inject(decl: &ConfigValue) -> Result<Inject, CoreError> {
  let Some(raw) = decl.get("inject") else { return Ok(Inject::empty()) };
  let mut inject = Inject::empty();
  match raw {
    ConfigValue::String(n) if !n.is_empty() => inject = inject.with_name(normalize_service_alias(n)),
    ConfigValue::Array(items) => inject = items.iter().filter_map(ConfigValue::as_str).filter(|s| !s.is_empty()).fold(inject, |i, n| i.with_name(normalize_service_alias(n))),
    ConfigValue::Object(entries) => {
      for (svc, raw_spec) in entries.iter().filter(|(s, _)| !s.is_empty()) {
        let canon = normalize_service_alias(svc);
        let optional = matches!(raw_spec, ConfigValue::Object(_) if matches!(raw_spec.get("required"), Some(ConfigValue::Bool(false))));
        match raw_spec {
          ConfigValue::Bool(false) | ConfigValue::Null => {}
          ConfigValue::Bool(true) => inject = inject.with_name(canon),
          ConfigValue::Object(obj) if optional && obj.iter().all(|(k, _)| k == "required") => inject = inject.optional_name(canon),
          other => {
            inject = match parse_builtin_intercept(canon, other).map_err(|(_, m)| crate::wasm_host::cerr(m))? {
              Some(BuiltinIntercept::Fs(m)) => add_inject_meta(inject, optional, Fs::NAME.to_owned(), m),
              Some(BuiltinIntercept::Logger(m)) => add_inject_meta(inject, optional, LoggerService::NAME.to_owned(), m),
              #[cfg(feature = "template")]
              Some(BuiltinIntercept::Template(m)) => add_inject_meta(inject, optional, TEMPLATE_SERVICE_NAME.to_owned(), m),
              #[cfg(feature = "server")]
              Some(BuiltinIntercept::Server(m)) => add_inject_meta(inject, optional, SERVER_SERVICE_NAME.to_owned(), m),
              #[cfg(feature = "http")]
              Some(BuiltinIntercept::Http(m)) => add_inject_meta(inject, optional, HTTP_SERVICE_NAME.to_owned(), *m),
              None => add_inject_meta(inject, optional, canon.to_owned(), other.clone()),
            };
          }
        }
      }
    }
    _ => {}
  }
  Ok(inject)
}
enum IsolateTarget<'a> {
  Local,
  Global(&'a str),
}
fn parse_decl_isolates(decl: &ConfigValue) -> Result<Vec<(String, IsolateTarget<'_>)>, String> {
  let entries = match decl.get("isolate") {
    None | Some(ConfigValue::Null) => return Ok(Vec::new()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(format!("isolate must be object, got {}", o.kind())),
  };
  let mut out = Vec::with_capacity(entries.len());
  for (svc, raw_t) in entries.iter().filter(|(s, _)| !s.is_empty()) {
    let canon = normalize_service_alias(svc).to_owned();
    match raw_t {
      ConfigValue::Null | ConfigValue::Bool(false) => {}
      ConfigValue::Bool(true) => out.push((canon, IsolateTarget::Local)),
      ConfigValue::String(l) if !l.trim().is_empty() => out.push((canon, IsolateTarget::Global(l))),
      ConfigValue::String(_) => return Err(format!("isolate.{svc} label empty")),
      o => return Err(format!("isolate.{svc} invalid: {}", o.kind())),
    }
  }
  Ok(out)
}
fn apply_decl_isolates(base_ctx: &Context, decl: &ConfigValue, local_realms: &mut HashMap<String, RealmId>, global_realms: &GlobalRealmMap) -> Result<Context, CoreError> {
  let parsed = parse_decl_isolates(decl).map_err(crate::wasm_host::cerr)?;
  let false = parsed.is_empty() else { return Ok(base_ctx.clone()) };
  let batch: Vec<_> = parsed
    .into_iter()
    .map(|(canon, target)| {
      let id = match target {
        IsolateTarget::Local => *local_realms.entry(canon.clone()).or_default(),
        IsolateTarget::Global(l) => *lock(global_realms).entry((canon.clone(), l.to_owned())).or_default(),
      };
      (canon, Some(id))
    })
    .collect();
  Ok(base_ctx.isolate_named_batch(batch))
}
type InterceptBatch = Vec<(String, Arc<dyn Any + Send + Sync>)>;
pub(crate) fn parse_decl_intercepts(decl: &ConfigValue) -> Result<InterceptBatch, (&'static str, String)> {
  let entries = match decl.get("intercept") {
    None | Some(ConfigValue::Null) => return Ok(Vec::new()),
    Some(ConfigValue::Object(e)) => e,
    Some(o) => return Err(("INVALID_CONFIG", format!("intercept must be object, got {}", o.kind()))),
  };
  let mut batch: Vec<(String, Arc<dyn Any + Send + Sync>)> = Vec::with_capacity(entries.len() * 2);
  for (svc, meta) in entries.iter().filter(|(s, m)| !s.is_empty() && !matches!(m, ConfigValue::Null)) {
    let canon = normalize_service_alias(svc);
    match parse_builtin_intercept(canon, meta)? {
      Some(BuiltinIntercept::Fs(m)) => batch.push((Fs::NAME.to_owned(), Arc::new(m))),
      Some(BuiltinIntercept::Logger(m)) => batch.push((LoggerService::NAME.to_owned(), Arc::new(m))),
      #[cfg(feature = "template")]
      Some(BuiltinIntercept::Template(m)) => batch.push((TEMPLATE_SERVICE_NAME.to_owned(), Arc::new(m))),
      #[cfg(feature = "server")]
      Some(BuiltinIntercept::Server(m)) => batch.push((SERVER_SERVICE_NAME.to_owned(), Arc::new(m))),
      #[cfg(feature = "http")]
      Some(BuiltinIntercept::Http(m)) => batch.push((HTTP_SERVICE_NAME.to_owned(), Arc::new(*m))),
      None => {
        batch.push((canon.to_owned(), Arc::new(meta.clone())));
        batch.push((canon.to_owned(), Arc::new(Some(meta.clone()))));
      }
    }
  }
  Ok(batch)
}
fn collect_decl_provides(decl: &ConfigValue, env: &SpecRuntimeEnv) -> Vec<String> {
  let mut keys = Vec::new();
  let mut push = |raw: &str| {
    let false = raw.is_empty() else { return };
    let canon = normalize_service_alias(raw);
    (!keys.iter().any(|k| k == canon)).then(|| keys.push(canon.to_owned()));
  };
  match decl.get("provide") {
    Some(ConfigValue::String(n)) => push(n),
    Some(ConfigValue::Array(items)) => items.iter().filter_map(ConfigValue::as_str).for_each(&mut push),
    Some(ConfigValue::Object(entries)) => entries.iter().filter(|(_, v)| !matches!(v, ConfigValue::Bool(false) | ConfigValue::Null)).for_each(|(svc, _)| push(svc)),
    _ => {}
  }
  let name = crate::wasm_host::decl_name(decl);
  if name != GROUP_NAME
    && let Some(comp) = env.components.get(name)
  {
    comp.provide_deps().iter().for_each(|n| push(n));
  }
  keys
}
async fn start_inner(iso: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Option<Fiber>, CoreError> {
  let false = is_decl_disabled(decl) else { return Ok(None) };
  for key in collect_decl_provides(decl, env) {
    while !iso.fiber().is_disposed() {
      let (mut cur, mut owner) = (iso.service_provider(&key), None);
      while let Some(provider) = cur {
        if provider.is_disposed() && provider.state() != FiberState::Disposed {
          owner = Some(provider);
          break;
        }
        cur = provider.parent();
      }
      let Some(owner) = owner else { break };
      if owner.settle().await != FiberSnapshot::Disposed {
        tokio::task::yield_now().await;
      }
    }
  }
  let f = spawn_inner(iso, decl, env).await?;
  match f.settle().await {
    FiberSnapshot::Active => Ok(Some(f)),
    FiberSnapshot::Pending { contended, .. } if contended.is_empty() => Ok(Some(f)),
    FiberSnapshot::Pending { missing, contended } => Err(CoreError::Pending { missing, contended }),
    FiberSnapshot::Failed { reason } => Err(CoreError::custom(reason)),
    FiberSnapshot::Disposed => Err(CoreError::Disposed),
    _ => Err(CoreError::NotRunning),
  }
}
fn validate_group_decls(decls: &[ConfigValue]) -> Result<(), String> {
  let mut counts: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(decls.len(), Default::default());
  decls.iter().filter_map(ConfigValue::spec_id).filter(|s| !s.is_empty()).for_each(|id| *counts.entry(id).or_default() += 1);
  let issues: Vec<String> = decls
    .iter()
    .enumerate()
    .filter_map(|(i, d)| match (d.as_object_ref(), d.spec_id()) {
      (None, _) => Some(format!("declaration must be an object (at {i})")),
      (_, Some(id)) if !id.is_empty() && counts.get(id).copied().unwrap_or(0) > 1 => Some(format!("duplicate id {id} (at {i}.id)")),
      _ => None,
    })
    .collect();
  if issues.is_empty() { Ok(()) } else { Err(format!("invalid group config: {}", issues.join("; "))) }
}
pub(super) fn validate_group_tree(decls: &[ConfigValue]) -> Result<(), IncludeError> {
  validate_group_decls(decls).map_err(IncludeError::InvalidConfig)?;
  for decl in decls {
    if decl.spec_name() == Some(GROUP_NAME) {
      let members = group_items_checked(decl).map_err(IncludeError::InvalidConfig)?;
      validate_group_tree(members)?;
    }
  }
  Ok(())
}
pub(super) fn validate_and_diff(prev: &[ConfigValue], next: Vec<ConfigValue>, components: &ComponentMap) -> Result<(Vec<ConfigValue>, Vec<GroupAction>), IncludeError> {
  validate_group_tree(&next)?;
  let actions = diff_group(prev, &next);
  actions.iter().try_for_each(|a| match a {
    GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => validate_decl_target(config, components, false),
    _ => Ok(()),
  })?;
  Ok((next, actions))
}
fn validate_decl_target(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> Result<(), HostError> {
  let name = crate::wasm_host::decl_name(decl);
  ensure(!(cordis_package_wasm::wasm_policy::is_forbidden_native_extension(name)), || HostError::new("NATIVE_MODULE_REJECTED", format!("native dynamic library `{name}` is forbidden")))?;
  let dis = anc_dis || is_decl_disabled(decl);
  if !dis {
    parse_decl_isolates(decl).map_err(|msg| HostError::new("INVALID_CONFIG", msg))?;
    parse_decl_intercepts(decl).map_err(|(code, msg)| HostError::new(code, msg))?;
    parse_decl_inject(decl).map_err(|e| HostError::new("INVALID_CONFIG", e.to_string()))?;
  }
  if name == GROUP_NAME {
    let items = group_items_checked(decl).map_err(|msg| HostError::new("INVALID_CONFIG", msg))?;
    validate_group_decls(items).map_err(|msg| HostError::new("INVALID_CONFIG", msg))?;
    return items.iter().try_for_each(|item| validate_decl_target(item, components, dis));
  }
  let false = dis else { return Ok(()) };
  if components.contains(name) {
    if builtin_service_feature(name).is_some()
      && let Some(cfg) = decl.get("config")
    {
      crate::runtime::validate_builtin_service_config(name, cfg).map_err(|e| HostError::new("INVALID_CONFIG", format!("{name}: {e}")))?;
    }
    return Ok(());
  }
  if is_wasm_path(name) || crate::signing::is_oci_plugin_ref(name) {
    if crate::signing::is_oci_plugin_ref(name) {
      crate::signing::validate_oci_plugin_ref(name).map_err(|e| HostError::new("INVALID_CONFIG", e))?;
    }
    crate::wasm_host::parse_decl_wasi_http_routes(decl).map_err(|e| HostError::new("WASI_HTTP_ROUTE_INVALID", e.to_string()))?;
    crate::wasm_host::parse_decl_wasi_messaging_topics(decl).map_err(|e| HostError::new("WASI_MESSAGING_TOPIC_INVALID", e.to_string()))?;
    return Ok(());
  }
  if let Some(cap) = builtin_service_feature(name)
    && !cap.enabled
  {
    return Err(HostError::new("FEATURE_DISABLED", feature_disabled_msg(name, Some(cap.feature))));
  }
  Err(HostError::new("MODULE_NOT_FOUND", format!("component `{name}` is not registered")))
}
fn feature_disabled_msg(name: &str, feature: Option<&str>) -> String {
  match feature {
    Some(f) => format!("built-in service `{name}` is not enabled in this build; rebuild with `--features {f}` or `--features full-services`"),
    None => format!("built-in service `{name}` is not enabled in this build"),
  }
}
async fn spawn_inner(ctx: &Context, decl: &ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  let name = crate::wasm_host::decl_name(decl);
  let batch = parse_decl_intercepts(decl).map_err(|(_, msg)| crate::wasm_host::cerr(msg))?;
  let inner_ctx = if batch.is_empty() { ctx.clone() } else { ctx.intercept_named_batch(batch) };
  let decl_inject = parse_decl_inject(decl)?;
  let (comp, cfg): (CoreComponent, Arc<dyn Any + Send + Sync>) = if name == GROUP_NAME {
    let items = group_items_checked(decl).map_err(crate::wasm_host::cerr)?.to_vec();
    let mut child_env = env.clone();
    child_env.group_path.push(decl.spec_id().unwrap_or_default().to_owned());
    let child_index = child_env.fiber_index.clone();
    let spawner: SpecSpawner = Arc::new(move |p, d| spawn_decl_fiber(p, d, &child_env));
    let comp = match child_index {
      Some(idx) => Group::component_with_index(spawner, idx),
      None => Group::component(spawner),
    };
    (comp, Arc::new(items))
  } else if let Some(comp) = env.components.get(name) {
    (comp, Arc::new(decl.get("config").cloned().unwrap_or(ConfigValue::Null)))
  } else if is_wasm_path(name) {
    return crate::wasm_host::spawn_wasm_inner_fiber(&inner_ctx, decl, name, &env.group_path, decl_inject, &env.wasm).await;
  } else {
    return Err(crate::wasm_host::cerr(format!("MODULE_NOT_FOUND: component `{name}` not registered")));
  };
  let merged = merge_component_inject(comp.inject_deps(), decl_inject);
  inner_ctx.use_component_with(comp.with_inject(merged), cfg, FiberOptions::default())
}
fn decl_structural_eq(a: &ConfigValue, b: &ConfigValue) -> bool {
  const STRUCTURAL_KEYS: &[&str] = &["name", "disabled", "isolate", "intercept", "inject", "provide"];
  STRUCTURAL_KEYS.iter().all(|&k| a.get(k) == b.get(k))
}
pub(super) fn spawn_decl_fiber(parent_ctx: &Context, decl: ConfigValue, env: &SpecRuntimeEnv) -> Result<Fiber, CoreError> {
  validate_decl_target(&decl, &env.components, false).map_err(|e| crate::wasm_host::cerr(format!("{}: {}", e.code, e.message)))?;
  let env = env.clone();
  let spec_name = crate::wasm_host::decl_name(&decl);
  let controller = CoreComponent::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
    let env = env.clone();
    Box::pin(async move {
      let init = Arc::unwrap_or_clone(initial_cfg);
      let spec_ctx = ctx.isolate_named(SPEC_SERVICE_NAME, Some(RealmId::new()));
      let spec_handle = Arc::new(Spec::new(init.spec_id().unwrap_or_default().to_owned(), crate::wasm_host::decl_name(&init).to_owned(), init.clone(), ctx.fiber().clone(), env.include.clone()));
      spec_ctx.provide(Arc::clone(&spec_handle))?;
      let (base_ctx, mut realms) = (spec_ctx, HashMap::new());
      let iso = apply_decl_isolates(&base_ctx, &init, &mut realms, &env.global_realms)?;
      let inner = start_inner(&iso, &init, &env).await?;
      struct SpecControllerState {
        config: ConfigValue,
        realms: HashMap<String, RealmId>,
        inner: Option<Fiber>,
        aborted: bool,
        in_place_updating: bool,
      }
      let state = Arc::new(Mutex::new(SpecControllerState { config: init, realms, inner: inner.clone(), aborted: false, in_place_updating: false }));
      let attach_self_disable = {
        let state = Arc::clone(&state);
        let spec_handle = Arc::clone(&spec_handle);
        let base_ctx = base_ctx.clone();
        let ctrl_signal = ctx.fiber().signal();
        move |fiber: &Fiber| {
          let inner_id = fiber.id();
          let fiber_ref = fiber.clone();
          let (st_ref, spec_ref, spawn_ctx, sig_ref) = (Arc::clone(&state), Arc::clone(&spec_handle), base_ctx.clone(), ctrl_signal.clone());
          fiber.signal().on_abort(move || {
            if !fiber_ref.is_disposed() {
              return;
            }
            let should_commit = {
              let mut st = lock(&st_ref);
              if st.aborted || st.in_place_updating || sig_ref.is_aborted() || is_decl_disabled(&st.config) || !st.inner.as_ref().is_some_and(|f| f.id() == inner_id) {
                false
              } else {
                st.inner = None;
                if let Some(obj) = st.config.as_object_mut() {
                  obj.insert("disabled".to_owned(), ConfigValue::Bool(true));
                }
                spec_ref.set_declaration(st.config.clone());
                spec_ref.is_persistent()
              }
            };
            if should_commit {
              spawn_ctx.spawn(Box::pin(async move {
                let _ = spec_ref.commit_disable(true).await;
              }));
            }
          });
        }
      };
      if let Some(ref inner_fiber) = inner {
        attach_self_disable(inner_fiber);
      }
      let (ctrl_signal, abort_st) = (ctx.fiber().signal(), Arc::clone(&state));
      ctrl_signal.on_abort(move || {
        let inner = {
          let mut st = lock(&abort_st);
          st.aborted = true;
          st.in_place_updating.then(|| st.inner.clone()).flatten()
        };
        if let Some(inner) = inner {
          inner.begin_dispose();
        }
      });
      let (u_st, u_env, u_ctx, u_sig, u_spec, u_attach) = (Arc::clone(&state), env, base_ctx, ctrl_signal, spec_handle, Arc::new(attach_self_disable));
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (u_st, u_env, u_ctx, u_sig, u_spec, u_attach) = (Arc::clone(&u_st), u_env.clone(), u_ctx.clone(), u_sig.clone(), Arc::clone(&u_spec), Arc::clone(&u_attach));
        Box::pin(async move {
          let next = Arc::unwrap_or_clone(next_cfg.downcast::<ConfigValue>().map_err(|_| crate::wasm_host::cerr("spec update config type mismatch"))?);
          enum UpdateAction {
            Noop,
            InPlace(Fiber, Arc<dyn Any + Send + Sync>),
            Restart(Option<Fiber>, Context),
          }
          let action = {
            let mut st = lock(&u_st);
            let same_and_settled = st.config == next && (is_decl_disabled(&next) || st.inner.as_ref().is_some_and(|f| !f.is_disposed()));
            let false = (st.aborted || u_sig.is_aborted() || same_and_settled) else { return Ok(()) };
            let name = crate::wasm_host::decl_name(&next);
            let can_in_place =
              decl_structural_eq(&st.config, &next) && !is_decl_disabled(&next) && (name == GROUP_NAME || u_env.components.contains(name)) && st.inner.as_ref().is_some_and(|f| !f.is_disposed());
            if can_in_place {
              let same_config = st.config.get("config") == next.get("config");
              if same_config {
                st.config = next.clone();
                u_spec.set_declaration(next.clone());
                UpdateAction::Noop
              } else if let Some(inner) = st.inner.clone() {
                st.in_place_updating = true;
                let payload: Arc<dyn Any + Send + Sync> =
                  if name == GROUP_NAME { Arc::new(group_items_checked(&next).map_err(crate::wasm_host::cerr)?.to_vec()) } else { Arc::new(next.get("config").cloned().unwrap_or(ConfigValue::Null)) };
                UpdateAction::InPlace(inner, payload)
              } else {
                st.config = next.clone();
                u_spec.set_declaration(next.clone());
                UpdateAction::Noop
              }
            } else {
              let iso = apply_decl_isolates(&u_ctx, &next, &mut st.realms, &u_env.global_realms)?;
              UpdateAction::Restart(st.inner.take(), iso)
            }
          };
          match action {
            UpdateAction::Noop => Ok(()),
            UpdateAction::InPlace(inner, payload) => {
              let res = inner.update(payload).await;
              let (aborted, reattach) = {
                let mut st = lock(&u_st);
                st.in_place_updating = false;
                let aborted = st.aborted || u_sig.is_aborted();
                if res.is_ok() && !aborted {
                  st.config = next.clone();
                  u_spec.set_declaration(next);
                  (aborted, true)
                } else {
                  (aborted, false)
                }
              };
              if reattach {
                u_attach(&inner);
              }
              match res {
                Err(CoreError::Disposed) if aborted => Ok(()),
                other => other,
              }
            }
            UpdateAction::Restart(old, iso) => {
              dispose_opt(old).await;
              let false = (lock(&u_st).aborted || u_sig.is_aborted()) else { return Ok(()) };
              let started = start_inner(&iso, &next, &u_env).await?;
              let (dispose, attached) = {
                let mut st = lock(&u_st);
                if st.aborted || u_sig.is_aborted() {
                  (started, None)
                } else {
                  st.config = next.clone();
                  u_spec.set_declaration(next);
                  let attached = started.clone();
                  (std::mem::replace(&mut st.inner, started), attached)
                }
              };
              if let Some(ref f) = attached {
                u_attach(f);
              }
              dispose_opt(dispose).await;
              Ok(())
            }
          }
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = {
            let mut st = lock(&state);
            (st.aborted = true, st.inner.take()).1
          };
          dispose_opt(prev).await;
          Ok(())
        })
      }))
    })
  })
  .with_name(format!("spec:{spec_name}"));
  parent_ctx.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}
async fn dispose_opt(f: Option<Fiber>) {
  if let Some(f) = f {
    _ = f.dispose().await;
  }
}
pub(super) fn resolve_effective_tree(
  base_items: &[ConfigValue], overlay_layers: &[Vec<ConfigValue>], programmatic_patches: &[PatchOptions], env: &HashMap<String, String>, env_prefix: Option<&str>, env_separator: &str,
  cli_overrides: &[(String, String)],
) -> Result<Vec<ConfigValue>, IncludeError> {
  let mut combined = if overlay_layers.is_empty() { Vec::new() } else { overlay_layers_to_patches(base_items, &overlay_layers.iter().map(Vec::as_slice).collect::<Vec<_>>()) };
  combined.extend_from_slice(programmatic_patches);
  let candidate = if combined.is_empty() { base_items.to_vec() } else { apply_patches(base_items, &combined).data };
  let (resolved, _) = crate::config::apply_env_and_overrides_generic(
    &ConfigValue::Array(candidate),
    env,
    env.iter().map(|(k, v)| (k.as_str(), v.as_str())),
    crate::config::EnvOverrideSpec { env_sources: None, env_prefix, env_separator, cli_overrides },
    None,
  )
  .map_err(LoadReconcileError::EnvInterpolation)?;
  Ok(match resolved {
    ConfigValue::Array(items) => items,
    _ => Vec::new(),
  })
}
pub(super) fn composite_digest(base: Blake3Hash, overlays: &[Option<Blake3Hash>; 3]) -> Blake3Hash {
  let false = overlays.iter().all(Option::is_none) else { return base };
  let mut buf = [0u8; 32 + 3 * 33];
  buf[..32].copy_from_slice(base.as_bytes());
  overlays.iter().enumerate().for_each(|(i, h)| _ = h.map(|h| (buf[32 + i * 33] = 1, buf[33 + i * 33..65 + i * 33].copy_from_slice(h.as_bytes()))));
  blake3_hash(&buf)
}
pub(super) async fn prevalidate_wasm_actions_async(actions: &[GroupAction], wasm: WasmSpawnerState, components: ComponentMap) -> Result<PrevalidatedWasmMap, HostError> {
  fn has_wasm(decl: &ConfigValue, components: &ComponentMap, anc_dis: bool) -> bool {
    let (dis, name) = (anc_dis || is_decl_disabled(decl), crate::wasm_host::decl_name(decl));
    if name == GROUP_NAME { group_items(decl).iter().any(|item| has_wasm(item, components, dis)) } else { !dis && !components.contains(name) && is_wasm_path(name) }
  }
  let wasm_decls: Vec<ConfigValue> = actions
    .iter()
    .filter_map(|a| match a {
      GroupAction::Create { config, .. } | GroupAction::Update { config, .. } if has_wasm(config, &components, false) => Some(config.clone()),
      _ => None,
    })
    .collect();
  let false = wasm_decls.is_empty() else { return Ok(HashMap::new()) };
  let loader = wasm.ensure_loader_async().await.map_err(|e| HostError::new("WASM_LOADER_INIT_FAILED", e.to_string()))?;
  let (base_dir, manifest_registry, cli_inject, verified_manifests) = (wasm.base_dir.clone(), Arc::clone(&wasm.manifest_registry), Arc::clone(&wasm.cli_inject), wasm.verified_manifests());
  crate::blocking(
    move || {
      let (canon_base, mut group_path, mut out) = (base_dir.as_deref().and_then(|b| std::fs::canonicalize(b).ok()), Vec::new(), HashMap::new());
      let mut stack: Vec<(usize, &ConfigValue)> = wasm_decls.iter().rev().map(|config| (0, config)).collect();
      while let Some((depth, decl)) = stack.pop() {
        group_path.truncate(depth);
        let false = is_decl_disabled(decl) else { continue };
        let name = crate::wasm_host::decl_name(decl);
        if name == GROUP_NAME {
          group_path.push(decl.spec_id().unwrap_or_default().to_owned());
          let next_depth = group_path.len();
          stack.extend(group_items(decl).iter().rev().map(|item| (next_depth, item)));
        } else if !components.contains(name) && is_wasm_path(name) {
          let prepared =
            crate::wasm_host::prepare_wasm_decl_with_verified(decl, name, (base_dir.as_deref(), canon_base.as_deref()), Some(&loader), &manifest_registry, &verified_manifests, &cli_inject)
              .map_err(|(c, m)| HostError::new(c, m))?;
          out.insert((group_path.clone(), decl.spec_id().map(str::to_owned), name.to_owned()), prepared);
        }
      }
      Ok(out)
    },
    |e| HostError::new("WASM_PREVALIDATE_JOIN_ERROR", e.to_string()),
  )
  .await
}
