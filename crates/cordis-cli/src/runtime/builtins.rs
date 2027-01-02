use super::*;

pub(super) fn ce(ctx: &str, e: impl fmt::Display) -> CoreError {
  CoreError::custom(format!("{ctx}: {e}"))
}
pub(super) async fn boot_blocking<T: Send + 'static>(label: &'static str, f: impl FnOnce() -> Result<T, StartupError> + Send + 'static) -> Result<T, StartupError> {
  crate::blocking(f, move |e| StartupError::boot(format!("{label} task failed: {e}"))).await
}
pub(super) fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
  ctx.provide_named(k, Arc::new(v)).map(|_| ())
}

pub(super) fn emit_wasm_log<L: PartialEq>(logger: &Logger, levels: &[L; 5], level: &L, target: &str, msg: String, fields: Vec<(String, String)>) {
  emit_log(logger, target, levels.iter().position(|x| x == level).unwrap_or(2) as u8, msg, fields);
}

#[cfg(all(feature = "ssr", feature = "template"))]
struct SsrBridgeSlotResolver(wasm_bridges::SsrBridge);
#[cfg(all(feature = "ssr", feature = "template"))]
impl cordis_template::TemplateSlotResolver for SsrBridgeSlotResolver {
  fn has_providers(&self) -> bool {
    self.0.slot_provider_count() > 0
  }
  fn has_provider_for(&self, slot_name: &str) -> bool {
    self.0.has_slot_provider(slot_name)
  }
  fn resolve_slot(&self, slot_name: &str, props: &[u8]) -> cordis_template::SlotFuture {
    let (br, name, props) = (self.0.clone(), slot_name.to_owned(), props.to_vec());
    Box::pin(async move { br.try_render_slot(&name, &props).await.map_err(|e| cordis_template::TemplateError::Render(format!("WASM slot provider `{name}` failed: {e}"))) })
  }
}
#[cfg(feature = "ssr")]
fn provide_ssr_bridge(ctx: &Context) -> Result<(), CoreError> {
  let None = ctx.service_provider(cordis_package_wasm::wire::services::SERVICE_SSR) else { return Ok(()) };
  let (br, mut head) = (wasm_bridges::SsrBridge::new(), cordis_ssr::RenderHead::new());
  let (bridge_for_pred, hook_br) = (br.clone(), br.clone());
  head.register_fallible_async_fn_when(
    move || bridge_for_pred.head_hook_count() > 0,
    move |info| {
      let (br, path, title) = (hook_br.clone(), info.path.clone(), info.title.clone());
      async move {
        let (els, errs) = br.collect_head_elements_with_errors(&path, &title).await;
        if let Some(first) = errs.into_iter().next() {
          return Err(cordis_ssr::SsrError::from(format!("WASM {first}")));
        }
        Ok(els.into_iter().map(cordis_ssr::IntoHtml::into_html).collect())
      }
    },
  );
  pn(ctx, "std:ssr", head)?;
  #[cfg(feature = "template")]
  pn(ctx, cordis_template::SERVICE_TEMPLATE_SLOT_RESOLVER, cordis_template::TemplateSlotResolverService::new(Arc::new(SsrBridgeSlotResolver(br.clone()))))?;
  pn(ctx, SSR_BRIDGE_SERVICE, br.clone())?;
  pn(ctx, cordis_package_wasm::wire::services::SERVICE_SSR, wasm_bridges::ssr_rpc_service(br))
}
#[cfg(feature = "template")]
pub(crate) fn collect_template_paths_in_dir(canon_root: &Path, anchor: &cordis_fs::CapDir, max_artifacts: usize) -> Vec<(PathBuf, PathBuf)> {
  let Ok(root_dir) = anchor.try_clone() else { return Vec::new() };
  let (mut stack, mut out) = (vec![(PathBuf::new(), root_dir)], Vec::new());
  while let Some((rel_dir, dir)) = stack.pop().filter(|_| out.len() < max_artifacts) {
    let Ok(rd) = dir.entries() else { continue };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).map(|e| (e.file_name(), e)).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, entry) in entries {
      let true = out.len() < max_artifacts else { break };
      let Some(ft) = entry.file_type().ok().filter(|ft| !ft.is_symlink()) else { continue };
      let rel = rel_dir.join(&name);
      let full = canon_root.join(&rel);
      if ft.is_dir() && !name.to_str().is_some_and(is_default_ignored_watch_dir) {
        cordis_fs::open_dir_nofollow(&full).into_iter().for_each(|sub| stack.push((rel.clone(), sub)));
      } else if ft.is_file() && cordis_template::is_template_path(&full) {
        out.push((rel, full));
      }
    }
  }
  out
}
#[cfg(feature = "template")]
type TemplateReadError = (PathBuf, PathBuf, std::io::Error);
#[cfg(feature = "template")]
pub(crate) fn read_templates_under_dir(root: &Path, already_canon: bool, max_artifacts: usize, max_source_bytes: usize) -> (Vec<(PathBuf, PathBuf, String)>, Vec<TemplateReadError>) {
  let canon_owned;
  let canon_root = if already_canon {
    root
  } else {
    match std::fs::canonicalize(root) {
      Ok(c) => {
        canon_owned = c;
        canon_owned.as_path()
      }
      Err(e) => return (Vec::new(), vec![(PathBuf::new(), root.to_path_buf(), e)]),
    }
  };
  let anchor = match cordis_fs::open_dir_nofollow(canon_root) {
    Ok(a) => a,
    Err(e) => return (Vec::new(), vec![(PathBuf::new(), canon_root.to_path_buf(), e)]),
  };
  let (mut loaded, mut errors) = (Vec::new(), Vec::new());
  for (rel, path) in collect_template_paths_in_dir(canon_root, &anchor, max_artifacts) {
    match cordis_fs::read_bounded_string_in_dir(&anchor, &rel, &path, max_source_bytes) {
      Ok(src) => loaded.push((rel, path, src)),
      Err(e) => errors.push((rel, path, e)),
    }
  }
  (loaded, errors)
}
#[cfg(feature = "template")]
fn preload_templates_from_dir(svc: &cordis_template::TemplateService, root: &Path, max_source_bytes: usize, max_artifacts: usize) -> (Vec<PathBuf>, Vec<(PathBuf, String)>) {
  let (loaded, read_errs) = read_templates_under_dir(root, false, max_artifacts, max_source_bytes);
  let mut errors: Vec<(PathBuf, String)> = read_errs.into_iter().map(|(_, path, err)| (path, format!("failed to read template: {err}"))).collect();
  let mut ok_paths = Vec::with_capacity(loaded.len());
  for (rel, path, source) in loaded {
    match svc.register_template(&rel, &source) {
      Ok(_) => ok_paths.push(rel),
      Err(err) => errors.push((path, err.to_string())),
    }
  }
  (ok_paths, errors)
}
pub fn register_builtin_components_with_wasm_loader(map: &ComponentMap, deps: BuiltinComponentDeps) {
  register_builtin_components_internal(map, deps, None, false, None);
}
pub fn register_builtin_components_with_live_env(map: &ComponentMap, deps: BuiltinComponentDeps, live_env: LiveEnvMap) {
  register_builtin_components_internal(map, deps, None, false, Some(live_env));
}
pub(super) fn register_builtin_components_internal(map: &ComponentMap, deps: BuiltinComponentDeps, port_fallback: Option<bool>, inject_hmr_client: bool, live_env: Option<LiveEnvMap>) {
  let (fs, logger, base_dir, env_map, route_registry, allow_loopback_http, wasm_loader, env_reload) =
    (deps.fs, deps.logger, deps.base_dir, deps.env_map, deps.route_registry, deps.allow_loopback_http, deps.wasm_loader, deps.env_reload);
  #[cfg(feature = "template")]
  let template_registry = deps.template_registry;
  let (bd, em) = (base_dir.clone(), env_map);
  reg_async(map, "@cordisjs/env", move |ctx, decl| {
    let (bd, em, env_reload, live_env) = (bd.clone(), em.clone(), env_reload.clone(), live_env.clone());
    async move {
      let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
      let has_base_dir = bd.is_some();
      let (reader_dir, penv) = (bd.unwrap_or_else(|| PathBuf::from(".")), em.unwrap_or_else(|| Arc::new(std::env::vars().collect())));
      let loaded = load_env_for_context(&ctx, &reader_dir, has_base_dir, &penv, &cfg).await?;
      let populate_tracker = if cfg.populate
        && let Some(le) = live_env
      {
        let mut tracker = EnvPopulateTracker::new(le);
        tracker.apply(&loaded);
        Some(Arc::new(Mutex::new(tracker)))
      } else {
        None
      };
      let _ = ctx.provide_named("std:env", Arc::new(loaded))?;
      let reload_id = env_reload.as_ref().map(|reg| reg.register_arc(ctx.clone(), cfg, reader_dir, has_base_dir, penv, populate_tracker.clone()));
      if reload_id.is_none() && populate_tracker.is_none() {
        return Ok(EffectOutput::None);
      }
      Ok(sync_disposer(move || {
        if let (Some(reg), Some(id)) = (env_reload, reload_id) {
          reg.unregister(id);
        }
        if let Some(tracker) = populate_tracker {
          lock(&tracker).restore();
        }
      }))
    }
  });
  let inc_fs = fs.clone();
  let inc_map = map.clone();
  let inc_base_dir = base_dir.clone();
  let inc_wasm_loader = wasm_loader.clone();
  reg_async(map, "@cordisjs/include", move |ctx, decl| {
    let (inc_fs, inc_map, inc_base_dir, inc_wasm_loader) = (inc_fs.clone(), inc_map.clone(), inc_base_dir.clone(), inc_wasm_loader.clone());
    async move {
      let parsed = parse_include_plugin_config(&decl).map_err(|e| ce("@cordisjs/include config", e))?;
      let resolved_path = resolve_relative_if_local(&parsed.path, inc_base_dir.as_deref());
      let cfg = IncludeConfig { path: resolved_path.clone(), mode: parsed.mode.clone(), initial: parsed.initial.clone(), patches: parsed.patches.clone(), watch: parsed.watch, ..Default::default() };
      let inc = start_include_with_opt_loader(ctx.clone(), cfg, inc_fs.clone(), inc_map.clone(), inc_wasm_loader.clone()).await.map_err(|e| ce("@cordisjs/include", e))?;
      struct IncludePluginState {
        resolved_path: String,
        mode: Option<String>,
        watch: bool,
        initial: Option<Vec<ConfigValue>>,
        inc: Option<Include>,
      }
      let state = Arc::new(tokio::sync::Mutex::new(IncludePluginState { resolved_path, mode: parsed.mode, watch: parsed.watch, initial: parsed.initial, inc: Some(inc) }));
      let (st_upd, ctx_upd, fs_upd, map_upd, ldr_upd, base_upd) = (Arc::clone(&state), ctx.clone(), inc_fs, inc_map, inc_wasm_loader, inc_base_dir);
      let _sub = ctx.fiber().on_update(move |next_cfg, _| {
        let (st_upd, ctx_upd, fs_upd, map_upd, ldr_upd, base_upd) = (Arc::clone(&st_upd), ctx_upd.clone(), fs_upd.clone(), map_upd.clone(), ldr_upd.clone(), base_upd.clone());
        Box::pin(async move {
          let next = next_cfg.downcast::<ConfigValue>().map_err(|_| ce("@cordisjs/include update", "config type mismatch"))?;
          let parsed_next = parse_include_plugin_config(&next).map_err(|e| ce("@cordisjs/include update", e))?;
          let next_path = resolve_relative_if_local(&parsed_next.path, base_upd.as_deref());
          let mut st = st_upd.lock().await;
          let structural_same = st.resolved_path == next_path && st.mode == parsed_next.mode && st.watch == parsed_next.watch && st.initial == parsed_next.initial;
          if structural_same && let Some(ref inc) = st.inc {
            return inc.refresh_with_patches(parsed_next.patches).await.map_err(|e| ce("@cordisjs/include update", e));
          }
          if let Some(old) = st.inc.take() {
            let _ = old.dispose().await;
          }
          let cfg = IncludeConfig {
            path: next_path.clone(),
            mode: parsed_next.mode.clone(),
            initial: parsed_next.initial.clone(),
            patches: parsed_next.patches,
            watch: parsed_next.watch,
            ..Default::default()
          };
          let next_inc = start_include_with_opt_loader(ctx_upd, cfg, fs_upd, map_upd, ldr_upd).await.map_err(|e| ce("@cordisjs/include update", e))?;
          st.resolved_path = next_path;
          st.mode = parsed_next.mode;
          st.watch = parsed_next.watch;
          st.initial = parsed_next.initial;
          st.inc = Some(next_inc);
          Ok(())
        })
      })?;
      Ok(EffectOutput::async_disposer(move || {
        Box::pin(async move {
          let prev = state.lock().await.inc.take();
          if let Some(inc) = prev {
            let _ = inc.dispose().await;
          }
          Ok(())
        })
      }))
    }
  });
  reg_sync(map, "@cordisjs/fs", move |ctx, _| ctx.provide(Arc::new(fs.clone())).map(|_| EffectOutput::None));
  reg_sync(map, "@cordisjs/cli", |ctx, _| cli_service::register_cli_service(&ctx));
  let (log_logger, log_base_dir) = (logger.clone(), base_dir.clone());
  reg_sync(map, "@cordisjs/logger", move |ctx, decl| {
    let parsed = parse_logger_plugin_config(&decl).map_err(|e| ce("@cordisjs/logger config", e))?;
    if let Some(existing) = ctx.get_service::<LoggerService>() {
      apply_declarative_logger_config(&existing, &parsed, log_base_dir.as_deref()).map_err(|e| ce("@cordisjs/logger", e))?;
      return Ok(EffectOutput::None);
    }
    let svc = Arc::new(log_logger.service().clone());
    apply_declarative_logger_config(&svc, &parsed, log_base_dir.as_deref()).map_err(|e| ce("@cordisjs/logger", e))?;
    let d_provide = ctx.provide(Arc::clone(&svc))?;
    let d_attach = svc.attach(&ctx)?;
    Ok(EffectOutput::Children(vec![d_provide, d_attach]))
  });
  #[cfg(feature = "server")]
  {
    let (srv_logger, srv_base_dir) = (logger.clone(), base_dir.clone());
    reg_async(map, "@cordisjs/server", move |ctx, decl| {
      let (rr, srv_logger, srv_base_dir) = (route_registry.clone(), srv_logger.clone(), srv_base_dir.clone());
      async move {
        let (mut cfg, mw) = parse_server_plugin_config(&decl).map_err(|e| ce("@cordisjs/server config", e))?;
        let requested_port = cfg.port;
        match port_fallback {
          Some(true) if cfg.port > 0 && cfg.max_port.is_none() => cfg.max_port = Some(cfg.port.saturating_add(crate::DEFAULT_DEV_PORT_FALLBACK_RANGE)),
          Some(false) => cfg.max_port = None,
          _ => {}
        }
        let server = cordis_server::Server::start(&ctx, cfg).await.map_err(|e| ce("@cordisjs/server", e))?;
        if requested_port > 0 && server.port() != requested_port {
          srv_logger.warn(vec![format!("port {requested_port} is in use, using port {}", server.port()).into()]);
        }
        if let Some(tr) = mw.tracing {
          cordis_server::tracing::register(&ctx, tr).map_err(|e| ce("@cordisjs/server tracing", e))?;
        }
        if let Some(acl) = mw.acl {
          cordis_server::acl::register(&ctx, acl).map_err(|e| ce("@cordisjs/server acl", e))?;
        }
        if let Some(cors) = mw.cors {
          cordis_server::cors::register(&ctx, cors).map_err(|e| ce("@cordisjs/server cors", e))?;
        }
        if let Some(rl) = mw.rate_limit {
          cordis_server::rate_limit::register(&ctx, rl).map_err(|e| ce("@cordisjs/server rate_limit", e))?;
        }
        for mut sf in mw.static_files {
          sf.root = resolve_relative_if_local(&sf.root, srv_base_dir.as_deref());
          cordis_server::static_files::register(&ctx, sf).map_err(|e| ce("@cordisjs/server static_files", e))?;
        }
        let br = Arc::new(wasm_bridges::WasmHttpBridge::new(server));
        ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
        let id = rr.attach_http_bridge((*br).clone()).map_err(|e| ce("@cordisjs/server attach", e))?;
        Ok(sync_disposer(move || rr.detach_http_bridge_if(id)))
      }
    });
    let static_base_dir = base_dir.clone();
    map.register(
      "@cordisjs/server-static",
      CoreComponent::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut sf: cordis_server::static_files::StaticConfig = crate::config::extract_config(&decl).map_err(|e| ce("@cordisjs/server-static config", e))?;
        let r = sf.root.trim();
        ensure(!r.is_empty() && !r.as_bytes().contains(&0), || ce("@cordisjs/server-static config", "`root` must be a non-empty path without NUL bytes"))?;
        sf.root = resolve_relative_if_local(&sf.root, static_base_dir.as_deref());
        cordis_server::static_files::register(&ctx, sf).map_err(|e| ce("@cordisjs/server-static", e))?;
        Ok(EffectOutput::None)
      })
      .with_name("@cordisjs/server-static")
      .with_inject(cordis_core::Inject::from_names(["std:server"])),
    );
    map.register(
      "@cordisjs/server-acl",
      CoreComponent::with_config::<ConfigValue, _>(move |ctx, decl| {
        let acl: cordis_server::acl::AclConfig = decode_cv(&decl).map_err(|e| ce("@cordisjs/server-acl config", e))?;
        cordis_server::acl::register(&ctx, acl).map_err(|e| ce("@cordisjs/server-acl", e))?;
        Ok(EffectOutput::None)
      })
      .with_name("@cordisjs/server-acl")
      .with_inject(cordis_core::Inject::from_names(["std:server"])),
    );
  }
  #[cfg(not(feature = "server"))]
  let _ = (route_registry, port_fallback);
  let _ = allow_loopback_http;
  #[cfg(feature = "http")]
  reg_sync(map, "@cordisjs/http", move |ctx, decl| Http::register(&ctx, decode_cv(&decl).map_err(|e| ce("@cordisjs/http config", e))?).map(|_| EffectOutput::None));
  #[cfg(feature = "timer")]
  reg_sync(map, "@cordisjs/timer", |ctx, _| ctx.provide(Arc::new(cordis_timer::TimerService)).map(|_| EffectOutput::None));
  #[cfg(feature = "ssr")]
  reg_sync(map, "@cordisjs/ssr", |ctx, _| provide_ssr_bridge(&ctx).map(|()| EffectOutput::None));
  #[cfg(all(feature = "template", feature = "hmr"))]
  let hmr_tpl_reg = template_registry.clone();
  #[cfg(feature = "template")]
  {
    let tpl_logger = logger;
    reg_async(map, "@cordisjs/template", move |ctx, decl| {
      let (template_registry, tpl_base_dir, tpl_logger) = (template_registry.clone(), base_dir.clone(), tpl_logger.clone());
      async move {
        let (mut cfg, parsed_dir, parsed_routes) = parse_template_plugin_config(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
        if inject_hmr_client && !cfg.render_options.bootstrap_scripts.iter().any(|s| s.src == crate::HMR_CLIENT_ROUTE) {
          cfg.render_options.bootstrap_scripts.push(crate::HMR_CLIENT_ROUTE.into());
        }
        let (max_src, max_art, svc) = (cfg.max_source_bytes, cfg.max_artifacts, Arc::new(cordis_template::TemplateService::with_config(cfg)));
        let (preload_dir, preloaded_paths, preload_errors) = if tpl_base_dir.is_some() || parsed_dir.is_some() {
          let svc_b = Arc::clone(&svc);
          crate::blocking(
            move || {
              let dir = match (tpl_base_dir, parsed_dir) {
                (Some(base), Some(sub)) => {
                  let cb = std::fs::canonicalize(&base).map_err(|e| ce("@cordisjs/template dir", format!("template base dir `{}`: {e}", base.display())))?;
                  canonicalize_under_canon_root(&cb, &base.join(&sub), true).map_err(|e| {
                    ce(
                      "@cordisjs/template dir",
                      match e {
                        ConfineError::Escapes => format!("template dir `{sub}` escapes base directory `{}`", base.display()),
                        ConfineError::BaseIo(io) | ConfineError::TargetIo(io) => format!("template dir `{sub}`: {io}"),
                      },
                    )
                  })?
                }
                (Some(base), None) => std::fs::canonicalize(&base).unwrap_or(base),
                (None, Some(sub)) => std::fs::canonicalize(&sub).unwrap_or_else(|_| PathBuf::from(sub)),
                (None, None) => PathBuf::new(),
              };
              let (paths, errs) = preload_templates_from_dir(&svc_b, &dir, max_src, max_art);
              Ok((Some(dir), paths, errs))
            },
            |e| ce("@cordisjs/template dir task", e),
          )
          .await?
        } else {
          (None, Vec::new(), Vec::new())
        };
        for (path, err) in preload_errors {
          tpl_logger.error(vec![format!("failed to preload template `{}`: {err}", path.display()).into()]);
        }
        #[cfg(feature = "ssr")]
        provide_ssr_bridge(&ctx)?;
        svc.bind_context(&ctx);
        ctx.provide(Arc::clone(&svc))?;
        #[cfg(feature = "server")]
        if !parsed_routes.is_empty() {
          ctx.inject(["std:server"], move |sub_ctx| {
            let props = |req: &cordis_server::Request| req.params().named.iter().map(|(k, v)| (k.clone(), cordis_template::TemplateValue::String(v.clone()))).collect();
            parsed_routes
              .iter()
              .try_for_each(|(p, tpl, stream)| {
                let mount = if *stream { cordis_template::mount_template_stream_route } else { cordis_template::mount_template_route };
                mount(&sub_ctx, p.clone(), tpl.clone(), props).map(|_| ()).map_err(|e| ce("@cordisjs/template route", e))
              })
              .map(|()| EffectOutput::None)
          })?;
        }
        #[cfg(not(feature = "server"))]
        ensure(parsed_routes.is_empty(), || ce("@cordisjs/template route", "template routes require the `server` feature"))?;
        template_registry.as_ref().map_or(Ok(EffectOutput::None), |reg| {
          let (id, reg_c) = (reg.register_with_root_and_paths(svc, preload_dir, preloaded_paths), reg.clone());
          Ok(sync_disposer(move || reg_c.unregister(id)))
        })
      }
    });
  }
  #[cfg(feature = "hmr")]
  reg_sync(map, "@cordisjs/hmr", move |ctx, decl| {
    let loader = wasm_loader.clone().ok_or_else(|| ce("@cordisjs/hmr", "WasmPluginLoader is required for @cordisjs/hmr"))?;
    let cfg = parse_hmr_plugin_config(&decl).map_err(|e| ce("@cordisjs/hmr config", e))?;
    let hmr = WasmHmr::new(ctx.clone(), loader, cfg);
    #[cfg(feature = "template")]
    hmr_tpl_reg.as_ref().into_iter().for_each(|reg| hmr.bind_template_registry(reg));
    let h = hmr.clone();
    pn(&ctx, "std:hmr", hmr)?;
    Ok(sync_disposer(move || h.dispose()))
  });
  #[cfg(not(feature = "template"))]
  let _ = inject_hmr_client;
  #[cfg(not(feature = "hmr"))]
  let _ = wasm_loader;
}
