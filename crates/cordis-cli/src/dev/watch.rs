use super::*;

#[cfg(all(feature = "hmr", feature = "server"))]
type MountedHmrRoutes = Arc<std::sync::Mutex<Option<(u64, Vec<Arc<cordis_server::HttpRoute>>)>>>;
#[cfg(feature = "hmr")]
#[derive(Clone)]
pub(super) struct HmrSyncCtx {
  pub(super) hmr: WasmHmr,
  ctrl: HmrHttpControl,
  rt_ctx: cordis_core::Context,
  include: Include,
  fs: Fs,
  cfg_dir: PathBuf,
  #[cfg(feature = "template")]
  tpl_services: crate::runtime::TemplateServiceRegistry,
  #[cfg(feature = "server")]
  mounted_server_routes: MountedHmrRoutes,
}
#[cfg(feature = "hmr")]
impl HmrSyncCtx {
  pub(super) fn new(hmr: WasmHmr, ctrl: HmrHttpControl, rt: &NativeRuntime, fs: Fs, cfg_dir: PathBuf) -> Self {
    Self {
      hmr,
      ctrl,
      rt_ctx: rt.ctx().clone(),
      include: rt.include().clone(),
      fs,
      cfg_dir,
      #[cfg(feature = "template")]
      tpl_services: rt.template_services().clone(),
      #[cfg(feature = "server")]
      mounted_server_routes: Arc::new(std::sync::Mutex::new(None)),
    }
  }
  pub(super) fn dispose(&self) {
    #[cfg(feature = "server")]
    {
      let _ = lock(&self.mounted_server_routes).take();
    }
  }
  fn sync_dev_server_hmr_routes(&self) {
    #[cfg(feature = "server")]
    {
      let provider_id = self.rt_ctx.service_provider("std:server").map(|f| f.id());
      let Some(provider_id) = provider_id else {
        let _ = lock(&self.mounted_server_routes).take();
        return;
      };
      let mut guard = lock(&self.mounted_server_routes);
      if guard.as_ref().is_some_and(|(id, _)| *id == provider_id) {
        return;
      }
      *guard = None;
      if let Some(server) = self.rt_ctx.get_named::<cordis_server::Server>("std:server")
        && let Ok(routes) = self.ctrl.mount_client_routes(&self.rt_ctx, &server)
      {
        *guard = Some((provider_id, routes));
      }
    }
    #[cfg(not(feature = "server"))]
    let _ = (&self.ctrl, &self.rt_ctx);
  }
  fn extra_dirs(&self) -> Vec<PathBuf> {
    #[cfg(feature = "template")]
    {
      std::iter::once(self.cfg_dir.clone()).chain(self.tpl_services.root_dirs()).collect()
    }
    #[cfg(not(feature = "template"))]
    {
      vec![self.cfg_dir.clone()]
    }
  }
  pub(super) async fn sync(&self) {
    self.sync_dev_server_hmr_routes();
    sync_hmr_wasm_plugins_async(&self.hmr, &self.include, &self.fs, &self.extra_dirs()).await;
  }
  pub(super) async fn sync_and_reload(&self, paths: &[String], output: CliOutputOptions) {
    _ = (self.sync().await, log_hmr_reload_events(&self.hmr.reload_paths(paths).await, output));
  }
  pub(super) async fn settle_and_sync(&self) {
    _ = self.include.settle().await;
    self.sync().await;
  }
}
#[cfg(feature = "hmr")]
pub(super) fn log_hmr_reload_events(events: &[ReloadEvent], output: CliOutputOptions) {
  let (c_out, c_err) = (output.color.should_color_stdout(), output.color.should_color_stderr());
  events.iter().filter_map(format_hmr_reload_event).for_each(|(is_err, line)| {
    if is_err {
      eprintln!("{}", if c_err { format!("\x1b[1;31m{line}\x1b[0m") } else { line })
    } else if !output.quiet {
      println!("{}", if c_out { format!("\x1b[32m{line}\x1b[0m") } else { line })
    }
  });
}
#[cfg(feature = "hmr")]
async fn sync_hmr_wasm_plugins_async(hmr: &WasmHmr, include: &Include, fs: &Fs, extra_dirs: &[PathBuf]) {
  let (plugins, hmr_b) = (include.wasm_plugins(), hmr.clone());
  let plugins_b = plugins.clone();
  _ = tokio::task::spawn_blocking(move || sync_hmr_wasm_plugins(&hmr_b, &plugins_b)).await;
  let raw_dirs: Vec<PathBuf> = extra_dirs.iter().cloned().chain(plugins.all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf))).collect();
  let mut candidates: Vec<PathBuf> =
    if raw_dirs.is_empty() { Vec::new() } else { tokio::task::spawn_blocking(move || raw_dirs.into_iter().filter_map(|d| std::fs::canonicalize(&d).ok()).collect()).await.unwrap_or_default() };
  candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
  candidates.dedup();
  #[cfg(feature = "template")]
  let children: Vec<_> = include.children().into_iter().map(|(_, f)| f).collect();
  #[cfg(feature = "template")]
  let mut attached = HashSet::new();
  #[cfg(feature = "template")]
  let mut attach_children = |watcher: &Arc<cordis_fs::Watcher>| {
    if attached.insert(Arc::as_ptr(watcher) as usize) {
      let _ = hmr.attach_child_template_watchers(watcher, children.iter().cloned());
    }
  };
  let mut watched = HashSet::with_capacity(candidates.len());
  for dir in candidates {
    let mut ready = hmr.wait_covering_watchers_ready(&dir).await;
    if ready.is_empty()
      && !dir.ancestors().any(|a| watched.contains(a))
      && let Ok(url) = Url::from_directory_path(&dir)
      && let Ok(watcher) = hmr.watch_dir_async(fs, url).await
    {
      ready.push(watcher);
    }
    if !ready.is_empty() {
      #[cfg(feature = "template")]
      for watcher in &ready {
        attach_children(watcher);
      }
      watched.insert(dir);
    }
  }
  let all_ready = hmr.wait_watchers_ready().await;
  #[cfg(feature = "template")]
  for watcher in &all_ready {
    attach_children(watcher);
  }
  #[cfg(not(feature = "template"))]
  let _ = all_ready;
}
fn is_routable_lan_ip(ip: std::net::IpAddr) -> bool {
  match ip {
    std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
    std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unicast_link_local(),
  }
}
fn format_host_port_url(scheme: &str, host: &str, port: u16) -> String {
  let display = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
  format!("{scheme}://{display}:{port}")
}
pub fn resolve_dev_server_urls_with_lan_ips(host: &str, tls: bool, port: u16, lan_ips: &[std::net::IpAddr]) -> DevServerUrls {
  let scheme = if tls { "https" } else { "http" };
  let trimmed = host.trim();
  let host = if trimmed.is_empty() { "127.0.0.1" } else { trimmed };
  let (local, accept_v4, accept_v6) = match host {
    "0.0.0.0" => (format!("{scheme}://127.0.0.1:{port}"), true, false),
    "::" | "[::]" => (format!("{scheme}://[::1]:{port}"), true, true),
    h => (format_host_port_url(scheme, h, port), false, false),
  };
  let mut network = Vec::new();
  if accept_v4 || accept_v6 {
    for &ip in lan_ips {
      if is_routable_lan_ip(ip) && ((accept_v4 && ip.is_ipv4()) || (accept_v6 && ip.is_ipv6())) {
        let url = format_host_port_url(scheme, &ip.to_string(), port);
        if !network.contains(&url) {
          network.push(url);
        }
      }
    }
  }
  DevServerUrls { local, network }
}
#[cfg(feature = "server")]
fn detect_lan_ips(v4: bool, v6: bool) -> Vec<std::net::IpAddr> {
  let mut ips = Vec::new();
  let mut probe = |bind: &str, target: &str| {
    if let Ok(sock) = std::net::UdpSocket::bind(bind)
      && sock.connect(target).is_ok()
      && let Ok(addr) = sock.local_addr()
      && is_routable_lan_ip(addr.ip())
      && !ips.contains(&addr.ip())
    {
      ips.push(addr.ip());
    }
  };
  if v4 {
    probe("0.0.0.0:0", "192.0.2.1:80");
  }
  if v6 {
    probe("[::]:0", "[2001:db8::1]:80");
  }
  ips
}
#[cfg(feature = "server")]
fn server_host_and_tls_from_tree(tree: &[ConfigValue]) -> (String, bool) {
  let mut cfg: Option<ConfigValue> = None;
  for item in tree {
    if crate::wasm_host::walk_config_objects(item, &["plugins"], &mut |decl, _, disabled| {
      if !disabled && decl.spec_name() == Some("@cordisjs/server") {
        cfg = decl.get("config").cloned();
        Err(())
      } else {
        Ok(())
      }
    })
    .is_err()
    {
      break;
    }
  }
  let host = cfg.as_ref().and_then(|c| c.get("host")).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1").to_owned();
  let tls = cfg.as_ref().and_then(|c| c.get("tls")).is_some_and(|v| !matches!(v, ConfigValue::Null));
  (host, tls)
}
#[cfg(feature = "server")]
fn resolve_dev_server_urls_inner(tree: &[ConfigValue], port: u16, probe_lan: bool) -> DevServerUrls {
  let (host, tls) = server_host_and_tls_from_tree(tree);
  let lan_ips = match (probe_lan, host.as_str()) {
    (true, "0.0.0.0") => detect_lan_ips(true, false),
    (true, "::" | "[::]") => detect_lan_ips(true, true),
    _ => Vec::new(),
  };
  resolve_dev_server_urls_with_lan_ips(&host, tls, port, &lan_ips)
}
#[cfg(feature = "server")]
pub fn resolve_dev_server_urls_from_tree(tree: &[ConfigValue], port: u16) -> DevServerUrls {
  resolve_dev_server_urls_inner(tree, port, true)
}
fn active_dev_server_urls_inner(rt: &NativeRuntime, probe_lan: bool) -> Option<DevServerUrls> {
  #[cfg(feature = "server")]
  {
    let srv = rt.ctx().get_named::<cordis_server::Server>("std:server")?;
    Some(resolve_dev_server_urls_inner(&rt.include().effective_tree(), srv.port(), probe_lan))
  }
  #[cfg(not(feature = "server"))]
  {
    let _ = (rt, probe_lan);
    None
  }
}
pub(super) fn active_dev_server_urls(rt: &NativeRuntime) -> Option<DevServerUrls> {
  active_dev_server_urls_inner(rt, true)
}
pub(super) fn active_dev_server_url(rt: &NativeRuntime) -> Option<String> {
  active_dev_server_urls_inner(rt, false).map(|u| u.local)
}
pub(super) fn spawn_tty_shortcut_reader() -> mpsc::Receiver<DevShortcut> {
  let (tx, rx) = mpsc::channel(16);
  _ = std::thread::Builder::new().name("cordis-dev-tty".into()).spawn(move || {
    use std::io::BufRead;
    let (stdin, mut line) = (std::io::stdin(), String::new());
    let mut locked = stdin.lock();
    while locked.read_line(&mut line).is_ok_and(|n| n > 0) {
      let false = parse_dev_shortcut(&line).is_some_and(|sc| tx.blocking_send(sc).is_err()) else { break };
      line.clear();
    }
  });
  rx
}
pub(super) async fn start_watch_context(specs: &[ResolvedPluginBuild], config_path: &str, debounce_ms: u64) -> crate::builder::BuildResult<DevWatchContext> {
  let fs = Fs::new();
  let (_fs_mount, (tx, rx), overflow, fs_debounce_ms) = (
    fs.mount("file:", Arc::new(LocalFs::new())).map_err(crate::builder::bmsg)?,
    mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024)),
    Arc::new(AtomicBool::new(false)),
    (debounce_ms / 4).clamp(10, 40),
  );
  let (plugin_ws, config_ws) = (spawn_plugin_watchers(&fs, specs, fs_debounce_ms, &tx, &overflow).await?, spawn_config_watcher(&fs, config_path, fs_debounce_ms, &tx, &overflow).await);
  Ok(DevWatchContext { fs, _fs_mount, tx, rx, overflow, fs_debounce_ms, plugin_ws, config_ws })
}
pub(crate) async fn run_build_watch_loop<F, Fut>(
  specs: &mut Vec<ResolvedPluginBuild>, current_env: &mut CliEnvResult, spec: WatchReloadSpec, debounce_ms: u64, ready: Option<tokio::sync::oneshot::Sender<()>>, shutdown: impl Future<Output = ()>,
  mut on_dirty: F,
) -> crate::builder::BuildResult<()>
where
  F: FnMut(Vec<ResolvedPluginBuild>, BTreeMap<String, String>) -> Fut,
  Fut: Future<Output = crate::builder::BuildResult<()>>,
{
  let (win, mut wctx) = (Duration::from_millis(debounce_ms.max(10)), start_watch_context(specs, &spec.config_path, debounce_ms).await?);
  if let Some(tx) = ready {
    let _ = tx.send(());
  }
  let mut deb = dev_watch_debouncer(win, specs.len());
  tokio::pin!(shutdown);
  while let Some(batch) = tokio::select! { () = &mut shutdown => None, b = next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => b } {
    let sink = WatchEventSink { fs: &wctx.fs, debounce_ms: wctx.fs_debounce_ms, tx: &wctx.tx, overflowed: &wctx.overflow };
    let mut reloaded = reload_watch_batch(&spec, &batch, specs, sink, "cordis build --watch").await;
    if let Some(env) = reloaded.env.take() {
      *current_env = env;
    }
    let (_, dirty) = reloaded.apply(specs, &mut wctx.plugin_ws, &batch.items, false, None);
    if !dirty.is_empty() {
      on_dirty(dirty, current_env.loaded.env.as_map().clone()).await?;
    }
  }
  Ok(())
}
#[derive(Clone, Copy)]
pub(super) struct WatchEventSink<'a> {
  pub(super) fs: &'a Fs,
  pub(super) debounce_ms: u64,
  pub(super) tx: &'a mpsc::Sender<DevWatchEvent>,
  pub(super) overflowed: &'a Arc<AtomicBool>,
}
pub(super) async fn reload_watch_batch(
  reload_spec: &WatchReloadSpec, batch: &WatchBatch<DevWatchEvent>, current_specs: &[ResolvedPluginBuild], sink: WatchEventSink<'_>, log_prefix: &'static str,
) -> WatchBatchReload {
  let overflowed = batch.overflowed || sink.overflowed.swap(false, Ordering::AcqRel);
  let (env, updated) = match reload_spec.reload_on_batch((&batch.items, overflowed), current_specs, sink, log_prefix).await {
    Some((env, updated)) => (Some(env), updated),
    None => (None, None),
  };
  WatchBatchReload { overflowed, env, updated }
}
impl WatchBatchReload {
  pub(super) fn apply(
    &mut self, specs: &mut Vec<ResolvedPluginBuild>, plugin_ws: &mut EnvWatchGuard, items: &[DevWatchEvent], force_all: bool, extra_ids: Option<&HashSet<String>>,
  ) -> (bool, Vec<ResolvedPluginBuild>) {
    let mut dirty = Vec::new();
    let specs_updated = if let Some((new_specs, new_ws, changed)) = self.updated.take() {
      (*specs, *plugin_ws) = (new_specs, new_ws);
      if !force_all {
        dirty.extend(changed);
      }
      true
    } else {
      false
    };
    collect_dirty_specs(specs, items, self.overflowed, force_all, extra_ids, &mut dirty);
    (specs_updated, dirty)
  }
}
pub(super) async fn rebuild_dev_plugins(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, key: Option<Arc<cordis_integrity::MlDsa65SecretKey>>, key_cache: Option<&SignKeyCache>, env: &BTreeMap<String, String>, clear_screen: bool,
  output: CliOutputOptions,
) -> crate::builder::BuildSummary {
  let sum = build_all_plugins_with_key_cache(specs, jobs, key, key_cache, Some(env)).await;
  _ = (maybe_clear_dev_screen(clear_screen, output), crate::builder::print_build_summary_with_output(&sum, output));
  sum
}
fn collect_dirty_specs(specs: &[ResolvedPluginBuild], items: &[DevWatchEvent], overflowed: bool, force_all: bool, extra_ids: Option<&HashSet<String>>, dirty: &mut Vec<ResolvedPluginBuild>) {
  let mut seen: HashSet<String> = dirty.iter().map(|d| d.id.clone()).collect();
  let mut push_unique = |sp: &ResolvedPluginBuild| _ = seen.insert(sp.id.clone()).then(|| dirty.push(sp.clone()));
  if force_all || overflowed || items.contains(&DevWatchEvent::RebuildAll) {
    specs.iter().for_each(push_unique);
  } else {
    let by_id: HashMap<&str, &ResolvedPluginBuild> = specs.iter().map(|sp| (sp.id.as_str(), sp)).collect();
    if let Some(extra) = extra_ids {
      specs.iter().filter(|sp| extra.contains(&sp.id)).for_each(&mut push_unique);
    }
    items.iter().filter_map(|ev| if let DevWatchEvent::Plugin(id) = ev { by_id.get(id.as_str()).copied() } else { None }).for_each(push_unique);
  }
}
pub(super) fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
  a.world == b.world
    && a.wit_dir == b.wit_dir
    && a.wit_dir_arg == b.wit_dir_arg
    && a.watch == b.watch
    && a.allowed_crates == b.allowed_crates
    && (&a.id, &a.source_dir, a.toolchain, &a.sign_key_path, &a.watch_ignore, &a.ignore_dirs, &a.watch_extensions, &a.output_path, &a.artifact_path, &a.command_steps, &a.target, a.release)
      == (&b.id, &b.source_dir, b.toolchain, &b.sign_key_path, &b.watch_ignore, &b.ignore_dirs, &b.watch_extensions, &b.output_path, &b.artifact_path, &b.command_steps, &b.target, b.release)
}
impl WatchReloadSpec {
  pub(crate) fn new(
    config_path: String, build: BuildRunOptions, env: EnvLoadOptions, base_process_env: BTreeMap<String, String>, config_overrides: Vec<(String, String)>, plugins: Vec<String>,
  ) -> Self {
    Self { config_path, build, env, base_process_env, config_overrides, plugins }
  }
  async fn reload_on_batch(
    &self, (batch_items, overflowed): (&[DevWatchEvent], bool), current_specs: &[ResolvedPluginBuild], sink: WatchEventSink<'_>, log_prefix: &'static str,
  ) -> Option<ReloadedWatchSpecs> {
    let input = DevSpecReloadInput {
      config_path: &self.config_path,
      build_opts: &self.build,
      env_opts: &self.env,
      base_process_env: &self.base_process_env,
      config_overrides: &self.config_overrides,
      plugins_filter: &self.plugins,
    };
    match reload_dev_specs_with_env_on_watch_batch(batch_items, overflowed, input).await? {
      Ok((new_specs, env)) => {
        let (changed_any, changed) = diff_plugin_specs(current_specs, &new_specs);
        let true = changed_any else { return Some((env, None)) };
        match spawn_plugin_watchers(sink.fs, &new_specs, sink.debounce_ms, sink.tx, sink.overflowed).await {
          Ok(new_ws) => Some((env, Some((new_specs, new_ws, changed)))),
          Err(e) => (eprintln!("{log_prefix}: failed to update plugin watchers after config reload: {e}"), Some((env, None))).1,
        }
      }
      Err(e) => (eprintln!("{log_prefix}: failed to reload build specs from {}: {e}", self.config_path), None).1,
    }
  }
}
async fn push_dir_watcher_events(ws: &mut EnvWatchGuard, fs: &Fs, dir: &Path, opts: WatchOptions, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), events: Vec<DevWatchEvent>) {
  if let Ok(url) = Url::from_directory_path(dir)
    && let Ok(w) = fs.watch_async_with(url, opts).await
  {
    let (tx_i, ov_i) = (sink.0.clone(), Arc::clone(sink.1));
    let unsub = w.on_change(move |_| {
      for event in &events {
        if matches!(tx_i.try_send(event.clone()), Err(mpsc::error::TrySendError::Full(_))) {
          ov_i.store(true, Ordering::Release);
        }
      }
    });
    if w.wait_ready().await.is_ok() {
      ws.push(w, unsub);
    } else {
      drop(unsub);
      w.dispose();
    }
  }
}
async fn push_dir_watcher(ws: &mut EnvWatchGuard, fs: &Fs, dir: &Path, opts: WatchOptions, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), event: DevWatchEvent) {
  push_dir_watcher_events(ws, fs, dir, opts, sink, vec![event]).await;
}
async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> EnvWatchGuard {
  let (mut ws, cfg) = (EnvWatchGuard::new(), Path::new(config_path));
  let (file_name, stem, parent) =
    (cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned(), cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned(), parent_dir_or_dot(cfg).to_path_buf());
  if let Some(canon_dir) = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten() {
    let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
      !is_dir
        && !rel.contains(['/', '\\'])
        && (rel == file_name || (!stem.is_empty() && rel.strip_prefix(&stem).is_some_and(|r| r.starts_with('.') && (r.ends_with(".yml") || r.ends_with(".yaml") || r.ends_with(".json")))))
    }));
    let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: false, ..Default::default() };
    push_dir_watcher(&mut ws, fs, &canon_dir, opts, (tx, overflow), DevWatchEvent::ConfigReload).await;
  }
  ws
}
#[doc(hidden)]
pub async fn reload_dev_specs_with_env_on_watch_batch(
  batch_items: &[DevWatchEvent], overflowed: bool, input: DevSpecReloadInput<'_>,
) -> Option<crate::builder::BuildResult<(Vec<ResolvedPluginBuild>, CliEnvResult)>> {
  let true = (overflowed || batch_items.contains(&DevWatchEvent::ConfigReload)) else { return None };
  let (cp, bo, eo, pe, ov, pl) =
    (input.config_path.to_owned(), input.build_opts.clone(), input.env_opts.clone(), input.base_process_env.clone(), input.config_overrides.to_vec(), input.plugins_filter.to_vec());
  Some(
    crate::blocking(
      move || {
        let env_res = load_cli_env_for_config(&cp, &eo, Some(&pe)).map_err(|e| crate::builder::bctx("failed to load .env files", e))?;
        let specs = crate::builder::resolve_filtered_specs_sync(&cp, &bo, &env_res, eo.env_prefix.as_deref(), &ov, &pl, None)?;
        Ok((specs, env_res))
      },
      |e| crate::builder::bctx("reload dev specs task failed", e),
    )
    .await,
  )
}
async fn spawn_plugin_watchers(
  fs: &Fs, specs: &[ResolvedPluginBuild], fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>,
) -> crate::builder::BuildResult<EnvWatchGuard> {
  let raw_paths: Vec<(PathBuf, Option<PathBuf>)> = specs.iter().map(|sp| (sp.source_dir.clone(), sp.has_explicit_wit_dir.then(|| sp.wit_dir.clone()))).collect();
  let canonicals = tokio::task::spawn_blocking(move || {
    raw_paths
      .into_iter()
      .map(|(src, wit)| {
        let sc = std::fs::canonicalize(&src).ok();
        let wc = wit.and_then(|w| std::fs::canonicalize(&w).ok().map(|c| (c.is_dir(), c)));
        (sc, wc)
      })
      .collect::<Vec<_>>()
  })
  .await
  .map_err(|e| crate::builder::bctx("canonicalize plugin watch dirs task failed", e))?;
  let mut ws = EnvWatchGuard::new();
  let mut ext_wit_dirs: cordis_integrity::FxHashMap<PathBuf, Vec<String>> = Default::default();
  let mut ext_wit_files: cordis_integrity::FxHashMap<(PathBuf, String), Vec<String>> = Default::default();
  for (sp, (src_canon, wit_canon)) in specs.iter().zip(canonicals) {
    if let Some(ref canon) = src_canon {
      let filter = crate::builder::try_source_watch_filter(sp.toolchain, &sp.watch, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
      let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: true, ..Default::default() };
      push_dir_watcher(&mut ws, fs, canon, opts, (tx, overflow), DevWatchEvent::Plugin(sp.id.clone())).await;
    }
    if let Some((is_dir, wc)) = wit_canon {
      if src_canon.as_ref().is_some_and(|sc| wc.starts_with(sc)) {
        continue;
      }
      if is_dir {
        let ids = ext_wit_dirs.entry(wc).or_default();
        if !ids.contains(&sp.id) {
          ids.push(sp.id.clone());
        }
      } else if let Some(fname) = wc.file_name().and_then(|s| s.to_str()).map(str::to_owned) {
        let parent = parent_dir_or_dot(&wc).to_path_buf();
        let ids = ext_wit_files.entry((parent, fname)).or_default();
        if !ids.contains(&sp.id) {
          ids.push(sp.id.clone());
        }
      }
    }
  }
  for (wit_dir, ids) in ext_wit_dirs {
    let filter = WatchFilter::Predicate(Arc::new(|rel: &str, is_dir: bool| !is_dir && Path::new(rel).extension().is_some_and(|e| e.eq_ignore_ascii_case("wit"))));
    let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: true, ..Default::default() };
    push_dir_watcher_events(&mut ws, fs, &wit_dir, opts, (tx, overflow), ids.into_iter().map(DevWatchEvent::Plugin).collect()).await;
  }
  for ((parent, fname), ids) in ext_wit_files {
    let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| !is_dir && !rel.contains(['/', '\\']) && rel == fname));
    let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: false, ..Default::default() };
    push_dir_watcher_events(&mut ws, fs, &parent, opts, (tx, overflow), ids.into_iter().map(DevWatchEvent::Plugin).collect()).await;
  }
  Ok(ws)
}
