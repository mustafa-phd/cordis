use cordis_core::{Context, CoreErrorKind, EffectOutput, FiberErrorCode, FiberOptions, FiberSnapshot, FiberState, Inject, Plugin, PluginError, Service};
use std::any::TypeId;
use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
struct PrepareErr(String);

impl fmt::Display for PrepareErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl Error for PrepareErr {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApplyErr(String);

impl fmt::Display for ApplyErr {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl Error for ApplyErr {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawConfig {
  port: u16,
  fail_apply: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedInput {
  port: u16,
  fail_apply: bool,
}

struct ServerPlugin {
  applied: Arc<Mutex<Vec<u16>>>,
  disposed: Arc<AtomicUsize>,
}

impl Plugin for ServerPlugin {
  type Config = RawConfig;
  type Input = ValidatedInput;
  type PrepareError = PrepareErr;
  type ApplyError = ApplyErr;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed("server-plugin")
  }

  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError> {
    if config.port == 0 {
      return Err(PrepareErr("port must be non-zero".to_owned()));
    }
    Ok(ValidatedInput { port: config.port, fail_apply: config.fail_apply })
  }

  async fn apply(&self, _ctx: Context, input: &Self::Input) -> Result<EffectOutput, Self::ApplyError> {
    tokio::task::yield_now().await;
    if input.fail_apply {
      return Err(ApplyErr(format!("failed to bind port {}", input.port)));
    }
    self.applied.lock().unwrap().push(input.port);
    let disposed = Arc::clone(&self.disposed);
    Ok(EffectOutput::sync(move || {
      disposed.fetch_add(1, Ordering::SeqCst);
      Ok(())
    }))
  }
}

#[tokio::test]
async fn typed_plugin_admission_and_default_name() {
  struct DefaultNamePlugin;
  impl Plugin for DefaultNamePlugin {
    type Config = u32;
    type Input = u32;
    type PrepareError = PrepareErr;
    type ApplyError = ApplyErr;

    fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError> {
      Ok(config)
    }

    async fn apply(&self, _ctx: Context, _input: &Self::Input) -> Result<EffectOutput, Self::ApplyError> {
      Ok(EffectOutput::None)
    }
  }

  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));

  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 8080, fail_apply: false }).unwrap();
  assert_eq!(pf.name(), "server-plugin");
  assert_eq!(pf.contract_id(), TypeId::of::<ServerPlugin>());

  // Deref<Target = Fiber> works directly.
  pf.await_active().await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(*applied.lock().unwrap(), vec![8080]);

  let default_pf = root.use_plugin(DefaultNamePlugin, 7, FiberOptions::default()).unwrap();
  default_pf.await_active().await.unwrap();
  assert!(default_pf.name().contains("DefaultNamePlugin"));

  pf.dispose().await.unwrap();
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn prepare_failure_rejects_synchronously_before_admission() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));
  let res = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed }, RawConfig { port: 0, fail_apply: false });

  match res {
    Err(PluginError::Prepare(err)) => assert_eq!(err, PrepareErr("port must be non-zero".to_owned())),
    other => panic!("expected PluginError::Prepare, got {other:?}"),
  }

  root.flush().await;
  assert_eq!(root.components().len(), 0, "no ComponentRuntime should be created on prepare() failure");
  assert_eq!(root.dependency_graph().nodes.len(), 1, "only root fiber should exist in dependency graph");
  assert!(applied.lock().unwrap().is_empty(), "apply() must not be invoked when prepare() fails");
  assert!(errors.lock().unwrap().is_empty(), "no on_error lifecycle events should be emitted on prepare() failure");
}

#[tokio::test]
async fn typed_update_succeeds_and_failed_update_preserves_active_state() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));
  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 3000, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![3000]);
  let gen_after_start = pf.generation();

  // Valid typed update restarts and applies the new prepared input.
  pf.update(RawConfig { port: 4000, fail_apply: false }).await.unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![3000, 4000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
  let gen_after_valid_update = pf.generation();
  assert!(gen_after_valid_update > gen_after_start);

  // Invalid typed update fails synchronously in prepare(), leaving active fiber intact.
  let err = pf.update(RawConfig { port: 0, fail_apply: false }).await.unwrap_err();
  assert_eq!(err, PluginError::Prepare(PrepareErr("port must be non-zero".to_owned())));
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_after_valid_update);
  assert_eq!(*applied.lock().unwrap(), vec![3000, 4000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty());

  // Restarting confirms the previous valid input (4000) is still intact.
  pf.restart().unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![3000, 4000, 4000]);
}

#[tokio::test]
async fn apply_error_normalizes_to_failed_state_and_error_report() {
  let root = Context::new();
  let reports = Arc::new(Mutex::new(Vec::new()));
  let reports_cb = Arc::clone(&reports);
  root
    .components()
    .on_error(move |report| {
      reports_cb.lock().unwrap().push((report.fiber.id(), report.error.to_string()));
      Ok(())
    })
    .unwrap();

  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));
  let pf = root.use_plugin_default(ServerPlugin { applied, disposed }, RawConfig { port: 9000, fail_apply: true }).unwrap();

  let err = pf.await_active().await.unwrap_err();
  assert_eq!(pf.state(), FiberState::Failed);
  assert!(err.to_string().contains("failed to bind port 9000"), "unexpected error: {err}");
  assert!(err.to_string().contains("server-plugin"), "expected plugin name annotation: {err}");

  match pf.snapshot() {
    FiberSnapshot::Failed { reason } => assert!(reason.contains("failed to bind port 9000")),
    other => panic!("expected FiberSnapshot::Failed, got {other:?}"),
  }

  let captured = reports.lock().unwrap();
  assert_eq!(captured.len(), 1);
  assert_eq!(captured[0].0, pf.id());
  assert!(captured[0].1.contains("failed to bind port 9000"));
}

#[tokio::test]
async fn untyped_fiber_update_rejects_mismatched_payload_in_o1_without_disturbing_active_fiber() {
  let root = Context::new();
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));
  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 5000, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();
  let gen_before = pf.generation();

  // 1. Completely unrelated AnyArc payload is rejected fast before run_apply.
  let err1 = pf.fiber().update(Arc::new("not-a-sealed-input".to_owned())).await.unwrap_err();
  assert!(err1.to_string().contains("config type mismatch"), "unexpected error: {err1}");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_before);
  assert_eq!(*applied.lock().unwrap(), vec![5000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 0);

  // 2. Unsealed raw P::Input is also rejected because it bypasses Plugin::prepare sealing.
  let err2 = pf.fiber().update(Arc::new(ValidatedInput { port: 6000, fail_apply: false })).await.unwrap_err();
  assert!(err2.to_string().contains("config type mismatch"), "unexpected error: {err2}");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_before);
  assert_eq!(*applied.lock().unwrap(), vec![5000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 0);
  assert!(errors.lock().unwrap().is_empty());

  // Subsequent valid typed update still works normally.
  pf.update(RawConfig { port: 7000, fail_apply: false }).await.unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![5000, 7000]);
}

#[derive(Debug)]
struct DbService {
  dsn: String,
}

impl Service for DbService {
  const NAME: &'static str = "db";
  type Metadata = ();
}

#[derive(Debug)]
struct CacheService {
  prefix: String,
}

impl Service for CacheService {
  const NAME: &'static str = "cache";
  type Metadata = ();
}

struct DbPlugin;
impl Plugin for DbPlugin {
  type Config = String;
  type Input = String;
  type PrepareError = PrepareErr;
  type ApplyError = ApplyErr;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed("db-plugin")
  }

  fn provide(&self) -> Vec<String> {
    vec![DbService::NAME.to_owned()]
  }

  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError> {
    if config.is_empty() { Err(PrepareErr("empty dsn".to_owned())) } else { Ok(config) }
  }

  async fn apply(&self, ctx: Context, input: &Self::Input) -> Result<EffectOutput, Self::ApplyError> {
    ctx.provide(Arc::new(DbService { dsn: input.clone() })).map_err(|e| ApplyErr(e.to_string()))?;
    Ok(EffectOutput::None)
  }
}

struct CachePlugin {
  seen_dsn: Arc<Mutex<Option<String>>>,
  omit_provide: bool,
}

impl Plugin for CachePlugin {
  type Config = String;
  type Input = String;
  type PrepareError = PrepareErr;
  type ApplyError = ApplyErr;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed("cache-plugin")
  }

  fn inject(&self) -> Inject {
    Inject::empty().require::<DbService>()
  }

  fn provide(&self) -> Vec<String> {
    vec![CacheService::NAME.to_owned()]
  }

  fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError> {
    Ok(config)
  }

  async fn apply(&self, ctx: Context, input: &Self::Input) -> Result<EffectOutput, Self::ApplyError> {
    let db = ctx.service::<DbService>().map_err(|e| ApplyErr(e.to_string()))?;
    *self.seen_dsn.lock().unwrap() = Some(db.dsn.clone());
    if !self.omit_provide {
      ctx.provide(Arc::new(CacheService { prefix: input.clone() })).map_err(|e| ApplyErr(e.to_string()))?;
    }
    Ok(EffectOutput::None)
  }
}

#[tokio::test]
async fn plugin_honors_inject_provide_and_cycle_detection() {
  let root = Context::new();
  let seen_dsn = Arc::new(Mutex::new(None));

  // Admit consumer before provider -> waits in Pending.
  let cache_pf = root.use_plugin_default(CachePlugin { seen_dsn: Arc::clone(&seen_dsn), omit_provide: false }, "v1".to_owned()).unwrap();
  root.flush().await;
  assert_eq!(cache_pf.state(), FiberState::Pending);

  // Admit provider -> both become Active and consumer reads injected service.
  let db_pf = root.use_plugin_default(DbPlugin, "postgres://local".to_owned()).unwrap();
  db_pf.await_active().await.unwrap();
  cache_pf.await_active().await.unwrap();
  assert_eq!(*seen_dsn.lock().unwrap(), Some("postgres://local".to_owned()));
  assert_eq!(root.service::<CacheService>().unwrap().prefix, "v1");

  // Missing declared provide transitions plugin fiber to Failed.
  let root2 = Context::new();
  root2.use_plugin_default(DbPlugin, "sqlite::memory:".to_owned()).unwrap().await_active().await.unwrap();
  let broken = root2.use_plugin_default(CachePlugin { seen_dsn: Arc::new(Mutex::new(None)), omit_provide: true }, "v2".to_owned()).unwrap();
  let err = broken.await_active().await.unwrap_err();
  assert_eq!(broken.state(), FiberState::Failed);
  assert!(err.to_string().contains("did not provide declared service(s): cache"));

  // Circular dependency on typed plugins is caught at admission time as PluginError::Core.
  struct CyclePlugin;
  impl Plugin for CyclePlugin {
    type Config = ();
    type Input = ();
    type PrepareError = PrepareErr;
    type ApplyError = ApplyErr;

    fn inject(&self) -> Inject {
      Inject::empty().require::<CacheService>()
    }

    fn provide(&self) -> Vec<String> {
      vec![DbService::NAME.to_owned()]
    }

    fn prepare(&self, _: ()) -> Result<(), PrepareErr> {
      Ok(())
    }

    async fn apply(&self, _ctx: Context, _: &()) -> Result<EffectOutput, ApplyErr> {
      Ok(EffectOutput::None)
    }
  }

  let err = root.use_plugin_default(CyclePlugin, ()).unwrap_err();
  match err {
    PluginError::Core(core_err) => match core_err.kind() {
      CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::CircularDependency),
      other => panic!("expected CircularDependency FiberError, got {other:?}"),
    },
    other => panic!("expected PluginError::Core, got {other:?}"),
  }
}

#[tokio::test]
async fn prepare_runs_before_cycle_detection_and_coexists_with_component() {
  use cordis_core::Component;

  let root = Context::new();
  let comp_seen = Arc::new(AtomicUsize::new(0));
  let comp_seen_cb = Arc::clone(&comp_seen);
  let legacy = root
    .use_component_with(
      Component::with_config::<u32, _>(move |_ctx, cfg| {
        comp_seen_cb.store(*cfg as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
      Arc::new(11u32),
      FiberOptions::default(),
    )
    .unwrap();
  legacy.await_active().await.unwrap();
  assert_eq!(comp_seen.load(Ordering::SeqCst), 11);

  // Self-cyclic plugin whose prepare() fails must return Prepare error before cycle detection runs.
  struct SelfCyclePlugin;
  impl Plugin for SelfCyclePlugin {
    type Config = bool;
    type Input = ();
    type PrepareError = PrepareErr;
    type ApplyError = ApplyErr;

    fn inject(&self) -> Inject {
      Inject::empty().require::<DbService>()
    }

    fn provide(&self) -> Vec<String> {
      vec![DbService::NAME.to_owned()]
    }

    fn prepare(&self, ok: bool) -> Result<(), PrepareErr> {
      if ok { Ok(()) } else { Err(PrepareErr("invalid before cycle check".to_owned())) }
    }

    async fn apply(&self, _ctx: Context, _: &()) -> Result<EffectOutput, ApplyErr> {
      Ok(EffectOutput::None)
    }
  }

  let prep_err = root.use_plugin_default(SelfCyclePlugin, false).unwrap_err();
  assert!(matches!(prep_err, PluginError::Prepare(ref e) if e.0 == "invalid before cycle check"));
  assert!(prep_err.source().is_some());
  assert_eq!(prep_err.to_string(), "invalid before cycle check");

  // Once prepare() succeeds, cycle detection runs and returns PluginError::Core.
  let cycle_err = root.use_plugin_default(SelfCyclePlugin, true).unwrap_err();
  assert!(matches!(cycle_err, PluginError::Core(_)));
  assert!(cycle_err.source().is_some());
}

#[tokio::test]
async fn plugin_update_propagates_apply_error_and_records_failed_state() {
  let root = Context::new();
  let reports = Arc::new(Mutex::new(Vec::new()));
  let reports_cb = Arc::clone(&reports);
  root
    .components()
    .on_error(move |report| {
      reports_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();

  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));
  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 3100, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();

  let err = pf.update(RawConfig { port: 4100, fail_apply: true }).await.unwrap_err();
  match err {
    PluginError::Core(core_err) => {
      assert!(core_err.to_string().contains("failed to bind port 4100"), "unexpected error: {core_err}");
      assert!(core_err.to_string().contains("server-plugin"), "expected plugin name annotation: {core_err}");
    }
    other => panic!("expected PluginError::Core, got {other:?}"),
  }
  assert_eq!(pf.state(), FiberState::Failed);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
  assert_eq!(reports.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn fiber_update_propagates_apply_timeout_missing_service_and_concurrent_disposal() {
  use cordis_core::Component;
  use std::time::Duration;
  use tokio::sync::Notify;

  // 1. Apply timeout during Fiber::update
  {
    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
    let comp = Component::with_config_async::<bool, _>(|_ctx, hang| {
      Box::pin(async move {
        if *hang {
          std::future::pending::<()>().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("TimeoutOnUpdate");

    let fiber = root.use_component_with(comp, Arc::new(false), FiberOptions { apply_timeout: Some(Duration::from_millis(40)), dispose_timeout: None }).unwrap();
    fiber.await_active().await.unwrap();

    let err = fiber.update(Arc::new(true)).await.unwrap_err();
    match err.kind() {
      CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Timeout),
      other => panic!("expected Timeout FiberError, got {other:?}"),
    }
    assert_eq!(fiber.state(), FiberState::Failed);
  }

  // 2. Missing declared service provision during PluginFiber::update
  {
    struct ToggleProvidePlugin;
    impl Plugin for ToggleProvidePlugin {
      type Config = bool;
      type Input = bool;
      type PrepareError = PrepareErr;
      type ApplyError = ApplyErr;

      fn name(&self) -> Cow<'_, str> {
        Cow::Borrowed("toggle-provide")
      }

      fn provide(&self) -> Vec<String> {
        vec!["toggle_svc".to_owned()]
      }

      fn prepare(&self, config: bool) -> Result<bool, PrepareErr> {
        Ok(config)
      }

      async fn apply(&self, ctx: Context, should_provide: &bool) -> Result<EffectOutput, ApplyErr> {
        if *should_provide {
          ctx.provide_named("toggle_svc", Arc::new(1u32)).map_err(|e| ApplyErr(e.to_string()))?;
        }
        Ok(EffectOutput::None)
      }
    }

    let root = Context::new();
    let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
    let pf = root.use_plugin_default(ToggleProvidePlugin, true).unwrap();
    pf.await_active().await.unwrap();

    let err = pf.update(false).await.unwrap_err();
    match err {
      PluginError::Core(core_err) => {
        assert!(core_err.to_string().contains("did not provide declared service(s): toggle_svc"), "unexpected error: {core_err}");
      }
      other => panic!("expected PluginError::Core, got {other:?}"),
    }
    assert_eq!(pf.state(), FiberState::Failed);
  }

  // 3. Concurrent disposal during Fiber::update
  {
    let root = Context::new();
    let entered_apply = Arc::new(Notify::new());
    let release_apply = Arc::new(Notify::new());
    let entered_cb = Arc::clone(&entered_apply);
    let release_cb = Arc::clone(&release_apply);

    let comp = Component::with_config_async::<u32, _>(move |_ctx, ver| {
      let entered = Arc::clone(&entered_cb);
      let release = Arc::clone(&release_cb);
      Box::pin(async move {
        if *ver == 2 {
          entered.notify_one();
          release.notified().await;
        }
        Ok(EffectOutput::None)
      })
    })
    .with_name("DisposeDuringUpdate");

    let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
    fiber.await_active().await.unwrap();

    let update_fut = fiber.update(Arc::new(2u32));
    tokio::pin!(update_fut);

    tokio::select! {
      res = &mut update_fut => panic!("update finished before apply was released: {res:?}"),
      () = entered_apply.notified() => {}
    }

    let dispose_fut = fiber.dispose();
    tokio::pin!(dispose_fut);
    assert!(futures_util::poll!(&mut dispose_fut).is_pending(), "dispose must wait for in-flight update apply");
    release_apply.notify_one();

    let err = update_fut.await.unwrap_err();
    dispose_fut.await.unwrap();
    match err.kind() {
      CoreErrorKind::Fiber(fe) => assert_eq!(fe.code, FiberErrorCode::Disposed),
      other => panic!("expected Disposed FiberError, got {other:?}"),
    }
    assert_eq!(fiber.state(), FiberState::Disposed);
  }
}

#[tokio::test]
async fn plugin_config_and_on_update_expose_downcastable_input_while_rejecting_replayed_untyped_updates() {
  struct HotReloadPlugin {
    applied: Arc<Mutex<Vec<u16>>>,
    in_place: Arc<Mutex<Vec<u16>>>,
  }

  impl Plugin for HotReloadPlugin {
    type Config = RawConfig;
    type Input = ValidatedInput;
    type PrepareError = PrepareErr;
    type ApplyError = ApplyErr;

    fn name(&self) -> Cow<'_, str> {
      Cow::Borrowed("hot-reload-plugin")
    }

    fn prepare(&self, config: Self::Config) -> Result<Self::Input, Self::PrepareError> {
      if config.port == 0 {
        return Err(PrepareErr("port must be non-zero".to_owned()));
      }
      Ok(ValidatedInput { port: config.port, fail_apply: config.fail_apply })
    }

    async fn apply(&self, ctx: Context, input: &Self::Input) -> Result<EffectOutput, Self::ApplyError> {
      if input.fail_apply {
        return Err(ApplyErr(format!("restart apply failed on port {}", input.port)));
      }
      self.applied.lock().unwrap().push(input.port);
      let in_place = Arc::clone(&self.in_place);
      ctx
        .fiber()
        .on_update(move |cfg, next| {
          let in_place = Arc::clone(&in_place);
          Box::pin(async move {
            let next_input = cfg.downcast::<ValidatedInput>().expect("on_update must receive downcastable P::Input");
            // Ports < 9000 hot-reload in-place without restart; ports >= 9000 delegate to next().await to restart.
            if next_input.port < 9000 {
              in_place.lock().unwrap().push(next_input.port);
              Ok(())
            } else {
              next().await
            }
          })
        })
        .map_err(|e| ApplyErr(e.to_string()))?;
      Ok(EffectOutput::None)
    }
  }

  let root = Context::new();
  let _err_sub = root.components().on_error(|_| Ok(())).unwrap();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let in_place = Arc::new(Mutex::new(Vec::new()));
  let pf = root.use_plugin_default(HotReloadPlugin { applied: Arc::clone(&applied), in_place: Arc::clone(&in_place) }, RawConfig { port: 8080, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();

  // 1. Fiber::config() directly downcasts to P::Input.
  let initial_cfg = pf.config().downcast::<ValidatedInput>().expect("Fiber::config() must downcast to P::Input");
  assert_eq!(initial_cfg.port, 8080);
  let gen_after_start = pf.generation();

  // 2. In-place hot reload via on_update does not restart the fiber and updates Fiber::config().
  pf.update(RawConfig { port: 8081, fail_apply: false }).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_after_start);
  assert_eq!(*applied.lock().unwrap(), vec![8080]);
  assert_eq!(*in_place.lock().unwrap(), vec![8081]);
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 8081);

  // 3. Delegating to next().await restarts with the new P::Input.
  pf.update(RawConfig { port: 9090, fail_apply: false }).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert!(pf.generation() > gen_after_start);
  assert_eq!(*applied.lock().unwrap(), vec![8080, 9090]);
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 9090);

  // 4. Untyped Fiber::update still rejects raw Arc<P::Input> AND replayed fiber.config().
  let raw_err = pf.fiber().update(Arc::new(ValidatedInput { port: 8082, fail_apply: false })).await.unwrap_err();
  assert!(raw_err.to_string().contains("config type mismatch"), "unexpected error: {raw_err}");
  let replay_err = pf.fiber().update(pf.config()).await.unwrap_err();
  assert!(replay_err.to_string().contains("config type mismatch"), "unexpected error: {replay_err}");
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 9090);

  // 5. Delegating to next().await when the restarted apply fails propagates the ApplyError.
  let err = pf.update(RawConfig { port: 9091, fail_apply: true }).await.unwrap_err();
  match err {
    PluginError::Core(core_err) => {
      assert!(core_err.to_string().contains("restart apply failed on port 9091"), "unexpected error: {core_err}");
    }
    other => panic!("expected PluginError::Core, got {other:?}"),
  }
  assert_eq!(pf.state(), FiberState::Failed);
}
