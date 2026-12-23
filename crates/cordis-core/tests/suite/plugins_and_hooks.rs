use crate::common::{assert_fiber_error, noop_component, postcard_roundtrip};
use crate::define_service;
use cordis_core::{
  AccessErrorKind, Component, Context, CoreError, EffectOutput, FiberErrorCode, FiberOptions, FiberSnapshot, FiberState, Inject, Plugin, PluginError, RealmId, RuntimeObservation, Service,
};
use std::any::TypeId;
use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

macro_rules! define_err {
  ($name:ident) => {
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct $name(String);
    impl fmt::Display for $name {
      fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
      }
    }
    impl Error for $name {}
  };
}

define_err!(PrepareErr);
define_err!(ApplyErr);
define_err!(TestErr);

fn record_errors(root: &Context) -> Arc<Mutex<Vec<String>>> {
  let errors = Arc::new(Mutex::new(Vec::new()));
  let errors_cb = Arc::clone(&errors);
  root
    .components()
    .on_error(move |report| {
      errors_cb.lock().unwrap().push(report.error.to_string());
      Ok(())
    })
    .unwrap();
  errors
}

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

define_service!(DbService(String), "db");
define_service!(CacheService(String), "cache");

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
    ctx.provide(Arc::new(DbService(input.clone()))).map_err(|e| ApplyErr(e.to_string()))?;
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
    *self.seen_dsn.lock().unwrap() = Some(db.0.clone());
    if !self.omit_provide {
      ctx.provide(Arc::new(CacheService(input.clone()))).map_err(|e| ApplyErr(e.to_string()))?;
    }
    Ok(EffectOutput::None)
  }
}

// ============================================================================
// Typed Plugin admission, updates, errors, inject/provide, and on_update
// ============================================================================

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
  let errors = record_errors(&root);
  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));

  let res = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed }, RawConfig { port: 0, fail_apply: false });
  match res {
    Err(PluginError::Prepare(err)) => assert_eq!(err, PrepareErr("port must be non-zero".to_owned())),
    other => panic!("expected PluginError::Prepare, got {other:?}"),
  }

  root.flush().await;
  assert_eq!(root.components().len(), 0, "no ComponentRuntime should be created on prepare() failure");
  assert!(applied.lock().unwrap().is_empty(), "apply() must not be invoked when prepare() fails");
  assert!(errors.lock().unwrap().is_empty(), "no on_error lifecycle events should be emitted on prepare() failure");
}

#[tokio::test]
async fn typed_update_succeeds_and_failed_update_preserves_active_state() {
  let root = Context::new();
  let errors = record_errors(&root);
  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));

  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 3000, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![3000]);
  let gen_after_start = pf.generation();

  pf.update(RawConfig { port: 4000, fail_apply: false }).await.unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![3000, 4000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
  let gen_after_valid_update = pf.generation();
  assert!(gen_after_valid_update > gen_after_start);

  let err = pf.update(RawConfig { port: 0, fail_apply: false }).await.unwrap_err();
  assert_eq!(err, PluginError::Prepare(PrepareErr("port must be non-zero".to_owned())));
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_after_valid_update);
  assert_eq!(*applied.lock().unwrap(), vec![3000, 4000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty());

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

  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::new(Mutex::new(Vec::new())), disposed: Arc::new(AtomicUsize::new(0)) }, RawConfig { port: 9000, fail_apply: true }).unwrap();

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
  let errors = record_errors(&root);
  let applied = Arc::new(Mutex::new(Vec::new()));
  let disposed = Arc::new(AtomicUsize::new(0));

  let pf = root.use_plugin_default(ServerPlugin { applied: Arc::clone(&applied), disposed: Arc::clone(&disposed) }, RawConfig { port: 5000, fail_apply: false }).unwrap();
  pf.await_active().await.unwrap();
  let gen_before = pf.generation();

  let err1 = pf.fiber().update(Arc::new("not-a-sealed-input".to_owned())).await.unwrap_err();
  assert!(err1.to_string().contains("config type mismatch"), "unexpected error: {err1}");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_before);
  assert_eq!(*applied.lock().unwrap(), vec![5000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 0);

  let err2 = pf.fiber().update(Arc::new(ValidatedInput { port: 6000, fail_apply: false })).await.unwrap_err();
  assert!(err2.to_string().contains("config type mismatch"), "unexpected error: {err2}");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_before);
  assert_eq!(*applied.lock().unwrap(), vec![5000]);
  assert_eq!(disposed.load(Ordering::SeqCst), 0);
  assert!(errors.lock().unwrap().is_empty());

  pf.update(RawConfig { port: 7000, fail_apply: false }).await.unwrap();
  pf.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![5000, 7000]);
}

#[tokio::test]
async fn plugin_honors_inject_provide_and_cycle_detection() {
  let root = Context::new();
  let seen_dsn = Arc::new(Mutex::new(None));

  let cache_pf = root.use_plugin_default(CachePlugin { seen_dsn: Arc::clone(&seen_dsn), omit_provide: false }, "v1".to_owned()).unwrap();
  root.flush().await;
  assert_eq!(cache_pf.state(), FiberState::Pending);

  let db_pf = root.use_plugin_default(DbPlugin, "postgres://local".to_owned()).unwrap();
  db_pf.await_active().await.unwrap();
  cache_pf.await_active().await.unwrap();
  assert_eq!(*seen_dsn.lock().unwrap(), Some("postgres://local".to_owned()));
  assert_eq!(root.service::<CacheService>().unwrap().0, "v1");

  let root2 = Context::new();
  root2.use_plugin_default(DbPlugin, "sqlite::memory:".to_owned()).unwrap().await_active().await.unwrap();
  let broken = root2.use_plugin_default(CachePlugin { seen_dsn: Arc::new(Mutex::new(None)), omit_provide: true }, "v2".to_owned()).unwrap();
  let err = broken.await_active().await.unwrap_err();
  assert_eq!(broken.state(), FiberState::Failed);
  assert!(err.to_string().contains("did not provide declared service(s): cache"));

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
    PluginError::Core(core_err) => {
      assert_fiber_error(&core_err, FiberErrorCode::CircularDependency);
    }
    other => panic!("expected PluginError::Core, got {other:?}"),
  }
}

#[tokio::test]
async fn prepare_runs_before_cycle_detection_and_coexists_with_component() {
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

  let cycle_err = root.use_plugin_default(SelfCyclePlugin, true).unwrap_err();
  assert!(matches!(cycle_err, PluginError::Core(_)));
  assert!(cycle_err.source().is_some());
}

#[tokio::test]
async fn plugin_update_propagates_apply_error_and_records_failed_state() {
  let root = Context::new();
  let reports = record_errors(&root);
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
    assert_fiber_error(&err, FiberErrorCode::Timeout);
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
    assert_fiber_error(&err, FiberErrorCode::Disposed);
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

  let initial_cfg = pf.config().downcast::<ValidatedInput>().expect("Fiber::config() must downcast to P::Input");
  assert_eq!(initial_cfg.port, 8080);
  let gen_after_start = pf.generation();

  pf.update(RawConfig { port: 8081, fail_apply: false }).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.generation(), gen_after_start);
  assert_eq!(*applied.lock().unwrap(), vec![8080]);
  assert_eq!(*in_place.lock().unwrap(), vec![8081]);
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 8081);

  pf.update(RawConfig { port: 9090, fail_apply: false }).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert!(pf.generation() > gen_after_start);
  assert_eq!(*applied.lock().unwrap(), vec![8080, 9090]);
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 9090);

  let raw_err = pf.fiber().update(Arc::new(ValidatedInput { port: 8082, fail_apply: false })).await.unwrap_err();
  assert!(raw_err.to_string().contains("config type mismatch"), "unexpected error: {raw_err}");
  let replay_err = pf.fiber().update(pf.config()).await.unwrap_err();
  assert!(replay_err.to_string().contains("config type mismatch"), "unexpected error: {replay_err}");
  assert_eq!(pf.config().downcast::<ValidatedInput>().unwrap().port, 9090);

  let err = pf.update(RawConfig { port: 9091, fail_apply: true }).await.unwrap_err();
  match err {
    PluginError::Core(core_err) => {
      assert!(core_err.to_string().contains("restart apply failed on port 9091"), "unexpected error: {core_err}");
    }
    other => panic!("expected PluginError::Core, got {other:?}"),
  }
  assert_eq!(pf.state(), FiberState::Failed);
}

// ============================================================================
// Effect trees, abort signals, config updates, component replace, and serde
// ============================================================================

#[tokio::test]
async fn effect_trees_leak_and_reverse_disposal_order() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));
  let leaked_handle: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let (o1, o2, o3, lh) = (Arc::clone(&order), Arc::clone(&order), Arc::clone(&order), Arc::clone(&leaked_handle));

  let fiber = root
    .use_component(Component::new(move |ctx| {
      let push_effect = |o: Arc<Mutex<Vec<&'static str>>>, tag: &'static str, name: &'static str| {
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              o.lock().unwrap().push(tag);
              Ok(())
            }))
          },
          Some(name),
        )
      };
      let a = push_effect(Arc::clone(&o1), "a", "effect-a")?;
      let b = push_effect(Arc::clone(&o2), "b", "effect-b")?;
      let leaked = push_effect(Arc::clone(&o3), "leaked", "effect-leaked")?;
      ctx.fiber().leak(&leaked);
      *lh.lock().unwrap() = Some(leaked);
      Ok(EffectOutput::children(vec![a, b]))
    }))
    .unwrap();

  fiber.await_active().await.unwrap();
  fiber.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b", "a"]);

  let leaked = leaked_handle.lock().unwrap().take().unwrap();
  leaked.dispose().await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b", "a", "leaked"]);
}

#[tokio::test]
async fn fiber_tasks_and_abort_signal_semantics() {
  let root = Context::new();
  let gate = Arc::new(Notify::new());
  let timeline = Arc::new(Mutex::new(Vec::new()));
  let t_disp = Arc::clone(&timeline);

  let fiber = root
    .use_component(Component::new(move |ctx| {
      let td = Arc::clone(&t_disp);
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            td.lock().unwrap().push("disposed");
            Ok(())
          }))
        },
        Some("cleanup"),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();

  let signal = fiber.signal();
  assert!(!signal.is_aborted());
  let t_abort = Arc::clone(&timeline);
  let fiber_for_abort = fiber.clone();
  signal.on_abort(move || {
    t_abort.lock().unwrap().push("aborted");
    assert_eq!(fiber_for_abort.task(async {}).err().unwrap().code, FiberErrorCode::NotRunning);
  });

  let g_task = Arc::clone(&gate);
  let t_task = Arc::clone(&timeline);
  let task_fut = fiber
    .task(async move {
      g_task.notified().await;
      t_task.lock().unwrap().push("task-done");
      42
    })
    .unwrap();

  let dispose_fut = fiber.dispose();
  tokio::pin!(dispose_fut);
  tokio::pin!(task_fut);

  tokio::select! {
    _ = &mut dispose_fut => panic!("dispose should wait for active task"),
    _ = root.tick() => {}
  }
  assert!(signal.is_aborted());
  assert_eq!(*timeline.lock().unwrap(), vec!["aborted"]);

  gate.notify_one();
  let (task_val, dispose_res) = tokio::join!(task_fut, dispose_fut);
  assert_eq!(task_val, 42);
  dispose_res.unwrap();
  assert_eq!(*timeline.lock().unwrap(), vec!["aborted", "task-done", "disposed"]);
}

#[tokio::test]
async fn config_in_place_update_and_restart() {
  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let runs = Arc::new(AtomicUsize::new(0));

  let comp = Component::with_config::<i32, _>({
    let applied = Arc::clone(&applied);
    let runs = Arc::clone(&runs);
    move |ctx, cfg| {
      runs.fetch_add(1, Ordering::SeqCst);
      applied.lock().unwrap().push(*cfg);
      let applied_upd = Arc::clone(&applied);
      ctx.fiber().on_update(move |new_cfg, next| {
        let applied_upd = Arc::clone(&applied_upd);
        Box::pin(async move {
          let val = *new_cfg.downcast_ref::<i32>().unwrap();
          if val == 99 {
            return next().await;
          }
          applied_upd.lock().unwrap().push(val);
          Ok(())
        })
      })?;
      Ok(EffectOutput::None)
    }
  });

  let fiber = root.use_component_with(comp, Arc::new(1i32), FiberOptions::default()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(*applied.lock().unwrap(), vec![1]);
  assert_eq!(runs.load(Ordering::SeqCst), 1);

  fiber.update(Arc::new(20i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 1);
  assert_eq!(*applied.lock().unwrap(), vec![1, 20]);

  fiber.update(Arc::new(99i32)).await.unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(runs.load(Ordering::SeqCst), 2);
  assert_eq!(*applied.lock().unwrap(), vec![1, 20, 99]);
}

#[tokio::test]
async fn component_registry_replace_and_namespaces() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::new()));

  let log_old = Arc::clone(&log);
  let old = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_old.lock().unwrap().push(format!("old:{}", *cfg));
    let l = Arc::clone(&log_old);
    Ok(EffectOutput::sync(move || {
      l.lock().unwrap().push("old:dispose".to_owned());
      Ok(())
    }))
  });

  let log_new = Arc::clone(&log);
  let next = Component::with_config::<i32, _>(move |_ctx, cfg| {
    log_new.lock().unwrap().push(format!("new:{}", *cfg));
    Ok(EffectOutput::None)
  });

  let fiber = root.use_component_with(old.clone(), Arc::new(7i32), FiberOptions::default()).unwrap();
  let orig_id = fiber.id();
  fiber.await_active().await.unwrap();

  let replaced = root.components().replace(&old, next.clone());
  assert_eq!(replaced.len(), 1);
  assert_eq!(replaced[0].id(), orig_id);
  fiber.await_active().await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["old:7", "old:dispose", "new:7"]);

  let fiber2 = root.use_component_with(old, Arc::new(8i32), FiberOptions::default()).unwrap();
  fiber2.await_active().await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["old:7", "old:dispose", "new:7", "new:8"]);

  root
    .use_component(Component::new(|ctx| {
      ctx.provide_named("std:counter", Arc::new(42i32))?;
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
  assert_eq!(*root.service_named::<i32>("std:counter").unwrap().inner(), Arc::new(42i32));

  root
    .use_component(Component::new(|ctx| {
      assert_eq!(ctx.service_named::<i32>("std:counter").unwrap_err().kind, AccessErrorKind::NotInjected);
      Ok(EffectOutput::None)
    }))
    .unwrap()
    .await_active()
    .await
    .unwrap();
}

#[test]
fn postcard_binary_serde_round_trip_for_core_metadata_types() {
  postcard_roundtrip(&FiberSnapshot::Pending { missing: vec!["database".to_owned(), "logger".to_owned()] });
  postcard_roundtrip(&RealmId::new());
  postcard_roundtrip(&CoreError::aborted());
}

// ============================================================================
// Minimal std::task waker-driven native executor (NO Tokio runtime)
// ============================================================================

struct ThreadWaker {
  notified: Mutex<bool>,
  cvar: Condvar,
}

impl ThreadWaker {
  fn new() -> Arc<Self> {
    Arc::new(Self { notified: Mutex::new(false), cvar: Condvar::new() })
  }

  fn wait_timeout(&self, timeout: Duration) -> bool {
    let mut guard = self.notified.lock().unwrap();
    let deadline = Instant::now() + timeout;
    while !*guard {
      let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return false;
      };
      let (g, res) = self.cvar.wait_timeout(guard, rem).unwrap();
      guard = g;
      if res.timed_out() && !*guard {
        return false;
      }
    }
    *guard = false;
    true
  }
}

impl Wake for ThreadWaker {
  fn wake(self: Arc<Self>) {
    self.wake_by_ref();
  }
  fn wake_by_ref(self: &Arc<Self>) {
    *self.notified.lock().unwrap() = true;
    self.cvar.notify_one();
  }
}

fn block_on_non_tokio<F: Future>(fut: F, timeout: Duration) -> F::Output {
  assert!(tokio::runtime::Handle::try_current().is_err(), "must run outside any Tokio runtime");
  let waker_state = ThreadWaker::new();
  let waker = Waker::from(Arc::clone(&waker_state));
  let mut cx = TaskContext::from_waker(&waker);
  let mut fut = pin!(fut);
  let deadline = Instant::now() + timeout;
  loop {
    match fut.as_mut().poll(&mut cx) {
      Poll::Ready(out) => return out,
      Poll::Pending => {
        let rem = deadline.checked_duration_since(Instant::now()).expect("non-Tokio future hung past deadline");
        assert!(waker_state.wait_timeout(rem), "non-Tokio future received no wakeup before deadline");
      }
    }
  }
}

struct ExternalGate {
  ready: AtomicBool,
  waker: Mutex<Option<Waker>>,
  polled: Mutex<bool>,
  polled_cvar: Condvar,
}

impl ExternalGate {
  fn new() -> Arc<Self> {
    Arc::new(Self { ready: AtomicBool::new(false), waker: Mutex::new(None), polled: Mutex::new(false), polled_cvar: Condvar::new() })
  }

  fn wait_until_polled(&self) {
    let mut g = self.polled.lock().unwrap();
    while !*g {
      g = self.polled_cvar.wait(g).unwrap();
    }
  }

  fn trigger(&self) {
    self.ready.store(true, Ordering::Release);
    if let Some(w) = self.waker.lock().unwrap().take() {
      w.wake();
    }
  }

  async fn wait(&self) {
    futures_util::future::poll_fn(|cx| {
      if self.ready.load(Ordering::Acquire) {
        return Poll::Ready(());
      }
      *self.waker.lock().unwrap() = Some(cx.waker().clone());
      {
        let mut p = self.polled.lock().unwrap();
        if !*p {
          *p = true;
          self.polled_cvar.notify_all();
        }
      }
      if self.ready.load(Ordering::Acquire) { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
  }
}

#[test]
fn non_tokio_flush_completes_for_mounted_fibers_and_spawned_tasks() {
  let root = Context::new();
  let applied = Arc::new(AtomicUsize::new(0));
  let spawned_done = Arc::new(AtomicBool::new(false));
  let gate = ExternalGate::new();

  let applied_cb = Arc::clone(&applied);
  let gate_cb = Arc::clone(&gate);
  let comp = Component::with_config_async::<u32, _>(move |_ctx, cfg| {
    let (applied, gate) = (Arc::clone(&applied_cb), Arc::clone(&gate_cb));
    Box::pin(async move {
      gate.wait().await;
      applied.store(*cfg as usize, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
  })
  .with_name("non-tokio-comp");

  let fiber = root.use_component_with(comp, Arc::new(42u32), FiberOptions::default()).unwrap();

  let bg_gate = ExternalGate::new();
  let bg_gate_wait = Arc::clone(&bg_gate);
  let spawned_done_cb = Arc::clone(&spawned_done);
  root.spawn(Box::pin(async move {
    bg_gate_wait.wait().await;
    spawned_done_cb.store(true, Ordering::SeqCst);
  }));

  let (gate_t, bg_gate_t) = (Arc::clone(&gate), Arc::clone(&bg_gate));
  let handle = std::thread::spawn(move || {
    gate_t.wait_until_polled();
    gate_t.trigger();
    bg_gate_t.wait_until_polled();
    bg_gate_t.trigger();
  });

  block_on_non_tokio(root.flush(), Duration::from_secs(3));
  handle.join().unwrap();

  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(applied.load(Ordering::SeqCst), 42);
  assert!(spawned_done.load(Ordering::SeqCst));
}

#[test]
fn non_tokio_fiber_and_plugin_update_and_dispose_complete_promptly() {
  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let seen_cb = Arc::clone(&seen);
  let disposed = Arc::new(AtomicUsize::new(0));
  let disposed_cb = Arc::clone(&disposed);

  let comp = Component::with_config::<u32, _>(move |_ctx, cfg| {
    seen_cb.lock().unwrap().push(*cfg);
    let disposed = Arc::clone(&disposed_cb);
    Ok(EffectOutput::async_disposer(move || {
      let gate = ExternalGate::new();
      let gate_t = Arc::clone(&gate);
      std::thread::spawn(move || {
        gate_t.wait_until_polled();
        gate_t.trigger();
      });
      Box::pin(async move {
        gate.wait().await;
        disposed.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
    }))
  })
  .with_name("non-tokio-updatable");

  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  block_on_non_tokio(fiber.await_active(), Duration::from_secs(3)).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![1]);

  block_on_non_tokio(fiber.update(Arc::new(2u32)), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(disposed.load(Ordering::SeqCst), 1);

  block_on_non_tokio(fiber.dispose(), Duration::from_secs(3)).unwrap();
  assert_eq!(fiber.state(), FiberState::Disposed);
  assert_eq!(disposed.load(Ordering::SeqCst), 2);
}

#[test]
fn non_tokio_self_and_ancestor_disposal_during_apply_do_not_deadlock() {
  let root = Context::new();
  let errors = record_errors(&root);

  // Case 1: Self-disposal during async apply on a non-Tokio executor.
  let self_disposer_ran = Arc::new(AtomicUsize::new(0));
  let self_disposer_cb = Arc::clone(&self_disposer_ran);
  let self_gate = ExternalGate::new();
  let self_gate_bg = Arc::clone(&self_gate);
  let self_thread = std::thread::spawn(move || {
    self_gate_bg.wait_until_polled();
    self_gate_bg.trigger();
  });

  let self_comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let (disposer_ran, gate) = (Arc::clone(&self_disposer_cb), Arc::clone(&self_gate));
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            disposer_ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("non-tokio-self-dispose-effect"),
      )?;
      gate.wait().await;
      ctx.fiber().dispose().await?;
      Ok(EffectOutput::None)
    })
  })
  .with_name("NonTokioSelfDispose");

  let self_fiber = root.use_component_with(self_comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let snap = block_on_non_tokio(self_fiber.settle(), Duration::from_secs(3));
  self_thread.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(self_fiber.state(), FiberState::Disposed);
  assert_eq!(self_disposer_ran.load(Ordering::SeqCst), 1);

  // Case 2: Child disposes its ancestor during async apply on a non-Tokio executor.
  let parent_disposer_ran = Arc::new(AtomicUsize::new(0));
  let parent_disposer_cb = Arc::clone(&parent_disposer_ran);
  let child_gate = ExternalGate::new();
  let child_gate_bg = Arc::clone(&child_gate);
  let child_thread = std::thread::spawn(move || {
    child_gate_bg.wait_until_polled();
    child_gate_bg.trigger();
  });

  let parent_comp = Component::with_config_async::<(), _>(move |ctx, _| {
    let (disposer_ran, gate) = (Arc::clone(&parent_disposer_cb), Arc::clone(&child_gate));
    Box::pin(async move {
      ctx.effect(
        move || {
          Ok(EffectOutput::sync(move || {
            disposer_ran.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("non-tokio-parent-effect"),
      )?;
      let parent_fiber = ctx.fiber().clone();
      let child_comp = Component::with_config_async::<(), _>(move |_child_ctx, _| {
        let (parent_fiber, gate) = (parent_fiber.clone(), Arc::clone(&gate));
        Box::pin(async move {
          gate.wait().await;
          parent_fiber.dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("NonTokioChildDisposesParent");
      let child = ctx.use_component(child_comp)?;
      let _ = child.settle().await;
      Ok(EffectOutput::None)
    })
  })
  .with_name("NonTokioParentDisposedByChild");

  let parent_fiber = root.use_component_with(parent_comp, Arc::new(()), FiberOptions { apply_timeout: None, dispose_timeout: None }).unwrap();
  let parent_snap = block_on_non_tokio(parent_fiber.settle(), Duration::from_secs(3));
  child_thread.join().unwrap();
  assert_eq!(parent_snap.state(), FiberState::Disposed);
  assert_eq!(parent_fiber.state(), FiberState::Disposed);
  assert_eq!(parent_disposer_ran.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());
}

// ============================================================================
// Typed Plugin on_update hooks and runtime lifecycle observations
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct PortInput {
  port: u16,
  tag: String,
}

struct PortPlugin {
  applied: Arc<Mutex<Vec<PortInput>>>,
  config_seen_in_apply: Arc<Mutex<Vec<PortInput>>>,
}

impl Plugin for PortPlugin {
  type Config = u16;
  type Input = PortInput;
  type PrepareError = TestErr;
  type ApplyError = TestErr;

  fn name(&self) -> Cow<'_, str> {
    Cow::Borrowed("port-plugin")
  }
  fn prepare(&self, port: u16) -> Result<PortInput, TestErr> {
    if port == 0 {
      return Err(TestErr("port must be > 0".into()));
    }
    Ok(PortInput { port, tag: format!("raw-{port}") })
  }
  async fn apply(&self, ctx: Context, input: &PortInput) -> Result<EffectOutput, TestErr> {
    self.applied.lock().unwrap().push(input.clone());
    let from_ctx = ctx.config::<PortInput>().expect("ctx.config::<PortInput>() must return prepared input");
    self.config_seen_in_apply.lock().unwrap().push((*from_ctx).clone());
    Ok(EffectOutput::None)
  }
}

#[tokio::test]
async fn typed_plugin_input_and_async_on_update_transform_and_commit() {
  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let config_seen = Arc::new(Mutex::new(Vec::new()));

  let pf = root.use_plugin_default(PortPlugin { applied: Arc::clone(&applied), config_seen_in_apply: Arc::clone(&config_seen) }, 8000).unwrap();
  pf.await_active().await.unwrap();

  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 8000, tag: "raw-8000".into() }));
  assert_eq!(*config_seen.lock().unwrap(), vec![PortInput { port: 8000, tag: "raw-8000".into() }]);

  let _h1 = pf
    .on_update(|input, next| async move {
      if input.port == 9999 {
        return Err(CoreError::custom("port 9999 forbidden"));
      }
      if input.port < 5000 {
        next.commit(PortInput { port: input.port, tag: format!("in-place-{}", input.port) });
        return Ok(());
      }
      next.call(PortInput { port: input.port + 100, tag: format!("{}+h1", input.tag) }).await
    })
    .unwrap();

  let _h2 = pf.on_update(|input, next| async move { next.call(PortInput { port: input.port + 1, tag: format!("{}+h2", input.tag) }).await }).unwrap();

  let gen_before = pf.generation();
  pf.update(3000).await.unwrap();
  assert_eq!(pf.generation(), gen_before, "in-place hook must not restart fiber");
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 3000, tag: "in-place-3000".into() }));

  let err = pf.update(9999).await.unwrap_err();
  assert!(err.to_string().contains("port 9999 forbidden"));
  assert_eq!(pf.state(), FiberState::Active);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 3000, tag: "in-place-3000".into() }));

  pf.update(8000).await.unwrap();
  assert_eq!(pf.state(), FiberState::Active);
  assert!(pf.generation() > gen_before);
  let expected = PortInput { port: 8101, tag: "raw-8000+h1+h2".into() };
  assert_eq!(pf.input().as_deref(), Some(&expected));
  assert_eq!(applied.lock().unwrap().last(), Some(&expected));
  assert_eq!(config_seen.lock().unwrap().last(), Some(&expected));

  pf.dispose().await.unwrap();
  assert_eq!(pf.input(), None);
}

#[tokio::test]
async fn typed_sync_on_update_and_context_on_update_work_with_untyped_interop() {
  struct HookPlugin {
    applied: Arc<Mutex<Vec<PortInput>>>,
    untyped_seen: Arc<Mutex<Vec<u16>>>,
  }

  impl Plugin for HookPlugin {
    type Config = u16;
    type Input = PortInput;
    type PrepareError = TestErr;
    type ApplyError = TestErr;
    fn prepare(&self, port: u16) -> Result<PortInput, TestErr> {
      Ok(PortInput { port, tag: "init".into() })
    }
    async fn apply(&self, ctx: Context, input: &PortInput) -> Result<EffectOutput, TestErr> {
      self.applied.lock().unwrap().push(input.clone());
      ctx
        .on_update_sync::<PortInput, _>(|inp| {
          if inp.port == 100 {
            return Ok(None);
          }
          if inp.port == 200 {
            return Err(CoreError::custom("sync rejected 200"));
          }
          Ok(Some(PortInput { port: inp.port + 10, tag: "sync-xform".into() }))
        })
        .map_err(|e| TestErr(e.to_string()))?;

      let untyped_seen = Arc::clone(&self.untyped_seen);
      ctx
        .fiber()
        .on_update(move |cfg, next| {
          let untyped_seen = Arc::clone(&untyped_seen);
          Box::pin(async move {
            let p = cfg.downcast::<PortInput>().expect("untyped hook sees transformed PortInput");
            untyped_seen.lock().unwrap().push(p.port);
            next().await
          })
        })
        .map_err(|e| TestErr(e.to_string()))?;

      Ok(EffectOutput::None)
    }
  }

  let root = Context::new();
  let applied = Arc::new(Mutex::new(Vec::new()));
  let untyped_seen = Arc::new(Mutex::new(Vec::new()));
  let pf = root.use_plugin_default(HookPlugin { applied: Arc::clone(&applied), untyped_seen: Arc::clone(&untyped_seen) }, 50).unwrap();
  pf.await_active().await.unwrap();
  let gen1 = pf.generation();

  pf.update(100).await.unwrap();
  assert_eq!(pf.generation(), gen1);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 100, tag: "init".into() }));

  assert!(pf.update(200).await.is_err());
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 100, tag: "init".into() }));

  pf.update(300).await.unwrap();
  assert_eq!(*untyped_seen.lock().unwrap(), vec![310]);
  assert_eq!(pf.input().as_deref(), Some(&PortInput { port: 310, tag: "sync-xform".into() }));
  assert_eq!(applied.lock().unwrap().last(), Some(&PortInput { port: 310, tag: "sync-xform".into() }));
}

#[tokio::test]
async fn observe_runtime_delivers_admission_state_transitions_and_removal() {
  let root = Context::new();
  let events = Arc::new(Mutex::new(Vec::<RuntimeObservation>::new()));
  let events_cb = Arc::clone(&events);

  let sub = root
    .observe_runtime(move |obs| {
      events_cb.lock().unwrap().push(obs.clone());
    })
    .unwrap();

  let comp = Component::new(|ctx| {
    let _ = ctx.on_update::<u32, _, _>(|_inp, _next| async { Ok(()) })?;
    Ok(EffectOutput::None)
  })
  .with_name("observed-comp")
  .with_inject(Inject::empty().with_name("dep-a"));

  let fiber = root.use_component_with(comp, Arc::new(1u32), FiberOptions::default()).unwrap();
  let fid = fiber.id();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Pending);

  let _prov = root.provide_named("dep-a", Arc::new(1u8)).unwrap();
  fiber.await_active().await.unwrap();
  fiber.update(Arc::new(2u32)).await.unwrap();
  fiber.dispose().await.unwrap();

  assert_eq!(
    events.lock().unwrap().clone(),
    vec![
      RuntimeObservation::FiberAdmitted { fiber_id: fid, parent_id: 0, name: "observed-comp".into() },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Pending, current: FiberState::Loading },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Loading, current: FiberState::Active },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Active, current: FiberState::Updating },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Updating, current: FiberState::Active },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Active, current: FiberState::Unloading },
      RuntimeObservation::FiberStateChanged { fiber_id: fid, name: "observed-comp".into(), previous: FiberState::Unloading, current: FiberState::Disposed },
      RuntimeObservation::FiberRemoved { fiber_id: fid, name: "observed-comp".into() },
    ]
  );

  sub.dispose_sync().unwrap();
  events.lock().unwrap().clear();

  let f2 = root.use_component(noop_component("after-unsub")).unwrap();
  f2.await_active().await.unwrap();
  f2.dispose().await.unwrap();
  assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn observe_runtime_reentrant_callbacks_do_not_deadlock_and_panics_are_isolated() {
  let root = Context::new();
  let root_reentrant = root.clone();
  let spawned_child = Arc::new(AtomicBool::new(false));
  let spawned_child_cb = Arc::clone(&spawned_child);
  let after_panic_count = Arc::new(AtomicUsize::new(0));
  let after_panic_cb = Arc::clone(&after_panic_count);

  let child_active = Arc::new(AtomicBool::new(false));
  let child_active_cb = Arc::clone(&child_active);
  let _s1 = root
    .observe_runtime(move |obs| {
      let _ = root_reentrant.components().len();
      if matches!(obs, RuntimeObservation::FiberAdmitted { name, .. } if name == "trigger") && !spawned_child_cb.swap(true, Ordering::SeqCst) {
        let _ = root_reentrant.use_component(noop_component("reentrant-child"));
      }
      if matches!(obs, RuntimeObservation::FiberStateChanged { name, current: FiberState::Active, .. } if name == "reentrant-child") {
        child_active_cb.store(true, Ordering::SeqCst);
      }
    })
    .unwrap();

  let _s2 = root.observe_runtime(|_| panic!("observer boom")).unwrap();
  let _s3 = root
    .observe_runtime(move |_| {
      after_panic_cb.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

  let f = root.use_component(noop_component("trigger")).unwrap();
  f.await_active().await.unwrap();
  root.flush().await;

  assert!(spawned_child.load(Ordering::SeqCst));
  assert!(after_panic_count.load(Ordering::SeqCst) >= 6);
  assert!(child_active.load(Ordering::SeqCst));
}

#[tokio::test]
async fn root_dispose_from_descendant_apply_and_dispose_from_on_update_do_not_deadlock() {
  // (a) Descendant async apply disposing root fiber with timeouts disabled.
  let root = Context::new();
  let errors = record_errors(&root);
  let effect_disposed = Arc::new(AtomicUsize::new(0));
  let effect_disposed_cb = Arc::clone(&effect_disposed);
  let child = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let disposed = Arc::clone(&effect_disposed_cb);
        Box::pin(async move {
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                disposed.fetch_add(1, Ordering::SeqCst);
                Ok(())
              }))
            },
            Some("root-dispose-child-effect"),
          )?;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("ChildDisposesRoot"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  let snap = tokio::time::timeout(Duration::from_secs(3), child.settle()).await.expect("descendant disposing root must not deadlock");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(child.state(), FiberState::Disposed);
  assert_eq!(effect_disposed.load(Ordering::SeqCst), 1);
  assert!(errors.lock().unwrap().is_empty(), "unexpected errors: {:?}", errors.lock().unwrap());

  // (b) on_update hook calling self dispose().await.
  let root2 = Context::new();
  let self_fiber = root2
    .use_component_with(
      Component::with_config::<u32, _>(|ctx, _| {
        let f = ctx.fiber().clone();
        ctx.fiber().on_update(move |_cfg, _next| {
          let f = f.clone();
          Box::pin(async move { f.dispose().await })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("OnUpdateSelfDispose"),
      Arc::new(1u32),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  self_fiber.await_active().await.unwrap();
  let upd_res = tokio::time::timeout(Duration::from_secs(3), self_fiber.update(Arc::new(2u32))).await.expect("on_update self-dispose must not deadlock");
  let _ = upd_res;
  let snap = tokio::time::timeout(Duration::from_secs(3), self_fiber.settle()).await.expect("self_fiber must settle to Disposed");
  assert_eq!(snap.state(), FiberState::Disposed);
  assert_eq!(self_fiber.state(), FiberState::Disposed);

  // (c) Child on_update hook calling ancestor dispose().await.
  let root3 = Context::new();
  let child_slot: Arc<Mutex<Option<cordis_core::Fiber>>> = Arc::new(Mutex::new(None));
  let child_slot_cb = Arc::clone(&child_slot);
  let parent_fiber = root3
    .use_component_with(
      Component::new(move |ctx| {
        let parent = ctx.fiber().clone();
        let child = ctx.use_component_with(
          Component::with_config::<u32, _>(move |child_ctx, _| {
            let parent = parent.clone();
            child_ctx.fiber().on_update(move |_cfg, _next| {
              let parent = parent.clone();
              Box::pin(async move { parent.dispose().await })
            })?;
            Ok(EffectOutput::None)
          })
          .with_name("OnUpdateChildDisposesParent"),
          Arc::new(1u32),
          FiberOptions { apply_timeout: None, dispose_timeout: None },
        )?;
        *child_slot_cb.lock().unwrap() = Some(child);
        Ok(EffectOutput::None)
      })
      .with_name("OnUpdateParent"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  parent_fiber.await_active().await.unwrap();
  let child_fiber = child_slot.lock().unwrap().take().unwrap();
  child_fiber.await_active().await.unwrap();

  let upd_res = tokio::time::timeout(Duration::from_secs(3), child_fiber.update(Arc::new(2u32))).await.expect("on_update ancestor-dispose must not deadlock");
  let _ = upd_res;
  let parent_snap = tokio::time::timeout(Duration::from_secs(3), parent_fiber.settle()).await.expect("parent_fiber must settle to Disposed");
  assert_eq!(parent_snap.state(), FiberState::Disposed);
  assert_eq!(child_fiber.state(), FiberState::Disposed);
}

#[test]
fn non_tokio_root_dispose_during_apply_and_on_update_dispose_do_not_deadlock() {
  // Case 1: Descendant async apply disposes root on a non-Tokio executor.
  let root = Context::new();
  let gate = ExternalGate::new();
  let gate_bg = Arc::clone(&gate);
  let t1 = std::thread::spawn(move || {
    gate_bg.wait_until_polled();
    gate_bg.trigger();
  });
  let child = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |ctx, _| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
          gate.wait().await;
          ctx.root().fiber().dispose().await?;
          Ok(EffectOutput::None)
        })
      })
      .with_name("NonTokioChildDisposesRoot"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  let snap = block_on_non_tokio(child.settle(), Duration::from_secs(3));
  t1.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);

  // Case 2: on_update self-dispose on a non-Tokio executor.
  let root2 = Context::new();
  let upd_gate = ExternalGate::new();
  let upd_gate_bg = Arc::clone(&upd_gate);
  let t2 = std::thread::spawn(move || {
    upd_gate_bg.wait_until_polled();
    upd_gate_bg.trigger();
  });
  let f = root2
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _| {
        let (f, gate) = (ctx.fiber().clone(), Arc::clone(&upd_gate));
        ctx.fiber().on_update(move |_cfg, _next| {
          let (f, gate) = (f.clone(), Arc::clone(&gate));
          Box::pin(async move {
            gate.wait().await;
            f.dispose().await
          })
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("NonTokioOnUpdateSelfDispose"),
      Arc::new(1u32),
      FiberOptions { apply_timeout: None, dispose_timeout: None },
    )
    .unwrap();
  block_on_non_tokio(f.await_active(), Duration::from_secs(3)).unwrap();
  let _ = block_on_non_tokio(f.update(Arc::new(2u32)), Duration::from_secs(3));
  let snap = block_on_non_tokio(f.settle(), Duration::from_secs(3));
  t2.join().unwrap();
  assert_eq!(snap.state(), FiberState::Disposed);
}

#[test]
fn non_tokio_service_and_provider_disposal_poll_deferred_dependents() {
  // Case 1: Direct service disposal via provide_named Disposable with active async dependent.
  let root = Context::new();
  let svc_disp = root.provide_named("direct_deferred_svc", Arc::new(1u32)).unwrap();
  let dep1_teardown = Arc::new(AtomicUsize::new(0));
  let dep1_teardown_cb = Arc::clone(&dep1_teardown);
  let gate1 = ExternalGate::new();
  let gate1_cb = Arc::clone(&gate1);
  let dep1 = root
    .use_component(
      Component::new(move |_ctx| {
        let (teardown, gate) = (Arc::clone(&dep1_teardown_cb), Arc::clone(&gate1_cb));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            gate.wait().await;
            teardown.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      })
      .with_name("NonTokioDirectDependent")
      .with_inject(["direct_deferred_svc"]),
    )
    .unwrap();
  block_on_non_tokio(dep1.await_active(), Duration::from_secs(3)).unwrap();

  let gate1_bg = Arc::clone(&gate1);
  let t1 = std::thread::spawn(move || {
    gate1_bg.wait_until_polled();
    gate1_bg.trigger();
  });
  block_on_non_tokio(svc_disp.dispose(), Duration::from_secs(3)).unwrap();
  t1.join().unwrap();
  assert_eq!(dep1_teardown.load(Ordering::SeqCst), 1);
  assert_eq!(dep1.state(), FiberState::Pending);

  // Case 2: Provider fiber disposal via cleanup_effects_and_deps with active async dependent.
  let root2 = Context::new();
  let provider = root2
    .use_component(
      Component::new(|ctx| {
        ctx.provide_named("fiber_deferred_svc", Arc::new(2u32))?;
        Ok(EffectOutput::None)
      })
      .with_name("NonTokioDeferredProvider"),
    )
    .unwrap();
  block_on_non_tokio(provider.await_active(), Duration::from_secs(3)).unwrap();

  let dep2_teardown = Arc::new(AtomicUsize::new(0));
  let dep2_teardown_cb = Arc::clone(&dep2_teardown);
  let gate2 = ExternalGate::new();
  let gate2_cb = Arc::clone(&gate2);
  let dep2 = root2
    .use_component(
      Component::new(move |_ctx| {
        let (teardown, gate) = (Arc::clone(&dep2_teardown_cb), Arc::clone(&gate2_cb));
        Ok(EffectOutput::async_disposer(move || {
          Box::pin(async move {
            gate.wait().await;
            teardown.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
        }))
      })
      .with_name("NonTokioFiberDependent")
      .with_inject(["fiber_deferred_svc"]),
    )
    .unwrap();
  block_on_non_tokio(dep2.await_active(), Duration::from_secs(3)).unwrap();

  let gate2_bg = Arc::clone(&gate2);
  let t2 = std::thread::spawn(move || {
    gate2_bg.wait_until_polled();
    gate2_bg.trigger();
  });
  block_on_non_tokio(provider.dispose(), Duration::from_secs(3)).unwrap();
  t2.join().unwrap();
  assert_eq!(provider.state(), FiberState::Disposed);
  assert_eq!(dep2_teardown.load(Ordering::SeqCst), 1);
  assert_eq!(dep2.state(), FiberState::Pending);
}
