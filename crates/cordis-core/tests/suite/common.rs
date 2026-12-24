use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, Fiber, FiberOptions, Service};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt::Debug;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

#[macro_export]
macro_rules! define_event {
  ($vis:vis $name:ident, $event_name:literal, $mode:ty, $payload:ty, $output:ty) => {
    $vis struct $name;
    impl cordis_core::EventKey for $name {
      const NAME: &'static str = $event_name;
      type Mode = $mode;
      type Payload = $payload;
      type Output = $output;
    }
  };
  ($vis:vis $name:ident, $event_name:literal, $mode:ty, $payload:ty) => {
    $crate::define_event!($vis $name, $event_name, $mode, $payload, ());
  };
}

#[macro_export]
macro_rules! define_service {
  ($vis:vis $name:ident, $svc_name:literal) => {
    $vis struct $name;
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = ();
    }
  };
  ($vis:vis $name:ident, $svc_name:literal, Metadata = $meta:ty) => {
    $vis struct $name;
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = $meta;
    }
  };
  ($vis:vis $name:ident($inner:ty), $svc_name:literal) => {
    $vis struct $name(#[allow(dead_code)] $inner);
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = ();
    }
  };
  ($vis:vis $name:ident($inner:ty), $svc_name:literal, Metadata = $meta:ty) => {
    $vis struct $name(#[allow(dead_code)] $inner);
    impl cordis_core::Service for $name {
      const NAME: &'static str = $svc_name;
      type Metadata = $meta;
    }
  };
}

#[derive(Clone, Default)]
pub(crate) struct Counter(Arc<AtomicUsize>);

impl Counter {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn inc(&self) -> usize {
    self.0.fetch_add(1, Ordering::SeqCst) + 1
  }

  pub(crate) fn fetch_inc(&self) -> usize {
    self.0.fetch_add(1, Ordering::SeqCst)
  }

  pub(crate) fn add(&self, n: usize) -> usize {
    self.0.fetch_add(n, Ordering::SeqCst) + n
  }

  pub(crate) fn dec(&self) -> usize {
    self.0.fetch_sub(1, Ordering::SeqCst) - 1
  }

  pub(crate) fn get(&self) -> usize {
    self.0.load(Ordering::SeqCst)
  }

  pub(crate) fn set(&self, value: usize) {
    self.0.store(value, Ordering::SeqCst);
  }

  pub(crate) fn max(&self, value: usize) {
    self.0.fetch_max(value, Ordering::SeqCst);
  }
}

#[derive(Clone, Default)]
pub(crate) struct Flag(Arc<AtomicBool>);

impl Flag {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn with(value: bool) -> Self {
    Self(Arc::new(AtomicBool::new(value)))
  }

  pub(crate) fn set(&self) {
    self.0.store(true, Ordering::SeqCst);
  }

  pub(crate) fn clear(&self) {
    self.0.store(false, Ordering::SeqCst);
  }

  pub(crate) fn get(&self) -> bool {
    self.0.load(Ordering::SeqCst)
  }

  pub(crate) fn swap(&self, value: bool) -> bool {
    self.0.swap(value, Ordering::SeqCst)
  }
}

pub(crate) struct EventLog<T = String>(Arc<Mutex<Vec<T>>>);

impl<T> Clone for EventLog<T> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}

impl<T> Default for EventLog<T> {
  fn default() -> Self {
    Self(Arc::new(Mutex::new(Vec::new())))
  }
}

impl<T> EventLog<T> {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn push(&self, item: T) {
    self.0.lock().unwrap().push(item);
  }

  pub(crate) fn take(&self) -> Vec<T> {
    std::mem::take(&mut *self.0.lock().unwrap())
  }

  pub(crate) fn is_empty(&self) -> bool {
    self.0.lock().unwrap().is_empty()
  }

  pub(crate) fn len(&self) -> usize {
    self.0.lock().unwrap().len()
  }
}

impl<T: Clone> EventLog<T> {
  pub(crate) fn snapshot(&self) -> Vec<T> {
    self.0.lock().unwrap().clone()
  }
}

pub(crate) struct Slot<T>(Arc<Mutex<Option<T>>>);

impl<T> Clone for Slot<T> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}

impl<T> Default for Slot<T> {
  fn default() -> Self {
    Self(Arc::new(Mutex::new(None)))
  }
}

impl<T> Slot<T> {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn set(&self, value: T) {
    *self.0.lock().unwrap() = Some(value);
  }

  pub(crate) fn take(&self) -> Option<T> {
    self.0.lock().unwrap().take()
  }
}

impl<T: Clone> Slot<T> {
  pub(crate) fn get(&self) -> Option<T> {
    self.0.lock().unwrap().clone()
  }
}

#[derive(Clone, Default)]
pub(crate) struct Gate {
  entered: Arc<Notify>,
  release: Arc<Notify>,
  released_all: Arc<AtomicBool>,
}

impl Gate {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn notify_entered(&self) {
    self.entered.notify_one();
  }

  pub(crate) async fn wait_entered(&self) {
    self.entered.notified().await;
  }

  pub(crate) fn release_one(&self) {
    self.release.notify_one();
  }

  pub(crate) fn release_all(&self) {
    self.released_all.store(true, Ordering::Release);
    self.release.notify_waiters();
  }

  pub(crate) async fn wait_release(&self) {
    let notified = self.release.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if self.released_all.load(Ordering::Acquire) {
      return;
    }
    notified.await;
  }
}

pub(crate) fn noop_component(name: &str) -> Component {
  Component::new(|_ctx| Ok(EffectOutput::None)).with_name(name)
}

pub(crate) fn sync_component(name: &str, f: impl Fn(Context) -> Result<(), CoreError> + Send + Sync + 'static) -> Component {
  Component::new(move |ctx| {
    f(ctx)?;
    Ok(EffectOutput::None)
  })
  .with_name(name)
}

pub(crate) fn provide_named_component<T: Clone + Send + Sync + 'static>(name: &str, svc: &'static str, val: T) -> Component {
  sync_component(name, move |ctx| ctx.provide_named(svc, Arc::new(val.clone())).map(|_| ()))
}

pub(crate) fn provide_typed_component<S: Service + Clone + 'static>(name: &str, val: S) -> Component {
  sync_component(name, move |ctx| ctx.provide(Arc::new(val.clone())).map(|_| ()))
}

pub(crate) fn failing_component(name: &str, msg: &'static str) -> Component {
  Component::new(move |_ctx| Err(CoreError::custom(msg))).with_name(name)
}

pub(crate) fn async_disposer<F, Fut>(f: F) -> EffectOutput
where
  F: FnOnce() -> Fut + Send + 'static,
  Fut: Future<Output = Result<(), CoreError>> + Send + 'static,
{
  EffectOutput::async_disposer(move || Box::pin(f()))
}

pub(crate) fn gated_dependent(svc: &'static str, gate: &Gate) -> Component {
  let gate = gate.clone();
  Component::new(move |_ctx| {
    let gate = gate.clone();
    Ok(async_disposer(move || async move {
      gate.notify_entered();
      gate.wait_release().await;
      Ok(())
    }))
  })
  .with_name("SlowDependent")
  .with_inject([svc])
}

pub(crate) async fn mount(ctx: &Context, comp: Component) -> Fiber {
  let fiber = ctx.use_component(comp).unwrap();
  fiber.await_active().await.unwrap();
  fiber
}

pub(crate) async fn mount_with<C: Send + Sync + 'static>(ctx: &Context, comp: Component, cfg: C, opts: FiberOptions) -> Fiber {
  let fiber = ctx.use_component_with(comp, Arc::new(cfg), opts).unwrap();
  fiber.await_active().await.unwrap();
  fiber
}

pub(crate) fn apply_timeout_opts(ms: u64) -> FiberOptions {
  FiberOptions { apply_timeout: Some(Duration::from_millis(ms)), dispose_timeout: None }
}

pub(crate) fn dispose_timeout_opts(ms: u64) -> FiberOptions {
  FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(ms)) }
}

pub(crate) fn no_timeouts() -> FiberOptions {
  FiberOptions { apply_timeout: None, dispose_timeout: None }
}

pub(crate) fn silence_errors(root: &Context) -> Disposable {
  root.on_error(|_| Ok(())).unwrap()
}

pub(crate) fn record_errors(root: &Context) -> EventLog<String> {
  let errors = EventLog::new();
  let log = errors.clone();
  root
    .on_error(move |report| {
      log.push(report.error.to_string());
      Ok(())
    })
    .unwrap();
  errors
}

pub(crate) fn push_sync_effect<T: Send + Sync + Clone + 'static>(root: &Context, log: &EventLog<T>, value: T, name: &str) -> Disposable {
  let log = log.clone();
  root
    .fiber()
    .effect(
      move || {
        let log = log.clone();
        let value = value.clone();
        Ok(EffectOutput::sync(move || {
          log.push(value);
          Ok(())
        }))
      },
      Some(name),
    )
    .unwrap()
}

pub(crate) fn assert_cycle_err(err: CoreError, expected: &[&str]) {
  assert!(matches!(err, CoreError::CircularDependency { ref cycle, .. } if *cycle == strings(expected)), "expected cycle {expected:?}, got: {err:?}");
}

pub(crate) fn postcard_roundtrip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: &T) -> T {
  let bytes = cordis_integrity::codec::encode_postcard(value).expect("serialize with postcard");
  let decoded: T = cordis_integrity::codec::decode_postcard(&bytes).expect("deserialize with postcard");
  assert_eq!(&decoded, value);
  decoded
}

pub(crate) fn strings(items: &[&str]) -> Vec<String> {
  items.iter().map(|s| (*s).to_owned()).collect()
}
