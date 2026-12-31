use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::prelude::*;
use tokio::sync::oneshot;

struct GreetingService {
  prefix: String,
}
impl_service!(GreetingService => "dx:greeting");
#[derive(Clone, Default, Debug, PartialEq, Eq)]
struct TagMeta(&'static str);
struct TaggedService;
impl_service!(TaggedService => "dx:tagged", TagMeta);
event_key!(PingEvent => "dx:ping");
event_key!(MessageEvent => "dx:message", String);

#[derive(Clone, Debug, PartialEq, Eq)]
struct GreeterConfig {
  prefix: String,
}
impl Default for GreeterConfig {
  fn default() -> Self {
    Self { prefix: "hello".to_owned() }
  }
}

struct GreeterPlugin {
  disposed: Arc<AtomicUsize>,
  updates: Arc<Mutex<Vec<String>>>,
}
impl Plugin for GreeterPlugin {
  const NAME: &'static str = "dx-greeter";
  type Config = GreeterConfig;
  fn provide(&self) -> Vec<String> {
    vec![GreetingService::NAME.to_owned()]
  }
  fn apply(&self, ctx: Context, config: Arc<Self::Config>) -> Result<EffectOutput, CoreError> {
    ctx.provide(Arc::new(GreetingService { prefix: config.prefix.clone() }))?;
    let (updates, disposed) = (Arc::clone(&self.updates), Arc::clone(&self.disposed));
    let _u = ctx.fiber().on_update(move |next_cfg, _| {
      let updates = Arc::clone(&updates);
      Box::pin(async move {
        let next_cfg = next_cfg.downcast::<GreeterConfig>().map_err(|_| CoreError::custom("config type mismatch"))?;
        updates.lock().unwrap().push(next_cfg.prefix.clone());
        Ok(())
      })
    })?;
    let _d = ctx.on_dispose(move || {
      disposed.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })?;
    Ok(EffectOutput::None)
  }
}

struct AsyncConsumerPlugin {
  seen: Arc<Mutex<Vec<String>>>,
  async_disposed: Arc<AtomicUsize>,
}
impl Plugin for AsyncConsumerPlugin {
  const NAME: &'static str = "dx-consumer";
  const IS_ASYNC: bool = true;
  type Config = String;
  fn inject(&self) -> Inject {
    Inject::of::<GreetingService>()
  }
  fn apply_async(&self, ctx: Context, target: Arc<Self::Config>) -> BoxFuture<'static, Result<EffectOutput, CoreError>> {
    let (seen, async_disposed) = (Arc::clone(&self.seen), Arc::clone(&self.async_disposed));
    Box::pin(async move {
      let svc = ctx.service::<GreetingService>()?;
      seen.lock().unwrap().push(format!("{}, {}!", svc.prefix, target.as_str()));
      let _d = ctx.effect(
        move || {
          Ok(EffectOutput::async_fn(move || async move {
            async_disposed.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }))
        },
        Some("dispose"),
      )?;
      Ok(EffectOutput::None)
    })
  }
}

#[tokio::test]
async fn plugin_trait_default_and_explicit_config_with_hot_update_and_disposal() {
  let root = Context::new();
  let (disposed, updates, seen, async_disposed) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())), Arc::new(AtomicUsize::new(0)));

  let opts = FiberOptions { apply_timeout: Some(Duration::from_secs(5)), dispose_timeout: Some(Duration::from_secs(5)) };
  let consumer = root.plugin_with_options(AsyncConsumerPlugin { seen: Arc::clone(&seen), async_disposed: Arc::clone(&async_disposed) }, "world".to_owned(), opts).unwrap();
  assert!(matches!(consumer.settle().await, FiberSnapshot::Pending { missing, contended } if missing == vec!["dx:greeting"] && contended.is_empty()));

  let greeter = root.plugin(GreeterPlugin { disposed: Arc::clone(&disposed), updates: Arc::clone(&updates) }).unwrap();
  greeter.await_active().await.unwrap();
  consumer.await_active().await.unwrap();
  assert_eq!((greeter.name().as_str(), consumer.name().as_str()), ("dx-greeter", "dx-consumer"));
  assert_eq!(*seen.lock().unwrap(), vec!["hello, world!"]);

  let gen_before = greeter.generation();
  greeter.update(Arc::new(GreeterConfig { prefix: "hi".to_owned() })).await.unwrap();
  assert_eq!(greeter.generation(), gen_before);
  assert_eq!(*updates.lock().unwrap(), vec!["hi"]);

  let err = greeter.update(Arc::new(123_u32)).await.unwrap_err();
  assert!(err.to_string().contains("config type mismatch"), "unexpected error: {err}");

  greeter.dispose().await.unwrap();
  assert_eq!((disposed.load(Ordering::SeqCst), async_disposed.load(Ordering::SeqCst)), (1, 1));
  consumer.dispose().await.unwrap();
  root.flush().await;
}

#[tokio::test]
async fn component_config_and_direct_dependency_builders() {
  let root = Context::new();
  root.provide(Arc::new(TaggedService)).unwrap();
  let (seen_cfg, seen_meta) = (Arc::new(Mutex::new(Vec::<String>::new())), Arc::new(Mutex::new(Vec::<&'static str>::new())));
  let (sc, sm) = (Arc::clone(&seen_cfg), Arc::clone(&seen_meta));
  let comp = Component::with_config::<GreeterConfig, _>(move |ctx, cfg| {
    sc.lock().unwrap().push(cfg.prefix.clone());
    sm.lock().unwrap().push(ctx.service::<TaggedService>()?.resolve_intercept().0);
    Ok(EffectOutput::None)
  })
  .with_name("cfg-comp")
  .require_meta::<TaggedService>(TagMeta("from-inject"))
  .optional::<GreetingService>();

  let f_default = root.use_component_with(comp.clone(), Arc::new(GreeterConfig::default()), FiberOptions::default()).unwrap();
  f_default.await_active().await.unwrap();
  assert_eq!(*seen_cfg.lock().unwrap(), vec!["hello"]);
  assert_eq!(*seen_meta.lock().unwrap(), vec!["from-inject"]);

  let f_custom = root.use_component_with(comp.clone(), Arc::new(GreeterConfig { prefix: "salut".to_owned() }), FiberOptions::default()).unwrap();
  f_custom.await_active().await.unwrap();
  assert_eq!(*seen_cfg.lock().unwrap(), vec!["hello", "salut"]);

  let f_bad = root.use_component_with(comp, Arc::new(42_u64), FiberOptions::default()).unwrap();
  let err = f_bad.await_active().await.unwrap_err();
  assert!(err.to_string().contains("config type mismatch"), "unexpected error: {err}");

  let async_seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let as_c = Arc::clone(&async_seen);
  let async_comp = Component::with_config_async::<GreeterConfig, _>(move |_, cfg| {
    let as_c = Arc::clone(&as_c);
    Box::pin(async move {
      as_c.lock().unwrap().push(cfg.prefix.clone());
      Ok(EffectOutput::None)
    })
  })
  .with_name("async-cfg");
  let fa = root.use_component_with(async_comp, Arc::new(GreeterConfig::default()), FiberOptions::default()).unwrap();
  fa.await_active().await.unwrap();
  assert_eq!(*async_seen.lock().unwrap(), vec!["hello"]);

  for f in [f_default, f_custom, f_bad, fa] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}

#[tokio::test]
async fn inject_single_name_event_shorthand_options_and_spawn_task() {
  let root = Context::new();
  root.provide(Arc::new(GreetingService { prefix: "yo".to_owned() })).unwrap();

  let ran = Arc::new(AtomicUsize::new(0));
  let r = Arc::clone(&ran);
  let f = root
    .inject("dx:greeting", move |ctx| {
      assert_eq!(ctx.service::<GreetingService>()?.prefix, "yo");
      r.fetch_add(1, Ordering::SeqCst);
      Ok(EffectOutput::None)
    })
    .unwrap();
  f.await_active().await.unwrap();
  assert_eq!(ran.load(Ordering::SeqCst), 1);
  f.dispose().await.unwrap();

  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let child = root.with_child_scope();
  let (o1, o2) = (Arc::clone(&order), Arc::clone(&order));
  let _d1 = root
    .on_default::<PingEvent, _>(move |()| {
      o1.lock().unwrap().push("root");
      Ok(())
    })
    .unwrap();
  let _d2 = root
    .on::<PingEvent, _>(
      move |()| {
        o2.lock().unwrap().push("global-prepend");
        Ok(())
      },
      EventOptions::default().with_global(true).with_prepend(true),
    )
    .unwrap();
  assert!(
    matches!(child.on::<PingEvent, _>(|()| Ok(()), EventOptions::global()), Err(CoreError::Custom(msg)) if msg.contains("root context")),
    "child global event listener must fail with root context error"
  );
  root.emit::<PingEvent>(&()).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["global-prepend", "root"]);

  let (tx, rx) = oneshot::channel::<String>();
  let tx = Arc::new(Mutex::new(Some(tx)));
  let _dm = root
    .on_default::<MessageEvent, _>(move |msg| {
      if let Some(tx) = tx.lock().unwrap().take() {
        let _ = tx.send(msg.clone());
      }
      Ok(())
    })
    .unwrap();
  let emit_ctx = root.clone();
  root.spawn(Box::pin(async move {
    let _ = emit_ctx.emit::<MessageEvent>(&"spawned-ok".to_owned());
  }));
  assert_eq!(rx.await.unwrap(), "spawned-ok");
  root.flush().await;
}
