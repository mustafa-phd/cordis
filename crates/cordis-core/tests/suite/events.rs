use crate::common::{
  Counter, EventLog, Flag, Gate, Slot, async_disposer, dispose_timeout_opts, mount, mount_with, noop_component, postcard_roundtrip, provide_typed_component, strings, sync_component,
};
use crate::define_event;
use cordis_core::{
  AbortController, AggregateError, AsyncCascadeMode, AsyncMode, Component, Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, FiberOptions, FiberState, Inject, Service, SyncMode,
};
use std::sync::{Arc, Barrier as StdBarrier, Mutex};
use std::thread;

// ---------------------------------------------------------------------------
// Core dispatch, modes, and errors
// ---------------------------------------------------------------------------

define_event!(NumEvent, "test/num", SyncMode, i32);

#[tokio::test]
async fn on_prepend_once_and_bucket_cleanup() {
  let root = Context::new();
  let order = EventLog::new();

  let listen = |name: &'static str, prepend: bool| {
    let o = order.clone();
    root
      .on::<NumEvent, _>(
        move |_| {
          o.push(name);
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let (d_a, d_b, d_c, d_d) = (listen("a", false), listen("b", true), listen("c", false), listen("d", true));

  root.emit::<NumEvent>(&0).unwrap();
  assert_eq!(order.take(), vec!["d", "b", "a", "c"]);

  d_b.dispose_sync().unwrap();
  root.emit::<NumEvent>(&0).unwrap();
  assert_eq!(order.take(), vec!["d", "a", "c"]);

  d_a.dispose_sync().unwrap();
  d_c.dispose_sync().unwrap();
  assert!(root.has_hooks(NumEvent::NAME));
  d_d.dispose_sync().unwrap();
  assert!(!root.has_hooks(NumEvent::NAME));
}

#[tokio::test]
async fn once_runs_once_under_recursion_and_concurrent_bail_async() {
  let root = Context::new();
  let nested = Flag::new();
  let root_clone = root.clone();
  root
    .on::<NumEvent, _>(
      move |v| {
        if !nested.swap(true) {
          root_clone.emit::<NumEvent>(v).unwrap();
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let count = Counter::new();
  let c = count.clone();
  root
    .once::<NumEvent, _>(
      move |_| {
        c.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  root.emit::<NumEvent>(&1).unwrap();
  assert_eq!(count.get(), 1);
}

#[tokio::test]
async fn emit_collects_aggregate_error_and_skips_removed_listeners() {
  let root = Context::new();
  let calls = Counter::new();
  let disp_holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

  let dh = Arc::clone(&disp_holder);
  root
    .on::<NumEvent, _>(
      move |_| {
        if let Some(d) = dh.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Err(CoreError::custom("first failed"))
      },
      EventOptions::default(),
    )
    .unwrap();

  let removed_called = Flag::new();
  let rc = removed_called.clone();
  let d_removed = root
    .on::<NumEvent, _>(
      move |_| {
        rc.set();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *disp_holder.lock().unwrap() = Some(d_removed);

  let c = calls.clone();
  root
    .on::<NumEvent, _>(
      move |_| {
        c.inc();
        Err(CoreError::custom("third failed"))
      },
      EventOptions::default(),
    )
    .unwrap();

  let agg = root.emit::<NumEvent>(&0).unwrap_err();
  assert!(!removed_called.get());
  assert_eq!(calls.get(), 1);
  assert_eq!(agg.errors, vec!["first failed", "third failed"]);
}

#[tokio::test]
async fn fiber_event_auto_cleanup() {
  let root = Context::new();
  let hits = Counter::new();
  let h = hits.clone();
  let child = mount(
    &root,
    sync_component("auto-cleanup", move |ctx| {
      let h = h.clone();
      ctx.on::<NumEvent, _>(
        move |_| {
          h.inc();
          Ok(())
        },
        EventOptions::default(),
      )?;
      Ok(())
    }),
  )
  .await;

  root.emit::<NumEvent>(&1).unwrap();
  assert_eq!(hits.get(), 1);

  child.dispose().await.unwrap();
  root.emit::<NumEvent>(&2).unwrap();
  assert_eq!(hits.get(), 1);
}

#[tokio::test]
async fn name_collision_with_incompatible_modes_returns_error() {
  define_event!(SyncShared, "collision/shared", SyncMode, ());
  define_event!(AsyncCascadeShared, "collision/shared", AsyncCascadeMode, ());

  let ctx = Context::new();
  ctx.on::<SyncShared, _>(|_| Ok(()), EventOptions::default()).unwrap();
  let err = ctx.cascade_async::<AsyncCascadeShared, _>(Arc::new(()), || Box::pin(async { Ok(()) })).await.unwrap_err();
  assert!(err.to_string().contains("incompatible"));
}

#[tokio::test]
async fn aggregate_error_display_lists_all_listener_causes_and_preserves_serde() {
  let agg = AggregateError::new("demo", vec!["a failed".into(), "b failed".into()]);
  assert_eq!(agg.to_string(), "one or more listeners of event \"demo\" failed:\n  - a failed\n  - b failed");
  assert_eq!(CoreError::from(agg.clone()).to_string(), agg.to_string());
  assert_eq!(AggregateError::new("demo", vec![]).to_string(), "one or more listeners of event \"demo\" failed");

  postcard_roundtrip(&agg);
  postcard_roundtrip(&CoreError::from(agg));

  let ctx = Context::new();
  ctx.on::<NumEvent, _>(|_| Err(CoreError::custom("sync cause 1")), EventOptions::default()).unwrap();
  ctx.on::<NumEvent, _>(|_| Err(CoreError::custom("sync cause 2")), EventOptions::default()).unwrap();
  let sync_msg = ctx.emit::<NumEvent>(&1).unwrap_err().to_string();
  for expected in [NumEvent::NAME, "sync cause 1", "sync cause 2"] {
    assert!(sync_msg.contains(expected), "got: {sync_msg}");
  }
}

#[tokio::test]
async fn event_downcast_failures_include_event_name_role_and_expected_type() {
  define_event!(SyncIntPayload, "mismatch/sync-payload", SyncMode, i32);
  define_event!(SyncStrPayload, "mismatch/sync-payload", SyncMode, String);
  define_event!(SyncBailIntOut, "mismatch/bail-sync", SyncMode, (), Option<i32>);
  define_event!(SyncBailStrOut, "mismatch/bail-sync", SyncMode, (), Option<String>);
  define_event!(AsyncCascadeIntPayload, "mismatch/cascade-async-payload", AsyncCascadeMode, i32);
  define_event!(AsyncCascadeStrPayload, "mismatch/cascade-async-payload", AsyncCascadeMode, String);
  define_event!(AsyncCascadeIntOut, "mismatch/cascade-async-output", AsyncCascadeMode, (), i32);
  define_event!(AsyncCascadeStrOut, "mismatch/cascade-async-output", AsyncCascadeMode, (), String);

  let assert_diag = |msg: &str, name: &str, role: &str, expected_type: &str| {
    assert!(msg.contains(name), "missing event name {name:?} in: {msg}");
    assert!(msg.contains(role), "missing role {role:?} in: {msg}");
    assert!(msg.contains(expected_type), "missing type {expected_type:?} in: {msg}");
  };

  let ctx = Context::new();
  ctx.on::<SyncIntPayload, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_diag(&ctx.emit::<SyncStrPayload>(&"bad".into()).unwrap_err().to_string(), SyncIntPayload::NAME, "payload", std::any::type_name::<i32>());

  let ctx = Context::new();
  ctx.on_cascade_async::<AsyncCascadeIntPayload, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.cascade_async::<AsyncCascadeStrPayload, _>(Arc::new("bad".into()), || Box::pin(async { Ok(()) })).await.unwrap_err().to_string(),
    AsyncCascadeIntPayload::NAME,
    "payload",
    std::any::type_name::<i32>(),
  );

  let ctx = Context::new();
  ctx.on_cascade_async::<AsyncCascadeIntOut, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || Box::pin(async { Ok("wrong".into()) })).await.unwrap_err().to_string(),
    AsyncCascadeIntOut::NAME,
    "cascade output",
    std::any::type_name::<i32>(),
  );

  let ctx = Context::new();
  ctx.on::<SyncBailIntOut, _>(|_| Ok(Some(7)), EventOptions::default()).unwrap();
  assert_diag(&ctx.bail::<SyncBailStrOut, String>(&()).unwrap_err().to_string(), SyncBailStrOut::NAME, "bail output", std::any::type_name::<Option<String>>());

  let ctx = Context::new();
  ctx.on_cascade_async::<AsyncCascadeIntOut, _>(|_, _next| Box::pin(async { Ok(42) }), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || Box::pin(async { Ok("unused".into()) })).await.unwrap_err().to_string(),
    AsyncCascadeStrOut::NAME,
    "cascade output",
    std::any::type_name::<String>(),
  );
}

// ---------------------------------------------------------------------------
// TypeId fast path
// ---------------------------------------------------------------------------

define_event!(FastEmitEvent, "fast-path/emit", SyncMode, u64);
define_event!(FastBailEvent, "fast-path/bail", SyncMode, u32, Option<String>);
define_event!(FastAsyncCascadeEvent, "fast-path/cascade-async", AsyncCascadeMode, i32, Vec<String>);

#[test]
fn typed_emit_prepend_once_disposal_and_panic_capture() {
  let ctx = Context::new();
  let emitter = ctx.clone();

  emitter.emit::<FastEmitEvent>(&0).unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let log = EventLog::new();
  let reg = |prefix: &'static str, opts: EventOptions, once: bool| {
    let l = log.clone();
    let cb = move |v: &u64| {
      l.push(format!("{prefix}:{v}"));
      Ok(())
    };
    if once { emitter.once::<FastEmitEvent, _>(cb, opts).unwrap() } else { emitter.on::<FastEmitEvent, _>(cb, opts).unwrap() }
  };

  let d_append = reg("append", EventOptions::default(), false);
  let d_prepend = reg("prepend", EventOptions::prepend(), false);
  let _d_once = reg("once", EventOptions::default(), true);
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 3);

  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(log.take(), vec!["prepend:1", "append:1", "once:1"]);
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 2);

  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(log.take(), vec!["prepend:2", "append:2"]);

  let d_panic = emitter.on::<FastEmitEvent, _>(|_| panic!("boom-typed"), EventOptions::default()).unwrap();
  let agg = emitter.emit::<FastEmitEvent>(&3).unwrap_err();
  assert_eq!(log.take(), vec!["prepend:3", "append:3"]);
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("boom-typed"), "got: {}", agg.errors[0]);

  for d in [d_panic, d_prepend, d_append] {
    d.dispose_sync().unwrap();
  }
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let d_fresh = reg("fresh", EventOptions::default(), false);
  emitter.emit::<FastEmitEvent>(&4).unwrap();
  assert_eq!(log.take(), vec!["fresh:4"]);
  d_fresh.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
}

#[test]
fn typed_bail_and_non_void_emit_fast_path_with_prepend_and_once() {
  let ctx = Context::new();
  let emitter = ctx.clone();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&1).unwrap(), None);

  let calls = EventLog::new();
  let reg = |tag: &'static str, trigger: u32, ret: &'static str, opts: EventOptions, once: bool| {
    let c = calls.clone();
    let cb = move |v: &u32| {
      c.push(tag);
      Ok((*v == trigger).then(|| ret.to_owned()))
    };
    if once { emitter.once::<FastBailEvent, _>(cb, opts).unwrap() } else { emitter.on::<FastBailEvent, _>(cb, opts).unwrap() }
  };

  let d1 = reg("append", 10, "from-append", EventOptions::default(), false);
  let d2 = reg("prepend", 20, "from-prepend", EventOptions::prepend(), false);
  let _d3 = reg("once", 30, "from-once", EventOptions::default(), true);

  assert_eq!(emitter.bail::<FastBailEvent, _>(&20).unwrap().as_deref(), Some("from-prepend"));
  assert_eq!(calls.take(), vec!["prepend"]);

  assert_eq!(emitter.bail::<FastBailEvent, _>(&10).unwrap().as_deref(), Some("from-append"));
  assert_eq!(calls.take(), vec!["prepend", "append"]);

  assert_eq!(emitter.bail::<FastBailEvent, _>(&30).unwrap().as_deref(), Some("from-once"));
  assert_eq!(calls.take(), vec!["prepend", "append", "once"]);

  emitter.emit::<FastBailEvent>(&99).unwrap();
  assert_eq!(calls.take(), vec!["prepend", "append"]);

  let d_err = emitter.on::<FastBailEvent, _>(|_| Err(CoreError::custom("bail-fail")), EventOptions::prepend()).unwrap();
  assert!(emitter.bail::<FastBailEvent, _>(&20).unwrap_err().to_string().contains("bail-fail"));

  for d in [d_err, d1, d2] {
    d.dispose_sync().unwrap();
  }
  assert!(!emitter.has_hooks(FastBailEvent::NAME));
}

#[tokio::test]
async fn typed_cascade_async_waterfall_prepend_disposal_and_errors() {
  let ctx = Context::new();
  let emitter = ctx.clone();

  assert_eq!(emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(1), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["inner"]);

  let make_layer = |name: &'static str, opts: EventOptions| {
    emitter
      .on_cascade_async::<FastAsyncCascadeEvent, _>(
        move |v, next| {
          Box::pin(async move {
            let mut out = vec![format!("{name}-in:{v}")];
            out.extend(next().await?);
            out.push(format!("{name}-out"));
            Ok(out)
          })
        },
        opts,
      )
      .unwrap()
  };

  let d_async_a = make_layer("async-a", EventOptions::default());
  let d_async_p = make_layer("async-p", EventOptions::prepend());

  assert_eq!(
    emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(5), || Box::pin(async { Ok(vec!["core".into()]) })).await.unwrap(),
    vec!["async-p-in:5", "async-a-in:5", "core", "async-a-out", "async-p-out"]
  );

  d_async_a.dispose().await.unwrap();
  d_async_p.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastAsyncCascadeEvent::NAME));

  let d_bad = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |_, next| {
        Box::pin(async move {
          let _ = next().await?;
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let err = emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(1), || Box::pin(async { Ok(vec![]) })).await.unwrap_err();
  assert!(err.to_string().contains("next() called multiple times"), "got: {err}");
  d_bad.dispose().await.unwrap();

  let hits = Counter::new();
  let h = hits.clone();
  let fiber = mount(
    &ctx,
    sync_component("fast-emit-owner", move |c| {
      let h = h.clone();
      c.on::<FastEmitEvent, _>(
        move |_| {
          h.inc();
          Ok(())
        },
        EventOptions::default(),
      )?;
      Ok(())
    }),
  )
  .await;
  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(hits.get(), 1);
  fiber.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(hits.get(), 1);
}

// ---------------------------------------------------------------------------
// O(1) arenas, TypeId/name parity & shift-free intercept
// ---------------------------------------------------------------------------

define_event!(OrderEvent, "o1/order", SyncMode, u32);
define_event!(SharedNamePrimary, "o1/shared-topic", SyncMode, String);
define_event!(SharedNameAlias, "o1/shared-topic", SyncMode, String);
define_event!(TypedCascadeAsyncEvent, "o1/cascade-async", AsyncCascadeMode, (), Vec<&'static str>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TraceMeta {
  layers: Vec<String>,
}

#[derive(Clone)]
struct TraceService;
impl Service for TraceService {
  const NAME: &'static str = "o1-trace-service";
  type Metadata = TraceMeta;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    TraceMeta { layers: values.iter().flat_map(|v| v.layers.iter().cloned()).collect() }
  }
}

#[tokio::test]
async fn hook_bucket_prepend_append_remove_order_and_aba_safe_disposal() {
  let root = Context::new();
  let emitter = root.clone();
  let log = EventLog::new();

  let reg = |tag: &'static str, prepend: bool| {
    let log = log.clone();
    emitter
      .on::<OrderEvent, _>(
        move |_| {
          log.push(tag);
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let (d_a1, d_a2, d_p1, d_a3, d_p2) = (reg("a1", false), reg("a2", false), reg("p1", true), reg("a3", false), reg("p2", true));

  assert!(emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 5);

  emitter.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(log.take(), vec!["p2", "p1", "a1", "a2", "a3"]);

  for d in [&d_p2, &d_a1, &d_a3] {
    d.dispose().await.unwrap();
  }
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 2);

  let (d_p3, d_a4) = (reg("p3", true), reg("a4", false));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

  for d in [d_p2, d_a1, d_a3] {
    d.dispose().await.unwrap();
  }
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

  emitter.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(log.take(), vec!["p3", "p1", "a2", "a4"]);

  for d in [&d_p3, &d_p1, &d_a2, &d_a4] {
    d.dispose().await.unwrap();
  }
  assert!(!emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);

  let d_fresh = reg("fresh", false);
  d_p3.dispose().await.unwrap();
  d_a4.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 1);

  emitter.emit::<OrderEvent>(&3).unwrap();
  assert_eq!(log.take(), vec!["fresh"]);

  d_fresh.dispose().await.unwrap();
  assert!(!emitter.has_hooks(OrderEvent::NAME));
}

#[tokio::test]
async fn type_id_and_name_bucket_parity_with_shared_event_names() {
  let root = Context::new();
  let emitter = root.clone();
  let seen = EventLog::new();

  let s1 = seen.clone();
  let d1 = emitter
    .on::<SharedNamePrimary, _>(
      move |msg| {
        s1.push(format!("primary:{msg}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  emitter.emit::<SharedNameAlias>(&"hello".to_owned()).unwrap();
  assert_eq!(seen.take(), vec!["primary:hello"]);

  let s2 = seen.clone();
  let d2 = emitter
    .on::<SharedNameAlias, _>(
      move |msg| {
        s2.push(format!("alias:{msg}"));
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert!(emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 2);

  emitter.emit::<SharedNamePrimary>(&"both".to_owned()).unwrap();
  assert_eq!(seen.take(), vec!["alias:both", "primary:both"]);

  d1.dispose().await.unwrap();
  assert!(emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 1);

  emitter.emit::<SharedNamePrimary>(&"after-d1".to_owned()).unwrap();
  assert_eq!(seen.take(), vec!["alias:after-d1"]);

  d2.dispose().await.unwrap();
  assert!(!emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 0);

  emitter.emit::<SharedNamePrimary>(&"none".to_owned()).unwrap();
  emitter.emit::<SharedNameAlias>(&"none".to_owned()).unwrap();
  assert!(seen.is_empty());
}

#[tokio::test]
async fn type_id_routing_covers_cascade_async_mode() {
  let root = Context::new();
  let emitter = root.clone();

  let d_ca1 = emitter
    .on_cascade_async::<TypedCascadeAsyncEvent, _>(
      |_, next| {
        Box::pin(async move {
          let mut v = vec!["async-before"];
          v.extend(next().await?);
          v.push("async-after");
          Ok(v)
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(emitter.cascade_async::<TypedCascadeAsyncEvent, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner"]) })).await.unwrap(), vec!["async-before", "inner", "async-after"]);
  d_ca1.dispose().await.unwrap();
  assert!(!emitter.has_hooks(TypedCascadeAsyncEvent::NAME));
}

#[test]
fn concurrent_event_register_dispose_and_emit_keeps_buckets_consistent() {
  let root = Context::new();
  let emitter = root.clone();
  let hits = Counter::new();

  let handles: Vec<_> = (0..8usize)
    .map(|worker| {
      let (emitter, hits) = (emitter.clone(), hits.clone());
      thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        for iter in 0..60u32 {
          let h = hits.clone();
          let d = emitter
            .on::<OrderEvent, _>(
              move |_| {
                h.inc();
                Ok(())
              },
              EventOptions { prepend: (worker + iter as usize).is_multiple_of(2), global: false },
            )
            .unwrap();
          emitter.emit::<OrderEvent>(&iter).unwrap();
          rt.block_on(d.dispose()).unwrap();
        }
      })
    })
    .collect();

  for handle in handles {
    handle.join().unwrap();
  }

  assert!(hits.get() >= 8 * 60);
  assert!(!emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);
}

#[tokio::test]
async fn intercept_merge_preserves_declaring_fiber_and_nested_layer_precedence() {
  let root = Context::new();
  let _prov = mount(&root, provide_typed_component("TraceProvider", TraceService)).await;

  let consumer_fiber = mount(&root, noop_component("TraceConsumer").with_inject(Inject::empty().with::<TraceService>(TraceMeta { layers: strings(&["inject-meta"]) }))).await;
  let consumer_ctx = consumer_fiber.ctx();

  let svc = consumer_ctx.service::<TraceService>().unwrap();
  assert_eq!(svc.resolve_intercept(), TraceMeta { layers: strings(&["inject-meta"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &consumer_ctx), TraceMeta { layers: strings(&["inject-meta"]) });

  let layered = consumer_ctx
    .intercept::<TraceService>(TraceMeta { layers: strings(&["outer"]) })
    .intercept::<TraceService>(TraceMeta { layers: strings(&["mid"]) })
    .intercept::<TraceService>(TraceMeta { layers: strings(&["inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &layered), TraceMeta { layers: strings(&["inject-meta", "outer", "mid", "inner"]) });

  let use_site_only = root.intercept::<TraceService>(TraceMeta { layers: strings(&["site-outer"]) }).intercept::<TraceService>(TraceMeta { layers: strings(&["site-inner"]) });
  assert_eq!(svc.resolve_intercept_with_caller(&use_site_only, Some(&consumer_ctx)), TraceMeta { layers: strings(&["inject-meta", "site-outer", "site-inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &use_site_only), TraceMeta { layers: strings(&["site-outer", "site-inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &root), TraceMeta::default());
}

define_event!(WaitSyncEvent, "test/wait-sync", SyncMode, String);

#[tokio::test]
async fn wait_for_resolves_on_emitter_and_context() {
  let root = Context::new();

  let sync_fut = root.wait_for::<WaitSyncEvent>(EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);
  root.emit::<WaitSyncEvent>(&"hello-ctx".to_owned()).unwrap();
  assert_eq!(sync_fut.await.unwrap(), "hello-ctx");
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);

  let emitter = root.clone();
  let emitter_sync_fut = emitter.wait_for::<WaitSyncEvent>(EventOptions::default(), None);
  assert_eq!(emitter.listener_count_of::<WaitSyncEvent>(), 1);
  emitter.emit::<WaitSyncEvent>(&"hello-emitter".to_owned()).unwrap();
  assert_eq!(emitter_sync_fut.await.unwrap(), "hello-emitter");
  assert_eq!(emitter.listener_count_of::<WaitSyncEvent>(), 0);

  let (scope_a, scope_b) = (root.with_child_scope(), root.with_child_scope());
  let scoped_fut = scope_a.wait_for::<WaitSyncEvent>(EventOptions::default(), None);
  let global_fut = scope_a.wait_for::<WaitSyncEvent>(EventOptions::global(), None);
  scope_b.emit::<WaitSyncEvent>(&"from-b".to_owned()).unwrap();
  assert_eq!(global_fut.await.unwrap(), "from-b");
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);
  scope_a.emit::<WaitSyncEvent>(&"from-a".to_owned()).unwrap();
  assert_eq!(scoped_fut.await.unwrap(), "from-a");
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);
}

#[tokio::test]
async fn wait_for_abort_signal_pre_aborted_and_mid_wait() {
  let root = Context::new();

  let pre_ctrl = AbortController::new();
  pre_ctrl.abort();
  assert_eq!(root.wait_for::<WaitSyncEvent>(EventOptions::default(), Some(pre_ctrl.signal())).await.unwrap_err(), CoreError::Aborted);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);

  let mid_ctrl = AbortController::new();
  let mid_sig = mid_ctrl.signal();
  let handle = tokio::spawn(root.wait_for::<WaitSyncEvent>(EventOptions::default(), Some(mid_sig.clone())));
  tokio::task::yield_now().await;
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);
  mid_ctrl.abort();
  assert_eq!(handle.await.unwrap().unwrap_err(), CoreError::Aborted);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);
  assert_eq!(mid_sig.waker_count(), 0);
}

#[tokio::test]
async fn wait_for_early_drop_and_fiber_disposal_cleanup() {
  let root = Context::new();

  let sync_fut = root.wait_for::<WaitSyncEvent>(EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);
  drop(sync_fut);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);

  let ctrl = AbortController::new();
  let sig = ctrl.signal();
  {
    let mut fut = root.wait_for::<WaitSyncEvent>(EventOptions::default(), Some(sig.clone()));
    let waker = futures_util::task::noop_waker();
    let mut cx = std::task::Context::from_waker(&waker);
    assert!(std::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
    assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);
    assert_eq!(sig.waker_count(), 1);
  }
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);
  assert_eq!(sig.waker_count(), 0);

  let fiber = mount(&root, noop_component("wait-for-owner")).await;
  let sync_wait = tokio::spawn(fiber.ctx().wait_for::<WaitSyncEvent>(EventOptions::default(), None));
  tokio::task::yield_now().await;
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 1);

  fiber.dispose().await.unwrap();
  let sync_err = tokio::time::timeout(std::time::Duration::from_secs(2), sync_wait).await.expect("wait_for should resolve on disposal").unwrap().unwrap_err();
  assert_eq!(sync_err, CoreError::Disposed);
  assert_eq!(root.listener_count_of::<WaitSyncEvent>(), 0);
}

// ---------------------------------------------------------------------------
// Scoped & async event dispatch
// ---------------------------------------------------------------------------

define_event!(SyncPing, "scoped/sync-ping", SyncMode, String);
define_event!(SyncBail, "scoped/sync-bail", SyncMode, i32, Option<String>);
define_event!(AsyncCascade, "scoped/async-cascade", AsyncCascadeMode, (), Vec<String>);

#[test]
fn scope_hears_hierarchy_and_context_propagation() {
  let ctx_root = Context::new();
  let (ctx_a, ctx_b) = (ctx_root.with_child_scope(), ctx_root.with_child_scope());
  let (ctx_a1, ctx_b1) = (ctx_a.with_child_scope(), ctx_b.with_child_scope());
  let ctx_a1_deep = ctx_a1.with_child_scope();
  let ctx_root_ext = ctx_root.extend();
  let ctx_a1_ext = ctx_a1.extend();

  let log = EventLog::new();
  let listen = |label: &'static str, ctx: &Context| {
    let log = log.clone();
    ctx
      .on::<SyncPing, _>(
        move |msg| {
          log.push(format!("{label}:{msg}"));
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap()
  };

  let _d = [
    listen("root", &ctx_root),
    listen("root_ext", &ctx_root_ext),
    listen("a", &ctx_a),
    listen("a1", &ctx_a1),
    listen("a1_ext", &ctx_a1_ext),
    listen("a1_deep", &ctx_a1_deep),
    listen("b", &ctx_b),
    listen("b1", &ctx_b1),
  ];

  // Root emit is heard only by root (and its extend()), not by child scopes.
  ctx_root.emit::<SyncPing>(&"from-root".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-root", "root_ext:from-root"]);

  // Deep child a1_deep emit is heard by root, a, a1 (and extend()), and a1_deep, never by b or b1.
  ctx_a1_deep.emit::<SyncPing>(&"from-a1-deep".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-a1-deep", "root_ext:from-a1-deep", "a:from-a1-deep", "a1:from-a1-deep", "a1_ext:from-a1-deep", "a1_deep:from-a1-deep"]);

  // Mid-level a emit is heard by root and a, not by deeper a1/a1_deep or sibling b/b1.
  ctx_a.emit::<SyncPing>(&"from-a".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-a", "root_ext:from-a", "a:from-a"]);

  // Sibling b1 emit is heard by root, b, and b1, never by a/a1/a1_deep.
  ctx_b1.emit::<SyncPing>(&"from-b1".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-b1", "root_ext:from-b1", "b:from-b1", "b1:from-b1"]);
}

#[test]
fn scoped_sync_emit_global_override_and_once_non_consumption() {
  let root = Context::new();
  let tenant_a = root.with_child_scope();
  let tenant_a_sub = tenant_a.with_child_scope();
  let tenant_b = root.with_child_scope();

  let log = EventLog::new();
  let rec = |label: &'static str, ctx: &Context, opts: EventOptions| {
    let log = log.clone();
    ctx
      .on::<SyncPing, _>(
        move |msg| {
          log.push(format!("{label}:{msg}"));
          Ok(())
        },
        opts,
      )
      .unwrap()
  };

  let _d_root = rec("root", &root, EventOptions::default());
  let _d_a = rec("a", &tenant_a, EventOptions::default());
  let _d_a_sub = rec("a_sub", &tenant_a_sub, EventOptions::default());
  let _d_b = rec("b", &tenant_b, EventOptions::default());
  let _d_b_global = rec("b_global", &tenant_b, EventOptions::global());

  let once_hits = Counter::new();
  let oh = once_hits.clone();
  let _d_a_once = tenant_a
    .once::<SyncPing, _>(
      move |_| {
        oh.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  tenant_b.emit::<SyncPing>(&"from-b".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-b", "b:from-b", "b_global:from-b"]);
  assert_eq!((once_hits.get(), root.listener_count_of::<SyncPing>()), (0, 6));

  root.emit::<SyncPing>(&"from-root".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-root", "b_global:from-root"]);
  assert_eq!((once_hits.get(), root.listener_count_of::<SyncPing>()), (0, 6));

  tenant_a_sub.emit::<SyncPing>(&"from-a-sub".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-a-sub", "a:from-a-sub", "a_sub:from-a-sub", "b_global:from-a-sub"]);
  assert_eq!((once_hits.get(), root.listener_count_of::<SyncPing>()), (1, 5));

  tenant_a.emit::<SyncPing>(&"from-a".into()).unwrap();
  assert_eq!(log.take(), vec!["root:from-a", "a:from-a", "b_global:from-a"]);
  assert_eq!(once_hits.get(), 1);
}

#[test]
fn emit_with_routes_using_source_scope_and_rejects_foreign_root() {
  let root = Context::new();
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());

  let seen = EventLog::new();
  let reg = |ctx: &Context, tag: &'static str, opts: EventOptions| {
    let s = seen.clone();
    ctx
      .on::<SyncPing, _>(
        move |_| {
          s.push(tag);
          Ok(())
        },
        opts,
      )
      .unwrap()
  };
  let _da = reg(&child_a, "a", EventOptions::default());
  let _db = reg(&child_b, "b", EventOptions::default());
  let _dg = reg(&child_b, "b-global", EventOptions::global());

  root.emit_with::<SyncPing>(&child_a, &"via-ctx".into()).unwrap();
  assert_eq!(seen.take(), vec!["a", "b-global"]);

  child_b.emit_with::<SyncPing>(&child_a, &"via-emitter".into()).unwrap();
  assert_eq!(seen.take(), vec!["a", "b-global"]);

  let foreign = Context::new();
  assert!(root.emit_with::<SyncPing>(&foreign, &"bad".into()).unwrap_err().to_string().contains("different root"));
  assert!(child_a.emit_with::<SyncPing>(&foreign.with_child_scope(), &"bad".into()).unwrap_err().to_string().contains("different root"));
  assert!(seen.is_empty());
}

#[tokio::test]
async fn scoped_bail_and_cascade_sync_and_async() {
  let root = Context::new();
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());

  let _b_a = child_a.once::<SyncBail, _>(|_| Ok(Some("a".into())), EventOptions::default()).unwrap();
  let _b_b = child_b.on::<SyncBail, _>(|_| Ok(Some("b".into())), EventOptions::default()).unwrap();

  assert_eq!(child_b.bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("b"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 2);
  assert_eq!(child_a.bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("a"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 1);

  let add_layer = |tag: &'static str, opts: EventOptions| {
    child_a
      .on_cascade_async::<AsyncCascade, _>(
        move |_, next| {
          Box::pin(async move {
            let mut v = vec![tag.into()];
            v.extend(next().await?);
            Ok(v)
          })
        },
        opts,
      )
      .unwrap()
  };
  let _ca_a = add_layer("async-a", EventOptions::default());
  let _ca_g = add_layer("async-global", EventOptions::global());

  assert_eq!(child_b.cascade_async::<AsyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["async-global", "inner"]);
  assert_eq!(child_a.cascade_async::<AsyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["async-a", "async-global", "inner"]);
}

// ---------------------------------------------------------------------------
// EventBus multithreaded concurrency under disposable churn
// ---------------------------------------------------------------------------

define_event!(ConcurrentSyncEvent, "concurrency/sync", SyncMode, u64);
define_event!(ConcurrentBailEvent, "concurrency/bail", SyncMode, u64, Option<u64>);

#[test]
fn multithreaded_emit_bail_once_and_listener_count_under_disposable_churn() {
  let root = Context::new();
  let (sync_hits, once_hits, once_registered) = (Counter::new(), Counter::new(), Counter::new());

  let sh = sync_hits.clone();
  let _base_sync = root
    .on::<ConcurrentSyncEvent, _>(
      move |_| {
        sh.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _base_bail = root.on::<ConcurrentBailEvent, _>(|v| Ok(Some(*v + 1)), EventOptions::default()).unwrap();

  let stop = Flag::new();
  let barrier = Arc::new(StdBarrier::new(6));
  let mut handles = Vec::with_capacity(5);

  for tid in 0..3usize {
    let (ctx, stop_c, bar) = (root.clone(), stop.clone(), Arc::clone(&barrier));
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut iters = 0u64;
      loop {
        ctx.emit::<ConcurrentSyncEvent>(&iters).unwrap();
        assert!(ctx.bail::<ConcurrentBailEvent, _>(&iters).unwrap().is_some(), "baseline bail listener must always respond");
        assert!(ctx.listener_count_of::<ConcurrentSyncEvent>() >= 1);
        assert!(ctx.listener_count(ConcurrentSyncEvent::NAME) >= 1);
        if tid == 0 {
          assert!(ctx.has_hooks_of::<ConcurrentBailEvent>());
        }
        iters += 1;
        if stop_c.get() {
          break;
        }
      }
      assert!(iters > 0);
    }));
  }

  for tid in 0..2usize {
    let (ctx, stop_c, bar, once_hits_c, once_reg_c) = (root.clone(), stop.clone(), Arc::clone(&barrier), once_hits.clone(), once_registered.clone());
    handles.push(thread::spawn(move || {
      bar.wait();
      for i in 0..250usize {
        if stop_c.get() {
          break;
        }
        let opts = if (i + tid) % 2 == 0 { EventOptions::prepend() } else { EventOptions::default() };
        let d_sync = ctx.on::<ConcurrentSyncEvent, _>(|_| Ok(()), opts).unwrap();
        let d_bail = ctx.on::<ConcurrentBailEvent, _>(|_| Ok(None), opts).unwrap();

        let fired = Counter::new();
        let (fired_cb, oh) = (fired.clone(), once_hits_c.clone());
        let d_once = ctx
          .once::<ConcurrentSyncEvent, _>(
            move |_| {
              assert_eq!(fired_cb.fetch_inc(), 0, "once listener fired more than once under concurrent emit");
              oh.inc();
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        once_reg_c.inc();

        ctx.emit::<ConcurrentSyncEvent>(&(i as u64)).unwrap();

        d_sync.dispose_sync().unwrap();
        d_bail.dispose_sync().unwrap();
        let _ = d_once.dispose_sync();
      }
    }));
  }

  barrier.wait();
  let (writer2, writer1) = (handles.pop().unwrap(), handles.pop().unwrap());
  writer1.join().unwrap();
  writer2.join().unwrap();
  stop.set();
  for reader in handles {
    reader.join().unwrap();
  }

  assert!(sync_hits.get() > 0);
  assert!(once_hits.get() <= once_registered.get());
  assert_eq!((root.listener_count_of::<ConcurrentSyncEvent>(), root.listener_count_of::<ConcurrentBailEvent>()), (1, 1));
}

// ---------------------------------------------------------------------------
// Lazy event snapshots & lazy fiber state
// ---------------------------------------------------------------------------

define_event!(BatchSyncEvent, "perf/batch-sync", SyncMode, u64);

#[test]
fn lazy_event_snapshots_1000_listeners_counts_prepend_and_once() {
  let root = Context::new();
  let fired = Counter::new();
  let mut disposables = Vec::with_capacity(1_000);

  for i in 0..1_000usize {
    let f = fired.clone();
    disposables.push(
      root
        .on::<BatchSyncEvent, _>(
          move |_| {
            f.inc();
            Ok(())
          },
          EventOptions::default(),
        )
        .unwrap(),
    );
    if i == 0 || i == 499 || i == 999 {
      assert_eq!(root.listener_count_of::<BatchSyncEvent>(), i + 1);
      assert_eq!(root.listener_count(BatchSyncEvent::NAME), i + 1);
      assert!(root.has_hooks_of::<BatchSyncEvent>());
      assert!(root.has_hooks(BatchSyncEvent::NAME));
    }
  }

  root.emit::<BatchSyncEvent>(&1).unwrap();
  assert_eq!(fired.get(), 1_000);

  root.emit::<BatchSyncEvent>(&2).unwrap();
  assert_eq!(fired.get(), 2_000);

  for d in disposables.drain(..500) {
    d.dispose_sync().unwrap();
  }
  assert_eq!((root.listener_count_of::<BatchSyncEvent>(), root.listener_count(BatchSyncEvent::NAME)), (500, 500));

  root.emit::<BatchSyncEvent>(&3).unwrap();
  assert_eq!(fired.get(), 2_500);

  for d in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!((root.listener_count_of::<BatchSyncEvent>(), root.listener_count(BatchSyncEvent::NAME)), (0, 0));
  assert!(!root.has_hooks_of::<BatchSyncEvent>() && !root.has_hooks(BatchSyncEvent::NAME));

  let order = EventLog::new();
  let reg = |tag: &'static str, opts: EventOptions, once: bool| {
    let o = order.clone();
    let cb = move |_: &u64| {
      o.push(tag);
      Ok(())
    };
    if once { root.once::<BatchSyncEvent, _>(cb, opts).unwrap() } else { root.on::<BatchSyncEvent, _>(cb, opts).unwrap() }
  };

  let d1 = reg("append-1", EventOptions::default(), false);
  let _d_once = reg("once-prepend", EventOptions::prepend(), true);
  let d3 = reg("prepend-2", EventOptions::prepend(), false);

  assert_eq!((root.listener_count_of::<BatchSyncEvent>(), root.listener_count(BatchSyncEvent::NAME)), (3, 3));

  root.emit::<BatchSyncEvent>(&10).unwrap();
  assert_eq!(order.take(), vec!["prepend-2", "once-prepend", "append-1"]);
  assert_eq!((root.listener_count_of::<BatchSyncEvent>(), root.listener_count(BatchSyncEvent::NAME)), (2, 2));

  root.emit::<BatchSyncEvent>(&11).unwrap();
  assert_eq!(order.take(), vec!["prepend-2", "append-1"]);

  d1.dispose_sync().unwrap();
  d3.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 0);
}

#[tokio::test]
async fn lazy_fiber_events_and_abort_signal_behave_correctly_on_demand() {
  let root = Context::new();

  let apply_runs = Counter::new();
  let ar = apply_runs.clone();
  let light = mount_with(
    &root,
    Component::with_config::<u32, _>(move |_ctx, cfg| {
      ar.add(*cfg as usize);
      Ok(EffectOutput::None)
    }),
    1u32,
    FiberOptions::default(),
  )
  .await;
  assert_eq!(apply_runs.get(), 1);

  light.update(Arc::new(5u32)).await.unwrap();
  assert_eq!(apply_runs.get(), 6);
  light.dispose().await.unwrap();
  assert_eq!(light.state(), FiberState::Disposed);
  assert!(light.signal().is_aborted(), "signal() after disposal must be already aborted");

  let (aborted_count, hook_seen) = (Counter::new(), Counter::new());
  let (ac, hs) = (aborted_count.clone(), hook_seen.clone());
  let hook_disp_slot = Arc::new(Mutex::new(None));
  let hds = Arc::clone(&hook_disp_slot);

  let rich = mount_with(
    &root,
    Component::with_config::<u32, _>(move |ctx, _cfg| {
      let sig = ctx.fiber().signal();
      assert!(!sig.is_aborted(), "signal() during apply must not be aborted");
      let ac = ac.clone();
      sig.on_abort(move || {
        ac.inc();
      });
      let hs = hs.clone();
      let d = ctx.fiber().on_update(move |cfg, _next| {
        let hs = hs.clone();
        Box::pin(async move {
          hs.add(*cfg.downcast_ref::<u32>().unwrap() as usize);
          Ok(())
        })
      })?;
      *hds.lock().unwrap() = Some(d);
      Ok(EffectOutput::None)
    })
    .with_name("RichLazyFiber"),
    10u32,
    FiberOptions::default(),
  )
  .await;

  let active_sig = rich.signal();
  assert!(!active_sig.is_aborted());

  rich.update(Arc::new(20u32)).await.unwrap();
  assert_eq!(hook_seen.get(), 20);
  assert!(!active_sig.is_aborted());
  assert_eq!(aborted_count.get(), 0);

  hook_disp_slot.lock().unwrap().take().unwrap().dispose_sync().unwrap();
  rich.update(Arc::new(30u32)).await.unwrap();
  assert!(active_sig.is_aborted(), "previous generation signal must abort on restart");
  assert_eq!(aborted_count.get(), 1);

  let next_sig = rich.signal();
  assert!(!next_sig.is_aborted());
  rich.dispose().await.unwrap();
  assert!(next_sig.is_aborted(), "active signal must abort on dispose");
  assert_eq!(aborted_count.get(), 2);
}

#[tokio::test(start_paused = true)]
async fn sync_disposers_bypass_timeout_while_async_disposers_and_tasks_enforce_it() {
  let root = Context::new();
  let reported = EventLog::<CoreError>::new();
  let rep_cb = reported.clone();
  let _err_sub = root
    .on_error(move |report| {
      rep_cb.push(report.error.clone());
      Ok(())
    })
    .unwrap();

  let sync_order = EventLog::new();
  let so = sync_order.clone();
  let sync_fiber = mount_with(
    &root,
    sync_component("SyncOnlyFiber", move |ctx| {
      for i in 1..=3usize {
        let so = so.clone();
        ctx.effect(
          move || {
            Ok(EffectOutput::sync(move || {
              so.push(i);
              if i == 2 {
                return Err(CoreError::custom("sync-disposer-err"));
              }
              Ok(())
            }))
          },
          Some("sync-step"),
        )?;
      }
      Ok(())
    }),
    (),
    dispose_timeout_opts(10),
  )
  .await;
  sync_fiber.dispose().await.unwrap();
  assert_eq!(sync_order.take(), vec![3, 2, 1]);
  let errs = reported.take();
  assert!(errs.iter().any(|e| e.to_string().contains("sync-disposer-err")));
  assert!(!errs.iter().any(|e| matches!(e, CoreError::Timeout { .. })), "sync-only disposal must not emit timeout errors");

  let async_fiber = mount_with(
    &root,
    Component::new(|_| {
      Ok(async_disposer(|| async {
        std::future::pending::<()>().await;
        Ok(())
      }))
    })
    .with_name("HungAsyncDisposer"),
    (),
    dispose_timeout_opts(25),
  )
  .await;
  async_fiber.dispose().await.unwrap();
  assert_eq!(async_fiber.state(), FiberState::Disposed);
  assert!(reported.take().iter().any(|e| matches!(e, CoreError::Timeout { .. })), "hung async disposer must enforce dispose_timeout");

  let task_fiber = mount_with(
    &root,
    sync_component("HungTaskFiber", |ctx| {
      tokio::spawn(ctx.fiber().task(std::future::pending::<()>())?);
      Ok(())
    }),
    (),
    dispose_timeout_opts(25),
  )
  .await;
  task_fiber.dispose().await.unwrap();
  assert_eq!(task_fiber.state(), FiberState::Disposed);
  assert!(reported.take().iter().any(|e| matches!(e, CoreError::Timeout { .. })), "active Fiber::task must enforce dispose_timeout");

  let gate = Gate::new();
  let detached_ran = Flag::new();
  let (g, dr) = (gate.clone(), detached_ran.clone());
  let detached_fiber = root
    .use_component_with(
      Component::new_async(move |_ctx| {
        let (g, dr) = (g.clone(), dr.clone());
        async move {
          g.notify_entered();
          g.wait_release().await;
          Ok(EffectOutput::sync(move || {
            dr.set();
            Ok(())
          }))
        }
      })
      .with_name("DetachedSyncDisposer"),
      Arc::new(()),
      dispose_timeout_opts(25),
    )
    .unwrap();
  gate.wait_entered().await;
  let disp_fut = detached_fiber.dispose();
  tokio::pin!(disp_fut);
  tokio::select! {
    _ = &mut disp_fut => panic!("dispose should wait for apply"),
    _ = tokio::task::yield_now() => {}
  }
  gate.release_one();
  disp_fut.await.unwrap();
  assert!(detached_ran.get(), "detached sync disposer must run");
  assert!(reported.is_empty(), "unexpected errors: {:?}", reported.snapshot());
}

#[tokio::test]
async fn replace_component_from_non_empty_inject_to_empty_inject_clears_deps_cleanly() {
  let root = Context::new();
  let v1 = noop_component("NeedsDep").with_inject(["dep_a"]);
  let v2 = noop_component("NoDeps").with_inject(Inject::empty());

  let fiber = root.use_component(v1.clone()).unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);

  assert_eq!(root.replace(&v1, v2).len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  let gen_before = fiber.generation();
  let dep_disp = root.provide_named("dep_a", Arc::new(1u32)).unwrap();
  root.flush().await;
  dep_disp.dispose().await.unwrap();
  root.flush().await;
  assert_eq!((fiber.state(), fiber.generation()), (FiberState::Active, gen_before));
  fiber.dispose().await.unwrap();

  let dep_b = root.provide_named("dep_b", Arc::new(2u32)).unwrap();
  let v3 = noop_component("ActiveWithDep").with_inject(["dep_b"]);
  let fiber2 = mount(&root, v3.clone()).await;
  root.replace(&v3, noop_component("ActiveNoDeps"));
  fiber2.await_active().await.unwrap();

  let gen2 = fiber2.generation();
  dep_b.dispose().await.unwrap();
  root.flush().await;
  assert_eq!((fiber2.state(), fiber2.generation()), (FiberState::Active, gen2));
  fiber2.dispose().await.unwrap();
}

#[tokio::test]
async fn direct_context_sync_and_async_dispatch_with_concurrent_mutations() {
  let root = Context::new();
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());

  let sync_hits = Counter::new();
  let s_hits = sync_hits.clone();
  let _steady_sync = child_a
    .on::<SyncPing, _>(
      move |_| {
        s_hits.inc();
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let stop = Flag::new();
  let bar = Arc::new(StdBarrier::new(5));
  let mut threads: Vec<_> = (0..4usize)
    .map(|t| {
      let (r, ca, cb, b, st) = (root.clone(), child_a.clone(), child_b.clone(), Arc::clone(&bar), stop.clone());
      thread::spawn(move || {
        b.wait();
        for i in 0..400usize {
          if t % 2 == 0 {
            ca.emit::<SyncPing>(&format!("t{t}-{i}")).unwrap();
          } else {
            r.emit_with::<SyncPing>(&ca, &format!("w{t}-{i}")).unwrap();
            cb.emit::<SyncPing>(&format!("b{t}-{i}")).unwrap();
          }
          assert!(r.listener_count_of::<SyncPing>() >= 1);
        }
        st.get()
      })
    })
    .collect();
  {
    let (ca, b, st) = (child_a.clone(), Arc::clone(&bar), stop.clone());
    threads.push(thread::spawn(move || {
      b.wait();
      for _ in 0..120usize {
        let d1 = ca.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
        let _d2 = ca.once::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
        d1.dispose_sync().unwrap();
      }
      st.set();
      true
    }));
  }
  for h in threads {
    h.join().unwrap();
  }
  assert_eq!(sync_hits.get(), 4 * 400);
}

// ---------------------------------------------------------------------------
// AsyncMode: serial emit_async and bounded-concurrency emit_async_parallel
// ---------------------------------------------------------------------------

define_event!(AsyncLogEvent, "async/log", AsyncMode, String);
define_event!(AsyncCountEvent, "async/count", AsyncMode, usize);

#[tokio::test]
async fn async_mode_serial_order_prepend_scope_global_and_with() {
  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();
  let order = EventLog::<String>::new();

  let listen = |ctx: &Context, label: &'static str, opts: EventOptions, yields: usize| {
    let order = order.clone();
    ctx
      .on_async::<AsyncLogEvent, _, _>(
        move |payload| {
          let order = order.clone();
          async move {
            for _ in 0..yields {
              tokio::task::yield_now().await;
            }
            order.push(format!("{label}:{}", payload.as_str()));
            Ok(())
          }
        },
        opts,
      )
      .unwrap()
  };

  let _d1 = listen(&root, "root_append", EventOptions::default(), 4);
  let _d2 = listen(&root, "root_prepend", EventOptions::prepend(), 6);
  let _d3 = listen(&child_a, "child_a", EventOptions::default(), 2);
  let _d4 = listen(&child_b, "child_b", EventOptions::default(), 1);
  let _d5 = listen(&child_b, "child_b_global", EventOptions::global(), 1);

  child_a.emit_async::<AsyncLogEvent>(Arc::new("one".to_owned())).await.unwrap();
  assert_eq!(order.take(), vec!["root_prepend:one", "root_append:one", "child_a:one", "child_b_global:one"]);

  root.emit_async_with::<AsyncLogEvent>(&child_b, Arc::new("two".to_owned())).await.unwrap();
  assert_eq!(order.take(), vec!["root_prepend:two", "root_append:two", "child_b:two", "child_b_global:two"]);

  let other_root = Context::new();
  let err_serial = root.emit_async_with::<AsyncLogEvent>(&other_root, Arc::new("x".to_owned())).await.unwrap_err();
  assert!(err_serial.to_string().contains("different root"), "got: {err_serial}");
  let err_par = root.emit_async_parallel_with::<AsyncLogEvent>(&other_root, Arc::new("x".to_owned()), 2).await.unwrap_err();
  assert!(err_par.to_string().contains("different root"), "got: {err_par}");
}

#[tokio::test]
async fn async_mode_once_async_fires_once_under_racing_emitters() {
  let root = Context::new();
  let serial_hits = Counter::new();
  let parallel_hits = Counter::new();

  let sh = serial_hits.clone();
  root
    .once_async::<AsyncCountEvent, _, _>(
      move |v| {
        let sh = sh.clone();
        async move {
          tokio::task::yield_now().await;
          sh.add(*v);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  let (r1, r2, r3) = tokio::join!(root.emit_async::<AsyncCountEvent>(Arc::new(1)), root.emit_async::<AsyncCountEvent>(Arc::new(1)), root.emit_async::<AsyncCountEvent>(Arc::new(1)),);
  r1.unwrap();
  r2.unwrap();
  r3.unwrap();
  assert_eq!(serial_hits.get(), 1);
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 0);

  let ph = parallel_hits.clone();
  root
    .once_async::<AsyncCountEvent, _, _>(
      move |v| {
        let ph = ph.clone();
        async move {
          tokio::task::yield_now().await;
          ph.add(*v);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  let (p1, p2, p3) = tokio::join!(
    root.emit_async_parallel::<AsyncCountEvent>(Arc::new(1), 4),
    root.emit_async_parallel::<AsyncCountEvent>(Arc::new(1), 4),
    root.emit_async_parallel::<AsyncCountEvent>(Arc::new(1), 4),
  );
  p1.unwrap();
  p2.unwrap();
  p3.unwrap();
  assert_eq!(parallel_hits.get(), 1);
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 0);
}

#[tokio::test]
async fn async_mode_parallel_bounds_concurrency_clamps_zero_and_shares_payload() {
  let root = Context::new();
  let in_flight = Counter::new();
  let peak = Counter::new();
  let completed = Counter::new();
  let ptrs = EventLog::<usize>::new();

  for _ in 0..8usize {
    let (inf, pk, comp, ptrs) = (in_flight.clone(), peak.clone(), completed.clone(), ptrs.clone());
    root
      .on_async::<AsyncCountEvent, _, _>(
        move |payload| {
          let (inf, pk, comp, ptrs) = (inf.clone(), pk.clone(), comp.clone(), ptrs.clone());
          async move {
            let cur = inf.inc();
            pk.max(cur);
            ptrs.push(Arc::as_ptr(&payload) as usize);
            for _ in 0..4 {
              tokio::task::yield_now().await;
            }
            inf.dec();
            comp.inc();
            Ok(())
          }
        },
        EventOptions::default(),
      )
      .unwrap();
  }

  let payload = Arc::new(42usize);
  let expected_ptr = Arc::as_ptr(&payload) as usize;
  root.emit_async_parallel::<AsyncCountEvent>(Arc::clone(&payload), 3).await.unwrap();
  assert_eq!(completed.get(), 8);
  assert_eq!(in_flight.get(), 0);
  assert_eq!(peak.get(), 3, "peak concurrency must reach and never exceed configured bound 3");
  let seen_ptrs = ptrs.take();
  assert_eq!(seen_ptrs.len(), 8);
  assert!(seen_ptrs.iter().all(|&p| p == expected_ptr), "all listeners must share the same Arc<Payload> without cloning");

  peak.set(0);
  completed.set(0);
  root.emit_async_parallel::<AsyncCountEvent>(Arc::clone(&payload), 0).await.unwrap();
  assert_eq!(completed.get(), 8);
  assert_eq!(in_flight.get(), 0);
  assert_eq!(peak.get(), 1, "concurrency = 0 must clamp safely to 1");
}

#[tokio::test]
async fn async_mode_collects_errors_and_panics_without_cancelling_siblings() {
  let root = Context::new();
  let siblings_done = Counter::new();

  let s1 = siblings_done.clone();
  root
    .on_async::<AsyncCountEvent, _, _>(
      move |_| {
        let s1 = s1.clone();
        async move {
          tokio::task::yield_now().await;
          s1.inc();
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  root.on_async::<AsyncCountEvent, _, _>(|_| async { Err(CoreError::custom("async err")) }, EventOptions::default()).unwrap();
  root
    .on_async::<AsyncCountEvent, _, _>(
      |_| async {
        tokio::task::yield_now().await;
        panic!("async future panic")
      },
      EventOptions::default(),
    )
    .unwrap();
  root
    .on_async::<AsyncCountEvent, _, _>(
      |_| -> futures_util::future::BoxFuture<'static, Result<(), CoreError>> {
        panic!("sync setup panic");
      },
      EventOptions::default(),
    )
    .unwrap();
  let s2 = siblings_done.clone();
  root
    .on_async::<AsyncCountEvent, _, _>(
      move |_| {
        let s2 = s2.clone();
        async move {
          for _ in 0..4 {
            tokio::task::yield_now().await;
          }
          s2.inc();
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  let err_serial = root.emit_async::<AsyncCountEvent>(Arc::new(1)).await.unwrap_err();
  assert_eq!(siblings_done.get(), 2);
  assert_eq!(err_serial.errors.len(), 3);
  let serial_msg = err_serial.to_string();
  for expected in ["async err", "async future panic", "sync setup panic"] {
    assert!(serial_msg.contains(expected), "missing {expected:?} in: {serial_msg}");
  }

  siblings_done.set(0);
  let err_par = root.emit_async_parallel::<AsyncCountEvent>(Arc::new(2), 4).await.unwrap_err();
  assert_eq!(siblings_done.get(), 2);
  assert_eq!(err_par.errors.len(), 3);
  let par_msg = err_par.to_string();
  for expected in ["async err", "async future panic", "sync setup panic"] {
    assert!(par_msg.contains(expected), "missing {expected:?} in: {par_msg}");
  }
}

#[tokio::test]
async fn async_mode_mismatch_diagnostics_distinguish_sync_async_and_cascade() {
  define_event!(ColSync, "collision/tri-mode", SyncMode, i32);
  define_event!(ColAsync, "collision/tri-mode", AsyncMode, i32);
  define_event!(ColAsyncStr, "collision/tri-mode", AsyncMode, String);
  define_event!(ColCascade, "collision/tri-mode", AsyncCascadeMode, i32);

  let ctx = Context::new();
  ctx.on::<ColSync, _>(|_| Ok(()), EventOptions::default()).unwrap();
  let err = ctx.emit_async::<ColAsync>(Arc::new(1)).await.unwrap_err().to_string();
  assert!(err.contains("incompatible sync listener"), "got: {err}");

  let ctx = Context::new();
  ctx.on_cascade_async::<ColCascade, _>(|_, next| next(), EventOptions::default()).unwrap();
  let err = ctx.emit_async_parallel::<ColAsync>(Arc::new(1), 2).await.unwrap_err().to_string();
  assert!(err.contains("incompatible cascade listener"), "got: {err}");

  let ctx = Context::new();
  ctx.on_async::<ColAsync, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();
  let err_sync = ctx.emit::<ColSync>(&1).unwrap_err().to_string();
  assert!(err_sync.contains("incompatible async listener"), "got: {err_sync}");
  let err_cas = ctx.cascade_async::<ColCascade, _>(Arc::new(1), || Box::pin(async { Ok(()) })).await.unwrap_err().to_string();
  assert!(err_cas.contains("incompatible async listener"), "got: {err_cas}");
  let err_payload = ctx.emit_async::<ColAsyncStr>(Arc::new("bad".to_owned())).await.unwrap_err().to_string();
  assert!(err_payload.contains("payload type mismatch"), "got: {err_payload}");
}

// ---------------------------------------------------------------------------
// Wait-free EventBus::count, drop-safe once_async cleanup, failed mount
// runtime pruning, bail_async, and wait_for_async
// ---------------------------------------------------------------------------

define_event!(AsyncBailEvent, "async/bail", AsyncMode, String, Option<String>);
define_event!(AsyncBailWrongOut, "async/bail", AsyncMode, String, Option<u64>);
define_event!(AsyncBailUnitOut, "async/bail", AsyncMode, String);
define_event!(AsyncBailWrongPayload, "async/bail", AsyncMode, u32, Option<String>);
define_event!(AsyncBailSyncCol, "async/bail", SyncMode, String, Option<String>);
define_event!(AsyncBailCascadeCol, "async/bail", AsyncCascadeMode, String, Option<String>);

#[derive(Debug, PartialEq, Eq)]
struct NonClonePayload {
  id: u64,
  label: String,
}

define_event!(AsyncNonCloneEvent, "async/non-clone", AsyncMode, NonClonePayload);

#[tokio::test]
async fn event_bus_count_stays_accurate_across_insert_and_dispose() {
  let root = Context::new();
  assert_eq!(root.listener_count_of::<SyncPing>(), 0);
  assert_eq!(root.listener_count_of::<AsyncLogEvent>(), 0);
  assert!(!root.has_hooks_of::<SyncPing>());
  assert!(!root.has_hooks_of::<AsyncLogEvent>());
  assert_eq!(root.events().listener_count("nonexistent/event"), 0);

  let d1 = root.on::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
  let d2 = root.once::<SyncPing, _>(|_| Ok(()), EventOptions::default()).unwrap();
  let d3 = root.on_async::<AsyncLogEvent, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();
  let d4 = root.once_async::<AsyncLogEvent, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();

  assert_eq!(root.listener_count_of::<SyncPing>(), 2);
  assert_eq!(root.listener_count(SyncPing::NAME), 2);
  assert_eq!(root.listener_count_of::<AsyncLogEvent>(), 2);
  assert_eq!(root.events().listener_count(AsyncLogEvent::NAME), 2);
  assert!(root.has_hooks_of::<SyncPing>());
  assert!(root.has_hooks_of::<AsyncLogEvent>());

  // Firing once listeners decrements counts immediately.
  root.emit::<SyncPing>(&"hi".to_owned()).unwrap();
  assert_eq!(root.listener_count_of::<SyncPing>(), 1);
  root.emit_async::<AsyncLogEvent>(Arc::new("hi".to_owned())).await.unwrap();
  assert_eq!(root.listener_count_of::<AsyncLogEvent>(), 1);

  // Disposing already-fired once disposables is a no-op; disposing active listeners brings counts to 0.
  d2.dispose_sync().unwrap();
  d4.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<SyncPing>(), 1);
  assert_eq!(root.listener_count_of::<AsyncLogEvent>(), 1);

  d1.dispose_sync().unwrap();
  d3.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<SyncPing>(), 0);
  assert_eq!(root.listener_count_of::<AsyncLogEvent>(), 0);
  assert!(!root.has_hooks_of::<SyncPing>());
  assert!(!root.has_hooks_of::<AsyncLogEvent>());
}

#[tokio::test]
async fn dropping_in_flight_async_emit_and_bail_cleans_up_claimed_once_async_hooks() {
  let root = Context::new();

  // 1. emit_async dropped while listener is suspended
  let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<()>();
  root
    .once_async::<AsyncCountEvent, _, _>(
      move |_| {
        let tx = tx.clone();
        async move {
          let _ = tx.send(());
          std::future::pending::<()>().await;
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 1);
  {
    let fut = root.emit_async::<AsyncCountEvent>(Arc::new(1));
    tokio::pin!(fut);
    tokio::select! {
      _ = &mut fut => panic!("emit_async should stay pending while listener awaits"),
      _ = rx.recv() => {}
    }
    // Dropping `fut` here must run OnceGuard::drop and remove the claimed once_async hook.
  }
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 0, "emit_async drop must clean up claimed once_async hook");

  // 2. emit_async_parallel dropped while listeners are suspended
  let (tx_p, mut rx_p) = tokio::sync::mpsc::unbounded_channel::<()>();
  for _ in 0..2 {
    let tx = tx_p.clone();
    root
      .once_async::<AsyncCountEvent, _, _>(
        move |_| {
          let tx = tx.clone();
          async move {
            let _ = tx.send(());
            std::future::pending::<()>().await;
            Ok(())
          }
        },
        EventOptions::default(),
      )
      .unwrap();
  }
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 2);
  {
    let fut = root.emit_async_parallel::<AsyncCountEvent>(Arc::new(2), 2);
    tokio::pin!(fut);
    tokio::select! {
      _ = &mut fut => panic!("emit_async_parallel should stay pending while listeners await"),
      _ = async {
        rx_p.recv().await;
        rx_p.recv().await;
      } => {}
    }
  }
  assert_eq!(root.listener_count_of::<AsyncCountEvent>(), 0, "emit_async_parallel drop must clean up all claimed once_async hooks");

  // 3. bail_async dropped while first once_async listener is suspended; second once_async stays unclaimed
  let (tx_b, mut rx_b) = tokio::sync::mpsc::unbounded_channel::<()>();
  root
    .once_async::<AsyncBailEvent, _, _>(
      move |_| {
        let tx = tx_b.clone();
        async move {
          let _ = tx.send(());
          std::future::pending::<()>().await;
          Ok(Some("late".to_owned()))
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  root.once_async::<AsyncBailEvent, _, _>(|p| async move { Ok(Some(format!("second:{}", p.as_str()))) }, EventOptions::default()).unwrap();
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 2);
  {
    let fut = root.bail_async::<AsyncBailEvent, _>(Arc::new("req".to_owned()));
    tokio::pin!(fut);
    tokio::select! {
      _ = &mut fut => panic!("bail_async should stay pending while first listener awaits"),
      _ = rx_b.recv() => {}
    }
  }
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 1, "bail_async drop must clean up claimed hook and leave unclaimed hook");
  let res = root.bail_async::<AsyncBailEvent, _>(Arc::new("next".to_owned())).await.unwrap();
  assert_eq!(res.as_deref(), Some("second:next"));
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 0);
}

#[tokio::test]
async fn failed_use_component_with_prunes_empty_component_runtime() {
  let root = Context::new();
  assert_eq!(root.component_count(), 0);

  // Direct failure on disposed parent context leaves component registry empty.
  let parent = mount(&root, noop_component("ParentForFail")).await;
  let parent_ctx = parent.ctx();
  parent.dispose().await.unwrap();
  assert_eq!(root.component_count(), 0);

  let err = parent_ctx.use_component_with(noop_component("NeverMounted"), Arc::new(()), FiberOptions::default()).unwrap_err();
  assert!(matches!(err, CoreError::Disposed));
  assert_eq!(root.component_count(), 0);

  // Concurrent race between use_component_with and parent disposal:
  // even when effect_in_context fails after get_or_insert_runtime, no empty runtime may leak.
  for i in 0..40usize {
    let parent = mount(&root, noop_component(&format!("RaceParent-{i}"))).await;
    let p_ctx = parent.ctx();
    let p_dispose = parent.clone();
    let child_comp = noop_component(&format!("RaceChild-{i}"));

    let bar = Arc::new(StdBarrier::new(2));
    let b1 = Arc::clone(&bar);
    let b2 = Arc::clone(&bar);

    let mount_handle = thread::spawn(move || {
      b1.wait();
      p_ctx.use_component_with(child_comp, Arc::new(()), FiberOptions::default())
    });
    let dispose_handle = thread::spawn(move || {
      b2.wait();
      p_dispose.dispose()
    });

    let mount_res = mount_handle.join().unwrap();
    let disp_fut = dispose_handle.join().unwrap();
    disp_fut.await.unwrap();
    if let Ok(child_fiber) = mount_res {
      child_fiber.dispose().await.unwrap();
    }
    root.flush().await;
    assert_eq!(root.component_count(), 0, "leaked ComponentRuntime on iteration {i}");
  }
}

#[tokio::test]
async fn bail_async_ordering_short_circuit_errors_panics_once_and_mismatches() {
  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  // Empty bus returns Ok(None).
  assert_eq!(root.bail_async::<AsyncBailEvent, _>(Arc::new("empty".to_owned())).await.unwrap(), None);

  // Ordering: prepend, append, scope filtering, global, and short-circuiting.
  let seen = EventLog::<String>::new();
  let add = |ctx: &Context, label: &'static str, opts: EventOptions, hit_on: Option<&'static str>| {
    let seen = seen.clone();
    ctx
      .on_async::<AsyncBailEvent, _, _>(
        move |p| {
          let seen = seen.clone();
          async move {
            tokio::task::yield_now().await;
            seen.push(label.to_owned());
            if hit_on.is_some_and(|h| p.as_str() == h) { Ok(Some(format!("{label}:{}", p.as_str()))) } else { Ok(None) }
          }
        },
        opts,
      )
      .unwrap()
  };

  let d1 = add(&root, "root_append", EventOptions::default(), Some("hit_root"));
  let d2 = add(&root, "root_prepend", EventOptions::prepend(), None);
  let d3 = add(&child_a, "child_a", EventOptions::default(), Some("hit_a"));
  let d4 = add(&child_b, "child_b", EventOptions::default(), Some("hit_b"));
  let d5 = add(&child_b, "child_b_global", EventOptions::global(), Some("hit_global"));

  // All return Ok(None) -> Ok(None) with expected scope/order.
  assert_eq!(child_a.bail_async::<AsyncBailEvent, _>(Arc::new("miss".to_owned())).await.unwrap(), None);
  assert_eq!(seen.take(), vec!["root_prepend", "root_append", "child_a", "child_b_global"]);

  // Short-circuit on first Ok(Some(_)): child_a and child_b_global must not run.
  let hit = child_a.bail_async::<AsyncBailEvent, _>(Arc::new("hit_root".to_owned())).await.unwrap();
  assert_eq!(hit.as_deref(), Some("root_append:hit_root"));
  assert_eq!(seen.take(), vec!["root_prepend", "root_append"]);

  // Short-circuit in child_a before child_b_global.
  let hit_a = child_a.bail_async::<AsyncBailEvent, _>(Arc::new("hit_a".to_owned())).await.unwrap();
  assert_eq!(hit_a.as_deref(), Some("child_a:hit_a"));
  assert_eq!(seen.take(), vec!["root_prepend", "root_append", "child_a"]);

  for d in [d1, d2, d3, d4, d5] {
    d.dispose_sync().unwrap();
  }

  // Error propagation short-circuits subsequent listeners and cleans up claimed once_async.
  let tail_ran = Flag::new();
  root.once_async::<AsyncBailEvent, _, _>(|_| async { Err(CoreError::custom("bail_async boom")) }, EventOptions::default()).unwrap();
  let tr = tail_ran.clone();
  let d_tail = root
    .once_async::<AsyncBailEvent, _, _>(
      move |_| {
        let tr = tr.clone();
        async move {
          tr.set();
          Ok(Some("tail".to_owned()))
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let err = root.bail_async::<AsyncBailEvent, _>(Arc::new("e".to_owned())).await.unwrap_err();
  assert!(err.to_string().contains("bail_async boom"), "got: {err}");
  assert!(!tail_ran.get(), "subsequent listener must not run after error");
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 1, "claimed once_async removed; unclaimed preserved");
  d_tail.dispose_sync().unwrap();

  // Panic capture: async poll panic and sync setup panic both return CoreError::Panic.
  root
    .once_async::<AsyncBailEvent, _, _>(
      |_| async {
        tokio::task::yield_now().await;
        panic!("bail async poll panic")
      },
      EventOptions::default(),
    )
    .unwrap();
  let poll_panic = root.bail_async::<AsyncBailEvent, _>(Arc::new("p".to_owned())).await.unwrap_err();
  assert!(matches!(poll_panic, CoreError::Panic { .. }), "expected CoreError::Panic, got: {poll_panic:?}");
  assert!(poll_panic.to_string().contains("bail async poll panic"));
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 0);

  root
    .once_async::<AsyncBailEvent, _, _>(
      |_| -> futures_util::future::BoxFuture<'static, Result<Option<String>, CoreError>> {
        panic!("bail sync setup panic");
      },
      EventOptions::default(),
    )
    .unwrap();
  let setup_panic = root.bail_async::<AsyncBailEvent, _>(Arc::new("p".to_owned())).await.unwrap_err();
  assert!(matches!(setup_panic, CoreError::Panic { .. }), "expected CoreError::Panic, got: {setup_panic:?}");
  assert!(setup_panic.to_string().contains("bail sync setup panic"));
  assert_eq!(root.listener_count_of::<AsyncBailEvent>(), 0);

  // Type mismatch diagnostics: wrong output, unit output, wrong payload, sync listener, cascade listener.
  let d = root.on_async::<AsyncBailWrongOut, _, _>(|_| async { Ok(Some(7u64)) }, EventOptions::default()).unwrap();
  let e = root.bail_async::<AsyncBailEvent, _>(Arc::new("x".to_owned())).await.unwrap_err().to_string();
  assert!(e.contains("bail output type mismatch"), "got: {e}");
  d.dispose_sync().unwrap();

  let d = root.on_async::<AsyncBailUnitOut, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();
  let e = root.bail_async::<AsyncBailEvent, _>(Arc::new("x".to_owned())).await.unwrap_err().to_string();
  assert!(e.contains("bail output type mismatch"), "got: {e}");
  d.dispose_sync().unwrap();

  let d = root.on_async::<AsyncBailWrongPayload, _, _>(|_| async { Ok(None) }, EventOptions::default()).unwrap();
  let e = root.bail_async::<AsyncBailEvent, _>(Arc::new("x".to_owned())).await.unwrap_err().to_string();
  assert!(e.contains("payload type mismatch"), "got: {e}");
  d.dispose_sync().unwrap();

  let d = root.on::<AsyncBailSyncCol, _>(|_| Ok(None), EventOptions::default()).unwrap();
  let e = root.bail_async::<AsyncBailEvent, _>(Arc::new("x".to_owned())).await.unwrap_err().to_string();
  assert!(e.contains("incompatible sync listener"), "got: {e}");
  d.dispose_sync().unwrap();

  let d = root.on_cascade_async::<AsyncBailCascadeCol, _>(|_, next| next(), EventOptions::default()).unwrap();
  let e = root.bail_async::<AsyncBailEvent, _>(Arc::new("x".to_owned())).await.unwrap_err().to_string();
  assert!(e.contains("incompatible cascade listener"), "got: {e}");
  d.dispose_sync().unwrap();
}

#[tokio::test]
async fn wait_for_async_resolves_non_clone_payload_and_cleans_up_on_abort_dispose_and_drop() {
  let root = Context::new();

  // 1. Resolution with a non-Clone payload returns the exact Arc<Payload> without cloning.
  let waiter = root.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 1);
  let payload = Arc::new(NonClonePayload { id: 99, label: "zero-clone".to_owned() });
  let expected_ptr = Arc::as_ptr(&payload);
  root.emit_async::<AsyncNonCloneEvent>(Arc::clone(&payload)).await.unwrap();
  let received = waiter.await.unwrap();
  assert_eq!(Arc::as_ptr(&received), expected_ptr, "wait_for_async must return the original Arc without cloning");
  assert_eq!(*received, NonClonePayload { id: 99, label: "zero-clone".to_owned() });
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0);

  // 2. Pre-aborted AbortSignal returns abort error immediately with zero registered listeners.
  let pre_ctrl = AbortController::new();
  pre_ctrl.abort_with_reason("already-cancelled");
  let err = root.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), Some(pre_ctrl.signal())).await.unwrap_err();
  assert!(err.to_string().contains("already-cancelled"), "got: {err}");
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0);

  // 3. Mid-wait AbortSignal aborts waiter and disposes listener cleanly.
  let mid_ctrl = AbortController::new();
  let waiter = root.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), Some(mid_ctrl.signal()));
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 1);
  tokio::spawn(async move {
    tokio::task::yield_now().await;
    mid_ctrl.abort_with_reason("mid-wait-abort");
  });
  let err = waiter.await.unwrap_err();
  assert!(err.to_string().contains("mid-wait-abort"), "got: {err}");
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0);

  // 4. Fiber disposal while waiting returns CoreError::Disposed and removes listener.
  let child_fiber = mount(&root, noop_component("WaitForAsyncChild")).await;
  let child_ctx = child_fiber.ctx();
  let waiter = child_ctx.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 1);
  child_fiber.dispose().await.unwrap();
  let err = waiter.await.unwrap_err();
  assert!(matches!(err, CoreError::Disposed), "expected CoreError::Disposed, got: {err:?}");
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0);

  // 5. Dropping the returned future (unpolled and mid-wait) immediately disposes the listener.
  {
    let _unpolled = root.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), None);
    assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 1);
  }
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0, "dropping unpolled wait_for_async future must dispose listener");

  {
    let mid_wait = root.wait_for_async::<AsyncNonCloneEvent>(EventOptions::default(), None);
    tokio::pin!(mid_wait);
    tokio::select! {
      _ = &mut mid_wait => panic!("wait_for_async should remain pending"),
      _ = tokio::task::yield_now() => {}
    }
    assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 1);
  }
  assert_eq!(root.listener_count_of::<AsyncNonCloneEvent>(), 0, "dropping polled wait_for_async future must dispose listener");
}

#[tokio::test]
async fn emit_async_parallel_with_same_root_filters_scope_bounds_concurrency_and_converts_aggregate_error() {
  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();
  let seen = EventLog::<String>::new();
  let in_flight = Counter::new();
  let peak = Counter::new();

  let add_listener = |ctx: &Context, label: &'static str, opts: EventOptions, fail: bool| {
    let (seen, in_flight, peak) = (seen.clone(), in_flight.clone(), peak.clone());
    ctx
      .on_async::<AsyncLogEvent, _, _>(
        move |payload| {
          let (seen, in_flight, peak) = (seen.clone(), in_flight.clone(), peak.clone());
          async move {
            let cur = in_flight.inc();
            peak.max(cur);
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
            in_flight.dec();
            seen.push(format!("{label}:{}", payload.as_str()));
            if fail { Err(CoreError::custom(format!("{label}-failed"))) } else { Ok(()) }
          }
        },
        opts,
      )
      .unwrap()
  };

  let _d_r1 = add_listener(&root, "root1", EventOptions::default(), false);
  let _d_r2 = add_listener(&root, "root2", EventOptions::default(), false);
  let _d_a1 = add_listener(&child_a, "child_a1", EventOptions::default(), false);
  let _d_a2 = add_listener(&child_a, "child_a2", EventOptions::default(), false);
  let _d_b1 = add_listener(&child_b, "child_b1", EventOptions::default(), false);
  let _d_bg = add_listener(&child_b, "child_b_global", EventOptions::global(), false);

  root.emit_async_parallel_with::<AsyncLogEvent>(&child_a, Arc::new("go".to_owned()), 2).await.unwrap();
  assert!(peak.get() <= 2, "expected concurrency bound <= 2, got peak {}", peak.get());
  let mut got = seen.take();
  got.sort();
  assert_eq!(got, vec!["child_a1:go", "child_a2:go", "child_b_global:go", "root1:go", "root2:go"]);

  let _d_fail1 = add_listener(&child_b, "fail_b1", EventOptions::default(), true);
  let _d_fail2 = add_listener(&root, "fail_r1", EventOptions::default(), true);
  let err = root.emit_async_parallel_with::<AsyncLogEvent>(&child_b, Arc::new("err".to_owned()), 2).await.unwrap_err();
  match err {
    CoreError::Aggregate(agg) => {
      assert_eq!(agg.event, AsyncLogEvent::NAME);
      assert_eq!(agg.errors.len(), 2);
      assert!(agg.errors.iter().any(|e| e.contains("fail_b1-failed")));
      assert!(agg.errors.iter().any(|e| e.contains("fail_r1-failed")));
    }
    other => panic!("expected CoreError::Aggregate, got: {other:?}"),
  }
}

#[test]
fn event_bus_n1000_register_dispose_concurrent_has_hooks_and_reentrant_sync_emit() {
  define_event!(BulkEvent, "test/bulk-event", SyncMode, usize);
  define_event!(ReentrantEvent, "test/reentrant-event", SyncMode, usize);

  // 1. N=1000 register, emit, and dispose on a single topic.
  let root = Context::new();
  let sum = Counter::new();
  let mut disps = Vec::with_capacity(1_000);
  for _ in 0..1_000 {
    let sum = sum.clone();
    disps.push(
      root
        .on::<BulkEvent, _>(
          move |&v| {
            sum.add(v);
            Ok(())
          },
          EventOptions::default(),
        )
        .unwrap(),
    );
  }
  assert!(root.has_hooks_of::<BulkEvent>());
  assert_eq!(root.listener_count_of::<BulkEvent>(), 1_000);
  root.emit::<BulkEvent>(&1).unwrap();
  assert_eq!(sum.get(), 1_000);
  for d in disps {
    d.dispose_sync().unwrap();
  }
  assert!(!root.has_hooks_of::<BulkEvent>());
  assert_eq!(root.listener_count_of::<BulkEvent>(), 0);
  root.emit::<BulkEvent>(&1).unwrap();
  assert_eq!(sum.get(), 1_000);

  // 2. Concurrent has_hooks_of consistency under active register/dispose churn.
  let done = Flag::new();
  let barrier = Arc::new(std::sync::Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..3 {
    let (ctx, b, done) = (root.clone(), Arc::clone(&barrier), done.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      while !done.get() {
        let count = ctx.listener_count_of::<BulkEvent>();
        let has = ctx.has_hooks_of::<BulkEvent>();
        assert!(count <= 2);
        let _ = has;
      }
    }));
  }
  {
    let (ctx, b, done) = (root.clone(), Arc::clone(&barrier), done.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..500 {
        let d1 = ctx.on::<BulkEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
        let d2 = ctx.on::<BulkEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
        assert!(ctx.has_hooks_of::<BulkEvent>());
        assert_eq!(ctx.listener_count_of::<BulkEvent>(), 2);
        d1.dispose_sync().unwrap();
        d2.dispose_sync().unwrap();
      }
      done.set();
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert!(!root.has_hooks_of::<BulkEvent>());

  // 3. Re-entrant on() and dispose_sync() during sync emit.
  let log = EventLog::<&'static str>::new();
  let d2_slot: Slot<cordis_core::Disposable> = Slot::new();
  let d2_slot_cb = d2_slot.clone();
  let log1 = log.clone();
  let ctx_re = root.clone();
  let d1 = root
    .on::<ReentrantEvent, _>(
      move |&v| {
        log1.push("first");
        if v == 1 {
          if let Some(d2) = d2_slot_cb.take() {
            d2.dispose_sync()?;
          }
          let log3 = log1.clone();
          let _ = ctx_re.on::<ReentrantEvent, _>(
            move |_| {
              log3.push("added");
              Ok(())
            },
            EventOptions::default(),
          )?;
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let log2 = log.clone();
  let d2 = root
    .on::<ReentrantEvent, _>(
      move |_| {
        log2.push("second");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  d2_slot.set(d2);

  root.emit::<ReentrantEvent>(&1).unwrap();
  assert_eq!(log.take(), vec!["first"], "disposed second listener must not fire, newly added must wait for next emit");
  root.emit::<ReentrantEvent>(&2).unwrap();
  assert_eq!(log.take(), vec!["first", "added"]);
  d1.dispose_sync().unwrap();
}
