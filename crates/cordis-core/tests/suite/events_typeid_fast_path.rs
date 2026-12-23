use cordis_core::{AsyncCascadeMode, CascadeMode, Component, Context, CoreError, EffectOutput, EventKey, EventOptions, SyncMode};
#[cfg(feature = "raw-events")]
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct FastEmitEvent;
impl EventKey for FastEmitEvent {
  const NAME: &'static str = "fast-path/emit";
  type Mode = SyncMode;
  type Payload = u64;
  type Output = ();
}

struct FastBailEvent;
impl EventKey for FastBailEvent {
  const NAME: &'static str = "fast-path/bail";
  type Mode = SyncMode;
  type Payload = u32;
  type Output = Option<String>;
}

struct FastCascadeEvent;
impl EventKey for FastCascadeEvent {
  const NAME: &'static str = "fast-path/cascade";
  type Mode = CascadeMode;
  type Payload = i32;
  type Output = Vec<String>;
}

struct FastAsyncCascadeEvent;
impl EventKey for FastAsyncCascadeEvent {
  const NAME: &'static str = "fast-path/cascade-async";
  type Mode = AsyncCascadeMode;
  type Payload = i32;
  type Output = Vec<String>;
}

#[test]
fn typed_emit_prepend_once_disposal_and_panic_capture() {
  let ctx = Context::new();
  let emitter = ctx.events();

  // Empty fast path succeeds immediately.
  emitter.emit::<FastEmitEvent>(&0).unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  let l1 = Arc::clone(&log);
  let d_append = emitter
    .on::<FastEmitEvent, _>(
      move |v| {
        l1.lock().unwrap().push(format!("append:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let l2 = Arc::clone(&log);
  let d_prepend = emitter
    .on::<FastEmitEvent, _>(
      move |v| {
        l2.lock().unwrap().push(format!("prepend:{v}"));
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let l3 = Arc::clone(&log);
  let _d_once = emitter
    .once::<FastEmitEvent, _>(
      move |v| {
        l3.lock().unwrap().push(format!("once:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 3);

  // First emit warms TypeId cache and fires prepend -> append -> once.
  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:1", "append:1", "once:1"]);
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 2);

  // Second emit hits warm TypeId cache without the consumed once listener.
  log.lock().unwrap().clear();
  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:2", "append:2"]);

  // Panic in a typed listener is caught and reported in AggregateError while other listeners still run.
  let d_panic = emitter.on::<FastEmitEvent, _>(|_| panic!("boom-typed"), EventOptions::default()).unwrap();
  log.lock().unwrap().clear();
  let agg = emitter.emit::<FastEmitEvent>(&3).unwrap_err();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:3", "append:3"]);
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("boom-typed"), "got: {}", agg.errors[0]);

  // Dispose all listeners and confirm complete bucket + TypeId cleanup and clean re-registration.
  d_panic.dispose_sync().unwrap();
  d_prepend.dispose_sync().unwrap();
  d_append.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let l4 = Arc::clone(&log);
  let d_fresh = emitter
    .on::<FastEmitEvent, _>(
      move |v| {
        l4.lock().unwrap().push(format!("fresh:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  log.lock().unwrap().clear();
  emitter.emit::<FastEmitEvent>(&4).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["fresh:4"]);
  d_fresh.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
}

#[test]
fn typed_bail_and_non_void_emit_fast_path_with_prepend_and_once() {
  let ctx = Context::new();
  let emitter = ctx.events();

  assert_eq!(emitter.bail::<FastBailEvent, _>(&1).unwrap(), None);

  let calls = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let c1 = Arc::clone(&calls);
  let d1 = emitter
    .on::<FastBailEvent, _>(
      move |v| {
        c1.lock().unwrap().push("append");
        Ok((*v == 10).then(|| "from-append".to_owned()))
      },
      EventOptions::default(),
    )
    .unwrap();

  let c2 = Arc::clone(&calls);
  let d2 = emitter
    .on::<FastBailEvent, _>(
      move |v| {
        c2.lock().unwrap().push("prepend");
        Ok((*v == 20).then(|| "from-prepend".to_owned()))
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let c3 = Arc::clone(&calls);
  let _d3 = emitter
    .once::<FastBailEvent, _>(
      move |v| {
        c3.lock().unwrap().push("once");
        Ok((*v == 30).then(|| "from-once".to_owned()))
      },
      EventOptions::default(),
    )
    .unwrap();

  // Prepend short-circuits immediately.
  assert_eq!(emitter.bail::<FastBailEvent, _>(&20).unwrap().as_deref(), Some("from-prepend"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend"]);

  // Append hits second and stops before once.
  calls.lock().unwrap().clear();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&10).unwrap().as_deref(), Some("from-append"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append"]);

  // Once hits third and removes itself.
  calls.lock().unwrap().clear();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&30).unwrap().as_deref(), Some("from-once"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append", "once"]);

  // Emit on the same non-void SyncMode event runs all remaining listeners via the typed fast path.
  calls.lock().unwrap().clear();
  emitter.emit::<FastBailEvent>(&99).unwrap();
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append"]);

  // Error propagation on bail short-circuits immediately.
  let d_err = emitter.on::<FastBailEvent, _>(|_| Err(CoreError::custom("bail-fail")), EventOptions::prepend()).unwrap();
  let err = emitter.bail::<FastBailEvent, _>(&20).unwrap_err();
  assert!(err.to_string().contains("bail-fail"));

  d_err.dispose_sync().unwrap();
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastBailEvent::NAME));
}

#[tokio::test]
async fn typed_cascade_and_cascade_async_waterfall_prepend_disposal_and_errors() {
  let ctx = Context::new();
  let emitter = ctx.events();

  // Empty fast path invokes inner directly.
  assert_eq!(emitter.cascade::<FastCascadeEvent, _>(&1, || Ok(vec!["inner".into()])).unwrap(), vec!["inner"]);
  assert_eq!(emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(1), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["inner"]);

  // Sync cascade with prepend + append + disposal of inner layer.
  let d_append = emitter
    .on_cascade::<FastCascadeEvent, _>(
      |v, next| {
        let mut out = vec![format!("append-in:{v}")];
        out.extend(next()?);
        out.push("append-out".into());
        Ok(out)
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_prepend = emitter
    .on_cascade::<FastCascadeEvent, _>(
      |v, next| {
        let mut out = vec![format!("prepend-in:{v}")];
        out.extend(next()?);
        out.push("prepend-out".into());
        Ok(out)
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let out = emitter.cascade::<FastCascadeEvent, _>(&7, || Ok(vec!["core".into()])).unwrap();
  assert_eq!(out, vec!["prepend-in:7", "append-in:7", "core", "append-out", "prepend-out"]);

  // Repeat call hits warm TypeId cache.
  let out2 = emitter.cascade::<FastCascadeEvent, _>(&8, || Ok(vec!["core".into()])).unwrap();
  assert_eq!(out2, vec!["prepend-in:8", "append-in:8", "core", "append-out", "prepend-out"]);

  d_prepend.dispose_sync().unwrap();
  let out3 = emitter.cascade::<FastCascadeEvent, _>(&9, || Ok(vec!["core".into()])).unwrap();
  assert_eq!(out3, vec!["append-in:9", "core", "append-out"]);
  d_append.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastCascadeEvent::NAME));

  // Async cascade with prepend + append + double next() rejection + fiber cleanup.
  let d_async_a = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |v, next| {
        Box::pin(async move {
          let mut out = vec![format!("async-a-in:{v}")];
          out.extend(next().await?);
          out.push("async-a-out".into());
          Ok(out)
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_async_p = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |v, next| {
        Box::pin(async move {
          let mut out = vec![format!("async-p-in:{v}")];
          out.extend(next().await?);
          out.push("async-p-out".into());
          Ok(out)
        })
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let a_out = emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(5), || Box::pin(async { Ok(vec!["core".into()]) })).await.unwrap();
  assert_eq!(a_out, vec!["async-p-in:5", "async-a-in:5", "core", "async-a-out", "async-p-out"]);

  d_async_a.dispose().await.unwrap();
  d_async_p.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastAsyncCascadeEvent::NAME));

  // Double next() rejection on typed async cascade fast path.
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

  // Component fiber teardown cleans up typed listeners automatically.
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let fiber = ctx
    .use_component(Component::new(move |c| {
      let h = Arc::clone(&h);
      c.on::<FastEmitEvent, _>(
        move |_| {
          h.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  fiber.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "raw-events")]
#[tokio::test]
async fn typed_fast_path_transitions_cleanly_across_raw_listener_attach_and_dispose() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct Msg {
    id: u32,
  }
  struct BridgeEvent;
  impl EventKey for BridgeEvent {
    const NAME: &'static str = "fast-path/raw-bridge";
    type Mode = SyncMode;
    type Payload = Msg;
    type Output = ();
  }

  let ctx = Context::new();
  let emitter = ctx.events();
  emitter.register_codec::<BridgeEvent>();

  let typed_ids = Arc::new(Mutex::new(Vec::<u32>::new()));
  let raw_ids = Arc::new(Mutex::new(Vec::<u32>::new()));

  // 1. Start on pure typed fast path.
  let ti = Arc::clone(&typed_ids);
  let d_typed = emitter
    .on::<BridgeEvent, _>(
      move |m| {
        ti.lock().unwrap().push(m.id);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  emitter.emit::<BridgeEvent>(&Msg { id: 1 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1]);

  // 2. Attach raw listener -> invalidates typed cache to mixed fallback, bridges both directions.
  let ri = Arc::clone(&raw_ids);
  let d_raw = emitter
    .on_raw(
      BridgeEvent::NAME,
      move |bytes| {
        let m: Msg = cordis_core::decode_postcard(&bytes).unwrap();
        ri.lock().unwrap().push(m.id);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  emitter.emit::<BridgeEvent>(&Msg { id: 2 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2]);

  let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&Msg { id: 3 }).unwrap());
  emitter.emit_raw(BridgeEvent::NAME, encoded).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2, 3]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2, 3]);

  // 3. Dispose raw listener -> returns to pure typed fast path.
  d_raw.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(BridgeEvent::NAME), 1);
  emitter.emit::<BridgeEvent>(&Msg { id: 4 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2, 3, 4]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2, 3]);

  d_typed.dispose().await.unwrap();
  assert!(!emitter.has_hooks(BridgeEvent::NAME));
}
