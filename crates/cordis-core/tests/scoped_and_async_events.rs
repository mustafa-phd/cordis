use cordis_core::{AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Scope, SyncMode};
#[cfg(feature = "raw-events")]
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Barrier;

struct SyncPing;
impl EventKey for SyncPing {
  const NAME: &'static str = "scoped/sync-ping";
  type Mode = SyncMode;
  type Payload = String;
  type Output = ();
}

struct SyncBail;
impl EventKey for SyncBail {
  const NAME: &'static str = "scoped/sync-bail";
  type Mode = SyncMode;
  type Payload = i32;
  type Output = Option<String>;
}

struct SyncCascade;
impl EventKey for SyncCascade {
  const NAME: &'static str = "scoped/sync-cascade";
  type Mode = CascadeMode;
  type Payload = ();
  type Output = Vec<String>;
}

struct AsyncCascade;
impl EventKey for AsyncCascade {
  const NAME: &'static str = "scoped/async-cascade";
  type Mode = AsyncCascadeMode;
  type Payload = ();
  type Output = Vec<String>;
}

struct AsyncPing;
impl EventKey for AsyncPing {
  const NAME: &'static str = "scoped/async-ping";
  type Mode = AsyncMode;
  type Payload = String;
  type Output = ();
}

struct AsyncBail;
impl EventKey for AsyncBail {
  const NAME: &'static str = "scoped/async-bail";
  type Mode = AsyncMode;
  type Payload = i32;
  type Output = Option<String>;
}

#[test]
fn scope_hears_hierarchy_and_context_propagation() {
  let root = Scope::root();
  let a = root.child();
  let b = root.child();
  let a1 = a.child();
  let a1_deep = a1.child();
  let b1 = b.child();

  // Root hears every scope.
  for s in [&root, &a, &b, &a1, &a1_deep, &b1] {
    assert!(root.hears(s), "root must hear {s:?}");
  }

  // Self and ancestors hear descendants.
  assert!(a.hears(&a));
  assert!(a.hears(&a1));
  assert!(a.hears(&a1_deep));
  assert!(a1.hears(&a1));
  assert!(a1.hears(&a1_deep));

  // Child does NOT hear parent or root.
  assert!(!a.hears(&root));
  assert!(!a1.hears(&a));
  assert!(!a1.hears(&root));
  assert!(!a1_deep.hears(&a1));
  assert!(!a1_deep.hears(&a));

  // Siblings and cousins do NOT hear each other.
  assert!(!a.hears(&b));
  assert!(!b.hears(&a));
  assert!(!a.hears(&b1));
  assert!(!b.hears(&a1));
  assert!(!a1.hears(&b1));
  assert!(!b1.hears(&a1_deep));

  // Context::extend preserves scope, while with_child_scope derives a child scope.
  let ctx_root = Context::new();
  assert_eq!(ctx_root.scope(), Scope::root());
  let ctx_ext = ctx_root.extend();
  assert_eq!(ctx_ext.scope(), ctx_root.scope());

  let ctx_a = ctx_root.with_child_scope();
  let ctx_b = ctx_root.with_child_scope();
  let ctx_a1 = ctx_a.with_child_scope();
  let ctx_a1_ext = ctx_a1.extend();

  assert_eq!(ctx_a1.scope(), ctx_a1_ext.scope());
  assert!(ctx_root.scope().hears(&ctx_a1.scope()));
  assert!(ctx_a.scope().hears(&ctx_a1.scope()));
  assert!(!ctx_a.scope().hears(&ctx_b.scope()));
  assert!(!ctx_a1.scope().hears(&ctx_a.scope()));
}

#[test]
fn scoped_sync_emit_global_override_and_once_non_consumption() {
  let root = Context::new();
  let tenant_a = root.with_child_scope();
  let tenant_a_sub = tenant_a.with_child_scope();
  let tenant_b = root.with_child_scope();

  let log = Arc::new(Mutex::new(Vec::<String>::new()));
  let rec = |label: &'static str, ctx: &Context, opts: EventOptions| {
    let log = Arc::clone(&log);
    ctx
      .on::<SyncPing, _>(
        move |msg| {
          log.lock().unwrap().push(format!("{label}:{msg}"));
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

  // Out-of-scope `once` listener on tenant_a must NOT be consumed when tenant_b or root emits.
  let once_hits = Arc::new(AtomicUsize::new(0));
  let oh = Arc::clone(&once_hits);
  let _d_a_once = tenant_a
    .once::<SyncPing, _>(
      move |_| {
        oh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  // Emit from tenant_b: reaches root, b, b_global; skips a, a_sub, and does NOT consume a_once.
  tenant_b.emit::<SyncPing>(&"from-b".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-b", "b:from-b", "b_global:from-b"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(root.listener_count_of::<SyncPing>(), 6);

  // Emit from root: reaches root and b_global; does NOT leak down to a/a_sub/b or consume a_once.
  log.lock().unwrap().clear();
  root.emit::<SyncPing>(&"from-root".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-root", "b_global:from-root"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(root.listener_count_of::<SyncPing>(), 6);

  // Emit from tenant_a_sub: reaches root, a, a_sub, b_global, AND consumes a_once!
  log.lock().unwrap().clear();
  tenant_a_sub.emit::<SyncPing>(&"from-a-sub".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-a-sub", "a:from-a-sub", "a_sub:from-a-sub", "b_global:from-a-sub"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count_of::<SyncPing>(), 5);

  // Second emit from tenant_a does NOT fire a_once again.
  log.lock().unwrap().clear();
  tenant_a.emit::<SyncPing>(&"from-a".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-a", "a:from-a", "b_global:from-a"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn emit_with_routes_using_source_scope_and_rejects_foreign_root() {
  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  let seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let s1 = Arc::clone(&seen);
  let _da = child_a
    .on::<SyncPing, _>(
      move |_| {
        s1.lock().unwrap().push("a");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let s2 = Arc::clone(&seen);
  let _db = child_b
    .on::<SyncPing, _>(
      move |_| {
        s2.lock().unwrap().push("b");
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let s3 = Arc::clone(&seen);
  let _dg = child_b
    .on::<SyncPing, _>(
      move |_| {
        s3.lock().unwrap().push("b-global");
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();

  // Context::emit_with called on root with source = child_a delivers to child_a + global, NOT child_b.
  root.emit_with::<SyncPing>(&child_a, &"via-ctx".into()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["a", "b-global"]);

  // EventEmitter::emit_with called on child_b with source = child_a delivers to child_a + global.
  seen.lock().unwrap().clear();
  child_b.events().emit_with::<SyncPing>(&child_a, &"via-emitter".into()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["a", "b-global"]);

  // Foreign-root source is rejected on both Context and EventEmitter without invoking any listener.
  let foreign = Context::new();
  seen.lock().unwrap().clear();
  let err1 = root.emit_with::<SyncPing>(&foreign, &"bad".into()).unwrap_err();
  assert!(err1.to_string().contains("different root"), "got: {err1}");
  let err2 = child_a.events().emit_with::<SyncPing>(&foreign.with_child_scope(), &"bad".into()).unwrap_err();
  assert!(err2.to_string().contains("different root"), "got: {err2}");
  assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn scoped_bail_and_cascade_sync_and_async() {
  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  // Sync bail: child_a's listener does not intercept child_b's bail, and once on child_a isn't consumed.
  let _b_a = child_a.once::<SyncBail, _>(|_| Ok(Some("a".into())), EventOptions::default()).unwrap();
  let _b_b = child_b.on::<SyncBail, _>(|_| Ok(Some("b".into())), EventOptions::default()).unwrap();

  assert_eq!(child_b.events().bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("b"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 2);
  assert_eq!(child_a.events().bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("a"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 1);

  // Sync cascade: child_a layer runs for child_a, skipped for child_b; global layer runs for both.
  let _c_a = child_a
    .events()
    .on_cascade::<SyncCascade, _>(
      |_, next| {
        let mut v = vec!["a".into()];
        v.extend(next()?);
        Ok(v)
      },
      EventOptions::default(),
    )
    .unwrap();
  let _c_g = child_a
    .events()
    .on_cascade::<SyncCascade, _>(
      |_, next| {
        let mut v = vec!["global".into()];
        v.extend(next()?);
        Ok(v)
      },
      EventOptions::global(),
    )
    .unwrap();

  assert_eq!(child_b.events().cascade::<SyncCascade, _>(&(), || Ok(vec!["inner".into()])).unwrap(), vec!["global", "inner"]);
  assert_eq!(child_a.events().cascade::<SyncCascade, _>(&(), || Ok(vec!["inner".into()])).unwrap(), vec!["a", "global", "inner"]);

  // Async cascade: same scope filtering.
  let _ca_a = child_a
    .events()
    .on_cascade_async::<AsyncCascade, _>(
      |_, next| {
        Box::pin(async move {
          let mut v = vec!["async-a".into()];
          v.extend(next().await?);
          Ok(v)
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let _ca_g = child_a
    .events()
    .on_cascade_async::<AsyncCascade, _>(
      |_, next| {
        Box::pin(async move {
          let mut v = vec!["async-global".into()];
          v.extend(next().await?);
          Ok(v)
        })
      },
      EventOptions::global(),
    )
    .unwrap();

  assert_eq!(child_b.events().cascade_async::<AsyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["async-global", "inner"]);
  assert_eq!(child_a.events().cascade_async::<AsyncCascade, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["async-a", "async-global", "inner"]);
}

#[tokio::test]
async fn async_emit_serial_parallel_bail_once_panics_and_disposal() {
  // Confirm AsyncMode enum variants exist and are re-exported.
  assert_ne!(AsyncMode::Serial, AsyncMode::Parallel);
  assert_eq!(AsyncMode::default(), AsyncMode::Serial);

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  // 1. Serial emit_async respects prepend, scope, global, and once_async non-consumption.
  let order = Arc::new(Mutex::new(Vec::<String>::new()));
  let o1 = Arc::clone(&order);
  let d1 = child_a
    .on_async::<AsyncPing, _, _>(
      move |msg| {
        let o1 = Arc::clone(&o1);
        async move {
          o1.lock().unwrap().push(format!("a-append:{msg}"));
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let o2 = Arc::clone(&order);
  let d2 = child_a
    .on_async::<AsyncPing, _, _>(
      move |msg| {
        let o2 = Arc::clone(&o2);
        async move {
          o2.lock().unwrap().push(format!("a-prepend:{msg}"));
          Ok(())
        }
      },
      EventOptions::prepend(),
    )
    .unwrap();
  let o3 = Arc::clone(&order);
  let _d_once = child_a
    .once_async::<AsyncPing, _, _>(
      move |msg| {
        let o3 = Arc::clone(&o3);
        async move {
          o3.lock().unwrap().push(format!("a-once:{msg}"));
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let o4 = Arc::clone(&order);
  let d_global = child_b
    .on_async::<AsyncPing, _, _>(
      move |msg| {
        let o4 = Arc::clone(&o4);
        async move {
          o4.lock().unwrap().push(format!("b-global:{msg}"));
          Ok(())
        }
      },
      EventOptions::global(),
    )
    .unwrap();

  // Emit from child_b: only b-global runs; child_a's once_async is NOT consumed.
  child_b.emit_async::<AsyncPing>(Arc::new("from-b".into())).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b-global:from-b"]);
  assert_eq!(root.listener_count_of::<AsyncPing>(), 4);

  // Emit from child_a: runs in prepend -> append -> once -> global order and consumes once_async.
  order.lock().unwrap().clear();
  child_a.emit_async::<AsyncPing>(Arc::new("from-a".into())).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["a-prepend:from-a", "a-append:from-a", "a-once:from-a", "b-global:from-a"]);
  assert_eq!(root.listener_count_of::<AsyncPing>(), 3);

  d1.dispose().await.unwrap();
  d2.dispose().await.unwrap();
  d_global.dispose().await.unwrap();
  assert!(!root.has_hooks_of::<AsyncPing>());
  assert_eq!(root.listener_count_of::<AsyncPing>(), 0);

  // 2. Concurrent emit_parallel proven via a 2-party Barrier (would deadlock if serial!).
  let barrier = Arc::new(Barrier::new(2));
  let b1 = Arc::clone(&barrier);
  let dp1 = root
    .on_async::<AsyncPing, _, _>(
      move |_| {
        let b1 = Arc::clone(&b1);
        async move {
          b1.wait().await;
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let b2 = Arc::clone(&barrier);
  let dp2 = root
    .on_async::<AsyncPing, _, _>(
      move |_| {
        let b2 = Arc::clone(&b2);
        async move {
          b2.wait().await;
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  root.emit_parallel::<AsyncPing>(Arc::new("go".into())).await.unwrap();
  dp1.dispose().await.unwrap();
  dp2.dispose().await.unwrap();

  // 3. Async panic isolation (creation-time panic + poll-time panic + error aggregation).
  let ok_hits = Arc::new(AtomicUsize::new(0));
  let d_create_panic = root
    .on_async::<AsyncPing, _, _>(
      |_| -> std::future::Ready<Result<(), CoreError>> {
        panic!("create-panic");
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_poll_panic = root
    .on_async::<AsyncPing, _, _>(
      |_| async {
        panic!("poll-panic");
      },
      EventOptions::default(),
    )
    .unwrap();
  let oh = Arc::clone(&ok_hits);
  let d_ok = root
    .on_async::<AsyncPing, _, _>(
      move |_| {
        let oh = Arc::clone(&oh);
        async move {
          oh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  let agg_serial = root.emit_async::<AsyncPing>(Arc::new("p1".into())).await.unwrap_err();
  assert_eq!(agg_serial.errors.len(), 2);
  assert!(agg_serial.errors[0].contains("create-panic"), "got: {:?}", agg_serial.errors);
  assert!(agg_serial.errors[1].contains("poll-panic"), "got: {:?}", agg_serial.errors);
  assert_eq!(ok_hits.load(Ordering::SeqCst), 1);

  let agg_par = root.emit_parallel::<AsyncPing>(Arc::new("p2".into())).await.unwrap_err();
  assert_eq!(agg_par.errors.len(), 2);
  assert_eq!(ok_hits.load(Ordering::SeqCst), 2);

  d_create_panic.dispose().await.unwrap();
  d_poll_panic.dispose().await.unwrap();
  d_ok.dispose().await.unwrap();

  // 4. bail_async awaits serially and short-circuits on first Some(R) without invoking subsequent listeners.
  let bail_calls = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let bc1 = Arc::clone(&bail_calls);
  let _db1 = root
    .on_async::<AsyncBail, _, _>(
      move |v| {
        let bc1 = Arc::clone(&bc1);
        async move {
          bc1.lock().unwrap().push("first");
          Ok((*v == 1).then(|| "hit-1".into()))
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let bc2 = Arc::clone(&bail_calls);
  let _db2 = root
    .once_async::<AsyncBail, _, _>(
      move |v| {
        let bc2 = Arc::clone(&bc2);
        async move {
          bc2.lock().unwrap().push("second-once");
          Ok((*v == 2).then(|| "hit-2".into()))
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.bail_async::<AsyncBail, _>(Arc::new(1)).await.unwrap().as_deref(), Some("hit-1"));
  assert_eq!(*bail_calls.lock().unwrap(), vec!["first"]);
  // Second once_async listener must NOT have been claimed when first short-circuited.
  assert_eq!(root.listener_count_of::<AsyncBail>(), 2);

  bail_calls.lock().unwrap().clear();
  assert_eq!(root.bail_async::<AsyncBail, _>(Arc::new(2)).await.unwrap().as_deref(), Some("hit-2"));
  assert_eq!(*bail_calls.lock().unwrap(), vec!["first", "second-once"]);
  assert_eq!(root.listener_count_of::<AsyncBail>(), 1);

  // 5. Fiber disposal automatically cleans up async listeners.
  let fiber_hits = Arc::new(AtomicUsize::new(0));
  let fh = Arc::clone(&fiber_hits);
  let fiber = root
    .use_component(Component::new(move |c| {
      let fh = Arc::clone(&fh);
      c.on_async::<AsyncPing, _, _>(
        move |_| {
          let fh = Arc::clone(&fh);
          async move {
            fh.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }
        },
        EventOptions::default(),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  assert!(root.has_hooks_of::<AsyncPing>());
  assert_eq!(root.events().listener_count_of::<AsyncPing>(), 1);
  root.emit_async::<AsyncPing>(Arc::new("alive".into())).await.unwrap();
  assert_eq!(fiber_hits.load(Ordering::SeqCst), 1);

  fiber.dispose().await.unwrap();
  assert!(!root.has_hooks_of::<AsyncPing>());
  assert_eq!(root.events().listener_count_of::<AsyncPing>(), 0);
  root.emit_async::<AsyncPing>(Arc::new("dead".into())).await.unwrap();
  assert_eq!(fiber_hits.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "raw-events")]
#[tokio::test]
async fn raw_events_interop_with_scopes_and_async_dispatch() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct WireMsg {
    n: u32,
  }
  struct AsyncWireEvent;
  impl EventKey for AsyncWireEvent {
    const NAME: &'static str = "scoped/async-wire";
    type Mode = AsyncMode;
    type Payload = WireMsg;
    type Output = ();
  }

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();
  root.events().register_codec::<AsyncWireEvent>();

  let async_seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let raw_a_seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let raw_b_seen = Arc::new(Mutex::new(Vec::<u32>::new()));
  let raw_global_seen = Arc::new(Mutex::new(Vec::<u32>::new()));

  let s1 = Arc::clone(&async_seen);
  let _da = child_a
    .on_async::<AsyncWireEvent, _, _>(
      move |m| {
        let s1 = Arc::clone(&s1);
        async move {
          s1.lock().unwrap().push(m.n);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let s2 = Arc::clone(&raw_a_seen);
  let _ra = child_a
    .events()
    .on_raw(
      AsyncWireEvent::NAME,
      move |bytes| {
        let m: WireMsg = cordis_core::decode_postcard(&bytes).map_err(|e| CoreError::custom(e.to_string()))?;
        s2.lock().unwrap().push(m.n);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let s3 = Arc::clone(&raw_b_seen);
  let _rb = child_b
    .events()
    .on_raw(
      AsyncWireEvent::NAME,
      move |bytes| {
        let m: WireMsg = cordis_core::decode_postcard(&bytes).map_err(|e| CoreError::custom(e.to_string()))?;
        s3.lock().unwrap().push(m.n);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let s4 = Arc::clone(&raw_global_seen);
  let _rg = child_b
    .events()
    .on_raw(
      AsyncWireEvent::NAME,
      move |bytes| {
        let m: WireMsg = cordis_core::decode_postcard(&bytes).map_err(|e| CoreError::custom(e.to_string()))?;
        s4.lock().unwrap().push(m.n);
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();

  // emit_async from child_a reaches child_a async + child_a raw + global raw, skips child_b raw.
  child_a.emit_async::<AsyncWireEvent>(Arc::new(WireMsg { n: 1 })).await.unwrap();
  assert_eq!(*async_seen.lock().unwrap(), vec![1]);
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1]);
  assert!(raw_b_seen.lock().unwrap().is_empty());
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1]);

  // emit_parallel from child_a does the same concurrently.
  child_a.emit_parallel::<AsyncWireEvent>(Arc::new(WireMsg { n: 2 })).await.unwrap();
  assert_eq!(*async_seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1, 2]);
  assert!(raw_b_seen.lock().unwrap().is_empty());
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1, 2]);

  // emit_raw from child_b reaches child_b raw + global raw, skips child_a raw.
  let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&WireMsg { n: 3 }).unwrap());
  child_b.events().emit_raw(AsyncWireEvent::NAME, encoded).unwrap();
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_b_seen.lock().unwrap(), vec![3]);
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1, 2, 3]);
}
