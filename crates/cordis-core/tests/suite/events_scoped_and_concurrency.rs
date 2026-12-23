use crate::common::noop_component;
use crate::define_event;
use cordis_core::{
  AsyncCascadeMode, AsyncMode, CascadeMode, Component, Context, CoreError, CoreErrorKind, EffectOutput, EventKey, EventOptions, FiberErrorCode, FiberOptions, FiberState, Inject, Scope, SyncMode,
};
#[cfg(feature = "raw-events")]
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier as StdBarrier, Mutex};
use std::thread;
use std::time::Duration;
use tokio::sync::{Barrier, Notify};

// ---------------------------------------------------------------------------
// Scoped & async event dispatch
// ---------------------------------------------------------------------------

define_event!(SyncPing, "scoped/sync-ping", SyncMode, String);
define_event!(SyncBail, "scoped/sync-bail", SyncMode, i32, Option<String>);
define_event!(SyncCascade, "scoped/sync-cascade", CascadeMode, (), Vec<String>);
define_event!(AsyncCascade, "scoped/async-cascade", AsyncCascadeMode, (), Vec<String>);
define_event!(AsyncPing, "scoped/async-ping", AsyncMode, String);
define_event!(AsyncBail, "scoped/async-bail", AsyncMode, i32, Option<String>);

#[test]
fn scope_hears_hierarchy_and_context_propagation() {
  let root = Scope::root();
  let a = root.child();
  let b = root.child();
  let a1 = a.child();
  let a1_deep = a1.child();
  let b1 = b.child();

  for s in [&root, &a, &b, &a1, &a1_deep, &b1] {
    assert!(root.hears(s), "root must hear {s:?}");
  }

  assert!(a.hears(&a));
  assert!(a.hears(&a1));
  assert!(a.hears(&a1_deep));
  assert!(a1.hears(&a1));
  assert!(a1.hears(&a1_deep));

  assert!(!a.hears(&root));
  assert!(!a1.hears(&a));
  assert!(!a1.hears(&root));
  assert!(!a1_deep.hears(&a1));
  assert!(!a1_deep.hears(&a));

  assert!(!a.hears(&b));
  assert!(!b.hears(&a));
  assert!(!a.hears(&b1));
  assert!(!b.hears(&a1));
  assert!(!a1.hears(&b1));
  assert!(!b1.hears(&a1_deep));

  let ctx_root = Context::new();
  assert_eq!(ctx_root.scope(), Scope::root());
  assert_eq!(ctx_root.extend().scope(), ctx_root.scope());

  let ctx_a = ctx_root.with_child_scope();
  let ctx_b = ctx_root.with_child_scope();
  let ctx_a1 = ctx_a.with_child_scope();

  assert_eq!(ctx_a1.scope(), ctx_a1.extend().scope());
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

  tenant_b.emit::<SyncPing>(&"from-b".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-b", "b:from-b", "b_global:from-b"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(root.listener_count_of::<SyncPing>(), 6);

  log.lock().unwrap().clear();
  root.emit::<SyncPing>(&"from-root".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-root", "b_global:from-root"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(root.listener_count_of::<SyncPing>(), 6);

  log.lock().unwrap().clear();
  tenant_a_sub.emit::<SyncPing>(&"from-a-sub".into()).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["root:from-a-sub", "a:from-a-sub", "a_sub:from-a-sub", "b_global:from-a-sub"]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count_of::<SyncPing>(), 5);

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
  let reg = |ctx: &Context, tag: &'static str, opts: EventOptions| {
    let s = Arc::clone(&seen);
    ctx
      .on::<SyncPing, _>(
        move |_| {
          s.lock().unwrap().push(tag);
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
  assert_eq!(*seen.lock().unwrap(), vec!["a", "b-global"]);

  seen.lock().unwrap().clear();
  child_b.events().emit_with::<SyncPing>(&child_a, &"via-emitter".into()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["a", "b-global"]);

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

  let _b_a = child_a.once::<SyncBail, _>(|_| Ok(Some("a".into())), EventOptions::default()).unwrap();
  let _b_b = child_b.on::<SyncBail, _>(|_| Ok(Some("b".into())), EventOptions::default()).unwrap();

  assert_eq!(child_b.events().bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("b"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 2);
  assert_eq!(child_a.events().bail::<SyncBail, _>(&1).unwrap().as_deref(), Some("a"));
  assert_eq!(root.listener_count_of::<SyncBail>(), 1);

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
  assert_ne!(AsyncMode::Serial, AsyncMode::Parallel);
  assert_eq!(AsyncMode::default(), AsyncMode::Serial);

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  let order = Arc::new(Mutex::new(Vec::<String>::new()));
  let reg_async = |ctx: &Context, tag: &'static str, opts: EventOptions, once: bool| {
    let o = Arc::clone(&order);
    let cb = move |msg: Arc<String>| {
      let o = Arc::clone(&o);
      async move {
        o.lock().unwrap().push(format!("{tag}:{msg}"));
        Ok(())
      }
    };
    if once { ctx.once_async::<AsyncPing, _, _>(cb, opts).unwrap() } else { ctx.on_async::<AsyncPing, _, _>(cb, opts).unwrap() }
  };

  let d1 = reg_async(&child_a, "a-append", EventOptions::default(), false);
  let d2 = reg_async(&child_a, "a-prepend", EventOptions::prepend(), false);
  let _d_once = reg_async(&child_a, "a-once", EventOptions::default(), true);
  let d_global = reg_async(&child_b, "b-global", EventOptions::global(), false);

  child_b.emit_async::<AsyncPing>(Arc::new("from-b".into())).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["b-global:from-b"]);
  assert_eq!(root.listener_count_of::<AsyncPing>(), 4);

  order.lock().unwrap().clear();
  child_a.emit_async::<AsyncPing>(Arc::new("from-a".into())).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["a-prepend:from-a", "a-append:from-a", "a-once:from-a", "b-global:from-a"]);
  assert_eq!(root.listener_count_of::<AsyncPing>(), 3);

  d1.dispose().await.unwrap();
  d2.dispose().await.unwrap();
  d_global.dispose().await.unwrap();
  assert!(!root.has_hooks_of::<AsyncPing>());
  assert_eq!(root.listener_count_of::<AsyncPing>(), 0);

  let barrier = Arc::new(Barrier::new(2));
  let make_barrier_listener = || {
    let b = Arc::clone(&barrier);
    root
      .on_async::<AsyncPing, _, _>(
        move |_| {
          let b = Arc::clone(&b);
          async move {
            b.wait().await;
            Ok(())
          }
        },
        EventOptions::default(),
      )
      .unwrap()
  };
  let dp1 = make_barrier_listener();
  let dp2 = make_barrier_listener();
  root.emit_parallel::<AsyncPing>(Arc::new("go".into())).await.unwrap();
  dp1.dispose().await.unwrap();
  dp2.dispose().await.unwrap();

  let ok_hits = Arc::new(AtomicUsize::new(0));
  let d_create_panic = root.on_async::<AsyncPing, _, _>(|_| -> std::future::Ready<Result<(), CoreError>> { panic!("create-panic") }, EventOptions::default()).unwrap();
  let d_poll_panic = root.on_async::<AsyncPing, _, _>(|_| async { panic!("poll-panic") }, EventOptions::default()).unwrap();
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
  assert_eq!(root.listener_count_of::<AsyncBail>(), 2);

  bail_calls.lock().unwrap().clear();
  assert_eq!(root.bail_async::<AsyncBail, _>(Arc::new(2)).await.unwrap().as_deref(), Some("hit-2"));
  assert_eq!(*bail_calls.lock().unwrap(), vec!["first", "second-once"]);
  assert_eq!(root.listener_count_of::<AsyncBail>(), 1);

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
  define_event!(AsyncWireEvent, "scoped/async-wire", AsyncMode, WireMsg);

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

  let reg_raw = |ctx: &Context, target: &Arc<Mutex<Vec<u32>>>, opts: EventOptions| {
    let t = Arc::clone(target);
    ctx
      .events()
      .on_raw(
        AsyncWireEvent::NAME,
        move |bytes| {
          let m: WireMsg = cordis_core::decode_postcard(&bytes).map_err(|e| CoreError::custom(e.to_string()))?;
          t.lock().unwrap().push(m.n);
          Ok(())
        },
        opts,
      )
      .unwrap()
  };
  let _ra = reg_raw(&child_a, &raw_a_seen, EventOptions::default());
  let _rb = reg_raw(&child_b, &raw_b_seen, EventOptions::default());
  let _rg = reg_raw(&child_b, &raw_global_seen, EventOptions::global());

  child_a.emit_async::<AsyncWireEvent>(Arc::new(WireMsg { n: 1 })).await.unwrap();
  assert_eq!(*async_seen.lock().unwrap(), vec![1]);
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1]);
  assert!(raw_b_seen.lock().unwrap().is_empty());
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1]);

  child_a.emit_parallel::<AsyncWireEvent>(Arc::new(WireMsg { n: 2 })).await.unwrap();
  assert_eq!(*async_seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1, 2]);
  assert!(raw_b_seen.lock().unwrap().is_empty());
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1, 2]);

  let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&WireMsg { n: 3 }).unwrap());
  child_b.events().emit_raw(AsyncWireEvent::NAME, encoded).unwrap();
  assert_eq!(*raw_a_seen.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_b_seen.lock().unwrap(), vec![3]);
  assert_eq!(*raw_global_seen.lock().unwrap(), vec![1, 2, 3]);
}

// ---------------------------------------------------------------------------
// EventBus multithreaded concurrency under disposable churn
// ---------------------------------------------------------------------------

define_event!(ConcurrentSyncEvent, "concurrency/sync", SyncMode, u64);
define_event!(ConcurrentBailEvent, "concurrency/bail", SyncMode, u64, Option<u64>);
define_event!(ConcurrentCascadeEvent, "concurrency/cascade", CascadeMode, u64, u64);

#[test]
fn multithreaded_emit_bail_cascade_once_and_listener_count_under_disposable_churn() {
  let root = Context::new();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let once_hits = Arc::new(AtomicUsize::new(0));
  let once_registered = Arc::new(AtomicUsize::new(0));

  let sh = Arc::clone(&sync_hits);
  let _base_sync = root
    .on::<ConcurrentSyncEvent, _>(
      move |_| {
        sh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _base_bail = root.on::<ConcurrentBailEvent, _>(|v| Ok(Some(*v + 1)), EventOptions::default()).unwrap();
  let _base_cascade = root.events().on_cascade::<ConcurrentCascadeEvent, _>(|_p, next| Ok(next()? + 1), EventOptions::default()).unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(StdBarrier::new(6));
  let mut handles = Vec::with_capacity(5);

  for tid in 0..3usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      let mut iters = 0u64;
      loop {
        ctx.emit::<ConcurrentSyncEvent>(&iters).unwrap();
        let bailed = ctx.events().bail::<ConcurrentBailEvent, _>(&iters).unwrap();
        assert!(bailed.is_some(), "baseline bail listener must always respond");
        let cascaded = ctx.events().cascade::<ConcurrentCascadeEvent, _>(&iters, || Ok(iters)).unwrap();
        assert!(cascaded > iters, "baseline cascade layer must run");
        assert!(ctx.listener_count_of::<ConcurrentSyncEvent>() >= 1);
        assert!(ctx.events().listener_count(ConcurrentSyncEvent::NAME) >= 1);
        if tid == 0 {
          assert!(ctx.has_hooks_of::<ConcurrentBailEvent>());
        }
        iters += 1;
        if stop_c.load(Ordering::Acquire) {
          break;
        }
      }
      assert!(iters > 0);
    }));
  }

  for tid in 0..2usize {
    let ctx = root.clone();
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    let once_hits_c = Arc::clone(&once_hits);
    let once_reg_c = Arc::clone(&once_registered);
    handles.push(thread::spawn(move || {
      bar.wait();
      for i in 0..250usize {
        if stop_c.load(Ordering::Relaxed) {
          break;
        }
        let opts = if (i + tid) % 2 == 0 { EventOptions::prepend() } else { EventOptions::default() };
        let d_sync = ctx.on::<ConcurrentSyncEvent, _>(|_| Ok(()), opts).unwrap();
        let d_bail = ctx.on::<ConcurrentBailEvent, _>(|_| Ok(None), opts).unwrap();
        let d_casc = ctx.events().on_cascade::<ConcurrentCascadeEvent, _>(|_p, next| Ok(next()? + 10), opts).unwrap();

        let fired = Arc::new(AtomicUsize::new(0));
        let fired_cb = Arc::clone(&fired);
        let oh = Arc::clone(&once_hits_c);
        let d_once = ctx
          .once::<ConcurrentSyncEvent, _>(
            move |_| {
              let prev = fired_cb.fetch_add(1, Ordering::AcqRel);
              assert_eq!(prev, 0, "once listener fired more than once under concurrent emit");
              oh.fetch_add(1, Ordering::Relaxed);
              Ok(())
            },
            EventOptions::default(),
          )
          .unwrap();
        once_reg_c.fetch_add(1, Ordering::Relaxed);

        ctx.emit::<ConcurrentSyncEvent>(&(i as u64)).unwrap();

        d_sync.dispose_sync().unwrap();
        d_bail.dispose_sync().unwrap();
        d_casc.dispose_sync().unwrap();
        let _ = d_once.dispose_sync();
      }
    }));
  }

  barrier.wait();
  let writer2 = handles.pop().unwrap();
  let writer1 = handles.pop().unwrap();
  writer1.join().unwrap();
  writer2.join().unwrap();
  stop.store(true, Ordering::Release);
  for reader in handles {
    reader.join().unwrap();
  }

  assert!(sync_hits.load(Ordering::Relaxed) > 0);
  assert!(once_hits.load(Ordering::Relaxed) <= once_registered.load(Ordering::Relaxed));
  assert_eq!(root.listener_count_of::<ConcurrentSyncEvent>(), 1);
  assert_eq!(root.listener_count_of::<ConcurrentBailEvent>(), 1);
  assert_eq!(root.listener_count_of::<ConcurrentCascadeEvent>(), 1);
}

#[cfg(feature = "raw-events")]
#[test]
fn multithreaded_emit_raw_and_codec_registration_under_disposable_churn() {
  define_event!(RawPingEvent, "concurrency/raw-ping", SyncMode, u64);

  let root = Context::new();
  root.events().register_codec::<RawPingEvent>();

  let raw_hits = Arc::new(AtomicUsize::new(0));
  let typed_hits = Arc::new(AtomicUsize::new(0));

  let rh = Arc::clone(&raw_hits);
  let _base_raw = root
    .events()
    .on_raw(
      RawPingEvent::NAME,
      move |bytes| {
        let val: u64 = cordis_core::decode_postcard(&bytes).unwrap();
        assert_eq!(val, 42);
        rh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let th = Arc::clone(&typed_hits);
  let _base_typed = root
    .on::<RawPingEvent, _>(
      move |v| {
        assert_eq!(*v, 42);
        th.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let payload: Arc<[u8]> = cordis_core::encode_postcard(&42u64).unwrap().into();
  let stop = Arc::new(AtomicBool::new(false));
  let barrier = Arc::new(StdBarrier::new(4));
  let mut handles = Vec::with_capacity(3);

  for tid in 0..2usize {
    let ctx = root.clone();
    let payload_c = Arc::clone(&payload);
    let stop_c = Arc::clone(&stop);
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      loop {
        if tid == 0 {
          ctx.events().emit_raw(RawPingEvent::NAME, Arc::clone(&payload_c)).unwrap();
        } else {
          ctx.emit::<RawPingEvent>(&42u64).unwrap();
        }
        assert!(ctx.events().listener_count(RawPingEvent::NAME) >= 2);
        if stop_c.load(Ordering::Acquire) {
          break;
        }
      }
    }));
  }

  {
    let ctx = root.clone();
    let bar = Arc::clone(&barrier);
    handles.push(thread::spawn(move || {
      bar.wait();
      for i in 0..200usize {
        if i % 25 == 0 {
          ctx.events().register_codec::<RawPingEvent>();
        }
        let d_raw = ctx.events().on_raw(RawPingEvent::NAME, |_| Ok(()), EventOptions::prepend()).unwrap();
        let d_typed = ctx.on::<RawPingEvent, _>(|_| Ok(()), EventOptions::default()).unwrap();
        d_raw.dispose_sync().unwrap();
        d_typed.dispose_sync().unwrap();
      }
    }));
  }

  barrier.wait();
  let writer = handles.pop().unwrap();
  writer.join().unwrap();
  stop.store(true, Ordering::Release);
  for reader in handles {
    reader.join().unwrap();
  }

  assert!(raw_hits.load(Ordering::Relaxed) > 0);
  assert!(typed_hits.load(Ordering::Relaxed) > 0);
  assert_eq!(root.events().listener_count(RawPingEvent::NAME), 2);
}

// ---------------------------------------------------------------------------
// Lazy event snapshots & lazy fiber state
// ---------------------------------------------------------------------------

define_event!(BatchSyncEvent, "perf/batch-sync", SyncMode, u64);
define_event!(BatchAsyncEvent, "perf/batch-async", AsyncMode, u64);

#[test]
fn lazy_event_snapshots_1000_listeners_counts_prepend_and_once() {
  let root = Context::new();
  let fired = Arc::new(AtomicUsize::new(0));
  let mut disposables = Vec::with_capacity(1_000);

  for i in 0..1_000usize {
    let f = Arc::clone(&fired);
    let d = root
      .on::<BatchSyncEvent, _>(
        move |_| {
          f.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    disposables.push(d);
    if i == 0 || i == 499 || i == 999 {
      assert_eq!(root.listener_count_of::<BatchSyncEvent>(), i + 1);
      assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), i + 1);
      assert!(root.has_hooks_of::<BatchSyncEvent>());
      assert!(root.events().has_hooks(BatchSyncEvent::NAME));
    }
  }

  root.emit::<BatchSyncEvent>(&1).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 1_000);

  root.emit::<BatchSyncEvent>(&2).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 2_000);

  for d in disposables.drain(..500) {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 500);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 500);

  root.emit::<BatchSyncEvent>(&3).unwrap();
  assert_eq!(fired.load(Ordering::Relaxed), 2_500);

  for d in disposables {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 0);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 0);
  assert!(!root.has_hooks_of::<BatchSyncEvent>());
  assert!(!root.events().has_hooks(BatchSyncEvent::NAME));

  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let reg = |tag: &'static str, opts: EventOptions, once: bool| {
    let o = Arc::clone(&order);
    let cb = move |_: &u64| {
      o.lock().unwrap().push(tag);
      Ok(())
    };
    if once { root.once::<BatchSyncEvent, _>(cb, opts).unwrap() } else { root.on::<BatchSyncEvent, _>(cb, opts).unwrap() }
  };

  let d1 = reg("append-1", EventOptions::default(), false);
  let _d_once = reg("once-prepend", EventOptions::prepend(), true);
  let d3 = reg("prepend-2", EventOptions::prepend(), false);

  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 3);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 3);

  root.emit::<BatchSyncEvent>(&10).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["prepend-2", "once-prepend", "append-1"]);
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 2);
  assert_eq!(root.events().listener_count(BatchSyncEvent::NAME), 2);

  order.lock().unwrap().clear();
  root.emit::<BatchSyncEvent>(&11).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["prepend-2", "append-1"]);

  d1.dispose_sync().unwrap();
  d3.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<BatchSyncEvent>(), 0);
}

#[tokio::test]
async fn lazy_event_snapshots_once_async_self_removal() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));

  let h1 = Arc::clone(&hits);
  let _once_disp = root
    .events()
    .once_async::<BatchAsyncEvent, _, _>(
      move |_| {
        let h1 = Arc::clone(&h1);
        async move {
          h1.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  let h2 = Arc::clone(&hits);
  let persist_disp = root
    .events()
    .on_async::<BatchAsyncEvent, _, _>(
      move |_| {
        let h2 = Arc::clone(&h2);
        async move {
          h2.fetch_add(10, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 2);
  root.events().emit_async::<BatchAsyncEvent>(Arc::new(1)).await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 11);
  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 1);

  root.events().emit_async::<BatchAsyncEvent>(Arc::new(2)).await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 21);

  persist_disp.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<BatchAsyncEvent>(), 0);
}

#[cfg(feature = "raw-events")]
#[test]
fn lazy_event_snapshots_raw_events_emit_after_mutation() {
  define_event!(RawMutationEvent, "perf/raw-mutation", SyncMode, u64);

  let root = Context::new();
  root.events().register_codec::<RawMutationEvent>();

  let log = Arc::new(Mutex::new(Vec::<String>::new()));
  let reg_raw = |prefix: &'static str, opts: EventOptions| {
    let l = Arc::clone(&log);
    root
      .events()
      .on_raw(
        RawMutationEvent::NAME,
        move |bytes| {
          let v: u64 = cordis_core::decode_postcard(&bytes).unwrap();
          l.lock().unwrap().push(format!("{prefix}:{v}"));
          Ok(())
        },
        opts,
      )
      .unwrap()
  };

  let d_raw1 = reg_raw("raw1", EventOptions::default());
  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 1);
  let payload: Arc<[u8]> = cordis_core::encode_postcard(&7u64).unwrap().into();

  root.events().emit_raw(RawMutationEvent::NAME, Arc::clone(&payload)).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw1:7"]);

  let l2 = Arc::clone(&log);
  let d_typed = root
    .on::<RawMutationEvent, _>(
      move |v| {
        l2.lock().unwrap().push(format!("typed:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_raw2 = reg_raw("raw2", EventOptions::prepend());

  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 3);
  assert_eq!(root.listener_count_of::<RawMutationEvent>(), 3);

  log.lock().unwrap().clear();
  root.events().emit_raw(RawMutationEvent::NAME, Arc::clone(&payload)).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw2:7", "raw1:7", "typed:7"]);

  d_raw1.dispose_sync().unwrap();
  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 2);
  log.lock().unwrap().clear();
  root.emit::<RawMutationEvent>(&9).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["raw2:9", "typed:9"]);

  d_typed.dispose_sync().unwrap();
  d_raw2.dispose_sync().unwrap();
  assert_eq!(root.events().listener_count(RawMutationEvent::NAME), 0);
}

#[tokio::test]
async fn lazy_fiber_events_and_abort_signal_behave_correctly_on_demand() {
  let root = Context::new();

  let apply_runs = Arc::new(AtomicUsize::new(0));
  let ar = Arc::clone(&apply_runs);
  let light = root
    .use_component_with(
      Component::with_config::<u32, _>(move |_ctx, cfg| {
        ar.fetch_add(*cfg as usize, Ordering::SeqCst);
        Ok(EffectOutput::None)
      }),
      Arc::new(1u32),
      FiberOptions::default(),
    )
    .unwrap();
  light.await_active().await.unwrap();
  assert_eq!(apply_runs.load(Ordering::SeqCst), 1);

  light.update(Arc::new(5u32)).await.unwrap();
  assert_eq!(apply_runs.load(Ordering::SeqCst), 6);
  light.dispose().await.unwrap();
  assert_eq!(light.state(), FiberState::Disposed);
  assert!(light.signal().is_aborted(), "signal() after disposal must be already aborted");

  let aborted_count = Arc::new(AtomicUsize::new(0));
  let ac = Arc::clone(&aborted_count);
  let hook_seen = Arc::new(AtomicUsize::new(0));
  let hs = Arc::clone(&hook_seen);
  let hook_disp_slot = Arc::new(Mutex::new(None));
  let hds = Arc::clone(&hook_disp_slot);

  let rich = root
    .use_component_with(
      Component::with_config::<u32, _>(move |ctx, _cfg| {
        let sig = ctx.fiber().signal();
        assert!(!sig.is_aborted(), "signal() during apply must not be aborted");
        let ac = Arc::clone(&ac);
        sig.on_abort(move || {
          ac.fetch_add(1, Ordering::SeqCst);
        });
        let hs = Arc::clone(&hs);
        let d = ctx.fiber().on_update(move |cfg, _next| {
          let hs = Arc::clone(&hs);
          Box::pin(async move {
            hs.fetch_add(*cfg.downcast_ref::<u32>().unwrap() as usize, Ordering::SeqCst);
            Ok(())
          })
        })?;
        *hds.lock().unwrap() = Some(d);
        Ok(EffectOutput::None)
      })
      .with_name("RichLazyFiber"),
      Arc::new(10u32),
      FiberOptions::default(),
    )
    .unwrap();
  rich.await_active().await.unwrap();

  let active_sig = rich.signal();
  assert!(!active_sig.is_aborted());

  rich.update(Arc::new(20u32)).await.unwrap();
  assert_eq!(hook_seen.load(Ordering::SeqCst), 20);
  assert!(!active_sig.is_aborted());
  assert_eq!(aborted_count.load(Ordering::SeqCst), 0);

  hook_disp_slot.lock().unwrap().take().unwrap().dispose_sync().unwrap();
  rich.update(Arc::new(30u32)).await.unwrap();
  assert!(active_sig.is_aborted(), "previous generation signal must abort on restart");
  assert_eq!(aborted_count.load(Ordering::SeqCst), 1);

  let next_sig = rich.signal();
  assert!(!next_sig.is_aborted());
  rich.dispose().await.unwrap();
  assert!(next_sig.is_aborted(), "active signal must abort on dispose");
  assert_eq!(aborted_count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn sync_disposers_bypass_timeout_while_async_disposers_and_tasks_enforce_it() {
  let root = Context::new();
  let reported = Arc::new(Mutex::new(Vec::<CoreError>::new()));
  let rep_cb = Arc::clone(&reported);
  let _err_sub = root
    .components()
    .on_error(move |report| {
      rep_cb.lock().unwrap().push(report.error.clone());
      Ok(())
    })
    .unwrap();

  let sync_order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let so = Arc::clone(&sync_order);
  let sync_fiber = root
    .use_component_with(
      Component::new(move |ctx| {
        for i in 1..=3usize {
          let so = Arc::clone(&so);
          ctx.effect(
            move || {
              Ok(EffectOutput::sync(move || {
                so.lock().unwrap().push(i);
                if i == 2 {
                  return Err(CoreError::custom("sync-disposer-err"));
                }
                Ok(())
              }))
            },
            Some("sync-step"),
          )?;
        }
        Ok(EffectOutput::None)
      })
      .with_name("SyncOnlyFiber"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(10)) },
    )
    .unwrap();
  sync_fiber.await_active().await.unwrap();
  sync_fiber.dispose().await.unwrap();
  assert_eq!(*sync_order.lock().unwrap(), vec![3, 2, 1]);
  assert!(reported.lock().unwrap().iter().any(|e| e.to_string().contains("sync-disposer-err")));
  assert!(!reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "sync-only disposal must not emit timeout errors");

  reported.lock().unwrap().clear();
  let async_fiber = root
    .use_component_with(
      Component::new(|_| {
        Ok(EffectOutput::async_disposer(|| {
          Box::pin(async {
            std::future::pending::<()>().await;
            Ok(())
          })
        }))
      })
      .with_name("HungAsyncDisposer"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  async_fiber.await_active().await.unwrap();
  async_fiber.dispose().await.unwrap();
  assert_eq!(async_fiber.state(), FiberState::Disposed);
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "hung async disposer must enforce dispose_timeout");

  reported.lock().unwrap().clear();
  let task_fiber = root
    .use_component_with(
      Component::new(|ctx| {
        let fut = ctx.fiber().task(std::future::pending::<()>())?;
        tokio::spawn(fut);
        Ok(EffectOutput::None)
      })
      .with_name("HungTaskFiber"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  task_fiber.await_active().await.unwrap();
  task_fiber.dispose().await.unwrap();
  assert_eq!(task_fiber.state(), FiberState::Disposed);
  assert!(reported.lock().unwrap().iter().any(|e| matches!(e.kind(), CoreErrorKind::Fiber(fe) if fe.code == FiberErrorCode::Timeout)), "active Fiber::task must enforce dispose_timeout");

  reported.lock().unwrap().clear();
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let detached_ran = Arc::new(AtomicBool::new(false));
  let (en, rel, dr) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&detached_ran));
  let detached_fiber = root
    .use_component_with(
      Component::with_config_async::<(), _>(move |_ctx, _| {
        let (en, rel, dr) = (Arc::clone(&en), Arc::clone(&rel), Arc::clone(&dr));
        Box::pin(async move {
          en.notify_one();
          rel.notified().await;
          Ok(EffectOutput::sync(move || {
            dr.store(true, Ordering::SeqCst);
            Ok(())
          }))
        })
      })
      .with_name("DetachedSyncDisposer"),
      Arc::new(()),
      FiberOptions { apply_timeout: None, dispose_timeout: Some(Duration::from_millis(25)) },
    )
    .unwrap();
  entered.notified().await;
  let disp_fut = detached_fiber.dispose();
  tokio::pin!(disp_fut);
  tokio::select! {
    _ = &mut disp_fut => panic!("dispose should wait for apply"),
    _ = tokio::task::yield_now() => {}
  }
  release.notify_one();
  disp_fut.await.unwrap();
  assert!(detached_ran.load(Ordering::SeqCst), "detached sync disposer must run");
  assert!(reported.lock().unwrap().is_empty(), "unexpected errors: {:?}", reported.lock().unwrap());
}

#[tokio::test]
async fn replace_component_from_non_empty_inject_to_empty_inject_clears_deps_cleanly() {
  let root = Context::new();
  let v1 = noop_component("NeedsDep").with_inject(["dep_a"]);
  let v2 = noop_component("NoDeps").with_inject(Inject::empty());

  let fiber = root.use_component(v1.clone()).unwrap();
  assert_eq!(fiber.settle().await.state(), FiberState::Pending);

  let replaced = root.components().replace(&v1, v2.clone());
  assert_eq!(replaced.len(), 1);
  fiber.await_active().await.unwrap();
  assert_eq!(fiber.state(), FiberState::Active);

  let gen_before = fiber.generation();
  let dep_disp = root.provide_named("dep_a", Arc::new(1u32)).unwrap();
  root.flush().await;
  dep_disp.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(fiber.state(), FiberState::Active);
  assert_eq!(fiber.generation(), gen_before);
  fiber.dispose().await.unwrap();

  let dep_b = root.provide_named("dep_b", Arc::new(2u32)).unwrap();
  let v3 = noop_component("ActiveWithDep").with_inject(["dep_b"]);
  let v4 = noop_component("ActiveNoDeps");

  let fiber2 = root.use_component(v3.clone()).unwrap();
  fiber2.await_active().await.unwrap();
  root.components().replace(&v3, v4);
  fiber2.await_active().await.unwrap();

  let gen2 = fiber2.generation();
  dep_b.dispose().await.unwrap();
  root.flush().await;
  assert_eq!(fiber2.state(), FiberState::Active);
  assert_eq!(fiber2.generation(), gen2);
  fiber2.dispose().await.unwrap();
}
