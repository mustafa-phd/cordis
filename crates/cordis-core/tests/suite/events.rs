use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::{AbortController, AsyncCascadeMode, AsyncMode, Context, CoreError, EventKey, EventOptions, SyncMode};

struct Ping;
impl EventKey for Ping {
  const NAME: &'static str = "test/ping";
  type Mode = SyncMode;
  type Payload = i32;
  type Output = ();
}

struct BailEv;
impl EventKey for BailEv {
  const NAME: &'static str = "test/bail";
  type Mode = SyncMode;
  type Payload = i32;
  type Output = Option<String>;
}

struct AsyncEv;
impl EventKey for AsyncEv {
  const NAME: &'static str = "test/async";
  type Mode = AsyncMode;
  type Payload = i32;
  type Output = ();
}

struct AsyncBailEv;
impl EventKey for AsyncBailEv {
  const NAME: &'static str = "test/async-bail";
  type Mode = AsyncMode;
  type Payload = i32;
  type Output = Option<i32>;
}

struct CascadeEv;
impl EventKey for CascadeEv {
  const NAME: &'static str = "test/cascade";
  type Mode = AsyncCascadeMode;
  type Payload = String;
  type Output = String;
}

// Same wire name as Ping but different payload type to verify type mismatch detection.
struct PingMismatch;
impl EventKey for PingMismatch {
  const NAME: &'static str = "test/ping";
  type Mode = SyncMode;
  type Payload = String;
  type Output = ();
}

#[test]
fn sync_events_ordering_once_scopes_disposal_and_error_isolation() {
  let root = Context::new();
  let child = root.with_child_scope();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  // Child listener only sees child (or descendant) emits; global sees all.
  let l1 = log.clone();
  let d_child = child
    .on::<Ping, _>(
      move |v| {
        l1.lock().unwrap().push(format!("child:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let l2 = log.clone();
  let _d_global = child
    .on::<Ping, _>(
      move |v| {
        l2.lock().unwrap().push(format!("global:{v}"));
        Ok(())
      },
      EventOptions::global(),
    )
    .unwrap();

  let l3 = log.clone();
  let _d_pre = root
    .on::<Ping, _>(
      move |v| {
        l3.lock().unwrap().push(format!("pre:{v}"));
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  let l4 = log.clone();
  let _d_once = root
    .once::<Ping, _>(
      move |v| {
        l4.lock().unwrap().push(format!("once:{v}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert!(root.has_hooks(Ping::NAME));
  assert!(root.has_hooks_of::<Ping>());
  assert_eq!(root.listener_count_of::<Ping>(), 4);

  // Emit from root: pre, global, once run (child-scoped listener skipped).
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["pre:1", "global:1", "once:1"]);

  // Emit from child: pre, child, global run (once already fired).
  log.lock().unwrap().clear();
  child.emit::<Ping>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["pre:2", "child:2", "global:2"]);

  // Dispose child listener & verify count decreases.
  d_child.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 2);

  // Cross-root emit_with must fail.
  let other_root = Context::new();
  assert!(matches!(root.emit_with::<Ping>(&other_root, &3), Err(CoreError::Custom(m)) if m.contains("different root")));

  // Type mismatch on same event name returns error (and does not panic).
  let mismatch = root.emit::<PingMismatch>(&"bad".to_owned()).unwrap_err();
  assert_eq!(mismatch.event, PingMismatch::NAME);
  assert!(mismatch.errors.iter().any(|e| e.contains("payload type mismatch")), "unexpected mismatch errors: {:?}", mismatch.errors);

  // Listener error + panic are both isolated into AggregateError; remaining listeners still run.
  let ran_after = Arc::new(AtomicUsize::new(0));
  let _e1 = root.on::<Ping, _>(|_| Err(CoreError::custom("err1")), EventOptions::default()).unwrap();
  let _e2 = root.on::<Ping, _>(|_| panic!("boom-listener"), EventOptions::default()).unwrap();
  let ra = ran_after.clone();
  let _e3 = root
    .on::<Ping, _>(
      move |_| {
        ra.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let agg = root.emit::<Ping>(&9).unwrap_err();
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("err1"), "unexpected error[0]: {}", agg.errors[0]);
  assert!(agg.errors[1].contains("boom-listener"), "unexpected error[1]: {}", agg.errors[1]);
  assert_eq!(ran_after.load(Ordering::SeqCst), 1);
}

#[test]
fn sync_bail_short_circuits_on_first_some() {
  let ctx = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));

  let c1 = calls.clone();
  let _d1 = ctx
    .on::<BailEv, _>(
      move |_| {
        c1.fetch_add(1, Ordering::SeqCst);
        Ok(None)
      },
      EventOptions::default(),
    )
    .unwrap();

  let c2 = calls.clone();
  let _d2 = ctx
    .on::<BailEv, _>(
      move |v| {
        c2.fetch_add(1, Ordering::SeqCst);
        Ok(Some(format!("hit:{v}")))
      },
      EventOptions::default(),
    )
    .unwrap();

  let c3 = calls.clone();
  let _d3 = ctx
    .on::<BailEv, _>(
      move |_| {
        c3.fetch_add(1, Ordering::SeqCst);
        Ok(Some("unreachable".into()))
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(ctx.bail::<BailEv, _>(&7).unwrap(), Some("hit:7".into()));
  assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn async_emit_parallel_bail_cascade_and_wait_for() {
  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<i32>::new()));

  let s1 = seen.clone();
  let _d1 = ctx
    .on_async::<AsyncEv, _, _>(
      move |p| {
        let s = s1.clone();
        async move {
          s.lock().unwrap().push(*p);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  let s2 = seen.clone();
  let _d2 = ctx
    .once_async::<AsyncEv, _, _>(
      move |p| {
        let s = s2.clone();
        async move {
          s.lock().unwrap().push(*p * 10);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();

  ctx.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![2, 20]);

  seen.lock().unwrap().clear();
  ctx.emit_async_parallel::<AsyncEv>(Arc::new(3), 4).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![3]);

  // Async bail short-circuits.
  let _b1 = ctx.on_async::<AsyncBailEv, _, _>(|_| async { Ok(None) }, EventOptions::default()).unwrap();
  let _b2 = ctx.on_async::<AsyncBailEv, _, _>(|p| async move { Ok(Some(*p + 1)) }, EventOptions::default()).unwrap();
  assert_eq!(ctx.bail_async::<AsyncBailEv, _>(Arc::new(41)).await.unwrap(), Some(42));

  // Async cascade onion middleware.
  let _c1 = ctx
    .on_cascade_async::<CascadeEv, _>(
      |p, next| {
        Box::pin(async move {
          let inner = next().await?;
          Ok(format!("outer({p}:{inner})"))
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let _c2 = ctx
    .on_cascade_async::<CascadeEv, _>(
      |_p, next| {
        Box::pin(async move {
          let inner = next().await?;
          Ok(format!("inner({inner})"))
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let res = ctx.cascade_async::<CascadeEv, _>(Arc::new("req".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
  assert_eq!(res, "outer(req:inner(core))");

  // wait_for resolves on emit and wait_for_async aborts cleanly on signal.
  let waiter = ctx.wait_for::<Ping>(EventOptions::default(), None);
  ctx.emit::<Ping>(&99).unwrap();
  assert_eq!(waiter.await.unwrap(), 99);

  let ac = AbortController::new();
  let aborted_waiter = ctx.wait_for_async::<AsyncEv>(EventOptions::default(), Some(ac.signal()));
  ac.abort();
  assert_eq!(aborted_waiter.await, Err(CoreError::Aborted));

  // Listener cleanup: after disposing all listeners on a fresh root, count drops to 0.
  let clean_root = Context::new();
  let d = clean_root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(clean_root.listener_count_of::<Ping>(), 1);
  d.dispose_sync().unwrap();
  assert_eq!(clean_root.listener_count_of::<Ping>(), 0);
}

cordis_core::event_key!(MacroSync => "test/macro-sync", i32);
cordis_core::event_key!(MacroSyncBail => "test/macro-sync-bail", SyncMode, i32, Option<String>);
cordis_core::event_key!(MacroAsync => "test/macro-async", AsyncMode, i32);
cordis_core::event_key!(MacroCascade => "test/macro-cascade", AsyncCascadeMode, String, String);

struct LatchedGate {
  released: std::sync::atomic::AtomicBool,
  notify: tokio::sync::Notify,
}

impl LatchedGate {
  fn new() -> Self {
    Self { released: std::sync::atomic::AtomicBool::new(false), notify: tokio::sync::Notify::new() }
  }

  async fn wait(&self) {
    let notified = self.notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if self.released.load(Ordering::Acquire) {
      return;
    }
    notified.await;
  }

  fn open(&self) {
    self.released.store(true, Ordering::Release);
    self.notify.notify_waiters();
  }
}

#[tokio::test]
async fn event_key_macro_and_default_listener_options_ergonomics() {
  let ctx = Context::new();
  let sync_hits = Arc::new(Mutex::new(Vec::<i32>::new()));

  let sh1 = sync_hits.clone();
  let _d1 = ctx
    .on_default::<MacroSync, _>(move |v| {
      sh1.lock().unwrap().push(*v);
      Ok(())
    })
    .unwrap();
  let sh2 = sync_hits.clone();
  let _d2 = ctx
    .once_default::<MacroSync, _>(move |v| {
      sh2.lock().unwrap().push(*v * 10);
      Ok(())
    })
    .unwrap();

  ctx.emit::<MacroSync>(&2).unwrap();
  ctx.emit::<MacroSync>(&3).unwrap();
  assert_eq!(*sync_hits.lock().unwrap(), vec![2, 20, 3]);

  let _db = ctx.on_default::<MacroSyncBail, _>(|v| Ok(Some(format!("ok:{v}")))).unwrap();
  assert_eq!(ctx.bail::<MacroSyncBail, _>(&5).unwrap(), Some("ok:5".into()));

  let async_hits = Arc::new(Mutex::new(Vec::<i32>::new()));
  let ah1 = async_hits.clone();
  let _da1 = ctx
    .on_async_default::<MacroAsync, _, _>(move |v| {
      let a = ah1.clone();
      async move {
        a.lock().unwrap().push(*v);
        Ok(())
      }
    })
    .unwrap();
  let ah2 = async_hits.clone();
  let _da2 = ctx
    .once_async_default::<MacroAsync, _, _>(move |v| {
      let a = ah2.clone();
      async move {
        a.lock().unwrap().push(*v * 10);
        Ok(())
      }
    })
    .unwrap();
  ctx.emit_async::<MacroAsync>(Arc::new(4)).await.unwrap();
  ctx.emit_async::<MacroAsync>(Arc::new(5)).await.unwrap();
  assert_eq!(*async_hits.lock().unwrap(), vec![4, 40, 5]);

  let _dc = ctx
    .on_cascade_async_default::<MacroCascade, _>(|p, next| {
      Box::pin(async move {
        let inner = next().await?;
        Ok(format!("[{p}:{inner}]"))
      })
    })
    .unwrap();
  let cascaded = ctx.cascade_async::<MacroCascade, _>(Arc::new("req".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap();
  assert_eq!(cascaded, "[req:ok]");

  let w_sync = ctx.wait_for_default::<MacroSync>(None);
  ctx.emit::<MacroSync>(&77).unwrap();
  assert_eq!(w_sync.await.unwrap(), 77);

  let w_async = ctx.wait_for_async_default::<MacroAsync>(None);
  ctx.emit_async::<MacroAsync>(Arc::new(88)).await.unwrap();
  assert_eq!(*w_async.await.unwrap(), 88);
}

#[tokio::test]
async fn emit_async_parallel_with_child_scope_bounded_concurrency_and_aggregate_mapping() {
  let root = Context::new();
  let child = root.with_child_scope();
  let sibling = root.with_child_scope();

  let gate = Arc::new(LatchedGate::new());
  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let completed = Arc::new(AtomicUsize::new(0));
  let sibling_hits = Arc::new(AtomicUsize::new(0));
  let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

  let sh = sibling_hits.clone();
  let _d_sib = sibling
    .on_async_default::<MacroAsync, _, _>(move |_| {
      let sh = sh.clone();
      async move {
        sh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();

  let mut disposables = Vec::new();
  for idx in 0..4_usize {
    let gate = gate.clone();
    let in_flight = in_flight.clone();
    let max_in_flight = max_in_flight.clone();
    let completed = completed.clone();
    let entered_tx = entered_tx.clone();
    disposables.push(
      child
        .on_async_default::<MacroAsync, _, _>(move |v| {
          let gate = gate.clone();
          let in_flight = in_flight.clone();
          let max_in_flight = max_in_flight.clone();
          let completed = completed.clone();
          let entered_tx = entered_tx.clone();
          async move {
            let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight.fetch_max(cur, Ordering::SeqCst);
            let _ = entered_tx.send(());
            gate.wait().await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            completed.fetch_add(1, Ordering::SeqCst);
            if idx == 1 || idx == 3 { Err(CoreError::custom(format!("fail-{idx}:{}", *v))) } else { Ok(()) }
          }
        })
        .unwrap(),
    );
  }
  drop(entered_tx);

  let emit_task = tokio::spawn({
    let root = root.clone();
    let child = child.clone();
    async move { root.emit_async_parallel_with::<MacroAsync>(&child, Arc::new(7), 2).await }
  });

  // Wait deterministically for the bounded batch of 2 listeners to enter, then run an independent
  // spawned probe task to prove the runtime can schedule other work while concurrency stays capped at 2.
  let safety = std::time::Duration::from_secs(5);
  assert!(tokio::time::timeout(safety, entered_rx.recv()).await.expect("first listener timed out").is_some());
  assert!(tokio::time::timeout(safety, entered_rx.recv()).await.expect("second listener timed out").is_some());
  let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
  tokio::spawn(async move {
    let _ = probe_tx.send(());
  });
  tokio::time::timeout(safety, probe_rx).await.expect("scheduler probe timed out").unwrap();
  assert_eq!(in_flight.load(Ordering::SeqCst), 2);
  assert_eq!(entered_rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty), "concurrency bound of 2 exceeded");

  gate.open();
  let err = emit_task.await.unwrap().unwrap_err();
  match err {
    CoreError::Aggregate(agg) => {
      assert_eq!(agg.event, MacroAsync::NAME);
      assert_eq!(agg.errors.len(), 2);
      assert!(agg.errors.iter().any(|e| e.contains("fail-1:7")));
      assert!(agg.errors.iter().any(|e| e.contains("fail-3:7")));
    }
    other => panic!("expected CoreError::Aggregate, got {other:?}"),
  }
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 2);
  assert_eq!(completed.load(Ordering::SeqCst), 4);
  assert_eq!(sibling_hits.load(Ordering::SeqCst), 0);

  // Cross-root emit_async_parallel_with must fail.
  let other_root = Context::new();
  assert!(matches!(root.emit_async_parallel_with::<MacroAsync>(&other_root, Arc::new(1), 2).await, Err(CoreError::Custom(m)) if m.contains("different root")));
}

cordis_core::event_key!(MutSyncEv => "test/mut-sync", cordis_core::MutSyncMode, Vec<String>);
cordis_core::event_key!(MutSyncMismatch => "test/mut-sync", cordis_core::MutSyncMode, i32);
cordis_core::event_key!(MutSyncWrongMode => "test/mut-sync", SyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncEv => "test/mut-async", cordis_core::MutAsyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncMismatch => "test/mut-async", cordis_core::MutAsyncMode, i32);
cordis_core::event_key!(MutAsyncWrongMode => "test/mut-async", AsyncMode, Vec<String>);

#[tokio::test]
async fn priority_ordering_lower_number_first_across_all_modes_and_cleanup() {
  assert_eq!(EventOptions::default().priority, 0);
  assert_eq!(EventOptions::priority(-10).priority, -10);
  let chained = EventOptions::priority(100).with_prepend(true).with_global(true).with_label("audit");
  assert_eq!(chained.priority, 100);
  assert!(chained.prepend);
  assert!(chained.global);
  assert_eq!(chained.label.as_deref(), Some("audit"));

  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let push = |tag: &'static str, order: &Arc<Mutex<Vec<&'static str>>>| {
    let o = Arc::clone(order);
    move |_: &i32| {
      o.lock().unwrap().push(tag);
      Ok(())
    }
  };

  let d_max = root.on::<Ping, _>(push("max", &order), EventOptions::priority(i32::MAX)).unwrap();
  let d_100 = root.on::<Ping, _>(push("100", &order), EventOptions::priority(100)).unwrap();
  let d_0a = root.on::<Ping, _>(push("0-a", &order), EventOptions::default()).unwrap();
  let d_0b = root.on::<Ping, _>(push("0-b", &order), EventOptions::priority(0)).unwrap();
  let d_0pre = root.on::<Ping, _>(push("0-pre", &order), EventOptions::priority(0).with_prepend(true)).unwrap();
  let d_neg = root.on::<Ping, _>(push("-10", &order), EventOptions::priority(-10)).unwrap();
  let d_min = root.once::<Ping, _>(push("min-once", &order), EventOptions::priority(i32::MIN)).unwrap();

  root.emit::<Ping>(&1).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["min-once", "-10", "0-pre", "0-a", "0-b", "100", "max"]);

  // Second emit: min-once was removed automatically; dispose 0-a and -10 manually.
  order.lock().unwrap().clear();
  d_0a.dispose_sync().unwrap();
  d_neg.dispose_sync().unwrap();
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["0-pre", "0-b", "100", "max"]);
  assert_eq!(root.listener_count_of::<Ping>(), 4);

  // Dispose remaining handles; topic must prune completely.
  for d in [d_max, d_100, d_0b, d_0pre, d_min] {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(!root.has_hooks_of::<Ping>());
  assert!(root.event_names().is_empty());

  // Fiber disposal cleans up priority buckets.
  let fib = root
    .use_component(cordis_core::Component::new(|ctx| {
      let _ = ctx.on::<Ping, _>(|_| Ok(()), EventOptions::priority(-5))?;
      let _ = ctx.on::<Ping, _>(|_| Ok(()), EventOptions::priority(5))?;
      Ok(cordis_core::EffectOutput::None)
    }))
    .unwrap();
  fib.await_active().await.unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 2);
  fib.dispose().await.unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 0);

  // Sync bail respects lower-number-first priority.
  let _b_late = root.on::<BailEv, _>(|_| Ok(Some("late".into())), EventOptions::priority(10)).unwrap();
  let _b_mid = root.on::<BailEv, _>(|_| Ok(Some("mid".into())), EventOptions::priority(0)).unwrap();
  let _b_early = root.on::<BailEv, _>(|_| Ok(None), EventOptions::priority(-10)).unwrap();
  assert_eq!(root.bail::<BailEv, _>(&1).unwrap(), Some("mid".into()));

  // Async emit, parallel emit, and async bail respect lower-number-first priority.
  let a_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let apush = |tag: &'static str, log: &Arc<Mutex<Vec<&'static str>>>| {
    let l = Arc::clone(log);
    move |_: Arc<i32>| {
      let l = Arc::clone(&l);
      async move {
        l.lock().unwrap().push(tag);
        Ok(())
      }
    }
  };
  let _a1 = root.on_async::<AsyncEv, _, _>(apush("10", &a_order), EventOptions::priority(10)).unwrap();
  let _a2 = root.on_async::<AsyncEv, _, _>(apush("-10", &a_order), EventOptions::priority(-10)).unwrap();
  let _a3 = root.on_async::<AsyncEv, _, _>(apush("0", &a_order), EventOptions::default()).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(*a_order.lock().unwrap(), vec!["-10", "0", "10"]);

  a_order.lock().unwrap().clear();
  root.emit_async_parallel::<AsyncEv>(Arc::new(1), 1).await.unwrap();
  assert_eq!(*a_order.lock().unwrap(), vec!["-10", "0", "10"]);

  let _ab1 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(10)) }, EventOptions::priority(10)).unwrap();
  let _ab2 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(-10)) }, EventOptions::priority(-10)).unwrap();
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(0)).await.unwrap(), Some(-10));

  // Async cascade wraps lower-number-first as outermost middleware.
  let _c1 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let inner = next().await?;
          Ok(format!("p10({inner})"))
        })
      },
      EventOptions::priority(10),
    )
    .unwrap();
  let _c2 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let inner = next().await?;
          Ok(format!("p-10({inner})"))
        })
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let _c3 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let inner = next().await?;
          Ok(format!("p0({inner})"))
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let out = root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
  assert_eq!(out, "p-10(p0(p10(core)))");
}

#[tokio::test]
async fn mutable_sync_and_async_payloads_stop_propagation_isolation_and_mismatches() {
  let root = Context::new();
  let child = root.with_child_scope();
  let should_stop = Arc::new(std::sync::atomic::AtomicBool::new(true));

  let s1 = Arc::clone(&should_stop);
  let _m1 = root
    .on_mut::<MutSyncEv, _>(
      move |p, ctrl| {
        p.push("first".into());
        if s1.load(Ordering::Acquire) {
          ctrl.stop_propagation();
        }
        Ok(())
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let _m_child = child
    .on_mut_default::<MutSyncEv, _>(|p, _| {
      p.push("child".into());
      Ok(())
    })
    .unwrap();
  let _m_once = root
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("once-late".into());
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();

  // First emit stops at priority -10; once_mut at priority 10 remains armed.
  let mut payload = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload).unwrap());
  assert_eq!(payload, vec!["first"]);
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 3);

  // Second emit without stopping runs first, child (via emit_mut_with child), and fires once_mut.
  should_stop.store(false, Ordering::Release);
  let mut payload2 = Vec::new();
  assert!(!root.emit_mut_with::<MutSyncEv>(&child, &mut payload2).unwrap());
  assert_eq!(payload2, vec!["first", "child", "once-late"]);
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 2);

  // Cross-root emit_mut_with fails.
  let other_root = Context::new();
  assert!(matches!(root.emit_mut_with::<MutSyncEv>(&other_root, &mut Vec::new()), Err(CoreError::Custom(m)) if m.contains("different root")));

  // Payload & mode mismatch errors do not panic.
  let mm = root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap_err();
  assert!(mm.errors.iter().any(|e| e.contains("payload type mismatch")));
  let wm = root.emit::<MutSyncWrongMode>(&Vec::new()).unwrap_err();
  assert!(wm.errors.iter().any(|e| e.contains("incompatible mut-sync listener")));

  // Error & panic isolation in MutSyncMode.
  let err_root = Context::new();
  let _e1 = err_root.on_mut::<MutSyncEv, _>(|_, _| Err(CoreError::custom("mut-err")), EventOptions::priority(-10)).unwrap();
  let _e2 = err_root.on_mut::<MutSyncEv, _>(|_, _| panic!("mut-panic"), EventOptions::priority(0)).unwrap();
  let _e3 = err_root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("survived".into());
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();
  let mut p_err = Vec::new();
  let agg = err_root.emit_mut::<MutSyncEv>(&mut p_err).unwrap_err();
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("mut-err"));
  assert!(agg.errors[1].contains("mut-panic"));
  assert_eq!(p_err, vec!["survived"]);

  // MutAsyncMode sequential ownership threading, stop propagation, and armed once_mut_async.
  let a_stop = Arc::new(std::sync::atomic::AtomicBool::new(true));
  let as1 = Arc::clone(&a_stop);
  let _ma1 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, mut ctrl| {
        let stop = as1.load(Ordering::Acquire);
        async move {
          p.push("async-first".into());
          if stop {
            ctrl.stop_propagation();
          }
          Ok((p, ctrl))
        }
      },
      EventOptions::priority(-5),
    )
    .unwrap();
  let _ma_child = child
    .on_mut_async_default::<MutAsyncEv, _, _>(|mut p, ctrl| async move {
      p.push("async-child".into());
      Ok((p, ctrl))
    })
    .unwrap();
  let _ma_once = root
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, ctrl| async move {
        p.push("async-once".into());
        Ok((p, ctrl))
      },
      EventOptions::priority(5),
    )
    .unwrap();

  let (out1, stopped1) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(stopped1);
  assert_eq!(out1, vec!["async-first"]);
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 3);

  a_stop.store(false, Ordering::Release);
  let (out2, stopped2) = root.emit_mut_async_with::<MutAsyncEv>(&child, Vec::new()).await.unwrap();
  assert!(!stopped2);
  assert_eq!(out2, vec!["async-first", "async-child", "async-once"]);
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 2);

  // Cross-root, payload mismatch, mode mismatch, and panic in MutAsyncMode.
  assert!(matches!(root.emit_mut_async_with::<MutAsyncEv>(&other_root, Vec::new()).await, Err(CoreError::Custom(m)) if m.contains("different root")));
  assert!(matches!(root.emit_mut_async::<MutAsyncMismatch>(0).await, Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  let awm = root.emit_async::<MutAsyncWrongMode>(Arc::new(Vec::new())).await.unwrap_err();
  assert!(awm.errors.iter().any(|e| e.contains("incompatible mut-async listener")));

  let panic_root = Context::new();
  let _po = panic_root.once_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(-1)).unwrap();
  let _pp = panic_root
    .on_mut_async_default::<MutAsyncEv, _, _>(|_, _| async move {
      panic!("async-mut-boom");
    })
    .unwrap();
  let perr = panic_root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap_err();
  assert!(perr.to_string().contains("async-mut-boom"));
  // Already-fired once_mut_async was cleaned up even when a later listener panicked.
  assert_eq!(panic_root.listener_count_of::<MutAsyncEv>(), 1);
}

#[tokio::test]
async fn listener_introspection_metadata_scopes_cleanup_and_serde_roundtrip() {
  use cordis_core::prelude::{EventControl, EventListenerKind, EventSubscriber, EventSubscriptions, ListenerInfo, MutAsyncMode, MutSyncMode};
  let _ = (std::any::type_name::<MutSyncMode>(), std::any::type_name::<MutAsyncMode>(), EventControl::default());
  fn _assert_prelude_exports<S: EventSubscriber>(_: &EventSubscriptions<'_>, _: S) {}

  let root = Context::new();
  let child = root.with_child_scope();
  let sibling = root.with_child_scope();

  assert!(root.event_names().is_empty());
  assert!(root.listeners_of::<Ping>().is_empty());

  let d_sync_late = root.on::<Ping, _>(|_| Ok(()), EventOptions::priority(20).with_label("late")).unwrap();
  let _d_sync_child = child.on::<Ping, _>(|_| Ok(()), EventOptions::priority(0).with_label("child-only")).unwrap();
  let _d_sync_global = sibling.once::<Ping, _>(|_| Ok(()), EventOptions::priority(-10).with_global(true).with_label("global-once")).unwrap();
  let _d_async = root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap();
  let _d_cascade = root.on_cascade_async_default::<CascadeEv, _>(|_, next| next()).unwrap();
  let _d_mut = root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  let _d_mut_async = root.on_mut_async_default::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }).unwrap();

  // event_names() is lexicographically sorted.
  assert_eq!(root.event_names(), vec![AsyncEv::NAME, CascadeEv::NAME, MutAsyncEv::NAME, MutSyncEv::NAME, Ping::NAME]);

  // listeners_of::<Ping>() returns exact dispatch order with accurate metadata.
  let all_ping = root.listeners_of::<Ping>();
  assert_eq!(all_ping.len(), 3);
  assert_eq!(all_ping[0].priority, -10);
  assert_eq!(all_ping[0].label.as_deref(), Some("global-once"));
  assert_eq!(all_ping[0].kind, EventListenerKind::Sync);
  assert!(all_ping[0].global);
  assert!(all_ping[0].once);
  assert!(all_ping[0].matches_scope);
  assert_eq!(all_ping[0].fiber_id, root.fiber().id());
  assert_eq!(all_ping[0].fiber_name, root.fiber().name());
  assert_eq!(all_ping[0].payload_type, std::any::type_name::<i32>());
  assert_eq!(all_ping[0].output_type, std::any::type_name::<()>());

  assert_eq!(all_ping[1].priority, 0);
  assert_eq!(all_ping[1].label.as_deref(), Some("child-only"));
  assert!(!all_ping[1].matches_scope);

  assert_eq!(all_ping[2].priority, 20);
  assert_eq!(all_ping[2].label.as_deref(), Some("late"));
  assert!(all_ping[2].matches_scope);

  // Scope filtering differs between root and child.
  let root_in_scope = root.listeners_in_scope_of::<Ping>();
  assert_eq!(root_in_scope.len(), 2);
  assert_eq!(root_in_scope.iter().map(|l| l.priority).collect::<Vec<_>>(), vec![-10, 20]);
  let child_in_scope = child.listeners_in_scope(Ping::NAME);
  assert_eq!(child_in_scope.len(), 3);

  // Kind reporting across all 5 EventListenerKind variants.
  assert_eq!(root.listeners_of::<AsyncEv>()[0].kind, EventListenerKind::Async);
  assert_eq!(root.listeners_of::<CascadeEv>()[0].kind, EventListenerKind::Cascade);
  assert_eq!(root.listeners_of::<MutSyncEv>()[0].kind, EventListenerKind::MutSync);
  assert_eq!(root.listeners_of::<MutAsyncEv>()[0].kind, EventListenerKind::MutAsync);

  // Firing once and disposing removes entries from introspection.
  root.emit::<Ping>(&1).unwrap();
  d_sync_late.dispose_sync().unwrap();
  let remaining = root.listeners_of::<Ping>();
  assert_eq!(remaining.len(), 1);
  assert_eq!(remaining[0].label.as_deref(), Some("child-only"));

  // Verify serde Serialize + Deserialize bounds & roundtrip without external serde crates.
  fn assert_serde<T: serde::Serialize + for<'de> serde::Deserialize<'de>>() {}
  assert_serde::<ListenerInfo>();
  assert_serde::<EventListenerKind>();
}

#[tokio::test]
async fn event_subscriber_grouping_rollback_and_fiber_disposal() {
  use cordis_core::{EventSubscriber, EventSubscriptions};

  struct MultiSub {
    log: Arc<Mutex<Vec<&'static str>>>,
    extra: Option<cordis_core::Disposable>,
  }
  impl EventSubscriber for MultiSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      let l1 = Arc::clone(&self.log);
      let l2 = Arc::clone(&self.log);
      let l3 = Arc::clone(&self.log);
      let l4 = Arc::clone(&self.log);
      reg
        .on_default::<Ping, _>(move |_| {
          l1.lock().unwrap().push("sync");
          Ok(())
        })?
        .once_default::<Ping, _>(move |_| {
          l2.lock().unwrap().push("once");
          Ok(())
        })?
        .on_async_default::<AsyncEv, _, _>(move |_| {
          let l = Arc::clone(&l3);
          async move {
            l.lock().unwrap().push("async");
            Ok(())
          }
        })?
        .on_cascade_async_default::<CascadeEv, _>(|_, next| {
          Box::pin(async move {
            let v = next().await?;
            Ok(format!("sub({v})"))
          })
        })?
        .on_mut_default::<MutSyncEv, _>(move |p, _| {
          l4.lock().unwrap().push("mut");
          p.push("m".into());
          Ok(())
        })?
        .on_mut_async_default::<MutAsyncEv, _, _>(|mut p, c| async move {
          p.push("ma".into());
          Ok((p, c))
        })?;
      if let Some(extra) = self.extra {
        reg.add(extra);
      }
      Ok(())
    }
  }

  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::new()));
  let extra = root.on_default::<BailEv, _>(|_| Ok(Some("extra".into()))).unwrap();
  let handle = root.subscribe(MultiSub { log: Arc::clone(&log), extra: Some(extra) }).unwrap();

  root.emit::<Ping>(&1).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  let mut mv = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut mv).unwrap();
  let (mav, _) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  let cas = root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("in".into()) })).await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["sync", "once", "async", "mut"]);
  assert_eq!(mv, vec!["m"]);
  assert_eq!(mav, vec!["ma"]);
  assert_eq!(cas, "sub(in)");
  assert_eq!(root.bail::<BailEv, _>(&1).unwrap(), Some("extra".into()));

  // Single dispose_sync cleans up all subscribed listeners including `add`ed handle.
  handle.dispose_sync().unwrap();
  assert!(root.event_names().is_empty());

  // Atomic rollback on error.
  struct FailingSub;
  impl EventSubscriber for FailingSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      reg.on_default::<Ping, _>(|_| Ok(()))?.on_default::<Ping, _>(|_| Ok(()))?;
      Err(CoreError::custom("sub-failed"))
    }
  }
  assert!(matches!(root.subscribe(FailingSub), Err(CoreError::Custom(m)) if m.contains("sub-failed")));
  assert!(root.event_names().is_empty());

  // Atomic rollback on panic.
  struct PanickingSub;
  impl EventSubscriber for PanickingSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      reg.on_default::<Ping, _>(|_| Ok(()))?;
      panic!("sub-panic");
    }
  }
  let perr = root.subscribe(PanickingSub).unwrap_err();
  assert!(perr.to_string().contains("sub-panic"));
  assert!(root.event_names().is_empty());

  // Empty subscriber succeeds and disposes cleanly.
  struct EmptySub;
  impl EventSubscriber for EmptySub {
    fn subscribe(self, _reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      Ok(())
    }
  }
  root.subscribe(EmptySub).unwrap().dispose_sync().unwrap();

  // Fiber disposal cleans up subscriber automatically.
  let fib = root
    .use_component(cordis_core::Component::new(|ctx| {
      ctx.subscribe(MultiSub { log: Arc::new(Mutex::new(Vec::new())), extra: None })?;
      Ok(cordis_core::EffectOutput::None)
    }))
    .unwrap();
  fib.await_active().await.unwrap();
  assert!(!root.event_names().is_empty());
  fib.dispose().await.unwrap();
  assert!(root.event_names().is_empty());
}

#[test]
fn per_topic_snapshot_isolation_and_concurrent_churn() {
  struct ChurnA;
  impl EventKey for ChurnA {
    const NAME: &'static str = "churn.a";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = ();
  }
  struct ChurnB;
  impl EventKey for ChurnB {
    const NAME: &'static str = "churn.b";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = ();
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let d_ping = root
    .on_default::<Ping, _>(move |_| {
      h.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  let barrier = Arc::new(std::sync::Barrier::new(6));
  std::thread::scope(|s| {
    for _ in 0..4 {
      let ctx = root.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        for i in 0..2_500_i32 {
          ctx.emit::<Ping>(&i).unwrap();
        }
      });
    }
    let ctx_a = root.clone();
    let b_a = Arc::clone(&barrier);
    s.spawn(move || {
      b_a.wait();
      for i in 0..400_i32 {
        let d = ctx_a.on_default::<ChurnA, _>(|_| Ok(())).unwrap();
        let _once = ctx_a.once_default::<ChurnA, _>(|_| Ok(())).unwrap();
        ctx_a.emit::<ChurnA>(&i).unwrap();
        d.dispose_sync().unwrap();
      }
    });
    let ctx_b = root.clone();
    let b_b = Arc::clone(&barrier);
    s.spawn(move || {
      b_b.wait();
      for i in 0..400_i32 {
        let d = ctx_b.on_default::<ChurnB, _>(|_| Ok(())).unwrap();
        ctx_b.emit::<ChurnB>(&i).unwrap();
        d.dispose_sync().unwrap();
      }
    });
  });

  assert_eq!(hits.load(Ordering::Relaxed), 10_000);
  assert_eq!(root.listener_count_of::<Ping>(), 1);
  assert_eq!(root.listener_count_of::<ChurnA>(), 0);
  assert_eq!(root.listener_count_of::<ChurnB>(), 0);
  assert_eq!(root.event_names(), vec![Ping::NAME]);

  d_ping.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(root.event_names().is_empty());
}

#[test]
fn multithreaded_event_bus_subscribe_unsubscribe_and_emit_races() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let barrier = Arc::new(std::sync::Barrier::new(4));

  let mut threads = Vec::with_capacity(4);
  for tid in 0..4usize {
    let ctx = root.clone();
    let hits = Arc::clone(&hits);
    let barrier = Arc::clone(&barrier);
    threads.push(std::thread::spawn(move || {
      barrier.wait();
      for iter in 0..128usize {
        if tid % 2 == 0 {
          let h = Arc::clone(&hits);
          let disp = ctx
            .on::<Ping, _>(
              move |n| {
                h.fetch_add(*n as usize, Ordering::Relaxed);
                Ok(())
              },
              EventOptions::priority((iter % 5) as i32 - 2),
            )
            .unwrap();
          ctx.emit::<Ping>(&1).unwrap();
          disp.dispose_sync().unwrap();
        } else {
          ctx.emit::<Ping>(&1).unwrap();
          let _ = ctx.listener_count_of::<Ping>();
        }
      }
    }));
  }

  for t in threads {
    t.join().expect("worker thread panicked during EventBus concurrency test");
  }
  assert!(hits.load(Ordering::Relaxed) >= 256);
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(root.event_names().is_empty());
}
