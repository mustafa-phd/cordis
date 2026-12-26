use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use cordis_core::prelude::{
  AsyncWildcardEvent, DispatchReport, EventControl, EventListenerKind, EventSubscriber, EventSubscriptions, ListenerInfo, ListenerTrace, MutAsyncMode, MutSyncMode, SkipReason, SkippedListener,
};
use cordis_core::{AbortController, AsyncCascadeMode, AsyncMode, Context, CoreError, Disposable, EventKey, EventOptions, SyncMode};

fn assert_invalid_pattern(res: Result<Disposable, CoreError>, pattern: &str) {
  let err = res.expect_err(&format!("expected invalid pattern to be rejected: {pattern}"));
  assert!(matches!(&err, CoreError::Custom(msg) if msg == &format!("invalid wildcard pattern \"{pattern}\"")), "unexpected error for pattern {pattern:?}: {err:?}");
}

fn push_wildcard(tag: &'static str, log: &Arc<Mutex<Vec<String>>>) -> impl Fn(&cordis_core::WildcardEvent<'_>) -> Result<(), CoreError> + use<> {
  let l = Arc::clone(log);
  move |ev: &cordis_core::WildcardEvent<'_>| {
    let val = ev.downcast_payload::<i32>().copied().unwrap_or(-1);
    l.lock().unwrap().push(format!("{tag}:{}:{val}", ev.name));
    Ok(())
  }
}

cordis_core::event_key!(Ping => "test/ping", i32);
cordis_core::event_key!(BailEv => "test/bail", SyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncEv => "test/async", AsyncMode, i32);
cordis_core::event_key!(AsyncBailEv => "test/async-bail", AsyncMode, i32, Option<i32>);
cordis_core::event_key!(CascadeEv => "test/cascade", AsyncCascadeMode, String, String);
// Same wire name as Ping but different payload type to verify type mismatch detection.
cordis_core::event_key!(PingMismatch => "test/ping", String);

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

  let w_sync = ctx.wait_for::<MacroSync>(EventOptions::default(), None);
  ctx.emit::<MacroSync>(&77).unwrap();
  assert_eq!(w_sync.await.unwrap(), 77);

  let w_async = ctx.wait_for_async::<MacroAsync>(EventOptions::default(), None);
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
    let child = child.clone();
    async move { child.emit_async_parallel::<MacroAsync>(Arc::new(7), 2).await }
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
  let agg = emit_task.await.unwrap().unwrap_err();
  assert_eq!(agg.event, MacroAsync::NAME);
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors.iter().any(|e| e.contains("fail-1:7")));
  assert!(agg.errors.iter().any(|e| e.contains("fail-3:7")));
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 2);
  assert_eq!(completed.load(Ordering::SeqCst), 4);
  assert_eq!(sibling_hits.load(Ordering::SeqCst), 0);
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
  let _b = [
    root.on::<BailEv, _>(|_| Ok(Some("late".into())), EventOptions::priority(10)).unwrap(),
    root.on::<BailEv, _>(|_| Ok(Some("mid".into())), EventOptions::priority(0)).unwrap(),
    root.on::<BailEv, _>(|_| Ok(None), EventOptions::priority(-10)).unwrap(),
  ];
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
  let _a: Vec<_> = [("10", EventOptions::priority(10)), ("-10", EventOptions::priority(-10)), ("0", EventOptions::default())]
    .into_iter()
    .map(|(tag, opt)| root.on_async::<AsyncEv, _, _>(apush(tag, &a_order), opt).unwrap())
    .collect();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(*a_order.lock().unwrap(), vec!["-10", "0", "10"]);

  a_order.lock().unwrap().clear();
  root.emit_async_parallel::<AsyncEv>(Arc::new(1), 1).await.unwrap();
  assert_eq!(*a_order.lock().unwrap(), vec!["-10", "0", "10"]);

  let _ab = [
    root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(10)) }, EventOptions::priority(10)).unwrap(),
    root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(-10)) }, EventOptions::priority(-10)).unwrap(),
  ];
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(0)).await.unwrap(), Some(-10));

  // Async cascade wraps lower-number-first as outermost middleware.
  let _c: Vec<_> = [("p10", EventOptions::priority(10)), ("p-10", EventOptions::priority(-10)), ("p0", EventOptions::default())]
    .into_iter()
    .map(|(tag, opt)| {
      root
        .on_cascade_async::<CascadeEv, _>(
          move |_, next| {
            Box::pin(async move {
              let inner = next().await?;
              Ok(format!("{tag}({inner})"))
            })
          },
          opt,
        )
        .unwrap()
    })
    .collect();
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

  // Second emit without stopping runs first, child (emitted on child scope), and fires once_mut.
  should_stop.store(false, Ordering::Release);
  let mut payload2 = Vec::new();
  assert!(!child.emit_mut::<MutSyncEv>(&mut payload2).unwrap());
  assert_eq!(payload2, vec!["first", "child", "once-late"]);
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 2);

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
  let (out2, stopped2) = child.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped2);
  assert_eq!(out2, vec!["async-first", "async-child", "async-once"]);
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 2);

  // Payload mismatch, mode mismatch, and panic in MutAsyncMode.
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

  // Verify real postcard serialize + deserialize roundtrips with exact field equality.
  for kind in [EventListenerKind::Sync, EventListenerKind::Async, EventListenerKind::Cascade, EventListenerKind::MutSync, EventListenerKind::MutAsync, EventListenerKind::Wildcard] {
    assert_eq!(postcard_roundtrip(&kind), kind);
  }
  for info in all_ping
    .iter()
    .chain(root.listeners_of::<AsyncEv>().iter())
    .chain(root.listeners_of::<CascadeEv>().iter())
    .chain(root.listeners_of::<MutSyncEv>().iter())
    .chain(root.listeners_of::<MutAsyncEv>().iter())
  {
    let decoded: ListenerInfo = postcard_roundtrip(info);
    assert_eq!(decoded, *info);
  }
}

#[tokio::test]
async fn event_subscriber_grouping_rollback_and_fiber_disposal() {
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
  cordis_core::event_key!(ChurnA => "churn.a", i32);
  cordis_core::event_key!(ChurnB => "churn.b", i32);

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

#[tokio::test]
async fn introspection_ids_priority_has_any_hooks_once_count_and_emit_async_with() {
  let root = Context::new();
  assert!(!root.has_any_hooks());

  let d1 = root.on::<Ping, _>(|_| Ok(()), EventOptions::priority(10).with_label("p10")).unwrap();
  let d2 = root.on::<Ping, _>(|_| Ok(()), EventOptions::priority(-5).with_label("p-5")).unwrap();
  assert!(root.has_any_hooks());
  assert_eq!(root.listener_priority_of::<Ping>(&d1), Some(10));
  assert_eq!(root.listener_priority(Ping::NAME, &d2), Some(-5));

  // Monotonic listener IDs in ListenerInfo.
  let infos = root.listeners_of::<Ping>();
  assert_eq!(infos.len(), 2);
  assert_eq!(infos[0].priority, -5);
  assert_eq!(infos[1].priority, 10);
  assert!(infos[0].id > infos[1].id, "d2 registered after d1 must have strictly larger monotonic id");

  // Once-listener count must not overcount fired once-listeners even mid-emit.
  let mid_emit_count = Arc::new(AtomicUsize::new(usize::MAX));
  let mc = Arc::clone(&mid_emit_count);
  let r_mid = root.clone();
  let d_once = root
    .once::<Ping, _>(
      move |_| {
        mc.store(r_mid.listener_count_of::<Ping>(), Ordering::SeqCst);
        Ok(())
      },
      EventOptions::priority(-20),
    )
    .unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 3);
  assert_eq!(root.listener_priority_of::<Ping>(&d_once), Some(-20));
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(mid_emit_count.load(Ordering::SeqCst), 2, "fired once-listener must not be overcounted mid-emit");
  assert_eq!(root.listener_count_of::<Ping>(), 2);
  assert_eq!(root.listener_priority_of::<Ping>(&d_once), None);

  // Disposing removes priority lookup and eventually clears has_any_hooks.
  d1.dispose_sync().unwrap();
  assert_eq!(root.listener_priority_of::<Ping>(&d1), None);
  d2.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());

  // emit_async_with skips payload builder when no exact or wildcard listeners exist.
  let built = Arc::new(AtomicUsize::new(0));
  let b1 = Arc::clone(&built);
  root
    .emit_async_with::<AsyncEv>(move || {
      b1.fetch_add(1, Ordering::SeqCst);
      42
    })
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);

  let seen = Arc::new(AtomicUsize::new(0));
  let s1 = Arc::clone(&seen);
  let d_async = root
    .on_async_default::<AsyncEv, _, _>(move |p| {
      let s = Arc::clone(&s1);
      async move {
        s.fetch_add(*p as usize, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let b2 = Arc::clone(&built);
  root
    .emit_async_with::<AsyncEv>(move || {
      b2.fetch_add(1, Ordering::SeqCst);
      42
    })
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 1);
  assert_eq!(seen.load(Ordering::SeqCst), 42);
  d_async.dispose_sync().unwrap();

  // emit_async_with also invokes builder when a matching wildcard exists.
  let wild_seen = Arc::new(AtomicUsize::new(0));
  let ws = Arc::clone(&wild_seen);
  let d_wild = root
    .on_pattern_default("test/*", move |ev| {
      if let Some(v) = ev.downcast_payload::<i32>() {
        ws.fetch_add(*v as usize, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();
  assert!(root.has_any_hooks());
  let b3 = Arc::clone(&built);
  root
    .emit_async_with::<AsyncEv>(move || {
      b3.fetch_add(1, Ordering::SeqCst);
      7
    })
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 2);
  assert_eq!(wild_seen.load(Ordering::SeqCst), 7);
  d_wild.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());
}

#[tokio::test]
async fn traced_dispatch_sync_mut_async_mut_async_reports_and_serde() {
  let root = Context::new();
  let child = root.with_child_scope();

  // Sync traced dispatch: scope skip, error capture, wildcard merge.
  let _s1 = root.on::<Ping, _>(|_| Ok(()), EventOptions::priority(-10).with_label("first")).unwrap();
  let _s_child = child.on::<Ping, _>(|_| Ok(()), EventOptions::priority(0).with_label("child")).unwrap();
  let _s_err = root.on::<Ping, _>(|_| Err(CoreError::custom("trace-err")), EventOptions::priority(10).with_label("err")).unwrap();
  let _s_wild = root.on_pattern("test/*", |_| Ok(()), EventOptions::priority(-5).with_label("wild")).unwrap();

  let rep = root.emit_traced::<Ping>(&1);
  assert_eq!(rep.event, Ping::NAME);
  assert_eq!(rep.called.len(), 3);
  assert_eq!(rep.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("first"), Some("wild"), Some("err")]);
  assert!(!rep.called[0].wildcard);
  assert!(rep.called[1].wildcard);
  assert_eq!(rep.called[1].kind, EventListenerKind::Wildcard);
  assert!(rep.called[2].error.as_deref().is_some_and(|e| e.contains("trace-err")));
  assert!(rep.has_errors());
  assert!(!rep.is_propagation_stopped());
  assert_eq!(rep.skipped.len(), 1);
  assert_eq!(rep.skipped[0].label.as_deref(), Some("child"));
  assert_eq!(rep.skipped[0].reason, SkipReason::OutOfScope);
  let rep_rt: DispatchReport = postcard_roundtrip(&rep);
  assert_eq!(rep_rt, rep);
  let agg = rep.into_result().unwrap_err();
  assert_eq!(agg.errors.len(), 1);

  // MutSync traced dispatch: propagation stop records stopped_by and PropagationStopped skips.
  let _m1 = root
    .on_mut::<MutSyncEv, _>(
      |p, ctrl| {
        p.push("m1".into());
        ctrl.stop_propagation();
        Ok(())
      },
      EventOptions::priority(-10).with_label("stopper"),
    )
    .unwrap();
  let _m2 = root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("m2".into());
        Ok(())
      },
      EventOptions::priority(10).with_label("after-stop"),
    )
    .unwrap();
  let mut mv = Vec::new();
  let mrep = root.emit_mut_traced::<MutSyncEv>(&mut mv);
  assert_eq!(mv, vec!["m1"]);
  assert!(mrep.is_propagation_stopped());
  assert_eq!(mrep.called.len(), 1);
  assert!(mrep.called[0].stopped_propagation);
  assert_eq!(mrep.stopped_by, Some(mrep.called[0].id));
  assert_eq!(mrep.skipped.len(), 2); // wildcard (-5) + m2 (10) both stopped by -10
  assert!(mrep.skipped.iter().all(|s| s.reason == SkipReason::PropagationStopped));

  // Async traced dispatch.
  let _a1 = root.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::priority(-10).with_label("a1")).unwrap();
  let _a2 = root.on_async::<AsyncEv, _, _>(|_| async { Err(CoreError::custom("a-err")) }, EventOptions::priority(5).with_label("a2")).unwrap();
  let arep = root.emit_async_traced::<AsyncEv>(Arc::new(5)).await;
  assert_eq!(arep.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("a1"), Some("wild"), Some("a2")]);
  assert!(arep.has_errors());

  // MutAsync traced dispatch.
  let _ma1 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, mut c| async move {
        p.push("ma1".into());
        c.stop_propagation();
        Ok((p, c))
      },
      EventOptions::priority(-10).with_label("ma-stop"),
    )
    .unwrap();
  let _ma2 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("ma2".into());
        Ok((p, c))
      },
      EventOptions::priority(10).with_label("ma-after"),
    )
    .unwrap();
  let (out, marep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out, Some(vec!["ma1".to_string()]));
  assert!(marep.is_propagation_stopped());
  assert_eq!(marep.stopped_by, Some(marep.called[0].id));
  assert!(marep.skipped.iter().any(|s| s.label.as_deref() == Some("ma-after") && s.reason == SkipReason::PropagationStopped));

  for reason in [SkipReason::OutOfScope, SkipReason::PropagationStopped, SkipReason::AlreadyFiredOrDisposed] {
    assert_eq!(postcard_roundtrip(&reason), reason);
  }
  assert_eq!(postcard_roundtrip(&mrep), mrep);
  assert_eq!(postcard_roundtrip(&arep), arep);
  assert_eq!(postcard_roundtrip(&marep), marep);
  let trace: &ListenerTrace = &mrep.called[0];
  assert_eq!(postcard_roundtrip(trace), *trace);
  let skipped: &SkippedListener = &mrep.skipped[0];
  assert_eq!(postcard_roundtrip(skipped), *skipped);
}

#[tokio::test]
async fn traced_mut_async_errors_and_post_stop_skip_attribution() {
  // 1. MutAsync listener error preserves DispatchReport, prior traces, and cleans up fired once hook while leaving later once hooks intact.
  let root = Context::new();
  let later_once_ran = Arc::new(AtomicUsize::new(0));
  let _ma_ok = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("ok".into());
        Ok((p, c))
      },
      EventOptions::priority(-10).with_label("ma-ok"),
    )
    .unwrap();
  let d_wild_err = root.on_pattern("test/*", |_| Err(CoreError::custom("wild-boom")), EventOptions::priority(-5).with_label("wild-err")).unwrap();
  let _ma_fail_once = root.once_mut_async::<MutAsyncEv, _, _>(|_, _| async move { Err(CoreError::custom("ma-fail")) }, EventOptions::priority(0).with_label("ma-fail-once")).unwrap();
  let lor = Arc::clone(&later_once_ran);
  let _ma_later_once = root
    .once_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let lor = Arc::clone(&lor);
        async move {
          lor.fetch_add(1, Ordering::SeqCst);
          p.push("later-once".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(10).with_label("ma-later-once"),
    )
    .unwrap();

  let (out, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out, None);
  assert!(rep.has_errors());
  assert_eq!(rep.called.len(), 2);
  assert_eq!(rep.called[0].label.as_deref(), Some("ma-ok"));
  assert!(rep.called[0].error.is_none());
  assert_eq!(rep.called[1].label.as_deref(), Some("wild-err"));
  assert!(rep.called[1].error.as_deref().is_some_and(|e| e.contains("wild-boom")));
  assert_eq!(rep.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(), vec![(Some("ma-fail-once"), SkipReason::PriorError), (Some("ma-later-once"), SkipReason::PriorError)]);
  assert_eq!(later_once_ran.load(Ordering::SeqCst), 0);

  // Dispose wild-err: second emit reaches ma-fail-once, cleans it up, and skips ma-later-once with PriorError.
  d_wild_err.dispose_sync().unwrap();
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out2, None);
  assert!(rep2.has_errors());
  assert_eq!(rep2.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("ma-ok"), Some("ma-fail-once")]);
  assert!(rep2.called[1].error.as_deref().is_some_and(|e| e.contains("ma-fail")));
  assert_eq!(rep2.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(), vec![(Some("ma-later-once"), SkipReason::PriorError)]);
  assert_eq!(later_once_ran.load(Ordering::SeqCst), 0);

  // Third emit: ma-fail-once was cleaned up; ma-later-once runs now.
  let (out3, rep3) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out3, Some(vec!["ok".to_string(), "later-once".to_string()]));
  assert!(!rep3.has_errors());
  assert_eq!(rep3.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("ma-ok"), Some("ma-later-once")]);
  assert_eq!(later_once_ran.load(Ordering::SeqCst), 1);

  // 2. Post-stop skip attribution in emit_mut_traced: OutOfScope, AlreadyFiredOrDisposed, PropagationStopped, and unconsumed once hooks.
  let root2 = Context::new();
  let child2 = root2.with_child_scope();
  let disp_target: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let dt = Arc::clone(&disp_target);
  let stop_flag = Arc::new(AtomicBool::new(true));
  let sf = Arc::clone(&stop_flag);
  let _s_stop = root2
    .on_mut::<MutSyncEv, _>(
      move |p, ctrl| {
        p.push("stopper".into());
        if let Some(d) = dt.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        if sf.load(Ordering::SeqCst) {
          ctrl.stop_propagation();
        }
        Ok(())
      },
      EventOptions::priority(-10).with_label("stopper"),
    )
    .unwrap();
  let _s_oos = child2.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::priority(0).with_label("oos")).unwrap();
  let d_dead = root2.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::priority(5).with_label("dead")).unwrap();
  *disp_target.lock().unwrap() = Some(d_dead);
  let _s_once = root2
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("once-ran".into());
        Ok(())
      },
      EventOptions::priority(10).with_label("unconsumed-once"),
    )
    .unwrap();

  let mut v = Vec::new();
  let mrep = root2.emit_mut_traced::<MutSyncEv>(&mut v);
  assert_eq!(v, vec!["stopper"]);
  assert!(mrep.is_propagation_stopped());
  assert_eq!(
    mrep.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(),
    vec![(Some("oos"), SkipReason::OutOfScope), (Some("dead"), SkipReason::AlreadyFiredOrDisposed), (Some("unconsumed-once"), SkipReason::PropagationStopped),]
  );
  // Disable stop and emit again: unconsumed-once MUST still fire!
  stop_flag.store(false, Ordering::SeqCst);
  let mut v2 = Vec::new();
  let mrep2 = root2.emit_mut_traced::<MutSyncEv>(&mut v2);
  assert_eq!(v2, vec!["stopper", "once-ran"]);
  assert!(!mrep2.is_propagation_stopped());

  // 3. Post-stop skip attribution in emit_mut_async_traced: OutOfScope, AlreadyFiredOrDisposed, PropagationStopped, and unconsumed once hooks.
  let root3 = Context::new();
  let child3 = root3.with_child_scope();
  let disp_target3: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let dt3 = Arc::clone(&disp_target3);
  let stop_flag3 = Arc::new(AtomicBool::new(true));
  let sf3 = Arc::clone(&stop_flag3);
  let _a_stop = root3
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, mut ctrl| {
        let dt3 = Arc::clone(&dt3);
        let sf3 = Arc::clone(&sf3);
        async move {
          p.push("a-stopper".into());
          if let Some(d) = dt3.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          if sf3.load(Ordering::SeqCst) {
            ctrl.stop_propagation();
          }
          Ok((p, ctrl))
        }
      },
      EventOptions::priority(-10).with_label("a-stopper"),
    )
    .unwrap();
  let _a_oos = child3.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(0).with_label("a-oos")).unwrap();
  let d_dead3 = root3.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(5).with_label("a-dead")).unwrap();
  *disp_target3.lock().unwrap() = Some(d_dead3);
  let _a_once = root3
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("a-once-ran".into());
        Ok((p, c))
      },
      EventOptions::priority(10).with_label("a-unconsumed-once"),
    )
    .unwrap();

  let (out3, arep3) = root3.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out3, Some(vec!["a-stopper".to_string()]));
  assert!(arep3.is_propagation_stopped());
  assert_eq!(
    arep3.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(),
    vec![(Some("a-oos"), SkipReason::OutOfScope), (Some("a-dead"), SkipReason::AlreadyFiredOrDisposed), (Some("a-unconsumed-once"), SkipReason::PropagationStopped),]
  );
  stop_flag3.store(false, Ordering::SeqCst);
  let (out4, arep4) = root3.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out4, Some(vec!["a-stopper".to_string(), "a-once-ran".to_string()]));
  assert!(!arep4.is_propagation_stopped());
}

#[tokio::test]
async fn fast_mut_sync_and_typed_async_mut_hot_paths_and_mid_emit_disposal() {
  let root = Context::new();
  let target_disp: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let td = Arc::clone(&target_disp);

  // All root-scoped, non-once, homogeneous MutSync listeners hit FastMutSyncSlice<P>.
  let _d1 = root
    .on_mut::<MutSyncEv, _>(
      move |p, _| {
        p.push("first".into());
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let d2 = root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("disposed-mid-emit".into());
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  *target_disp.lock().unwrap() = Some(d2);
  let _d3 = root.on_mut::<MutSyncEv, _>(|_, _| panic!("fast-path-panic"), EventOptions::priority(5)).unwrap();
  let _d4 = root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("after-panic".into());
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let mut payload = Vec::new();
  let agg = root.emit_mut::<MutSyncEv>(&mut payload).unwrap_err();
  assert_eq!(payload, vec!["first", "after-panic"]);
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("fast-path-panic"));

  // TypedAsyncMut threads non-Copy payload without boxing and respects priority order.
  let _a1 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("p10".into());
        Ok((p, c))
      },
      EventOptions::priority(10),
    )
    .unwrap();
  let _a2 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("p-10".into());
        Ok((p, c))
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let (res, stopped) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped);
  assert_eq!(res, vec!["p-10", "p10"]);
}

cordis_core::event_key!(UserCreated => "user.created", i32);
cordis_core::event_key!(UserProfileUpdated => "user.profile.updated", i32);
cordis_core::event_key!(UserExtra => "user_extra.created", i32);
cordis_core::event_key!(HttpReq => "http/v1/request", i32);
cordis_core::event_key!(AuthLogin => "auth:session:login", i32);

#[tokio::test]
async fn wildcard_dispatch_delimiters_priority_merge_scopes_once_and_subscriber() {
  let root = Context::new();
  let child = root.with_child_scope();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  // Invalid patterns are rejected.
  for bad in ["", "user", "user*", "user..*", "user.a/b.*"] {
    assert_invalid_pattern(root.on_pattern_default(bad, |_| Ok(())), bad);
  }

  let d_any = root.on_any(push_wildcard("any", &log), EventOptions::priority(100)).unwrap();
  let d_dot = root.on_pattern("user.*", push_wildcard("dot", &log), EventOptions::priority(-20)).unwrap();
  let d_dot_multi = root.on_pattern("user.**", push_wildcard("dot-multi", &log), EventOptions::priority(-15)).unwrap();
  let d_slash = root.on_pattern("http/**", push_wildcard("slash", &log), EventOptions::priority(-10)).unwrap();
  let d_colon = root.on_pattern("auth:**", push_wildcard("colon", &log), EventOptions::priority(-10)).unwrap();
  let _d_child_wild = child.on_pattern("user.**", push_wildcard("child-dot", &log), EventOptions::priority(-30)).unwrap();
  let _d_once_any = root.once_any(push_wildcard("once-any", &log), EventOptions::priority(-5)).unwrap();

  assert_eq!(root.listener_priority("**", &d_any), Some(100));
  assert_eq!(root.listener_priority("*", &d_any), None);
  assert_eq!(root.listener_priority("user.*", &d_dot), Some(-20));
  assert_eq!(root.listener_priority("user.**", &d_dot_multi), Some(-15));

  let l_exact = Arc::clone(&log);
  let _d_exact = root
    .on::<UserCreated, _>(
      move |v| {
        l_exact.lock().unwrap().push(format!("exact:user.created:{v}"));
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();

  // Lower-number-first merge across user.* (-20), user.** (-15), once-any (-5), exact (0), any (100); child-dot (-30) skipped on root.
  root.emit::<UserCreated>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dot:user.created:1", "dot-multi:user.created:1", "once-any:user.created:1", "exact:user.created:1", "any:user.created:1"]);

  // Child emit includes child-dot (-30) and user.** (-15), while user.* does NOT over-match 3-segment user.profile.updated and once-any is already consumed.
  log.lock().unwrap().clear();
  child.emit::<UserProfileUpdated>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["child-dot:user.profile.updated:2", "dot-multi:user.profile.updated:2", "any:user.profile.updated:2"]);

  // Prefix delimiter boundary: "user.*" / "user.**" do NOT match "user_extra.created".
  log.lock().unwrap().clear();
  root.emit::<UserExtra>(&3).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["any:user_extra.created:3"]);

  // '/' and ':' delimiters.
  log.lock().unwrap().clear();
  root.emit::<HttpReq>(&4).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["slash:http/v1/request:4", "any:http/v1/request:4"]);

  log.lock().unwrap().clear();
  root.emit::<AuthLogin>(&5).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["colon:auth:session:login:5", "any:auth:session:login:5"]);

  for d in [d_any, d_dot, d_dot_multi, d_slash, d_colon] {
    d.dispose_sync().unwrap();
  }

  // EventSubscriber supports wildcard registration and atomic disposal.
  struct WildSub(Arc<AtomicUsize>);
  impl cordis_core::EventSubscriber for WildSub {
    fn subscribe(self, reg: &mut cordis_core::EventSubscriptions<'_>) -> Result<(), CoreError> {
      let c = Arc::clone(&self.0);
      reg.on_pattern_default("user.*", move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(())
    }
  }
  let sub_hits = Arc::new(AtomicUsize::new(0));
  let sh = root.subscribe(WildSub(Arc::clone(&sub_hits))).unwrap();
  root.emit::<UserCreated>(&9).unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1);
  sh.dispose_sync().unwrap();
  root.emit::<UserCreated>(&10).unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn lazy_snapshots_batched_once_cleanup_and_concurrent_wildcard_churn() {
  let root = Context::new();
  let persistent_hits = Arc::new(AtomicUsize::new(0));
  let once_hits = Arc::new(AtomicUsize::new(0));

  // Amortize 200 mutations before first emit (lazy snapshot builds once).
  let mut disps = Vec::with_capacity(100);
  for i in 0..100i32 {
    let ph = Arc::clone(&persistent_hits);
    disps.push(
      root
        .on::<Ping, _>(
          move |_| {
            ph.fetch_add(1, Ordering::Relaxed);
            Ok(())
          },
          EventOptions::priority(i % 7 - 3),
        )
        .unwrap(),
    );
    let oh = Arc::clone(&once_hits);
    let _ = root
      .once::<Ping, _>(
        move |_| {
          oh.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::priority(i % 5 - 2),
      )
      .unwrap();
  }
  assert_eq!(root.listener_count_of::<Ping>(), 200);

  // First emit fires all 100 once-listeners and batches cleanup_once per shard.
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(persistent_hits.load(Ordering::Relaxed), 100);
  assert_eq!(once_hits.load(Ordering::Relaxed), 100);
  assert_eq!(root.listener_count_of::<Ping>(), 100);

  // Second emit only fires the 100 persistent listeners.
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(persistent_hits.load(Ordering::Relaxed), 200);
  assert_eq!(once_hits.load(Ordering::Relaxed), 100);

  for d in disps {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(!root.has_any_hooks());

  // Concurrent register/dispose/emit with wildcard churn converges cleanly to zero hooks.
  let barrier = Arc::new(std::sync::Barrier::new(4));
  std::thread::scope(|s| {
    for tid in 0..4usize {
      let ctx = root.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        for iter in 0..100usize {
          if tid == 0 {
            let d = ctx.on_pattern("test/*", |_| Ok(()), EventOptions::priority((iter % 3) as i32)).unwrap();
            let _o = ctx.once_any_default(|_| Ok(())).unwrap();
            ctx.emit::<Ping>(&(iter as i32)).unwrap();
            d.dispose_sync().unwrap();
          } else {
            let d = ctx.on::<Ping, _>(|_| Ok(()), EventOptions::priority((iter % 5) as i32 - 2)).unwrap();
            ctx.emit::<Ping>(&(iter as i32)).unwrap();
            d.dispose_sync().unwrap();
          }
        }
      });
    }
  });
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(!root.has_any_hooks());
}

fn postcard_roundtrip<T>(value: &T) -> T
where
  T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug,
{
  let bytes = postcard::to_allocvec(value).expect("postcard serialize");
  let decoded: T = postcard::from_bytes(&bytes).expect("postcard deserialize");
  assert_eq!(&decoded, value);
  decoded
}

#[tokio::test]
async fn event_bus_32_shards_sorting_drain_and_emit_mut_with_boundaries() {
  struct ShardTopic<const N: usize>;
  const SHARD_TOPIC_NAMES: [&str; 96] = [
    "z/topic-00", "a/topic-01", "m/topic-02", "b/topic-03", "y/topic-04", "c/topic-05", "x/topic-06", "d/topic-07", "w/topic-08", "e/topic-09", "v/topic-10", "f/topic-11", "u/topic-12", "g/topic-13",
    "t/topic-14", "h/topic-15", "s/topic-16", "i/topic-17", "r/topic-18", "j/topic-19", "q/topic-20", "k/topic-21", "p/topic-22", "l/topic-23", "o/topic-24", "n/topic-25", "shard/026", "shard/027",
    "shard/028", "shard/029", "shard/030", "shard/031", "shard/032", "shard/033", "shard/034", "shard/035", "shard/036", "shard/037", "shard/038", "shard/039", "shard/040", "shard/041", "shard/042",
    "shard/043", "shard/044", "shard/045", "shard/046", "shard/047", "bus:048", "bus:049", "bus:050", "bus:051", "bus:052", "bus:053", "bus:054", "bus:055", "bus:056", "bus:057", "bus:058",
    "bus:059", "bus:060", "bus:061", "bus:062", "bus:063", "net.064", "net.065", "net.066", "net.067", "net.068", "net.069", "net.070", "net.071", "net.072", "net.073", "net.074", "net.075",
    "net.076", "net.077", "net.078", "net.079", "app/080", "app/081", "app/082", "app/083", "app/084", "app/085", "app/086", "app/087", "app/088", "app/089", "app/090", "app/091", "app/092",
    "app/093", "app/094", "app/095",
  ];
  impl<const N: usize> EventKey for ShardTopic<N> {
    const NAME: &'static str = SHARD_TOPIC_NAMES[N];
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }

  macro_rules! for_all_96 {
    ($cb:ident) => {
      $cb!(
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49,
        50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95
      );
    };
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let mut disps = Vec::with_capacity(SHARD_TOPIC_NAMES.len());

  macro_rules! register_and_emit {
    ($($n:literal),+) => {
      $(
        {
          let h = Arc::clone(&hits);
          disps.push(
            root
              .on_default::<ShardTopic<$n>, _>(move |v| {
                h.fetch_add(*v, Ordering::Relaxed);
                Ok(())
              })
              .unwrap(),
          );
          assert_eq!(root.listener_count_of::<ShardTopic<$n>>(), 1);
          root.emit::<ShardTopic<$n>>(&1).unwrap();
        }
      )+
    };
  }
  for_all_96!(register_and_emit);

  assert_eq!(hits.load(Ordering::Relaxed), SHARD_TOPIC_NAMES.len());
  assert!(root.has_any_hooks());

  let mut expected: Vec<String> = SHARD_TOPIC_NAMES.iter().map(|s| (*s).to_owned()).collect();
  expected.sort_unstable();
  assert_eq!(root.event_names(), expected);

  for d in disps {
    d.dispose_sync().unwrap();
  }
  for name in SHARD_TOPIC_NAMES {
    assert_eq!(root.listener_count(name), 0);
  }
  assert!(!root.has_any_hooks());
  assert!(root.event_names().is_empty());

  // Direct Context::emit_mut_with: early-return skip when no hooks exist.
  let sync_builds = Arc::new(AtomicUsize::new(0));
  let sb = Arc::clone(&sync_builds);
  let skipped = root
    .emit_mut_with::<MutSyncEv>(move || {
      sb.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .unwrap();
  assert!(skipped.is_none());
  assert_eq!(sync_builds.load(Ordering::SeqCst), 0);

  // Direct Context::emit_mut_with: mutation propagation and stop_propagation when hooks exist.
  let dm1 = root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("first".into());
        Ok(())
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let dm2 = root
    .on_mut::<MutSyncEv, _>(
      |p, ctrl| {
        p.push("second-stop".into());
        ctrl.stop_propagation();
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let dm3 = root
    .on_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("unreachable".into());
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let sb2 = Arc::clone(&sync_builds);
  let (mutated, stopped) = root
    .emit_mut_with::<MutSyncEv>(move || {
      sb2.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .unwrap()
    .expect("hooks exist so payload must be built");
  assert_eq!(sync_builds.load(Ordering::SeqCst), 1);
  assert!(stopped);
  assert_eq!(mutated, vec!["init", "first", "second-stop"]);
  for d in [dm1, dm2, dm3] {
    d.dispose_sync().unwrap();
  }

  // Direct Context::emit_mut_async_with: early-return skip when no hooks exist.
  let async_builds = Arc::new(AtomicUsize::new(0));
  let ab = Arc::clone(&async_builds);
  let skipped_async = root
    .emit_mut_async_with::<MutAsyncEv>(move || {
      ab.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .await
    .unwrap();
  assert!(skipped_async.is_none());
  assert_eq!(async_builds.load(Ordering::SeqCst), 0);

  // Direct Context::emit_mut_async_with: mutation propagation and stop_propagation when hooks exist.
  let dma1 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("async-first".into());
        Ok((p, c))
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let dma2 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, mut c| async move {
        p.push("async-stop".into());
        c.stop_propagation();
        Ok((p, c))
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let dma3 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("async-unreachable".into());
        Ok((p, c))
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let ab2 = Arc::clone(&async_builds);
  let (mutated_async, stopped_async) = root
    .emit_mut_async_with::<MutAsyncEv>(move || {
      ab2.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .await
    .unwrap()
    .expect("hooks exist so async payload must be built");
  assert_eq!(async_builds.load(Ordering::SeqCst), 1);
  assert!(stopped_async);
  assert_eq!(mutated_async, vec!["init", "async-first", "async-stop"]);
  for d in [dma1, dma2, dma3] {
    d.dispose_sync().unwrap();
  }

  // Wildcard-only listener triggers both emit_mut_with and emit_mut_async_with builders.
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let wh = Arc::clone(&wild_hits);
  let dw = root
    .on_pattern_default("test/*", move |ev| {
      if let Some(v) = ev.downcast_payload::<Vec<String>>() {
        wh.fetch_add(v.len(), Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();
  let (w_sync, w_sync_stopped) = root.emit_mut_with::<MutSyncEv>(|| vec!["w1".into()]).unwrap().unwrap();
  assert!(!w_sync_stopped);
  assert_eq!(w_sync, vec!["w1"]);
  let (w_async, w_async_stopped) = root.emit_mut_async_with::<MutAsyncEv>(|| vec!["w2".into(), "w3".into()]).await.unwrap().unwrap();
  assert!(!w_async_stopped);
  assert_eq!(w_async, vec!["w2", "w3"]);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 3);
  dw.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());
}

#[test]
fn fast_sync_slice_hot_path_mid_emit_disposal_panic_isolation_and_bail_compat() {
  let root = Context::new();
  let child = root.with_child_scope();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));
  let target_disp: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));

  // All root/global, non-once, homogeneous SyncMode listeners hit FastSyncSlice<P>.
  let l1 = Arc::clone(&log);
  let td = Arc::clone(&target_disp);
  let _d1 = root
    .on::<Ping, _>(
      move |v| {
        l1.lock().unwrap().push(format!("first:{v}"));
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::priority(-10),
    )
    .unwrap();

  let l2 = Arc::clone(&log);
  let d2 = child
    .on::<Ping, _>(
      move |v| {
        l2.lock().unwrap().push(format!("disposed-mid-emit:{v}"));
        Ok(())
      },
      EventOptions::priority(0).with_global(true),
    )
    .unwrap();
  *target_disp.lock().unwrap() = Some(d2);

  let _d3 = root.on::<Ping, _>(|_| Err(CoreError::custom("fast-sync-err")), EventOptions::priority(2)).unwrap();
  let _d4 = root.on::<Ping, _>(|_| panic!("fast-sync-panic"), EventOptions::priority(5)).unwrap();

  let l5 = Arc::clone(&log);
  let _d5 = root
    .on::<Ping, _>(
      move |v| {
        l5.lock().unwrap().push(format!("after-panic:{v}"));
        Ok(())
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let agg = root.emit::<Ping>(&7).unwrap_err();
  assert_eq!(*log.lock().unwrap(), vec!["first:7", "after-panic:7"]);
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("fast-sync-err"));
  assert!(agg.errors[1].contains("fast-sync-panic"));

  // Payload type mismatch on a FastSyncSlice-packed topic falls back to mismatch error.
  let mm = root.emit::<PingMismatch>(&"wrong".to_owned()).unwrap_err();
  assert!(mm.errors.iter().any(|e| e.contains("payload type mismatch")));

  // Non-unit output SyncMode event works on both FastSyncSlice emit and typed bail.
  let bail_hits = Arc::new(AtomicUsize::new(0));
  let bh = Arc::clone(&bail_hits);
  let _db = root
    .on::<BailEv, _>(
      move |v| {
        bh.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(Some(format!("val:{v}")))
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<BailEv>(&3).unwrap();
  assert_eq!(bail_hits.load(Ordering::SeqCst), 3);
  assert_eq!(root.bail::<BailEv, _>(&4).unwrap(), Some("val:4".into()));
  assert_eq!(bail_hits.load(Ordering::SeqCst), 7);
}

#[test]
fn wildcard_introspection_event_names_listeners_count_has_hooks_and_priority() {
  let root = Context::new();
  let child = root.with_child_scope();

  assert!(root.event_names().is_empty());
  assert!(!root.has_hooks("*"));
  assert!(!root.has_hooks("user.*"));
  assert_eq!(root.listener_count("*"), 0);
  assert!(root.listeners("*").is_empty());

  let d_any = root.on_any(|_| Ok(()), EventOptions::priority(50).with_label("catch-all")).unwrap();
  let d_user = root.on_pattern("user.*", |_| Ok(()), EventOptions::priority(-10).with_label("user-wild")).unwrap();
  let d_user_child = child.on_pattern("user.*", |_| Ok(()), EventOptions::priority(-20).with_label("child-wild")).unwrap();
  let d_http = root.on_pattern("http/*", |_| Ok(()), EventOptions::priority(0).with_label("http-wild")).unwrap();
  let d_auth = root.on_pattern("auth:*", |_| Ok(()), EventOptions::priority(0).with_label("auth-wild")).unwrap();
  let d_exact = root.on::<UserCreated, _>(|_| Ok(()), EventOptions::priority(0).with_label("exact-user")).unwrap();

  // event_names() includes live wildcard patterns deduplicated and sorted alongside exact names.
  assert_eq!(root.event_names(), vec!["**", "auth:*", "http/*", "user.*", UserCreated::NAME]);

  // Querying a wildcard pattern returns ONLY live listeners registered on that pattern.
  let star_list = root.listeners("**");
  assert_eq!(star_list.len(), 1);
  assert_eq!(star_list[0].event, "**");
  assert_eq!(star_list[0].kind, EventListenerKind::Wildcard);
  assert_eq!(star_list[0].label.as_deref(), Some("catch-all"));
  assert_eq!(root.listener_count("**"), 1);
  assert!(root.has_hooks("**"));
  assert_eq!(root.listener_priority("**", &d_any), Some(50));
  assert_eq!(root.listener_priority("**", &d_user), None);
  assert_eq!(root.listener_count("*"), 0);
  assert!(!root.has_hooks("*"));

  let user_pat_all = root.listeners("user.*");
  assert_eq!(user_pat_all.len(), 2);
  assert_eq!(user_pat_all.iter().map(|l| l.label.as_deref()).collect::<Vec<_>>(), vec![Some("child-wild"), Some("user-wild")]);
  assert!(user_pat_all.iter().all(|l| l.event == "user.*" && l.kind == EventListenerKind::Wildcard));
  assert_eq!(root.listener_count("user.*"), 2);
  assert_eq!(root.listener_count("user.**"), 0);
  assert!(root.has_hooks("user.*"));
  assert!(!root.has_hooks("user.**"));
  assert_eq!(root.listeners_in_scope("user.*").len(), 1);
  assert_eq!(child.listeners_in_scope("user.*").len(), 2);
  assert_eq!(root.listener_priority("user.*", &d_user), Some(-10));
  assert_eq!(root.listener_priority("user.*", &d_any), None);

  // Querying a concrete event name merges exact + matching wildcards in lower-number-first priority order.
  let concrete_all = root.listeners_of::<UserCreated>();
  assert_eq!(concrete_all.len(), 4);
  assert_eq!(
    concrete_all.iter().map(|l| (l.label.as_deref(), l.priority, l.kind, l.event.as_str())).collect::<Vec<_>>(),
    vec![
      (Some("child-wild"), -20, EventListenerKind::Wildcard, "user.*"),
      (Some("user-wild"), -10, EventListenerKind::Wildcard, "user.*"),
      (Some("exact-user"), 0, EventListenerKind::Sync, UserCreated::NAME),
      (Some("catch-all"), 50, EventListenerKind::Wildcard, "**"),
    ]
  );
  assert_eq!(root.listener_count_of::<UserCreated>(), 4);
  assert!(root.has_hooks_of::<UserCreated>());
  assert_eq!(root.listeners_in_scope_of::<UserCreated>().len(), 3);
  assert_eq!(child.listeners_in_scope_of::<UserCreated>().len(), 4);

  // listener_priority on a concrete event name finds exact and matching wildcard handles, but not non-matching wildcards.
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_exact), Some(0));
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_user), Some(-10));
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_user_child), Some(-20));
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_any), Some(50));
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_http), None);
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_auth), None);

  // Wildcard-only 3-segment concrete event: user.* must NOT over-match; only catch-all (**) matches.
  assert!(root.has_hooks_of::<UserProfileUpdated>());
  assert_eq!(root.listener_count_of::<UserProfileUpdated>(), 1);
  assert_eq!(root.listeners_of::<UserProfileUpdated>().len(), 1);
  assert_eq!(root.listeners_of::<UserProfileUpdated>()[0].event, "**");

  // once_pattern firing removes it from event_names, listeners, count, has_hooks, and priority (even mid-emit).
  let mid_count = Arc::new(AtomicUsize::new(usize::MAX));
  let mc = Arc::clone(&mid_count);
  let r_mid = root.clone();
  let d_once_pat = root
    .once_pattern(
      "user.*",
      move |_| {
        mc.store(r_mid.listener_count("user.*"), Ordering::SeqCst);
        Ok(())
      },
      EventOptions::priority(-30).with_label("once-wild"),
    )
    .unwrap();
  assert_eq!(root.listener_count("user.*"), 3);
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_once_pat), Some(-30));
  root.emit::<UserCreated>(&1).unwrap();
  assert_eq!(mid_count.load(Ordering::SeqCst), 2, "fired once_pattern must not be overcounted mid-emit");
  assert_eq!(root.listener_count("user.*"), 2);
  assert_eq!(root.listener_priority_of::<UserCreated>(&d_once_pat), None);

  // Disposing all listeners empties event_names, counts, and has_hooks.
  for d in [d_any, d_user, d_user_child, d_http, d_auth, d_exact] {
    d.dispose_sync().unwrap();
  }
  assert!(root.event_names().is_empty());
  assert_eq!(root.listener_count("*"), 0);
  assert_eq!(root.listener_count("user.*"), 0);
  assert_eq!(root.listener_count_of::<UserCreated>(), 0);
  assert!(!root.has_hooks("*"));
  assert!(!root.has_hooks_of::<UserCreated>());
  assert!(!root.has_any_hooks());
}

cordis_core::event_key!(PingWrongMode => "test/ping", AsyncMode, i32);
cordis_core::event_key!(AsyncMismatch => "test/async", AsyncMode, String);
cordis_core::event_key!(AsyncWrongMode => "test/async", SyncMode, i32);
cordis_core::event_key!(BailWrongOutput => "test/bail", SyncMode, i32, Option<i32>);
cordis_core::event_key!(BailWrongPayload => "test/bail", SyncMode, String, Option<String>);
cordis_core::event_key!(BailWrongMode => "test/bail", AsyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncBailWrongOutput => "test/async-bail", AsyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncBailWrongPayload => "test/async-bail", AsyncMode, String, Option<i32>);
cordis_core::event_key!(AsyncBailWrongMode => "test/async-bail", SyncMode, i32, Option<i32>);

#[tokio::test]
async fn mismatched_emits_and_bails_preserve_once_listeners_across_all_dispatchers() {
  // 1. Sync `once`: payload mismatch and mode mismatch preserve the listener.
  let root = Context::new();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sync_hits);
  let _d_sync = root
    .once_default::<Ping, _>(move |v| {
      sh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let mm = root.emit::<PingMismatch>(&"bad".to_owned()).unwrap_err();
  assert!(mm.errors.iter().any(|e| e.contains("payload type mismatch")));
  let wm = root.emit_async::<PingWrongMode>(Arc::new(1)).await.unwrap_err();
  assert!(wm.errors.iter().any(|e| e.contains("incompatible sync listener")));
  assert_eq!(root.listener_count_of::<Ping>(), 1);
  assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
  root.emit::<Ping>(&7).unwrap();
  assert_eq!(sync_hits.load(Ordering::SeqCst), 7);
  assert_eq!(root.listener_count_of::<Ping>(), 0);

  // 2. MutSync `once_mut`: payload mismatch and mode mismatch preserve the listener.
  let mut_hits = Arc::new(AtomicUsize::new(0));
  let mh = Arc::clone(&mut_hits);
  let _d_mut = root
    .once_mut_default::<MutSyncEv, _>(move |p, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      p.push("mut-once".into());
      Ok(())
    })
    .unwrap();
  let mm = root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap_err();
  assert!(mm.errors.iter().any(|e| e.contains("payload type mismatch")));
  let wm = root.emit::<MutSyncWrongMode>(&Vec::new()).unwrap_err();
  assert!(wm.errors.iter().any(|e| e.contains("incompatible mut-sync listener")));
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 1);
  let mut mv = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut mv).unwrap();
  assert_eq!(mv, vec!["mut-once"]);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 0);

  // 3. Async `once_async`: payload/mode mismatches on both sequential and parallel emit preserve the listener.
  let async_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&async_hits);
  let _d_async = root
    .once_async_default::<AsyncEv, _, _>(move |v| {
      let ah = Arc::clone(&ah);
      async move {
        ah.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let am = root.emit_async::<AsyncMismatch>(Arc::new("bad".into())).await.unwrap_err();
  assert!(am.errors.iter().any(|e| e.contains("payload type mismatch")));
  let apm = root.emit_async_parallel::<AsyncMismatch>(Arc::new("bad".into()), 2).await.unwrap_err();
  assert!(apm.errors.iter().any(|e| e.contains("payload type mismatch")));
  let awm = root.emit::<AsyncWrongMode>(&1).unwrap_err();
  assert!(awm.errors.iter().any(|e| e.contains("incompatible async listener")));
  assert_eq!(root.listener_count_of::<AsyncEv>(), 1);
  root.emit_async_parallel::<AsyncEv>(Arc::new(5), 2).await.unwrap();
  assert_eq!(async_hits.load(Ordering::SeqCst), 5);
  assert_eq!(root.listener_count_of::<AsyncEv>(), 0);

  // 4. MutAsync `once_mut_async`: payload mismatch and mode mismatch preserve the listener.
  let mut_async_hits = Arc::new(AtomicUsize::new(0));
  let mah = Arc::clone(&mut_async_hits);
  let _d_mut_async = root
    .once_mut_async_default::<MutAsyncEv, _, _>(move |mut p, c| {
      let mah = Arc::clone(&mah);
      async move {
        mah.fetch_add(1, Ordering::SeqCst);
        p.push("mut-async-once".into());
        Ok((p, c))
      }
    })
    .unwrap();
  assert!(matches!(root.emit_mut_async::<MutAsyncMismatch>(0).await, Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  let mawm = root.emit_async::<MutAsyncWrongMode>(Arc::new(Vec::new())).await.unwrap_err();
  assert!(mawm.errors.iter().any(|e| e.contains("incompatible mut-async listener")));
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 1);
  let (out, stopped) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped);
  assert_eq!(out, vec!["mut-async-once"]);
  assert_eq!(mut_async_hits.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 0);

  // 5. Traced dispatchers preserve `once` listeners on mismatch while reporting the error.
  let traced_hits = Arc::new(AtomicUsize::new(0));
  let th = Arc::clone(&traced_hits);
  let _dt_sync = root
    .once::<Ping, _>(
      move |_| {
        th.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default().with_label("t-sync-once"),
    )
    .unwrap();
  let rep_mm = root.emit_traced::<PingMismatch>(&"bad".to_owned());
  assert!(rep_mm.has_errors());
  assert_eq!(rep_mm.called.len(), 1);
  assert_eq!(rep_mm.called[0].label.as_deref(), Some("t-sync-once"));
  assert!(rep_mm.called[0].error.as_deref().is_some_and(|e| e.contains("payload type mismatch")));
  assert_eq!(root.listener_count_of::<Ping>(), 1);
  let rep_ok = root.emit_traced::<Ping>(&1);
  assert!(!rep_ok.has_errors());
  assert_eq!(traced_hits.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count_of::<Ping>(), 0);

  let _dt_mut = root
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("t-mut".into());
        Ok(())
      },
      EventOptions::default().with_label("t-mut-once"),
    )
    .unwrap();
  let mrep_mm = root.emit_mut_traced::<MutSyncMismatch>(&mut 0);
  assert!(mrep_mm.has_errors());
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 1);
  let mut tmv = Vec::new();
  let mrep_ok = root.emit_mut_traced::<MutSyncEv>(&mut tmv);
  assert!(!mrep_ok.has_errors());
  assert_eq!(tmv, vec!["t-mut"]);
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 0);

  let _dt_async = root.once_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default().with_label("t-async-once")).unwrap();
  let arep_mm = root.emit_async_traced::<AsyncMismatch>(Arc::new("bad".into())).await;
  assert!(arep_mm.has_errors());
  assert_eq!(root.listener_count_of::<AsyncEv>(), 1);
  let arep_ok = root.emit_async_traced::<AsyncEv>(Arc::new(1)).await;
  assert!(!arep_ok.has_errors());
  assert_eq!(arep_ok.called.len(), 1);
  assert_eq!(root.listener_count_of::<AsyncEv>(), 0);

  let _dt_mut_async = root
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("t-mut-async".into());
        Ok((p, c))
      },
      EventOptions::default().with_label("t-mut-async-once"),
    )
    .unwrap();
  let (tma_bad_out, tma_rep_mm) = root.emit_mut_async_traced::<MutAsyncMismatch>(9).await;
  assert_eq!(tma_bad_out, None);
  assert!(tma_rep_mm.has_errors());
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 1);
  let (tma_ok_out, tma_rep_ok) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(!tma_rep_ok.has_errors());
  assert_eq!(tma_ok_out, Some(vec!["t-mut-async".to_string()]));
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 0);

  // 6. Sync `bail` and async `bail_async` preserve `once` listeners on output, payload, and mode mismatches.
  let _db_sync = root.once_default::<BailEv, _>(|v| Ok(Some(format!("bail:{v}")))).unwrap();
  assert!(matches!(root.bail::<BailWrongOutput, _>(&1), Err(CoreError::Custom(m)) if m.contains("bail output type mismatch")));
  assert!(matches!(root.bail::<BailWrongPayload, _>(&"bad".to_owned()), Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  assert!(matches!(root.bail_async::<BailWrongMode, _>(Arc::new(1)).await, Err(CoreError::Custom(m)) if m.contains("incompatible sync listener")));
  assert_eq!(root.listener_count_of::<BailEv>(), 1);
  assert_eq!(root.bail::<BailEv, _>(&9).unwrap(), Some("bail:9".into()));
  assert_eq!(root.listener_count_of::<BailEv>(), 0);

  let _db_async = root.once_async_default::<AsyncBailEv, _, _>(|v| async move { Ok(Some(*v + 1)) }).unwrap();
  assert!(matches!(root.bail_async::<AsyncBailWrongOutput, _>(Arc::new(1)).await, Err(CoreError::Custom(m)) if m.contains("bail output type mismatch")));
  assert!(matches!(root.bail_async::<AsyncBailWrongPayload, _>(Arc::new("bad".into())).await, Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  assert!(matches!(root.bail::<AsyncBailWrongMode, _>(&1), Err(CoreError::Custom(m)) if m.contains("incompatible async listener")));
  assert_eq!(root.listener_count_of::<AsyncBailEv>(), 1);
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(41)).await.unwrap(), Some(42));
  assert_eq!(root.listener_count_of::<AsyncBailEv>(), 0);

  // 7. Out-of-scope and already-disposed mismatched `once` listeners are ignored without false mismatch errors.
  let child = root.with_child_scope();
  let _oos_sync = child.once::<Ping, _>(|_| Ok(()), EventOptions::default().with_label("oos-sync")).unwrap();
  let _oos_mut = child.once_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default().with_label("oos-mut")).unwrap();
  let _oos_async = child.once_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default().with_label("oos-async")).unwrap();
  let _oos_mut_async = child.once_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::default().with_label("oos-mut-async")).unwrap();
  let _oos_bail = child.once_default::<BailEv, _>(|_| Ok(Some("child".into()))).unwrap();
  let _oos_async_bail = child.once_async_default::<AsyncBailEv, _, _>(|_| async { Ok(Some(1)) }).unwrap();

  root.emit::<PingMismatch>(&"ignored".to_owned()).unwrap();
  assert!(!root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap());
  root.emit_async::<AsyncMismatch>(Arc::new("ignored".into())).await.unwrap();
  root.emit_async_parallel::<AsyncMismatch>(Arc::new("ignored".into()), 2).await.unwrap();
  assert_eq!(root.emit_mut_async::<MutAsyncMismatch>(3).await.unwrap(), (3, false));
  assert_eq!(root.bail::<BailWrongOutput, _>(&1).unwrap(), None);
  assert_eq!(root.bail_async::<AsyncBailWrongOutput, _>(Arc::new(1)).await.unwrap(), None);

  let oos_rep = root.emit_traced::<PingMismatch>(&"ignored".to_owned());
  assert!(!oos_rep.has_errors());
  assert!(oos_rep.called.is_empty());
  assert_eq!(oos_rep.skipped.len(), 1);
  assert_eq!(oos_rep.skipped[0].reason, SkipReason::OutOfScope);

  // Disposed listener mid-emit is skipped as AlreadyFiredOrDisposed without false mismatch error.
  let disp_root = Context::new();
  let target_disp: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let td = Arc::clone(&target_disp);
  let _d_first = disp_root
    .on::<PingMismatch, _>(
      move |_| {
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::priority(-10).with_label("disposer"),
    )
    .unwrap();
  let d_victim = disp_root.once::<Ping, _>(|_| Ok(()), EventOptions::priority(10).with_label("disposed-mismatch")).unwrap();
  *target_disp.lock().unwrap() = Some(d_victim);
  let disp_rep = disp_root.emit_traced::<PingMismatch>(&"ok".to_owned());
  assert!(!disp_rep.has_errors());
  assert_eq!(disp_rep.called.len(), 1);
  assert_eq!(disp_rep.skipped.len(), 1);
  assert_eq!(disp_rep.skipped[0].label.as_deref(), Some("disposed-mismatch"));
  assert_eq!(disp_rep.skipped[0].reason, SkipReason::AlreadyFiredOrDisposed);
}

#[test]
fn concurrent_valid_and_mismatched_emits_fire_once_listener_exactly_once() {
  let root = Context::new();
  for _ in 0..32 {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let _d = root
      .once_default::<Ping, _>(move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for i in 0..8 {
      let ctx = root.clone();
      let b = Arc::clone(&barrier);
      handles.push(std::thread::spawn(move || {
        b.wait();
        if i % 2 == 0 {
          let _ = ctx.emit::<Ping>(&1);
        } else {
          let _ = ctx.emit::<PingMismatch>(&"bad".to_owned());
        }
      }));
    }
    for jh in handles {
      jh.join().unwrap();
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "once listener must execute exactly once under concurrent valid + mismatched emits");
    assert_eq!(root.listener_count_of::<Ping>(), 0);
  }
}

#[test]
fn wildcard_epoch_hook_snap_caching_priority_tiebreak_once_scope_panic_and_churn() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  // 1. Unrelated wildcard does not disturb exact FastSyncSlice / FastMutSyncSlice dispatch.
  let unrelated_hits = Arc::new(AtomicUsize::new(0));
  let uh = Arc::clone(&unrelated_hits);
  let d_unrelated = root
    .on_pattern_default("audit.*", move |_| {
      uh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&exact_hits);
  let d_exact = root
    .on_default::<Ping, _>(move |v| {
      eh.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&3).unwrap();
  root.emit::<Ping>(&4).unwrap();
  assert_eq!(exact_hits.load(Ordering::Relaxed), 7);
  assert_eq!(unrelated_hits.load(Ordering::Relaxed), 0);
  d_unrelated.dispose_sync().unwrap();
  root.emit::<Ping>(&5).unwrap();
  assert_eq!(exact_hits.load(Ordering::Relaxed), 12);
  d_exact.dispose_sync().unwrap();

  // 2. Exact + matching wildcard priority ordering & exact-before-wildcard tie-breaking, once, scope, and panic isolation.
  let child = root.with_child_scope();
  let o1 = Arc::clone(&order);
  let d_e0 = root
    .on::<Ping, _>(
      move |_| {
        o1.lock().unwrap().push("exact-0");
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let o2 = Arc::clone(&order);
  let d_w0 = root
    .on_pattern(
      "test/*",
      move |_| {
        o2.lock().unwrap().push("wild-0");
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let o3 = Arc::clone(&order);
  let _d_w_once = root
    .once_pattern(
      "test/*",
      move |_| {
        o3.lock().unwrap().push("wild-once--5");
        Ok(())
      },
      EventOptions::priority(-5),
    )
    .unwrap();
  let o4 = Arc::clone(&order);
  let d_child_w = child
    .on_pattern(
      "test/*",
      move |_| {
        o4.lock().unwrap().push("child-wild-1");
        Ok(())
      },
      EventOptions::priority(1),
    )
    .unwrap();
  let d_panic = root.on_pattern("test/*", |_| panic!("wild-panic"), EventOptions::priority(2)).unwrap();
  let o5 = Arc::clone(&order);
  let d_e3 = root
    .on::<Ping, _>(
      move |_| {
        o5.lock().unwrap().push("exact-3");
        Ok(())
      },
      EventOptions::priority(3),
    )
    .unwrap();

  let err1 = root.emit::<Ping>(&1).unwrap_err();
  assert_eq!(err1.errors.len(), 1);
  assert!(err1.errors[0].contains("wild-panic"));
  assert_eq!(*order.lock().unwrap(), vec!["wild-once--5", "exact-0", "wild-0", "exact-3"]);

  // Second emit on child scope: once listener is gone, child-scoped wildcard runs, panic still isolated.
  order.lock().unwrap().clear();
  let err2 = child.emit::<Ping>(&1).unwrap_err();
  assert_eq!(err2.errors.len(), 1);
  assert_eq!(*order.lock().unwrap(), vec!["exact-0", "wild-0", "child-wild-1", "exact-3"]);

  d_e0.dispose_sync().unwrap();
  d_w0.dispose_sync().unwrap();
  d_child_w.dispose_sync().unwrap();
  d_panic.dispose_sync().unwrap();
  d_e3.dispose_sync().unwrap();

  // 3. MutSync exact + wildcard priority ordering and stop_propagation.
  let mut_log = Arc::new(Mutex::new(Vec::<String>::new()));
  let ml1 = Arc::clone(&mut_log);
  let d_mw = root
    .on_pattern(
      "test/*",
      move |ev| {
        if let Some(v) = ev.downcast_payload::<Vec<String>>() {
          ml1.lock().unwrap().push(format!("wild:{}", v.len()));
        }
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let d_me1 = root
    .on_mut::<MutSyncEv, _>(
      |v, ctrl| {
        v.push("exact-0".into());
        ctrl.stop_propagation();
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let mut payload = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload).unwrap());
  assert_eq!(payload, vec!["exact-0"]);
  // Exact priority 0 runs before wildcard priority 0 and stops propagation before wildcard.
  assert!(mut_log.lock().unwrap().is_empty());
  d_me1.dispose_sync().unwrap();
  d_mw.dispose_sync().unwrap();

  // 4. Wildcard-only topic (single-bucket and multi-bucket).
  let wo_hits = Arc::new(AtomicUsize::new(0));
  let wh1 = Arc::clone(&wo_hits);
  let d_wo1 = root
    .on_pattern_default("test/*", move |_| {
      wh1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(wo_hits.load(Ordering::Relaxed), 1);
  let wh2 = Arc::clone(&wo_hits);
  let d_wo2 = root
    .on_any_default(move |_| {
      wh2.fetch_add(10, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(wo_hits.load(Ordering::Relaxed), 12);
  d_wo1.dispose_sync().unwrap();
  d_wo2.dispose_sync().unwrap();

  // 5. Concurrent wildcard registration/disposal during multi-threaded emit and emit_mut.
  let c_hits = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&c_hits);
  let d_hot = root
    .on_default::<Ping, _>(move |_| {
      ch.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_mut = root
    .on_mut_default::<MutSyncEv, _>(|v, _| {
      v.push("m".into());
      Ok(())
    })
    .unwrap();
  let barrier = Arc::new(std::sync::Barrier::new(6));
  std::thread::scope(|s| {
    for t in 0..4 {
      let r = root.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        for i in 0..500_i32 {
          if t % 2 == 0 {
            r.emit::<Ping>(&i).unwrap();
          } else {
            let mut v = Vec::new();
            r.emit_mut::<MutSyncEv>(&mut v).unwrap();
            assert_eq!(v.len(), 1);
          }
        }
      });
    }
    for w in 0..2 {
      let r = root.clone();
      let b = Arc::clone(&barrier);
      s.spawn(move || {
        b.wait();
        let pat = if w == 0 { "test/*" } else { "unrelated/*" };
        for _ in 0..200 {
          let d = r.on_pattern_default(pat, |_| Ok(())).unwrap();
          d.dispose_sync().unwrap();
        }
      });
    }
  });
  assert_eq!(c_hits.load(Ordering::Relaxed), 1_000);
  d_hot.dispose_sync().unwrap();
  d_mut.dispose_sync().unwrap();
}

cordis_core::event_key!(OrderCreatedAsync => "order.created", AsyncMode, (u64, String));
cordis_core::event_key!(JobDoneSync => "job.done.sync", SyncMode, (u64, String));
cordis_core::event_key!(JobDoneAsync => "job.done.async", AsyncMode, (u64, String));

#[tokio::test]
async fn async_wildcard_priority_ordering_once_error_panic_and_subscriptions() {
  // Verify Debug, Clone, downcast_payload, and into_payload on AsyncWildcardEvent.
  let sample = AsyncWildcardEvent { name: OrderCreatedAsync::NAME, payload: Arc::new((7_u64, "ok".to_owned())) };
  assert!(format!("{sample:?}").contains("order.created"));
  assert_eq!(sample.downcast_payload::<(u64, String)>(), Some(&(7_u64, "ok".to_owned())));
  assert!(sample.downcast_payload::<i32>().is_none());
  let cloned = sample.clone();
  assert!(cloned.into_payload::<i32>().is_none());
  assert_eq!(sample.into_payload::<(u64, String)>().as_deref(), Some(&(7_u64, "ok".to_owned())));

  let root = Context::new();
  let child = root.with_child_scope();

  // Invalid patterns return an error.
  assert_invalid_pattern(root.on_pattern_async("order", |_| async { Ok(()) }, EventOptions::default()), "order");
  assert_invalid_pattern(root.once_pattern_async("order..*", |_| async { Ok(()) }, EventOptions::default()), "order..*");
  assert_invalid_pattern(root.once_pattern_async("order.a/b.*", |_| async { Ok(()) }, EventOptions::default()), "order.a/b.*");

  // 1. Lower-number-first priority ordering across exact, sync wildcard, and async wildcard.
  let order = Arc::new(Mutex::new(Vec::<String>::new()));

  let o = Arc::clone(&order);
  let _d_once_pat = root
    .once_pattern_async(
      "order.*",
      move |ev| {
        let o = Arc::clone(&o);
        async move {
          tokio::task::yield_now().await;
          let (id, tag) = ev.downcast_payload::<(u64, String)>().expect("payload type");
          o.lock().unwrap().push(format!("async-wild-once:-10:{}:{id}:{tag}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(-10).with_label("aw-once"),
    )
    .unwrap();

  let o = Arc::clone(&order);
  let d_exact0 = root
    .on_async::<OrderCreatedAsync, _, _>(
      move |p| {
        let o = Arc::clone(&o);
        async move {
          o.lock().unwrap().push(format!("exact:0:{}", p.0));
          Ok(())
        }
      },
      EventOptions::priority(0).with_label("exact-0"),
    )
    .unwrap();

  let o = Arc::clone(&order);
  let d_sync_w0 = root
    .on_pattern(
      "order.*",
      move |ev| {
        let (id, _) = ev.downcast_payload::<(u64, String)>().expect("payload type");
        o.lock().unwrap().push(format!("sync-wild:0:{id}"));
        Ok(())
      },
      EventOptions::priority(0).with_label("sw-0"),
    )
    .unwrap();

  let o = Arc::clone(&order);
  let d_async_w0 = root
    .on_pattern_async(
      "order.*",
      move |ev| {
        let o = Arc::clone(&o);
        async move {
          tokio::task::yield_now().await;
          let p = ev.into_payload::<(u64, String)>().expect("payload arc");
          o.lock().unwrap().push(format!("async-wild:0:{}", p.0));
          Ok(())
        }
      },
      EventOptions::priority(0).with_label("aw-0"),
    )
    .unwrap();

  let o = Arc::clone(&order);
  let d_child_aw = child
    .on_any_async(
      move |ev| {
        let o = Arc::clone(&o);
        async move {
          o.lock().unwrap().push(format!("child-any:5:{}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(5).with_label("child-aw"),
    )
    .unwrap();

  let o = Arc::clone(&order);
  let _d_once_any = root
    .once_any_async(
      move |ev| {
        let o = Arc::clone(&o);
        async move {
          tokio::task::yield_now().await;
          o.lock().unwrap().push(format!("any-once:10:{}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(10).with_label("any-once"),
    )
    .unwrap();

  // Introspection metadata & serde roundtrip for EventListenerKind::AsyncWildcard.
  let kind_bytes = postcard::to_allocvec(&EventListenerKind::AsyncWildcard).unwrap();
  assert_eq!(postcard::from_bytes::<EventListenerKind>(&kind_bytes).unwrap(), EventListenerKind::AsyncWildcard);
  assert_eq!(root.listener_priority("order.*", &d_async_w0), Some(0));
  assert_eq!(root.listener_priority(OrderCreatedAsync::NAME, &d_async_w0), Some(0));
  assert!(root.event_names().contains(&"order.*".to_owned()));
  assert!(root.event_names().contains(&"**".to_owned()));
  let infos = root.listeners_of::<OrderCreatedAsync>();
  assert_eq!(infos.len(), 6);
  assert_eq!(infos[0].kind, EventListenerKind::AsyncWildcard);
  assert_eq!(infos[0].payload_type, "AsyncWildcardEvent");
  assert_eq!(infos[0].output_type, "()");
  assert_eq!(infos[0].priority, -10);

  // emit_async awaits async wildcards in priority order and disposes once listeners.
  root.emit_async::<OrderCreatedAsync>(Arc::new((1, "first".into()))).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["async-wild-once:-10:order.created:1:first", "exact:0:1", "sync-wild:0:1", "async-wild:0:1", "any-once:10:order.created"]);
  // Both once async wildcards are disposed now.
  assert_eq!(root.listener_count_of::<OrderCreatedAsync>(), 4);

  // emit_async_parallel (concurrency 1) preserves priority order; child scope includes child async wildcard.
  order.lock().unwrap().clear();
  child.emit_async_parallel::<OrderCreatedAsync>(Arc::new((2, "par".into())), 1).await.unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["exact:0:2", "sync-wild:0:2", "async-wild:0:2", "child-any:5:order.created"]);

  // emit_async_traced records AsyncWildcard traces and skipped out-of-scope AsyncWildcard.
  order.lock().unwrap().clear();
  let rep = root.emit_async_traced::<OrderCreatedAsync>(Arc::new((3, "traced".into()))).await;
  assert!(!rep.has_errors());
  assert_eq!(rep.called.len(), 3);
  assert_eq!(rep.called[0].kind, EventListenerKind::Async);
  assert!(!rep.called[0].wildcard);
  assert_eq!(rep.called[1].kind, EventListenerKind::Wildcard);
  assert!(rep.called[1].wildcard);
  assert_eq!(rep.called[2].kind, EventListenerKind::AsyncWildcard);
  assert!(rep.called[2].wildcard);
  assert_eq!(rep.skipped.len(), 1);
  assert_eq!(rep.skipped[0].kind, EventListenerKind::AsyncWildcard);
  assert!(rep.skipped[0].wildcard);
  assert_eq!(rep.skipped[0].reason, cordis_core::SkipReason::OutOfScope);

  for d in [d_exact0, d_sync_w0, d_async_w0, d_child_aw] {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<OrderCreatedAsync>(), 0);

  // 2. Error, sync panic, and async panic capture without aborting sibling listeners.
  let survived = Arc::new(AtomicUsize::new(0));
  let _d_err = root.on_pattern_async("order.*", |_| async { Err(CoreError::custom("aw-err")) }, EventOptions::priority(-3)).unwrap();
  let _d_sync_panic = root.on_pattern_async("order.*", |_| -> std::future::Ready<Result<(), CoreError>> { panic!("aw-sync-panic") }, EventOptions::priority(-2)).unwrap();
  let _d_async_panic = root
    .on_any_async(
      |_| async {
        tokio::task::yield_now().await;
        panic!("aw-async-panic");
      },
      EventOptions::priority(-1),
    )
    .unwrap();
  let s_clone = Arc::clone(&survived);
  let _d_tail = root
    .on_async::<OrderCreatedAsync, _, _>(
      move |_| {
        let s = Arc::clone(&s_clone);
        async move {
          s.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::priority(10),
    )
    .unwrap();

  let agg = root.emit_async::<OrderCreatedAsync>(Arc::new((9, "err".into()))).await.unwrap_err();
  assert_eq!(agg.errors.len(), 3);
  assert!(agg.errors[0].contains("aw-err"));
  assert!(agg.errors[1].contains("aw-sync-panic"));
  assert!(agg.errors[2].contains("aw-async-panic"));
  assert_eq!(survived.load(Ordering::SeqCst), 1);

  let par_agg = root.emit_async_parallel::<OrderCreatedAsync>(Arc::new((10, "par-err".into())), 4).await.unwrap_err();
  assert_eq!(par_agg.errors.len(), 3);
  assert_eq!(survived.load(Ordering::SeqCst), 2);

  let traced = root.emit_async_traced::<OrderCreatedAsync>(Arc::new((11, "traced-err".into()))).await;
  assert!(traced.has_errors());
  assert_eq!(traced.called.len(), 4);
  assert!(traced.called[0].error.as_deref().is_some_and(|e| e.contains("aw-err")));
  assert!(traced.called[1].error.as_deref().is_some_and(|e| e.contains("aw-sync-panic")));
  assert!(traced.called[2].error.as_deref().is_some_and(|e| e.contains("aw-async-panic")));
  assert!(traced.called[3].error.is_none());
  assert_eq!(survived.load(Ordering::SeqCst), 3);

  // 3. EventSubscriptions / EventSubscriber methods for async wildcards.
  struct AsyncWildSub(Arc<AtomicUsize>);
  impl EventSubscriber for AsyncWildSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      let c1 = Arc::clone(&self.0);
      let c2 = Arc::clone(&self.0);
      let c3 = Arc::clone(&self.0);
      let c4 = Arc::clone(&self.0);
      reg
        .on_any_async_default(move |_| {
          let c = Arc::clone(&c1);
          async move {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(())
          }
        })?
        .once_any_async_default(move |_| {
          let c = Arc::clone(&c2);
          async move {
            c.fetch_add(10, Ordering::SeqCst);
            Ok(())
          }
        })?
        .on_pattern_async_default("order.*", move |_| {
          let c = Arc::clone(&c3);
          async move {
            c.fetch_add(100, Ordering::SeqCst);
            Ok(())
          }
        })?
        .once_pattern_async_default("order.*", move |_| {
          let c = Arc::clone(&c4);
          async move {
            c.fetch_add(1000, Ordering::SeqCst);
            Ok(())
          }
        })?;
      Ok(())
    }
  }

  let sub_root = Context::new();
  let sub_hits = Arc::new(AtomicUsize::new(0));
  let d_sub = sub_root.subscribe(AsyncWildSub(Arc::clone(&sub_hits))).unwrap();
  sub_root.emit_async::<OrderCreatedAsync>(Arc::new((1, "s1".into()))).await.unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1111);
  sub_root.emit_async::<OrderCreatedAsync>(Arc::new((2, "s2".into()))).await.unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1212);
  d_sub.dispose_sync().unwrap();
  assert_eq!(sub_root.listener_count_of::<OrderCreatedAsync>(), 0);
}

#[tokio::test]
async fn async_wildcard_non_interference_with_sync_mut_sync_and_mut_async() {
  let root = Context::new();
  let async_wild_hits = Arc::new(AtomicUsize::new(0));
  let once_wild_hits = Arc::new(AtomicUsize::new(0));

  let aw1 = Arc::clone(&async_wild_hits);
  let d_any = root
    .on_any_async_default(move |_| {
      let aw = Arc::clone(&aw1);
      async move {
        aw.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let aw2 = Arc::clone(&async_wild_hits);
  let d_pat = root
    .on_pattern_async_default("test/*", move |_| {
      let aw = Arc::clone(&aw2);
      async move {
        aw.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let ow1 = Arc::clone(&once_wild_hits);
  let _d_once_any = root
    .once_any_async_default(move |_| {
      let ow = Arc::clone(&ow1);
      async move {
        ow.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let ow2 = Arc::clone(&once_wild_hits);
  let _d_once_pat = root
    .once_pattern_async_default("test/*", move |_| {
      let ow = Arc::clone(&ow2);
      async move {
        ow.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();

  // Wildcard-only SyncMode / MutSyncMode / MutAsyncMode emits succeed cleanly without errors.
  root.emit::<Ping>(&1).unwrap();
  let sync_rep = root.emit_traced::<Ping>(&1);
  assert!(!sync_rep.has_errors());
  assert!(sync_rep.called.is_empty());

  let mut v = Vec::new();
  assert!(!root.emit_mut::<MutSyncEv>(&mut v).unwrap());
  let mut_rep = root.emit_mut_traced::<MutSyncEv>(&mut v);
  assert!(!mut_rep.has_errors());
  assert!(mut_rep.called.is_empty());

  // emit_mut_with and emit_mut_async_with skip payload construction when only async wildcards exist.
  assert_eq!(root.emit_mut_with::<MutSyncEv>(|| panic!("should not construct payload")).unwrap(), None);
  assert_eq!(root.emit_mut_async_with::<MutAsyncEv>(|| panic!("should not construct payload")).await.unwrap(), None);

  let (out, stopped) = root.emit_mut_async::<MutAsyncEv>(vec!["init".into()]).await.unwrap();
  assert!(!stopped);
  assert_eq!(out, vec!["init"]);
  let (out_traced, ma_rep) = root.emit_mut_async_traced::<MutAsyncEv>(vec!["t".into()]).await;
  assert_eq!(out_traced, Some(vec!["t".into()]));
  assert!(!ma_rep.has_errors());
  assert!(ma_rep.called.is_empty());

  // Now register exact SyncMode, MutSyncMode, and MutAsyncMode listeners and verify clean dispatch.
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sync_hits);
  let d_sync = root
    .on_default::<Ping, _>(move |x| {
      sh.fetch_add(*x as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let d_mut = root
    .on_mut_default::<MutSyncEv, _>(|vec, _| {
      vec.push("mut".into());
      Ok(())
    })
    .unwrap();
  let d_mut_async = root
    .on_mut_async_default::<MutAsyncEv, _, _>(|mut vec, ctrl| async move {
      vec.push("mut-async".into());
      Ok((vec, ctrl))
    })
    .unwrap();

  root.emit::<Ping>(&7).unwrap();
  assert_eq!(sync_hits.load(Ordering::SeqCst), 7);
  let mut mv = Vec::new();
  assert!(!root.emit_mut::<MutSyncEv>(&mut mv).unwrap());
  assert_eq!(mv, vec!["mut"]);
  let (mav, _) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert_eq!(mav, vec!["mut-async"]);

  // Async wildcards were never invoked and once async wildcards are still armed!
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(once_wild_hits.load(Ordering::SeqCst), 0);

  // Emitting an AsyncMode event now invokes all 4 async wildcards and disposes both once hooks.
  root.emit_async::<AsyncEv>(Arc::new(42)).await.unwrap();
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 2);
  assert_eq!(once_wild_hits.load(Ordering::SeqCst), 2);

  root.emit_async::<AsyncEv>(Arc::new(43)).await.unwrap();
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 4);
  assert_eq!(once_wild_hits.load(Ordering::SeqCst), 2);

  for d in [d_any, d_pat, d_sync, d_mut, d_mut_async] {
    d.dispose_sync().unwrap();
  }
}

#[tokio::test]
async fn wait_for_when_and_wait_for_async_when_filtering_disposal_abort_drop_and_concurrency() {
  let root = Context::new();

  // 1. Sync wait_for_when ignores non-matching payloads and disposes immediately on first match.
  let waiter = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 42, EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  root.emit::<JobDoneSync>(&(1, "skip".into())).unwrap();
  root.emit::<JobDoneSync>(&(2, "skip".into())).unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  root.emit::<JobDoneSync>(&(42, "hit".into())).unwrap();
  // Hook is disposed immediately on match, even before awaiting `waiter`.
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  root.emit::<JobDoneSync>(&(42, "second".into())).unwrap();
  assert_eq!(waiter.await.unwrap(), (42, "hit".into()));

  // 2. Async wait_for_async_when ignores non-matching payloads and disposes immediately on match.
  let async_waiter = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 99, EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  root.emit_async::<JobDoneAsync>(Arc::new((10, "no".into()))).await.unwrap();
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  root.emit_async::<JobDoneAsync>(Arc::new((99, "yes".into()))).await.unwrap();
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);
  assert_eq!(*async_waiter.await.unwrap(), (99, "yes".into()));

  // 3. AbortSignal (pre-aborted and mid-wait) and future drop cleanup.
  let pre_ac = AbortController::new();
  pre_ac.abort_with_reason("pre-cancelled");
  let pre_res = root.wait_for_when::<JobDoneSync, _>(|_| true, EventOptions::default(), Some(pre_ac.signal())).await;
  assert_eq!(pre_res, Err(CoreError::custom("pre-cancelled")));
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);

  let ac = AbortController::new();
  let aborted_sync = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 123, EventOptions::default(), Some(ac.signal()));
  let aborted_async = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 123, EventOptions::default(), Some(ac.signal()));
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  ac.abort();
  assert_eq!(aborted_sync.await, Err(CoreError::Aborted));
  assert_eq!(aborted_async.await, Err(CoreError::Aborted));
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);

  let dropped_sync = root.wait_for_when::<JobDoneSync, _>(|_| false, EventOptions::default(), None);
  let dropped_async = root.wait_for_async_when::<JobDoneAsync, _>(|_| false, EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  drop(dropped_sync);
  drop(dropped_async);
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);

  // 4. Concurrent filtered waiting under interleaved traffic (both sync and async).
  const N: u64 = 16;
  let mut sync_waiters = Vec::with_capacity(N as usize);
  let mut async_waiters = Vec::with_capacity(N as usize);
  for id in 0..N {
    sync_waiters.push((id, tokio::spawn(root.wait_for_when::<JobDoneSync, _>(move |p| p.0 == id, EventOptions::default(), None))));
    async_waiters.push((id, tokio::spawn(root.wait_for_async_when::<JobDoneAsync, _>(move |p| p.0 == id, EventOptions::default(), None))));
  }
  assert_eq!(root.listener_count_of::<JobDoneSync>(), N as usize);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), N as usize);

  // Emit in reverse/interleaved order concurrently.
  let mut emitters = Vec::new();
  for id in (0..N).rev() {
    let ctx = root.clone();
    emitters.push(tokio::spawn(async move {
      ctx.emit::<JobDoneSync>(&(id, format!("sync-{id}"))).unwrap();
      ctx.emit_async::<JobDoneAsync>(Arc::new((id, format!("async-{id}")))).await.unwrap();
    }));
  }
  for e in emitters {
    e.await.unwrap();
  }
  for (id, w) in sync_waiters {
    assert_eq!(w.await.unwrap().unwrap(), (id, format!("sync-{id}")));
  }
  for (id, w) in async_waiters {
    assert_eq!(*w.await.unwrap().unwrap(), (id, format!("async-{id}")));
  }
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);
}

#[tokio::test]
async fn wait_for_when_and_wait_for_async_when_predicate_panic_cleanup() {
  let root = Context::new();

  // 1. Sync wait_for_when: panicking predicate disposes listener immediately, resolves waiter future, and returns panic error to emitter.
  let sync_waiter = root.wait_for_when::<JobDoneSync, _>(
    |p| {
      assert!(p.0 != 2, "sync-pred-boom");
      p.0 == 3
    },
    EventOptions::default(),
    None,
  );
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  // Non-matching payload leaves waiter active.
  root.emit::<JobDoneSync>(&(1, "skip".into())).unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  // Panicking payload returns error to emitter and disposes waiter immediately.
  let err = root.emit::<JobDoneSync>(&(2, "boom".into())).unwrap_err();
  assert_eq!(err.errors.len(), 1);
  assert!(err.errors[0].contains("sync-pred-boom"), "unexpected error: {err:?}");
  // Listener is disposed immediately even before awaiting the waiter future.
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  assert_eq!(sync_waiter.await, Err(CoreError::Disposed));
  // Subsequent emits succeed cleanly and new waiters work normally.
  root.emit::<JobDoneSync>(&(2, "clean".into())).unwrap();
  let sync_waiter2 = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 3, EventOptions::default(), None);
  root.emit::<JobDoneSync>(&(3, "ok".into())).unwrap();
  assert_eq!(sync_waiter2.await.unwrap(), (3, "ok".into()));
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);

  // 2. Async wait_for_async_when: panicking predicate disposes listener immediately, resolves waiter future, and returns panic error to emitter.
  let async_waiter = root.wait_for_async_when::<JobDoneAsync, _>(
    |p| {
      assert!(p.0 != 20, "async-pred-boom");
      p.0 == 30
    },
    EventOptions::default(),
    None,
  );
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  root.emit_async::<JobDoneAsync>(Arc::new((10, "skip".into()))).await.unwrap();
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  let aerr = root.emit_async::<JobDoneAsync>(Arc::new((20, "boom".into()))).await.unwrap_err();
  assert_eq!(aerr.errors.len(), 1);
  assert!(aerr.errors[0].contains("async-pred-boom"), "unexpected error: {aerr:?}");
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);
  assert_eq!(async_waiter.await, Err(CoreError::Disposed));
  // Subsequent async emits succeed cleanly and new waiters work normally.
  root.emit_async::<JobDoneAsync>(Arc::new((20, "clean".into()))).await.unwrap();
  let async_waiter2 = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 30, EventOptions::default(), None);
  root.emit_async::<JobDoneAsync>(Arc::new((30, "ok".into()))).await.unwrap();
  assert_eq!(*async_waiter2.await.unwrap(), (30, "ok".into()));
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 0);

  // 3. Concurrent panicking emits during waiter registration must never leak listeners or hang waiters.
  let done = Arc::new(AtomicBool::new(false));
  let start = Arc::new(Barrier::new(2));
  let emit_ctx = root.clone();
  let emit_done = Arc::clone(&done);
  let emit_start = Arc::clone(&start);
  let emitter = std::thread::spawn(move || {
    emit_start.wait();
    while !emit_done.load(Ordering::Acquire) {
      let _ = emit_ctx.emit::<JobDoneSync>(&(99, "race-boom".into()));
    }
  });
  start.wait();
  for _ in 0..64 {
    let w = root.wait_for_when::<JobDoneSync, _>(
      |p| {
        assert!(p.0 != 99, "race-pred-boom");
        false
      },
      EventOptions::default(),
      None,
    );
    let _ = root.emit::<JobDoneSync>(&(99, "race-boom".into()));
    assert_eq!(w.await, Err(CoreError::Disposed));
  }
  done.store(true, Ordering::Release);
  emitter.join().unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
}

#[tokio::test]
async fn traced_mut_async_error_skip_attribution_and_prior_error_serde() {
  assert_eq!(postcard_roundtrip(&SkipReason::PriorError), SkipReason::PriorError);

  let root = Context::new();
  let child = root.with_child_scope();
  let should_fail = Arc::new(AtomicBool::new(true));
  let disp_target: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let async_wild_hits = Arc::new(AtomicUsize::new(0));
  let once_hits = Arc::new(AtomicUsize::new(0));

  let _before = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("before".into());
        Ok((p, c))
      },
      EventOptions::priority(-10).with_label("before-ok"),
    )
    .unwrap();

  let sf = Arc::clone(&should_fail);
  let dt = Arc::clone(&disp_target);
  let _failing = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let sf = Arc::clone(&sf);
        let dt = Arc::clone(&dt);
        async move {
          if let Some(d) = dt.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          if sf.load(Ordering::SeqCst) {
            return Err(CoreError::custom("mut-async-boom"));
          }
          p.push("failing-recovered".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(-5).with_label("failing"),
    )
    .unwrap();

  let _oos = child.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(0).with_label("oos-after")).unwrap();

  let d_dead = root.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(5).with_label("dead-after")).unwrap();
  *disp_target.lock().unwrap() = Some(d_dead);

  let wh = Arc::clone(&wild_hits);
  let _wild = root
    .on_pattern(
      "test/*",
      move |_| {
        wh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::priority(10).with_label("wild-after"),
    )
    .unwrap();

  let awh = Arc::clone(&async_wild_hits);
  let _async_wild = root
    .on_pattern_async(
      "test/*",
      move |_| {
        let awh = Arc::clone(&awh);
        async move {
          awh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::priority(12).with_label("async-wild-after"),
    )
    .unwrap();

  let oh = Arc::clone(&once_hits);
  let _once = root
    .once_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let oh = Arc::clone(&oh);
        async move {
          oh.fetch_add(1, Ordering::SeqCst);
          p.push("once-ran".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(15).with_label("once-after"),
    )
    .unwrap();

  let _regular = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("regular-ran".into());
        Ok((p, c))
      },
      EventOptions::priority(20).with_label("regular-after"),
    )
    .unwrap();

  let (out, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out, None);
  assert!(rep.has_errors());
  assert_eq!(rep.stopped_by, None);
  assert!(!rep.is_propagation_stopped());
  assert_eq!(rep.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("before-ok"), Some("failing")]);
  assert!(rep.called[0].error.is_none());
  assert!(rep.called[1].error.as_deref().is_some_and(|e| e.contains("mut-async-boom")));
  assert_eq!(
    rep.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(),
    vec![
      (Some("oos-after"), SkipReason::OutOfScope),
      (Some("dead-after"), SkipReason::AlreadyFiredOrDisposed),
      (Some("wild-after"), SkipReason::PriorError),
      (Some("once-after"), SkipReason::PriorError),
      (Some("regular-after"), SkipReason::PriorError),
    ]
  );
  assert_eq!(wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(postcard_roundtrip(&rep), rep);

  // Subsequent emit without error: unconsumed once listener MUST still fire.
  should_fail.store(false, Ordering::SeqCst);
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out2, Some(vec!["before".to_string(), "failing-recovered".to_string(), "once-ran".to_string(), "regular-ran".to_string()]));
  assert!(!rep2.has_errors());
  assert_eq!(rep2.stopped_by, None);
  assert_eq!(rep2.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("before-ok"), Some("failing"), Some("wild-after"), Some("once-after"), Some("regular-after")]);
  assert_eq!(rep2.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(), vec![(Some("oos-after"), SkipReason::OutOfScope)]);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 1);
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(once_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_wildcard_epoch_monotonicity() {
  for round in 0..16 {
    let root = Context::new();
    let _exact_sync = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
    let _exact_mut = root.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default()).unwrap();
    let _exact_async = root.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();

    let sentinel_sync = Arc::new(AtomicUsize::new(0));
    let sentinel_async = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(5));

    let mut handles = Vec::with_capacity(4);
    for _ in 0..4 {
      let ctx = root.clone();
      let b = Arc::clone(&barrier);
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..48 {
          ctx.emit::<Ping>(&i).unwrap();
          let mut buf = Vec::new();
          ctx.emit_mut::<MutSyncEv>(&mut buf).unwrap();
          let _ = ctx.emit_traced::<Ping>(&i);
        }
      }));
    }

    let ctx_w = root.clone();
    let b_w = Arc::clone(&barrier);
    let ss = Arc::clone(&sentinel_sync);
    let sa = Arc::clone(&sentinel_async);
    let writer = std::thread::spawn(move || {
      b_w.wait();
      for _ in 0..16 {
        let d_sync = ctx_w.on_pattern("test/*", |_| Ok(()), EventOptions::default()).unwrap();
        let d_async = ctx_w.on_pattern_async("test/*", |_| async { Ok(()) }, EventOptions::default()).unwrap();
        d_sync.dispose_sync().unwrap();
        d_async.dispose_sync().unwrap();
      }
      let d_sent_sync = ctx_w
        .on_pattern(
          "test/*",
          move |_| {
            ss.fetch_add(1, Ordering::SeqCst);
            Ok(())
          },
          EventOptions::default().with_label("sentinel"),
        )
        .unwrap();
      let d_sent_async = ctx_w
        .on_pattern_async(
          "test/*",
          move |_| {
            let sa = Arc::clone(&sa);
            async move {
              sa.fetch_add(1, Ordering::SeqCst);
              Ok(())
            }
          },
          EventOptions::default().with_label("sentinel-async"),
        )
        .unwrap();
      (d_sent_sync, d_sent_async)
    });

    for h in handles {
      h.join().unwrap();
    }
    let (_d_sent_sync, _d_sent_async) = writer.join().unwrap();

    // After all concurrent refreshes and wildcard mutations settle, the cached
    // shard snapshots must never have regressed to a stale epoch.
    sentinel_sync.store(0, Ordering::SeqCst);
    root.emit::<Ping>(&round).unwrap();
    assert_eq!(sentinel_sync.load(Ordering::SeqCst), 1, "emit missed sentinel wildcard (stale sync_wild_epoch) in round {round}");

    let mut buf = Vec::new();
    root.emit_mut::<MutSyncEv>(&mut buf).unwrap();
    assert_eq!(sentinel_sync.load(Ordering::SeqCst), 2, "emit_mut missed sentinel wildcard (stale sync_wild_epoch) in round {round}");

    let rep = root.emit_traced::<Ping>(&round);
    assert!(rep.called.iter().any(|c| c.label.as_deref() == Some("sentinel")), "emit_traced missed sentinel wildcard (stale wild_epoch) in round {round}");
    assert_eq!(sentinel_sync.load(Ordering::SeqCst), 3);

    sentinel_async.store(0, Ordering::SeqCst);
    root.emit_async::<AsyncEv>(Arc::new(round)).await.unwrap();
    assert_eq!(sentinel_async.load(Ordering::SeqCst), 1, "emit_async missed sentinel wildcard (stale wild_epoch) in round {round}");
  }
}

#[test]
fn fast_slice_stop_propagation_before_panic_halts_subsequent_listeners() {
  // 1. Initial fast path (`emit_mut_in_scope`) and wildcard-epoch-refreshed fast path
  //    (`emit_mut_refresh_in_scope`): stop_propagation() + panic must halt immediately.
  let root = Context::new();
  let second_runs = Arc::new(AtomicUsize::new(0));
  let _l1 = root
    .on_mut::<MutSyncEv, _>(
      |payload, ctrl| {
        payload.push("first-before-panic".to_owned());
        ctrl.stop_propagation();
        panic!("stop-then-panic");
      },
      EventOptions::default(),
    )
    .unwrap();
  let s2 = Arc::clone(&second_runs);
  let _l2 = root
    .on_mut::<MutSyncEv, _>(
      move |payload, _| {
        s2.fetch_add(1, Ordering::SeqCst);
        payload.push("second-should-not-run".to_owned());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let mut payload = Vec::new();
  let err = root.emit_mut::<MutSyncEv>(&mut payload).unwrap_err();
  assert!(err.errors.iter().any(|e| e.contains("stop-then-panic")), "expected panic error, got: {:?}", err.errors);
  assert_eq!(payload, vec!["first-before-panic".to_owned()]);
  assert_eq!(second_runs.load(Ordering::SeqCst), 0);

  // Advance sync wildcard epoch with a non-matching wildcard to exercise `emit_mut_refresh_in_scope`.
  let _unrelated = root.on_pattern("unrelated/*", |_| Ok(()), EventOptions::default()).unwrap();
  let mut payload_refresh = Vec::new();
  let err_refresh = root.emit_mut::<MutSyncEv>(&mut payload_refresh).unwrap_err();
  assert!(err_refresh.errors.iter().any(|e| e.contains("stop-then-panic")), "expected panic error on refresh path, got: {:?}", err_refresh.errors);
  assert_eq!(payload_refresh, vec!["first-before-panic".to_owned()]);
  assert_eq!(second_runs.load(Ordering::SeqCst), 0);

  // 2. Panic WITHOUT stop_propagation() on fast MutSyncMode path still isolates and runs later listeners.
  let root2 = Context::new();
  let ran_after_mut = Arc::new(AtomicUsize::new(0));
  let _m1 = root2
    .on_mut::<MutSyncEv, _>(
      |payload, _| {
        payload.push("mut-panicker".to_owned());
        panic!("mut-panic-continue");
      },
      EventOptions::default(),
    )
    .unwrap();
  let ram = Arc::clone(&ran_after_mut);
  let _m2 = root2
    .on_mut::<MutSyncEv, _>(
      move |payload, _| {
        ram.fetch_add(1, Ordering::SeqCst);
        payload.push("mut-after".to_owned());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let mut p2 = Vec::new();
  let e2 = root2.emit_mut::<MutSyncEv>(&mut p2).unwrap_err();
  assert!(e2.errors.iter().any(|e| e.contains("mut-panic-continue")));
  assert_eq!(p2, vec!["mut-panicker".to_owned(), "mut-after".to_owned()]);
  assert_eq!(ran_after_mut.load(Ordering::SeqCst), 1);

  // 3. Fast SyncMode counted paths (`emit_in_scope_counted` and `emit_refresh_in_scope_counted`)
  //    continue executing subsequent listeners after a panic.
  let ran_after_sync = Arc::new(AtomicUsize::new(0));
  let _s1 = root2.on::<Ping, _>(|_| panic!("sync-panic-continue"), EventOptions::default()).unwrap();
  let ras = Arc::clone(&ran_after_sync);
  let _s2 = root2
    .on::<Ping, _>(
      move |_| {
        ras.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let es1 = root2.emit::<Ping>(&1).unwrap_err();
  assert!(es1.errors.iter().any(|e| e.contains("sync-panic-continue")));
  assert_eq!(ran_after_sync.load(Ordering::SeqCst), 1);

  let _unrelated2 = root2.on_pattern("unrelated/*", |_| Ok(()), EventOptions::default()).unwrap();
  let es2 = root2.emit::<Ping>(&2).unwrap_err();
  assert!(es2.errors.iter().any(|e| e.contains("sync-panic-continue")));
  assert_eq!(ran_after_sync.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn lazy_emit_with_filters_by_caller_scope() {
  let root = Context::new();
  let parent = root.with_child_scope();
  let child = parent.with_child_scope();
  let sibling = root.with_child_scope();

  let builds = Arc::new(AtomicUsize::new(0));
  let take_builds = || builds.swap(0, Ordering::SeqCst);

  // 1. Exact listeners in sibling scope: parent/child/root skip payload construction; sibling builds.
  let d_sib_mut = sibling
    .on_mut::<MutSyncEv, _>(
      |v, _| {
        v.push("sib-mut".to_owned());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_sib_ma = sibling
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut v, ctrl| async move {
        v.push("sib-ma".to_owned());
        Ok((v, ctrl))
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_sib_async = sibling.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();

  for emitter in [&root, &parent, &child] {
    let b = Arc::clone(&builds);
    assert!(
      emitter
        .emit_mut_with::<MutSyncEv>(|| {
          b.fetch_add(1, Ordering::SeqCst);
          Vec::new()
        })
        .unwrap()
        .is_none()
    );
    let b = Arc::clone(&builds);
    assert!(
      emitter
        .emit_mut_async_with::<MutAsyncEv>(|| {
          b.fetch_add(1, Ordering::SeqCst);
          Vec::new()
        })
        .await
        .unwrap()
        .is_none()
    );
    let b = Arc::clone(&builds);
    emitter
      .emit_async_with::<AsyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        1
      })
      .await
      .unwrap();
  }
  assert_eq!(take_builds(), 0);

  let b = Arc::clone(&builds);
  let res = sibling
    .emit_mut_with::<MutSyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      Vec::new()
    })
    .unwrap();
  assert_eq!(res, Some((vec!["sib-mut".to_owned()], false)));
  let b = Arc::clone(&builds);
  let res_ma = sibling
    .emit_mut_async_with::<MutAsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      Vec::new()
    })
    .await
    .unwrap();
  assert_eq!(res_ma, Some((vec!["sib-ma".to_owned()], false)));
  let b = Arc::clone(&builds);
  sibling
    .emit_async_with::<AsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      2
    })
    .await
    .unwrap();
  assert_eq!(take_builds(), 3);

  d_sib_mut.dispose_sync().unwrap();
  d_sib_ma.dispose_sync().unwrap();
  d_sib_async.dispose_sync().unwrap();

  // After disposal, even sibling skips payload construction.
  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  assert_eq!(take_builds(), 0);

  // 2. Child listener: parent/root skip; child builds.
  let d_child_mut = child.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    parent
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  assert!(
    root
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  assert_eq!(take_builds(), 0);
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  d_child_mut.dispose_sync().unwrap();

  // 3. Parent listener: child hears parent -> builds; sibling/root skip.
  let d_parent_mut = parent.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  assert!(
    root
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  assert_eq!(take_builds(), 0);
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  d_parent_mut.dispose_sync().unwrap();

  // 4. Root listener and EventOptions::global() listener in sibling scope are visible to child.
  let d_root_mut = root.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  d_root_mut.dispose_sync().unwrap();

  let d_global_mut = sibling.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::global()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  d_global_mut.dispose_sync().unwrap();

  // 5. Fired `once` listener must not trigger payload construction on subsequent emits.
  let _d_once = child.once_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  assert_eq!(take_builds(), 0);

  // 6. Sync wildcard in sibling scope: parent/child skip; sibling builds; global wildcard builds everywhere.
  let d_wild_sib = sibling.on_pattern("test/*", |_| Ok(()), EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_async_with::<MutAsyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .await
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  child
    .emit_async_with::<AsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      3
    })
    .await
    .unwrap();
  assert_eq!(take_builds(), 0);

  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_async_with::<MutAsyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .await
      .unwrap()
      .is_some()
  );
  let b = Arc::clone(&builds);
  sibling
    .emit_async_with::<AsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      4
    })
    .await
    .unwrap();
  assert_eq!(take_builds(), 3);
  d_wild_sib.dispose_sync().unwrap();

  let d_wild_global = sibling.on_pattern("test/*", |_| Ok(()), EventOptions::global()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    child
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_some()
  );
  assert_eq!(take_builds(), 1);
  d_wild_global.dispose_sync().unwrap();

  // 7. Async wildcard: never triggers emit_mut_with/emit_mut_async_with; triggers emit_async_with only in scope.
  let d_awild_sib = sibling.on_pattern_async("test/*", |_| async { Ok(()) }, EventOptions::default()).unwrap();
  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_with::<MutSyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  assert!(
    sibling
      .emit_mut_async_with::<MutAsyncEv>(|| {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .await
      .unwrap()
      .is_none()
  );
  let b = Arc::clone(&builds);
  child
    .emit_async_with::<AsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      5
    })
    .await
    .unwrap();
  assert_eq!(take_builds(), 0);

  let b = Arc::clone(&builds);
  sibling
    .emit_async_with::<AsyncEv>(|| {
      b.fetch_add(1, Ordering::SeqCst);
      6
    })
    .await
    .unwrap();
  assert_eq!(take_builds(), 1);
  d_awild_sib.dispose_sync().unwrap();
}

#[tokio::test]
async fn mut_async_sync_wildcard_priority_and_fast_path_recovery() {
  let root = Context::new();
  let child = root.with_child_scope();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  // Exact MutAsyncMode listeners at priorities -10 and +10.
  let l1 = Arc::clone(&log);
  let _d_first = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let l1 = Arc::clone(&l1);
        async move {
          l1.lock().unwrap().push("exact:-10".into());
          p.push("exact:-10".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(-10),
    )
    .unwrap();
  let l2 = Arc::clone(&log);
  let _d_last = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let l2 = Arc::clone(&l2);
        async move {
          l2.lock().unwrap().push("exact:+10".into());
          p.push("exact:+10".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(10),
    )
    .unwrap();

  // Baseline emit (fast_mut_async path).
  let (out0, stopped0) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped0);
  assert_eq!(out0, vec!["exact:-10", "exact:+10"]);

  // Register active sync wildcards at priorities -20 (before all), 0 (between exact), +20 (after all),
  // plus an out-of-scope child wildcard at -30 and an async wildcard that must NOT fire for MutAsyncMode.
  let lw_pre = Arc::clone(&log);
  let d_w_pre = root
    .on_pattern(
      "test/*",
      move |ev| {
        let seen = ev.downcast_payload::<Vec<String>>().unwrap().clone();
        lw_pre.lock().unwrap().push(format!("wild:-20:{}", seen.len()));
        Ok(())
      },
      EventOptions::priority(-20),
    )
    .unwrap();
  let lw_mid = Arc::clone(&log);
  let d_w_mid = root
    .on_any(
      move |ev| {
        let seen = ev.downcast_payload::<Vec<String>>().unwrap().clone();
        lw_mid.lock().unwrap().push(format!("wild:0:{}", seen.join(",")));
        Ok(())
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let lw_post = Arc::clone(&log);
  let d_w_post = root
    .on_pattern(
      "test/*",
      move |ev| {
        let seen = ev.downcast_payload::<Vec<String>>().unwrap().clone();
        lw_post.lock().unwrap().push(format!("wild:+20:{}", seen.len()));
        Ok(())
      },
      EventOptions::priority(20),
    )
    .unwrap();
  let lw_child = Arc::clone(&log);
  let _d_w_child = child
    .on_pattern(
      "test/*",
      move |_| {
        lw_child.lock().unwrap().push("child-wild:-30".into());
        Ok(())
      },
      EventOptions::priority(-30),
    )
    .unwrap();
  let lw_async = Arc::clone(&log);
  let d_w_async = root
    .on_pattern_async(
      "test/*",
      move |_| {
        let lw_async = Arc::clone(&lw_async);
        async move {
          lw_async.lock().unwrap().push("async-wild".into());
          Ok(())
        }
      },
      EventOptions::priority(-50),
    )
    .unwrap();

  // Active sync wildcards interleave in strict lower-number-first priority order and observe mutated payload.
  log.lock().unwrap().clear();
  let (out1, stopped1) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped1);
  assert_eq!(out1, vec!["exact:-10", "exact:+10"]);
  assert_eq!(*log.lock().unwrap(), vec!["wild:-20:0", "exact:-10", "wild:0:exact:-10", "exact:+10", "wild:+20:2"]);

  // Child scope emit also fires child-wild:-30 first.
  log.lock().unwrap().clear();
  let (out_child, _) = child.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert_eq!(out_child, vec!["exact:-10", "exact:+10"]);
  assert_eq!(*log.lock().unwrap(), vec!["child-wild:-30", "wild:-20:0", "exact:-10", "wild:0:exact:-10", "exact:+10", "wild:+20:2"]);

  // Remove all sync wildcards (leaving async wildcard active): emit_mut_async must refresh sync_wild_epoch
  // and recover fast_mut_async dispatch cleanly across repeated emissions.
  for d in [d_w_pre, d_w_mid, d_w_post] {
    d.dispose_sync().unwrap();
  }
  _d_w_child.dispose_sync().unwrap();

  for _ in 0..8 {
    log.lock().unwrap().clear();
    let (out_rec, stopped_rec) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
    assert!(!stopped_rec);
    assert_eq!(out_rec, vec!["exact:-10", "exact:+10"]);
    assert_eq!(*log.lock().unwrap(), vec!["exact:-10", "exact:+10"]);
  }

  // Mid-emit disposal + stop_propagation on recovered fast_mut_async path.
  let disp_slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let ds = Arc::clone(&disp_slot);
  let d_stop = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, mut c| {
        let ds = Arc::clone(&ds);
        async move {
          p.push("stopper:0".into());
          if let Some(d) = ds.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          c.stop_propagation();
          Ok((p, c))
        }
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let d_extra = root
    .on_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("extra:5".into());
        Ok((p, c))
      },
      EventOptions::priority(5),
    )
    .unwrap();
  *disp_slot.lock().unwrap() = Some(d_extra);

  // Churn a transient sync wildcard again, then verify fast path still respects stop_propagation.
  let d_transient = root.on_pattern_default("test/*", |_| Ok(())).unwrap();
  d_transient.dispose_sync().unwrap();

  let (out_stop, stopped_stop) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(stopped_stop);
  assert_eq!(out_stop, vec!["exact:-10", "stopper:0"]);

  d_stop.dispose_sync().unwrap();
  d_w_async.dispose_sync().unwrap();
}

#[tokio::test]
async fn traced_mut_async_sync_wildcard_error_matches_untraced_parity() {
  let root = Context::new();
  let child = root.with_child_scope();
  let should_fail = Arc::new(AtomicBool::new(true));
  let once_hits = Arc::new(AtomicUsize::new(0));
  let regular_hits = Arc::new(AtomicUsize::new(0));
  let lower_wild_hits = Arc::new(AtomicUsize::new(0));
  let once_any_hits = Arc::new(AtomicUsize::new(0));
  let async_wild_hits = Arc::new(AtomicUsize::new(0));

  let sf = Arc::clone(&should_fail);
  let _wild_fail = root
    .on_pattern(
      "test/*",
      move |_| {
        if sf.load(Ordering::SeqCst) { Err(CoreError::custom("wild-boom")) } else { Ok(()) }
      },
      EventOptions::priority(-10).with_label("wild-fail"),
    )
    .unwrap();

  let _oos = child.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(0).with_label("oos-after")).unwrap();

  let disp_target: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let d_dead = root.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, EventOptions::priority(2).with_label("dead-after")).unwrap();
  *disp_target.lock().unwrap() = Some(d_dead);
  // Dispose dead-after synchronously during wild-fail? No, test already-disposed listener inside same emit:
  // Re-register with a pre-hook that disposes dead-after so it stays in the snapshot as AlreadyFiredOrDisposed.
  let dt = Arc::clone(&disp_target);
  let _pre_dispose = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let dt = Arc::clone(&dt);
        async move {
          if let Some(d) = dt.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          p.push("pre".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(-20).with_label("pre-ok"),
    )
    .unwrap();

  let awh = Arc::clone(&async_wild_hits);
  let _async_wild = root
    .on_pattern_async(
      "test/*",
      move |_| {
        let awh = Arc::clone(&awh);
        async move {
          awh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::priority(4).with_label("async-wild-after"),
    )
    .unwrap();

  let oh = Arc::clone(&once_hits);
  let _once = root
    .once_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let oh = Arc::clone(&oh);
        async move {
          oh.fetch_add(1, Ordering::SeqCst);
          p.push("once-ran".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(5).with_label("once-after"),
    )
    .unwrap();

  let rh = Arc::clone(&regular_hits);
  let _regular = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let rh = Arc::clone(&rh);
        async move {
          rh.fetch_add(1, Ordering::SeqCst);
          p.push("regular-ran".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(10).with_label("regular-after"),
    )
    .unwrap();

  let lwh = Arc::clone(&lower_wild_hits);
  let _lower_wild = root
    .on_pattern(
      "test/*",
      move |_| {
        lwh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::priority(15).with_label("wild-after"),
    )
    .unwrap();

  let oah = Arc::clone(&once_any_hits);
  let _once_any = root
    .once_any(
      move |_| {
        oah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::priority(16).with_label("once-any-after"),
    )
    .unwrap();

  // Traced dispatch: dead-after is disposed during pre-ok, then wild-fail errors -> abort downstream with PriorError.
  let (out_traced, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out_traced, None);
  assert!(rep.has_errors());
  assert_eq!(rep.stopped_by, None);
  assert_eq!(rep.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(), vec![Some("pre-ok"), Some("wild-fail")]);
  assert!(rep.called[0].error.is_none());
  assert!(rep.called[1].error.as_deref().is_some_and(|e| e.contains("wild-boom")));
  assert_eq!(
    rep.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(),
    vec![
      (Some("oos-after"), SkipReason::OutOfScope),
      (Some("dead-after"), SkipReason::AlreadyFiredOrDisposed),
      (Some("once-after"), SkipReason::PriorError),
      (Some("regular-after"), SkipReason::PriorError),
      (Some("wild-after"), SkipReason::PriorError),
      (Some("once-any-after"), SkipReason::PriorError),
    ]
  );
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(regular_hits.load(Ordering::SeqCst), 0);
  assert_eq!(lower_wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(once_any_hits.load(Ordering::SeqCst), 0);
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 0);

  // Untraced dispatch parity: also returns Err and runs 0 downstream listeners.
  let err_untraced = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap_err();
  assert!(err_untraced.to_string().contains("wild-boom"));
  assert_eq!(once_hits.load(Ordering::SeqCst), 0);
  assert_eq!(regular_hits.load(Ordering::SeqCst), 0);
  assert_eq!(lower_wild_hits.load(Ordering::SeqCst), 0);
  assert_eq!(once_any_hits.load(Ordering::SeqCst), 0);

  // Subsequent successful emit: unconsumed once_mut_async and once_any MUST still fire.
  should_fail.store(false, Ordering::SeqCst);
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out2, Some(vec!["pre".to_string(), "once-ran".to_string(), "regular-ran".to_string()]));
  assert!(!rep2.has_errors());
  assert_eq!(
    rep2.called.iter().map(|c| c.label.as_deref()).collect::<Vec<_>>(),
    vec![Some("pre-ok"), Some("wild-fail"), Some("once-after"), Some("regular-after"), Some("wild-after"), Some("once-any-after")]
  );
  assert_eq!(rep2.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect::<Vec<_>>(), vec![(Some("oos-after"), SkipReason::OutOfScope)]);
  assert_eq!(once_hits.load(Ordering::SeqCst), 1);
  assert_eq!(regular_hits.load(Ordering::SeqCst), 1);
  assert_eq!(lower_wild_hits.load(Ordering::SeqCst), 1);
  assert_eq!(once_any_hits.load(Ordering::SeqCst), 1);
  assert_eq!(async_wild_hits.load(Ordering::SeqCst), 0);
}

struct DropCounter(Arc<AtomicUsize>);
impl Drop for DropCounter {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

#[test]
fn cross_thread_emit_and_dispose_drops_listeners_before_worker_exit() {
  let root = Context::new();
  let sync_drops = Arc::new(AtomicUsize::new(0));
  let mut_drops = Arc::new(AtomicUsize::new(0));

  let sd = DropCounter(Arc::clone(&sync_drops));
  let d_sync = root
    .on::<Ping, _>(
      move |_| {
        let _ = &sd;
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let md = DropCounter(Arc::clone(&mut_drops));
  let d_mut = root
    .on_mut::<MutSyncEv, _>(
      move |p, _| {
        let _ = &md;
        p.push("m".into());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let after_emit = Arc::new(std::sync::Barrier::new(2));
  let allow_exit = Arc::new(std::sync::Barrier::new(2));
  let worker = {
    let ctx = root.clone();
    let b1 = Arc::clone(&after_emit);
    let b2 = Arc::clone(&allow_exit);
    std::thread::spawn(move || {
      ctx.emit::<Ping>(&1).unwrap();
      let mut v = Vec::new();
      ctx.emit_mut::<MutSyncEv>(&mut v).unwrap();
      drop(ctx);
      b1.wait();
      b2.wait();
    })
  };

  after_emit.wait();
  d_sync.dispose_sync().unwrap();
  d_mut.dispose_sync().unwrap();
  drop(root);

  // Worker thread is STILL alive waiting on allow_exit; both listeners must already be dropped.
  assert_eq!(sync_drops.load(Ordering::SeqCst), 1);
  assert_eq!(mut_drops.load(Ordering::SeqCst), 1);

  allow_exit.wait();
  worker.join().unwrap();
}

#[test]
fn reentrant_self_dispose_inside_emit_and_emit_mut_drops_immediately() {
  let root = Context::new();

  let sync_drops = Arc::new(AtomicUsize::new(0));
  let sync_disp: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let sd_slot = Arc::clone(&sync_disp);
  let sd_drop = DropCounter(Arc::clone(&sync_drops));
  let d_sync = root
    .on::<Ping, _>(
      move |_| {
        let _ = &sd_drop;
        if let Some(d) = sd_slot.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *sync_disp.lock().unwrap() = Some(d_sync);
  root.emit::<Ping>(&42).unwrap();
  assert_eq!(sync_drops.load(Ordering::SeqCst), 1);

  let mut_drops = Arc::new(AtomicUsize::new(0));
  let mut_disp: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
  let md_slot = Arc::clone(&mut_disp);
  let md_drop = DropCounter(Arc::clone(&mut_drops));
  let d_mut = root
    .on_mut::<MutSyncEv, _>(
      move |p, _| {
        let _ = &md_drop;
        p.push("self".into());
        if let Some(d) = md_slot.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *mut_disp.lock().unwrap() = Some(d_mut);
  let mut payload = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut payload).unwrap();
  assert_eq!(payload, vec!["self"]);
  assert_eq!(mut_drops.load(Ordering::SeqCst), 1);

  // root stayed alive the entire time.
  assert!(!root.has_any_hooks());
}

#[tokio::test]
async fn context_capturing_exact_and_wildcard_listeners_drop_immediately() {
  // 1. Exact topic listener capturing cloned Context.
  let exact_listener_drops = Arc::new(AtomicUsize::new(0));
  let exact_ctx_drops = Arc::new(AtomicUsize::new(0));
  {
    let root = Context::new();
    let cd = DropCounter(Arc::clone(&exact_ctx_drops));
    let _sentinel = root
      .effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            let _ = &cd;
            Ok(())
          }))
        },
        None,
      )
      .unwrap();
    let captured_ctx = root.clone();
    let ld = DropCounter(Arc::clone(&exact_listener_drops));
    let d = root
      .on::<Ping, _>(
        move |_| {
          let _ = (&captured_ctx, &ld);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    // Populate shard snapshot before disposal.
    root.emit::<Ping>(&1).unwrap();
    d.dispose_sync().unwrap();
    assert_eq!(exact_listener_drops.load(Ordering::SeqCst), 1);
    drop(_sentinel);
    drop(root);
  }
  assert_eq!(exact_ctx_drops.load(Ordering::SeqCst), 1);

  // 2. Wildcard listener (both merged_sync and merged) capturing cloned Context.
  let wild_listener_drops = Arc::new(AtomicUsize::new(0));
  let wild_ctx_drops = Arc::new(AtomicUsize::new(0));
  {
    let root = Context::new();
    let cd = DropCounter(Arc::clone(&wild_ctx_drops));
    let _sentinel = root
      .effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            let _ = &cd;
            Ok(())
          }))
        },
        None,
      )
      .unwrap();
    let d_exact_sync = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
    let d_exact_async = root.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();

    let captured_ctx = root.clone();
    let wd = DropCounter(Arc::clone(&wild_listener_drops));
    let d_wild = root
      .on_pattern(
        "*",
        move |_| {
          let _ = (&captured_ctx, &wd);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();

    // Populate both merged_sync (via emit) and merged (via emit_async) in exact shard snapshots.
    root.emit::<Ping>(&7).unwrap();
    root.emit_async::<AsyncEv>(Arc::new(7)).await.unwrap();

    // Disposing the wildcard must eagerly prune WildcardIndex AND exact shard merged/merged_sync caches.
    d_wild.dispose_sync().unwrap();
    assert_eq!(wild_listener_drops.load(Ordering::SeqCst), 1);

    d_exact_sync.dispose_sync().unwrap();
    d_exact_async.dispose_sync().unwrap();
    drop(_sentinel);
    drop(root);
  }
  assert_eq!(wild_ctx_drops.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fast_async_and_fast_cascade_paths_handle_errors_disposal_and_double_next() {
  let root = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<i32>::new()));

  // FastSlice::One for emit_async
  let s1 = Arc::clone(&seen);
  let d1 = root
    .on_async_default::<AsyncEv, _, _>(move |v| {
      let s = Arc::clone(&s1);
      async move {
        s.lock().unwrap().push(*v);
        Ok(())
      }
    })
    .unwrap();
  root.emit_async::<AsyncEv>(Arc::new(10)).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![10]);

  // FastSlice::Many for emit_async with error + panic isolation
  let s2 = Arc::clone(&seen);
  let d2 = root
    .on_async_default::<AsyncEv, _, _>(move |v| {
      let s = Arc::clone(&s2);
      async move {
        s.lock().unwrap().push(*v + 1);
        Err(CoreError::custom("async-err"))
      }
    })
    .unwrap();
  let d3 = root
    .on_async_default::<AsyncEv, _, _>(|_v| async move {
      panic!("async-panic");
    })
    .unwrap();
  let agg = root.emit_async::<AsyncEv>(Arc::new(20)).await.unwrap_err();
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("async-err"));
  assert!(agg.errors[1].contains("async-panic"));
  assert_eq!(*seen.lock().unwrap(), vec![10, 20, 21]);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  d3.dispose_sync().unwrap();

  // FastCascade path + double next() detection + scope filtering
  struct FastCascEv;
  impl cordis_core::EventKey for FastCascEv {
    const NAME: &'static str = "test/fast-cascade";
    type Mode = cordis_core::AsyncCascadeMode;
    type Payload = i32;
    type Output = i32;
  }
  let child = root.with_child_scope();
  let _c1 = root.on_cascade_async_default::<FastCascEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) })).unwrap();
  let _c_child = child.on_cascade_async_default::<FastCascEv, _>(|_, next| Box::pin(async move { Ok(next().await? * 10) })).unwrap();
  // Root emit skips child-scoped layer
  let res_root = root.cascade_async::<FastCascEv, _>(Arc::new(5), || Box::pin(std::future::ready(Ok(1)))).await.unwrap();
  assert_eq!(res_root, 6);
  // Child emit runs both layers: (1 * 10) + 5 = 15
  let res_child = child.cascade_async::<FastCascEv, _>(Arc::new(5), || Box::pin(std::future::ready(Ok(1)))).await.unwrap();
  assert_eq!(res_child, 15);

  // Calling next() twice must return an error
  let _c_dup = root
    .on_cascade_async_default::<FastCascEv, _>(|_, next| {
      Box::pin(async move {
        let _ = next().await?;
        next().await
      })
    })
    .unwrap();
  let err = root.cascade_async::<FastCascEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(1)))).await.unwrap_err();
  assert!(err.to_string().contains("called multiple times"));
}

cordis_core::event_key!(SingleSegPing => "ping", i32);
cordis_core::event_key!(BareError => "error", i32);
cordis_core::event_key!(AppError => "app.error", i32);
cordis_core::event_key!(DeepAppError => "a.b.error", i32);
cordis_core::event_key!(HttpError => "http/error", i32);
cordis_core::event_key!(BareUser => "user", i32);
cordis_core::event_key!(UserSlashCreated => "user/created", i32);
cordis_core::event_key!(UserColonCreated => "user:created", i32);
cordis_core::event_key!(AppReady => "app.ready", i32);
cordis_core::event_key!(AppDbReady => "app.db.ready", i32);
cordis_core::event_key!(AppDbPoolReady => "app.db.pool.ready", i32);
cordis_core::event_key!(AppDbReadyExtra => "app.db.ready.extra", i32);
cordis_core::event_key!(FooXBarY => "foo.x.bar.y", i32);
cordis_core::event_key!(FooXBarYZ => "foo.x.bar.y.z", i32);
cordis_core::event_key!(HttpApiV1 => "http/api/v1", i32);
cordis_core::event_key!(HttpDotApiV1 => "http.api.v1", i32);
cordis_core::event_key!(AuthOauthLogin => "auth:oauth:login", i32);
cordis_core::event_key!(AuthSlashOauthLogin => "auth/oauth/login", i32);
cordis_core::event_key!(DoubleM => "m.m", i32);
cordis_core::event_key!(PathologicalEnd => "a.x.y.z.b", i32);
cordis_core::event_key!(UserProfileUpdatedAsync => "user.profile.updated", AsyncMode, i32);
cordis_core::event_key!(AppDbReadyAsync => "app.db.ready", AsyncMode, i32);
cordis_core::event_key!(OrderDelayedOosAsync => "order.delayed.out_of_stock", AsyncMode, i32);

#[test]
fn segment_wildcard_trie_leading_middle_trailing_combined_delimiters_and_validation() {
  let root = Context::new();

  // Invalid patterns rejected.
  for bad in ["", "user", "user.created", "user*", "*user", "a*b", "***", "user..*", ".*", "user.", "user.*.", "user.profile/updated.*", "http/*/v1:get", "a.b:*"] {
    assert_invalid_pattern(root.on_pattern_default(bad, |_| Ok(())), bad);
  }

  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  let d_single_any = root.on_pattern("*", push_wildcard("star", &log), EventOptions::priority(90)).unwrap();
  let d_catch_all = root.on_pattern("**", push_wildcard("dstar", &log), EventOptions::priority(100)).unwrap();
  let d_user_single = root.on_pattern("user.*", push_wildcard("u.*", &log), EventOptions::priority(-20)).unwrap();
  let d_user_multi = root.on_pattern("user.**", push_wildcard("u.**", &log), EventOptions::priority(-10)).unwrap();
  let d_lead_single = root.on_pattern("*.error", push_wildcard("*.err", &log), EventOptions::priority(-15)).unwrap();
  let d_lead_multi = root.on_pattern("**.error", push_wildcard("**.err", &log), EventOptions::priority(-5)).unwrap();
  let d_mid_single = root.on_pattern("user.*.updated", push_wildcard("u.*.upd", &log), EventOptions::priority(-25)).unwrap();
  let d_mid_multi = root.on_pattern("app.**.ready", push_wildcard("app.**.rdy", &log), EventOptions::priority(-12)).unwrap();
  let d_combined = root.on_pattern("foo.*.bar.*", push_wildcard("foo.*.bar.*", &log), EventOptions::priority(0)).unwrap();
  let d_slash_mid = root.on_pattern("http/*/v1", push_wildcard("http/*/v1", &log), EventOptions::priority(0)).unwrap();
  let d_colon_mid = root.on_pattern("auth:*:login", push_wildcard("auth:*:login", &log), EventOptions::priority(0)).unwrap();
  let d_multi_dedup = root.on_pattern("**.m.**", push_wildcard("**.m.**", &log), EventOptions::priority(0)).unwrap();
  let d_collapsed = root.on_pattern("a.**.**.**.b", push_wildcard("a.**.b", &log), EventOptions::priority(0)).unwrap();

  let l_exact = Arc::clone(&log);
  let d_exact = root
    .on::<UserProfileUpdated, _>(
      move |v| {
        l_exact.lock().unwrap().push(format!("exact:user.profile.updated:{v}"));
        Ok(())
      },
      EventOptions::priority(-15),
    )
    .unwrap();

  // Introspection distinguishes "*" vs "**" and "user.*" vs "user.**", and canonicalizes adjacent "**".
  let names = root.event_names();
  for expected in ["*", "**", "*.error", "**.m.**", "**.error", "a.**.b", "app.**.ready", "auth:*:login", "foo.*.bar.*", "http/*/v1", "user.*", "user.**", "user.*.updated", UserProfileUpdated::NAME] {
    assert!(names.contains(&expected.to_owned()), "missing {expected} in {names:?}");
  }
  assert_eq!(root.listener_count("*"), 1);
  assert_eq!(root.listener_count("**"), 1);
  assert_eq!(root.listener_count("user.*"), 1);
  assert_eq!(root.listener_count("user.**"), 1);
  assert_eq!(root.listener_count("a.**.**.**.b"), 1);
  assert_eq!(root.listener_count("a.**.b"), 1);
  assert_eq!(root.listener_priority("user.*", &d_user_single), Some(-20));
  assert_eq!(root.listener_priority("user.*", &d_user_multi), None);
  assert_eq!(root.listener_priority("user.**", &d_user_multi), Some(-10));
  assert_eq!(root.listener_priority("user.**", &d_user_single), None);
  assert_eq!(root.listener_priority("*", &d_single_any), Some(90));
  assert_eq!(root.listener_priority("**", &d_catch_all), Some(100));
  assert_eq!(root.listeners("user.*")[0].event, "user.*");
  assert_eq!(root.listeners("user.**")[0].event, "user.**");

  // Single-segment event matches "*" and "**" only.
  root.emit::<SingleSegPing>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["star:ping:1", "dstar:ping:1"]);

  // Trailing single-segment user.* matches user.created, NOT user.profile.updated or bare user.
  log.lock().unwrap().clear();
  root.emit::<UserCreated>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["u.*:user.created:2", "u.**:user.created:2", "dstar:user.created:2"]);

  log.lock().unwrap().clear();
  root.emit::<UserProfileUpdated>(&3).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["u.*.upd:user.profile.updated:3", "exact:user.profile.updated:3", "u.**:user.profile.updated:3", "dstar:user.profile.updated:3",]);

  log.lock().unwrap().clear();
  root.emit::<BareUser>(&4).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["u.**:user:4", "star:user:4", "dstar:user:4"]);

  // Leading *.error vs **.error and delimiter isolation.
  log.lock().unwrap().clear();
  root.emit::<BareError>(&5).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["**.err:error:5", "star:error:5", "dstar:error:5"]);

  log.lock().unwrap().clear();
  root.emit::<AppError>(&6).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["*.err:app.error:6", "**.err:app.error:6", "dstar:app.error:6"]);

  log.lock().unwrap().clear();
  root.emit::<DeepAppError>(&7).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["**.err:a.b.error:7", "dstar:a.b.error:7"]);

  log.lock().unwrap().clear();
  root.emit::<HttpError>(&8).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:http/error:8"]);

  // Delimiter isolation: user.* and user.** do NOT match user/created or user:created.
  log.lock().unwrap().clear();
  root.emit::<UserSlashCreated>(&9).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:user/created:9"]);

  log.lock().unwrap().clear();
  root.emit::<UserColonCreated>(&10).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:user:created:10"]);

  // Mid-path multi-segment app.**.ready.
  for (ev_tag, expected) in [
    ("ready", vec!["app.**.rdy:app.ready:11", "dstar:app.ready:11"]),
    ("db", vec!["app.**.rdy:app.db.ready:12", "dstar:app.db.ready:12"]),
    ("pool", vec!["app.**.rdy:app.db.pool.ready:13", "dstar:app.db.pool.ready:13"]),
    ("extra", vec!["dstar:app.db.ready.extra:14"]),
  ] {
    log.lock().unwrap().clear();
    match ev_tag {
      "ready" => root.emit::<AppReady>(&11).unwrap(),
      "db" => root.emit::<AppDbReady>(&12).unwrap(),
      "pool" => root.emit::<AppDbPoolReady>(&13).unwrap(),
      _ => root.emit::<AppDbReadyExtra>(&14).unwrap(),
    }
    assert_eq!(*log.lock().unwrap(), expected);
  }

  // Combined wildcards foo.*.bar.*.
  log.lock().unwrap().clear();
  root.emit::<FooXBarY>(&15).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["foo.*.bar.*:foo.x.bar.y:15", "dstar:foo.x.bar.y:15"]);

  log.lock().unwrap().clear();
  root.emit::<FooXBarYZ>(&16).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:foo.x.bar.y.z:16"]);

  // '/' and ':' mid-path wildcards with delimiter isolation.
  log.lock().unwrap().clear();
  root.emit::<HttpApiV1>(&17).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["http/*/v1:http/api/v1:17", "dstar:http/api/v1:17"]);

  log.lock().unwrap().clear();
  root.emit::<HttpDotApiV1>(&18).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:http.api.v1:18"]);

  log.lock().unwrap().clear();
  root.emit::<AuthOauthLogin>(&19).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["auth:*:login:auth:oauth:login:19", "dstar:auth:oauth:login:19"]);

  log.lock().unwrap().clear();
  root.emit::<AuthSlashOauthLogin>(&20).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["dstar:auth/oauth/login:20"]);

  // Multi-** pattern deduplication (**.m.** on m.m must fire exactly once) and collapsed a.**.**.**.b.
  log.lock().unwrap().clear();
  root.emit::<DoubleM>(&21).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["**.m.**:m.m:21", "dstar:m.m:21"]);

  log.lock().unwrap().clear();
  root.emit::<PathologicalEnd>(&22).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["a.**.b:a.x.y.z.b:22", "dstar:a.x.y.z.b:22"]);

  // Disposing user.* preserves user.** cleanly.
  d_user_single.dispose_sync().unwrap();
  assert_eq!(root.listener_count("user.*"), 0);
  assert_eq!(root.listener_count("user.**"), 1);
  log.lock().unwrap().clear();
  root.emit::<UserCreated>(&23).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["u.**:user.created:23", "dstar:user.created:23"]);

  for d in [d_single_any, d_catch_all, d_user_multi, d_lead_single, d_lead_multi, d_mid_single, d_mid_multi, d_combined, d_slash_mid, d_colon_mid, d_multi_dedup, d_collapsed, d_exact] {
    d.dispose_sync().unwrap();
  }
  assert!(root.event_names().is_empty());
  assert!(!root.has_any_hooks());
}

#[tokio::test]
async fn segment_wildcard_trie_async_scopes_once_tracing_and_disposal() {
  let root = Context::new();
  let child = root.with_child_scope();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  let l = Arc::clone(&log);
  let d_order_single = root
    .on_pattern_async(
      "order.*",
      move |ev| {
        let l = Arc::clone(&l);
        async move {
          l.lock().unwrap().push(format!("order.*:{}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(-10).with_label("order-single"),
    )
    .unwrap();

  let l = Arc::clone(&log);
  let d_order_multi = root
    .on_pattern_async(
      "order.**",
      move |ev| {
        let l = Arc::clone(&l);
        async move {
          l.lock().unwrap().push(format!("order.**:{}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(0).with_label("order-multi"),
    )
    .unwrap();

  let l = Arc::clone(&log);
  let d_mid_once = root
    .once_pattern_async(
      "user.*.updated",
      move |ev| {
        let l = Arc::clone(&l);
        async move {
          let v = ev.downcast_payload::<i32>().copied().unwrap_or(-1);
          l.lock().unwrap().push(format!("once-mid:{}:{v}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(-20).with_label("once-mid"),
    )
    .unwrap();

  let l = Arc::clone(&log);
  let d_child_mid = child
    .on_pattern_async(
      "app.**.ready",
      move |ev| {
        let l = Arc::clone(&l);
        async move {
          let v = ev.downcast_payload::<i32>().copied().unwrap_or(-1);
          l.lock().unwrap().push(format!("child-app:{}:{v}", ev.name));
          Ok(())
        }
      },
      EventOptions::priority(5).with_label("child-app"),
    )
    .unwrap();

  // order.* does NOT match order.delayed.out_of_stock, while order.** DOES.
  root.emit_async::<OrderDelayedOosAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["order.**:order.delayed.out_of_stock"]);

  // once_pattern_async on mid-path wildcard fires once and auto-disposes.
  log.lock().unwrap().clear();
  root.emit_async::<UserProfileUpdatedAsync>(Arc::new(42)).await.unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["once-mid:user.profile.updated:42"]);
  assert_eq!(root.listener_count("user.*.updated"), 0);
  assert_eq!(root.listener_priority("user.*.updated", &d_mid_once), None);
  log.lock().unwrap().clear();
  root.emit_async::<UserProfileUpdatedAsync>(Arc::new(43)).await.unwrap();
  assert!(log.lock().unwrap().is_empty());

  // Traced async dispatch respects scopes for mid-path multi-segment wildcards.
  let rep_root = root.emit_async_traced::<AppDbReadyAsync>(Arc::new(7)).await;
  assert!(rep_root.called.is_empty());
  assert_eq!(rep_root.skipped.len(), 1);
  assert_eq!(rep_root.skipped[0].reason, SkipReason::OutOfScope);
  assert!(rep_root.skipped[0].wildcard);

  let rep_child = child.emit_async_traced::<AppDbReadyAsync>(Arc::new(8)).await;
  assert_eq!(rep_child.called.len(), 1);
  assert_eq!(rep_child.called[0].label.as_deref(), Some("child-app"));
  assert!(rep_child.called[0].wildcard);
  assert_eq!(*log.lock().unwrap(), vec!["child-app:app.db.ready:8"]);

  // Sync traced dispatch on mid-path wildcard.
  let d_sync_mid = root.on_pattern("user.*.updated", |_| Ok(()), EventOptions::priority(0).with_label("sync-mid")).unwrap();
  let rep_sync = root.emit_traced::<UserProfileUpdated>(&9);
  assert_eq!(rep_sync.called.len(), 1);
  assert_eq!(rep_sync.called[0].label.as_deref(), Some("sync-mid"));
  assert!(rep_sync.called[0].wildcard);

  for d in [d_order_single, d_order_multi, d_child_mid, d_sync_mid] {
    d.dispose_sync().unwrap();
  }
  assert!(root.event_names().is_empty());
}

cordis_core::event_key!(DosNonMatchingEvent => "a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.b", i32);
cordis_core::event_key!(DosMatchingEvent => "a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.c", i32);
cordis_core::event_key!(OtherPing => "test/other-ping", i32);

#[test]
fn wildcard_backtracking_dos_protection_and_pattern_caps() {
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let d = root
    .on_pattern(
      "a.**.a.**.a.**.a.**.a.**.a.**.a.**.c",
      move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let start = std::time::Instant::now();
  root.emit::<DosNonMatchingEvent>(&1).unwrap();
  let elapsed = start.elapsed();
  assert_eq!(hits.load(Ordering::Relaxed), 0);
  let max_ms = if cfg!(debug_assertions) { 50 } else { 5 };
  assert!(elapsed < std::time::Duration::from_millis(max_ms), "26-segment 7-wildcard non-matching emit took {elapsed:?} (expected <{max_ms}ms)");

  root.emit::<DosMatchingEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 1);
  d.dispose_sync().unwrap();

  // Pattern caps: >16 multi-segment wildcards, >64 segments, >512 bytes must be rejected.
  let too_many_multi = (0..17).map(|_| "a.**").collect::<Vec<_>>().join(".");
  assert_invalid_pattern(root.on_pattern(&too_many_multi, |_| Ok(()), EventOptions::default()), &too_many_multi);

  let too_many_segs = (0..65).map(|_| "a").collect::<Vec<_>>().join(".");
  assert_invalid_pattern(root.on_pattern(&too_many_segs, |_| Ok(()), EventOptions::default()), &too_many_segs);

  let too_long = format!("a.{}.*", "x".repeat(520));
  assert_invalid_pattern(root.on_pattern(&too_long, |_| Ok(()), EventOptions::default()), &too_long);
}

#[test]
fn traced_sync_skip_reason_parity_with_and_without_wildcards_or_once() {
  for mode in 0..3 {
    let root = Context::new();
    let child = root.with_child_scope();
    let _unrelated_wild = (mode == 1).then(|| root.on_pattern("unrelated.**", |_| Ok(()), EventOptions::default()).unwrap());
    let _unrelated_once = (mode == 2).then(|| root.once::<Ping, _>(|_| Ok(()), EventOptions::priority(50).with_label("once")).unwrap());

    let d_child = child.on::<Ping, _>(|_| Ok(()), EventOptions::priority(10).with_label("child")).unwrap();
    let d_child_clone = d_child.clone();
    let _d_root = root
      .on::<Ping, _>(
        move |_| {
          d_child_clone.dispose_sync().unwrap();
          Ok(())
        },
        EventOptions::priority(0).with_label("root-disposer"),
      )
      .unwrap();

    let report = root.emit_traced::<Ping>(&42);
    let child_skip = report.skipped.iter().find(|s| s.label.as_deref() == Some("child")).expect("child listener should be in skipped");
    assert_eq!(child_skip.reason, SkipReason::OutOfScope, "mode {mode}: out-of-scope listener disposed by earlier listener must consistently report OutOfScope");
  }
}

#[tokio::test]
async fn listener_invocation_caps_zero_one_n_concurrent_reentrant_wildcard_and_async() {
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let root = Context::new();

  // max_calls(0): never fires, drops immediately, not registered.
  let drops0 = Arc::new(AtomicUsize::new(0));
  let flag0 = DropFlag(Arc::clone(&drops0));
  let fired0 = Arc::new(AtomicUsize::new(0));
  let f0 = Arc::clone(&fired0);
  let _d0 = root
    .on::<Ping, _>(
      move |_| {
        let _ = &flag0;
        f0.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::max_calls(0),
    )
    .unwrap();
  assert_eq!(drops0.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count(Ping::NAME), 0);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(fired0.load(Ordering::Relaxed), 0);

  // max_calls(1) == once: ListenerInfo::once is true, drops after 1st emit.
  let drops1 = Arc::new(AtomicUsize::new(0));
  let flag1 = DropFlag(Arc::clone(&drops1));
  let fired1 = Arc::new(AtomicUsize::new(0));
  let f1 = Arc::clone(&fired1);
  let _d1 = root
    .on::<Ping, _>(
      move |_| {
        let _ = &flag1;
        f1.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::times(1),
    )
    .unwrap();
  assert!(root.listeners(Ping::NAME)[0].once);
  root.emit::<Ping>(&1).unwrap();
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(fired1.load(Ordering::Relaxed), 1);
  assert_eq!(drops1.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count(Ping::NAME), 0);

  // times(3) on sync, wildcard, mut, async, and cascade_async.
  let drops3 = Arc::new(AtomicUsize::new(0));
  let flag3 = DropFlag(Arc::clone(&drops3));
  let fired3 = Arc::new(AtomicUsize::new(0));
  let f3 = Arc::clone(&fired3);
  let _d3 = root
    .on::<Ping, _>(
      move |_| {
        let _ = &flag3;
        f3.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::times(3),
    )
    .unwrap();
  for i in 0..5 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(fired3.load(Ordering::Relaxed), 3);
  assert_eq!(drops3.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count(Ping::NAME), 0);

  // Wildcard times(2)
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let wh = Arc::clone(&wild_hits);
  let _dw = root
    .on_pattern(
      "test/**",
      move |_| {
        wh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::times(2),
    )
    .unwrap();
  for i in 0..4 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(wild_hits.load(Ordering::Relaxed), 2);
  assert_eq!(root.listener_count("test/**"), 0);

  // Async times(2)
  let async_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&async_hits);
  let _da = root
    .on_async::<AsyncEv, _, _>(
      move |_| {
        let ah = Arc::clone(&ah);
        async move {
          ah.fetch_add(1, Ordering::Relaxed);
          Ok(())
        }
      },
      EventOptions::times(2),
    )
    .unwrap();
  for i in 0..4 {
    root.emit_async::<AsyncEv>(Arc::new(i)).await.unwrap();
  }
  assert_eq!(async_hits.load(Ordering::Relaxed), 2);
  assert_eq!(root.listener_count(AsyncEv::NAME), 0);

  // Re-entrant self-emit with times(3)
  let reentrant_hits = Arc::new(AtomicUsize::new(0));
  let rh = Arc::clone(&reentrant_hits);
  let r_clone = root.clone();
  let _dr = root
    .on::<Ping, _>(
      move |v| {
        rh.fetch_add(1, Ordering::Relaxed);
        if *v < 10 {
          r_clone.emit::<Ping>(&(*v + 1)).unwrap();
        }
        Ok(())
      },
      EventOptions::times(3),
    )
    .unwrap();
  root.emit::<Ping>(&0).unwrap();
  assert_eq!(reentrant_hits.load(Ordering::Relaxed), 3);
  assert_eq!(root.listener_count(Ping::NAME), 0);

  // Concurrent multi-thread times(5) across 4 threads
  let mt_hits = Arc::new(AtomicUsize::new(0));
  let mh = Arc::clone(&mt_hits);
  let _dmt = root
    .on::<Ping, _>(
      move |_| {
        mh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::times(5),
    )
    .unwrap();
  let bar = Arc::new(std::sync::Barrier::new(4));
  let mut handles = Vec::new();
  for _ in 0..4 {
    let r = root.clone();
    let b = Arc::clone(&bar);
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..10 {
        r.emit::<Ping>(&i).unwrap();
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(mt_hits.load(Ordering::SeqCst), 5);
  assert_eq!(root.listener_count(Ping::NAME), 0);
}

#[tokio::test]
async fn listener_abort_signal_pre_aborted_live_abort_and_cleanup() {
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let root = Context::new();

  // Pre-aborted signal: never fires, drops immediately, listener_count == 0.
  let ctrl_pre = AbortController::new();
  ctrl_pre.abort();
  let drops_pre = Arc::new(AtomicUsize::new(0));
  let flag_pre = DropFlag(Arc::clone(&drops_pre));
  let fired_pre = Arc::new(AtomicUsize::new(0));
  let fp = Arc::clone(&fired_pre);
  let _d_pre = root
    .on::<Ping, _>(
      move |_| {
        let _ = &flag_pre;
        fp.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::signal(ctrl_pre.signal()),
    )
    .unwrap();
  assert_eq!(drops_pre.load(Ordering::SeqCst), 1);
  assert_eq!(root.listener_count(Ping::NAME), 0);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(fired_pre.load(Ordering::Relaxed), 0);

  // Live abort on sync + wildcard + async listeners.
  let ctrl_live = AbortController::new();
  let sig_live = ctrl_live.signal();
  let drops_live = Arc::new(AtomicUsize::new(0));
  let hits_live = Arc::new(AtomicUsize::new(0));
  let fl1 = DropFlag(Arc::clone(&drops_live));
  let hl1 = Arc::clone(&hits_live);
  let _d_sync = root
    .on::<Ping, _>(
      move |_| {
        let _ = &fl1;
        hl1.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::signal(sig_live.clone()),
    )
    .unwrap();
  let fl2 = DropFlag(Arc::clone(&drops_live));
  let hl2 = Arc::clone(&hits_live);
  let _d_wild = root
    .on_pattern(
      "test/**",
      move |_| {
        let _ = &fl2;
        hl2.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::signal(sig_live.clone()),
    )
    .unwrap();
  let fl3 = DropFlag(Arc::clone(&drops_live));
  let hl3 = Arc::clone(&hits_live);
  let _d_async = root
    .on_async::<AsyncEv, _, _>(
      move |_| {
        let _ = &fl3;
        let hl3 = Arc::clone(&hl3);
        async move {
          hl3.fetch_add(1, Ordering::Relaxed);
          Ok(())
        }
      },
      EventOptions::signal(sig_live.clone()),
    )
    .unwrap();

  root.emit::<Ping>(&1).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(hits_live.load(Ordering::Relaxed), 4);
  assert_eq!(drops_live.load(Ordering::SeqCst), 0);

  ctrl_live.abort();
  assert_eq!(drops_live.load(Ordering::SeqCst), 3);
  assert_eq!(root.listener_count(Ping::NAME), 0);
  assert_eq!(root.listener_count("test/**"), 0);
  assert_eq!(root.listener_count(AsyncEv::NAME), 0);

  root.emit::<Ping>(&2).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(hits_live.load(Ordering::Relaxed), 4);

  // Manual dispose before abort cleans up AbortSignal subscription.
  let ctrl_man = AbortController::new();
  let sig_man = ctrl_man.signal();
  let d_man = root.on::<Ping, _>(|_| Ok(()), EventOptions::signal(sig_man.clone())).unwrap();
  assert_eq!(sig_man.listener_count(), 1);
  d_man.dispose_sync().unwrap();
  assert_eq!(sig_man.listener_count(), 0);

  // times(2) exhaustion before abort cleans up AbortSignal subscription.
  let ctrl_cap = AbortController::new();
  let sig_cap = ctrl_cap.signal();
  let _d_cap = root.on::<Ping, _>(|_| Ok(()), EventOptions::times(2).with_signal(sig_cap.clone())).unwrap();
  assert_eq!(sig_cap.listener_count(), 1);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(sig_cap.listener_count(), 1);
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(sig_cap.listener_count(), 0);
}

#[test]
fn eventbus_hot_tls_drop_and_cross_thread_stale_eviction_no_retention() {
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // 1. Hot same-thread emits (>= 16 to promote TLS) + EventBus drop frees listener immediately.
  let bus_drops = Arc::new(AtomicUsize::new(0));
  {
    let root = Context::new();
    let flag = DropFlag(Arc::clone(&bus_drops));
    let _d = root
      .on::<Ping, _>(
        move |_| {
          let _ = &flag;
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    for i in 0..64 {
      root.emit::<Ping>(&i).unwrap();
    }
  }
  assert_eq!(bus_drops.load(Ordering::SeqCst), 1);

  // 2. Hot same-thread emits + re-entrant self-dispose drops listener immediately.
  let self_drops = Arc::new(AtomicUsize::new(0));
  {
    let root = Context::new();
    let slot: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));
    let slot_c = Arc::clone(&slot);
    let flag = DropFlag(Arc::clone(&self_drops));
    let d = root
      .on::<Ping, _>(
        move |v| {
          let _ = &flag;
          if *v == 50
            && let Some(disp) = slot_c.lock().unwrap().take()
          {
            disp.dispose_sync().unwrap();
          }
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    *slot.lock().unwrap() = Some(d);
    for i in 0..=50 {
      root.emit::<Ping>(&i).unwrap();
    }
    assert_eq!(self_drops.load(Ordering::SeqCst), 1);
  }

  // 3. Cross-thread hot emits + dispose + emit on another topic evicts stale TLS slot before worker exit.
  let ct_drops = Arc::new(AtomicUsize::new(0));
  let root = Context::new();
  let flag = DropFlag(Arc::clone(&ct_drops));
  let d_ping = root
    .on::<Ping, _>(
      move |_| {
        let _ = &flag;
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d_other = root.on::<OtherPing, _>(|_| Ok(()), EventOptions::default()).unwrap();

  let b1 = Arc::new(std::sync::Barrier::new(2));
  let b2 = Arc::new(std::sync::Barrier::new(2));
  let b3 = Arc::new(std::sync::Barrier::new(2));
  let (b1w, b2w, b3w, rw) = (Arc::clone(&b1), Arc::clone(&b2), Arc::clone(&b3), root.clone());
  let worker = std::thread::spawn(move || {
    for i in 0..64 {
      rw.emit::<Ping>(&i).unwrap();
    }
    b1w.wait();
    b2w.wait();
    // Emit on a different topic; cold miss sweeps stale slots for this bus.
    rw.emit::<OtherPing>(&1).unwrap();
    b3w.wait();
  });

  b1.wait();
  d_ping.dispose_sync().unwrap();
  b2.wait();
  b3.wait();
  assert_eq!(ct_drops.load(Ordering::SeqCst), 1, "stale TLS slot should be evicted on worker thread before exit");
  worker.join().unwrap();
}

cordis_core::event_key!(DeepTrie16 => "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15", i32);
cordis_core::event_key!(DeepTrie18 => "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17", i32);
cordis_core::event_key!(SeenLeavesTopic => "a.b.c.d", i32);

#[test]
fn segment_trie_remove_overflow_16_plus_segments_and_seen_leaves_overflow() {
  let root = Context::new();
  let log = Arc::new(Mutex::new(Vec::<String>::new()));

  // 1. SegmentTrie::remove overflow path (>= 16 segments) with shared prefix sibling + full prune.
  let d16 = root.on_pattern("s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.*", push_wildcard("p16", &log), EventOptions::default()).unwrap();
  let d18 = root.on_pattern("s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.*.**", push_wildcard("p18", &log), EventOptions::default()).unwrap();

  root.emit::<DeepTrie16>(&1).unwrap();
  root.emit::<DeepTrie18>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p16:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15:1", "p18:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17:2"]);
  log.lock().unwrap().clear();

  // Removing the 16-segment pattern takes the Vec overflow path and preserves the 18-segment sibling.
  d16.dispose_sync().unwrap();
  root.emit::<DeepTrie16>(&3).unwrap();
  root.emit::<DeepTrie18>(&4).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p18:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17:4"]);
  log.lock().unwrap().clear();

  // Removing the 18-segment pattern prunes all nodes cleanly back to empty.
  d18.dispose_sync().unwrap();
  root.emit::<DeepTrie18>(&5).unwrap();
  assert!(log.lock().unwrap().is_empty());

  // 2. SeenLeaves overflow (> 8 distinct matching leaves on a single emit, including multi-segment deduplication).
  let patterns = ["*.b.c.d", "a.*.c.d", "a.b.*.d", "a.b.c.*", "*.*.c.d", "*.b.*.d", "*.b.c.*", "a.*.*.d", "a.*.c.*", "a.b.*.*", "**.d", "a.**.d", "**.c.**", "**.b.**"];
  let mut disps = Vec::with_capacity(patterns.len());
  for (idx, pat) in patterns.iter().enumerate() {
    let l = Arc::clone(&log);
    disps.push(
      root
        .on_pattern(
          pat,
          move |ev| {
            let v = ev.downcast_payload::<i32>().copied().unwrap_or(-1);
            l.lock().unwrap().push(format!("{idx}:{v}"));
            Ok(())
          },
          EventOptions::priority(idx as i32),
        )
        .unwrap(),
    );
  }
  root.emit::<SeenLeavesTopic>(&9).unwrap();
  let expected: Vec<String> = (0..patterns.len()).map(|i| format!("{i}:9")).collect();
  assert_eq!(*log.lock().unwrap(), expected, "each of the {} matching wildcard leaves must fire exactly once", patterns.len());
  for d in disps {
    d.dispose_sync().unwrap();
  }
  log.lock().unwrap().clear();
  root.emit::<SeenLeavesTopic>(&10).unwrap();
  assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn called_flags_heap_over_64_cascade_layers_and_double_next_rejection() {
  let root = Context::new();
  let visited = Arc::new(Mutex::new(Vec::<usize>::new()));
  let mut disps = Vec::new();

  // 66 cascade layers -> CalledFlags::new(67) takes the Heap(Box<[AtomicBool]>) path (> 64).
  for i in 0..66usize {
    let v = Arc::clone(&visited);
    disps.push(
      root
        .on_cascade_async::<CascadeEv, _>(
          move |_payload, next| {
            let v = Arc::clone(&v);
            Box::pin(async move {
              v.lock().unwrap().push(i);
              next().await
            })
          },
          EventOptions::priority(i as i32),
        )
        .unwrap(),
    );
  }

  let out = root.cascade_async::<CascadeEv, _>(Arc::new("go".into()), || Box::pin(async { Ok("leaf".into()) })).await.unwrap();
  assert_eq!(out, "leaf");
  assert_eq!(*visited.lock().unwrap(), (0..66).collect::<Vec<_>>());

  // Layer 66 (index > 64) calling next() twice must be rejected by CalledFlags::Heap.
  let _d_dup = root
    .on_cascade_async::<CascadeEv, _>(
      |_payload, next| {
        Box::pin(async move {
          let first = next().await?;
          let second = next().await;
          let err = second.expect_err("second next() at index > 64 must fail");
          assert!(matches!(&err, CoreError::Custom(m) if m.contains("next() called multiple times")), "unexpected error: {err:?}");
          Ok(first)
        })
      },
      EventOptions::priority(66),
    )
    .unwrap();
  let out2 = root.cascade_async::<CascadeEv, _>(Arc::new("go".into()), || Box::pin(async { Ok("leaf2".into()) })).await.unwrap();
  assert_eq!(out2, "leaf2");
  drop(disps);
}

#[test]
fn id_path_deep_over_4_nested_scopes_preserves_ancestry_and_sibling_isolation() {
  let root = Context::new();
  let s1 = root.with_child_scope();
  let s2 = s1.with_child_scope();
  let s3 = s2.with_child_scope();
  let s4 = s3.with_child_scope();
  // s5 (5 segments) and s6 (6 segments) overflow IdPath::Inline([u64; 4]) into IdPath::Deep.
  let s5 = s4.with_child_scope();
  let s5_sib = s4.with_child_scope();
  let s6 = s5.with_child_scope();

  let hits = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let reg = |ctx: &Context, tag: &'static str, prio: i32| {
    let h = Arc::clone(&hits);
    ctx
      .on::<Ping, _>(
        move |_| {
          h.lock().unwrap().push(tag);
          Ok(())
        },
        EventOptions::priority(prio),
      )
      .unwrap()
  };
  let _d0 = reg(&root, "root", 0);
  let _d4 = reg(&s4, "s4", 1);
  let _d5 = reg(&s5, "s5", 2);
  let _d5_sib = reg(&s5_sib, "s5_sib", 3);
  let _d6 = reg(&s6, "s6", 4);

  s6.emit::<Ping>(&1).unwrap();
  assert_eq!(*hits.lock().unwrap(), vec!["root", "s4", "s5", "s6"]);
  hits.lock().unwrap().clear();

  s5_sib.emit::<Ping>(&2).unwrap();
  assert_eq!(*hits.lock().unwrap(), vec!["root", "s4", "s5_sib"]);
  hits.lock().unwrap().clear();

  s4.emit::<Ping>(&3).unwrap();
  assert_eq!(*hits.lock().unwrap(), vec!["root", "s4"]);
}

#[test]
fn work_item_1_iterative_visit_multi_deep_segments_and_seen_leaves_overflow() {
  let root = Context::new();
  // Register > 8 matching patterns with non-leaf `**` so both `visit_multi` and `SeenLeaves` FastSet overflow are exercised.
  let patterns = ["**.end", "a.**.end", "*.**.end", "a.*.**.end", "*.*.**.end", "a.a.**.end", "a.*.*.**.end", "*.a.**.end", "*.*.*.**.end", "a.a.a.**.end", "a.a.*.**.end", "a.*.a.**.end"];
  let mut disps = Vec::new();
  for pat in patterns {
    disps.push(root.on_pattern_default(pat, |_| Ok(())).unwrap());
  }

  // Run on a 512 KiB stack thread with a 25,000-segment event name; recursive visit_multi would overflow immediately.
  let deep_match = format!("{}end", "a.".repeat(24_999));
  let deep_miss = format!("{}miss", "a.".repeat(24_999));
  let root_t = root.clone();
  let handle = std::thread::Builder::new()
    .stack_size(512 * 1024)
    .spawn(move || {
      assert_eq!(root_t.listener_count(&deep_match), patterns.len());
      assert_eq!(root_t.listeners(&deep_match).len(), patterns.len());
      assert_eq!(root_t.listener_count(&deep_miss), 0);
    })
    .unwrap();
  handle.join().unwrap();
  drop(disps);
}

#[test]
fn work_item_2_concurrent_wildcard_churn_never_skips_active_wildcard() {
  cordis_core::event_key!(PermWildOnly => "perm/wild/only", u64);
  cordis_core::event_key!(PermWithExact => "perm/with/exact", u64);

  let root = Context::new();
  let wild_only_hits = Arc::new(AtomicUsize::new(0));
  let wild_exact_hits = Arc::new(AtomicUsize::new(0));
  let exact_hits = Arc::new(AtomicUsize::new(0));

  let w1 = Arc::clone(&wild_only_hits);
  let _d_perm1 = root
    .on_pattern_default("perm/wild/*", move |_| {
      w1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let w2 = Arc::clone(&wild_exact_hits);
  let _d_perm2 = root
    .on_pattern_default("perm/with/*", move |_| {
      w2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let ex = Arc::clone(&exact_hits);
  let _d_exact = root
    .on_default::<PermWithExact, _>(move |_| {
      ex.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  let stop = Arc::new(AtomicBool::new(false));
  let start = Arc::new(Barrier::new(8));
  let mut churners = Vec::new();
  for t in 0..4usize {
    let r = root.clone();
    let s = Arc::clone(&stop);
    let b = Arc::clone(&start);
    churners.push(std::thread::spawn(move || {
      b.wait();
      let mut i = 0usize;
      while !s.load(Ordering::Relaxed) {
        let pat = format!("churn-{t}-{}/*", i & 31);
        let d = r.on_pattern_default(pat, |_| Ok(())).unwrap();
        d.dispose_sync().unwrap();
        i = i.wrapping_add(1);
      }
    }));
  }

  const EMITS_PER_THREAD: usize = 2_000;
  let mut emitters = Vec::new();
  for _ in 0..4usize {
    let r = root.clone();
    let b = Arc::clone(&start);
    emitters.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..EMITS_PER_THREAD {
        r.emit::<PermWildOnly>(&(i as u64)).unwrap();
        r.emit::<PermWithExact>(&(i as u64)).unwrap();
      }
    }));
  }

  for h in emitters {
    h.join().unwrap();
  }
  stop.store(true, Ordering::Relaxed);
  for h in churners {
    h.join().unwrap();
  }

  assert_eq!(wild_only_hits.load(Ordering::SeqCst), 4 * EMITS_PER_THREAD);
  assert_eq!(wild_exact_hits.load(Ordering::SeqCst), 4 * EMITS_PER_THREAD);
  assert_eq!(exact_hits.load(Ordering::SeqCst), 4 * EMITS_PER_THREAD);
}

#[test]
fn work_item_3_capped_listener_concurrent_claim_and_disposal_exact_budget() {
  const THREADS: usize = 8;
  const BUDGET: usize = 10;

  // Part A: concurrent claims on a capped (max_calls > 1) listener never drop valid invocations.
  for _ in 0..40 {
    let root = Context::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let _d = root
      .on::<Ping, _>(
        move |_| {
          c.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::max_calls(BUDGET),
      )
      .unwrap();

    let bar = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
      let r = root.clone();
      let b = Arc::clone(&bar);
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..10 {
          r.emit::<Ping>(&i).unwrap();
        }
      }));
    }
    for h in handles {
      h.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), BUDGET);
    assert_eq!(root.listener_count_of::<Ping>(), 0);
    assert!(!root.has_any_hooks());
  }

  // Part B: concurrent capped claims racing with dispose_sync never exceed budget or underflow live_hooks.
  for _ in 0..40 {
    let root = Context::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&calls);
    let disp = root
      .on::<Ping, _>(
        move |_| {
          c.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        EventOptions::max_calls(4),
      )
      .unwrap();

    let bar = Arc::new(Barrier::new(5));
    let mut handles = Vec::with_capacity(5);
    for _ in 0..4 {
      let r = root.clone();
      let b = Arc::clone(&bar);
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..4 {
          r.emit::<Ping>(&i).unwrap();
        }
      }));
    }
    let b_disp = Arc::clone(&bar);
    handles.push(std::thread::spawn(move || {
      b_disp.wait();
      let _ = disp.dispose_sync();
    }));
    for h in handles {
      h.join().unwrap();
    }
    assert!(calls.load(Ordering::SeqCst) <= 4);
    assert_eq!(root.listener_count_of::<Ping>(), 0);
    assert!(!root.has_any_hooks());
  }
}

#[tokio::test]
async fn work_item_4_cascade_async_sync_next_reentry_and_midflight_cancellation_cleanup() {
  // Part A: synchronous next() re-entry inside capped cascade middleware must not deadlock.
  let root = Context::new();
  let _d1 = root
    .on_cascade_async::<CascadeEv, _>(
      |p, next| {
        // Call next() synchronously BEFORE returning the BoxFuture.
        let fut = next();
        Box::pin(async move {
          let inner = fut.await?;
          Ok(format!("outer({p}:{inner})"))
        })
      },
      EventOptions::max_calls(1).with_priority(1),
    )
    .unwrap();
  let _d2 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        let fut = next();
        Box::pin(async move {
          let inner = fut.await?;
          Ok(format!("mid({inner})"))
        })
      },
      EventOptions::max_calls(1).with_priority(2),
    )
    .unwrap();

  let out = root.cascade_async::<CascadeEv, _>(Arc::new("req".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
  assert_eq!(out, "outer(req:mid(core))");
  assert_eq!(root.listener_count_of::<CascadeEv>(), 0);
  assert!(!root.has_any_hooks());

  // Part B: dropping/cancelling cascade_async mid-flight cleans up exhausted capped hooks, abort subs, and fiber effects.
  let root2 = Context::new();
  let ac = AbortController::new();
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let _d_cap = root2
    .on_cascade_async::<CascadeEv, _>(
      move |_, next| {
        let etx = entered_tx.lock().unwrap().take();
        let rrx = release_rx.lock().unwrap().take();
        Box::pin(async move {
          if let Some(tx) = etx {
            let _ = tx.send(());
          }
          if let Some(rx) = rrx {
            let _ = rx.await;
          }
          next().await
        })
      },
      EventOptions::max_calls(1).with_signal(ac.signal()),
    )
    .unwrap();

  assert_eq!(root2.listener_count_of::<CascadeEv>(), 1);
  {
    let mut fut = Box::pin(root2.cascade_async::<CascadeEv, _>(Arc::new("cancel".into()), || Box::pin(async { Ok("core".into()) })));
    tokio::select! {
      _ = &mut fut => panic!("cascade should still be suspended"),
      _ = entered_rx => {}
    }
    // Dropping `fut` here cancels cascade_async mid-flight.
    drop(fut);
  }
  assert_eq!(root2.listener_count_of::<CascadeEv>(), 0);
  assert!(!root2.has_any_hooks());
}

#[test]
fn work_item_5_fast_slice_disposal_abort_tls_teardown_and_zero_worker_retention() {
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  // Part A: single-listener FastSlice::One respects disposal and AbortSignal immediately.
  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h1 = Arc::clone(&hits);
  let ac = AbortController::new();
  let _d = root
    .on::<Ping, _>(
      move |_| {
        h1.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::signal(ac.signal()),
    )
    .unwrap();
  for i in 0..32 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 32);
  ac.abort();
  root.emit::<Ping>(&99).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 32);

  // Part B: emitting during thread-local teardown never panics.
  let td_hits = Arc::new(AtomicUsize::new(0));
  let td_root = Context::new();
  let td_c = Arc::clone(&td_hits);
  let _d_td = td_root
    .on_default::<Ping, _>(move |_| {
      td_c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  struct EmitOnTlsDrop(Option<Context>);
  impl Drop for EmitOnTlsDrop {
    fn drop(&mut self) {
      if let Some(ctx) = self.0.take() {
        ctx.emit::<Ping>(&7).unwrap();
      }
    }
  }
  thread_local! {
    static TEARDOWN_EMITTER: std::cell::RefCell<EmitOnTlsDrop> = const { std::cell::RefCell::new(EmitOnTlsDrop(None)) };
  }
  let td_r = td_root.clone();
  std::thread::spawn(move || {
    for i in 0..32 {
      td_r.emit::<Ping>(&i).unwrap();
    }
    TEARDOWN_EMITTER.with(|cell| {
      cell.borrow_mut().0 = Some(td_r);
    });
  })
  .join()
  .unwrap();
  assert_eq!(td_hits.load(Ordering::SeqCst), 33);

  // Part C: parked worker thread does not retain strong Arc<HookSnap> after dispose or bus drop.
  let drops = Arc::new(AtomicUsize::new(0));
  let bus_root = Context::new();
  let flag = DropFlag(Arc::clone(&drops));
  let disp = bus_root
    .on_default::<Ping, _>(move |_| {
      let _ = &flag;
      Ok(())
    })
    .unwrap();
  let warmed = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));
  let w_root = bus_root.clone();
  let w_warmed = Arc::clone(&warmed);
  let w_rel = Arc::clone(&release);
  let worker = std::thread::spawn(move || {
    for i in 0..64 {
      w_root.emit::<Ping>(&i).unwrap();
    }
    drop(w_root);
    w_warmed.wait();
    // Worker stays parked and never emits again while main thread checks DropFlag.
    w_rel.wait();
  });
  warmed.wait();
  disp.dispose_sync().unwrap();
  assert_eq!(drops.load(Ordering::SeqCst), 1, "listener must drop immediately even while worker thread is still parked");
  release.wait();
  worker.join().unwrap();
}

#[tokio::test]
async fn work_item_6_promoted_first_listener_removal_and_cascade_panic_isolation() {
  // Part A: promoted first listener (Single -> OnePrio and Single -> Multi) removes cleanly in O(1).
  let root = Context::new();
  let count = Arc::new(AtomicUsize::new(0));
  let first = root
    .on_default::<Ping, _>({
      let c = Arc::clone(&count);
      move |_| {
        c.fetch_add(1000, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();
  let mut rest = Vec::new();
  for i in 0..100 {
    let c = Arc::clone(&count);
    let prio = if i < 50 { 0 } else { 1 };
    rest.push(
      root
        .on::<Ping, _>(
          move |_| {
            c.fetch_add(1, Ordering::Relaxed);
            Ok(())
          },
          EventOptions::priority(prio),
        )
        .unwrap(),
    );
  }
  first.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 100);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 100);
  drop(rest);

  // Part B: cascade_async catches both sync panics and async panics without double Box::pin.
  let sync_panic_root = Context::new();
  let _ds = sync_panic_root
    .on_cascade_async_default::<CascadeEv, _>(|_, _| -> cordis_core::BoxFuture<'static, Result<String, CoreError>> {
      panic!("sync-cascade-boom");
    })
    .unwrap();
  let err_sync = sync_panic_root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap_err();
  assert!(matches!(err_sync, CoreError::Panic(m) if m.contains("sync-cascade-boom")));

  let async_panic_root = Context::new();
  let _da = async_panic_root
    .on_cascade_async_default::<CascadeEv, _>(|_, _| {
      Box::pin(async move {
        panic!("async-cascade-boom");
      })
    })
    .unwrap();
  let err_async = async_panic_root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap_err();
  assert!(matches!(err_async, CoreError::Panic(m) if m.contains("async-cascade-boom")));
}

#[tokio::test]
async fn work_item_7_async_parallel_lazy_claim_and_traced_mut_async_mismatch_prior_error() {
  // Part A: emit_async_parallel slow path claims lazily so disposed listeners do not run.
  let root = Context::new();
  let ran_second = Arc::new(AtomicBool::new(false));
  let second_disp: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let sd_cb = Arc::clone(&second_disp);
  let _d1 = root
    .once_async::<AsyncEv, _, _>(
      move |_| {
        let sd = Arc::clone(&sd_cb);
        async move {
          if let Some(d) = sd.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          Ok(())
        }
      },
      EventOptions::priority(1),
    )
    .unwrap();
  let r2 = Arc::clone(&ran_second);
  let d2 = root
    .once_async::<AsyncEv, _, _>(
      move |_| {
        let r2 = Arc::clone(&r2);
        async move {
          r2.store(true, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::priority(2),
    )
    .unwrap();
  *second_disp.lock().unwrap() = Some(d2);

  root.emit_async_parallel::<AsyncEv>(Arc::new(1), 1).await.unwrap();
  assert!(!ran_second.load(Ordering::SeqCst), "disposed listener must not run in parallel slow path");

  // Part B: cancelling emit_async_parallel mid-flight does not consume unstarted capped hooks.
  let root_c = Context::new();
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
  let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
  let hold_rx = Arc::new(Mutex::new(Some(hold_rx)));
  let _dc1 = root_c
    .once_async::<AsyncEv, _, _>(
      move |_| {
        let etx = entered_tx.lock().unwrap().take();
        let hrx = hold_rx.lock().unwrap().take();
        async move {
          if let Some(tx) = etx {
            let _ = tx.send(());
          }
          if let Some(rx) = hrx {
            let _ = rx.await;
          }
          Ok(())
        }
      },
      EventOptions::priority(1),
    )
    .unwrap();
  let second_count = Arc::new(AtomicUsize::new(0));
  let sc = Arc::clone(&second_count);
  let _dc2 = root_c
    .once_async::<AsyncEv, _, _>(
      move |_| {
        let sc = Arc::clone(&sc);
        async move {
          sc.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::priority(2),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root_c.emit_async_parallel::<AsyncEv>(Arc::new(1), 1));
    tokio::select! {
      _ = &mut fut => panic!("parallel emit should still be awaiting first listener"),
      _ = entered_rx => {}
    }
    drop(fut);
  }
  assert_eq!(second_count.load(Ordering::SeqCst), 0);
  assert_eq!(root_c.listener_count_of::<AsyncEv>(), 1, "unstarted once listener must remain alive");
  root_c.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(second_count.load(Ordering::SeqCst), 1);

  // Part C: incompatible listener in emit_mut_async_traced clears `cur` so subsequent listeners skip with PriorError.
  cordis_core::event_key!(MutAsyncEdge => "test/mut-async-edge", MutAsyncMode, Vec<String>);
  cordis_core::event_key!(SyncWrongOnMutAsync => "test/mut-async-edge", SyncMode, Vec<String>);

  let root_m = Context::new();
  let _bad = root_m.on::<SyncWrongOnMutAsync, _>(|_| Ok(()), EventOptions::priority(1).with_label("bad-sync")).unwrap();
  let ran_after = Arc::new(AtomicBool::new(false));
  let ra = Arc::clone(&ran_after);
  let _good = root_m
    .on_mut_async::<MutAsyncEdge, _, _>(
      move |mut p, c| {
        let ra = Arc::clone(&ra);
        async move {
          ra.store(true, Ordering::SeqCst);
          p.push("should-not-run".into());
          Ok((p, c))
        }
      },
      EventOptions::priority(2).with_label("good-after"),
    )
    .unwrap();

  let (out, report) = root_m.emit_mut_async_traced::<MutAsyncEdge>(Vec::new()).await;
  assert_eq!(out, None);
  assert!(!ran_after.load(Ordering::SeqCst));
  assert_eq!(report.called.len(), 1);
  assert!(report.called[0].error.is_some());
  assert_eq!(report.skipped.len(), 1);
  assert_eq!(report.skipped[0].label.as_deref(), Some("good-after"));
  assert_eq!(report.skipped[0].reason, SkipReason::PriorError);
}

#[tokio::test]
async fn work_item_8_ambient_event_bus_tracing_session_and_manual_toggle() {
  use cordis_core::prelude::{EventTraceReport, EventTraceSession};

  cordis_core::event_key!(TraceSyncEv => "trace/sync", i32);
  cordis_core::event_key!(TraceUnusedEv => "trace/unused", i32);
  cordis_core::event_key!(TraceOrphanEv => "trace/orphan", i32);
  cordis_core::event_key!(TraceMutEv => "trace/mut", MutSyncMode, i32);
  cordis_core::event_key!(TraceAsyncEv => "trace/async", AsyncMode, i32);
  cordis_core::event_key!(TraceMutAsyncEv => "trace/mut-async", MutAsyncMode, i32);
  cordis_core::event_key!(TraceBailEv => "trace/bail", SyncMode, i32, Option<i32>);
  cordis_core::event_key!(TraceAsyncBailEv => "trace/async-bail", AsyncMode, i32, Option<i32>);
  cordis_core::event_key!(TraceCascadeEv => "trace/cascade", AsyncCascadeMode, i32, i32);

  let root = Context::new();
  let child = root.with_child_scope();
  assert!(!root.is_event_tracing_enabled());

  let _d_sync = root.on::<TraceSyncEv, _>(|_| Ok(()), EventOptions::default().with_label("sync-ok")).unwrap();
  let _d_oos = child.on::<TraceSyncEv, _>(|_| Ok(()), EventOptions::default().with_label("child-oos")).unwrap();
  let _d_unused = root.on::<TraceUnusedEv, _>(|_| Ok(()), EventOptions::default().with_label("never-called")).unwrap();
  let _d_mut1 = root
    .on_mut::<TraceMutEv, _>(
      |v, c| {
        *v += 1;
        c.stop_propagation();
        Ok(())
      },
      EventOptions::priority(1).with_label("mut-stopper"),
    )
    .unwrap();
  let _d_mut2 = root
    .on_mut::<TraceMutEv, _>(
      |v, _| {
        *v += 10;
        Ok(())
      },
      EventOptions::priority(2).with_label("mut-skipped"),
    )
    .unwrap();
  let _d_async = root.on_async::<TraceAsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default().with_label("async-ok")).unwrap();
  let _d_ma = root.on_mut_async::<TraceMutAsyncEv, _, _>(|v, c| async move { Ok((v + 1, c)) }, EventOptions::default().with_label("mut-async-ok")).unwrap();
  let _d_bail = root.on::<TraceBailEv, _>(|v| Ok(Some(*v * 2)), EventOptions::default().with_label("bail-hit")).unwrap();
  let _d_abail = root.on_async::<TraceAsyncBailEv, _, _>(|v| async move { Ok(Some(*v * 3)) }, EventOptions::default().with_label("abail-hit")).unwrap();
  let _d_casc = root.on_cascade_async::<TraceCascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), EventOptions::default().with_label("casc-ok")).unwrap();

  // Emits before tracing is enabled are not recorded.
  root.emit::<TraceSyncEv>(&1).unwrap();
  assert!(root.event_trace_report().is_empty());

  // Scoped RAII EventTraceSession.
  let session: EventTraceSession = root.trace_events();
  assert!(root.is_event_tracing_enabled());

  root.emit::<TraceSyncEv>(&2).unwrap();
  root.emit::<TraceOrphanEv>(&3).unwrap();
  root.emit::<TraceOrphanEv>(&4).unwrap(); // duplicate orphan should dedup in orphaned_events
  let mut mv = 0;
  assert!(root.emit_mut::<TraceMutEv>(&mut mv).unwrap());
  assert_eq!(mv, 1);
  root.emit_async::<TraceAsyncEv>(Arc::new(5)).await.unwrap();
  root.emit_async_parallel::<TraceAsyncEv>(Arc::new(6), 2).await.unwrap();
  let (mav, _) = root.emit_mut_async::<TraceMutAsyncEv>(7).await.unwrap();
  assert_eq!(mav, 8);
  assert_eq!(root.bail::<TraceBailEv, _>(&9).unwrap(), Some(18));
  assert_eq!(root.bail_async::<TraceAsyncBailEv, _>(Arc::new(9)).await.unwrap(), Some(27));
  assert_eq!(root.cascade_async::<TraceCascadeEv, _>(Arc::new(4), || Box::pin(async { Ok(10) })).await.unwrap(), 14);

  let report: EventTraceReport = session.finish();
  assert!(!root.is_event_tracing_enabled(), "dropping EventTraceSession must disable tracing");
  assert_eq!(report.dispatch_count(), 10);
  assert!(!report.has_errors());
  assert!(report.has_orphaned_events());
  assert_eq!(report.orphaned_events, vec![TraceOrphanEv::NAME.to_owned()]);

  let called_labels: Vec<&str> = report.called.iter().filter_map(|t| t.label.as_deref()).collect();
  assert!(called_labels.contains(&"sync-ok"));
  assert!(called_labels.contains(&"mut-stopper"));
  assert!(called_labels.contains(&"async-ok"));
  assert!(called_labels.contains(&"mut-async-ok"));
  assert!(called_labels.contains(&"bail-hit"));
  assert!(called_labels.contains(&"abail-hit"));
  assert!(called_labels.contains(&"casc-ok"));

  assert!(report.skipped.iter().any(|s| s.label.as_deref() == Some("child-oos") && s.reason == SkipReason::OutOfScope));
  assert!(report.skipped.iter().any(|s| s.label.as_deref() == Some("mut-skipped") && s.reason == SkipReason::PropagationStopped));

  let not_called_labels: Vec<&str> = report.not_called.iter().filter_map(|l| l.label.as_deref()).collect();
  assert!(not_called_labels.contains(&"never-called"));
  assert!(not_called_labels.contains(&"child-oos"));
  assert!(not_called_labels.contains(&"mut-skipped"));
  assert!(!not_called_labels.contains(&"sync-ok"));

  // Serde roundtrip on EventTraceReport.
  let encoded = postcard::to_allocvec(&report).unwrap();
  let decoded: EventTraceReport = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, report);

  // Manual toggle + clear_event_trace + nested sessions.
  root.set_event_tracing(true);
  assert!(root.is_event_tracing_enabled());
  root.emit::<TraceOrphanEv>(&1).unwrap();
  assert_eq!(root.event_trace_report().dispatch_count(), 1);
  {
    let nested = root.trace_events();
    root.emit::<TraceSyncEv>(&2).unwrap();
    assert_eq!(nested.report().dispatch_count(), 1);
  }
  // Manual toggle keeps tracing active even after nested session drops.
  assert!(root.is_event_tracing_enabled());
  root.set_event_tracing(false);
  assert!(!root.is_event_tracing_enabled());
  assert_eq!(root.event_trace_report().dispatch_count(), 2);
  root.clear_event_trace();
  assert!(root.event_trace_report().is_empty());
}

#[test]
fn wildcard_tls_cache_invalidation_priority_order_and_once_semantics() {
  cordis_core::event_key!(CacheEv => "cache/item", u32);

  let root = Context::new();
  let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

  // Start with exact listener + unrelated wildcard; warm TLS Exact slot.
  let d_exact = root
    .on::<CacheEv, _>(
      {
        let log = Arc::clone(&log);
        move |_| {
          log.lock().unwrap().push("exact:0");
          Ok(())
        }
      },
      EventOptions::priority(0),
    )
    .unwrap();
  let _d_unrel = root.on_pattern_default("audit/**", |_| Ok(())).unwrap();

  for i in 0..8 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), vec!["exact:0"; 8]);
  log.lock().unwrap().clear();

  // Add matching wildcards at lower (-5) and higher (+10) priorities; TLS must invalidate immediately.
  let d_w_hi = root
    .on_pattern(
      "cache/*",
      {
        let log = Arc::clone(&log);
        move |_| {
          log.lock().unwrap().push("wild:+10");
          Ok(())
        }
      },
      EventOptions::priority(10),
    )
    .unwrap();
  let d_w_lo = root
    .on_pattern(
      "**",
      {
        let log = Arc::clone(&log);
        move |_| {
          log.lock().unwrap().push("wild:-5");
          Ok(())
        }
      },
      EventOptions::priority(-5),
    )
    .unwrap();

  for i in 0..5 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), ["wild:-5", "exact:0", "wild:+10"].repeat(5));
  log.lock().unwrap().clear();

  // Add a once wildcard at priority -10; fires once, then subsequent emits exclude it.
  let _d_once = root
    .once_pattern(
      "cache/*",
      {
        let log = Arc::clone(&log);
        move |_| {
          log.lock().unwrap().push("once:-10");
          Ok(())
        }
      },
      EventOptions::priority(-10),
    )
    .unwrap();

  root.emit::<CacheEv>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["once:-10", "wild:-5", "exact:0", "wild:+10"]);
  log.lock().unwrap().clear();

  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), ["wild:-5", "exact:0", "wild:+10"].repeat(4));
  log.lock().unwrap().clear();

  // Dispose exact listener -> switches cleanly to wildcard-only cached path.
  d_exact.dispose_sync().unwrap();
  for i in 0..5 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), ["wild:-5", "wild:+10"].repeat(5));
  log.lock().unwrap().clear();

  // Re-add exact listener at priority -2 -> wildcard-only TLS must invalidate immediately.
  let d_exact2 = root
    .on::<CacheEv, _>(
      {
        let log = Arc::clone(&log);
        move |_| {
          log.lock().unwrap().push("exact:-2");
          Ok(())
        }
      },
      EventOptions::priority(-2),
    )
    .unwrap();
  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), ["wild:-5", "exact:-2", "wild:+10"].repeat(4));
  log.lock().unwrap().clear();

  // Dispose both matching wildcards -> back to exact-only with unrelated wildcard active.
  d_w_lo.dispose_sync().unwrap();
  d_w_hi.dispose_sync().unwrap();
  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(*log.lock().unwrap(), vec!["exact:-2"; 4]);
  d_exact2.dispose_sync().unwrap();
}

#[test]
fn wildcard_only_cache_capacity_bound_under_many_unique_events() {
  #[inline(never)]
  fn fire<E: EventKey<Mode = SyncMode, Payload = u32>>(ctx: &Context) {
    ctx.emit::<E>(&1).unwrap();
    ctx.emit::<E>(&2).unwrap();
  }
  macro_rules! emit_5 {
    ($ctx:expr, $p:ident, $($s:ident),+ $(,)?) => {{
      $(
        struct $s;
        impl EventKey for $s {
          const NAME: &'static str = concat!("dyn/", stringify!($p), "_", stringify!($s));
          type Mode = SyncMode;
          type Payload = u32;
          type Output = ();
        }
        fire::<$s>($ctx);
      )+
    }};
  }
  macro_rules! emit_80 {
    ($ctx:expr, $($p:ident),+ $(,)?) => {{
      $(
        emit_5!($ctx, $p, S0, S1, S2, S3, S4);
      )+
    }};
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let probe = Arc::new(());
  let weak = Arc::downgrade(&probe);
  let disp = root
    .on_pattern_default("dyn/*", {
      let hits = Arc::clone(&hits);
      move |_| {
        let _ = &probe;
        hits.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();

  emit_80!(&root, P00, P01, P02, P03, P04, P05, P06, P07, P08, P09, P10, P11, P12, P13, P14, P15);
  assert_eq!(hits.load(Ordering::Relaxed), 160);

  // Disposing the wildcard must immediately release its closure even without any subsequent emit.
  disp.dispose_sync().unwrap();
  assert!(weak.upgrade().is_none(), "wildcard closure must drop immediately after dispose without emit");
}

#[test]
fn immediate_closure_drop_on_exact_and_wildcard_disposal_without_emit() {
  cordis_core::event_key!(DropEv => "drop/check", u32);

  let root = Context::new();

  // Keep a second exact listener alive so the shard remains non-empty after disposal.
  let _keep_exact = root.on_default::<DropEv, _>(|_| Ok(())).unwrap();
  let exact_probe = Arc::new(());
  let exact_weak = Arc::downgrade(&exact_probe);
  let d_exact = root
    .on_default::<DropEv, _>(move |_| {
      let _ = &exact_probe;
      Ok(())
    })
    .unwrap();

  // Keep a second wildcard listener alive so WildcardRegistry remains non-empty after disposal.
  let _keep_wild = root.on_pattern_default("other/*", |_| Ok(())).unwrap();
  let wild_probe = Arc::new(());
  let wild_weak = Arc::downgrade(&wild_probe);
  let d_wild = root
    .on_pattern_default("drop/*", move |_| {
      let _ = &wild_probe;
      Ok(())
    })
    .unwrap();

  // Warm snapshots and TLS cache with multiple emits.
  for i in 0..8 {
    root.emit::<DropEv>(&i).unwrap();
  }

  // Dispose exact listener without calling emit: closure must drop immediately.
  d_exact.dispose_sync().unwrap();
  assert!(exact_weak.upgrade().is_none(), "exact listener closure must drop immediately without emit");

  // Dispose wildcard listener without calling emit: closure must drop immediately.
  d_wild.dispose_sync().unwrap();
  assert!(wild_weak.upgrade().is_none(), "wildcard listener closure must drop immediately without emit");

  // Batch once removal across exact + wildcard listeners drops closures immediately on emit return.
  let once_exact_probe = Arc::new(());
  let once_exact_weak = Arc::downgrade(&once_exact_probe);
  let _ = root
    .once_default::<DropEv, _>(move |_| {
      let _ = &once_exact_probe;
      Ok(())
    })
    .unwrap();
  let once_wild_probe = Arc::new(());
  let once_wild_weak = Arc::downgrade(&once_wild_probe);
  let _ = root
    .once_pattern_default("drop/*", move |_| {
      let _ = &once_wild_probe;
      Ok(())
    })
    .unwrap();
  root.emit::<DropEv>(&99).unwrap();
  assert!(once_exact_weak.upgrade().is_none(), "once exact closure must drop immediately after firing");
  assert!(once_wild_weak.upgrade().is_none(), "once wildcard closure must drop immediately after firing");
}

#[test]
fn bulk_500_exact_disposal_and_2000_distinct_wildcard_registrations() {
  cordis_core::event_key!(BulkEv => "bulk/shared", u32);
  cordis_core::event_key!(BulkWildFirst => "ns-0/hit", u32);
  cordis_core::event_key!(BulkWildLast => "ns-1999/hit", u32);

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let mut disps = Vec::with_capacity(500);
  let mut weaks = Vec::with_capacity(500);
  for _ in 0..500 {
    let probe = Arc::new(());
    weaks.push(Arc::downgrade(&probe));
    let h = Arc::clone(&hits);
    disps.push(
      root
        .on_default::<BulkEv, _>(move |_| {
          let _ = &probe;
          h.fetch_add(1, Ordering::Relaxed);
          Ok(())
        })
        .unwrap(),
    );
  }
  root.emit::<BulkEv>(&1).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 500);

  // Dispose all 500 without emitting; every closure must drop immediately on disposal.
  for (d, w) in disps.into_iter().zip(weaks) {
    d.dispose_sync().unwrap();
    assert!(w.upgrade().is_none());
  }
  hits.store(0, Ordering::Relaxed);
  root.emit::<BulkEv>(&2).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 0);

  // 2,000 distinct wildcard registrations.
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let mut wdisps = Vec::with_capacity(2_000);
  for i in 0..2_000 {
    let h = Arc::clone(&wild_hits);
    wdisps.push(
      root
        .on_pattern_default(format!("ns-{i}/*"), move |_| {
          h.fetch_add(1, Ordering::Relaxed);
          Ok(())
        })
        .unwrap(),
    );
  }
  root.emit::<BulkWildFirst>(&1).unwrap();
  root.emit::<BulkWildLast>(&1).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 2);

  // Dispose first 1,000 patterns; ns-0/hit stops matching while ns-1999/hit still matches.
  for d in wdisps.drain(..1_000) {
    d.dispose_sync().unwrap();
  }
  wild_hits.store(0, Ordering::Relaxed);
  root.emit::<BulkWildFirst>(&2).unwrap();
  root.emit::<BulkWildLast>(&2).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 1);

  for d in wdisps {
    d.dispose_sync().unwrap();
  }
  wild_hits.store(0, Ordering::Relaxed);
  root.emit::<BulkWildLast>(&3).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn wave7_concurrent_last_listener_removal_and_dirty_bit_stranding() {
  cordis_core::event_key!(RaceA => "w7/race-a", u32);
  cordis_core::event_key!(RaceB => "w7/race-b", u32);

  // 1. Multi-topic disposal drops removed closure immediately without breaking sibling topic.
  let root = Context::new();
  let sibling_hits = Arc::new(AtomicUsize::new(0));
  let _keep_b = root
    .on_default::<RaceB, _>({
      let h = Arc::clone(&sibling_hits);
      move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();
  let probe = Arc::new(());
  let weak = Arc::downgrade(&probe);
  let disp_a = root
    .on_default::<RaceA, _>(move |_| {
      let _ = &probe;
      Ok(())
    })
    .unwrap();
  root.emit::<RaceA>(&1).unwrap();
  root.emit::<RaceB>(&1).unwrap();
  assert_eq!(sibling_hits.load(Ordering::Relaxed), 1);

  disp_a.dispose_sync().unwrap();
  assert!(weak.upgrade().is_none(), "disposed topic closure must drop immediately");
  assert_eq!(root.listener_count_of::<RaceA>(), 0);
  root.emit::<RaceB>(&2).unwrap();
  assert_eq!(sibling_hits.load(Ordering::Relaxed), 2);

  // 2. Concurrent register + dispose + emit + wildcard stress test (no stale reads, no dirty-bit stranding).
  let root = Context::new();
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let _wild = root
    .on_pattern_default("w7/*", {
      let h = Arc::clone(&wild_hits);
      move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();

  let threads = 4;
  let barrier = Arc::new(Barrier::new(threads));
  let mut handles = Vec::with_capacity(threads);
  for tid in 0..threads {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    handles.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..200u32 {
        let d = ctx.on_default::<RaceA, _>(|_| Ok(())).unwrap();
        ctx.emit::<RaceA>(&(i + tid as u32)).unwrap();
        d.dispose_sync().unwrap();
        ctx.emit::<RaceA>(&(i + tid as u32)).unwrap();
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(root.listener_count_of::<RaceA>(), 1, "only the matching wildcard listener should remain");
  let before_wild = wild_hits.load(Ordering::SeqCst);
  root.emit::<RaceA>(&42).unwrap();
  assert_eq!(wild_hits.load(Ordering::SeqCst), before_wild + 1);

  // After all churn, a fresh exact listener must fire reliably (proves dirty bit is not stranded).
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let d_final = root
    .on_default::<RaceA, _>({
      let h = Arc::clone(&exact_hits);
      move |_| {
        h.fetch_add(1, Ordering::Relaxed);
        Ok(())
      }
    })
    .unwrap();
  root.emit::<RaceA>(&99).unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 1);
  d_final.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<RaceA>(), 1);
  _wild.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<RaceA>(), 0);
}

#[test]
fn wave7_ambient_tracing_ring_buffer_session_isolation_and_leak_race() {
  let root = Context::new();
  assert_eq!(root.event_trace_limit(), 4096);
  root.set_event_trace_limit(3);
  assert_eq!(root.event_trace_limit(), 3);

  let _d = root.on_default::<Ping, _>(|_| Ok(())).unwrap();

  // Ring buffer eviction keeps newest 3 dispatches.
  root.set_event_tracing(true);
  for i in 0..5 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(root.event_trace_report().dispatch_count(), 3);
  root.set_event_tracing(false);

  // Overlapping sessions: clearing session A does not clobber session B.
  root.set_event_trace_limit(64);
  let s_a = root.trace_events();
  root.emit::<Ping>(&1).unwrap();
  let s_b = root.trace_events();
  root.emit::<Ping>(&2).unwrap();

  assert_eq!(s_a.report().dispatch_count(), 2);
  assert_eq!(s_b.report().dispatch_count(), 1);

  s_a.clear();
  assert_eq!(s_a.report().dispatch_count(), 0);
  assert_eq!(s_b.report().dispatch_count(), 1, "clearing session A must not affect session B");

  root.emit::<Ping>(&3).unwrap();
  assert_eq!(s_a.report().dispatch_count(), 1);
  assert_eq!(s_b.report().dispatch_count(), 2);

  // clear_event_trace does not clobber active sessions.
  root.clear_event_trace();
  assert_eq!(s_a.report().dispatch_count(), 1);
  assert_eq!(s_b.report().dispatch_count(), 2);

  drop(s_a);
  drop(s_b);

  // Concurrent record_trace + end_trace_session leak stress test.
  let barrier = Arc::new(Barrier::new(3));
  let stop = Arc::new(AtomicBool::new(false));
  let mut emitters = Vec::new();
  for _ in 0..2 {
    let ctx = root.clone();
    let b = Arc::clone(&barrier);
    let st = Arc::clone(&stop);
    emitters.push(std::thread::spawn(move || {
      b.wait();
      while !st.load(Ordering::Relaxed) {
        let _ = ctx.emit::<Ping>(&7);
      }
    }));
  }
  barrier.wait();
  for _ in 0..300 {
    let s = root.trace_events();
    let _ = root.emit::<Ping>(&1);
    drop(s);
  }
  stop.store(true, Ordering::Release);
  for h in emitters {
    h.join().unwrap();
  }

  // With all sessions dropped and manual tracing off, buffer must be empty (no TOCTOU leak).
  root.set_event_tracing(true);
  assert!(root.event_trace_report().is_empty(), "trace buffer must have zero leaked dispatches after sessions end");
  root.set_event_tracing(false);
}

#[tokio::test]
async fn wave7_bail_and_bail_async_prior_error_vs_propagation_stopped() {
  cordis_core::event_key!(BailMismatch => "test/bail", SyncMode, i32, Option<u64>);

  let root = Context::new();
  let session = root.trace_events();

  // 1. Sync bail: Ok(Some(v)) -> PropagationStopped.
  let d1 = root.on::<BailEv, _>(|_| Ok(Some("hit".into())), EventOptions::priority(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), EventOptions::priority(2)).unwrap();
  assert_eq!(root.bail::<BailEv, _>(&1).unwrap(), Some("hit".into()));
  let rep = session.report();
  let d_rep = &rep.dispatches[0];
  assert_eq!(d_rep.called.len(), 1);
  assert_eq!(d_rep.called[0].event, "test/bail");
  assert!(d_rep.stopped_by.is_some());
  assert_eq!(d_rep.skipped.len(), 1);
  assert_eq!(d_rep.skipped[0].event, "test/bail");
  assert_eq!(d_rep.skipped[0].reason, SkipReason::PropagationStopped);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  session.clear();

  // 2. Sync bail: Err(...) -> PriorError (stopped_by == None).
  let d1 = root.on::<BailEv, _>(|_| Err(CoreError::custom("boom")), EventOptions::priority(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), EventOptions::priority(2)).unwrap();
  assert!(root.bail::<BailEv, _>(&1).is_err());
  let rep = session.report();
  assert!(rep.has_errors());
  let d_rep = &rep.dispatches[0];
  assert!(d_rep.stopped_by.is_none());
  assert_eq!(d_rep.called.len(), 1);
  assert!(d_rep.called[0].error.is_some());
  assert_eq!(d_rep.skipped.len(), 1);
  assert_eq!(d_rep.skipped[0].reason, SkipReason::PriorError);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  session.clear();

  // 3. Sync bail: type mismatch -> PriorError + has_errors().
  let d1 = root.on::<BailMismatch, _>(|_| Ok(Some(99)), EventOptions::priority(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), EventOptions::priority(2)).unwrap();
  assert!(root.bail::<BailEv, _>(&1).is_err());
  let rep = session.report();
  assert!(rep.has_errors());
  assert_eq!(rep.dispatches[0].skipped[0].reason, SkipReason::PriorError);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  session.clear();

  // 4. Async bail: Ok(Some(v)) -> PropagationStopped, Err -> PriorError.
  let d1 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(7)) }, EventOptions::priority(1)).unwrap();
  let d2 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(None) }, EventOptions::priority(2)).unwrap();
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.unwrap(), Some(7));
  let rep = session.report();
  assert!(rep.dispatches[0].stopped_by.is_some());
  assert_eq!(rep.dispatches[0].called[0].event, "test/async-bail");
  assert_eq!(rep.dispatches[0].skipped[0].reason, SkipReason::PropagationStopped);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  session.clear();

  let d1 = root.on_async::<AsyncBailEv, _, _>(|_| async { Err(CoreError::custom("aboom")) }, EventOptions::priority(1)).unwrap();
  let d2 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(None) }, EventOptions::priority(2)).unwrap();
  assert!(root.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.is_err());
  let rep = session.report();
  assert!(rep.has_errors());
  assert!(rep.dispatches[0].stopped_by.is_none());
  assert_eq!(rep.dispatches[0].skipped[0].reason, SkipReason::PriorError);
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
}

#[tokio::test]
async fn wave7_cascade_async_traced_order_skips_short_circuit_mismatch_and_panic_parity() {
  cordis_core::event_key!(CascadeMismatch => "test/cascade", AsyncCascadeMode, String, u64);

  // 1. Entry order (outer-to-inner) + out-of-scope skips.
  let root = Context::new();
  let child = root.with_child_scope();
  let session = root.trace_events();

  let _d_oos = child.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(1).with_label("oos")).unwrap();
  let _d1 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let v = next().await?;
          Ok(format!("l1({v})"))
        })
      },
      EventOptions::priority(2).with_label("l1"),
    )
    .unwrap();
  let _d2 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let v = next().await?;
          Ok(format!("l2({v})"))
        })
      },
      EventOptions::priority(3).with_label("l2"),
    )
    .unwrap();

  let out = root.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
  assert_eq!(out, "l1(l2(core))");
  let rep = session.report();
  let d = &rep.dispatches[0];
  let called_labels: Vec<_> = d.called.iter().map(|c| c.label.as_deref()).collect();
  assert_eq!(called_labels, vec![Some("l1"), Some("l2")], "called must be in outer-to-inner entry order");
  assert_eq!(d.called[0].event, "test/cascade");
  assert_eq!(d.skipped.len(), 1);
  assert_eq!(d.skipped[0].label.as_deref(), Some("oos"));
  assert_eq!(d.skipped[0].reason, SkipReason::OutOfScope);
  assert_eq!(d.skipped[0].event, "test/cascade");

  // 2. Middleware short-circuit records downstream layers as PropagationStopped.
  let root2 = Context::new();
  let s2 = root2.trace_events();
  let _sc1 = root2.on_cascade_async::<CascadeEv, _>(|_, _next| Box::pin(async { Ok("short".into()) }), EventOptions::priority(1).with_label("sc1")).unwrap();
  let _sc2 = root2.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(2).with_label("sc2")).unwrap();
  let out2 = root2.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
  assert_eq!(out2, "short");
  let r2 = s2.report();
  assert!(r2.dispatches[0].stopped_by.is_some());
  assert_eq!(r2.dispatches[0].called.len(), 1);
  assert_eq!(r2.dispatches[0].skipped.len(), 1);
  assert_eq!(r2.dispatches[0].skipped[0].label.as_deref(), Some("sc2"));
  assert_eq!(r2.dispatches[0].skipped[0].reason, SkipReason::PropagationStopped);

  // 3. Type mismatch records in called with error -> has_errors() == true.
  let root3 = Context::new();
  let s3 = root3.trace_events();
  let _mm = root3.on_cascade_async::<CascadeMismatch, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(1).with_label("mm")).unwrap();
  let _after = root3.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(2).with_label("after")).unwrap();
  assert!(root3.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.is_err());
  let r3 = s3.report();
  assert!(r3.has_errors());
  assert_eq!(r3.dispatches[0].called.len(), 1);
  assert!(r3.dispatches[0].called[0].error.is_some());
  assert_eq!(r3.dispatches[0].skipped.len(), 1);
  assert_eq!(r3.dispatches[0].skipped[0].reason, SkipReason::PriorError);

  // 4. Panic parity between untraced and traced modes.
  for traced in [false, true] {
    let ctx = Context::new();
    let _sess = traced.then(|| ctx.trace_events());
    let outer_after_next = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&outer_after_next);
    let _outer = ctx
      .on_cascade_async::<CascadeEv, _>(
        move |_, next| {
          let flag = Arc::clone(&flag);
          Box::pin(async move {
            let r = next().await;
            flag.store(true, Ordering::SeqCst);
            r
          })
        },
        EventOptions::priority(1).with_label("outer"),
      )
      .unwrap();
    let _inner = ctx.on_cascade_async::<CascadeEv, _>(|_, _| Box::pin(async move { panic!("inner-cascade-panic") }), EventOptions::priority(2).with_label("inner")).unwrap();
    let err = ctx.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap_err();
    assert!(matches!(err, CoreError::Panic(ref m) if m.contains("inner-cascade-panic")));
    assert!(!outer_after_next.load(Ordering::SeqCst), "panic unwinding must match across traced={traced}");
    if let Some(sess) = _sess {
      assert!(sess.report().has_errors());
    }
  }
}

#[tokio::test]
async fn wave7_traced_forwarding_lazy_emit_with_skips_and_symfony_parity() {
  cordis_core::event_key!(MutSyncEv => "w7/mut-sync", MutSyncMode, i32);
  cordis_core::event_key!(MutAsyncEv => "w7/mut-async", MutAsyncMode, i32);

  let root = Context::new();
  let child = root.with_child_scope();
  let session = root.trace_events();

  let _d_root = root.on::<Ping, _>(|_| Ok(()), EventOptions::default().with_label("root-ping")).unwrap();
  let _d_child = child.on::<Ping, _>(|_| Ok(()), EventOptions::default().with_label("child-ping")).unwrap();
  let _d_ms = root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  let _d_as = root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap();
  let _d_ma = root.on_mut_async_default::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }).unwrap();

  // Explicit emit_*_traced forward into ambient trace.
  let r1 = root.emit_traced::<Ping>(&1);
  assert_eq!(r1.called[0].event, "test/ping");
  let mut mv = 1;
  let _ = root.emit_mut_traced::<MutSyncEv>(&mut mv);
  let _ = root.emit_async_traced::<AsyncEv>(Arc::new(1)).await;
  let _ = root.emit_mut_async_traced::<MutAsyncEv>(1).await;
  assert_eq!(session.report().dispatch_count(), 4);
  session.clear();

  // Lazy emit_with: skips factory when only out-of-scope listeners exist, records skipped in trace.
  cordis_core::event_key!(ChildOnlyEv => "w7/child-only", i32);
  let _d_co = child.on::<ChildOnlyEv, _>(|_| Ok(()), EventOptions::default().with_label("only-in-child")).unwrap();
  let factory_called = Arc::new(AtomicBool::new(false));
  let fc = Arc::clone(&factory_called);
  root
    .emit_with::<ChildOnlyEv>(|| {
      fc.store(true, Ordering::SeqCst);
      42
    })
    .unwrap();
  assert!(!factory_called.load(Ordering::SeqCst), "emit_with must skip factory when no eligible listeners");
  let rep = session.report();
  assert_eq!(rep.dispatch_count(), 1);
  assert!(rep.dispatches[0].called.is_empty());
  assert_eq!(rep.dispatches[0].skipped.len(), 1);
  assert_eq!(rep.dispatches[0].skipped[0].reason, SkipReason::OutOfScope);
  assert_eq!(rep.dispatches[0].skipped[0].event, "w7/child-only");

  // Calling emit_with from child scope DOES invoke factory.
  let fc2 = Arc::clone(&factory_called);
  child
    .emit_with::<ChildOnlyEv>(|| {
      fc2.store(true, Ordering::SeqCst);
      42
    })
    .unwrap();
  assert!(factory_called.load(Ordering::SeqCst));

  // not_called reports accurate matches_scope per session scope.
  let root_not_called = session.report().not_called;
  let child_ping_nc = root_not_called.iter().find(|l| l.label.as_deref() == Some("child-ping")).unwrap();
  assert!(!child_ping_nc.matches_scope, "child-scoped listener must report matches_scope=false from root session");
  let root_ping_nc = root_not_called.iter().find(|l| l.label.as_deref() == Some("root-ping")).unwrap();
  assert!(root_ping_nc.matches_scope);

  // Symfony parity methods: all_listeners, all_listeners_in_scope, has_hooks_in_scope, has_hooks_in_scope_of.
  assert!(root.all_listeners().len() >= 6);
  assert!(root.all_listeners_in_scope().iter().all(|l| l.matches_scope));
  assert!(!root.all_listeners_in_scope().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(child.all_listeners_in_scope().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(!root.has_hooks_in_scope("w7/child-only"));
  assert!(!root.has_hooks_in_scope_of::<ChildOnlyEv>());
  assert!(child.has_hooks_in_scope("w7/child-only"));
  assert!(child.has_hooks_in_scope_of::<ChildOnlyEv>());
}

#[tokio::test]
async fn wave7_event_stream_policies_drop_abort_fiber_and_close() {
  use cordis_core::{EventStreamOptions, OverflowPolicy, Plugin};
  use futures_util::StreamExt;

  cordis_core::event_key!(StreamSyncEv => "stream/sync", i32);
  cordis_core::event_key!(StreamAsyncEv => "stream/async", AsyncMode, i32);

  let root = Context::new();

  // 1. DropNewest policy + dropped_count.
  let mut s_newest = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropNewest)).unwrap();
  for i in 1..=4 {
    root.emit::<StreamSyncEv>(&i).unwrap();
  }
  assert_eq!(s_newest.dropped_count(), 2);
  assert_eq!(s_newest.next().await, Some(1));
  assert_eq!(s_newest.next().await, Some(2));
  // Drop disposes listener immediately.
  drop(s_newest);
  assert!(!root.has_hooks_of::<StreamSyncEv>(), "dropping EventStream must immediately dispose listener");

  // 2. DropOldest policy + dropped_count.
  let mut s_oldest = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropOldest)).unwrap();
  for i in 1..=4 {
    root.emit::<StreamSyncEv>(&i).unwrap();
  }
  assert_eq!(s_oldest.dropped_count(), 2);
  assert_eq!(s_oldest.next().await, Some(3));
  assert_eq!(s_oldest.next().await, Some(4));
  drop(s_oldest);

  // 3. BlockAsync backpressure on stream_async (zero drops).
  let mut s_block = root.stream_async::<StreamAsyncEv>(EventStreamOptions::default().with_capacity(1).with_overflow(OverflowPolicy::BlockAsync)).unwrap();
  let ctx_emit = root.clone();
  let producer = tokio::spawn(async move {
    for i in 1..=3 {
      ctx_emit.emit_async::<StreamAsyncEv>(Arc::new(i)).await.unwrap();
    }
  });
  let mut got = Vec::new();
  for _ in 0..3 {
    got.push(*s_block.next().await.unwrap());
  }
  producer.await.unwrap();
  assert_eq!(got, vec![1, 2, 3]);
  assert_eq!(s_block.dropped_count(), 0);
  drop(s_block);

  // 4. stream_any and stream_pattern yield AsyncWildcardEvent.
  let mut s_pat = root.stream_pattern_default("stream/*").unwrap();
  let mut s_any = root.stream_any_default().unwrap();
  root.emit_async::<StreamAsyncEv>(Arc::new(99)).await.unwrap();
  let ev_pat = s_pat.next().await.unwrap();
  assert_eq!(ev_pat.name, "stream/async");
  assert_eq!(ev_pat.downcast_payload::<i32>(), Some(&99));
  let ev_any = s_any.next().await.unwrap();
  assert_eq!(ev_any.name, "stream/async");
  assert_eq!(ev_any.downcast_payload::<i32>(), Some(&99));
  drop(s_pat);
  drop(s_any);

  // 5. AbortSignal terminates an idle awaiting stream.
  let ac = AbortController::new();
  let mut s_abort = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_signal(ac.signal())).unwrap();
  let waiter = tokio::spawn(async move { s_abort.next().await });
  tokio::task::yield_now().await;
  ac.abort();
  assert_eq!(waiter.await.unwrap(), None);

  // 6. max_calls terminates stream after N items.
  let mut s_cap = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_max_calls(2)).unwrap();
  root.emit::<StreamSyncEv>(&10).unwrap();
  root.emit::<StreamSyncEv>(&20).unwrap();
  root.emit::<StreamSyncEv>(&30).unwrap();
  assert_eq!(s_cap.next().await, Some(10));
  assert_eq!(s_cap.next().await, Some(20));
  assert_eq!(s_cap.next().await, None);

  // 7. Fiber disposal drains buffered items then terminates with None.
  struct StreamFiberPlugin;
  impl Plugin for StreamFiberPlugin {
    const NAME: &'static str = "stream-fiber";
    type Config = ();
    fn apply(&self, _ctx: Context, _cfg: Arc<()>) -> Result<cordis_core::EffectOutput, CoreError> {
      Ok(cordis_core::EffectOutput::None)
    }
  }
  let fiber = root.plugin(StreamFiberPlugin).unwrap();
  let mut s_fiber = fiber.ctx().stream_default::<StreamSyncEv>().unwrap();
  root.emit::<StreamSyncEv>(&77).unwrap();
  fiber.dispose().await.unwrap();
  assert_eq!(s_fiber.next().await, Some(77));
  assert_eq!(s_fiber.next().await, None);

  // 8. close() disposes listener immediately, drains buffered items, then returns None.
  let mut s_close = root.stream_default::<StreamSyncEv>().unwrap();
  root.emit::<StreamSyncEv>(&55).unwrap();
  s_close.close();
  assert!(!root.has_hooks_of::<StreamSyncEv>());
  root.emit::<StreamSyncEv>(&66).unwrap();
  assert_eq!(s_close.next().await, Some(55));
  assert_eq!(s_close.next().await, None);
}

#[tokio::test]
async fn emit_async_delivers_to_async_wildcards_and_streams_alongside_exact_listener() {
  use futures_util::StreamExt;
  struct FastAsyncWildEv;
  impl EventKey for FastAsyncWildEv {
    const NAME: &'static str = "order/created";
    type Payload = i32;
    type Output = ();
    type Mode = AsyncMode;
  }

  let root = Context::new();
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let any_hits = Arc::new(AtomicUsize::new(0));
  let pat_hits = Arc::new(AtomicUsize::new(0));

  // Register an exact unscoped on_async listener first so the shard snapshot populates FastAsync.
  let e = exact_hits.clone();
  let _d_exact = root
    .on_async_default::<FastAsyncWildEv, _, _>(move |p| {
      let e = e.clone();
      async move {
        e.fetch_add(*p as usize, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();

  // Warm the exact fast path before registering any async wildcards (zero sync wildcards).
  root.emit_async::<FastAsyncWildEv>(Arc::new(1)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 1);

  // Register on_any_async, on_pattern_async, and stream_any with zero sync wildcards.
  let a = any_hits.clone();
  let d_any = root
    .on_any_async_default(move |ev| {
      let a = a.clone();
      async move {
        if ev.name == FastAsyncWildEv::NAME {
          a.fetch_add(*ev.downcast_payload::<i32>().unwrap() as usize, Ordering::SeqCst);
        }
        Ok(())
      }
    })
    .unwrap();
  let p_hits = pat_hits.clone();
  let d_pat = root
    .on_pattern_async_default("order/*", move |ev| {
      let p_hits = p_hits.clone();
      async move {
        if ev.name == FastAsyncWildEv::NAME {
          p_hits.fetch_add(*ev.downcast_payload::<i32>().unwrap() as usize, Ordering::SeqCst);
        }
        Ok(())
      }
    })
    .unwrap();
  let mut s_any = root.stream_any_default().unwrap();

  root.emit_async::<FastAsyncWildEv>(Arc::new(10)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 11);
  assert_eq!(any_hits.load(Ordering::SeqCst), 10);
  assert_eq!(pat_hits.load(Ordering::SeqCst), 10);
  let streamed = s_any.next().await.unwrap();
  assert_eq!(streamed.name, FastAsyncWildEv::NAME);
  assert_eq!(streamed.downcast_payload::<i32>(), Some(&10));

  // Dispose async wildcards incrementally and verify remaining ones still receive events.
  d_any.dispose().await.unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(5)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 16);
  assert_eq!(any_hits.load(Ordering::SeqCst), 10);
  assert_eq!(pat_hits.load(Ordering::SeqCst), 15);
  assert_eq!(s_any.next().await.unwrap().downcast_payload::<i32>(), Some(&5));

  // Disposing the last async wildcards restores the exact fast path.
  d_pat.dispose().await.unwrap();
  s_any.close();
  root.emit_async::<FastAsyncWildEv>(Arc::new(7)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 23);
  assert_eq!(any_hits.load(Ordering::SeqCst), 10);
  assert_eq!(pat_hits.load(Ordering::SeqCst), 15);

  // Re-registering an async wildcard after returning to fast path works again.
  let a2 = any_hits.clone();
  let _d_any2 = root
    .on_any_async_default(move |ev| {
      let a2 = a2.clone();
      async move {
        if ev.name == FastAsyncWildEv::NAME {
          a2.fetch_add(*ev.downcast_payload::<i32>().unwrap() as usize, Ordering::SeqCst);
        }
        Ok(())
      }
    })
    .unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(3)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 26);
  assert_eq!(any_hits.load(Ordering::SeqCst), 13);
}

#[test]
fn max_listeners_guard_hook_wildcards_and_priority_preservation() {
  let root = Context::new();
  assert_eq!(root.max_listeners(), 0);

  let warnings = Arc::new(Mutex::new(Vec::<cordis_core::MaxListenersWarning>::new()));
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| {
    w.lock().unwrap().push(warn.clone());
  });
  root.set_max_listeners(2);
  assert_eq!(root.max_listeners(), 2);

  let order = Arc::new(Mutex::new(Vec::<i32>::new()));
  let mut handles = Vec::new();
  // Register 3 listeners with out-of-order priorities; 3rd exceeds max=2 and triggers warning
  // while still registering and preserving lower-number-first priority order.
  for prio in [20, -5, 0] {
    let o = Arc::clone(&order);
    handles.push(
      root
        .on::<Ping, _>(
          move |_| {
            o.lock().unwrap().push(prio);
            Ok(())
          },
          EventOptions::priority(prio),
        )
        .unwrap(),
    );
  }
  assert_eq!(root.listener_count_of::<Ping>(), 3);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(*order.lock().unwrap(), vec![-5, 0, 20]);

  {
    let ws = warnings.lock().unwrap();
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].event, Ping::NAME);
    assert_eq!(ws[0].count, 3);
    assert_eq!(ws[0].max, 2);
    assert_eq!(ws[0].fiber_name, "root");
  }

  // Disposing one listener drops count to 2; oscillating 2 <-> 3 does not spam duplicate warnings.
  handles.pop().unwrap().dispose_sync().unwrap();
  let d_extra = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(warnings.lock().unwrap().len(), 1);
  d_extra.dispose_sync().unwrap();

  // Wildcard patterns are also guarded per pattern.
  let _w1 = root.on_pattern_default("warn/*", |_| Ok(())).unwrap();
  let _w2 = root.on_pattern_default("warn/*", |_| Ok(())).unwrap();
  assert_eq!(warnings.lock().unwrap().len(), 1);
  let _w3 = root.on_pattern_default("warn/*", |_| Ok(())).unwrap();
  {
    let ws = warnings.lock().unwrap();
    assert_eq!(ws.len(), 2);
    assert_eq!(ws[1].event, "warn/*");
    assert_eq!(ws[1].count, 3);
  }

  // Panicking diagnostic hook does not break listener registration (lowering cap arms a fresh warning).
  root.set_max_listeners_hook(|_| panic!("diagnostic hook boom"));
  root.set_max_listeners(1);
  let _d_after_panic = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 3);

  // Setting max_listeners to 0 disables warnings.
  root.clear_max_listeners_hook();
  root.set_max_listeners(0);
  assert_eq!(root.max_listeners(), 0);
  let _d_unlimited = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 4);
}

#[tokio::test]
async fn stream_any_and_stream_pattern_capture_sync_and_async_once_with_backpressure() {
  use cordis_core::{EventStreamOptions, OverflowPolicy};
  use futures_util::{FutureExt, StreamExt};

  cordis_core::event_key!(UserSync => "user.created", u32);
  cordis_core::event_key!(UserMut => "user.updated", MutSyncMode, u32);
  cordis_core::event_key!(UserAsync => "user.deleted", AsyncMode, u32);
  cordis_core::event_key!(UserMutAsync => "user.archived", MutAsyncMode, u32);
  cordis_core::event_key!(UserParallel => "user.synced", AsyncMode, u32);
  cordis_core::event_key!(OtherSync => "order.created", u32);

  let root = Context::new();
  let mut any_stream = root.stream_any_default().unwrap();
  let mut pat_stream = root.stream_pattern_default("user.*").unwrap();

  root.emit::<UserSync>(&1).unwrap();
  let mut m = 2u32;
  root.emit_mut::<UserMut>(&mut m).unwrap();
  root.emit_async::<UserAsync>(Arc::new(3)).await.unwrap();
  let (ma, _) = root.emit_mut_async::<UserMutAsync>(4).await.unwrap();
  assert_eq!(ma, 4);
  root.emit_async_parallel::<UserParallel>(Arc::new(5), 2).await.unwrap();
  root.emit::<OtherSync>(&6).unwrap();

  let mut any_names = Vec::new();
  for _ in 0..6 {
    let ev = any_stream.next().await.unwrap();
    if ev.name == UserAsync::NAME {
      assert_eq!(ev.downcast_payload::<u32>(), Some(&3));
    } else if ev.name == UserParallel::NAME {
      assert_eq!(ev.downcast_payload::<u32>(), Some(&5));
    } else {
      assert_eq!(ev.downcast_payload::<()>(), Some(&()));
    }
    any_names.push(ev.name);
  }
  assert_eq!(any_names, vec!["user.created", "user.updated", "user.deleted", "user.archived", "user.synced", "order.created"]);
  assert!(any_stream.next().now_or_never().is_none());

  let mut pat_names = Vec::new();
  for _ in 0..5 {
    pat_names.push(pat_stream.next().await.unwrap().name);
  }
  assert_eq!(pat_names, vec!["user.created", "user.updated", "user.deleted", "user.archived", "user.synced"]);
  assert!(pat_stream.next().now_or_never().is_none());

  any_stream.close();
  pat_stream.close();

  // BlockAsync backpressure on emit_async + non-blocking drop tracking on sync emit.
  let mut bp_stream = root.stream_pattern("user.*", EventStreamOptions::default().with_capacity(1).with_overflow(OverflowPolicy::BlockAsync)).unwrap();
  root.emit_async::<UserAsync>(Arc::new(10)).await.unwrap();
  // Buffer is now full (capacity=1); sync emit must not block and increments dropped_count.
  root.emit::<UserSync>(&11).unwrap();
  assert_eq!(bp_stream.dropped_count(), 1);

  // emit_async must block until consumer drains the slot.
  let done = Arc::new(AtomicBool::new(false));
  let done_c = Arc::clone(&done);
  let root_c = root.clone();
  let emitter = tokio::spawn(async move {
    root_c.emit_async::<UserAsync>(Arc::new(12)).await.unwrap();
    done_c.store(true, Ordering::SeqCst);
  });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!done.load(Ordering::SeqCst));
  let first = bp_stream.next().await.unwrap();
  assert_eq!(first.downcast_payload::<u32>(), Some(&10));
  emitter.await.unwrap();
  assert!(done.load(Ordering::SeqCst));
  let second = bp_stream.next().await.unwrap();
  assert_eq!(second.downcast_payload::<u32>(), Some(&12));
  bp_stream.close();
}

#[test]
fn has_hooks_in_scope_respects_exact_wildcard_pattern_buckets() {
  let root = Context::new();
  let _catch_all = root.on_any_default(|_| Ok(())).unwrap();
  assert!(root.has_hooks_in_scope("**"));
  assert!(!root.has_hooks_in_scope("user.*"));
  assert!(root.has_hooks_in_scope("user.login"));

  let child = root.with_child_scope();
  let sibling = root.with_child_scope();
  let _pat = child.on_pattern_default("user.*", |_| Ok(())).unwrap();
  assert!(child.has_hooks_in_scope("user.*"));
  assert!(!sibling.has_hooks_in_scope("user.*"));
  assert!(!root.has_hooks_in_scope("user.*"));
}

#[tokio::test]
async fn cascade_async_traced_prescan_mismatch_and_dropped_unpolled_next() {
  use cordis_core::SkipReason;
  use std::future::ready;

  cordis_core::event_key!(CascadeMismatchEv => "cascade.mismatch.traced", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(CascadeMismatchWrong => "cascade.mismatch.traced", SyncMode, u32, ());

  let root = Context::new();
  let sibling = root.with_child_scope();
  let _valid_before = root.on_cascade_async::<CascadeMismatchEv, _>(|_p, next| next(), EventOptions::priority(1).with_label("valid-before")).unwrap();
  let _out_of_scope = sibling.on_cascade_async::<CascadeMismatchEv, _>(|_p, next| next(), EventOptions::priority(2).with_label("out-of-scope")).unwrap();
  let _wrong_kind = root.on::<CascadeMismatchWrong, _>(|_| Ok(()), EventOptions::priority(3).with_label("wrong-kind")).unwrap();
  let _valid_after = root.on_cascade_async::<CascadeMismatchEv, _>(|_p, next| next(), EventOptions::priority(4).with_label("valid-after")).unwrap();

  let session = root.trace_events();
  let err = root.cascade_async::<CascadeMismatchEv, _>(Arc::new(7), || Box::pin(ready(Ok(99)))).await.unwrap_err();
  assert!(err.to_string().contains("incompatible"));
  let trace = session.finish();
  assert_eq!(trace.dispatches.len(), 1);
  let d = &trace.dispatches[0];
  assert_eq!(d.called.len(), 1);
  assert_eq!(d.called[0].label.as_deref(), Some("wrong-kind"));
  assert!(d.called[0].error.is_some());
  let skipped: Vec<(&str, SkipReason)> = d.skipped.iter().map(|s| (s.label.as_deref().unwrap_or(""), s.reason)).collect();
  assert_eq!(skipped, vec![("valid-before", SkipReason::PriorError), ("out-of-scope", SkipReason::OutOfScope), ("valid-after", SkipReason::PriorError)]);

  // Dropped unpolled next() future must attribute stopped_by to outer listener and skip downstream with PropagationStopped.
  cordis_core::event_key!(CascadeDropNextEv => "cascade.drop.next", AsyncCascadeMode, u32, u32);
  let inner_hits = Arc::new(AtomicUsize::new(0));
  let inner_hits_c = Arc::clone(&inner_hits);
  let _outer = root
    .on_cascade_async::<CascadeDropNextEv, _>(
      |_p, next| {
        Box::pin(async move {
          let _unpolled = next();
          drop(_unpolled);
          Ok(42)
        })
      },
      EventOptions::priority(1).with_label("outer"),
    )
    .unwrap();
  let _downstream = root
    .on_cascade_async::<CascadeDropNextEv, _>(
      move |_p, next| {
        inner_hits_c.fetch_add(1, Ordering::SeqCst);
        next()
      },
      EventOptions::priority(2).with_label("downstream"),
    )
    .unwrap();

  let session2 = root.trace_events();
  let out = root.cascade_async::<CascadeDropNextEv, _>(Arc::new(1), || Box::pin(ready(Ok(0)))).await.unwrap();
  assert_eq!(out, 42);
  assert_eq!(inner_hits.load(Ordering::SeqCst), 0);
  let trace2 = session2.finish();
  assert_eq!(trace2.dispatches.len(), 1);
  let d2 = &trace2.dispatches[0];
  assert_eq!(d2.called.len(), 1);
  assert_eq!(d2.called[0].label.as_deref(), Some("outer"));
  assert!(d2.called[0].stopped_propagation);
  assert_eq!(d2.stopped_by, Some(d2.called[0].id));
  assert_eq!(d2.skipped.len(), 1);
  assert_eq!(d2.skipped[0].label.as_deref(), Some("downstream"));
  assert_eq!(d2.skipped[0].reason, SkipReason::PropagationStopped);
}

#[tokio::test]
async fn emit_async_parallel_with_and_traced_parity() {
  use cordis_core::SkipReason;
  use std::future::ready;

  cordis_core::event_key!(ParParityEv => "par.parity.ev", AsyncMode, u32);
  let root = Context::new();
  let sibling = root.with_child_scope();

  // Lazy closure skipped when no listeners exist.
  let built = Arc::new(AtomicUsize::new(0));
  let b = Arc::clone(&built);
  root
    .emit_async_parallel_with::<ParParityEv>(
      move || {
        b.fetch_add(1, Ordering::SeqCst);
        1
      },
      4,
    )
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);

  let seen = Arc::new(AtomicUsize::new(0));
  let s = Arc::clone(&seen);
  let _ok_l = root
    .on_async::<ParParityEv, _, _>(
      move |p| {
        s.fetch_add(*p as usize, Ordering::SeqCst);
        ready(Ok(()))
      },
      EventOptions::default().with_label("ok-listener"),
    )
    .unwrap();
  let _err_l = root.on_async::<ParParityEv, _, _>(|_p| ready(Err(CoreError::custom("par boom"))), EventOptions::default().with_label("err-listener")).unwrap();
  let _oos_l = sibling.on_async::<ParParityEv, _, _>(|_p| ready(Ok(())), EventOptions::default().with_label("oos-listener")).unwrap();

  let b2 = Arc::clone(&built);
  let res = root
    .emit_async_parallel_with::<ParParityEv>(
      move || {
        b2.fetch_add(1, Ordering::SeqCst);
        7
      },
      2,
    )
    .await;
  assert!(res.is_err());
  assert_eq!(built.load(Ordering::SeqCst), 1);
  assert_eq!(seen.load(Ordering::SeqCst), 7);

  let session = root.trace_events();
  let report = root.emit_async_parallel_traced::<ParParityEv>(Arc::new(5), 2).await;
  assert_eq!(report.event, ParParityEv::NAME);
  assert_eq!(report.called.len(), 2);
  assert!(report.has_errors());
  assert_eq!(report.skipped.len(), 1);
  assert_eq!(report.skipped[0].label.as_deref(), Some("oos-listener"));
  assert_eq!(report.skipped[0].reason, SkipReason::OutOfScope);

  let trace = session.finish();
  assert_eq!(trace.dispatches.len(), 1);
  assert_eq!(trace.dispatches[0].called.len(), 2);
  assert_eq!(trace.dispatches[0].skipped.len(), 1);
}

#[test]
fn max_listeners_warns_once_per_crossing_and_resets_when_below_limit() {
  cordis_core::event_key!(FloodEv => "flood.ev", u32);
  let root = Context::new();
  let warnings = Arc::new(Mutex::new(Vec::<cordis_core::MaxListenersWarning>::new()));
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));
  root.set_max_listeners(3);

  let mut handles: Vec<Disposable> = (0..55).map(|_| root.on_default::<FloodEv, _>(|_| Ok(())).unwrap()).collect();
  assert_eq!(warnings.lock().unwrap().len(), 1);
  assert_eq!(warnings.lock().unwrap()[0].count, 4);

  // Threshold churn oscillating between max (3) and max+1 (4+) does not spam duplicate warnings.
  for h in handles.drain(3..) {
    h.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<FloodEv>(), 3);
  for _ in 0..10 {
    handles.push(root.on_default::<FloodEv, _>(|_| Ok(())).unwrap());
  }
  assert_eq!(warnings.lock().unwrap().len(), 1);

  // Draining the bucket completely to 0 resets warning state so a fresh breach warns once.
  for h in handles.drain(..) {
    h.dispose_sync().unwrap();
  }
  assert_eq!(root.listener_count_of::<FloodEv>(), 0);
  for _ in 0..4 {
    handles.push(root.on_default::<FloodEv, _>(|_| Ok(())).unwrap());
  }
  assert_eq!(warnings.lock().unwrap().len(), 2);
  assert_eq!(warnings.lock().unwrap()[1].count, 4);
}

#[tokio::test]
async fn smallbuf_overflow_multi_pattern_priority_and_ring_queue_waker_replacement() {
  use cordis_core::{EventStreamOptions, OverflowPolicy};
  use futures_util::{Stream, StreamExt};
  use std::pin::Pin;

  cordis_core::event_key!(DeepEv => "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17.s18.s19.s20.s21.s22.s23.s24.s25.s26.s27.s28.s29.s30.s31.s32.s33.s34.s35", u32);
  let root = Context::new();
  // > 16 segments pattern exercises SmallBuf<u32, 16> overflow in SegmentTrie::remove,
  // and 36-segment event name exercises SmallBuf<&str, 32> overflow in SegmentTrie::visit.
  let long_pat = "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.**.s35";
  let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let mut disps = Vec::new();
  for (pat, prio, tag) in [(long_pat, 10, "long"), ("**", -5, "catchall"), ("s0.**", 0, "prefix-a"), ("s0.s1.**", 0, "prefix-b")] {
    let o = Arc::clone(&order);
    disps.push(
      root
        .on_pattern(
          pat,
          move |_| {
            o.lock().unwrap().push(tag);
            Ok(())
          },
          EventOptions::priority(prio),
        )
        .unwrap(),
    );
  }
  root.emit::<DeepEv>(&1).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["catchall", "prefix-a", "prefix-b", "long"]);

  for d in disps {
    d.dispose_sync().unwrap();
  }
  order.lock().unwrap().clear();
  root.emit::<DeepEv>(&2).unwrap();
  assert!(order.lock().unwrap().is_empty());

  // RingQueue waker replacement: poll pending with waker A, then re-poll with waker B (will_wake == false),
  // push item, verify waker B is woken and item is yielded.
  cordis_core::event_key!(RingWakeEv => "ring.wake.ev", u32);
  let mut stream = root.stream::<RingWakeEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropOldest)).unwrap();

  struct CountingWake(AtomicUsize);
  impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let w1_cnt = Arc::new(CountingWake(AtomicUsize::new(0)));
  let w2_cnt = Arc::new(CountingWake(AtomicUsize::new(0)));
  let w1 = std::task::Waker::from(Arc::clone(&w1_cnt));
  let w2 = std::task::Waker::from(Arc::clone(&w2_cnt));
  let mut cx1 = std::task::Context::from_waker(&w1);
  let mut cx2 = std::task::Context::from_waker(&w2);

  assert!(Pin::new(&mut stream).poll_next(&mut cx1).is_pending());
  // Re-poll with same waker (will_wake == true) and then with different waker (will_wake == false).
  assert!(Pin::new(&mut stream).poll_next(&mut cx1).is_pending());
  assert!(Pin::new(&mut stream).poll_next(&mut cx2).is_pending());

  root.emit::<RingWakeEv>(&77).unwrap();
  assert_eq!(w1_cnt.0.load(Ordering::SeqCst), 0);
  assert_eq!(w2_cnt.0.load(Ordering::SeqCst), 1);
  assert_eq!(stream.next().await, Some(77));
}

#[test]
fn single_scoped_listener_isolated_across_sibling_scopes_cold_and_tls_warm() {
  cordis_core::event_key!(ScopedSyncEv => "scoped.iso.sync", u32);
  cordis_core::event_key!(ScopedMutSyncEv => "scoped.iso.mut", MutSyncMode, Vec<u32>);

  let root = Context::new();
  let sibling_scope = root.with_child_scope();
  let other_scope = root.with_child_scope();

  let sync_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sync_hits);
  let _d_sync = sibling_scope
    .on_default::<ScopedSyncEv, _>(move |_| {
      sh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let mut_hits = Arc::new(AtomicUsize::new(0));
  let mh = Arc::clone(&mut_hits);
  let _d_mut = sibling_scope
    .on_mut_default::<ScopedMutSyncEv, _>(move |v, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      v.push(1);
      Ok(())
    })
    .unwrap();

  // 1. Cold emit on other_scope must NOT deliver to sibling_scope's single listener.
  other_scope.emit::<ScopedSyncEv>(&1).unwrap();
  assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
  let mut payload = Vec::new();
  other_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  assert_eq!(mut_hits.load(Ordering::SeqCst), 0);
  assert!(payload.is_empty());

  // 2. Warm up TLS cache (exceed EVENT_TLS_PROMOTE_HITS) and re-verify isolation on both scopes.
  for i in 0..16_u32 {
    other_scope.emit::<ScopedSyncEv>(&i).unwrap();
    other_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 0);
  assert!(payload.is_empty());

  for i in 0..16_u32 {
    sibling_scope.emit::<ScopedSyncEv>(&i).unwrap();
    sibling_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 16);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 16);
  assert_eq!(payload.len(), 16);

  // Re-check other_scope after sibling_scope warmed up the same TLS slot.
  for i in 0..8_u32 {
    other_scope.emit::<ScopedSyncEv>(&i).unwrap();
    other_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 16);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 16);
  assert_eq!(payload.len(), 16);

  // 3. With an unrelated wildcard active (WILD_ACTIVE_BIT set -> emit_sync_slow wildcard TLS path),
  //    warm up TLS cache and verify sibling_scope's single listener still never receives other_scope emits.
  let _d_wild = root.on_pattern_default("unrelated.ns.*", |_| Ok(())).unwrap();
  for i in 0..16_u32 {
    other_scope.emit::<ScopedSyncEv>(&i).unwrap();
    other_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 16);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 16);
  assert_eq!(payload.len(), 16);

  for i in 0..8_u32 {
    sibling_scope.emit::<ScopedSyncEv>(&i).unwrap();
    sibling_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 24);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 24);
  assert_eq!(payload.len(), 24);

  for i in 0..8_u32 {
    other_scope.emit::<ScopedSyncEv>(&i).unwrap();
    other_scope.emit_mut::<ScopedMutSyncEv>(&mut payload).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 24);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 24);
  assert_eq!(payload.len(), 24);
}

#[test]
fn emit_sync_slow_respects_scoped_single_listener_with_and_without_wildcards() {
  cordis_core::event_key!(ScopedSyncEv => "scoped.sync.slow.ev", u32);
  let root = Context::new();
  let sibling_a = root.with_child_scope();
  let sibling_a_child = sibling_a.with_child_scope();
  let sibling_b = root.with_child_scope();

  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let _sub = sibling_a
    .on_default::<ScopedSyncEv, _>(move |v| {
      h.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // Exercise emit_sync_slow (no wildcards active) across repeated emits past TLS promotion threshold.
  for _ in 0..8 {
    sibling_b.emit::<ScopedSyncEv>(&10).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 0, "sibling_b emit must not reach sibling_a listener");

  sibling_a.emit::<ScopedSyncEv>(&3).unwrap();
  sibling_a_child.emit::<ScopedSyncEv>(&4).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 7, "sibling_a and its child must reach sibling_a listener");

  // Register an unrelated wildcard so WILD_ACTIVE_BIT is set and ScopedSyncEv promotes
  // EventTlsEntry::Exact(snap) into the wildcard-active TLS cache path in emit_sync_slow.
  let _wild = root.on_pattern("unrelated.*", |_| Ok(()), EventOptions::default()).unwrap();

  for _ in 0..8 {
    sibling_b.emit::<ScopedSyncEv>(&100).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 7, "sibling_b emit must not reach sibling_a listener when unrelated wildcard is active");

  sibling_a.emit::<ScopedSyncEv>(&5).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 12);
}

#[test]
fn p0_scoped_sync_and_mut_isolation_across_repeated_emits_and_wildcards() {
  cordis_core::event_key!(P0Sync => "p0.iso.sync", u32);
  cordis_core::event_key!(P0Mut => "p0.iso.mut", MutSyncMode, Vec<u32>);

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();
  let sync_hits = Arc::new(AtomicUsize::new(0));
  let mut_hits = Arc::new(AtomicUsize::new(0));
  let wild_hits = Arc::new(AtomicUsize::new(0));

  let sh = Arc::clone(&sync_hits);
  let _d1 = child_a
    .on_default::<P0Sync, _>(move |_| {
      sh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let mh = Arc::clone(&mut_hits);
  let _d2 = child_a
    .on_mut_default::<P0Mut, _>(move |p, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      p.push(1);
      Ok(())
    })
    .unwrap();

  let mut buf = Vec::new();
  // 1st, 2nd, ..., 20th emits on root and sibling must never hit child_a's listeners.
  for i in 0..20_u32 {
    root.emit::<P0Sync>(&i).unwrap();
    child_b.emit::<P0Sync>(&i).unwrap();
    root.emit_mut::<P0Mut>(&mut buf).unwrap();
    child_b.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 0);
  assert!(buf.is_empty());

  // Emits on child_a itself succeed across repeated calls, and root/sibling still never hit afterward.
  for i in 0..10_u32 {
    child_a.emit::<P0Sync>(&i).unwrap();
    child_a.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 10);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 10);

  for i in 0..10_u32 {
    root.emit::<P0Sync>(&i).unwrap();
    child_b.emit::<P0Sync>(&i).unwrap();
    root.emit_mut::<P0Mut>(&mut buf).unwrap();
    child_b.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 10);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 10);

  // Scoped matching wildcard on child_a also stays isolated from root and child_b across repeated emits.
  let wh = Arc::clone(&wild_hits);
  let _dw = child_a
    .on_pattern_default("p0.iso.*", move |_| {
      wh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  for i in 0..15_u32 {
    root.emit::<P0Sync>(&i).unwrap();
    child_b.emit::<P0Sync>(&i).unwrap();
    root.emit_mut::<P0Mut>(&mut buf).unwrap();
    child_b.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 10);
  assert_eq!(mut_hits.load(Ordering::SeqCst), 10);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 0);

  child_a.emit::<P0Sync>(&1).unwrap();
  assert_eq!(sync_hits.load(Ordering::SeqCst), 11);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn p1_temp_context_clone_drop_does_not_thrash_tls_and_cross_thread_disposal_releases_closure() {
  cordis_core::event_key!(P1EvA => "p1.tls.ev_a", u32);
  cordis_core::event_key!(P1EvB => "p1.tls.ev_b", u32);

  // (a) Dropping temporary Context clones does not clear hot TLS or break delivery;
  //     disposing listener on thread A after thread B emitted releases the closure cleanly.
  let root = Context::new();
  let token = Arc::new(42_u64);
  let weak_token = Arc::downgrade(&token);
  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let sub = root
    .on_default::<P1EvA, _>(move |_| {
      let _keep = &token;
      h.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _sub_b = root.on_default::<P1EvB, _>(|_| Ok(())).unwrap();

  // Drop many temporary clones between emits.
  for _ in 0..16 {
    let tmp = root.clone();
    tmp.emit::<P1EvA>(&1).unwrap();
    drop(tmp);
  }
  assert_eq!(hits.load(Ordering::SeqCst), 16);

  // Worker thread B warms up TLS for P1EvA, then waits for thread A to dispose `sub`, then emits P1EvA again.
  let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();
  let (tx_go, rx_go) = std::sync::mpsc::channel::<()>();
  let worker_ctx = root.clone();
  let worker = std::thread::spawn(move || {
    for _ in 0..8 {
      worker_ctx.emit::<P1EvA>(&1).unwrap();
    }
    tx_ready.send(()).unwrap();
    rx_go.recv().unwrap();
    // Emit on P1EvA (now empty) — must evict stale TLS slot on this worker thread.
    worker_ctx.emit::<P1EvA>(&1).unwrap();
  });

  rx_ready.recv().unwrap();
  sub.dispose_sync().unwrap();
  tx_go.send(()).unwrap();
  worker.join().unwrap();

  assert_eq!(weak_token.strong_count(), 0, "disposed listener closure must not be retained by worker TLS");

  // (b) Dead bus eviction: thread B warms TLS on bus1, bus1 is dropped on thread A,
  //     thread B emits on bus2 -> bus1's dead TLS slot is evicted and closure is released.
  let bus1 = Context::new();
  let dead_tok = Arc::new(99_u64);
  let weak_dead = Arc::downgrade(&dead_tok);
  let d_dead = bus1
    .on_default::<P1EvA, _>(move |_| {
      let _keep = &dead_tok;
      Ok(())
    })
    .unwrap();
  drop(d_dead);

  let (tx_r2, rx_r2) = std::sync::mpsc::channel::<()>();
  let (tx_g2, rx_g2) = std::sync::mpsc::channel::<()>();
  let bus1_worker = bus1.clone();
  let bus2 = Context::new();
  let _d_b2 = bus2.on_default::<P1EvB, _>(|_| Ok(())).unwrap();
  let bus2_worker = bus2.clone();
  let worker2 = std::thread::spawn(move || {
    for _ in 0..8 {
      bus1_worker.emit::<P1EvA>(&1).unwrap();
    }
    drop(bus1_worker);
    tx_r2.send(()).unwrap();
    rx_g2.recv().unwrap();
    for _ in 0..8 {
      bus2_worker.emit::<P1EvB>(&1).unwrap();
    }
  });

  rx_r2.recv().unwrap();
  drop(bus1);
  tx_g2.send(()).unwrap();
  worker2.join().unwrap();

  assert_eq!(weak_dead.strong_count(), 0, "dead bus TLS slot must be evicted when worker emits on another bus");
}

#[test]
fn p1_reentrant_disposal_preserves_cross_bus_tls_purge_mask() {
  cordis_core::event_key!(ReEvA => "p1.reentrant.a", u32);
  cordis_core::event_key!(ReEvB => "p1.reentrant.b", u32);

  let bus_a = Context::new();
  let bus_b = Context::new();

  let tok_b = Arc::new(77_u64);
  let weak_b = Arc::downgrade(&tok_b);
  let disp_b = bus_b
    .on_default::<ReEvB, _>(move |_| {
      let _keep = &tok_b;
      Ok(())
    })
    .unwrap();

  // Warm up Bus B's TLS slot on this thread.
  for _ in 0..8 {
    bus_b.emit::<ReEvB>(&1).unwrap();
  }

  // Register a Bus A listener that disposes Bus B's listener while Bus A's emit holds EVENT_TLS_CACHE borrowed.
  let disp_slot = Arc::new(Mutex::new(Some(disp_b)));
  let ds = Arc::clone(&disp_slot);
  let _disp_a = bus_a
    .on_default::<ReEvA, _>(move |_| {
      if let Some(d) = ds.lock().unwrap().take() {
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();

  // Warm up Bus A's TLS slot so Bus A hits the TLS-borrowed fast path, then emit (triggering re-entrant Bus B disposal).
  for _ in 0..8 {
    bus_a.emit::<ReEvA>(&1).unwrap();
  }

  // Bus A's emit must have flushed Bus B's bit from purge_mask on exit, releasing Bus B's cached snapshot & closure.
  assert_eq!(weak_b.strong_count(), 0, "re-entrant disposal of Bus B during Bus A emit must flush Bus B from TLS");
}

#[test]
fn p2_scoped_trace_session_isolation_and_truncation_reporting() {
  cordis_core::event_key!(TrEvA => "p2.trace.a", u32);
  cordis_core::event_key!(TrEvB => "p2.trace.b", u32);

  let root = Context::new();
  let child_a = root.with_child_scope();
  let child_b = root.with_child_scope();

  let _da = child_a.on_default::<TrEvA, _>(|_| Ok(())).unwrap();
  let _db = child_b.on_default::<TrEvB, _>(|_| Ok(())).unwrap();

  let sess_a = child_a.trace_events();
  let sess_root = root.trace_events();

  child_a.emit::<TrEvA>(&1).unwrap();
  child_b.emit::<TrEvB>(&2).unwrap();

  let rep_a = sess_a.finish();
  assert_eq!(rep_a.dispatches.len(), 1);
  assert_eq!(rep_a.dispatches[0].event, TrEvA::NAME);
  assert!(rep_a.not_called.is_empty(), "sibling child_b listener must not leak into child_a not_called");
  assert_eq!(rep_a.dropped_dispatches, 0);
  assert!(!rep_a.is_truncated());

  let rep_root = sess_root.finish();
  assert_eq!(rep_root.dispatches.len(), 2);

  // Truncation reporting when ring buffer overflows.
  root.set_event_trace_limit(2);
  let sess_trunc = root.trace_events();
  for i in 0..5_u32 {
    child_a.emit::<TrEvA>(&i).unwrap();
  }
  let rep_trunc = sess_trunc.finish();
  assert_eq!(rep_trunc.dispatches.len(), 2);
  assert_eq!(rep_trunc.dropped_dispatches, 3);
  assert!(rep_trunc.is_truncated());

  // Limit == 0 still accurately tracks dropped dispatches.
  root.set_event_trace_limit(0);
  let sess_zero = root.trace_events();
  child_a.emit::<TrEvA>(&1).unwrap();
  child_a.emit::<TrEvA>(&2).unwrap();
  let rep_zero = sess_zero.finish();
  assert!(rep_zero.dispatches.is_empty());
  assert_eq!(rep_zero.dropped_dispatches, 2);
  assert!(rep_zero.is_truncated());
}

#[test]
fn p2_max_listeners_lowering_cap_warns_and_threshold_churn_no_spam() {
  cordis_core::event_key!(CapEv => "p2.cap.ev", u32);
  let root = Context::new();
  let warnings = Arc::new(Mutex::new(Vec::<cordis_core::MaxListenersWarning>::new()));
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));

  root.set_max_listeners(5);
  let mut handles: Vec<Disposable> = (0..5).map(|_| root.on_default::<CapEv, _>(|_| Ok(())).unwrap()).collect();
  assert!(warnings.lock().unwrap().is_empty());

  // Lower cap from 5 -> 2 while 5 listeners are already registered; next registration warns once.
  root.set_max_listeners(2);
  handles.push(root.on_default::<CapEv, _>(|_| Ok(())).unwrap());
  {
    let ws = warnings.lock().unwrap();
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].max, 2);
    assert_eq!(ws[0].count, 6);
  }

  // Oscillating around threshold (2 <-> 3) must not spam duplicate warnings.
  for h in handles.drain(2..) {
    h.dispose_sync().unwrap();
  }
  for _ in 0..5 {
    let extra = root.on_default::<CapEv, _>(|_| Ok(())).unwrap();
    extra.dispose_sync().unwrap();
  }
  assert_eq!(warnings.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn p2_bail_and_cascade_traced_apis_and_ambient_tracing() {
  cordis_core::event_key!(BailSyncEv => "p2.bail.sync", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(BailAsyncEv => "p2.bail.async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(CascEv => "p2.cascade.traced", AsyncCascadeMode, u32, u32);

  let root = Context::new();
  let _b1 = root.on::<BailSyncEv, _>(|_| Ok(None), EventOptions::priority(1).with_label("s1")).unwrap();
  let _b2 = root.on::<BailSyncEv, _>(|v| Ok(Some(*v * 2)), EventOptions::priority(2).with_label("s2")).unwrap();
  let _b3 = root.on::<BailSyncEv, _>(|_| Ok(Some(999)), EventOptions::priority(3).with_label("s3")).unwrap();

  let _ba1 = root.on_async::<BailAsyncEv, _, _>(|v| async move { Ok(Some(*v + 1)) }, EventOptions::priority(1).with_label("a1")).unwrap();
  let _ba2 = root.on_async::<BailAsyncEv, _, _>(|_| async { Ok(Some(0)) }, EventOptions::priority(2).with_label("a2")).unwrap();

  let _c1 = root.on_cascade_async::<CascEv, _>(|p, next| Box::pin(async move { Ok(*p + next().await?) }), EventOptions::priority(1).with_label("c1")).unwrap();
  let _c2 = root.on_cascade_async::<CascEv, _>(|p, _next| Box::pin(async move { Ok(*p * 10) }), EventOptions::priority(2).with_label("c2")).unwrap();
  let _c3 = root.on_cascade_async::<CascEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::priority(3).with_label("c3")).unwrap();

  let session = root.trace_events();

  let (sync_res, sync_rep) = root.bail_traced::<BailSyncEv, _>(&21);
  assert_eq!(sync_res.unwrap(), Some(42));
  assert_eq!(sync_rep.called.len(), 2);
  assert_eq!(sync_rep.skipped.len(), 1);
  assert!(sync_rep.is_propagation_stopped());

  let (async_res, async_rep) = root.bail_async_traced::<BailAsyncEv, _>(Arc::new(41)).await;
  assert_eq!(async_res.unwrap(), Some(42));
  assert_eq!(async_rep.called.len(), 1);
  assert_eq!(async_rep.skipped.len(), 1);
  assert!(async_rep.is_propagation_stopped());

  let (casc_res, casc_rep) = root.cascade_async_traced::<CascEv, _>(Arc::new(5), || Box::pin(async { Ok(999) })).await;
  assert_eq!(casc_res.unwrap(), 55);
  assert_eq!(casc_rep.called.len(), 2);
  assert_eq!(casc_rep.skipped.len(), 1);
  assert!(casc_rep.is_propagation_stopped());

  let report = session.finish();
  assert_eq!(report.dispatches.len(), 3);
}

#[tokio::test]
async fn p2_execution_ordered_all_listeners_o1_priority_and_readonly_emitter() {
  cordis_core::event_key!(OrdA => "ord.a", u32);
  cordis_core::event_key!(OrdB => "ord.b", u32);
  cordis_core::event_key!(OrdAsync => "ord.async", AsyncMode, u32);

  let root = Context::new();
  let other_bus = Context::new();
  let child = root.with_child_scope();

  let d_b10 = root.on::<OrdB, _>(|_| Ok(()), EventOptions::priority(10).with_label("b10")).unwrap();
  let _d_b_neg = root.on::<OrdB, _>(|_| Ok(()), EventOptions::priority(-5).with_label("b-5")).unwrap();
  let _d_a2 = root.on::<OrdA, _>(|_| Ok(()), EventOptions::priority(0).with_label("a-append")).unwrap();
  let _d_a1 = root.on::<OrdA, _>(|_| Ok(()), EventOptions::priority(0).with_prepend(true).with_label("a-prepend")).unwrap();
  let d_wild = root.on_pattern("ord.*", |_| Ok(()), EventOptions::priority(7).with_label("wild")).unwrap();
  let _d_child = child.on::<OrdA, _>(|_| Ok(()), EventOptions::priority(5).with_label("child-only")).unwrap();
  let d_other = other_bus.on::<OrdB, _>(|_| Ok(()), EventOptions::priority(3)).unwrap();

  // Execution-ordered all_listeners(): grouped alphabetically by bucket name, priority + prepend within each bucket.
  let all = root.all_listeners();
  let labels: Vec<&str> = all.iter().filter_map(|l| l.label.as_deref()).collect();
  assert_eq!(labels, vec!["wild", "a-prepend", "a-append", "child-only", "b-5", "b10"]);

  let in_scope = root.all_listeners_in_scope();
  let scope_labels: Vec<&str> = in_scope.iter().filter_map(|l| l.label.as_deref()).collect();
  assert_eq!(scope_labels, vec!["wild", "a-prepend", "a-append", "b-5", "b10"]);

  // O(1) listener_priority() across exact, wildcard pattern, wildcard-matching event, disposed, and cross-bus.
  assert_eq!(root.listener_priority_of::<OrdB>(&d_b10), Some(10));
  assert_eq!(root.listener_priority_of::<OrdA>(&d_b10), None);
  assert_eq!(root.listener_priority("ord.*", &d_wild), Some(7));
  assert_eq!(root.listener_priority("ord.a", &d_wild), Some(7));
  assert_eq!(root.listener_priority("other.a", &d_wild), None);
  assert_eq!(root.listener_priority_of::<OrdB>(&d_other), None);
  d_b10.dispose_sync().unwrap();
  assert_eq!(root.listener_priority_of::<OrdB>(&d_b10), None);

  // Read-only EventEmitter handle via ctx.emitter().
  let emitter = root.emitter();
  assert!(emitter.has_any_hooks());
  assert!(emitter.has_hooks_of::<OrdA>());
  assert_eq!(emitter.listener_count("ord.*"), 1);
  assert_eq!(emitter.all_listeners_in_scope().len(), 4);

  let async_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&async_hits);
  let _da = root
    .on_async_default::<OrdAsync, _, _>(move |_| {
      let ah = Arc::clone(&ah);
      async move {
        ah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  emitter.emit::<OrdA>(&1).unwrap();
  emitter.emit_async::<OrdAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(async_hits.load(Ordering::SeqCst), 1);

  let child_emitter = emitter.with_child_scope();
  assert!(child_emitter.has_hooks_in_scope_of::<OrdA>());
}
