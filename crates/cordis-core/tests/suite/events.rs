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

  // Wait deterministically for the bounded batch of 2 listeners to enter.
  assert!(entered_rx.recv().await.is_some());
  assert!(entered_rx.recv().await.is_some());
  tokio::task::yield_now().await;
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
