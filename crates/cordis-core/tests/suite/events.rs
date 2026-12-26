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

fn log_new<T>() -> Arc<Mutex<Vec<T>>> {
  Arc::new(Mutex::new(Vec::new()))
}
fn log_take<T>(l: &Arc<Mutex<Vec<T>>>) -> Vec<T> {
  std::mem::take(&mut *l.lock().unwrap())
}
fn cnt_new() -> Arc<AtomicUsize> {
  Arc::new(AtomicUsize::new(0))
}
fn opt_p(p: i32) -> EventOptions {
  EventOptions::priority(p)
}
fn opt_l(lbl: &str) -> EventOptions {
  EventOptions::default().with_label(lbl)
}
fn opt_pl(p: i32, lbl: &str) -> EventOptions {
  EventOptions::priority(p).with_label(lbl)
}
fn called_labels(r: &DispatchReport) -> Vec<Option<&str>> {
  r.called.iter().map(|c| c.label.as_deref()).collect()
}
fn skipped_pairs(r: &DispatchReport) -> Vec<(Option<&str>, SkipReason)> {
  r.skipped.iter().map(|s| (s.label.as_deref(), s.reason)).collect()
}
fn dispose_all(ds: impl IntoIterator<Item = Disposable>) {
  for d in ds {
    d.dispose_sync().unwrap();
  }
}
fn postcard_roundtrip<T: serde::Serialize + for<'de> serde::Deserialize<'de> + PartialEq + std::fmt::Debug>(value: &T) -> T {
  let bytes = postcard::to_allocvec(value).expect("postcard serialize");
  let decoded: T = postcard::from_bytes(&bytes).expect("postcard deserialize");
  assert_eq!(&decoded, value);
  decoded
}

macro_rules! on_push {
  ($ctx:expr, $E:ty, $log:expr, |$v:ident| $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .on::<$E, _>(
        move |$v| {
          l.lock().unwrap().push($val);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
  ($ctx:expr, $E:ty, $log:expr, $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .on::<$E, _>(
        move |_| {
          l.lock().unwrap().push($val);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
}
macro_rules! once_push {
  ($ctx:expr, $E:ty, $log:expr, |$v:ident| $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .once::<$E, _>(
        move |$v| {
          l.lock().unwrap().push($val);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
  ($ctx:expr, $E:ty, $log:expr, $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .once::<$E, _>(
        move |_| {
          l.lock().unwrap().push($val);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
}
macro_rules! on_cnt {
  ($ctx:expr, $E:ty, $cnt:expr, $opt:expr) => {{
    let c = Arc::clone(&$cnt);
    $ctx
      .on::<$E, _>(
        move |_| {
          c.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
}
macro_rules! on_async_push {
  ($ctx:expr, $E:ty, $log:expr, |$v:ident| $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .on_async::<$E, _, _>(
        move |$v| {
          let l = Arc::clone(&l);
          async move {
            l.lock().unwrap().push($val);
            Ok(())
          }
        },
        $opt,
      )
      .unwrap()
  }};
  ($ctx:expr, $E:ty, $log:expr, $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .on_async::<$E, _, _>(
        move |_| {
          let l = Arc::clone(&l);
          async move {
            l.lock().unwrap().push($val);
            Ok(())
          }
        },
        $opt,
      )
      .unwrap()
  }};
}
macro_rules! once_async_push {
  ($ctx:expr, $E:ty, $log:expr, |$v:ident| $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .once_async::<$E, _, _>(
        move |$v| {
          let l = Arc::clone(&l);
          async move {
            l.lock().unwrap().push($val);
            Ok(())
          }
        },
        $opt,
      )
      .unwrap()
  }};
}
macro_rules! on_mut_push {
  ($ctx:expr, $E:ty, $val:expr, $opt:expr) => {
    $ctx
      .on_mut::<$E, _>(
        |p, _| {
          p.push($val.into());
          Ok(())
        },
        $opt,
      )
      .unwrap()
  };
  ($ctx:expr, $E:ty, $val:expr, stop, $opt:expr) => {
    $ctx
      .on_mut::<$E, _>(
        |p, c| {
          p.push($val.into());
          c.stop_propagation();
          Ok(())
        },
        $opt,
      )
      .unwrap()
  };
}
macro_rules! on_mut_async_push {
  ($ctx:expr, $E:ty, $val:expr, $opt:expr) => {
    $ctx
      .on_mut_async::<$E, _, _>(
        |mut p, c| async move {
          p.push($val.into());
          Ok((p, c))
        },
        $opt,
      )
      .unwrap()
  };
  ($ctx:expr, $E:ty, $val:expr, stop, $opt:expr) => {
    $ctx
      .on_mut_async::<$E, _, _>(
        |mut p, mut c| async move {
          p.push($val.into());
          c.stop_propagation();
          Ok((p, c))
        },
        $opt,
      )
      .unwrap()
  };
}
macro_rules! on_pat_push {
  ($ctx:expr, $pat:expr, $log:expr, $val:expr, $opt:expr) => {{
    let l = Arc::clone(&$log);
    $ctx
      .on_pattern(
        $pat,
        move |_| {
          l.lock().unwrap().push($val);
          Ok(())
        },
        $opt,
      )
      .unwrap()
  }};
}

cordis_core::event_key!(Ping => "test/ping", i32);
cordis_core::event_key!(BailEv => "test/bail", SyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncEv => "test/async", AsyncMode, i32);
cordis_core::event_key!(AsyncBailEv => "test/async-bail", AsyncMode, i32, Option<i32>);
cordis_core::event_key!(CascadeEv => "test/cascade", AsyncCascadeMode, String, String);
cordis_core::event_key!(PingMismatch => "test/ping", String);
cordis_core::event_key!(MacroSync => "test/macro-sync", i32);
cordis_core::event_key!(MacroSyncBail => "test/macro-sync-bail", SyncMode, i32, Option<String>);
cordis_core::event_key!(MacroAsync => "test/macro-async", AsyncMode, i32);
cordis_core::event_key!(MacroCascade => "test/macro-cascade", AsyncCascadeMode, String, String);
cordis_core::event_key!(MutSyncEv => "test/mut-sync", cordis_core::MutSyncMode, Vec<String>);
cordis_core::event_key!(MutSyncMismatch => "test/mut-sync", cordis_core::MutSyncMode, i32);
cordis_core::event_key!(MutSyncWrongMode => "test/mut-sync", SyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncEv => "test/mut-async", cordis_core::MutAsyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncMismatch => "test/mut-async", cordis_core::MutAsyncMode, i32);
cordis_core::event_key!(MutAsyncWrongMode => "test/mut-async", AsyncMode, Vec<String>);
cordis_core::event_key!(UserCreated => "user.created", i32);
cordis_core::event_key!(UserProfileUpdated => "user.profile.updated", i32);
cordis_core::event_key!(UserExtra => "user_extra.created", i32);
cordis_core::event_key!(HttpReq => "http/v1/request", i32);
cordis_core::event_key!(AuthLogin => "auth:session:login", i32);
cordis_core::event_key!(PingWrongMode => "test/ping", AsyncMode, i32);
cordis_core::event_key!(AsyncMismatch => "test/async", AsyncMode, String);
cordis_core::event_key!(AsyncWrongMode => "test/async", SyncMode, i32);
cordis_core::event_key!(BailWrongOutput => "test/bail", SyncMode, i32, Option<i32>);
cordis_core::event_key!(BailWrongPayload => "test/bail", SyncMode, String, Option<String>);
cordis_core::event_key!(BailWrongMode => "test/bail", AsyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncBailWrongOutput => "test/async-bail", AsyncMode, i32, Option<String>);
cordis_core::event_key!(AsyncBailWrongPayload => "test/async-bail", AsyncMode, String, Option<i32>);
cordis_core::event_key!(AsyncBailWrongMode => "test/async-bail", SyncMode, i32, Option<i32>);

struct LatchedGate {
  released: AtomicBool,
  notify: tokio::sync::Notify,
}
impl LatchedGate {
  fn new() -> Self {
    Self { released: AtomicBool::new(false), notify: tokio::sync::Notify::new() }
  }
  async fn wait(&self) {
    let n = self.notify.notified();
    tokio::pin!(n);
    n.as_mut().enable();
    if !self.released.load(Ordering::Acquire) {
      n.await;
    }
  }
  fn open(&self) {
    self.released.store(true, Ordering::Release);
    self.notify.notify_waiters();
  }
}

#[test]
fn sync_events_ordering_once_scopes_disposal_and_error_isolation() {
  let (root, log) = (Context::new(), log_new::<String>());
  let child = root.with_child_scope();
  let d_child = on_push!(child, Ping, log, |v| format!("child:{v}"), EventOptions::default());
  let _d_global = on_push!(child, Ping, log, |v| format!("global:{v}"), EventOptions::global());
  let _d_pre = on_push!(root, Ping, log, |v| format!("pre:{v}"), EventOptions::prepend());
  let _d_once = once_push!(root, Ping, log, |v| format!("once:{v}"), EventOptions::default());

  assert!(root.has_hooks(Ping::NAME) && root.has_hooks_of::<Ping>() && root.listener_count_of::<Ping>() == 4);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(log_take(&log), vec!["pre:1", "global:1", "once:1"]);
  child.emit::<Ping>(&2).unwrap();
  assert_eq!(log_take(&log), vec!["pre:2", "child:2", "global:2"]);

  d_child.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 2);

  let mismatch = root.emit::<PingMismatch>(&"bad".to_owned()).unwrap_err();
  assert_eq!(mismatch.event, PingMismatch::NAME);
  assert!(mismatch.errors.iter().any(|e| e.contains("payload type mismatch")), "unexpected mismatch errors: {:?}", mismatch.errors);

  let ran_after = cnt_new();
  let _e1 = root.on::<Ping, _>(|_| Err(CoreError::custom("err1")), EventOptions::default()).unwrap();
  let _e2 = root.on::<Ping, _>(|_| panic!("boom-listener"), EventOptions::default()).unwrap();
  let _e3 = on_cnt!(root, Ping, ran_after, EventOptions::default());
  let agg = root.emit::<Ping>(&9).unwrap_err();
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("err1") && agg.errors[1].contains("boom-listener"));
  assert_eq!(ran_after.load(Ordering::SeqCst), 1);
}

#[test]
fn sync_bail_short_circuits_on_first_some() {
  let (ctx, calls) = (Context::new(), cnt_new());
  let (c1, c2, c3) = (Arc::clone(&calls), Arc::clone(&calls), Arc::clone(&calls));
  let _d1 = ctx
    .on_default::<BailEv, _>(move |_| {
      c1.fetch_add(1, Ordering::SeqCst);
      Ok(None)
    })
    .unwrap();
  let _d2 = ctx
    .on_default::<BailEv, _>(move |v| {
      c2.fetch_add(1, Ordering::SeqCst);
      Ok(Some(format!("hit:{v}")))
    })
    .unwrap();
  let _d3 = ctx
    .on_default::<BailEv, _>(move |_| {
      c3.fetch_add(1, Ordering::SeqCst);
      Ok(Some("unreachable".into()))
    })
    .unwrap();
  assert_eq!(ctx.bail::<BailEv, _>(&7).unwrap(), Some("hit:7".into()));
  assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn async_emit_parallel_bail_cascade_and_wait_for() {
  let (ctx, seen) = (Context::new(), log_new::<i32>());
  let _d1 = on_async_push!(ctx, AsyncEv, seen, |p| *p, EventOptions::default());
  let _d2 = once_async_push!(ctx, AsyncEv, seen, |p| *p * 10, EventOptions::default());

  ctx.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(log_take(&seen), vec![2, 20]);
  ctx.emit_async_parallel::<AsyncEv>(Arc::new(3), 4).await.unwrap();
  assert_eq!(log_take(&seen), vec![3]);

  let _b1 = ctx.on_async_default::<AsyncBailEv, _, _>(|_| async { Ok(None) }).unwrap();
  let _b2 = ctx.on_async_default::<AsyncBailEv, _, _>(|p| async move { Ok(Some(*p + 1)) }).unwrap();
  assert_eq!(ctx.bail_async::<AsyncBailEv, _>(Arc::new(41)).await.unwrap(), Some(42));

  let _c1 = ctx.on_cascade_async_default::<CascadeEv, _>(|p, next| Box::pin(async move { Ok(format!("outer({p}:{})", next().await?)) })).unwrap();
  let _c2 = ctx.on_cascade_async_default::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("inner({})", next().await?)) })).unwrap();
  assert_eq!(ctx.cascade_async::<CascadeEv, _>(Arc::new("req".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "outer(req:inner(core))");

  let waiter = ctx.wait_for::<Ping>(EventOptions::default(), None);
  ctx.emit::<Ping>(&99).unwrap();
  assert_eq!(waiter.await.unwrap(), 99);

  let ac = AbortController::new();
  let aborted = ctx.wait_for_async::<AsyncEv>(EventOptions::default(), Some(ac.signal()));
  ac.abort();
  assert_eq!(aborted.await, Err(CoreError::Aborted));

  let clean = Context::new();
  let d = clean.on_default::<Ping, _>(|_| Ok(())).unwrap();
  assert_eq!(clean.listener_count_of::<Ping>(), 1);
  d.dispose_sync().unwrap();
  assert_eq!(clean.listener_count_of::<Ping>(), 0);
}

#[tokio::test]
async fn event_key_macro_and_default_listener_options_ergonomics() {
  let (ctx, sync_hits, async_hits) = (Context::new(), log_new::<i32>(), log_new::<i32>());
  let (sh1, sh2) = (Arc::clone(&sync_hits), Arc::clone(&sync_hits));
  let _d1 = ctx
    .on_default::<MacroSync, _>(move |v| {
      sh1.lock().unwrap().push(*v);
      Ok(())
    })
    .unwrap();
  let _d2 = ctx
    .once_default::<MacroSync, _>(move |v| {
      sh2.lock().unwrap().push(*v * 10);
      Ok(())
    })
    .unwrap();
  ctx.emit::<MacroSync>(&2).unwrap();
  ctx.emit::<MacroSync>(&3).unwrap();
  assert_eq!(log_take(&sync_hits), vec![2, 20, 3]);

  let _db = ctx.on_default::<MacroSyncBail, _>(|v| Ok(Some(format!("ok:{v}")))).unwrap();
  assert_eq!(ctx.bail::<MacroSyncBail, _>(&5).unwrap(), Some("ok:5".into()));

  let (ah1, ah2) = (Arc::clone(&async_hits), Arc::clone(&async_hits));
  let _da1 = ctx
    .on_async_default::<MacroAsync, _, _>(move |v| {
      let a = Arc::clone(&ah1);
      async move {
        a.lock().unwrap().push(*v);
        Ok(())
      }
    })
    .unwrap();
  let _da2 = ctx
    .once_async_default::<MacroAsync, _, _>(move |v| {
      let a = Arc::clone(&ah2);
      async move {
        a.lock().unwrap().push(*v * 10);
        Ok(())
      }
    })
    .unwrap();
  ctx.emit_async::<MacroAsync>(Arc::new(4)).await.unwrap();
  ctx.emit_async::<MacroAsync>(Arc::new(5)).await.unwrap();
  assert_eq!(log_take(&async_hits), vec![4, 40, 5]);

  let _dc = ctx.on_cascade_async_default::<MacroCascade, _>(|p, next| Box::pin(async move { Ok(format!("[{p}:{}]", next().await?)) })).unwrap();
  assert_eq!(ctx.cascade_async::<MacroCascade, _>(Arc::new("req".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap(), "[req:ok]");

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
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let (gate, in_flight, max_in_flight, completed, sibling_hits) = (Arc::new(LatchedGate::new()), cnt_new(), cnt_new(), cnt_new(), cnt_new());
  let (entered_tx, mut entered_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

  let sh = Arc::clone(&sibling_hits);
  let _d_sib = sibling
    .on_async_default::<MacroAsync, _, _>(move |_| {
      let sh = Arc::clone(&sh);
      async move {
        sh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();

  let _disposables: Vec<_> = (0..4_usize)
    .map(|idx| {
      let (g, inf, maxf, comp, tx) = (Arc::clone(&gate), Arc::clone(&in_flight), Arc::clone(&max_in_flight), Arc::clone(&completed), entered_tx.clone());
      child
        .on_async_default::<MacroAsync, _, _>(move |v| {
          let (g, inf, maxf, comp, tx) = (Arc::clone(&g), Arc::clone(&inf), Arc::clone(&maxf), Arc::clone(&comp), tx.clone());
          async move {
            let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
            maxf.fetch_max(cur, Ordering::SeqCst);
            let _ = tx.send(());
            g.wait().await;
            inf.fetch_sub(1, Ordering::SeqCst);
            comp.fetch_add(1, Ordering::SeqCst);
            if idx == 1 || idx == 3 { Err(CoreError::custom(format!("fail-{idx}:{}", *v))) } else { Ok(()) }
          }
        })
        .unwrap()
    })
    .collect();
  drop(entered_tx);

  let emit_task = tokio::spawn({
    let c = child.clone();
    async move { c.emit_async_parallel::<MacroAsync>(Arc::new(7), 2).await }
  });
  let safety = std::time::Duration::from_secs(5);
  assert!(tokio::time::timeout(safety, entered_rx.recv()).await.expect("first listener timed out").is_some());
  assert!(tokio::time::timeout(safety, entered_rx.recv()).await.expect("second listener timed out").is_some());
  let (ptx, prx) = tokio::sync::oneshot::channel();
  tokio::spawn(async move {
    let _ = ptx.send(());
  });
  tokio::time::timeout(safety, prx).await.expect("scheduler probe timed out").unwrap();
  assert_eq!(in_flight.load(Ordering::SeqCst), 2);
  assert_eq!(entered_rx.try_recv(), Err(tokio::sync::mpsc::error::TryRecvError::Empty), "concurrency bound of 2 exceeded");

  gate.open();
  let agg = emit_task.await.unwrap().unwrap_err();
  assert_eq!((agg.event.as_str(), agg.errors.len()), (MacroAsync::NAME, 2));
  assert!(agg.errors.iter().any(|e| e.contains("fail-1:7")) && agg.errors.iter().any(|e| e.contains("fail-3:7")));
  assert_eq!((max_in_flight.load(Ordering::SeqCst), completed.load(Ordering::SeqCst), sibling_hits.load(Ordering::SeqCst)), (2, 4, 0));
}

#[tokio::test]
async fn priority_ordering_lower_number_first_across_all_modes_and_cleanup() {
  assert_eq!((EventOptions::default().priority, opt_p(-10).priority), (0, -10));
  let chained = opt_p(100).with_prepend(true).with_global(true).with_label("audit");
  assert_eq!((chained.priority, chained.prepend, chained.global, chained.label.as_deref()), (100, true, true, Some("audit")));

  let (root, order) = (Context::new(), log_new::<&'static str>());
  let d_max = on_push!(root, Ping, order, "max", opt_p(i32::MAX));
  let d_100 = on_push!(root, Ping, order, "100", opt_p(100));
  let d_0a = on_push!(root, Ping, order, "0-a", EventOptions::default());
  let d_0b = on_push!(root, Ping, order, "0-b", opt_p(0));
  let d_0pre = on_push!(root, Ping, order, "0-pre", opt_p(0).with_prepend(true));
  let d_neg = on_push!(root, Ping, order, "-10", opt_p(-10));
  let d_min = once_push!(root, Ping, order, "min-once", opt_p(i32::MIN));

  root.emit::<Ping>(&1).unwrap();
  assert_eq!(log_take(&order), vec!["min-once", "-10", "0-pre", "0-a", "0-b", "100", "max"]);

  dispose_all([d_0a, d_neg]);
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(log_take(&order), vec!["0-pre", "0-b", "100", "max"]);
  assert_eq!(root.listener_count_of::<Ping>(), 4);

  dispose_all([d_max, d_100, d_0b, d_0pre, d_min]);
  assert!(root.listener_count_of::<Ping>() == 0 && !root.has_hooks_of::<Ping>() && root.event_names().is_empty());

  let fib = root
    .use_component(cordis_core::Component::new(|ctx| {
      let _ = (ctx.on::<Ping, _>(|_| Ok(()), opt_p(-5))?, ctx.on::<Ping, _>(|_| Ok(()), opt_p(5))?);
      Ok(cordis_core::EffectOutput::None)
    }))
    .unwrap();
  fib.await_active().await.unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 2);
  fib.dispose().await.unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 0);

  let _b = [
    root.on::<BailEv, _>(|_| Ok(Some("late".into())), opt_p(10)).unwrap(),
    root.on::<BailEv, _>(|_| Ok(Some("mid".into())), opt_p(0)).unwrap(),
    root.on::<BailEv, _>(|_| Ok(None), opt_p(-10)).unwrap(),
  ];
  assert_eq!(root.bail::<BailEv, _>(&1).unwrap(), Some("mid".into()));

  let a_order = log_new::<&'static str>();
  let _a: Vec<_> = [("10", opt_p(10)), ("-10", opt_p(-10)), ("0", EventOptions::default())].into_iter().map(|(t, o)| on_async_push!(root, AsyncEv, a_order, t, o)).collect();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&a_order), vec!["-10", "0", "10"]);
  root.emit_async_parallel::<AsyncEv>(Arc::new(1), 1).await.unwrap();
  assert_eq!(log_take(&a_order), vec!["-10", "0", "10"]);

  let _ab = [root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(10)) }, opt_p(10)).unwrap(), root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(-10)) }, opt_p(-10)).unwrap()];
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(0)).await.unwrap(), Some(-10));

  let _c: Vec<_> = [("p10", opt_p(10)), ("p-10", opt_p(-10)), ("p0", EventOptions::default())]
    .into_iter()
    .map(|(tag, opt)| root.on_cascade_async::<CascadeEv, _>(move |_, next| Box::pin(async move { Ok(format!("{tag}({})", next().await?)) }), opt).unwrap())
    .collect();
  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "p-10(p0(p10(core)))");
}

#[tokio::test]
async fn mutable_sync_and_async_payloads_stop_propagation_isolation_and_mismatches() {
  let root = Context::new();
  let child = root.with_child_scope();
  let should_stop = Arc::new(AtomicBool::new(true));
  let s1 = Arc::clone(&should_stop);
  let _m1 = root
    .on_mut::<MutSyncEv, _>(
      move |p, c| {
        p.push("first".into());
        if s1.load(Ordering::Acquire) {
          c.stop_propagation();
        }
        Ok(())
      },
      opt_p(-10),
    )
    .unwrap();
  let _m_child = on_mut_push!(child, MutSyncEv, "child", EventOptions::default());
  let _m_once = root
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("once-late".into());
        Ok(())
      },
      opt_p(10),
    )
    .unwrap();

  let mut payload = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload).unwrap());
  assert_eq!((payload, root.listener_count_of::<MutSyncEv>()), (vec!["first".to_string()], 3));

  should_stop.store(false, Ordering::Release);
  let mut payload2 = Vec::new();
  assert!(!child.emit_mut::<MutSyncEv>(&mut payload2).unwrap());
  assert_eq!((payload2, root.listener_count_of::<MutSyncEv>()), (vec!["first".to_string(), "child".to_string(), "once-late".to_string()], 2));

  assert!(root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));
  assert!(root.emit::<MutSyncWrongMode>(&Vec::new()).unwrap_err().errors.iter().any(|e| e.contains("incompatible mut-sync listener")));

  let err_root = Context::new();
  let _e1 = err_root.on_mut::<MutSyncEv, _>(|_, _| Err(CoreError::custom("mut-err")), opt_p(-10)).unwrap();
  let _e2 = err_root.on_mut::<MutSyncEv, _>(|_, _| panic!("mut-panic"), opt_p(0)).unwrap();
  let _e3 = on_mut_push!(err_root, MutSyncEv, "survived", opt_p(10));
  let mut p_err = Vec::new();
  let agg = err_root.emit_mut::<MutSyncEv>(&mut p_err).unwrap_err();
  assert_eq!(agg.errors.len(), 2);
  assert!(agg.errors[0].contains("mut-err") && agg.errors[1].contains("mut-panic") && p_err == vec!["survived"]);

  let a_stop = Arc::new(AtomicBool::new(true));
  let as1 = Arc::clone(&a_stop);
  let _ma1 = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, mut c| {
        let stop = as1.load(Ordering::Acquire);
        async move {
          p.push("async-first".into());
          if stop {
            c.stop_propagation();
          }
          Ok((p, c))
        }
      },
      opt_p(-5),
    )
    .unwrap();
  let _ma_child = on_mut_async_push!(child, MutAsyncEv, "async-child", EventOptions::default());
  let _ma_once = root
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("async-once".into());
        Ok((p, c))
      },
      opt_p(5),
    )
    .unwrap();

  let (out1, stopped1) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(stopped1 && out1 == vec!["async-first"] && root.listener_count_of::<MutAsyncEv>() == 3);
  a_stop.store(false, Ordering::Release);
  let (out2, stopped2) = child.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped2 && out2 == vec!["async-first", "async-child", "async-once"] && root.listener_count_of::<MutAsyncEv>() == 2);

  assert!(matches!(root.emit_mut_async::<MutAsyncMismatch>(0).await, Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  assert!(root.emit_async::<MutAsyncWrongMode>(Arc::new(Vec::new())).await.unwrap_err().errors.iter().any(|e| e.contains("incompatible mut-async listener")));

  let panic_root = Context::new();
  let _po = panic_root.once_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_p(-1)).unwrap();
  let _pp = panic_root.on_mut_async_default::<MutAsyncEv, _, _>(|_, _| async move { panic!("async-mut-boom") }).unwrap();
  assert!(panic_root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap_err().to_string().contains("async-mut-boom"));
  assert_eq!(panic_root.listener_count_of::<MutAsyncEv>(), 1);
}

#[tokio::test]
async fn listener_introspection_metadata_scopes_cleanup_and_serde_roundtrip() {
  let _ = (std::any::type_name::<MutSyncMode>(), std::any::type_name::<MutAsyncMode>(), EventControl::default());
  fn _assert_prelude_exports<S: EventSubscriber>(_: &EventSubscriptions<'_>, _: S) {}

  let root = Context::new();
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  assert!(root.event_names().is_empty() && root.listeners_of::<Ping>().is_empty());

  let d_sync_late = root.on::<Ping, _>(|_| Ok(()), opt_pl(20, "late")).unwrap();
  let _d_sync_child = child.on::<Ping, _>(|_| Ok(()), opt_pl(0, "child-only")).unwrap();
  let _d_sync_global = sibling.once::<Ping, _>(|_| Ok(()), opt_pl(-10, "global-once").with_global(true)).unwrap();
  let _d_async = root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap();
  let _d_cascade = root.on_cascade_async_default::<CascadeEv, _>(|_, next| next()).unwrap();
  let _d_mut = root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  let _d_mut_async = root.on_mut_async_default::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }).unwrap();

  assert_eq!(root.event_names(), vec![AsyncEv::NAME, CascadeEv::NAME, MutAsyncEv::NAME, MutSyncEv::NAME, Ping::NAME]);
  let all_ping = root.listeners_of::<Ping>();
  assert_eq!(all_ping.len(), 3);
  assert_eq!(
    (all_ping[0].priority, all_ping[0].label.as_deref(), all_ping[0].kind, all_ping[0].global, all_ping[0].once, all_ping[0].matches_scope),
    (-10, Some("global-once"), EventListenerKind::Sync, true, true, true)
  );
  assert_eq!(
    (all_ping[0].fiber_id, all_ping[0].fiber_name.as_str(), all_ping[0].payload_type.as_str(), all_ping[0].output_type.as_str()),
    (root.fiber().id(), root.fiber().name().as_str(), std::any::type_name::<i32>(), std::any::type_name::<()>())
  );
  assert_eq!((all_ping[1].priority, all_ping[1].label.as_deref(), all_ping[1].matches_scope), (0, Some("child-only"), false));
  assert_eq!((all_ping[2].priority, all_ping[2].label.as_deref(), all_ping[2].matches_scope), (20, Some("late"), true));

  let root_in_scope = root.listeners_in_scope_of::<Ping>();
  assert_eq!(root_in_scope.iter().map(|l| l.priority).collect::<Vec<_>>(), vec![-10, 20]);
  assert_eq!(child.listeners_in_scope(Ping::NAME).len(), 3);

  assert_eq!(
    (root.listeners_of::<AsyncEv>()[0].kind, root.listeners_of::<CascadeEv>()[0].kind, root.listeners_of::<MutSyncEv>()[0].kind, root.listeners_of::<MutAsyncEv>()[0].kind),
    (EventListenerKind::Async, EventListenerKind::Cascade, EventListenerKind::MutSync, EventListenerKind::MutAsync)
  );

  root.emit::<Ping>(&1).unwrap();
  d_sync_late.dispose_sync().unwrap();
  let remaining = root.listeners_of::<Ping>();
  assert_eq!((remaining.len(), remaining[0].label.as_deref()), (1, Some("child-only")));

  for kind in [EventListenerKind::Sync, EventListenerKind::Async, EventListenerKind::Cascade, EventListenerKind::MutSync, EventListenerKind::MutAsync, EventListenerKind::Wildcard] {
    assert_eq!(postcard_roundtrip(&kind), kind);
  }
  for info in all_ping.iter().chain(&root.listeners_of::<AsyncEv>()).chain(&root.listeners_of::<CascadeEv>()).chain(&root.listeners_of::<MutSyncEv>()).chain(&root.listeners_of::<MutAsyncEv>()) {
    let decoded: ListenerInfo = postcard_roundtrip(info);
    assert_eq!(decoded, *info);
  }
}

#[tokio::test]
async fn event_subscriber_grouping_rollback_and_fiber_disposal() {
  struct MultiSub {
    log: Arc<Mutex<Vec<&'static str>>>,
    extra: Option<Disposable>,
  }
  impl EventSubscriber for MultiSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      let (l1, l2, l3, l4) = (Arc::clone(&self.log), Arc::clone(&self.log), Arc::clone(&self.log), Arc::clone(&self.log));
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
        .on_cascade_async_default::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("sub({})", next().await?)) }))?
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

  let (root, log) = (Context::new(), log_new());
  let extra = root.on_default::<BailEv, _>(|_| Ok(Some("extra".into()))).unwrap();
  let handle = root.subscribe(MultiSub { log: Arc::clone(&log), extra: Some(extra) }).unwrap();

  root.emit::<Ping>(&1).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  let mut mv = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut mv).unwrap();
  let (mav, _) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  let cas = root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("in".into()) })).await.unwrap();
  assert_eq!(
    (log_take(&log), mv, mav, cas.as_str(), root.bail::<BailEv, _>(&1).unwrap()),
    (vec!["sync", "once", "async", "mut"], vec!["m".into()], vec!["ma".into()], "sub(in)", Some("extra".into()))
  );

  handle.dispose_sync().unwrap();
  assert!(root.event_names().is_empty());

  struct FailingSub;
  impl EventSubscriber for FailingSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      reg.on_default::<Ping, _>(|_| Ok(()))?.on_default::<Ping, _>(|_| Ok(()))?;
      Err(CoreError::custom("sub-failed"))
    }
  }
  assert!(matches!(root.subscribe(FailingSub), Err(CoreError::Custom(m)) if m.contains("sub-failed")));
  assert!(root.event_names().is_empty());

  struct PanickingSub;
  impl EventSubscriber for PanickingSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      reg.on_default::<Ping, _>(|_| Ok(()))?;
      panic!("sub-panic");
    }
  }
  assert!(root.subscribe(PanickingSub).unwrap_err().to_string().contains("sub-panic") && root.event_names().is_empty());

  struct EmptySub;
  impl EventSubscriber for EmptySub {
    fn subscribe(self, _: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      Ok(())
    }
  }
  root.subscribe(EmptySub).unwrap().dispose_sync().unwrap();

  let fib = root
    .use_component(cordis_core::Component::new(|ctx| {
      ctx.subscribe(MultiSub { log: log_new(), extra: None })?;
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
  let (root, hits, barrier) = (Context::new(), cnt_new(), Arc::new(Barrier::new(6)));
  let d_ping = on_cnt!(root, Ping, hits, EventOptions::default());

  std::thread::scope(|s| {
    for _ in 0..4 {
      let (ctx, b) = (root.clone(), Arc::clone(&barrier));
      s.spawn(move || {
        b.wait();
        for i in 0..2_500_i32 {
          ctx.emit::<Ping>(&i).unwrap();
        }
      });
    }
    let (ctx_a, b_a) = (root.clone(), Arc::clone(&barrier));
    s.spawn(move || {
      b_a.wait();
      for i in 0..400_i32 {
        let d = ctx_a.on_default::<ChurnA, _>(|_| Ok(())).unwrap();
        let _once = ctx_a.once_default::<ChurnA, _>(|_| Ok(())).unwrap();
        ctx_a.emit::<ChurnA>(&i).unwrap();
        d.dispose_sync().unwrap();
      }
    });
    let (ctx_b, b_b) = (root.clone(), Arc::clone(&barrier));
    s.spawn(move || {
      b_b.wait();
      for i in 0..400_i32 {
        let d = ctx_b.on_default::<ChurnB, _>(|_| Ok(())).unwrap();
        ctx_b.emit::<ChurnB>(&i).unwrap();
        d.dispose_sync().unwrap();
      }
    });
  });

  assert_eq!((hits.load(Ordering::Relaxed), root.listener_count_of::<Ping>(), root.listener_count_of::<ChurnA>(), root.listener_count_of::<ChurnB>()), (10_000, 1, 0, 0));
  assert_eq!(root.event_names(), vec![Ping::NAME]);
  d_ping.dispose_sync().unwrap();
  assert!(root.listener_count_of::<Ping>() == 0 && root.event_names().is_empty());
}

#[test]
fn multithreaded_event_bus_subscribe_unsubscribe_and_emit_races() {
  let (root, hits, barrier) = (Context::new(), cnt_new(), Arc::new(Barrier::new(4)));
  let threads: Vec<_> = (0..4usize)
    .map(|tid| {
      let (ctx, hits, b) = (root.clone(), Arc::clone(&hits), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for iter in 0..128usize {
          if tid % 2 == 0 {
            let h = Arc::clone(&hits);
            let disp = ctx
              .on::<Ping, _>(
                move |n| {
                  h.fetch_add(*n as usize, Ordering::Relaxed);
                  Ok(())
                },
                opt_p((iter % 5) as i32 - 2),
              )
              .unwrap();
            ctx.emit::<Ping>(&1).unwrap();
            disp.dispose_sync().unwrap();
          } else {
            ctx.emit::<Ping>(&1).unwrap();
            let _ = ctx.listener_count_of::<Ping>();
          }
        }
      })
    })
    .collect();
  for t in threads {
    t.join().expect("worker thread panicked during EventBus concurrency test");
  }
  assert!(hits.load(Ordering::Relaxed) >= 256 && root.listener_count_of::<Ping>() == 0 && root.event_names().is_empty());
}

#[tokio::test]
async fn introspection_ids_priority_has_any_hooks_once_count_and_emit_async_with() {
  let root = Context::new();
  assert!(!root.has_any_hooks());
  let d1 = root.on::<Ping, _>(|_| Ok(()), opt_pl(10, "p10")).unwrap();
  let d2 = root.on::<Ping, _>(|_| Ok(()), opt_pl(-5, "p-5")).unwrap();
  assert!(root.has_any_hooks() && root.listener_priority_of::<Ping>(&d1) == Some(10) && root.listener_priority(Ping::NAME, &d2) == Some(-5));

  let infos = root.listeners_of::<Ping>();
  assert_eq!((infos.len(), infos[0].priority, infos[1].priority), (2, -5, 10));
  assert!(infos[0].id > infos[1].id, "d2 registered after d1 must have strictly larger monotonic id");

  let mid_emit_count = Arc::new(AtomicUsize::new(usize::MAX));
  let (mc, r_mid) = (Arc::clone(&mid_emit_count), root.clone());
  let d_once = root
    .once::<Ping, _>(
      move |_| {
        mc.store(r_mid.listener_count_of::<Ping>(), Ordering::SeqCst);
        Ok(())
      },
      opt_p(-20),
    )
    .unwrap();
  assert_eq!((root.listener_count_of::<Ping>(), root.listener_priority_of::<Ping>(&d_once)), (3, Some(-20)));
  root.emit::<Ping>(&1).unwrap();
  assert_eq!((mid_emit_count.load(Ordering::SeqCst), root.listener_count_of::<Ping>(), root.listener_priority_of::<Ping>(&d_once)), (2, 2, None));

  d1.dispose_sync().unwrap();
  assert_eq!(root.listener_priority_of::<Ping>(&d1), None);
  d2.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());

  let (built, seen, wild_seen) = (cnt_new(), cnt_new(), cnt_new());
  let b1 = Arc::clone(&built);
  root
    .emit_async_with::<AsyncEv>(move || {
      b1.fetch_add(1, Ordering::SeqCst);
      42
    })
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);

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
  assert_eq!((built.load(Ordering::SeqCst), seen.load(Ordering::SeqCst)), (1, 42));
  d_async.dispose_sync().unwrap();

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
  assert_eq!((built.load(Ordering::SeqCst), wild_seen.load(Ordering::SeqCst)), (2, 7));
  d_wild.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());
}

#[tokio::test]
async fn traced_dispatch_sync_mut_async_mut_async_reports_and_serde() {
  let root = Context::new();
  let child = root.with_child_scope();
  let _s1 = root.on::<Ping, _>(|_| Ok(()), opt_pl(-10, "first")).unwrap();
  let _s_child = child.on::<Ping, _>(|_| Ok(()), opt_pl(0, "child")).unwrap();
  let _s_err = root.on::<Ping, _>(|_| Err(CoreError::custom("trace-err")), opt_pl(10, "err")).unwrap();
  let _s_wild = root.on_pattern("test/*", |_| Ok(()), opt_pl(-5, "wild")).unwrap();

  let rep = root.emit_traced::<Ping>(&1);
  assert_eq!((rep.event.as_str(), called_labels(&rep)), (Ping::NAME, vec![Some("first"), Some("wild"), Some("err")]));
  assert!(!rep.called[0].wildcard && rep.called[1].wildcard && rep.called[1].kind == EventListenerKind::Wildcard);
  assert!(rep.called[2].error.as_deref().is_some_and(|e| e.contains("trace-err")) && rep.has_errors() && !rep.is_propagation_stopped());
  assert_eq!(skipped_pairs(&rep), vec![(Some("child"), SkipReason::OutOfScope)]);
  assert_eq!(postcard_roundtrip(&rep), rep);
  assert_eq!(rep.into_result().unwrap_err().errors.len(), 1);

  let _m1 = on_mut_push!(root, MutSyncEv, "m1", stop, opt_pl(-10, "stopper"));
  let _m2 = on_mut_push!(root, MutSyncEv, "m2", opt_pl(10, "after-stop"));
  let mut mv = Vec::new();
  let mrep = root.emit_mut_traced::<MutSyncEv>(&mut mv);
  assert_eq!(mv, vec!["m1"]);
  assert!(mrep.is_propagation_stopped() && mrep.called.len() == 1 && mrep.called[0].stopped_propagation && mrep.stopped_by == Some(mrep.called[0].id));
  assert!(mrep.skipped.len() == 2 && mrep.skipped.iter().all(|s| s.reason == SkipReason::PropagationStopped));

  let _a1 = root.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, opt_pl(-10, "a1")).unwrap();
  let _a2 = root.on_async::<AsyncEv, _, _>(|_| async { Err(CoreError::custom("a-err")) }, opt_pl(5, "a2")).unwrap();
  let arep = root.emit_async_traced::<AsyncEv>(Arc::new(5)).await;
  assert_eq!(called_labels(&arep), vec![Some("a1"), Some("wild"), Some("a2")]);
  assert!(arep.has_errors());

  let _ma1 = on_mut_async_push!(root, MutAsyncEv, "ma1", stop, opt_pl(-10, "ma-stop"));
  let _ma2 = on_mut_async_push!(root, MutAsyncEv, "ma2", opt_pl(10, "ma-after"));
  let (out, marep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out, Some(vec!["ma1".to_string()]));
  assert!(marep.is_propagation_stopped() && marep.stopped_by == Some(marep.called[0].id));
  assert!(marep.skipped.iter().any(|s| s.label.as_deref() == Some("ma-after") && s.reason == SkipReason::PropagationStopped));

  for reason in [SkipReason::OutOfScope, SkipReason::PropagationStopped, SkipReason::AlreadyFiredOrDisposed] {
    assert_eq!(postcard_roundtrip(&reason), reason);
  }
  assert_eq!((postcard_roundtrip(&mrep), postcard_roundtrip(&arep), postcard_roundtrip(&marep)), (mrep.clone(), arep, marep));
  let (trace, skipped): (&ListenerTrace, &SkippedListener) = (&mrep.called[0], &mrep.skipped[0]);
  assert_eq!((postcard_roundtrip(trace), postcard_roundtrip(skipped)), (trace.clone(), skipped.clone()));
}

#[tokio::test]
async fn traced_mut_async_errors_and_post_stop_skip_attribution() {
  let (root, later_once_ran) = (Context::new(), cnt_new());
  let _ma_ok = on_mut_async_push!(root, MutAsyncEv, "ok", opt_pl(-10, "ma-ok"));
  let d_wild_err = root.on_pattern("test/*", |_| Err(CoreError::custom("wild-boom")), opt_pl(-5, "wild-err")).unwrap();
  let _ma_fail_once = root.once_mut_async::<MutAsyncEv, _, _>(|_, _| async move { Err(CoreError::custom("ma-fail")) }, opt_pl(0, "ma-fail-once")).unwrap();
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
      opt_pl(10, "ma-later-once"),
    )
    .unwrap();

  let (out, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out.is_none() && rep.has_errors() && called_labels(&rep) == vec![Some("ma-ok"), Some("wild-err")]);
  assert!(rep.called[0].error.is_none() && rep.called[1].error.as_deref().is_some_and(|e| e.contains("wild-boom")));
  assert_eq!(skipped_pairs(&rep), vec![(Some("ma-fail-once"), SkipReason::PriorError), (Some("ma-later-once"), SkipReason::PriorError)]);
  assert_eq!(later_once_ran.load(Ordering::SeqCst), 0);

  d_wild_err.dispose_sync().unwrap();
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out2.is_none() && rep2.has_errors() && called_labels(&rep2) == vec![Some("ma-ok"), Some("ma-fail-once")]);
  assert!(rep2.called[1].error.as_deref().is_some_and(|e| e.contains("ma-fail")));
  assert_eq!((skipped_pairs(&rep2), later_once_ran.load(Ordering::SeqCst)), (vec![(Some("ma-later-once"), SkipReason::PriorError)], 0));

  let (out3, rep3) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(
    (out3, rep3.has_errors(), called_labels(&rep3), later_once_ran.load(Ordering::SeqCst)),
    (Some(vec!["ok".into(), "later-once".into()]), false, vec![Some("ma-ok"), Some("ma-later-once")], 1)
  );

  // Post-stop skip attribution in emit_mut_traced & emit_mut_async_traced.
  let root2 = Context::new();
  let child2 = root2.with_child_scope();
  let (disp_target, stop_flag) = (Arc::new(Mutex::new(None::<Disposable>)), Arc::new(AtomicBool::new(true)));
  let (dt, sf) = (Arc::clone(&disp_target), Arc::clone(&stop_flag));
  let _s_stop = root2
    .on_mut::<MutSyncEv, _>(
      move |p, c| {
        p.push("stopper".into());
        if let Some(d) = dt.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        if sf.load(Ordering::SeqCst) {
          c.stop_propagation();
        }
        Ok(())
      },
      opt_pl(-10, "stopper"),
    )
    .unwrap();
  let _s_oos = child2.on_mut::<MutSyncEv, _>(|_, _| Ok(()), opt_pl(0, "oos")).unwrap();
  *disp_target.lock().unwrap() = Some(root2.on_mut::<MutSyncEv, _>(|_, _| Ok(()), opt_pl(5, "dead")).unwrap());
  let _s_once = root2
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("once-ran".into());
        Ok(())
      },
      opt_pl(10, "unconsumed-once"),
    )
    .unwrap();

  let mut v = Vec::new();
  let mrep = root2.emit_mut_traced::<MutSyncEv>(&mut v);
  assert!(v == vec!["stopper"] && mrep.is_propagation_stopped());
  assert_eq!(skipped_pairs(&mrep), vec![(Some("oos"), SkipReason::OutOfScope), (Some("dead"), SkipReason::AlreadyFiredOrDisposed), (Some("unconsumed-once"), SkipReason::PropagationStopped)]);
  stop_flag.store(false, Ordering::SeqCst);
  let mut v2 = Vec::new();
  let mrep2 = root2.emit_mut_traced::<MutSyncEv>(&mut v2);
  assert!(v2 == vec!["stopper", "once-ran"] && !mrep2.is_propagation_stopped());

  let root3 = Context::new();
  let child3 = root3.with_child_scope();
  let (disp_target3, stop_flag3) = (Arc::new(Mutex::new(None::<Disposable>)), Arc::new(AtomicBool::new(true)));
  let (dt3, sf3) = (Arc::clone(&disp_target3), Arc::clone(&stop_flag3));
  let _a_stop = root3
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, mut c| {
        let (dt3, sf3) = (Arc::clone(&dt3), Arc::clone(&sf3));
        async move {
          p.push("a-stopper".into());
          if let Some(d) = dt3.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          if sf3.load(Ordering::SeqCst) {
            c.stop_propagation();
          }
          Ok((p, c))
        }
      },
      opt_pl(-10, "a-stopper"),
    )
    .unwrap();
  let _a_oos = child3.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(0, "a-oos")).unwrap();
  *disp_target3.lock().unwrap() = Some(root3.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(5, "a-dead")).unwrap());
  let _a_once = root3
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("a-once-ran".into());
        Ok((p, c))
      },
      opt_pl(10, "a-unconsumed-once"),
    )
    .unwrap();

  let (out3, arep3) = root3.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out3 == Some(vec!["a-stopper".into()]) && arep3.is_propagation_stopped());
  assert_eq!(skipped_pairs(&arep3), vec![(Some("a-oos"), SkipReason::OutOfScope), (Some("a-dead"), SkipReason::AlreadyFiredOrDisposed), (Some("a-unconsumed-once"), SkipReason::PropagationStopped)]);
  stop_flag3.store(false, Ordering::SeqCst);
  let (out4, arep4) = root3.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out4 == Some(vec!["a-stopper".into(), "a-once-ran".into()]) && !arep4.is_propagation_stopped());
}

#[tokio::test]
async fn fast_mut_sync_and_typed_async_mut_hot_paths_and_mid_emit_disposal() {
  let root = Context::new();
  let target_disp = Arc::new(Mutex::new(None::<Disposable>));
  let td = Arc::clone(&target_disp);
  let _d1 = root
    .on_mut::<MutSyncEv, _>(
      move |p, _| {
        p.push("first".into());
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      opt_p(-10),
    )
    .unwrap();
  *target_disp.lock().unwrap() = Some(on_mut_push!(root, MutSyncEv, "disposed-mid-emit", opt_p(0)));
  let _d3 = root.on_mut::<MutSyncEv, _>(|_, _| panic!("fast-path-panic"), opt_p(5)).unwrap();
  let _d4 = on_mut_push!(root, MutSyncEv, "after-panic", opt_p(10));

  let mut payload = Vec::new();
  let agg = root.emit_mut::<MutSyncEv>(&mut payload).unwrap_err();
  assert!(payload == vec!["first", "after-panic"] && agg.errors.len() == 1 && agg.errors[0].contains("fast-path-panic"));

  let _a1 = on_mut_async_push!(root, MutAsyncEv, "p10", opt_p(10));
  let _a2 = on_mut_async_push!(root, MutAsyncEv, "p-10", opt_p(-10));
  let (res, stopped) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped && res == vec!["p-10", "p10"]);
}

#[tokio::test]
async fn wildcard_dispatch_delimiters_priority_merge_scopes_once_and_subscriber() {
  let (root, log) = (Context::new(), log_new::<String>());
  let child = root.with_child_scope();
  for bad in ["", "user", "user*", "user..*", "user.a/b.*"] {
    assert_invalid_pattern(root.on_pattern_default(bad, |_| Ok(())), bad);
  }

  let d_any = root.on_any(push_wildcard("any", &log), opt_p(100)).unwrap();
  let d_dot = root.on_pattern("user.*", push_wildcard("dot", &log), opt_p(-20)).unwrap();
  let d_dot_multi = root.on_pattern("user.**", push_wildcard("dot-multi", &log), opt_p(-15)).unwrap();
  let d_slash = root.on_pattern("http/**", push_wildcard("slash", &log), opt_p(-10)).unwrap();
  let d_colon = root.on_pattern("auth:**", push_wildcard("colon", &log), opt_p(-10)).unwrap();
  let _d_child_wild = child.on_pattern("user.**", push_wildcard("child-dot", &log), opt_p(-30)).unwrap();
  let _d_once_any = root.once_any(push_wildcard("once-any", &log), opt_p(-5)).unwrap();
  assert_eq!(
    (root.listener_priority("**", &d_any), root.listener_priority("*", &d_any), root.listener_priority("user.*", &d_dot), root.listener_priority("user.**", &d_dot_multi)),
    (Some(100), None, Some(-20), Some(-15))
  );

  let _d_exact = on_push!(root, UserCreated, log, |v| format!("exact:user.created:{v}"), opt_p(0));

  root.emit::<UserCreated>(&1).unwrap();
  assert_eq!(log_take(&log), vec!["dot:user.created:1", "dot-multi:user.created:1", "once-any:user.created:1", "exact:user.created:1", "any:user.created:1"]);
  child.emit::<UserProfileUpdated>(&2).unwrap();
  assert_eq!(log_take(&log), vec!["child-dot:user.profile.updated:2", "dot-multi:user.profile.updated:2", "any:user.profile.updated:2"]);
  root.emit::<UserExtra>(&3).unwrap();
  assert_eq!(log_take(&log), vec!["any:user_extra.created:3"]);
  root.emit::<HttpReq>(&4).unwrap();
  assert_eq!(log_take(&log), vec!["slash:http/v1/request:4", "any:http/v1/request:4"]);
  root.emit::<AuthLogin>(&5).unwrap();
  assert_eq!(log_take(&log), vec!["colon:auth:session:login:5", "any:auth:session:login:5"]);
  dispose_all([d_any, d_dot, d_dot_multi, d_slash, d_colon]);

  struct WildSub(Arc<AtomicUsize>);
  impl EventSubscriber for WildSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      let c = Arc::clone(&self.0);
      reg.on_pattern_default("user.*", move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(())
    }
  }
  let sub_hits = cnt_new();
  let sh = root.subscribe(WildSub(Arc::clone(&sub_hits))).unwrap();
  root.emit::<UserCreated>(&9).unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1);
  sh.dispose_sync().unwrap();
  root.emit::<UserCreated>(&10).unwrap();
  assert_eq!(sub_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn lazy_snapshots_batched_once_cleanup_and_concurrent_wildcard_churn() {
  let (root, persistent_hits, once_hits) = (Context::new(), cnt_new(), cnt_new());
  let mut disps = Vec::with_capacity(100);
  for i in 0..100i32 {
    disps.push(on_cnt!(root, Ping, persistent_hits, opt_p(i % 7 - 3)));
    let oh = Arc::clone(&once_hits);
    let _ = root
      .once::<Ping, _>(
        move |_| {
          oh.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        opt_p(i % 5 - 2),
      )
      .unwrap();
  }
  assert_eq!(root.listener_count_of::<Ping>(), 200);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!((persistent_hits.load(Ordering::Relaxed), once_hits.load(Ordering::Relaxed), root.listener_count_of::<Ping>()), (100, 100, 100));
  root.emit::<Ping>(&2).unwrap();
  assert_eq!((persistent_hits.load(Ordering::Relaxed), once_hits.load(Ordering::Relaxed)), (200, 100));
  dispose_all(disps);
  assert!(root.listener_count_of::<Ping>() == 0 && !root.has_any_hooks());

  let barrier = Arc::new(Barrier::new(4));
  std::thread::scope(|s| {
    for tid in 0..4usize {
      let (ctx, b) = (root.clone(), Arc::clone(&barrier));
      s.spawn(move || {
        b.wait();
        for iter in 0..100usize {
          let d = if tid == 0 {
            let _o = ctx.once_any_default(|_| Ok(())).unwrap();
            ctx.on_pattern("test/*", |_| Ok(()), opt_p((iter % 3) as i32)).unwrap()
          } else {
            ctx.on::<Ping, _>(|_| Ok(()), opt_p((iter % 5) as i32 - 2)).unwrap()
          };
          ctx.emit::<Ping>(&(iter as i32)).unwrap();
          d.dispose_sync().unwrap();
        }
      });
    }
  });
  assert!(root.listener_count_of::<Ping>() == 0 && !root.has_any_hooks());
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

  let (root, hits, mut disps) = (Context::new(), cnt_new(), Vec::with_capacity(96));
  macro_rules! reg_emit {
    ($($n:literal),+) => { $({ let h = Arc::clone(&hits); disps.push(root.on_default::<ShardTopic<$n>, _>(move |v| { h.fetch_add(*v, Ordering::Relaxed); Ok(()) }).unwrap()); assert_eq!(root.listener_count_of::<ShardTopic<$n>>(), 1); root.emit::<ShardTopic<$n>>(&1).unwrap(); })+ };
  }
  reg_emit!(
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95
  );

  assert!(hits.load(Ordering::Relaxed) == 96 && root.has_any_hooks());
  let mut expected: Vec<String> = SHARD_TOPIC_NAMES.iter().map(|s| (*s).to_owned()).collect();
  expected.sort_unstable();
  assert_eq!(root.event_names(), expected);
  dispose_all(disps);
  assert!(SHARD_TOPIC_NAMES.iter().all(|n| root.listener_count(n) == 0) && !root.has_any_hooks() && root.event_names().is_empty());

  let (sync_builds, async_builds) = (cnt_new(), cnt_new());
  let sb = Arc::clone(&sync_builds);
  assert!(
    root
      .emit_mut_with::<MutSyncEv>(move || {
        sb.fetch_add(1, Ordering::SeqCst);
        vec!["init".into()]
      })
      .unwrap()
      .is_none()
      && sync_builds.load(Ordering::SeqCst) == 0
  );
  let dm = [on_mut_push!(root, MutSyncEv, "first", opt_p(-10)), on_mut_push!(root, MutSyncEv, "second-stop", stop, opt_p(0)), on_mut_push!(root, MutSyncEv, "unreachable", opt_p(10))];
  let sb2 = Arc::clone(&sync_builds);
  let (mutated, stopped) = root
    .emit_mut_with::<MutSyncEv>(move || {
      sb2.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .unwrap()
    .expect("hooks exist");
  assert!(sync_builds.load(Ordering::SeqCst) == 1 && stopped && mutated == vec!["init", "first", "second-stop"]);
  dispose_all(dm);

  let ab = Arc::clone(&async_builds);
  assert!(
    root
      .emit_mut_async_with::<MutAsyncEv>(move || {
        ab.fetch_add(1, Ordering::SeqCst);
        vec!["init".into()]
      })
      .await
      .unwrap()
      .is_none()
      && async_builds.load(Ordering::SeqCst) == 0
  );
  let dma = [
    on_mut_async_push!(root, MutAsyncEv, "async-first", opt_p(-10)),
    on_mut_async_push!(root, MutAsyncEv, "async-stop", stop, opt_p(0)),
    on_mut_async_push!(root, MutAsyncEv, "async-unreachable", opt_p(10)),
  ];
  let ab2 = Arc::clone(&async_builds);
  let (mutated_a, stopped_a) = root
    .emit_mut_async_with::<MutAsyncEv>(move || {
      ab2.fetch_add(1, Ordering::SeqCst);
      vec!["init".into()]
    })
    .await
    .unwrap()
    .expect("hooks exist");
  assert!(async_builds.load(Ordering::SeqCst) == 1 && stopped_a && mutated_a == vec!["init", "async-first", "async-stop"]);
  dispose_all(dma);

  let wild_hits = cnt_new();
  let wh = Arc::clone(&wild_hits);
  let dw = root
    .on_pattern_default("test/*", move |ev| {
      if let Some(v) = ev.downcast_payload::<Vec<String>>() {
        wh.fetch_add(v.len(), Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();
  assert_eq!(root.emit_mut_with::<MutSyncEv>(|| vec!["w1".into()]).unwrap().unwrap(), (vec!["w1".into()], false));
  assert_eq!(root.emit_mut_async_with::<MutAsyncEv>(|| vec!["w2".into(), "w3".into()]).await.unwrap().unwrap(), (vec!["w2".into(), "w3".into()], false));
  assert_eq!(wild_hits.load(Ordering::SeqCst), 3);
  dw.dispose_sync().unwrap();
  assert!(!root.has_any_hooks());
}

#[test]
fn fast_sync_slice_hot_path_mid_emit_disposal_panic_isolation_and_bail_compat() {
  let (root, log, target_disp) = (Context::new(), log_new::<String>(), Arc::new(Mutex::new(None::<Disposable>)));
  let child = root.with_child_scope();
  let (l1, td) = (Arc::clone(&log), Arc::clone(&target_disp));
  let _d1 = root
    .on::<Ping, _>(
      move |v| {
        l1.lock().unwrap().push(format!("first:{v}"));
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      opt_p(-10),
    )
    .unwrap();
  *target_disp.lock().unwrap() = Some(on_push!(child, Ping, log, |v| format!("disposed-mid-emit:{v}"), opt_p(0).with_global(true)));
  let _d3 = root.on::<Ping, _>(|_| Err(CoreError::custom("fast-sync-err")), opt_p(2)).unwrap();
  let _d4 = root.on::<Ping, _>(|_| panic!("fast-sync-panic"), opt_p(5)).unwrap();
  let _d5 = on_push!(root, Ping, log, |v| format!("after-panic:{v}"), opt_p(10));

  let agg = root.emit::<Ping>(&7).unwrap_err();
  assert_eq!(log_take(&log), vec!["first:7", "after-panic:7"]);
  assert!(agg.errors.len() == 2 && agg.errors[0].contains("fast-sync-err") && agg.errors[1].contains("fast-sync-panic"));
  assert!(root.emit::<PingMismatch>(&"wrong".to_owned()).unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));

  let bail_hits = cnt_new();
  let bh = Arc::clone(&bail_hits);
  let _db = root
    .on_default::<BailEv, _>(move |v| {
      bh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(Some(format!("val:{v}")))
    })
    .unwrap();
  root.emit::<BailEv>(&3).unwrap();
  assert_eq!((bail_hits.load(Ordering::SeqCst), root.bail::<BailEv, _>(&4).unwrap(), bail_hits.load(Ordering::SeqCst)), (3, Some("val:4".into()), 7));
}

#[test]
fn wildcard_introspection_event_names_listeners_count_has_hooks_and_priority() {
  let root = Context::new();
  let child = root.with_child_scope();
  assert!(root.event_names().is_empty() && !root.has_hooks("*") && !root.has_hooks("user.*") && root.listener_count("*") == 0 && root.listeners("*").is_empty());

  let d_any = root.on_any(|_| Ok(()), opt_pl(50, "catch-all")).unwrap();
  let d_user = root.on_pattern("user.*", |_| Ok(()), opt_pl(-10, "user-wild")).unwrap();
  let d_user_child = child.on_pattern("user.*", |_| Ok(()), opt_pl(-20, "child-wild")).unwrap();
  let d_http = root.on_pattern("http/*", |_| Ok(()), opt_pl(0, "http-wild")).unwrap();
  let d_auth = root.on_pattern("auth:*", |_| Ok(()), opt_pl(0, "auth-wild")).unwrap();
  let d_exact = root.on::<UserCreated, _>(|_| Ok(()), opt_pl(0, "exact-user")).unwrap();

  assert_eq!(root.event_names(), vec!["**", "auth:*", "http/*", "user.*", UserCreated::NAME]);
  let star = root.listeners("**");
  assert_eq!((star.len(), star[0].event.as_str(), star[0].kind, star[0].label.as_deref()), (1, "**", EventListenerKind::Wildcard, Some("catch-all")));
  assert!(root.listener_count("**") == 1 && root.has_hooks("**") && root.listener_priority("**", &d_any) == Some(50) && root.listener_priority("**", &d_user).is_none());
  assert!(root.listener_count("*") == 0 && !root.has_hooks("*"));

  let up = root.listeners("user.*");
  assert_eq!(up.iter().map(|l| l.label.as_deref()).collect::<Vec<_>>(), vec![Some("child-wild"), Some("user-wild")]);
  assert!(up.iter().all(|l| l.event == "user.*" && l.kind == EventListenerKind::Wildcard));
  assert_eq!((root.listener_count("user.*"), root.listener_count("user.**"), root.has_hooks("user.*"), root.has_hooks("user.**")), (2, 0, true, false));
  assert_eq!(
    (root.listeners_in_scope("user.*").len(), child.listeners_in_scope("user.*").len(), root.listener_priority("user.*", &d_user), root.listener_priority("user.*", &d_any)),
    (1, 2, Some(-10), None)
  );

  let concrete = root.listeners_of::<UserCreated>();
  assert_eq!(
    concrete.iter().map(|l| (l.label.as_deref(), l.priority, l.kind, l.event.as_str())).collect::<Vec<_>>(),
    vec![
      (Some("child-wild"), -20, EventListenerKind::Wildcard, "user.*"),
      (Some("user-wild"), -10, EventListenerKind::Wildcard, "user.*"),
      (Some("exact-user"), 0, EventListenerKind::Sync, UserCreated::NAME),
      (Some("catch-all"), 50, EventListenerKind::Wildcard, "**")
    ]
  );
  assert_eq!(
    (root.listener_count_of::<UserCreated>(), root.has_hooks_of::<UserCreated>(), root.listeners_in_scope_of::<UserCreated>().len(), child.listeners_in_scope_of::<UserCreated>().len()),
    (4, true, 3, 4)
  );
  assert_eq!(
    (
      root.listener_priority_of::<UserCreated>(&d_exact),
      root.listener_priority_of::<UserCreated>(&d_user),
      root.listener_priority_of::<UserCreated>(&d_user_child),
      root.listener_priority_of::<UserCreated>(&d_any),
      root.listener_priority_of::<UserCreated>(&d_http),
      root.listener_priority_of::<UserCreated>(&d_auth)
    ),
    (Some(0), Some(-10), Some(-20), Some(50), None, None)
  );
  assert!(root.has_hooks_of::<UserProfileUpdated>() && root.listener_count_of::<UserProfileUpdated>() == 1 && root.listeners_of::<UserProfileUpdated>()[0].event == "**");

  let mid_count = Arc::new(AtomicUsize::new(usize::MAX));
  let (mc, r_mid) = (Arc::clone(&mid_count), root.clone());
  let d_once_pat = root
    .once_pattern(
      "user.*",
      move |_| {
        mc.store(r_mid.listener_count("user.*"), Ordering::SeqCst);
        Ok(())
      },
      opt_pl(-30, "once-wild"),
    )
    .unwrap();
  assert_eq!((root.listener_count("user.*"), root.listener_priority_of::<UserCreated>(&d_once_pat)), (3, Some(-30)));
  root.emit::<UserCreated>(&1).unwrap();
  assert_eq!((mid_count.load(Ordering::SeqCst), root.listener_count("user.*"), root.listener_priority_of::<UserCreated>(&d_once_pat)), (2, 2, None));

  dispose_all([d_any, d_user, d_user_child, d_http, d_auth, d_exact]);
  assert!(
    root.event_names().is_empty()
      && root.listener_count("*") == 0
      && root.listener_count("user.*") == 0
      && root.listener_count_of::<UserCreated>() == 0
      && !root.has_hooks("*")
      && !root.has_hooks_of::<UserCreated>()
      && !root.has_any_hooks()
  );
}

#[tokio::test]
async fn mismatched_emits_and_bails_preserve_once_listeners_across_all_dispatchers() {
  let root = Context::new();
  // 1. Sync `once`.
  let sync_hits = cnt_new();
  let sh = Arc::clone(&sync_hits);
  let _d_sync = root
    .once_default::<Ping, _>(move |v| {
      sh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  assert!(root.emit::<PingMismatch>(&"bad".to_owned()).unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));
  assert!(root.emit_async::<PingWrongMode>(Arc::new(1)).await.unwrap_err().errors.iter().any(|e| e.contains("incompatible sync listener")));
  assert_eq!((root.listener_count_of::<Ping>(), sync_hits.load(Ordering::SeqCst)), (1, 0));
  root.emit::<Ping>(&7).unwrap();
  assert_eq!((sync_hits.load(Ordering::SeqCst), root.listener_count_of::<Ping>()), (7, 0));

  // 2. MutSync `once_mut`.
  let mut_hits = cnt_new();
  let mh = Arc::clone(&mut_hits);
  let _d_mut = root
    .once_mut_default::<MutSyncEv, _>(move |p, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      p.push("mut-once".into());
      Ok(())
    })
    .unwrap();
  assert!(root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));
  assert!(root.emit::<MutSyncWrongMode>(&Vec::new()).unwrap_err().errors.iter().any(|e| e.contains("incompatible mut-sync listener")));
  assert_eq!(root.listener_count_of::<MutSyncEv>(), 1);
  let mut mv = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut mv).unwrap();
  assert_eq!((mv, mut_hits.load(Ordering::SeqCst), root.listener_count_of::<MutSyncEv>()), (vec!["mut-once".into()], 1, 0));

  // 3. Async `once_async`.
  let async_hits = cnt_new();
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
  assert!(root.emit_async::<AsyncMismatch>(Arc::new("bad".into())).await.unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));
  assert!(root.emit_async_parallel::<AsyncMismatch>(Arc::new("bad".into()), 2).await.unwrap_err().errors.iter().any(|e| e.contains("payload type mismatch")));
  assert!(root.emit::<AsyncWrongMode>(&1).unwrap_err().errors.iter().any(|e| e.contains("incompatible async listener")));
  assert_eq!(root.listener_count_of::<AsyncEv>(), 1);
  root.emit_async_parallel::<AsyncEv>(Arc::new(5), 2).await.unwrap();
  assert_eq!((async_hits.load(Ordering::SeqCst), root.listener_count_of::<AsyncEv>()), (5, 0));

  // 4. MutAsync `once_mut_async`.
  let mut_async_hits = cnt_new();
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
  assert!(root.emit_async::<MutAsyncWrongMode>(Arc::new(Vec::new())).await.unwrap_err().errors.iter().any(|e| e.contains("incompatible mut-async listener")));
  assert_eq!(root.listener_count_of::<MutAsyncEv>(), 1);
  let (out, stopped) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped && out == vec!["mut-async-once"] && mut_async_hits.load(Ordering::SeqCst) == 1 && root.listener_count_of::<MutAsyncEv>() == 0);

  // 5. Traced dispatchers preserve `once` on mismatch.
  let traced_hits = cnt_new();
  let th = Arc::clone(&traced_hits);
  let _dt_sync = root
    .once::<Ping, _>(
      move |_| {
        th.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_l("t-sync-once"),
    )
    .unwrap();
  let rep_mm = root.emit_traced::<PingMismatch>(&"bad".to_owned());
  assert!(
    rep_mm.has_errors()
      && called_labels(&rep_mm) == vec![Some("t-sync-once")]
      && rep_mm.called[0].error.as_deref().is_some_and(|e| e.contains("payload type mismatch"))
      && root.listener_count_of::<Ping>() == 1
  );
  assert!(!root.emit_traced::<Ping>(&1).has_errors() && traced_hits.load(Ordering::SeqCst) == 1 && root.listener_count_of::<Ping>() == 0);

  let _dt_mut = root
    .once_mut::<MutSyncEv, _>(
      |p, _| {
        p.push("t-mut".into());
        Ok(())
      },
      opt_l("t-mut-once"),
    )
    .unwrap();
  assert!(root.emit_mut_traced::<MutSyncMismatch>(&mut 0).has_errors() && root.listener_count_of::<MutSyncEv>() == 1);
  let mut tmv = Vec::new();
  assert!(!root.emit_mut_traced::<MutSyncEv>(&mut tmv).has_errors() && tmv == vec!["t-mut"] && root.listener_count_of::<MutSyncEv>() == 0);

  let _dt_async = root.once_async::<AsyncEv, _, _>(|_| async { Ok(()) }, opt_l("t-async-once")).unwrap();
  assert!(root.emit_async_traced::<AsyncMismatch>(Arc::new("bad".into())).await.has_errors() && root.listener_count_of::<AsyncEv>() == 1);
  let arep_ok = root.emit_async_traced::<AsyncEv>(Arc::new(1)).await;
  assert!(!arep_ok.has_errors() && arep_ok.called.len() == 1 && root.listener_count_of::<AsyncEv>() == 0);

  let _dt_mut_async = root
    .once_mut_async::<MutAsyncEv, _, _>(
      |mut p, c| async move {
        p.push("t-mut-async".into());
        Ok((p, c))
      },
      opt_l("t-mut-async-once"),
    )
    .unwrap();
  let (tma_bad_out, tma_rep_mm) = root.emit_mut_async_traced::<MutAsyncMismatch>(9).await;
  assert!(tma_bad_out.is_none() && tma_rep_mm.has_errors() && root.listener_count_of::<MutAsyncEv>() == 1);
  let (tma_ok_out, tma_rep_ok) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(!tma_rep_ok.has_errors() && tma_ok_out == Some(vec!["t-mut-async".into()]) && root.listener_count_of::<MutAsyncEv>() == 0);

  // 6. Sync `bail` & async `bail_async` preserve `once` on mismatch.
  let _db_sync = root.once_default::<BailEv, _>(|v| Ok(Some(format!("bail:{v}")))).unwrap();
  assert!(matches!(root.bail::<BailWrongOutput, _>(&1), Err(CoreError::Custom(m)) if m.contains("bail output type mismatch")));
  assert!(matches!(root.bail::<BailWrongPayload, _>(&"bad".to_owned()), Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  assert!(matches!(root.bail_async::<BailWrongMode, _>(Arc::new(1)).await, Err(CoreError::Custom(m)) if m.contains("incompatible sync listener")));
  assert_eq!((root.listener_count_of::<BailEv>(), root.bail::<BailEv, _>(&9).unwrap(), root.listener_count_of::<BailEv>()), (1, Some("bail:9".into()), 0));

  let _db_async = root.once_async_default::<AsyncBailEv, _, _>(|v| async move { Ok(Some(*v + 1)) }).unwrap();
  assert!(matches!(root.bail_async::<AsyncBailWrongOutput, _>(Arc::new(1)).await, Err(CoreError::Custom(m)) if m.contains("bail output type mismatch")));
  assert!(matches!(root.bail_async::<AsyncBailWrongPayload, _>(Arc::new("bad".into())).await, Err(CoreError::Custom(m)) if m.contains("payload type mismatch")));
  assert!(matches!(root.bail::<AsyncBailWrongMode, _>(&1), Err(CoreError::Custom(m)) if m.contains("incompatible async listener")));
  assert_eq!((root.listener_count_of::<AsyncBailEv>(), root.bail_async::<AsyncBailEv, _>(Arc::new(41)).await.unwrap(), root.listener_count_of::<AsyncBailEv>()), (1, Some(42), 0));

  // 7. Out-of-scope and mid-emit disposed mismatched `once` listeners are ignored.
  let child = root.with_child_scope();
  let _oos = (
    child.once::<Ping, _>(|_| Ok(()), opt_l("oos-sync")).unwrap(),
    child.once_mut::<MutSyncEv, _>(|_, _| Ok(()), opt_l("oos-mut")).unwrap(),
    child.once_async::<AsyncEv, _, _>(|_| async { Ok(()) }, opt_l("oos-async")).unwrap(),
    child.once_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_l("oos-mut-async")).unwrap(),
    child.once_default::<BailEv, _>(|_| Ok(Some("child".into()))).unwrap(),
    child.once_async_default::<AsyncBailEv, _, _>(|_| async { Ok(Some(1)) }).unwrap(),
  );
  root.emit::<PingMismatch>(&"ignored".to_owned()).unwrap();
  assert!(!root.emit_mut::<MutSyncMismatch>(&mut 0).unwrap());
  root.emit_async::<AsyncMismatch>(Arc::new("ignored".into())).await.unwrap();
  root.emit_async_parallel::<AsyncMismatch>(Arc::new("ignored".into()), 2).await.unwrap();
  assert_eq!(
    (root.emit_mut_async::<MutAsyncMismatch>(3).await.unwrap(), root.bail::<BailWrongOutput, _>(&1).unwrap(), root.bail_async::<AsyncBailWrongOutput, _>(Arc::new(1)).await.unwrap()),
    ((3, false), None, None)
  );

  let oos_rep = root.emit_traced::<PingMismatch>(&"ignored".to_owned());
  assert!(!oos_rep.has_errors() && oos_rep.called.is_empty() && skipped_pairs(&oos_rep) == vec![(Some("oos-sync"), SkipReason::OutOfScope)]);

  let disp_root = Context::new();
  let target_disp = Arc::new(Mutex::new(None::<Disposable>));
  let td = Arc::clone(&target_disp);
  let _d_first = disp_root
    .on::<PingMismatch, _>(
      move |_| {
        if let Some(d) = td.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      opt_pl(-10, "disposer"),
    )
    .unwrap();
  *target_disp.lock().unwrap() = Some(disp_root.once::<Ping, _>(|_| Ok(()), opt_pl(10, "disposed-mismatch")).unwrap());
  let disp_rep = disp_root.emit_traced::<PingMismatch>(&"ok".to_owned());
  assert!(!disp_rep.has_errors() && disp_rep.called.len() == 1 && skipped_pairs(&disp_rep) == vec![(Some("disposed-mismatch"), SkipReason::AlreadyFiredOrDisposed)]);
}

#[test]
fn concurrent_valid_and_mismatched_emits_fire_once_listener_exactly_once() {
  let root = Context::new();
  for _ in 0..32 {
    let (hits, barrier) = (cnt_new(), Arc::new(Barrier::new(8)));
    let h = Arc::clone(&hits);
    let _d = root
      .once_default::<Ping, _>(move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    let handles: Vec<_> = (0..8)
      .map(|i| {
        let (ctx, b) = (root.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          b.wait();
          if i % 2 == 0 {
            let _ = ctx.emit::<Ping>(&1);
          } else {
            let _ = ctx.emit::<PingMismatch>(&"bad".to_owned());
          }
        })
      })
      .collect();
    for jh in handles {
      jh.join().unwrap();
    }
    assert_eq!((hits.load(Ordering::SeqCst), root.listener_count_of::<Ping>()), (1, 0));
  }
}

#[test]
fn wildcard_epoch_hook_snap_caching_priority_tiebreak_once_scope_panic_and_churn() {
  let (root, order) = (Context::new(), log_new::<&'static str>());

  let (unrelated_hits, exact_hits) = (cnt_new(), cnt_new());
  let (uh, eh) = (Arc::clone(&unrelated_hits), Arc::clone(&exact_hits));
  let d_unrelated = root
    .on_pattern_default("audit.*", move |_| {
      uh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_exact = root
    .on_default::<Ping, _>(move |v| {
      eh.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&3).unwrap();
  root.emit::<Ping>(&4).unwrap();
  assert_eq!((exact_hits.load(Ordering::Relaxed), unrelated_hits.load(Ordering::Relaxed)), (7, 0));
  d_unrelated.dispose_sync().unwrap();
  root.emit::<Ping>(&5).unwrap();
  assert_eq!(exact_hits.load(Ordering::Relaxed), 12);
  d_exact.dispose_sync().unwrap();

  let child = root.with_child_scope();
  let d_e0 = on_push!(root, Ping, order, "exact-0", opt_p(0));
  let d_w0 = on_pat_push!(root, "test/*", order, "wild-0", opt_p(0));
  let o3 = Arc::clone(&order);
  let _d_w_once = root
    .once_pattern(
      "test/*",
      move |_| {
        o3.lock().unwrap().push("wild-once--5");
        Ok(())
      },
      opt_p(-5),
    )
    .unwrap();
  let d_child_w = on_pat_push!(child, "test/*", order, "child-wild-1", opt_p(1));
  let d_panic = root.on_pattern("test/*", |_| panic!("wild-panic"), opt_p(2)).unwrap();
  let d_e3 = on_push!(root, Ping, order, "exact-3", opt_p(3));

  let err1 = root.emit::<Ping>(&1).unwrap_err();
  assert!(err1.errors.len() == 1 && err1.errors[0].contains("wild-panic"));
  assert_eq!(log_take(&order), vec!["wild-once--5", "exact-0", "wild-0", "exact-3"]);
  assert_eq!(child.emit::<Ping>(&1).unwrap_err().errors.len(), 1);
  assert_eq!(log_take(&order), vec!["exact-0", "wild-0", "child-wild-1", "exact-3"]);
  dispose_all([d_e0, d_w0, d_child_w, d_panic, d_e3]);

  let mut_log = log_new::<String>();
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
      opt_p(0),
    )
    .unwrap();
  let d_me1 = on_mut_push!(root, MutSyncEv, "exact-0", stop, opt_p(0));
  let mut payload = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload).unwrap() && payload == vec!["exact-0"] && mut_log.lock().unwrap().is_empty());
  dispose_all([d_me1, d_mw]);

  let wo_hits = cnt_new();
  let (wh1, wh2) = (Arc::clone(&wo_hits), Arc::clone(&wo_hits));
  let d_wo1 = root
    .on_pattern_default("test/*", move |_| {
      wh1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(wo_hits.load(Ordering::Relaxed), 1);
  let d_wo2 = root
    .on_any_default(move |_| {
      wh2.fetch_add(10, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(wo_hits.load(Ordering::Relaxed), 12);
  dispose_all([d_wo1, d_wo2]);

  let (c_hits, barrier) = (cnt_new(), Arc::new(Barrier::new(6)));
  let d_hot = on_cnt!(root, Ping, c_hits, EventOptions::default());
  let d_mut = on_mut_push!(root, MutSyncEv, "m", EventOptions::default());
  std::thread::scope(|s| {
    for t in 0..4 {
      let (r, b) = (root.clone(), Arc::clone(&barrier));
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
      let (r, b) = (root.clone(), Arc::clone(&barrier));
      s.spawn(move || {
        b.wait();
        let pat = if w == 0 { "test/*" } else { "unrelated/*" };
        for _ in 0..200 {
          r.on_pattern_default(pat, |_| Ok(())).unwrap().dispose_sync().unwrap();
        }
      });
    }
  });
  assert_eq!(c_hits.load(Ordering::Relaxed), 1_000);
  dispose_all([d_hot, d_mut]);
}

cordis_core::event_key!(OrderCreatedAsync => "order.created", AsyncMode, (u64, String));
cordis_core::event_key!(JobDoneSync => "job.done.sync", SyncMode, (u64, String));
cordis_core::event_key!(JobDoneAsync => "job.done.async", AsyncMode, (u64, String));

#[tokio::test]
async fn async_wildcard_priority_ordering_once_error_panic_and_subscriptions() {
  let sample = AsyncWildcardEvent { name: OrderCreatedAsync::NAME, payload: Arc::new((7_u64, "ok".to_owned())) };
  assert!(format!("{sample:?}").contains("order.created") && sample.downcast_payload::<(u64, String)>() == Some(&(7_u64, "ok".to_owned())) && sample.downcast_payload::<i32>().is_none());
  assert!(sample.clone().into_payload::<i32>().is_none() && sample.into_payload::<(u64, String)>().as_deref() == Some(&(7_u64, "ok".to_owned())));

  let (root, order) = (Context::new(), log_new::<String>());
  let child = root.with_child_scope();
  assert_invalid_pattern(root.on_pattern_async("order", |_| async { Ok(()) }, EventOptions::default()), "order");
  assert_invalid_pattern(root.once_pattern_async("order..*", |_| async { Ok(()) }, EventOptions::default()), "order..*");
  assert_invalid_pattern(root.once_pattern_async("order.a/b.*", |_| async { Ok(()) }, EventOptions::default()), "order.a/b.*");

  let o = Arc::clone(&order);
  let _d_once_pat = root
    .once_pattern_async(
      "order.*",
      move |ev| {
        let o = Arc::clone(&o);
        async move {
          tokio::task::yield_now().await;
          let (id, tag) = ev.downcast_payload::<(u64, String)>().unwrap();
          o.lock().unwrap().push(format!("async-wild-once:-10:{}:{id}:{tag}", ev.name));
          Ok(())
        }
      },
      opt_pl(-10, "aw-once"),
    )
    .unwrap();
  let d_exact0 = on_async_push!(root, OrderCreatedAsync, order, |p| format!("exact:0:{}", p.0), opt_pl(0, "exact-0"));
  let o = Arc::clone(&order);
  let d_sync_w0 = root
    .on_pattern(
      "order.*",
      move |ev| {
        let (id, _) = ev.downcast_payload::<(u64, String)>().unwrap();
        o.lock().unwrap().push(format!("sync-wild:0:{id}"));
        Ok(())
      },
      opt_pl(0, "sw-0"),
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
          let p = ev.into_payload::<(u64, String)>().unwrap();
          o.lock().unwrap().push(format!("async-wild:0:{}", p.0));
          Ok(())
        }
      },
      opt_pl(0, "aw-0"),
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
      opt_pl(5, "child-aw"),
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
      opt_pl(10, "any-once"),
    )
    .unwrap();

  assert_eq!(postcard_roundtrip(&EventListenerKind::AsyncWildcard), EventListenerKind::AsyncWildcard);
  assert_eq!((root.listener_priority("order.*", &d_async_w0), root.listener_priority(OrderCreatedAsync::NAME, &d_async_w0)), (Some(0), Some(0)));
  assert!(root.event_names().contains(&"order.*".to_owned()) && root.event_names().contains(&"**".to_owned()));
  let infos = root.listeners_of::<OrderCreatedAsync>();
  assert_eq!((infos.len(), infos[0].kind, infos[0].payload_type.as_str(), infos[0].output_type.as_str(), infos[0].priority), (6, EventListenerKind::AsyncWildcard, "AsyncWildcardEvent", "()", -10));

  root.emit_async::<OrderCreatedAsync>(Arc::new((1, "first".into()))).await.unwrap();
  assert_eq!(log_take(&order), vec!["async-wild-once:-10:order.created:1:first", "exact:0:1", "sync-wild:0:1", "async-wild:0:1", "any-once:10:order.created"]);
  assert_eq!(root.listener_count_of::<OrderCreatedAsync>(), 4);

  child.emit_async_parallel::<OrderCreatedAsync>(Arc::new((2, "par".into())), 1).await.unwrap();
  assert_eq!(log_take(&order), vec!["exact:0:2", "sync-wild:0:2", "async-wild:0:2", "child-any:5:order.created"]);

  let rep = root.emit_async_traced::<OrderCreatedAsync>(Arc::new((3, "traced".into()))).await;
  assert!(!rep.has_errors() && rep.called.len() == 3);
  assert_eq!(
    (rep.called[0].kind, rep.called[0].wildcard, rep.called[1].kind, rep.called[1].wildcard, rep.called[2].kind),
    (EventListenerKind::Async, false, EventListenerKind::Wildcard, true, EventListenerKind::AsyncWildcard)
  );
  assert!(rep.skipped.len() == 1 && rep.skipped[0].kind == EventListenerKind::AsyncWildcard && rep.skipped[0].wildcard && rep.skipped[0].reason == SkipReason::OutOfScope);
  dispose_all([d_exact0, d_sync_w0, d_async_w0, d_child_aw]);
  assert_eq!(root.listener_count_of::<OrderCreatedAsync>(), 0);

  let survived = cnt_new();
  let _d_err = root.on_pattern_async("order.*", |_| async { Err(CoreError::custom("aw-err")) }, opt_p(-3)).unwrap();
  let _d_sync_panic = root.on_pattern_async("order.*", |_| -> std::future::Ready<Result<(), CoreError>> { panic!("aw-sync-panic") }, opt_p(-2)).unwrap();
  let _d_async_panic = root
    .on_any_async(
      |_| async {
        tokio::task::yield_now().await;
        panic!("aw-async-panic");
      },
      opt_p(-1),
    )
    .unwrap();
  let sc = Arc::clone(&survived);
  let _d_tail = root
    .on_async::<OrderCreatedAsync, _, _>(
      move |_| {
        let s = Arc::clone(&sc);
        async move {
          s.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      opt_p(10),
    )
    .unwrap();

  let agg = root.emit_async::<OrderCreatedAsync>(Arc::new((9, "err".into()))).await.unwrap_err();
  assert!(agg.errors.len() == 3 && agg.errors[0].contains("aw-err") && agg.errors[1].contains("aw-sync-panic") && agg.errors[2].contains("aw-async-panic") && survived.load(Ordering::SeqCst) == 1);
  assert!(root.emit_async_parallel::<OrderCreatedAsync>(Arc::new((10, "par-err".into())), 4).await.unwrap_err().errors.len() == 3 && survived.load(Ordering::SeqCst) == 2);
  let traced = root.emit_async_traced::<OrderCreatedAsync>(Arc::new((11, "traced-err".into()))).await;
  assert!(
    traced.has_errors()
      && traced.called.len() == 4
      && traced.called[0].error.as_deref().is_some_and(|e| e.contains("aw-err"))
      && traced.called[1].error.as_deref().is_some_and(|e| e.contains("aw-sync-panic"))
      && traced.called[2].error.as_deref().is_some_and(|e| e.contains("aw-async-panic"))
      && traced.called[3].error.is_none()
      && survived.load(Ordering::SeqCst) == 3
  );

  struct AsyncWildSub(Arc<AtomicUsize>);
  impl EventSubscriber for AsyncWildSub {
    fn subscribe(self, reg: &mut EventSubscriptions<'_>) -> Result<(), CoreError> {
      let (c1, c2, c3, c4) = (Arc::clone(&self.0), Arc::clone(&self.0), Arc::clone(&self.0), Arc::clone(&self.0));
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
  let (sub_root, sub_hits) = (Context::new(), cnt_new());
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
  let (root, async_wild_hits, once_wild_hits) = (Context::new(), cnt_new(), cnt_new());
  let (aw1, aw2, ow1, ow2) = (Arc::clone(&async_wild_hits), Arc::clone(&async_wild_hits), Arc::clone(&once_wild_hits), Arc::clone(&once_wild_hits));
  let d_any = root
    .on_any_async_default(move |_| {
      let aw = Arc::clone(&aw1);
      async move {
        aw.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let d_pat = root
    .on_pattern_async_default("test/*", move |_| {
      let aw = Arc::clone(&aw2);
      async move {
        aw.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _d_once_any = root
    .once_any_async_default(move |_| {
      let ow = Arc::clone(&ow1);
      async move {
        ow.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _d_once_pat = root
    .once_pattern_async_default("test/*", move |_| {
      let ow = Arc::clone(&ow2);
      async move {
        ow.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();

  root.emit::<Ping>(&1).unwrap();
  let sync_rep = root.emit_traced::<Ping>(&1);
  assert!(!sync_rep.has_errors() && sync_rep.called.is_empty());
  let mut v = Vec::new();
  assert!(!root.emit_mut::<MutSyncEv>(&mut v).unwrap());
  let mut_rep = root.emit_mut_traced::<MutSyncEv>(&mut v);
  assert!(!mut_rep.has_errors() && mut_rep.called.is_empty());

  assert_eq!(root.emit_mut_with::<MutSyncEv>(|| panic!("should not construct payload")).unwrap(), None);
  assert_eq!(root.emit_mut_async_with::<MutAsyncEv>(|| panic!("should not construct payload")).await.unwrap(), None);
  assert_eq!(root.emit_mut_async::<MutAsyncEv>(vec!["init".into()]).await.unwrap(), (vec!["init".into()], false));
  let (out_traced, ma_rep) = root.emit_mut_async_traced::<MutAsyncEv>(vec!["t".into()]).await;
  assert!(out_traced == Some(vec!["t".into()]) && !ma_rep.has_errors() && ma_rep.called.is_empty());

  let sync_hits = cnt_new();
  let sh = Arc::clone(&sync_hits);
  let d_sync = root
    .on_default::<Ping, _>(move |x| {
      sh.fetch_add(*x as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let d_mut = on_mut_push!(root, MutSyncEv, "mut", EventOptions::default());
  let d_mut_async = on_mut_async_push!(root, MutAsyncEv, "mut-async", EventOptions::default());

  root.emit::<Ping>(&7).unwrap();
  let mut mv = Vec::new();
  assert!(!root.emit_mut::<MutSyncEv>(&mut mv).unwrap());
  let (mav, _) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert_eq!((sync_hits.load(Ordering::SeqCst), mv, mav, async_wild_hits.load(Ordering::SeqCst), once_wild_hits.load(Ordering::SeqCst)), (7, vec!["mut".into()], vec!["mut-async".into()], 0, 0));

  root.emit_async::<AsyncEv>(Arc::new(42)).await.unwrap();
  assert_eq!((async_wild_hits.load(Ordering::SeqCst), once_wild_hits.load(Ordering::SeqCst)), (2, 2));
  root.emit_async::<AsyncEv>(Arc::new(43)).await.unwrap();
  assert_eq!((async_wild_hits.load(Ordering::SeqCst), once_wild_hits.load(Ordering::SeqCst)), (4, 2));
  dispose_all([d_any, d_pat, d_sync, d_mut, d_mut_async]);
}

#[tokio::test]
async fn wait_for_when_and_wait_for_async_when_filtering_disposal_abort_drop_and_concurrency() {
  let root = Context::new();
  let waiter = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 42, EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  root.emit::<JobDoneSync>(&(1, "skip".into())).unwrap();
  root.emit::<JobDoneSync>(&(2, "skip".into())).unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  root.emit::<JobDoneSync>(&(42, "hit".into())).unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);
  root.emit::<JobDoneSync>(&(42, "second".into())).unwrap();
  assert_eq!(waiter.await.unwrap(), (42, "hit".into()));

  let async_waiter = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 99, EventOptions::default(), None);
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  root.emit_async::<JobDoneAsync>(Arc::new((10, "no".into()))).await.unwrap();
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  root.emit_async::<JobDoneAsync>(Arc::new((99, "yes".into()))).await.unwrap();
  assert_eq!((root.listener_count_of::<JobDoneAsync>(), (*async_waiter.await.unwrap()).clone()), (0, (99, "yes".into())));

  let pre_ac = AbortController::new();
  pre_ac.abort_with_reason("pre-cancelled");
  assert_eq!(root.wait_for_when::<JobDoneSync, _>(|_| true, EventOptions::default(), Some(pre_ac.signal())).await, Err(CoreError::custom("pre-cancelled")));
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 0);

  let ac = AbortController::new();
  let aborted_sync = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 123, EventOptions::default(), Some(ac.signal()));
  let aborted_async = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 123, EventOptions::default(), Some(ac.signal()));
  assert_eq!((root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (1, 1));
  ac.abort();
  assert_eq!((aborted_sync.await, aborted_async.await, root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (Err(CoreError::Aborted), Err(CoreError::Aborted), 0, 0));

  let dropped_sync = root.wait_for_when::<JobDoneSync, _>(|_| false, EventOptions::default(), None);
  let dropped_async = root.wait_for_async_when::<JobDoneAsync, _>(|_| false, EventOptions::default(), None);
  assert_eq!((root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (1, 1));
  drop((dropped_sync, dropped_async));
  assert_eq!((root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (0, 0));

  const N: u64 = 16;
  let sync_waiters: Vec<_> = (0..N).map(|id| (id, tokio::spawn(root.wait_for_when::<JobDoneSync, _>(move |p| p.0 == id, EventOptions::default(), None)))).collect();
  let async_waiters: Vec<_> = (0..N).map(|id| (id, tokio::spawn(root.wait_for_async_when::<JobDoneAsync, _>(move |p| p.0 == id, EventOptions::default(), None)))).collect();
  assert_eq!((root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (N as usize, N as usize));
  let emitters: Vec<_> = (0..N)
    .rev()
    .map(|id| {
      let ctx = root.clone();
      tokio::spawn(async move {
        ctx.emit::<JobDoneSync>(&(id, format!("sync-{id}"))).unwrap();
        ctx.emit_async::<JobDoneAsync>(Arc::new((id, format!("async-{id}")))).await.unwrap();
      })
    })
    .collect();
  for e in emitters {
    e.await.unwrap();
  }
  for (id, w) in sync_waiters {
    assert_eq!(w.await.unwrap().unwrap(), (id, format!("sync-{id}")));
  }
  for (id, w) in async_waiters {
    assert_eq!(*w.await.unwrap().unwrap(), (id, format!("async-{id}")));
  }
  assert_eq!((root.listener_count_of::<JobDoneSync>(), root.listener_count_of::<JobDoneAsync>()), (0, 0));
}

#[tokio::test]
async fn wait_for_when_and_wait_for_async_when_predicate_panic_cleanup() {
  let root = Context::new();
  let sync_waiter = root.wait_for_when::<JobDoneSync, _>(
    |p| {
      assert!(p.0 != 2, "sync-pred-boom");
      p.0 == 3
    },
    EventOptions::default(),
    None,
  );
  root.emit::<JobDoneSync>(&(1, "skip".into())).unwrap();
  assert_eq!(root.listener_count_of::<JobDoneSync>(), 1);
  let err = root.emit::<JobDoneSync>(&(2, "boom".into())).unwrap_err();
  assert!(err.errors.len() == 1 && err.errors[0].contains("sync-pred-boom") && root.listener_count_of::<JobDoneSync>() == 0);
  assert_eq!(sync_waiter.await, Err(CoreError::Disposed));
  root.emit::<JobDoneSync>(&(2, "clean".into())).unwrap();
  let sync_waiter2 = root.wait_for_when::<JobDoneSync, _>(|p| p.0 == 3, EventOptions::default(), None);
  root.emit::<JobDoneSync>(&(3, "ok".into())).unwrap();
  assert_eq!((sync_waiter2.await.unwrap(), root.listener_count_of::<JobDoneSync>()), ((3, "ok".into()), 0));

  let async_waiter = root.wait_for_async_when::<JobDoneAsync, _>(
    |p| {
      assert!(p.0 != 20, "async-pred-boom");
      p.0 == 30
    },
    EventOptions::default(),
    None,
  );
  root.emit_async::<JobDoneAsync>(Arc::new((10, "skip".into()))).await.unwrap();
  assert_eq!(root.listener_count_of::<JobDoneAsync>(), 1);
  let aerr = root.emit_async::<JobDoneAsync>(Arc::new((20, "boom".into()))).await.unwrap_err();
  assert!(aerr.errors.len() == 1 && aerr.errors[0].contains("async-pred-boom") && root.listener_count_of::<JobDoneAsync>() == 0);
  assert_eq!(async_waiter.await, Err(CoreError::Disposed));
  root.emit_async::<JobDoneAsync>(Arc::new((20, "clean".into()))).await.unwrap();
  let async_waiter2 = root.wait_for_async_when::<JobDoneAsync, _>(|p| p.0 == 30, EventOptions::default(), None);
  root.emit_async::<JobDoneAsync>(Arc::new((30, "ok".into()))).await.unwrap();
  assert_eq!(((*async_waiter2.await.unwrap()).clone(), root.listener_count_of::<JobDoneAsync>()), ((30, "ok".into()), 0));

  let (done, start) = (Arc::new(AtomicBool::new(false)), Arc::new(Barrier::new(2)));
  let (emit_ctx, emit_done, emit_start) = (root.clone(), Arc::clone(&done), Arc::clone(&start));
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
  let (should_fail, disp_target, wild_hits, async_wild_hits, once_hits) = (Arc::new(AtomicBool::new(true)), Arc::new(Mutex::new(None::<Disposable>)), cnt_new(), cnt_new(), cnt_new());

  let _before = on_mut_async_push!(root, MutAsyncEv, "before", opt_pl(-10, "before-ok"));
  let (sf, dt) = (Arc::clone(&should_fail), Arc::clone(&disp_target));
  let _failing = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let (sf, dt) = (Arc::clone(&sf), Arc::clone(&dt));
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
      opt_pl(-5, "failing"),
    )
    .unwrap();
  let _oos = child.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(0, "oos-after")).unwrap();
  *disp_target.lock().unwrap() = Some(root.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(5, "dead-after")).unwrap());
  let (wh, awh, oh) = (Arc::clone(&wild_hits), Arc::clone(&async_wild_hits), Arc::clone(&once_hits));
  let _wild = root
    .on_pattern(
      "test/*",
      move |_| {
        wh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(10, "wild-after"),
    )
    .unwrap();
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
      opt_pl(12, "async-wild-after"),
    )
    .unwrap();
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
      opt_pl(15, "once-after"),
    )
    .unwrap();
  let _regular = on_mut_async_push!(root, MutAsyncEv, "regular-ran", opt_pl(20, "regular-after"));

  let (out, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out.is_none() && rep.has_errors() && rep.stopped_by.is_none() && !rep.is_propagation_stopped() && called_labels(&rep) == vec![Some("before-ok"), Some("failing")]);
  assert!(rep.called[0].error.is_none() && rep.called[1].error.as_deref().is_some_and(|e| e.contains("mut-async-boom")));
  assert_eq!(
    skipped_pairs(&rep),
    vec![
      (Some("oos-after"), SkipReason::OutOfScope),
      (Some("dead-after"), SkipReason::AlreadyFiredOrDisposed),
      (Some("wild-after"), SkipReason::PriorError),
      (Some("once-after"), SkipReason::PriorError),
      (Some("regular-after"), SkipReason::PriorError)
    ]
  );
  assert_eq!((wild_hits.load(Ordering::SeqCst), async_wild_hits.load(Ordering::SeqCst), once_hits.load(Ordering::SeqCst), postcard_roundtrip(&rep)), (0, 0, 0, rep));

  should_fail.store(false, Ordering::SeqCst);
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert_eq!(out2, Some(vec!["before".into(), "failing-recovered".into(), "once-ran".into(), "regular-ran".into()]));
  assert!(!rep2.has_errors() && rep2.stopped_by.is_none() && called_labels(&rep2) == vec![Some("before-ok"), Some("failing"), Some("wild-after"), Some("once-after"), Some("regular-after")]);
  assert_eq!(
    (skipped_pairs(&rep2), wild_hits.load(Ordering::SeqCst), async_wild_hits.load(Ordering::SeqCst), once_hits.load(Ordering::SeqCst)),
    (vec![(Some("oos-after"), SkipReason::OutOfScope)], 1, 0, 1)
  );
}

#[tokio::test]
async fn concurrent_wildcard_epoch_monotonicity() {
  for round in 0..16 {
    let root = Context::new();
    let _exact = (root.on_default::<Ping, _>(|_| Ok(())).unwrap(), root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap(), root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap());
    let (sentinel_sync, sentinel_async, barrier) = (cnt_new(), cnt_new(), Arc::new(Barrier::new(5)));
    let handles: Vec<_> = (0..4)
      .map(|_| {
        let (ctx, b) = (root.clone(), Arc::clone(&barrier));
        std::thread::spawn(move || {
          b.wait();
          for i in 0..48 {
            ctx.emit::<Ping>(&i).unwrap();
            let mut buf = Vec::new();
            ctx.emit_mut::<MutSyncEv>(&mut buf).unwrap();
            let _ = ctx.emit_traced::<Ping>(&i);
          }
        })
      })
      .collect();
    let (ctx_w, b_w, ss, sa) = (root.clone(), Arc::clone(&barrier), Arc::clone(&sentinel_sync), Arc::clone(&sentinel_async));
    let writer = std::thread::spawn(move || {
      b_w.wait();
      for _ in 0..16 {
        ctx_w.on_pattern_default("test/*", |_| Ok(())).unwrap().dispose_sync().unwrap();
        ctx_w.on_pattern_async_default("test/*", |_| async { Ok(()) }).unwrap().dispose_sync().unwrap();
      }
      (
        ctx_w
          .on_pattern(
            "test/*",
            move |_| {
              ss.fetch_add(1, Ordering::SeqCst);
              Ok(())
            },
            opt_l("sentinel"),
          )
          .unwrap(),
        ctx_w
          .on_pattern_async(
            "test/*",
            move |_| {
              let sa = Arc::clone(&sa);
              async move {
                sa.fetch_add(1, Ordering::SeqCst);
                Ok(())
              }
            },
            opt_l("sentinel-async"),
          )
          .unwrap(),
      )
    });
    for h in handles {
      h.join().unwrap();
    }
    let (_d_sent_sync, _d_sent_async) = writer.join().unwrap();

    sentinel_sync.store(0, Ordering::SeqCst);
    root.emit::<Ping>(&round).unwrap();
    assert_eq!(sentinel_sync.load(Ordering::SeqCst), 1, "emit missed sentinel wildcard in round {round}");
    let mut buf = Vec::new();
    root.emit_mut::<MutSyncEv>(&mut buf).unwrap();
    assert_eq!(sentinel_sync.load(Ordering::SeqCst), 2, "emit_mut missed sentinel wildcard in round {round}");
    assert!(root.emit_traced::<Ping>(&round).called.iter().any(|c| c.label.as_deref() == Some("sentinel")) && sentinel_sync.load(Ordering::SeqCst) == 3);
    sentinel_async.store(0, Ordering::SeqCst);
    root.emit_async::<AsyncEv>(Arc::new(round)).await.unwrap();
    assert_eq!(sentinel_async.load(Ordering::SeqCst), 1, "emit_async missed sentinel wildcard in round {round}");
  }
}

#[test]
fn fast_slice_stop_propagation_before_panic_halts_subsequent_listeners() {
  let (root, second_runs) = (Context::new(), cnt_new());
  let _l1 = root
    .on_mut_default::<MutSyncEv, _>(|p, c| {
      p.push("first-before-panic".into());
      c.stop_propagation();
      panic!("stop-then-panic");
    })
    .unwrap();
  let s2 = Arc::clone(&second_runs);
  let _l2 = root
    .on_mut_default::<MutSyncEv, _>(move |p, _| {
      s2.fetch_add(1, Ordering::SeqCst);
      p.push("second-should-not-run".into());
      Ok(())
    })
    .unwrap();

  let mut payload = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload).unwrap_err().errors.iter().any(|e| e.contains("stop-then-panic")));
  assert!(payload == vec!["first-before-panic"] && second_runs.load(Ordering::SeqCst) == 0);
  let _unrelated = root.on_pattern_default("unrelated/*", |_| Ok(())).unwrap();
  let mut payload_refresh = Vec::new();
  assert!(root.emit_mut::<MutSyncEv>(&mut payload_refresh).unwrap_err().errors.iter().any(|e| e.contains("stop-then-panic")));
  assert!(payload_refresh == vec!["first-before-panic"] && second_runs.load(Ordering::SeqCst) == 0);

  let (root2, ran_after_mut, ran_after_sync) = (Context::new(), cnt_new(), cnt_new());
  let _m1 = root2
    .on_mut_default::<MutSyncEv, _>(|p, _| {
      p.push("mut-panicker".into());
      panic!("mut-panic-continue");
    })
    .unwrap();
  let ram = Arc::clone(&ran_after_mut);
  let _m2 = root2
    .on_mut_default::<MutSyncEv, _>(move |p, _| {
      ram.fetch_add(1, Ordering::SeqCst);
      p.push("mut-after".into());
      Ok(())
    })
    .unwrap();
  let mut p2 = Vec::new();
  assert!(root2.emit_mut::<MutSyncEv>(&mut p2).unwrap_err().errors.iter().any(|e| e.contains("mut-panic-continue")));
  assert!(p2 == vec!["mut-panicker", "mut-after"] && ran_after_mut.load(Ordering::SeqCst) == 1);

  let _s1 = root2.on_default::<Ping, _>(|_| panic!("sync-panic-continue")).unwrap();
  let _s2 = on_cnt!(root2, Ping, ran_after_sync, EventOptions::default());
  assert!(root2.emit::<Ping>(&1).unwrap_err().errors.iter().any(|e| e.contains("sync-panic-continue")) && ran_after_sync.load(Ordering::SeqCst) == 1);
  let _unrelated2 = root2.on_pattern_default("unrelated/*", |_| Ok(())).unwrap();
  assert!(root2.emit::<Ping>(&2).unwrap_err().errors.iter().any(|e| e.contains("sync-panic-continue")) && ran_after_sync.load(Ordering::SeqCst) == 2);
}

#[tokio::test]
async fn lazy_emit_with_filters_by_caller_scope() {
  let root = Context::new();
  let (parent, sibling) = (root.with_child_scope(), root.with_child_scope());
  let child = parent.with_child_scope();
  let builds = cnt_new();
  let take_builds = || builds.swap(0, Ordering::SeqCst);
  let try_mut = |ctx: &Context| {
    let b = Arc::clone(&builds);
    ctx
      .emit_mut_with::<MutSyncEv>(move || {
        b.fetch_add(1, Ordering::SeqCst);
        Vec::new()
      })
      .unwrap()
  };
  let try_ma = |ctx: &Context| {
    let (ctx, b) = (ctx.clone(), Arc::clone(&builds));
    async move {
      ctx
        .emit_mut_async_with::<MutAsyncEv>(move || {
          b.fetch_add(1, Ordering::SeqCst);
          Vec::new()
        })
        .await
        .unwrap()
    }
  };
  let try_a = |ctx: &Context, v: i32| {
    let (ctx, b) = (ctx.clone(), Arc::clone(&builds));
    async move {
      ctx
        .emit_async_with::<AsyncEv>(move || {
          b.fetch_add(1, Ordering::SeqCst);
          v
        })
        .await
        .unwrap()
    }
  };

  let d_sib = [
    on_mut_push!(sibling, MutSyncEv, "sib-mut", EventOptions::default()),
    on_mut_async_push!(sibling, MutAsyncEv, "sib-ma", EventOptions::default()),
    sibling.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap(),
  ];
  for emitter in [&root, &parent, &child] {
    assert!(try_mut(emitter).is_none() && try_ma(emitter).await.is_none());
    try_a(emitter, 1).await;
  }
  assert_eq!(take_builds(), 0);
  assert_eq!((try_mut(&sibling), try_ma(&sibling).await), (Some((vec!["sib-mut".into()], false)), Some((vec!["sib-ma".into()], false))));
  try_a(&sibling, 2).await;
  assert_eq!(take_builds(), 3);
  dispose_all(d_sib);
  assert!(try_mut(&sibling).is_none() && take_builds() == 0);

  let d_child_mut = child.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  assert!(try_mut(&parent).is_none() && try_mut(&root).is_none() && take_builds() == 0 && try_mut(&child).is_some() && take_builds() == 1);
  d_child_mut.dispose_sync().unwrap();

  let d_parent_mut = parent.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  assert!(try_mut(&sibling).is_none() && try_mut(&root).is_none() && take_builds() == 0 && try_mut(&child).is_some() && take_builds() == 1);
  d_parent_mut.dispose_sync().unwrap();

  let d_root_mut = root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  assert!(try_mut(&child).is_some() && take_builds() == 1);
  d_root_mut.dispose_sync().unwrap();

  let d_global_mut = sibling.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::global()).unwrap();
  assert!(try_mut(&child).is_some() && take_builds() == 1);
  d_global_mut.dispose_sync().unwrap();

  let _d_once = child.once_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  assert!(try_mut(&child).is_some() && take_builds() == 1 && try_mut(&child).is_none() && take_builds() == 0);

  let d_wild_sib = sibling.on_pattern_default("test/*", |_| Ok(())).unwrap();
  assert!(try_mut(&child).is_none() && try_ma(&child).await.is_none());
  try_a(&child, 3).await;
  assert_eq!(take_builds(), 0);
  assert!(try_mut(&sibling).is_some() && try_ma(&sibling).await.is_some());
  try_a(&sibling, 4).await;
  assert_eq!(take_builds(), 3);
  d_wild_sib.dispose_sync().unwrap();

  let d_wild_global = sibling.on_pattern("test/*", |_| Ok(()), EventOptions::global()).unwrap();
  assert!(try_mut(&child).is_some() && take_builds() == 1);
  d_wild_global.dispose_sync().unwrap();

  let d_awild_sib = sibling.on_pattern_async_default("test/*", |_| async { Ok(()) }).unwrap();
  assert!(try_mut(&sibling).is_none() && try_ma(&sibling).await.is_none());
  try_a(&child, 5).await;
  assert_eq!(take_builds(), 0);
  try_a(&sibling, 6).await;
  assert_eq!(take_builds(), 1);
  d_awild_sib.dispose_sync().unwrap();
}

#[tokio::test]
async fn mut_async_sync_wildcard_priority_and_fast_path_recovery() {
  let (root, log) = (Context::new(), log_new::<String>());
  let child = root.with_child_scope();
  let (l1, l2) = (Arc::clone(&log), Arc::clone(&log));
  let _d_first = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let l = Arc::clone(&l1);
        async move {
          l.lock().unwrap().push("exact:-10".into());
          p.push("exact:-10".into());
          Ok((p, c))
        }
      },
      opt_p(-10),
    )
    .unwrap();
  let _d_last = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let l = Arc::clone(&l2);
        async move {
          l.lock().unwrap().push("exact:+10".into());
          p.push("exact:+10".into());
          Ok((p, c))
        }
      },
      opt_p(10),
    )
    .unwrap();

  assert_eq!(root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap(), (vec!["exact:-10".into(), "exact:+10".into()], false));

  let (lw_pre, lw_mid, lw_post, lw_async) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
  let d_w_pre = root
    .on_pattern(
      "test/*",
      move |ev| {
        lw_pre.lock().unwrap().push(format!("wild:-20:{}", ev.downcast_payload::<Vec<String>>().unwrap().len()));
        Ok(())
      },
      opt_p(-20),
    )
    .unwrap();
  let d_w_mid = root
    .on_any(
      move |ev| {
        lw_mid.lock().unwrap().push(format!("wild:0:{}", ev.downcast_payload::<Vec<String>>().unwrap().join(",")));
        Ok(())
      },
      opt_p(0),
    )
    .unwrap();
  let d_w_post = root
    .on_pattern(
      "test/*",
      move |ev| {
        lw_post.lock().unwrap().push(format!("wild:+20:{}", ev.downcast_payload::<Vec<String>>().unwrap().len()));
        Ok(())
      },
      opt_p(20),
    )
    .unwrap();
  let d_w_child = on_pat_push!(child, "test/*", log, "child-wild:-30".into(), opt_p(-30));
  let d_w_async = root
    .on_pattern_async(
      "test/*",
      move |_| {
        let l = Arc::clone(&lw_async);
        async move {
          l.lock().unwrap().push("async-wild".into());
          Ok(())
        }
      },
      opt_p(-50),
    )
    .unwrap();

  log.lock().unwrap().clear();
  assert_eq!(root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap(), (vec!["exact:-10".into(), "exact:+10".into()], false));
  assert_eq!(log_take(&log), vec!["wild:-20:0", "exact:-10", "wild:0:exact:-10", "exact:+10", "wild:+20:2"]);
  assert_eq!(child.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap().0, vec!["exact:-10", "exact:+10"]);
  assert_eq!(log_take(&log), vec!["child-wild:-30", "wild:-20:0", "exact:-10", "wild:0:exact:-10", "exact:+10", "wild:+20:2"]);

  dispose_all([d_w_pre, d_w_mid, d_w_post, d_w_child]);
  for _ in 0..8 {
    assert_eq!(root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap(), (vec!["exact:-10".into(), "exact:+10".into()], false));
    assert_eq!(log_take(&log), vec!["exact:-10", "exact:+10"]);
  }

  let disp_slot = Arc::new(Mutex::new(None::<Disposable>));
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
      opt_p(0),
    )
    .unwrap();
  *disp_slot.lock().unwrap() = Some(on_mut_async_push!(root, MutAsyncEv, "extra:5", opt_p(5)));
  root.on_pattern_default("test/*", |_| Ok(())).unwrap().dispose_sync().unwrap();
  assert_eq!(root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap(), (vec!["exact:-10".into(), "stopper:0".into()], true));
  dispose_all([d_stop, d_w_async]);
}

#[tokio::test]
async fn traced_mut_async_sync_wildcard_error_matches_untraced_parity() {
  let root = Context::new();
  let child = root.with_child_scope();
  let (should_fail, once_hits, regular_hits, lower_wild_hits, once_any_hits, async_wild_hits) = (Arc::new(AtomicBool::new(true)), cnt_new(), cnt_new(), cnt_new(), cnt_new(), cnt_new());

  let sf = Arc::clone(&should_fail);
  let _wild_fail = root.on_pattern("test/*", move |_| if sf.load(Ordering::SeqCst) { Err(CoreError::custom("wild-boom")) } else { Ok(()) }, opt_pl(-10, "wild-fail")).unwrap();
  let _oos = child.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(0, "oos-after")).unwrap();
  let disp_target = Arc::new(Mutex::new(Some(root.on_mut_async::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }, opt_pl(2, "dead-after")).unwrap())));
  let dt = Arc::clone(&disp_target);
  let _pre = root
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
      opt_pl(-20, "pre-ok"),
    )
    .unwrap();
  let (awh, oh, rh, lwh, oah) = (Arc::clone(&async_wild_hits), Arc::clone(&once_hits), Arc::clone(&regular_hits), Arc::clone(&lower_wild_hits), Arc::clone(&once_any_hits));
  let _aw = root
    .on_pattern_async(
      "test/*",
      move |_| {
        let awh = Arc::clone(&awh);
        async move {
          awh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        }
      },
      opt_pl(4, "async-wild-after"),
    )
    .unwrap();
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
      opt_pl(5, "once-after"),
    )
    .unwrap();
  let _reg = root
    .on_mut_async::<MutAsyncEv, _, _>(
      move |mut p, c| {
        let rh = Arc::clone(&rh);
        async move {
          rh.fetch_add(1, Ordering::SeqCst);
          p.push("regular-ran".into());
          Ok((p, c))
        }
      },
      opt_pl(10, "regular-after"),
    )
    .unwrap();
  let _lw = root
    .on_pattern(
      "test/*",
      move |_| {
        lwh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(15, "wild-after"),
    )
    .unwrap();
  let _oa = root
    .once_any(
      move |_| {
        oah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(16, "once-any-after"),
    )
    .unwrap();

  let (out_traced, rep) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(
    out_traced.is_none()
      && rep.has_errors()
      && rep.stopped_by.is_none()
      && called_labels(&rep) == vec![Some("pre-ok"), Some("wild-fail")]
      && rep.called[0].error.is_none()
      && rep.called[1].error.as_deref().is_some_and(|e| e.contains("wild-boom"))
  );
  assert_eq!(
    skipped_pairs(&rep),
    vec![
      (Some("oos-after"), SkipReason::OutOfScope),
      (Some("dead-after"), SkipReason::AlreadyFiredOrDisposed),
      (Some("once-after"), SkipReason::PriorError),
      (Some("regular-after"), SkipReason::PriorError),
      (Some("wild-after"), SkipReason::PriorError),
      (Some("once-any-after"), SkipReason::PriorError)
    ]
  );
  assert_eq!(
    (once_hits.load(Ordering::SeqCst), regular_hits.load(Ordering::SeqCst), lower_wild_hits.load(Ordering::SeqCst), once_any_hits.load(Ordering::SeqCst), async_wild_hits.load(Ordering::SeqCst)),
    (0, 0, 0, 0, 0)
  );

  assert!(root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap_err().to_string().contains("wild-boom"));
  assert_eq!((once_hits.load(Ordering::SeqCst), regular_hits.load(Ordering::SeqCst), lower_wild_hits.load(Ordering::SeqCst), once_any_hits.load(Ordering::SeqCst)), (0, 0, 0, 0));

  should_fail.store(false, Ordering::SeqCst);
  let (out2, rep2) = root.emit_mut_async_traced::<MutAsyncEv>(Vec::new()).await;
  assert!(out2 == Some(vec!["pre".into(), "once-ran".into(), "regular-ran".into()]) && !rep2.has_errors());
  assert_eq!(called_labels(&rep2), vec![Some("pre-ok"), Some("wild-fail"), Some("once-after"), Some("regular-after"), Some("wild-after"), Some("once-any-after")]);
  assert_eq!(skipped_pairs(&rep2), vec![(Some("oos-after"), SkipReason::OutOfScope)]);
  assert_eq!(
    (once_hits.load(Ordering::SeqCst), regular_hits.load(Ordering::SeqCst), lower_wild_hits.load(Ordering::SeqCst), once_any_hits.load(Ordering::SeqCst), async_wild_hits.load(Ordering::SeqCst)),
    (1, 1, 1, 1, 0)
  );
}

struct DropCounter(Arc<AtomicUsize>);
impl Drop for DropCounter {
  fn drop(&mut self) {
    self.0.fetch_add(1, Ordering::SeqCst);
  }
}

#[test]
fn cross_thread_emit_and_dispose_drops_listeners_before_worker_exit() {
  let (root, sync_drops, mut_drops) = (Context::new(), cnt_new(), cnt_new());
  let (sd, md) = (DropCounter(Arc::clone(&sync_drops)), DropCounter(Arc::clone(&mut_drops)));
  let d_sync = root
    .on_default::<Ping, _>(move |_| {
      let _ = &sd;
      Ok(())
    })
    .unwrap();
  let d_mut = root
    .on_mut_default::<MutSyncEv, _>(move |p, _| {
      let _ = &md;
      p.push("m".into());
      Ok(())
    })
    .unwrap();

  let (after_emit, allow_exit) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
  let (ctx, b1, b2) = (root.clone(), Arc::clone(&after_emit), Arc::clone(&allow_exit));
  let worker = std::thread::spawn(move || {
    ctx.emit::<Ping>(&1).unwrap();
    let mut v = Vec::new();
    ctx.emit_mut::<MutSyncEv>(&mut v).unwrap();
    drop(ctx);
    b1.wait();
    b2.wait();
  });
  after_emit.wait();
  dispose_all([d_sync, d_mut]);
  drop(root);
  assert_eq!((sync_drops.load(Ordering::SeqCst), mut_drops.load(Ordering::SeqCst)), (1, 1));
  allow_exit.wait();
  worker.join().unwrap();
}

#[test]
fn reentrant_self_dispose_inside_emit_and_emit_mut_drops_immediately() {
  let root = Context::new();
  let (sync_drops, sync_disp) = (cnt_new(), Arc::new(Mutex::new(None::<Disposable>)));
  let (sd_slot, sd_drop) = (Arc::clone(&sync_disp), DropCounter(Arc::clone(&sync_drops)));
  *sync_disp.lock().unwrap() = Some(
    root
      .on_default::<Ping, _>(move |_| {
        let _ = &sd_drop;
        if let Some(d) = sd_slot.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      })
      .unwrap(),
  );
  root.emit::<Ping>(&42).unwrap();
  assert_eq!(sync_drops.load(Ordering::SeqCst), 1);

  let (mut_drops, mut_disp) = (cnt_new(), Arc::new(Mutex::new(None::<Disposable>)));
  let (md_slot, md_drop) = (Arc::clone(&mut_disp), DropCounter(Arc::clone(&mut_drops)));
  *mut_disp.lock().unwrap() = Some(
    root
      .on_mut_default::<MutSyncEv, _>(move |p, _| {
        let _ = &md_drop;
        p.push("self".into());
        if let Some(d) = md_slot.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      })
      .unwrap(),
  );
  let mut payload = Vec::new();
  root.emit_mut::<MutSyncEv>(&mut payload).unwrap();
  assert!(payload == vec!["self"] && mut_drops.load(Ordering::SeqCst) == 1 && !root.has_any_hooks());
}

#[tokio::test]
async fn context_capturing_exact_and_wildcard_listeners_drop_immediately() {
  let ctx_drop_sentinel = |root: &Context, drops: &Arc<AtomicUsize>| {
    let cd = DropCounter(Arc::clone(drops));
    root
      .effect(
        move || {
          Ok(cordis_core::EffectOutput::sync(move || {
            let _ = &cd;
            Ok(())
          }))
        },
        None,
      )
      .unwrap()
  };

  let (exact_ld, exact_cd) = (cnt_new(), cnt_new());
  {
    let root = Context::new();
    let _sentinel = ctx_drop_sentinel(&root, &exact_cd);
    let (captured_ctx, ld) = (root.clone(), DropCounter(Arc::clone(&exact_ld)));
    let d = root
      .on::<Ping, _>(
        move |_| {
          let _ = (&captured_ctx, &ld);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap();
    root.emit::<Ping>(&1).unwrap();
    d.dispose_sync().unwrap();
    assert_eq!(exact_ld.load(Ordering::SeqCst), 1);
  }
  assert_eq!(exact_cd.load(Ordering::SeqCst), 1);

  let (wild_ld, wild_cd) = (cnt_new(), cnt_new());
  {
    let root = Context::new();
    let _sentinel = ctx_drop_sentinel(&root, &wild_cd);
    let d_exact_sync = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
    let d_exact_async = root.on_async::<AsyncEv, _, _>(|_| async { Ok(()) }, EventOptions::default()).unwrap();
    let (captured_ctx, wd) = (root.clone(), DropCounter(Arc::clone(&wild_ld)));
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
    root.emit::<Ping>(&7).unwrap();
    root.emit_async::<AsyncEv>(Arc::new(7)).await.unwrap();
    d_wild.dispose_sync().unwrap();
    assert_eq!(wild_ld.load(Ordering::SeqCst), 1);
    dispose_all([d_exact_sync, d_exact_async]);
  }
  assert_eq!(wild_cd.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fast_async_and_fast_cascade_paths_handle_errors_disposal_and_double_next() {
  let (root, seen) = (Context::new(), log_new::<i32>());
  let d1 = on_async_push!(root, AsyncEv, seen, |v| *v, EventOptions::default());
  root.emit_async::<AsyncEv>(Arc::new(10)).await.unwrap();
  assert_eq!(*seen.lock().unwrap(), vec![10]);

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
  let d3 = root.on_async_default::<AsyncEv, _, _>(|_| async move { panic!("async-panic") }).unwrap();
  let agg = root.emit_async::<AsyncEv>(Arc::new(20)).await.unwrap_err();
  assert!(agg.errors.len() == 2 && agg.errors[0].contains("async-err") && agg.errors[1].contains("async-panic"));
  assert_eq!(*seen.lock().unwrap(), vec![10, 20, 21]);
  dispose_all([d1, d2, d3]);

  cordis_core::event_key!(FastCascEv => "test/fast-cascade", AsyncCascadeMode, i32, i32);
  let child = root.with_child_scope();
  let _c1 = root.on_cascade_async_default::<FastCascEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) })).unwrap();
  let _c_child = child.on_cascade_async_default::<FastCascEv, _>(|_, next| Box::pin(async move { Ok(next().await? * 10) })).unwrap();
  assert_eq!(root.cascade_async::<FastCascEv, _>(Arc::new(5), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 6);
  assert_eq!(child.cascade_async::<FastCascEv, _>(Arc::new(5), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 15);

  let _c_dup = root
    .on_cascade_async_default::<FastCascEv, _>(|_, next| {
      Box::pin(async move {
        let _ = next().await?;
        next().await
      })
    })
    .unwrap();
  assert!(root.cascade_async::<FastCascEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(1)))).await.unwrap_err().to_string().contains("called multiple times"));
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
  let (root, log) = (Context::new(), log_new::<String>());
  for bad in ["", "user", "user.created", "user*", "*user", "a*b", "***", "user..*", ".*", "user.", "user.*.", "user.profile/updated.*", "http/*/v1:get", "a.b:*"] {
    assert_invalid_pattern(root.on_pattern_default(bad, |_| Ok(())), bad);
  }

  let reg = |pat: &str, tag: &'static str, prio: i32| root.on_pattern(pat, push_wildcard(tag, &log), opt_p(prio)).unwrap();
  let d_single_any = reg("*", "star", 90);
  let d_catch_all = reg("**", "dstar", 100);
  let d_user_single = reg("user.*", "u.*", -20);
  let d_user_multi = reg("user.**", "u.**", -10);
  let d_exact = on_push!(root, UserProfileUpdated, log, |v| format!("exact:user.profile.updated:{v}"), opt_p(-15));
  let mut rest = vec![
    d_single_any.clone(),
    d_catch_all.clone(),
    d_user_multi.clone(),
    reg("*.error", "*.err", -15),
    reg("**.error", "**.err", -5),
    reg("user.*.updated", "u.*.upd", -25),
    reg("app.**.ready", "app.**.rdy", -12),
    reg("foo.*.bar.*", "foo.*.bar.*", 0),
    reg("http/*/v1", "http/*/v1", 0),
    reg("auth:*:login", "auth:*:login", 0),
    reg("**.m.**", "**.m.**", 0),
    reg("a.**.**.**.b", "a.**.b", 0),
    d_exact,
  ];

  let names = root.event_names();
  for exp in ["*", "**", "*.error", "**.m.**", "**.error", "a.**.b", "app.**.ready", "auth:*:login", "foo.*.bar.*", "http/*/v1", "user.*", "user.**", "user.*.updated", UserProfileUpdated::NAME] {
    assert!(names.contains(&exp.to_owned()), "missing {exp} in {names:?}");
  }
  for pat in ["*", "**", "user.*", "user.**", "a.**.**.**.b", "a.**.b"] {
    assert_eq!(root.listener_count(pat), 1);
  }
  assert_eq!(root.listener_priority("user.*", &d_user_single), Some(-20));
  assert_eq!(root.listener_priority("user.*", &d_user_multi), None);
  assert_eq!(root.listener_priority("user.**", &d_user_multi), Some(-10));
  assert_eq!(root.listener_priority("user.**", &d_user_single), None);
  assert_eq!(root.listener_priority("*", &d_single_any), Some(90));
  assert_eq!(root.listener_priority("**", &d_catch_all), Some(100));
  assert!(root.listeners("user.*")[0].event == "user.*" && root.listeners("user.**")[0].event == "user.**");

  macro_rules! check {
    ($E:ty, $v:expr, $exp:expr) => {{
      root.emit::<$E>(&$v).unwrap();
      assert_eq!(log_take(&log), $exp);
    }};
  }
  check!(SingleSegPing, 1, vec!["star:ping:1", "dstar:ping:1"]);
  check!(UserCreated, 2, vec!["u.*:user.created:2", "u.**:user.created:2", "dstar:user.created:2"]);
  check!(UserProfileUpdated, 3, vec!["u.*.upd:user.profile.updated:3", "exact:user.profile.updated:3", "u.**:user.profile.updated:3", "dstar:user.profile.updated:3"]);
  check!(BareUser, 4, vec!["u.**:user:4", "star:user:4", "dstar:user:4"]);
  check!(BareError, 5, vec!["**.err:error:5", "star:error:5", "dstar:error:5"]);
  check!(AppError, 6, vec!["*.err:app.error:6", "**.err:app.error:6", "dstar:app.error:6"]);
  check!(DeepAppError, 7, vec!["**.err:a.b.error:7", "dstar:a.b.error:7"]);
  check!(HttpError, 8, vec!["dstar:http/error:8"]);
  check!(UserSlashCreated, 9, vec!["dstar:user/created:9"]);
  check!(UserColonCreated, 10, vec!["dstar:user:created:10"]);
  check!(AppReady, 11, vec!["app.**.rdy:app.ready:11", "dstar:app.ready:11"]);
  check!(AppDbReady, 12, vec!["app.**.rdy:app.db.ready:12", "dstar:app.db.ready:12"]);
  check!(AppDbPoolReady, 13, vec!["app.**.rdy:app.db.pool.ready:13", "dstar:app.db.pool.ready:13"]);
  check!(AppDbReadyExtra, 14, vec!["dstar:app.db.ready.extra:14"]);
  check!(FooXBarY, 15, vec!["foo.*.bar.*:foo.x.bar.y:15", "dstar:foo.x.bar.y:15"]);
  check!(FooXBarYZ, 16, vec!["dstar:foo.x.bar.y.z:16"]);
  check!(HttpApiV1, 17, vec!["http/*/v1:http/api/v1:17", "dstar:http/api/v1:17"]);
  check!(HttpDotApiV1, 18, vec!["dstar:http.api.v1:18"]);
  check!(AuthOauthLogin, 19, vec!["auth:*:login:auth:oauth:login:19", "dstar:auth:oauth:login:19"]);
  check!(AuthSlashOauthLogin, 20, vec!["dstar:auth/oauth/login:20"]);
  check!(DoubleM, 21, vec!["**.m.**:m.m:21", "dstar:m.m:21"]);
  check!(PathologicalEnd, 22, vec!["a.**.b:a.x.y.z.b:22", "dstar:a.x.y.z.b:22"]);

  d_user_single.dispose_sync().unwrap();
  assert!(root.listener_count("user.*") == 0 && root.listener_count("user.**") == 1);
  check!(UserCreated, 23, vec!["u.**:user.created:23", "dstar:user.created:23"]);

  dispose_all(rest.drain(..));
  assert!(root.event_names().is_empty() && !root.has_any_hooks());
}

#[tokio::test]
async fn segment_wildcard_trie_async_scopes_once_tracing_and_disposal() {
  let (root, log) = (Context::new(), log_new::<String>());
  let child = root.with_child_scope();
  let reg_a = |ctx: &Context, pat: &str, tag: &'static str, with_val: bool, once: bool, opts: EventOptions| {
    let l = Arc::clone(&log);
    let cb = move |ev: AsyncWildcardEvent| {
      let l = Arc::clone(&l);
      async move {
        let msg = if with_val { format!("{tag}:{}:{}", ev.name, ev.downcast_payload::<i32>().copied().unwrap_or(-1)) } else { format!("{tag}:{}", ev.name) };
        l.lock().unwrap().push(msg);
        Ok(())
      }
    };
    if once { ctx.once_pattern_async(pat, cb, opts).unwrap() } else { ctx.on_pattern_async(pat, cb, opts).unwrap() }
  };

  let d_order_single = reg_a(&root, "order.*", "order.*", false, false, opt_pl(-10, "order-single"));
  let d_order_multi = reg_a(&root, "order.**", "order.**", false, false, opt_pl(0, "order-multi"));
  let d_mid_once = reg_a(&root, "user.*.updated", "once-mid", true, true, opt_pl(-20, "once-mid"));
  let d_child_mid = reg_a(&child, "app.**.ready", "child-app", true, false, opt_pl(5, "child-app"));

  root.emit_async::<OrderDelayedOosAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&log), vec!["order.**:order.delayed.out_of_stock"]);

  root.emit_async::<UserProfileUpdatedAsync>(Arc::new(42)).await.unwrap();
  assert_eq!(log_take(&log), vec!["once-mid:user.profile.updated:42"]);
  assert!(root.listener_count("user.*.updated") == 0 && root.listener_priority("user.*.updated", &d_mid_once).is_none());
  root.emit_async::<UserProfileUpdatedAsync>(Arc::new(43)).await.unwrap();
  assert!(log.lock().unwrap().is_empty());

  let rep_root = root.emit_async_traced::<AppDbReadyAsync>(Arc::new(7)).await;
  assert!(rep_root.called.is_empty() && rep_root.skipped.len() == 1 && rep_root.skipped[0].reason == SkipReason::OutOfScope && rep_root.skipped[0].wildcard);

  let rep_child = child.emit_async_traced::<AppDbReadyAsync>(Arc::new(8)).await;
  assert!(rep_child.called.len() == 1 && rep_child.called[0].label.as_deref() == Some("child-app") && rep_child.called[0].wildcard);
  assert_eq!(log_take(&log), vec!["child-app:app.db.ready:8"]);

  let d_sync_mid = root.on_pattern("user.*.updated", |_| Ok(()), opt_pl(0, "sync-mid")).unwrap();
  let rep_sync = root.emit_traced::<UserProfileUpdated>(&9);
  assert!(rep_sync.called.len() == 1 && rep_sync.called[0].label.as_deref() == Some("sync-mid") && rep_sync.called[0].wildcard);

  dispose_all([d_order_single, d_order_multi, d_child_mid, d_sync_mid]);
  assert!(root.event_names().is_empty());
}

cordis_core::event_key!(DosNonMatchingEvent => "a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.b", i32);
cordis_core::event_key!(DosMatchingEvent => "a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.a.c", i32);
cordis_core::event_key!(OtherPing => "test/other-ping", i32);

#[test]
fn wildcard_backtracking_dos_protection_and_pattern_caps() {
  let (root, hits) = (Context::new(), cnt_new());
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

  root.emit::<DosNonMatchingEvent>(&1).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 0);

  root.emit::<DosMatchingEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 1);
  d.dispose_sync().unwrap();

  let max_multi_ok = (0..16).map(|_| "a.**").collect::<Vec<_>>().join(".");
  let d_ok = root.on_pattern(&max_multi_ok, |_| Ok(()), EventOptions::default()).unwrap();
  d_ok.dispose_sync().unwrap();

  let too_many_multi = (0..17).map(|_| "a.**").collect::<Vec<_>>().join(".");
  let too_many_segs = (0..65).map(|_| "a").collect::<Vec<_>>().join(".");
  let too_long = format!("a.{}.*", "x".repeat(520));
  for pat in [&too_many_multi, &too_many_segs, &too_long] {
    assert_invalid_pattern(root.on_pattern(pat, |_| Ok(()), EventOptions::default()), pat);
  }
}

#[test]
#[ignore]
fn wildcard_backtracking_dos_protection_latency_bench() {
  let (root, hits) = (Context::new(), cnt_new());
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
  d.dispose_sync().unwrap();
}

#[test]
fn traced_sync_skip_reason_parity_with_and_without_wildcards_or_once() {
  for mode in 0..3 {
    let root = Context::new();
    let child = root.with_child_scope();
    let _u1 = (mode == 1).then(|| root.on_pattern("unrelated.**", |_| Ok(()), EventOptions::default()).unwrap());
    let _u2 = (mode == 2).then(|| root.once::<Ping, _>(|_| Ok(()), opt_pl(50, "once")).unwrap());
    let d_child = child.on::<Ping, _>(|_| Ok(()), opt_pl(10, "child")).unwrap();
    let dc = d_child.clone();
    let _d_root = root
      .on::<Ping, _>(
        move |_| {
          dc.dispose_sync().unwrap();
          Ok(())
        },
        opt_pl(0, "root-disposer"),
      )
      .unwrap();
    let report = root.emit_traced::<Ping>(&42);
    let child_skip = report.skipped.iter().find(|s| s.label.as_deref() == Some("child")).expect("child listener should be in skipped");
    assert_eq!(child_skip.reason, SkipReason::OutOfScope, "mode {mode}: out-of-scope listener disposed by earlier listener must consistently report OutOfScope");
  }
}

#[tokio::test]
async fn listener_invocation_caps_zero_one_n_concurrent_reentrant_wildcard_and_async() {
  let root = Context::new();
  let reg_drop_cnt = |opts: EventOptions| {
    let (drops, fired) = (cnt_new(), cnt_new());
    let (flag, f) = (DropCounter(Arc::clone(&drops)), Arc::clone(&fired));
    let d = root
      .on::<Ping, _>(
        move |_| {
          let _ = &flag;
          f.fetch_add(1, Ordering::Relaxed);
          Ok(())
        },
        opts,
      )
      .unwrap();
    (d, drops, fired)
  };

  let (_d0, drops0, fired0) = reg_drop_cnt(EventOptions::max_calls(0));
  assert!(drops0.load(Ordering::SeqCst) == 1 && root.listener_count(Ping::NAME) == 0);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(fired0.load(Ordering::Relaxed), 0);

  let (_d1, drops1, fired1) = reg_drop_cnt(EventOptions::times(1));
  assert!(root.listeners(Ping::NAME)[0].once);
  for i in 1..=2 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert!(fired1.load(Ordering::Relaxed) == 1 && drops1.load(Ordering::SeqCst) == 1 && root.listener_count(Ping::NAME) == 0);

  let (_d3, drops3, fired3) = reg_drop_cnt(EventOptions::times(3));
  for i in 0..5 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert!(fired3.load(Ordering::Relaxed) == 3 && drops3.load(Ordering::SeqCst) == 1 && root.listener_count(Ping::NAME) == 0);

  let (wild_hits, async_hits) = (cnt_new(), cnt_new());
  let (wh, ah) = (Arc::clone(&wild_hits), Arc::clone(&async_hits));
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
  assert!(wild_hits.load(Ordering::Relaxed) == 2 && root.listener_count("test/**") == 0);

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
  assert!(async_hits.load(Ordering::Relaxed) == 2 && root.listener_count(AsyncEv::NAME) == 0);

  let reentrant_hits = cnt_new();
  let (rh, rc) = (Arc::clone(&reentrant_hits), root.clone());
  let _dr = root
    .on::<Ping, _>(
      move |v| {
        rh.fetch_add(1, Ordering::Relaxed);
        if *v < 10 {
          rc.emit::<Ping>(&(*v + 1)).unwrap();
        }
        Ok(())
      },
      EventOptions::times(3),
    )
    .unwrap();
  root.emit::<Ping>(&0).unwrap();
  assert!(reentrant_hits.load(Ordering::Relaxed) == 3 && root.listener_count(Ping::NAME) == 0);

  let mt_hits = cnt_new();
  let _dmt = on_cnt!(root, Ping, mt_hits, EventOptions::times(5));
  let bar = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|_| {
      let (r, b) = (root.clone(), Arc::clone(&bar));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..10 {
          r.emit::<Ping>(&i).unwrap();
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  assert!(mt_hits.load(Ordering::SeqCst) == 5 && root.listener_count(Ping::NAME) == 0);
}

#[tokio::test]
async fn listener_abort_signal_pre_aborted_live_abort_and_cleanup() {
  let root = Context::new();
  let ctrl_pre = AbortController::new();
  ctrl_pre.abort();
  let (drops_pre, fired_pre) = (cnt_new(), cnt_new());
  let (fp_flag, fp) = (DropCounter(Arc::clone(&drops_pre)), Arc::clone(&fired_pre));
  let _d_pre = root
    .on::<Ping, _>(
      move |_| {
        let _ = &fp_flag;
        fp.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::signal(ctrl_pre.signal()),
    )
    .unwrap();
  assert!(drops_pre.load(Ordering::SeqCst) == 1 && root.listener_count(Ping::NAME) == 0);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(fired_pre.load(Ordering::Relaxed), 0);

  let ctrl_live = AbortController::new();
  let sig_live = ctrl_live.signal();
  let (drops_live, hits_live) = (cnt_new(), cnt_new());
  let (fl1, hl1, fl2, hl2, fl3, hl3) =
    (DropCounter(Arc::clone(&drops_live)), Arc::clone(&hits_live), DropCounter(Arc::clone(&drops_live)), Arc::clone(&hits_live), DropCounter(Arc::clone(&drops_live)), Arc::clone(&hits_live));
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
  let _d_async = root
    .on_async::<AsyncEv, _, _>(
      move |_| {
        let _ = &fl3;
        let h = Arc::clone(&hl3);
        async move {
          h.fetch_add(1, Ordering::Relaxed);
          Ok(())
        }
      },
      EventOptions::signal(sig_live.clone()),
    )
    .unwrap();

  root.emit::<Ping>(&1).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert!(hits_live.load(Ordering::Relaxed) == 4 && drops_live.load(Ordering::SeqCst) == 0);

  ctrl_live.abort();
  assert!(drops_live.load(Ordering::SeqCst) == 3 && root.listener_count(Ping::NAME) == 0 && root.listener_count("test/**") == 0 && root.listener_count(AsyncEv::NAME) == 0);
  root.emit::<Ping>(&2).unwrap();
  root.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(hits_live.load(Ordering::Relaxed), 4);

  let ctrl_man = AbortController::new();
  let sig_man = ctrl_man.signal();
  let d_man = root.on::<Ping, _>(|_| Ok(()), EventOptions::signal(sig_man.clone())).unwrap();
  assert_eq!(sig_man.listener_count(), 1);
  d_man.dispose_sync().unwrap();
  assert_eq!(sig_man.listener_count(), 0);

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
  let bus_drops = cnt_new();
  {
    let (root, flag) = (Context::new(), DropCounter(Arc::clone(&bus_drops)));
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

  let self_drops = cnt_new();
  {
    let root = Context::new();
    let slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
    let (slot_c, flag) = (Arc::clone(&slot), DropCounter(Arc::clone(&self_drops)));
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

  let (ct_drops, root) = (cnt_new(), Context::new());
  let flag = DropCounter(Arc::clone(&ct_drops));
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

  let (b1, b2, b3) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
  let (b1w, b2w, b3w, rw) = (Arc::clone(&b1), Arc::clone(&b2), Arc::clone(&b3), root.clone());
  let worker = std::thread::spawn(move || {
    for i in 0..64 {
      rw.emit::<Ping>(&i).unwrap();
    }
    b1w.wait();
    b2w.wait();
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
  let (root, log) = (Context::new(), log_new::<String>());
  let d16 = root.on_pattern("s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.*", push_wildcard("p16", &log), EventOptions::default()).unwrap();
  let d18 = root.on_pattern("s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.*.**", push_wildcard("p18", &log), EventOptions::default()).unwrap();

  root.emit::<DeepTrie16>(&1).unwrap();
  root.emit::<DeepTrie18>(&2).unwrap();
  assert_eq!(log_take(&log), vec!["p16:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15:1", "p18:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17:2"]);

  d16.dispose_sync().unwrap();
  root.emit::<DeepTrie16>(&3).unwrap();
  root.emit::<DeepTrie18>(&4).unwrap();
  assert_eq!(log_take(&log), vec!["p18:s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17:4"]);

  d18.dispose_sync().unwrap();
  root.emit::<DeepTrie18>(&5).unwrap();
  assert!(log.lock().unwrap().is_empty());

  let patterns = ["*.b.c.d", "a.*.c.d", "a.b.*.d", "a.b.c.*", "*.*.c.d", "*.b.*.d", "*.b.c.*", "a.*.*.d", "a.*.c.*", "a.b.*.*", "**.d", "a.**.d", "**.c.**", "**.b.**"];
  let disps: Vec<_> = patterns
    .iter()
    .enumerate()
    .map(|(idx, pat)| {
      let l = Arc::clone(&log);
      root
        .on_pattern(
          pat,
          move |ev| {
            l.lock().unwrap().push(format!("{idx}:{}", ev.downcast_payload::<i32>().copied().unwrap_or(-1)));
            Ok(())
          },
          opt_p(idx as i32),
        )
        .unwrap()
    })
    .collect();
  root.emit::<SeenLeavesTopic>(&9).unwrap();
  assert_eq!(log_take(&log), (0..patterns.len()).map(|i| format!("{i}:9")).collect::<Vec<_>>());
  dispose_all(disps);
  root.emit::<SeenLeavesTopic>(&10).unwrap();
  assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn called_flags_heap_over_64_cascade_layers_and_double_next_rejection() {
  let (root, visited) = (Context::new(), log_new::<usize>());
  let disps: Vec<_> = (0..66usize)
    .map(|i| {
      let v = Arc::clone(&visited);
      root
        .on_cascade_async::<CascadeEv, _>(
          move |_, next| {
            let v = Arc::clone(&v);
            Box::pin(async move {
              v.lock().unwrap().push(i);
              next().await
            })
          },
          opt_p(i as i32),
        )
        .unwrap()
    })
    .collect();

  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("go".into()), || Box::pin(async { Ok("leaf".into()) })).await.unwrap(), "leaf");
  assert_eq!(*visited.lock().unwrap(), (0..66).collect::<Vec<_>>());

  let _d_dup = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        Box::pin(async move {
          let first = next().await?;
          let err = next().await.expect_err("second next() at index > 64 must fail");
          assert!(matches!(&err, CoreError::Custom(m) if m.contains("next() called multiple times")), "unexpected error: {err:?}");
          Ok(first)
        })
      },
      opt_p(66),
    )
    .unwrap();
  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("go".into()), || Box::pin(async { Ok("leaf2".into()) })).await.unwrap(), "leaf2");
  drop(disps);
}

#[test]
fn id_path_deep_over_4_nested_scopes_preserves_ancestry_and_sibling_isolation() {
  let root = Context::new();
  let s4 = root.with_child_scope().with_child_scope().with_child_scope().with_child_scope();
  let (s5, s5_sib) = (s4.with_child_scope(), s4.with_child_scope());
  let s6 = s5.with_child_scope();
  let hits = log_new::<&'static str>();
  let _ds = [
    on_push!(root, Ping, hits, "root", opt_p(0)),
    on_push!(s4, Ping, hits, "s4", opt_p(1)),
    on_push!(s5, Ping, hits, "s5", opt_p(2)),
    on_push!(s5_sib, Ping, hits, "s5_sib", opt_p(3)),
    on_push!(s6, Ping, hits, "s6", opt_p(4)),
  ];
  s6.emit::<Ping>(&1).unwrap();
  assert_eq!(log_take(&hits), vec!["root", "s4", "s5", "s6"]);
  s5_sib.emit::<Ping>(&2).unwrap();
  assert_eq!(log_take(&hits), vec!["root", "s4", "s5_sib"]);
  s4.emit::<Ping>(&3).unwrap();
  assert_eq!(log_take(&hits), vec!["root", "s4"]);
}

#[test]
fn work_item_1_iterative_visit_multi_deep_segments_and_seen_leaves_overflow() {
  let root = Context::new();
  let patterns = ["**.end", "a.**.end", "*.**.end", "a.*.**.end", "*.*.**.end", "a.a.**.end", "a.*.*.**.end", "*.a.**.end", "*.*.*.**.end", "a.a.a.**.end", "a.a.*.**.end", "a.*.a.**.end"];
  let disps: Vec<_> = patterns.iter().map(|pat| root.on_pattern_default(*pat, |_| Ok(())).unwrap()).collect();

  let deep_match = format!("{}end", "a.".repeat(24_999));
  let deep_miss = format!("{}miss", "a.".repeat(24_999));
  let root_t = root.clone();
  std::thread::Builder::new()
    .stack_size(512 * 1024)
    .spawn(move || {
      assert_eq!(root_t.listener_count(&deep_match), patterns.len());
      assert_eq!(root_t.listeners(&deep_match).len(), patterns.len());
      assert_eq!(root_t.listener_count(&deep_miss), 0);
    })
    .unwrap()
    .join()
    .unwrap();
  drop(disps);
}

#[test]
fn work_item_2_concurrent_wildcard_churn_never_skips_active_wildcard() {
  cordis_core::event_key!(PermWildOnly => "perm/wild/only", u64);
  cordis_core::event_key!(PermWithExact => "perm/with/exact", u64);

  let (root, wild_only_hits, wild_exact_hits, exact_hits) = (Context::new(), cnt_new(), cnt_new(), cnt_new());
  let (w1, w2) = (Arc::clone(&wild_only_hits), Arc::clone(&wild_exact_hits));
  let _d1 = root
    .on_pattern_default("perm/wild/*", move |_| {
      w1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let _d2 = root
    .on_pattern_default("perm/with/*", move |_| {
      w2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let _d3 = on_cnt!(root, PermWithExact, exact_hits, EventOptions::default());

  let (stop, start) = (Arc::new(AtomicBool::new(false)), Arc::new(Barrier::new(8)));
  let churners: Vec<_> = (0..4usize)
    .map(|t| {
      let (r, s, b) = (root.clone(), Arc::clone(&stop), Arc::clone(&start));
      std::thread::spawn(move || {
        b.wait();
        let mut i = 0usize;
        while !s.load(Ordering::Relaxed) {
          r.on_pattern_default(format!("churn-{t}-{}/*", i & 31), |_| Ok(())).unwrap().dispose_sync().unwrap();
          i = i.wrapping_add(1);
        }
      })
    })
    .collect();

  const EMITS_PER_THREAD: usize = 2_000;
  let emitters: Vec<_> = (0..4usize)
    .map(|_| {
      let (r, b) = (root.clone(), Arc::clone(&start));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..EMITS_PER_THREAD {
          r.emit::<PermWildOnly>(&(i as u64)).unwrap();
          r.emit::<PermWithExact>(&(i as u64)).unwrap();
        }
      })
    })
    .collect();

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

  for _ in 0..40 {
    let (root, calls) = (Context::new(), cnt_new());
    let _d = on_cnt!(root, Ping, calls, EventOptions::max_calls(BUDGET));
    let bar = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
      .map(|_| {
        let (r, b) = (root.clone(), Arc::clone(&bar));
        std::thread::spawn(move || {
          b.wait();
          for i in 0..10 {
            r.emit::<Ping>(&i).unwrap();
          }
        })
      })
      .collect();
    for h in handles {
      h.join().unwrap();
    }
    assert!(calls.load(Ordering::SeqCst) == BUDGET && root.listener_count_of::<Ping>() == 0 && !root.has_any_hooks());
  }

  for _ in 0..40 {
    let (root, calls) = (Context::new(), cnt_new());
    let disp = on_cnt!(root, Ping, calls, EventOptions::max_calls(4));
    let bar = Arc::new(Barrier::new(5));
    let mut handles: Vec<_> = (0..4)
      .map(|_| {
        let (r, b) = (root.clone(), Arc::clone(&bar));
        std::thread::spawn(move || {
          b.wait();
          for i in 0..4 {
            r.emit::<Ping>(&i).unwrap();
          }
        })
      })
      .collect();
    let b_disp = Arc::clone(&bar);
    handles.push(std::thread::spawn(move || {
      b_disp.wait();
      let _ = disp.dispose_sync();
    }));
    for h in handles {
      h.join().unwrap();
    }
    assert!(calls.load(Ordering::SeqCst) <= 4 && root.listener_count_of::<Ping>() == 0 && !root.has_any_hooks());
  }
}

#[tokio::test]
async fn work_item_4_cascade_async_sync_next_reentry_and_midflight_cancellation_cleanup() {
  let root = Context::new();
  let _d1 = root
    .on_cascade_async::<CascadeEv, _>(
      |p, next| {
        let fut = next();
        Box::pin(async move { Ok(format!("outer({p}:{})", fut.await?)) })
      },
      EventOptions::max_calls(1).with_priority(1),
    )
    .unwrap();
  let _d2 = root
    .on_cascade_async::<CascadeEv, _>(
      |_, next| {
        let fut = next();
        Box::pin(async move { Ok(format!("mid({})", fut.await?)) })
      },
      EventOptions::max_calls(1).with_priority(2),
    )
    .unwrap();
  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("req".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "outer(req:mid(core))");
  assert!(root.listener_count_of::<CascadeEv>() == 0 && !root.has_any_hooks());

  let (root2, ac) = (Context::new(), AbortController::new());
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
  let (etx_s, rrx_s) = (Arc::new(Mutex::new(Some(entered_tx))), Arc::new(Mutex::new(Some(release_rx))));
  let _d_cap = root2
    .on_cascade_async::<CascadeEv, _>(
      move |_, next| {
        let (etx, rrx) = (etx_s.lock().unwrap().take(), rrx_s.lock().unwrap().take());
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
    tokio::select! { _ = &mut fut => panic!("cascade should still be suspended"), _ = entered_rx => {} }
  }
  assert!(root2.listener_count_of::<CascadeEv>() == 0 && !root2.has_any_hooks());
}

#[test]
fn work_item_5_fast_slice_disposal_abort_tls_teardown_and_zero_worker_retention() {
  let (root, hits, ac) = (Context::new(), cnt_new(), AbortController::new());
  let _d = on_cnt!(root, Ping, hits, EventOptions::signal(ac.signal()));
  for i in 0..32 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 32);
  ac.abort();
  root.emit::<Ping>(&99).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 32);

  let (td_hits, td_root) = (cnt_new(), Context::new());
  let _d_td = on_cnt!(td_root, Ping, td_hits, EventOptions::default());
  struct EmitOnTlsDrop(Option<Context>);
  impl Drop for EmitOnTlsDrop {
    fn drop(&mut self) {
      if let Some(ctx) = self.0.take() {
        ctx.emit::<Ping>(&7).unwrap();
      }
    }
  }
  thread_local! { static TEARDOWN_EMITTER: std::cell::RefCell<EmitOnTlsDrop> = const { std::cell::RefCell::new(EmitOnTlsDrop(None)) }; }
  let td_r = td_root.clone();
  std::thread::spawn(move || {
    for i in 0..32 {
      td_r.emit::<Ping>(&i).unwrap();
    }
    TEARDOWN_EMITTER.with(|cell| cell.borrow_mut().0 = Some(td_r));
  })
  .join()
  .unwrap();
  assert_eq!(td_hits.load(Ordering::SeqCst), 33);

  let (drops, bus_root) = (cnt_new(), Context::new());
  let flag = DropCounter(Arc::clone(&drops));
  let disp = bus_root
    .on_default::<Ping, _>(move |_| {
      let _ = &flag;
      Ok(())
    })
    .unwrap();
  let (warmed, release) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
  let (w_root, w_warmed, w_rel) = (bus_root.clone(), Arc::clone(&warmed), Arc::clone(&release));
  let worker = std::thread::spawn(move || {
    for i in 0..64 {
      w_root.emit::<Ping>(&i).unwrap();
    }
    drop(w_root);
    w_warmed.wait();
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
  let (root, count) = (Context::new(), cnt_new());
  let c0 = Arc::clone(&count);
  let first = root
    .on_default::<Ping, _>(move |_| {
      c0.fetch_add(1000, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let rest: Vec<_> = (0..100).map(|i| on_cnt!(root, Ping, count, opt_p(if i < 50 { 0 } else { 1 }))).collect();
  first.dispose_sync().unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 100);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 100);
  drop(rest);

  let sync_panic_root = Context::new();
  let _ds = sync_panic_root.on_cascade_async_default::<CascadeEv, _>(|_, _| -> cordis_core::BoxFuture<'static, Result<String, CoreError>> { panic!("sync-cascade-boom") }).unwrap();
  let err_sync = sync_panic_root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap_err();
  assert!(matches!(err_sync, CoreError::Panic(m) if m.contains("sync-cascade-boom")));

  let async_panic_root = Context::new();
  let _da = async_panic_root.on_cascade_async_default::<CascadeEv, _>(|_, _| Box::pin(async move { panic!("async-cascade-boom") })).unwrap();
  let err_async = async_panic_root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("ok".into()) })).await.unwrap_err();
  assert!(matches!(err_async, CoreError::Panic(m) if m.contains("async-cascade-boom")));
}

#[tokio::test]
async fn work_item_7_async_parallel_lazy_claim_and_traced_mut_async_mismatch_prior_error() {
  let (root, ran_second) = (Context::new(), Arc::new(AtomicBool::new(false)));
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
      opt_p(1),
    )
    .unwrap();
  let r2 = Arc::clone(&ran_second);
  *second_disp.lock().unwrap() = Some(
    root
      .once_async::<AsyncEv, _, _>(
        move |_| {
          let r2 = Arc::clone(&r2);
          async move {
            r2.store(true, Ordering::SeqCst);
            Ok(())
          }
        },
        opt_p(2),
      )
      .unwrap(),
  );
  root.emit_async_parallel::<AsyncEv>(Arc::new(1), 1).await.unwrap();
  assert!(!ran_second.load(Ordering::SeqCst), "disposed listener must not run in parallel slow path");

  let root_c = Context::new();
  let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
  let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
  let (etx_s, hrx_s) = (Arc::new(Mutex::new(Some(entered_tx))), Arc::new(Mutex::new(Some(hold_rx))));
  let _dc1 = root_c
    .once_async::<AsyncEv, _, _>(
      move |_| {
        let (etx, hrx) = (etx_s.lock().unwrap().take(), hrx_s.lock().unwrap().take());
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
      opt_p(1),
    )
    .unwrap();
  let second_count = cnt_new();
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
      opt_p(2),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root_c.emit_async_parallel::<AsyncEv>(Arc::new(1), 1));
    tokio::select! { _ = &mut fut => panic!("parallel emit should still be awaiting first listener"), _ = entered_rx => {} }
  }
  assert!(second_count.load(Ordering::SeqCst) == 0 && root_c.listener_count_of::<AsyncEv>() == 1);
  root_c.emit_async::<AsyncEv>(Arc::new(2)).await.unwrap();
  assert_eq!(second_count.load(Ordering::SeqCst), 1);

  cordis_core::event_key!(MutAsyncEdge => "test/mut-async-edge", MutAsyncMode, Vec<String>);
  cordis_core::event_key!(SyncWrongOnMutAsync => "test/mut-async-edge", SyncMode, Vec<String>);
  let (root_m, ran_after) = (Context::new(), Arc::new(AtomicBool::new(false)));
  let _bad = root_m.on::<SyncWrongOnMutAsync, _>(|_| Ok(()), opt_pl(1, "bad-sync")).unwrap();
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
      opt_pl(2, "good-after"),
    )
    .unwrap();

  let (out, report) = root_m.emit_mut_async_traced::<MutAsyncEdge>(Vec::new()).await;
  assert!(out.is_none() && !ran_after.load(Ordering::SeqCst) && report.called.len() == 1 && report.called[0].error.is_some());
  assert_eq!(skipped_pairs(&report), vec![(Some("good-after"), SkipReason::PriorError)]);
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

  let _d_sync = root.on::<TraceSyncEv, _>(|_| Ok(()), opt_l("sync-ok")).unwrap();
  let _d_oos = child.on::<TraceSyncEv, _>(|_| Ok(()), opt_l("child-oos")).unwrap();
  let _d_unused = root.on::<TraceUnusedEv, _>(|_| Ok(()), opt_l("never-called")).unwrap();
  let _d_mut1 = root
    .on_mut::<TraceMutEv, _>(
      |v, c| {
        *v += 1;
        c.stop_propagation();
        Ok(())
      },
      opt_pl(1, "mut-stopper"),
    )
    .unwrap();
  let _d_mut2 = root
    .on_mut::<TraceMutEv, _>(
      |v, _| {
        *v += 10;
        Ok(())
      },
      opt_pl(2, "mut-skipped"),
    )
    .unwrap();
  let _d_async = root.on_async::<TraceAsyncEv, _, _>(|_| async { Ok(()) }, opt_l("async-ok")).unwrap();
  let _d_ma = root.on_mut_async::<TraceMutAsyncEv, _, _>(|v, c| async move { Ok((v + 1, c)) }, opt_l("mut-async-ok")).unwrap();
  let _d_bail = root.on::<TraceBailEv, _>(|v| Ok(Some(*v * 2)), opt_l("bail-hit")).unwrap();
  let _d_abail = root.on_async::<TraceAsyncBailEv, _, _>(|v| async move { Ok(Some(*v * 3)) }, opt_l("abail-hit")).unwrap();
  let _d_casc = root.on_cascade_async::<TraceCascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), opt_l("casc-ok")).unwrap();

  root.emit::<TraceSyncEv>(&1).unwrap();
  assert!(root.event_trace_report().is_empty());

  let session: EventTraceSession = root.trace_events();
  assert!(root.is_event_tracing_enabled());

  root.emit::<TraceSyncEv>(&2).unwrap();
  root.emit::<TraceOrphanEv>(&3).unwrap();
  root.emit::<TraceOrphanEv>(&4).unwrap();
  let mut mv = 0;
  assert!(root.emit_mut::<TraceMutEv>(&mut mv).unwrap() && mv == 1);
  root.emit_async::<TraceAsyncEv>(Arc::new(5)).await.unwrap();
  root.emit_async_parallel::<TraceAsyncEv>(Arc::new(6), 2).await.unwrap();
  assert_eq!(root.emit_mut_async::<TraceMutAsyncEv>(7).await.unwrap().0, 8);
  assert_eq!(root.bail::<TraceBailEv, _>(&9).unwrap(), Some(18));
  assert_eq!(root.bail_async::<TraceAsyncBailEv, _>(Arc::new(9)).await.unwrap(), Some(27));
  assert_eq!(root.cascade_async::<TraceCascadeEv, _>(Arc::new(4), || Box::pin(async { Ok(10) })).await.unwrap(), 14);

  let report: EventTraceReport = session.finish();
  assert!(!root.is_event_tracing_enabled() && report.dispatch_count() == 10 && !report.has_errors() && report.has_orphaned_events());
  assert_eq!(report.orphaned_events, vec![TraceOrphanEv::NAME.to_owned()]);

  let called: Vec<&str> = report.called.iter().filter_map(|t| t.label.as_deref()).collect();
  for lbl in ["sync-ok", "mut-stopper", "async-ok", "mut-async-ok", "bail-hit", "abail-hit", "casc-ok"] {
    assert!(called.contains(&lbl));
  }
  assert!(report.skipped.iter().any(|s| s.label.as_deref() == Some("child-oos") && s.reason == SkipReason::OutOfScope));
  assert!(report.skipped.iter().any(|s| s.label.as_deref() == Some("mut-skipped") && s.reason == SkipReason::PropagationStopped));

  let not_called: Vec<&str> = report.not_called.iter().filter_map(|l| l.label.as_deref()).collect();
  for lbl in ["never-called", "child-oos", "mut-skipped"] {
    assert!(not_called.contains(&lbl));
  }
  assert!(!not_called.contains(&"sync-ok"));
  postcard_roundtrip(&report);

  root.set_event_tracing(true);
  assert!(root.is_event_tracing_enabled());
  root.emit::<TraceOrphanEv>(&1).unwrap();
  assert_eq!(root.event_trace_report().dispatch_count(), 1);
  {
    let nested = root.trace_events();
    root.emit::<TraceSyncEv>(&2).unwrap();
    assert_eq!(nested.report().dispatch_count(), 1);
  }
  assert!(root.is_event_tracing_enabled());
  root.set_event_tracing(false);
  assert!(!root.is_event_tracing_enabled() && root.event_trace_report().dispatch_count() == 2);
  root.clear_event_trace();
  assert!(root.event_trace_report().is_empty());
}

#[test]
fn wildcard_tls_cache_invalidation_priority_order_and_once_semantics() {
  cordis_core::event_key!(CacheEv => "cache/item", u32);
  let (root, log) = (Context::new(), log_new::<&'static str>());

  let d_exact = on_push!(root, CacheEv, log, "exact:0", opt_p(0));
  let _d_unrel = root.on_pattern_default("audit/**", |_| Ok(())).unwrap();
  for i in 0..8 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), vec!["exact:0"; 8]);

  let d_w_hi = on_pat_push!(root, "cache/*", log, "wild:+10", opt_p(10));
  let d_w_lo = on_pat_push!(root, "**", log, "wild:-5", opt_p(-5));
  for i in 0..5 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), ["wild:-5", "exact:0", "wild:+10"].repeat(5));

  let l_once = Arc::clone(&log);
  let _d_once = root
    .once_pattern(
      "cache/*",
      move |_| {
        l_once.lock().unwrap().push("once:-10");
        Ok(())
      },
      opt_p(-10),
    )
    .unwrap();
  root.emit::<CacheEv>(&1).unwrap();
  assert_eq!(log_take(&log), vec!["once:-10", "wild:-5", "exact:0", "wild:+10"]);
  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), ["wild:-5", "exact:0", "wild:+10"].repeat(4));

  d_exact.dispose_sync().unwrap();
  for i in 0..5 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), ["wild:-5", "wild:+10"].repeat(5));

  let d_exact2 = on_push!(root, CacheEv, log, "exact:-2", opt_p(-2));
  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), ["wild:-5", "exact:-2", "wild:+10"].repeat(4));

  dispose_all([d_w_lo, d_w_hi]);
  for i in 0..4 {
    root.emit::<CacheEv>(&i).unwrap();
  }
  assert_eq!(log_take(&log), vec!["exact:-2"; 4]);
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
    ($ctx:expr, $p:ident, $($s:ident),+ $(,)?) => {{ $(struct $s; impl EventKey for $s { const NAME: &'static str = concat!("dyn/", stringify!($p), "_", stringify!($s)); type Mode = SyncMode; type Payload = u32; type Output = (); } fire::<$s>($ctx);)+ }};
  }
  macro_rules! emit_80 { ($ctx:expr, $($p:ident),+ $(,)?) => {{ $(emit_5!($ctx, $p, S0, S1, S2, S3, S4);)+ }}; }

  let (root, hits, probe) = (Context::new(), cnt_new(), Arc::new(()));
  let (weak, h) = (Arc::downgrade(&probe), Arc::clone(&hits));
  let disp = root
    .on_pattern_default("dyn/*", move |_| {
      let _ = &probe;
      h.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  emit_80!(&root, P00, P01, P02, P03, P04, P05, P06, P07, P08, P09, P10, P11, P12, P13, P14, P15);
  assert_eq!(hits.load(Ordering::Relaxed), 160);
  disp.dispose_sync().unwrap();
  assert!(weak.upgrade().is_none(), "wildcard closure must drop immediately after dispose without emit");
}

#[test]
fn immediate_closure_drop_on_exact_and_wildcard_disposal_without_emit() {
  cordis_core::event_key!(DropEv => "drop/check", u32);
  let root = Context::new();

  let _keep_exact = root.on_default::<DropEv, _>(|_| Ok(())).unwrap();
  let (exact_probe, wild_probe) = (Arc::new(()), Arc::new(()));
  let (exact_weak, wild_weak) = (Arc::downgrade(&exact_probe), Arc::downgrade(&wild_probe));
  let d_exact = root
    .on_default::<DropEv, _>(move |_| {
      let _ = &exact_probe;
      Ok(())
    })
    .unwrap();
  let _keep_wild = root.on_pattern_default("other/*", |_| Ok(())).unwrap();
  let d_wild = root
    .on_pattern_default("drop/*", move |_| {
      let _ = &wild_probe;
      Ok(())
    })
    .unwrap();

  for i in 0..8 {
    root.emit::<DropEv>(&i).unwrap();
  }
  d_exact.dispose_sync().unwrap();
  assert!(exact_weak.upgrade().is_none());
  d_wild.dispose_sync().unwrap();
  assert!(wild_weak.upgrade().is_none());

  let (once_ep, once_wp) = (Arc::new(()), Arc::new(()));
  let (once_ew, once_ww) = (Arc::downgrade(&once_ep), Arc::downgrade(&once_wp));
  let _ = root
    .once_default::<DropEv, _>(move |_| {
      let _ = &once_ep;
      Ok(())
    })
    .unwrap();
  let _ = root
    .once_pattern_default("drop/*", move |_| {
      let _ = &once_wp;
      Ok(())
    })
    .unwrap();
  root.emit::<DropEv>(&99).unwrap();
  assert!(once_ew.upgrade().is_none() && once_ww.upgrade().is_none());
}

#[test]
fn bulk_500_exact_disposal_and_2000_distinct_wildcard_registrations() {
  cordis_core::event_key!(BulkEv => "bulk/shared", u32);
  cordis_core::event_key!(BulkWildFirst => "ns-0/hit", u32);
  cordis_core::event_key!(BulkWildLast => "ns-1999/hit", u32);

  let (root, hits) = (Context::new(), cnt_new());
  let (mut disps, mut weaks) = (Vec::with_capacity(500), Vec::with_capacity(500));
  for _ in 0..500 {
    let (probe, h) = (Arc::new(()), Arc::clone(&hits));
    weaks.push(Arc::downgrade(&probe));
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
  for (d, w) in disps.into_iter().zip(weaks) {
    d.dispose_sync().unwrap();
    assert!(w.upgrade().is_none());
  }
  hits.store(0, Ordering::Relaxed);
  root.emit::<BulkEv>(&2).unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 0);

  let wild_hits = cnt_new();
  let mut wdisps: Vec<_> = (0..2_000)
    .map(|i| {
      let h = Arc::clone(&wild_hits);
      root
        .on_pattern_default(format!("ns-{i}/*"), move |_| {
          h.fetch_add(1, Ordering::Relaxed);
          Ok(())
        })
        .unwrap()
    })
    .collect();
  root.emit::<BulkWildFirst>(&1).unwrap();
  root.emit::<BulkWildLast>(&1).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 2);

  dispose_all(wdisps.drain(..1_000));
  wild_hits.store(0, Ordering::Relaxed);
  root.emit::<BulkWildFirst>(&2).unwrap();
  root.emit::<BulkWildLast>(&2).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 1);

  dispose_all(wdisps);
  wild_hits.store(0, Ordering::Relaxed);
  root.emit::<BulkWildLast>(&3).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn wave7_concurrent_last_listener_removal_and_dirty_bit_stranding() {
  cordis_core::event_key!(RaceA => "w7/race-a", u32);
  cordis_core::event_key!(RaceB => "w7/race-b", u32);

  let (root, sibling_hits, probe) = (Context::new(), cnt_new(), Arc::new(()));
  let _keep_b = on_cnt!(root, RaceB, sibling_hits, EventOptions::default());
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
  assert!(weak.upgrade().is_none() && root.listener_count_of::<RaceA>() == 0);
  root.emit::<RaceB>(&2).unwrap();
  assert_eq!(sibling_hits.load(Ordering::Relaxed), 2);

  let (root, wild_hits) = (Context::new(), cnt_new());
  let wh = Arc::clone(&wild_hits);
  let _wild = root
    .on_pattern_default("w7/*", move |_| {
      wh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  let barrier = Arc::new(Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|tid| {
      let (ctx, b) = (root.clone(), Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        for i in 0..200u32 {
          let d = ctx.on_default::<RaceA, _>(|_| Ok(())).unwrap();
          ctx.emit::<RaceA>(&(i + tid as u32)).unwrap();
          d.dispose_sync().unwrap();
          ctx.emit::<RaceA>(&(i + tid as u32)).unwrap();
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(root.listener_count_of::<RaceA>(), 1);
  let before_wild = wild_hits.load(Ordering::SeqCst);
  root.emit::<RaceA>(&42).unwrap();
  assert_eq!(wild_hits.load(Ordering::SeqCst), before_wild + 1);

  let exact_hits = cnt_new();
  let d_final = on_cnt!(root, RaceA, exact_hits, EventOptions::default());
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

  root.set_event_tracing(true);
  for i in 0..5 {
    root.emit::<Ping>(&i).unwrap();
  }
  assert_eq!(root.event_trace_report().dispatch_count(), 3);
  root.set_event_tracing(false);

  root.set_event_trace_limit(64);
  let s_a = root.trace_events();
  root.emit::<Ping>(&1).unwrap();
  let s_b = root.trace_events();
  root.emit::<Ping>(&2).unwrap();
  assert!(s_a.report().dispatch_count() == 2 && s_b.report().dispatch_count() == 1);

  s_a.clear();
  assert!(s_a.report().dispatch_count() == 0 && s_b.report().dispatch_count() == 1);
  root.emit::<Ping>(&3).unwrap();
  assert!(s_a.report().dispatch_count() == 1 && s_b.report().dispatch_count() == 2);
  root.clear_event_trace();
  assert!(s_a.report().dispatch_count() == 1 && s_b.report().dispatch_count() == 2);
  drop((s_a, s_b));

  let (barrier, stop) = (Arc::new(Barrier::new(3)), Arc::new(AtomicBool::new(false)));
  let emitters: Vec<_> = (0..2)
    .map(|_| {
      let (ctx, b, st) = (root.clone(), Arc::clone(&barrier), Arc::clone(&stop));
      std::thread::spawn(move || {
        b.wait();
        while !st.load(Ordering::Relaxed) {
          let _ = ctx.emit::<Ping>(&7);
        }
      })
    })
    .collect();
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

  root.set_event_tracing(true);
  assert!(root.event_trace_report().is_empty(), "trace buffer must have zero leaked dispatches after sessions end");
  root.set_event_tracing(false);
}

#[tokio::test]
async fn wave7_bail_and_bail_async_prior_error_vs_propagation_stopped() {
  cordis_core::event_key!(BailMismatch => "test/bail", SyncMode, i32, Option<u64>);
  let root = Context::new();
  let session = root.trace_events();

  let d1 = root.on::<BailEv, _>(|_| Ok(Some("hit".into())), opt_p(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), opt_p(2)).unwrap();
  assert_eq!(root.bail::<BailEv, _>(&1).unwrap(), Some("hit".into()));
  let d = &session.report().dispatches[0];
  assert!(d.called.len() == 1 && d.called[0].event == "test/bail" && d.stopped_by.is_some());
  assert!(d.skipped.len() == 1 && d.skipped[0].event == "test/bail" && d.skipped[0].reason == SkipReason::PropagationStopped);
  dispose_all([d1, d2]);
  session.clear();

  let d1 = root.on::<BailEv, _>(|_| Err(CoreError::custom("boom")), opt_p(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), opt_p(2)).unwrap();
  assert!(root.bail::<BailEv, _>(&1).is_err());
  let rep = session.report();
  let d = &rep.dispatches[0];
  assert!(rep.has_errors() && d.stopped_by.is_none() && d.called.len() == 1 && d.called[0].error.is_some() && d.skipped[0].reason == SkipReason::PriorError);
  dispose_all([d1, d2]);
  session.clear();

  let d1 = root.on::<BailMismatch, _>(|_| Ok(Some(99)), opt_p(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), opt_p(2)).unwrap();
  assert!(root.bail::<BailEv, _>(&1).is_err());
  let rep = session.report();
  assert!(rep.has_errors() && rep.dispatches[0].skipped[0].reason == SkipReason::PriorError);
  dispose_all([d1, d2]);
  session.clear();

  let d1 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(Some(7)) }, opt_p(1)).unwrap();
  let d2 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(None) }, opt_p(2)).unwrap();
  assert_eq!(root.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.unwrap(), Some(7));
  let rep = session.report();
  assert!(rep.dispatches[0].stopped_by.is_some() && rep.dispatches[0].called[0].event == "test/async-bail" && rep.dispatches[0].skipped[0].reason == SkipReason::PropagationStopped);
  dispose_all([d1, d2]);
  session.clear();

  let d1 = root.on_async::<AsyncBailEv, _, _>(|_| async { Err(CoreError::custom("aboom")) }, opt_p(1)).unwrap();
  let d2 = root.on_async::<AsyncBailEv, _, _>(|_| async { Ok(None) }, opt_p(2)).unwrap();
  assert!(root.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.is_err());
  let rep = session.report();
  assert!(rep.has_errors() && rep.dispatches[0].stopped_by.is_none() && rep.dispatches[0].skipped[0].reason == SkipReason::PriorError);
  dispose_all([d1, d2]);
}

#[tokio::test]
async fn wave7_cascade_async_traced_order_skips_short_circuit_mismatch_and_panic_parity() {
  cordis_core::event_key!(CascadeMismatch => "test/cascade", AsyncCascadeMode, String, u64);

  let root = Context::new();
  let (child, session) = (root.with_child_scope(), root.trace_events());
  let _d_oos = child.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "oos")).unwrap();
  let _d1 = root.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("l1({})", next().await?)) }), opt_pl(2, "l1")).unwrap();
  let _d2 = root.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("l2({})", next().await?)) }), opt_pl(3, "l2")).unwrap();

  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "l1(l2(core))");
  let d = &session.report().dispatches[0];
  assert_eq!(called_labels(d), vec![Some("l1"), Some("l2")]);
  assert!(d.called[0].event == "test/cascade" && d.skipped[0].event == "test/cascade");
  assert_eq!(skipped_pairs(d), vec![(Some("oos"), SkipReason::OutOfScope)]);

  let root2 = Context::new();
  let s2 = root2.trace_events();
  let _sc1 = root2.on_cascade_async::<CascadeEv, _>(|_, _| Box::pin(async { Ok("short".into()) }), opt_pl(1, "sc1")).unwrap();
  let _sc2 = root2.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "sc2")).unwrap();
  assert_eq!(root2.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "short");
  let d2 = &s2.report().dispatches[0];
  assert!(d2.stopped_by.is_some() && d2.called.len() == 1);
  assert_eq!(skipped_pairs(d2), vec![(Some("sc2"), SkipReason::PropagationStopped)]);

  let root3 = Context::new();
  let s3 = root3.trace_events();
  let _mm = root3.on_cascade_async::<CascadeMismatch, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "mm")).unwrap();
  let _after = root3.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "after")).unwrap();
  assert!(root3.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.is_err());
  let r3 = s3.report();
  assert!(r3.has_errors() && r3.dispatches[0].called.len() == 1 && r3.dispatches[0].called[0].error.is_some() && r3.dispatches[0].skipped[0].reason == SkipReason::PriorError);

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
        opt_pl(1, "outer"),
      )
      .unwrap();
    let _inner = ctx.on_cascade_async::<CascadeEv, _>(|_, _| Box::pin(async move { panic!("inner-cascade-panic") }), opt_pl(2, "inner")).unwrap();
    let err = ctx.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap_err();
    assert!(matches!(err, CoreError::Panic(ref m) if m.contains("inner-cascade-panic")) && !outer_after_next.load(Ordering::SeqCst));
    if let Some(sess) = _sess {
      assert!(sess.report().has_errors());
    }
  }
}

#[tokio::test]
async fn wave7_traced_forwarding_lazy_emit_with_skips_and_symfony_parity() {
  cordis_core::event_key!(MutSyncEv => "w7/mut-sync", MutSyncMode, i32);
  cordis_core::event_key!(MutAsyncEv => "w7/mut-async", MutAsyncMode, i32);
  cordis_core::event_key!(ChildOnlyEv => "w7/child-only", i32);

  let root = Context::new();
  let (child, session) = (root.with_child_scope(), root.trace_events());
  let _d_root = root.on::<Ping, _>(|_| Ok(()), opt_l("root-ping")).unwrap();
  let _d_child = child.on::<Ping, _>(|_| Ok(()), opt_l("child-ping")).unwrap();
  let _d_ms = root.on_mut_default::<MutSyncEv, _>(|_, _| Ok(())).unwrap();
  let _d_as = root.on_async_default::<AsyncEv, _, _>(|_| async { Ok(()) }).unwrap();
  let _d_ma = root.on_mut_async_default::<MutAsyncEv, _, _>(|p, c| async move { Ok((p, c)) }).unwrap();

  assert_eq!(root.emit_traced::<Ping>(&1).called[0].event, "test/ping");
  let mut mv = 1;
  let _ = root.emit_mut_traced::<MutSyncEv>(&mut mv);
  let _ = root.emit_async_traced::<AsyncEv>(Arc::new(1)).await;
  let _ = root.emit_mut_async_traced::<MutAsyncEv>(1).await;
  assert_eq!(session.report().dispatch_count(), 4);
  session.clear();

  let _d_co = child.on::<ChildOnlyEv, _>(|_| Ok(()), opt_l("only-in-child")).unwrap();
  let factory_called = Arc::new(AtomicBool::new(false));
  let (fc1, fc2) = (Arc::clone(&factory_called), Arc::clone(&factory_called));
  root
    .emit_with::<ChildOnlyEv>(|| {
      fc1.store(true, Ordering::SeqCst);
      42
    })
    .unwrap();
  assert!(!factory_called.load(Ordering::SeqCst));
  let rep = session.report();
  assert!(rep.dispatch_count() == 1 && rep.dispatches[0].called.is_empty() && rep.dispatches[0].skipped[0].reason == SkipReason::OutOfScope && rep.dispatches[0].skipped[0].event == "w7/child-only");

  child
    .emit_with::<ChildOnlyEv>(|| {
      fc2.store(true, Ordering::SeqCst);
      42
    })
    .unwrap();
  assert!(factory_called.load(Ordering::SeqCst));

  let root_nc = session.report().not_called;
  assert!(!root_nc.iter().find(|l| l.label.as_deref() == Some("child-ping")).unwrap().matches_scope);
  assert!(root_nc.iter().find(|l| l.label.as_deref() == Some("root-ping")).unwrap().matches_scope);

  assert!(root.all_listeners().len() >= 6 && root.all_listeners_in_scope().iter().all(|l| l.matches_scope));
  assert!(!root.all_listeners_in_scope().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(child.all_listeners_in_scope().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(!root.has_hooks_in_scope("w7/child-only") && !root.has_hooks_in_scope_of::<ChildOnlyEv>());
  assert!(child.has_hooks_in_scope("w7/child-only") && child.has_hooks_in_scope_of::<ChildOnlyEv>());
}

#[tokio::test]
async fn wave7_event_stream_policies_drop_abort_fiber_and_close() {
  use cordis_core::{EventStreamOptions, OverflowPolicy, Plugin};
  use futures_util::StreamExt;
  cordis_core::event_key!(StreamSyncEv => "stream/sync", i32);
  cordis_core::event_key!(StreamAsyncEv => "stream/async", AsyncMode, i32);

  let root = Context::new();
  let mut s_newest = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropNewest)).unwrap();
  for i in 1..=4 {
    root.emit::<StreamSyncEv>(&i).unwrap();
  }
  assert!(s_newest.dropped_count() == 2 && s_newest.next().await == Some(1) && s_newest.next().await == Some(2));
  drop(s_newest);
  assert!(!root.has_hooks_of::<StreamSyncEv>());

  let mut s_oldest = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropOldest)).unwrap();
  for i in 1..=4 {
    root.emit::<StreamSyncEv>(&i).unwrap();
  }
  assert!(s_oldest.dropped_count() == 2 && s_oldest.next().await == Some(3) && s_oldest.next().await == Some(4));
  drop(s_oldest);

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
  assert!(got == vec![1, 2, 3] && s_block.dropped_count() == 0);
  drop(s_block);

  let (mut s_pat, mut s_any) = (root.stream_pattern_default("stream/*").unwrap(), root.stream_any_default().unwrap());
  root.emit_async::<StreamAsyncEv>(Arc::new(99)).await.unwrap();
  for ev in [s_pat.next().await.unwrap(), s_any.next().await.unwrap()] {
    assert!(ev.name == "stream/async" && ev.downcast_payload::<i32>() == Some(&99));
  }
  drop((s_pat, s_any));

  let ac = AbortController::new();
  let mut s_abort = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_signal(ac.signal())).unwrap();
  let waiter = tokio::spawn(async move { s_abort.next().await });
  tokio::task::yield_now().await;
  ac.abort();
  assert_eq!(waiter.await.unwrap(), None);

  let mut s_cap = root.stream::<StreamSyncEv>(EventStreamOptions::default().with_max_calls(2)).unwrap();
  for i in [10, 20, 30] {
    root.emit::<StreamSyncEv>(&i).unwrap();
  }
  assert!(s_cap.next().await == Some(10) && s_cap.next().await == Some(20) && s_cap.next().await.is_none());

  struct StreamFiberPlugin;
  impl Plugin for StreamFiberPlugin {
    const NAME: &'static str = "stream-fiber";
    type Config = ();
    fn apply(&self, _: Context, _: Arc<()>) -> Result<cordis_core::EffectOutput, CoreError> {
      Ok(cordis_core::EffectOutput::None)
    }
  }
  let fiber = root.plugin(StreamFiberPlugin).unwrap();
  let mut s_fiber = fiber.ctx().stream_default::<StreamSyncEv>().unwrap();
  root.emit::<StreamSyncEv>(&77).unwrap();
  fiber.dispose().await.unwrap();
  assert!(s_fiber.next().await == Some(77) && s_fiber.next().await.is_none());

  let mut s_close = root.stream_default::<StreamSyncEv>().unwrap();
  root.emit::<StreamSyncEv>(&55).unwrap();
  s_close.close();
  assert!(!root.has_hooks_of::<StreamSyncEv>());
  root.emit::<StreamSyncEv>(&66).unwrap();
  assert!(s_close.next().await == Some(55) && s_close.next().await.is_none());
}

#[tokio::test]
async fn emit_async_delivers_to_async_wildcards_and_streams_alongside_exact_listener() {
  use futures_util::StreamExt;
  cordis_core::event_key!(FastAsyncWildEv => "order/created", AsyncMode, i32);

  let (root, exact_hits, any_hits, pat_hits) = (Context::new(), cnt_new(), cnt_new(), cnt_new());
  let e = Arc::clone(&exact_hits);
  let _d_exact = root
    .on_async_default::<FastAsyncWildEv, _, _>(move |p| {
      let e = Arc::clone(&e);
      async move {
        e.fetch_add(*p as usize, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(1)).await.unwrap();
  assert_eq!(exact_hits.load(Ordering::SeqCst), 1);

  let wild_cb = |cnt: &Arc<AtomicUsize>| {
    let c = Arc::clone(cnt);
    move |ev: AsyncWildcardEvent| {
      let c = Arc::clone(&c);
      async move {
        if ev.name == FastAsyncWildEv::NAME {
          c.fetch_add(*ev.downcast_payload::<i32>().unwrap() as usize, Ordering::SeqCst);
        }
        Ok(())
      }
    }
  };
  let d_any = root.on_any_async_default(wild_cb(&any_hits)).unwrap();
  let d_pat = root.on_pattern_async_default("order/*", wild_cb(&pat_hits)).unwrap();
  let mut s_any = root.stream_any_default().unwrap();

  root.emit_async::<FastAsyncWildEv>(Arc::new(10)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (11, 10, 10));
  let streamed = s_any.next().await.unwrap();
  assert!(streamed.name == FastAsyncWildEv::NAME && streamed.downcast_payload::<i32>() == Some(&10));

  d_any.dispose().await.unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(5)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (16, 10, 15));
  assert_eq!(s_any.next().await.unwrap().downcast_payload::<i32>(), Some(&5));

  d_pat.dispose().await.unwrap();
  s_any.close();
  root.emit_async::<FastAsyncWildEv>(Arc::new(7)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (23, 10, 15));

  let _d_any2 = root.on_any_async_default(wild_cb(&any_hits)).unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(3)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst)) == (26, 13));
}

#[test]
fn max_listeners_guard_hook_wildcards_and_priority_preservation() {
  let (root, warnings, order) = (Context::new(), log_new::<cordis_core::MaxListenersWarning>(), log_new::<i32>());
  assert_eq!(root.max_listeners(), 0);
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));
  root.set_max_listeners(2);
  assert_eq!(root.max_listeners(), 2);

  let mut handles: Vec<_> = [20, -5, 0].into_iter().map(|prio| on_push!(root, Ping, order, prio, opt_p(prio))).collect();
  assert_eq!(root.listener_count_of::<Ping>(), 3);
  root.emit::<Ping>(&1).unwrap();
  assert_eq!(*order.lock().unwrap(), vec![-5, 0, 20]);
  {
    let ws = warnings.lock().unwrap();
    assert!(ws.len() == 1 && ws[0].event == Ping::NAME && ws[0].count == 3 && ws[0].max == 2 && ws[0].fiber_name == "root");
  }

  handles.pop().unwrap().dispose_sync().unwrap();
  let d_extra = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(warnings.lock().unwrap().len(), 1);
  d_extra.dispose_sync().unwrap();

  let _ws = [root.on_pattern_default("warn/*", |_| Ok(())).unwrap(), root.on_pattern_default("warn/*", |_| Ok(())).unwrap()];
  assert_eq!(warnings.lock().unwrap().len(), 1);
  let _w3 = root.on_pattern_default("warn/*", |_| Ok(())).unwrap();
  {
    let ws = warnings.lock().unwrap();
    assert!(ws.len() == 2 && ws[1].event == "warn/*" && ws[1].count == 3);
  }

  root.set_max_listeners_hook(|_| panic!("diagnostic hook boom"));
  root.set_max_listeners(1);
  let _d_after = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(root.listener_count_of::<Ping>(), 3);

  root.clear_max_listeners_hook();
  root.set_max_listeners(0);
  assert_eq!(root.max_listeners(), 0);
  let _d_unlim = root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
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
  let (mut any_stream, mut pat_stream) = (root.stream_any_default().unwrap(), root.stream_pattern_default("user.*").unwrap());
  root.emit::<UserSync>(&1).unwrap();
  let mut m = 2u32;
  root.emit_mut::<UserMut>(&mut m).unwrap();
  root.emit_async::<UserAsync>(Arc::new(3)).await.unwrap();
  assert_eq!(root.emit_mut_async::<UserMutAsync>(4).await.unwrap().0, 4);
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

  let mut bp = root.stream_pattern("user.*", EventStreamOptions::default().with_capacity(1).with_overflow(OverflowPolicy::BlockAsync)).unwrap();
  root.emit_async::<UserAsync>(Arc::new(10)).await.unwrap();
  root.emit::<UserSync>(&11).unwrap();
  assert_eq!(bp.dropped_count(), 1);

  let done = Arc::new(AtomicBool::new(false));
  let (done_c, root_c) = (Arc::clone(&done), root.clone());
  let emitter = tokio::spawn(async move {
    root_c.emit_async::<UserAsync>(Arc::new(12)).await.unwrap();
    done_c.store(true, Ordering::SeqCst);
  });
  for _ in 0..8 {
    tokio::task::yield_now().await;
  }
  assert!(!done.load(Ordering::SeqCst));
  assert_eq!(bp.next().await.unwrap().downcast_payload::<u32>(), Some(&10));
  emitter.await.unwrap();
  assert!(done.load(Ordering::SeqCst));
  assert_eq!(bp.next().await.unwrap().downcast_payload::<u32>(), Some(&12));
  bp.close();
}

#[test]
fn has_hooks_in_scope_respects_exact_wildcard_pattern_buckets() {
  let root = Context::new();
  let _catch_all = root.on_any_default(|_| Ok(())).unwrap();
  assert!(root.has_hooks_in_scope("**") && !root.has_hooks_in_scope("user.*") && root.has_hooks_in_scope("user.login"));
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let _pat = child.on_pattern_default("user.*", |_| Ok(())).unwrap();
  assert!(child.has_hooks_in_scope("user.*") && !sibling.has_hooks_in_scope("user.*") && !root.has_hooks_in_scope("user.*"));
}

#[tokio::test]
async fn cascade_async_traced_prescan_mismatch_and_dropped_unpolled_next() {
  use std::future::ready;
  cordis_core::event_key!(CascadeMismatchEv => "cascade.mismatch.traced", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(CascadeMismatchWrong => "cascade.mismatch.traced", SyncMode, u32, ());

  let root = Context::new();
  let sibling = root.with_child_scope();
  let _vb = root.on_cascade_async::<CascadeMismatchEv, _>(|_, next| next(), opt_pl(1, "valid-before")).unwrap();
  let _oos = sibling.on_cascade_async::<CascadeMismatchEv, _>(|_, next| next(), opt_pl(2, "out-of-scope")).unwrap();
  let _wk = root.on::<CascadeMismatchWrong, _>(|_| Ok(()), opt_pl(3, "wrong-kind")).unwrap();
  let _va = root.on_cascade_async::<CascadeMismatchEv, _>(|_, next| next(), opt_pl(4, "valid-after")).unwrap();

  let session = root.trace_events();
  assert!(root.cascade_async::<CascadeMismatchEv, _>(Arc::new(7), || Box::pin(ready(Ok(99)))).await.unwrap_err().to_string().contains("incompatible"));
  let trace = session.finish();
  let d = &trace.dispatches[0];
  assert!(trace.dispatches.len() == 1 && d.called.len() == 1 && d.called[0].label.as_deref() == Some("wrong-kind") && d.called[0].error.is_some());
  assert_eq!(skipped_pairs(d), vec![(Some("valid-before"), SkipReason::PriorError), (Some("out-of-scope"), SkipReason::OutOfScope), (Some("valid-after"), SkipReason::PriorError)]);

  cordis_core::event_key!(CascadeDropNextEv => "cascade.drop.next", AsyncCascadeMode, u32, u32);
  let inner_hits = cnt_new();
  let ih = Arc::clone(&inner_hits);
  let _outer = root
    .on_cascade_async::<CascadeDropNextEv, _>(
      |_, next| {
        Box::pin(async move {
          drop(next());
          Ok(42)
        })
      },
      opt_pl(1, "outer"),
    )
    .unwrap();
  let _down = root
    .on_cascade_async::<CascadeDropNextEv, _>(
      move |_, next| {
        ih.fetch_add(1, Ordering::SeqCst);
        next()
      },
      opt_pl(2, "downstream"),
    )
    .unwrap();

  let session2 = root.trace_events();
  assert_eq!(root.cascade_async::<CascadeDropNextEv, _>(Arc::new(1), || Box::pin(ready(Ok(0)))).await.unwrap(), 42);
  assert_eq!(inner_hits.load(Ordering::SeqCst), 0);
  let trace2 = session2.finish();
  let d2 = &trace2.dispatches[0];
  assert!(trace2.dispatches.len() == 1 && d2.called.len() == 1 && d2.called[0].label.as_deref() == Some("outer") && d2.called[0].stopped_propagation && d2.stopped_by == Some(d2.called[0].id));
  assert_eq!(skipped_pairs(d2), vec![(Some("downstream"), SkipReason::PropagationStopped)]);
}

#[tokio::test]
async fn emit_async_parallel_with_and_traced_parity() {
  use std::future::ready;
  cordis_core::event_key!(ParParityEv => "par.parity.ev", AsyncMode, u32);
  let (root, built, seen) = (Context::new(), cnt_new(), cnt_new());
  let sibling = root.with_child_scope();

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

  let s = Arc::clone(&seen);
  let _ok_l = root
    .on_async::<ParParityEv, _, _>(
      move |p| {
        s.fetch_add(*p as usize, Ordering::SeqCst);
        ready(Ok(()))
      },
      opt_l("ok-listener"),
    )
    .unwrap();
  let _err_l = root.on_async::<ParParityEv, _, _>(|_| ready(Err(CoreError::custom("par boom"))), opt_l("err-listener")).unwrap();
  let _oos_l = sibling.on_async::<ParParityEv, _, _>(|_| ready(Ok(())), opt_l("oos-listener")).unwrap();

  let b2 = Arc::clone(&built);
  assert!(
    root
      .emit_async_parallel_with::<ParParityEv>(
        move || {
          b2.fetch_add(1, Ordering::SeqCst);
          7
        },
        2
      )
      .await
      .is_err()
  );
  assert!(built.load(Ordering::SeqCst) == 1 && seen.load(Ordering::SeqCst) == 7);

  let session = root.trace_events();
  let report = root.emit_async_parallel_traced::<ParParityEv>(Arc::new(5), 2).await;
  assert!(report.event == ParParityEv::NAME && report.called.len() == 2 && report.has_errors());
  assert_eq!(skipped_pairs(&report), vec![(Some("oos-listener"), SkipReason::OutOfScope)]);
  let trace = session.finish();
  assert!(trace.dispatches.len() == 1 && trace.dispatches[0].called.len() == 2 && trace.dispatches[0].skipped.len() == 1);
}

#[test]
fn max_listeners_warns_once_per_crossing_and_resets_when_below_limit() {
  cordis_core::event_key!(FloodEv => "flood.ev", u32);
  let (root, warnings) = (Context::new(), log_new::<cordis_core::MaxListenersWarning>());
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));
  root.set_max_listeners(3);

  let mut handles: Vec<Disposable> = (0..55).map(|_| root.on_default::<FloodEv, _>(|_| Ok(())).unwrap()).collect();
  assert!(warnings.lock().unwrap().len() == 1 && warnings.lock().unwrap()[0].count == 4);
  dispose_all(handles.drain(3..));
  assert_eq!(root.listener_count_of::<FloodEv>(), 3);
  for _ in 0..10 {
    handles.push(root.on_default::<FloodEv, _>(|_| Ok(())).unwrap());
  }
  assert_eq!(warnings.lock().unwrap().len(), 1);
  dispose_all(handles.drain(..));
  assert_eq!(root.listener_count_of::<FloodEv>(), 0);
  for _ in 0..4 {
    handles.push(root.on_default::<FloodEv, _>(|_| Ok(())).unwrap());
  }
  assert!(warnings.lock().unwrap().len() == 2 && warnings.lock().unwrap()[1].count == 4);
}

#[tokio::test]
async fn smallbuf_overflow_multi_pattern_priority_and_ring_queue_waker_replacement() {
  use cordis_core::{EventStreamOptions, OverflowPolicy};
  use futures_util::{Stream, StreamExt};
  use std::pin::Pin;
  cordis_core::event_key!(DeepEv => "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.s17.s18.s19.s20.s21.s22.s23.s24.s25.s26.s27.s28.s29.s30.s31.s32.s33.s34.s35", u32);
  let (root, order) = (Context::new(), log_new::<&'static str>());
  let long_pat = "s0.s1.s2.s3.s4.s5.s6.s7.s8.s9.s10.s11.s12.s13.s14.s15.s16.**.s35";
  let disps: Vec<_> = [(long_pat, 10, "long"), ("**", -5, "catchall"), ("s0.**", 0, "prefix-a"), ("s0.s1.**", 0, "prefix-b")]
    .into_iter()
    .map(|(pat, prio, tag)| on_pat_push!(root, pat, order, tag, opt_p(prio)))
    .collect();
  root.emit::<DeepEv>(&1).unwrap();
  assert_eq!(log_take(&order), vec!["catchall", "prefix-a", "prefix-b", "long"]);
  dispose_all(disps);
  root.emit::<DeepEv>(&2).unwrap();
  assert!(order.lock().unwrap().is_empty());

  cordis_core::event_key!(RingWakeEv => "ring.wake.ev", u32);
  let mut stream = root.stream::<RingWakeEv>(EventStreamOptions::default().with_capacity(2).with_overflow(OverflowPolicy::DropOldest)).unwrap();
  struct CountingWake(AtomicUsize);
  impl std::task::Wake for CountingWake {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  let (w1_cnt, w2_cnt) = (Arc::new(CountingWake(AtomicUsize::new(0))), Arc::new(CountingWake(AtomicUsize::new(0))));
  let (w1, w2) = (std::task::Waker::from(Arc::clone(&w1_cnt)), std::task::Waker::from(Arc::clone(&w2_cnt)));
  let (mut cx1, mut cx2) = (std::task::Context::from_waker(&w1), std::task::Context::from_waker(&w2));

  assert!(Pin::new(&mut stream).poll_next(&mut cx1).is_pending());
  assert!(Pin::new(&mut stream).poll_next(&mut cx1).is_pending());
  assert!(Pin::new(&mut stream).poll_next(&mut cx2).is_pending());
  root.emit::<RingWakeEv>(&77).unwrap();
  assert!(w1_cnt.0.load(Ordering::SeqCst) == 0 && w2_cnt.0.load(Ordering::SeqCst) == 1 && stream.next().await == Some(77));
}

#[test]
fn single_scoped_listener_isolated_across_sibling_scopes_cold_and_tls_warm() {
  cordis_core::event_key!(ScopedSyncEv => "scoped.iso.sync", u32);
  cordis_core::event_key!(ScopedMutSyncEv => "scoped.iso.mut", MutSyncMode, Vec<u32>);

  let (root, sync_hits, mut_hits) = (Context::new(), cnt_new(), cnt_new());
  let (sibling_scope, other_scope) = (root.with_child_scope(), root.with_child_scope());
  let _d_sync = on_cnt!(sibling_scope, ScopedSyncEv, sync_hits, EventOptions::default());
  let mh = Arc::clone(&mut_hits);
  let _d_mut = sibling_scope
    .on_mut_default::<ScopedMutSyncEv, _>(move |v, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      v.push(1);
      Ok(())
    })
    .unwrap();

  let mut payload = Vec::new();
  let run = |ctx: &Context, n: u32, payload: &mut Vec<u32>, exp: usize| {
    for i in 0..n {
      ctx.emit::<ScopedSyncEv>(&i).unwrap();
      ctx.emit_mut::<ScopedMutSyncEv>(payload).unwrap();
    }
    assert!((sync_hits.load(Ordering::SeqCst), mut_hits.load(Ordering::SeqCst), payload.len()) == (exp, exp, exp));
  };

  run(&other_scope, 1, &mut payload, 0);
  run(&other_scope, 16, &mut payload, 0);
  run(&sibling_scope, 16, &mut payload, 16);
  run(&other_scope, 8, &mut payload, 16);

  let _d_wild = root.on_pattern_default("unrelated.ns.*", |_| Ok(())).unwrap();
  run(&other_scope, 16, &mut payload, 16);
  run(&sibling_scope, 8, &mut payload, 24);
  run(&other_scope, 8, &mut payload, 24);
}

#[test]
fn emit_sync_slow_respects_scoped_single_listener_with_and_without_wildcards() {
  cordis_core::event_key!(ScopedSyncEv => "scoped.sync.slow.ev", u32);
  let (root, hits) = (Context::new(), cnt_new());
  let (sibling_a, sibling_b) = (root.with_child_scope(), root.with_child_scope());
  let sibling_a_child = sibling_a.with_child_scope();
  let h = Arc::clone(&hits);
  let _sub = sibling_a
    .on_default::<ScopedSyncEv, _>(move |v| {
      h.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  for _ in 0..8 {
    sibling_b.emit::<ScopedSyncEv>(&10).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 0);
  sibling_a.emit::<ScopedSyncEv>(&3).unwrap();
  sibling_a_child.emit::<ScopedSyncEv>(&4).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 7);

  let _wild = root.on_pattern("unrelated.*", |_| Ok(()), EventOptions::default()).unwrap();
  for _ in 0..8 {
    sibling_b.emit::<ScopedSyncEv>(&100).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 7);
  sibling_a.emit::<ScopedSyncEv>(&5).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 12);
}

#[test]
fn p0_scoped_sync_and_mut_isolation_across_repeated_emits_and_wildcards() {
  cordis_core::event_key!(P0Sync => "p0.iso.sync", u32);
  cordis_core::event_key!(P0Mut => "p0.iso.mut", MutSyncMode, Vec<u32>);

  let root = Context::new();
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());
  let (sync_hits, mut_hits, wild_hits) = (cnt_new(), cnt_new(), cnt_new());

  let _d1 = on_cnt!(child_a, P0Sync, sync_hits, EventOptions::default());
  let mh = Arc::clone(&mut_hits);
  let _d2 = child_a
    .on_mut_default::<P0Mut, _>(move |p, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      p.push(1);
      Ok(())
    })
    .unwrap();

  let mut buf = Vec::new();
  for i in 0..20_u32 {
    root.emit::<P0Sync>(&i).unwrap();
    child_b.emit::<P0Sync>(&i).unwrap();
    root.emit_mut::<P0Mut>(&mut buf).unwrap();
    child_b.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert!(sync_hits.load(Ordering::SeqCst) == 0 && mut_hits.load(Ordering::SeqCst) == 0 && buf.is_empty());

  for i in 0..10_u32 {
    child_a.emit::<P0Sync>(&i).unwrap();
    child_a.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert!(sync_hits.load(Ordering::SeqCst) == 10 && mut_hits.load(Ordering::SeqCst) == 10);

  for i in 0..10_u32 {
    root.emit::<P0Sync>(&i).unwrap();
    child_b.emit::<P0Sync>(&i).unwrap();
    root.emit_mut::<P0Mut>(&mut buf).unwrap();
    child_b.emit_mut::<P0Mut>(&mut buf).unwrap();
  }
  assert!(sync_hits.load(Ordering::SeqCst) == 10 && mut_hits.load(Ordering::SeqCst) == 10);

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
  assert!(sync_hits.load(Ordering::SeqCst) == 10 && mut_hits.load(Ordering::SeqCst) == 10 && wild_hits.load(Ordering::SeqCst) == 0);

  child_a.emit::<P0Sync>(&1).unwrap();
  assert!(sync_hits.load(Ordering::SeqCst) == 11 && wild_hits.load(Ordering::SeqCst) == 1);
}

#[test]
fn p1_temp_context_clone_drop_does_not_thrash_tls_and_cross_thread_disposal_releases_closure() {
  cordis_core::event_key!(P1EvA => "p1.tls.ev_a", u32);
  cordis_core::event_key!(P1EvB => "p1.tls.ev_b", u32);

  let (root, token, hits) = (Context::new(), Arc::new(42_u64), cnt_new());
  let weak_token = Arc::downgrade(&token);
  let h = Arc::clone(&hits);
  let sub = root
    .on_default::<P1EvA, _>(move |_| {
      let _keep = &token;
      h.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _sub_b = root.on_default::<P1EvB, _>(|_| Ok(())).unwrap();

  for _ in 0..16 {
    let tmp = root.clone();
    tmp.emit::<P1EvA>(&1).unwrap();
    drop(tmp);
  }
  assert_eq!(hits.load(Ordering::SeqCst), 16);

  let ((tx_ready, rx_ready), (tx_go, rx_go), worker_ctx) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>(), root.clone());
  let worker = std::thread::spawn(move || {
    for _ in 0..8 {
      worker_ctx.emit::<P1EvA>(&1).unwrap();
    }
    tx_ready.send(()).unwrap();
    rx_go.recv().unwrap();
    worker_ctx.emit::<P1EvA>(&1).unwrap();
  });
  rx_ready.recv().unwrap();
  sub.dispose_sync().unwrap();
  tx_go.send(()).unwrap();
  worker.join().unwrap();
  assert_eq!(weak_token.strong_count(), 0, "disposed listener closure must not be retained by worker TLS");

  let (bus1, dead_tok) = (Context::new(), Arc::new(99_u64));
  let weak_dead = Arc::downgrade(&dead_tok);
  drop(
    bus1
      .on_default::<P1EvA, _>(move |_| {
        let _keep = &dead_tok;
        Ok(())
      })
      .unwrap(),
  );
  let ((tx_r2, rx_r2), (tx_g2, rx_g2), bus1_worker, bus2) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>(), bus1.clone(), Context::new());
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

  let (bus_a, bus_b, tok_b) = (Context::new(), Context::new(), Arc::new(77_u64));
  let weak_b = Arc::downgrade(&tok_b);
  let disp_b = bus_b
    .on_default::<ReEvB, _>(move |_| {
      let _keep = &tok_b;
      Ok(())
    })
    .unwrap();
  for _ in 0..8 {
    bus_b.emit::<ReEvB>(&1).unwrap();
  }
  let ds = Arc::new(Mutex::new(Some(disp_b)));
  let _disp_a = bus_a
    .on_default::<ReEvA, _>(move |_| {
      if let Some(d) = ds.lock().unwrap().take() {
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();
  for _ in 0..8 {
    bus_a.emit::<ReEvA>(&1).unwrap();
  }
  assert_eq!(weak_b.strong_count(), 0, "re-entrant disposal of Bus B during Bus A emit must flush Bus B from TLS");
}

#[test]
fn p2_scoped_trace_session_isolation_and_truncation_reporting() {
  cordis_core::event_key!(TrEvA => "p2.trace.a", u32);
  cordis_core::event_key!(TrEvB => "p2.trace.b", u32);

  let root = Context::new();
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());
  let (_da, _db) = (child_a.on_default::<TrEvA, _>(|_| Ok(())).unwrap(), child_b.on_default::<TrEvB, _>(|_| Ok(())).unwrap());
  let (sess_a, sess_root) = (child_a.trace_events(), root.trace_events());
  child_a.emit::<TrEvA>(&1).unwrap();
  child_b.emit::<TrEvB>(&2).unwrap();

  let rep_a = sess_a.finish();
  assert!(rep_a.dispatches.len() == 1 && rep_a.dispatches[0].event == TrEvA::NAME && rep_a.not_called.is_empty() && rep_a.dropped_dispatches == 0 && !rep_a.is_truncated());
  assert_eq!(sess_root.finish().dispatches.len(), 2);

  root.set_event_trace_limit(2);
  let sess_trunc = root.trace_events();
  for i in 0..5_u32 {
    child_a.emit::<TrEvA>(&i).unwrap();
  }
  let rep_trunc = sess_trunc.finish();
  assert!(rep_trunc.dispatches.len() == 2 && rep_trunc.dropped_dispatches == 3 && rep_trunc.is_truncated());

  root.set_event_trace_limit(0);
  let sess_zero = root.trace_events();
  child_a.emit::<TrEvA>(&1).unwrap();
  child_a.emit::<TrEvA>(&2).unwrap();
  let rep_zero = sess_zero.finish();
  assert!(rep_zero.dispatches.is_empty() && rep_zero.dropped_dispatches == 2 && rep_zero.is_truncated());
}

#[test]
fn p2_max_listeners_lowering_cap_warns_and_threshold_churn_no_spam() {
  cordis_core::event_key!(CapEv => "p2.cap.ev", u32);
  let (root, warnings) = (Context::new(), log_new::<cordis_core::MaxListenersWarning>());
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));
  root.set_max_listeners(5);
  let mut handles: Vec<Disposable> = (0..5).map(|_| root.on_default::<CapEv, _>(|_| Ok(())).unwrap()).collect();
  assert!(warnings.lock().unwrap().is_empty());

  root.set_max_listeners(2);
  handles.push(root.on_default::<CapEv, _>(|_| Ok(())).unwrap());
  {
    let ws = warnings.lock().unwrap();
    assert!(ws.len() == 1 && ws[0].max == 2 && ws[0].count == 6);
  }
  dispose_all(handles.drain(2..));
  for _ in 0..5 {
    root.on_default::<CapEv, _>(|_| Ok(())).unwrap().dispose_sync().unwrap();
  }
  assert_eq!(warnings.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn p2_bail_and_cascade_traced_apis_and_ambient_tracing() {
  cordis_core::event_key!(BailSyncEv => "p2.bail.sync", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(BailAsyncEv => "p2.bail.async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(CascEv => "p2.cascade.traced", AsyncCascadeMode, u32, u32);

  let root = Context::new();
  let _b1 = root.on::<BailSyncEv, _>(|_| Ok(None), opt_pl(1, "s1")).unwrap();
  let _b2 = root.on::<BailSyncEv, _>(|v| Ok(Some(*v * 2)), opt_pl(2, "s2")).unwrap();
  let _b3 = root.on::<BailSyncEv, _>(|_| Ok(Some(999)), opt_pl(3, "s3")).unwrap();
  let _ba1 = root.on_async::<BailAsyncEv, _, _>(|v| async move { Ok(Some(*v + 1)) }, opt_pl(1, "a1")).unwrap();
  let _ba2 = root.on_async::<BailAsyncEv, _, _>(|_| async { Ok(Some(0)) }, opt_pl(2, "a2")).unwrap();
  let _c1 = root.on_cascade_async::<CascEv, _>(|p, next| Box::pin(async move { Ok(*p + next().await?) }), opt_pl(1, "c1")).unwrap();
  let _c2 = root.on_cascade_async::<CascEv, _>(|p, _next| Box::pin(async move { Ok(*p * 10) }), opt_pl(2, "c2")).unwrap();
  let _c3 = root.on_cascade_async::<CascEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(3, "c3")).unwrap();

  let session = root.trace_events();
  let (sync_res, sync_rep) = root.bail_traced::<BailSyncEv, _>(&21);
  assert!(sync_res.unwrap() == Some(42) && sync_rep.called.len() == 2 && sync_rep.skipped.len() == 1 && sync_rep.is_propagation_stopped());
  let (async_res, async_rep) = root.bail_async_traced::<BailAsyncEv, _>(Arc::new(41)).await;
  assert!(async_res.unwrap() == Some(42) && async_rep.called.len() == 1 && async_rep.skipped.len() == 1 && async_rep.is_propagation_stopped());
  let (casc_res, casc_rep) = root.cascade_async_traced::<CascEv, _>(Arc::new(5), || Box::pin(async { Ok(999) })).await;
  assert!(casc_res.unwrap() == 55 && casc_rep.called.len() == 2 && casc_rep.skipped.len() == 1 && casc_rep.is_propagation_stopped());
  assert_eq!(session.finish().dispatches.len(), 3);
}

#[tokio::test]
async fn p2_execution_ordered_all_listeners_o1_priority_and_readonly_emitter() {
  cordis_core::event_key!(OrdA => "ord.a", u32);
  cordis_core::event_key!(OrdB => "ord.b", u32);
  cordis_core::event_key!(OrdAsync => "ord.async", AsyncMode, u32);

  let (root, other_bus) = (Context::new(), Context::new());
  let child = root.with_child_scope();
  let d_b10 = root.on::<OrdB, _>(|_| Ok(()), opt_pl(10, "b10")).unwrap();
  let _d_b_neg = root.on::<OrdB, _>(|_| Ok(()), opt_pl(-5, "b-5")).unwrap();
  let _d_a2 = root.on::<OrdA, _>(|_| Ok(()), opt_pl(0, "a-append")).unwrap();
  let _d_a1 = root.on::<OrdA, _>(|_| Ok(()), opt_pl(0, "a-prepend").with_prepend(true)).unwrap();
  let d_wild = root.on_pattern("ord.*", |_| Ok(()), opt_pl(7, "wild")).unwrap();
  let _d_child = child.on::<OrdA, _>(|_| Ok(()), opt_pl(5, "child-only")).unwrap();
  let d_other = other_bus.on::<OrdB, _>(|_| Ok(()), opt_p(3)).unwrap();

  let labels = |xs: Vec<cordis_core::ListenerInfo>| xs.into_iter().filter_map(|l| l.label).collect::<Vec<_>>();
  assert_eq!(labels(root.all_listeners()), vec!["wild", "a-prepend", "a-append", "child-only", "b-5", "b10"]);
  assert_eq!(labels(root.all_listeners_in_scope()), vec!["wild", "a-prepend", "a-append", "b-5", "b10"]);

  assert_eq!(root.listener_priority_of::<OrdB>(&d_b10), Some(10));
  assert_eq!(root.listener_priority_of::<OrdA>(&d_b10), None);
  assert_eq!(root.listener_priority("ord.*", &d_wild), Some(7));
  assert_eq!(root.listener_priority("ord.a", &d_wild), Some(7));
  assert_eq!(root.listener_priority("other.a", &d_wild), None);
  assert_eq!(root.listener_priority_of::<OrdB>(&d_other), None);
  d_b10.dispose_sync().unwrap();
  assert_eq!(root.listener_priority_of::<OrdB>(&d_b10), None);

  let emitter = root.emitter();
  assert!(emitter.has_any_hooks() && emitter.has_hooks_of::<OrdA>() && emitter.listener_count("ord.*") == 1 && emitter.all_listeners_in_scope().len() == 4);
  let async_hits = cnt_new();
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
  assert!(emitter.with_child_scope().has_hooks_in_scope_of::<OrdA>());
}

#[test]
fn remove_all_listeners_exact_wildcard_scope_typed_reentrant_and_idempotent() {
  cordis_core::event_key!(BulkA => "bulk.a", u32);
  cordis_core::event_key!(BulkB => "bulk.b", u32);

  let (root, hits_a, hits_b, hits_w) = (Context::new(), cnt_new(), cnt_new(), cnt_new());
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let (ha1, ha2, hb, hw) = (Arc::clone(&hits_a), Arc::clone(&hits_a), Arc::clone(&hits_b), Arc::clone(&hits_w));

  let d_a1 = root
    .on_default::<BulkA, _>(move |_| {
      ha1.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_a_child = child
    .on_default::<BulkA, _>(move |_| {
      ha2.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_a_sib = sibling.on_default::<BulkA, _>(|_| Ok(())).unwrap();
  let d_b = root
    .on_default::<BulkB, _>(move |_| {
      hb.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_w1 = root
    .on_pattern(
      "bulk.*",
      move |_| {
        hw.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_w2 = root.on_any(|_| Ok(()), EventOptions::default()).unwrap();

  // Warm TLS cache for BulkA, then test scope-filtered typed removal on root (leaves child & sibling intact).
  for _ in 0..8 {
    root.emit::<BulkA>(&1).unwrap();
  }
  assert_eq!(hits_a.load(Ordering::Relaxed), 8);
  assert_eq!(hits_w.load(Ordering::Relaxed), 8);
  assert_eq!(root.remove_all_listeners_in_scope_of::<BulkA>(), 1);
  assert_eq!(root.remove_all_listeners_in_scope_of::<BulkA>(), 0);
  d_a1.dispose_sync().unwrap();

  // Child & sibling BulkA listeners plus wildcards remain active; remove all remaining BulkA listeners via typed API.
  child.emit::<BulkA>(&1).unwrap();
  assert_eq!(hits_a.load(Ordering::Relaxed), 9);
  assert_eq!(root.remove_all_listeners_of::<BulkA>(), 2);
  assert_eq!(root.remove_all_listeners(Some(BulkA::NAME)), 0);
  d_a_child.dispose_sync().unwrap();
  d_a_sib.dispose_sync().unwrap();

  // Wildcard pattern removal removes only matching pattern bucket; catch-all and BulkB remain.
  assert_eq!(root.remove_all_listeners(Some("bulk.*")), 1);
  assert_eq!(root.remove_all_listeners(Some("bulk.*")), 0);
  d_w1.dispose_sync().unwrap();
  root.emit::<BulkB>(&1).unwrap();
  assert_eq!(hits_b.load(Ordering::Relaxed), 1);
  assert_eq!(hits_w.load(Ordering::Relaxed), 9);

  // Full bus removal with None clears remaining exact and catch-all listeners.
  assert_eq!(root.remove_all_listeners(None), 2);
  assert!(!root.has_any_hooks());
  assert!(root.event_names().is_empty());
  d_b.dispose_sync().unwrap();
  d_w2.dispose_sync().unwrap();

  // Re-entrant bulk removal inside a once listener: no deadlock, exact count skips already-fired once hook,
  // and subsequent listener in the same dispatch is skipped.
  let (reentrant_removed, second_hits) = (cnt_new(), cnt_new());
  let (rr, sh, ctx_cb) = (Arc::clone(&reentrant_removed), Arc::clone(&second_hits), root.clone());
  let d_once = root
    .once::<BulkA, _>(
      move |_| {
        rr.store(ctx_cb.remove_all_listeners(Some(BulkA::NAME)), Ordering::SeqCst);
        Ok(())
      },
      opt_p(1),
    )
    .unwrap();
  let d_second = root
    .on::<BulkA, _>(
      move |_| {
        sh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_p(2),
    )
    .unwrap();
  let d_dead = root.on_default::<BulkA, _>(|_| Ok(())).unwrap();
  d_dead.dispose_sync().unwrap();

  root.emit::<BulkA>(&1).unwrap();
  assert_eq!(reentrant_removed.load(Ordering::SeqCst), 1);
  assert_eq!(second_hits.load(Ordering::SeqCst), 0);
  assert!(!root.has_any_hooks());
  d_once.dispose_sync().unwrap();
  d_second.dispose_sync().unwrap();
}

#[tokio::test]
async fn bulk_listener_removal_modes_drops_streams_and_reregistration() {
  use futures_util::StreamExt;

  let root = Context::new();
  // Idempotent on empty bus
  assert_eq!(root.remove_all_listeners(None), 0);
  assert_eq!(root.remove_all_listeners(Some(Ping::NAME)), 0);
  assert_eq!(root.remove_all_listeners_of::<Ping>(), 0);
  assert_eq!(root.remove_all_listeners(Some("user.*")), 0);
  assert_eq!(root.remove_all_listeners(Some("invalid.*bad")), 0);

  // Register exact listeners across all modes + once + capped + AbortSignal + DropCounter
  let (drops, sync_hits, async_hits, wild_hits) = (cnt_new(), cnt_new(), cnt_new(), cnt_new());
  let ac = AbortController::new();
  let dc_sync = DropCounter(Arc::clone(&drops));
  let sh = Arc::clone(&sync_hits);
  let d_ping1 = root
    .on::<Ping, _>(
      move |_| {
        let _ = &dc_sync;
        sh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(10, "ping-1").with_signal(ac.signal()),
    )
    .unwrap();
  let _d_ping_once = root.once::<Ping, _>(|_| Ok(()), opt_pl(-5, "ping-once")).unwrap();
  let _d_ping_cap = root.on::<Ping, _>(|_| Ok(()), opt_pl(0, "ping-cap").with_max_calls(3)).unwrap();
  let _d_other = on_cnt!(root, OtherPing, sync_hits, EventOptions::default());

  let ah = Arc::clone(&async_hits);
  let _d_async = root
    .on_async_default::<AsyncEv, _, _>(move |_| {
      let ah = Arc::clone(&ah);
      async move {
        ah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _d_mut = on_mut_push!(root, MutSyncEv, "m", EventOptions::default());
  let _d_mut_async = on_mut_async_push!(root, MutAsyncEv, "ma", EventOptions::default());
  let _d_cascade = root.on_cascade_async_default::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("c({})", next().await?)) })).unwrap();

  // Register wildcard patterns (exact bucket, catch-all, single-any, async wildcard)
  let dc_wild = DropCounter(Arc::clone(&drops));
  let wh = Arc::clone(&wild_hits);
  let _d_w_user = root
    .on_pattern(
      "user.*",
      move |_| {
        let _ = &dc_wild;
        wh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(0, "w-user"),
    )
    .unwrap();
  let _d_w_user_async = root.on_pattern_async("user.*", |_| async { Ok(()) }, EventOptions::default()).unwrap();
  let dc_last_wild = DropCounter(Arc::clone(&drops));
  let _d_w_deep = root
    .on_pattern(
      "user.**",
      move |_| {
        let _ = &dc_last_wild;
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  let _d_w_any = root.on_any_default(|_| Ok(())).unwrap();
  let _d_w_single = root.on_pattern("*", |_| Ok(()), EventOptions::default()).unwrap();

  // Warm TLS cache for OtherPing (3 emits to exceed EVENT_TLS_PROMOTE_HITS)
  for _ in 0..3 {
    root.emit::<OtherPing>(&1).unwrap();
  }
  assert_eq!(sync_hits.load(Ordering::SeqCst), 3);

  // Remove exact topic Ping: removes all 3 Ping listeners without touching OtherPing or wildcards
  assert_eq!(root.remove_all_listeners_of::<Ping>(), 3);
  assert_eq!(root.listener_count_of::<Ping>(), 1);
  assert!(root.listeners_of::<Ping>().iter().all(|l| l.kind == EventListenerKind::Wildcard));
  assert!(root.listener_priority_of::<Ping>(&d_ping1).is_none());
  assert_eq!(drops.load(Ordering::SeqCst), 1, "exact listener closure must drop immediately");
  assert_eq!(root.remove_all_listeners_of::<Ping>(), 0);
  d_ping1.dispose_sync().unwrap();

  // Remove exact topic OtherPing (was TLS-cached) and verify TLS invalidation
  assert_eq!(root.remove_all_listeners(Some(OtherPing::NAME)), 1);
  root.emit::<OtherPing>(&2).unwrap();
  assert_eq!(sync_hits.load(Ordering::SeqCst), 3);

  // Remove specific wildcard bucket "user.*" (sync + async) without touching "user.**", "*", "**"
  assert_eq!(root.remove_all_listeners(Some("user.*")), 2);
  assert_eq!(root.listener_count("user.*"), 0);
  assert_eq!(drops.load(Ordering::SeqCst), 2, "wildcard listener closure must drop immediately");
  assert_eq!(root.listener_count("user.**"), 1);
  assert_eq!(root.listener_count("**"), 1);
  assert_eq!(root.listener_count("*"), 1);
  assert_eq!(root.remove_all_listeners(Some("user.*")), 0);

  // Remove all remaining listeners on root (async, mut, mut_async, cascade, user.**, **, *)
  assert_eq!(root.remove_all_listeners(None), 7);
  assert_eq!(drops.load(Ordering::SeqCst), 3, "last wildcard listener closure must drop immediately");
  assert!(!root.has_any_hooks());
  assert!(root.event_names().is_empty());
  assert_eq!(root.remove_all_listeners(None), 0);

  // Verify none of the removed async / mut / mut_async / cascade listeners fire
  root.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(async_hits.load(Ordering::SeqCst), 0);
  let mut mv = Vec::new();
  assert!(!root.emit_mut::<MutSyncEv>(&mut mv).unwrap());
  assert!(mv.is_empty());
  let (mav, stopped) = root.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap();
  assert!(!stopped && mav.is_empty());
  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "core");

  // Re-register exact and wildcard listeners after bulk removal
  let re_hits = cnt_new();
  let _d_re = on_cnt!(root, OtherPing, re_hits, EventOptions::default());
  let _d_re_wild = root
    .on_pattern(
      "user.*",
      {
        let h = Arc::clone(&re_hits);
        move |_| {
          h.fetch_add(10, Ordering::SeqCst);
          Ok(())
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<OtherPing>(&9).unwrap();
  root.emit::<UserCreated>(&9).unwrap();
  assert_eq!(re_hits.load(Ordering::SeqCst), 11);
  assert_eq!(root.remove_all_listeners(None), 2);
  assert!(!root.has_any_hooks());

  // EventStream closes cleanly on bulk removal
  let mut stream = root.stream_default::<Ping>().unwrap();
  assert_eq!(root.remove_all_listeners_of::<Ping>(), 1);
  assert_eq!(stream.next().await, None);
}

#[tokio::test]
async fn emitter_diagnostic_getters_and_remaining_calls_parity() {
  cordis_core::event_key!(DiagSync => "diag/sync", u32);
  cordis_core::event_key!(DiagAsync => "diag/async", AsyncMode, u32);

  let root = Context::new();
  let child = root.with_child_scope();
  let root_em = root.emitter();
  let child_em = child.emitter();

  // Default diagnostic getters parity
  assert!(!root_em.is_event_tracing_enabled());
  assert_eq!(root_em.event_trace_limit(), root.event_trace_limit());
  assert_eq!(root_em.max_listeners(), 0);
  assert!(root_em.event_trace_report().is_empty());

  // Mutate via Context, observe via EventEmitter
  root.set_max_listeners(42);
  assert_eq!(root_em.max_listeners(), 42);
  assert_eq!(child_em.max_listeners(), 42);

  root.set_event_trace_limit(128);
  assert_eq!(root_em.event_trace_limit(), 128);
  assert_eq!(child_em.event_trace_limit(), 128);

  root.set_event_tracing(true);
  assert!(root_em.is_event_tracing_enabled());
  assert!(child_em.is_event_tracing_enabled());

  let _d_uncapped = root.on::<DiagSync, _>(|_| Ok(()), opt_l("uncapped")).unwrap();
  let _d_once = root.once::<DiagSync, _>(|_| Ok(()), opt_l("once")).unwrap();
  let _d_times = root.on::<DiagSync, _>(|_| Ok(()), EventOptions::times(3).with_label("times3")).unwrap();
  let _d_child = child.on::<DiagSync, _>(|_| Ok(()), opt_l("child-only")).unwrap();
  let _d_async = root.on_async::<DiagAsync, _, _>(|_| async { Ok(()) }, EventOptions::max_calls(2).with_label("async2")).unwrap();
  let _d_wild = root.on_pattern("diag/*", |_| Ok(()), EventOptions::max_calls(2).with_label("wild2")).unwrap();

  let remaining_by_label = |infos: &[ListenerInfo], lbl: &str| infos.iter().find(|i| i.label.as_deref() == Some(lbl)).map(|i| i.remaining_calls);

  let infos = root_em.listeners_of::<DiagSync>();
  assert_eq!(remaining_by_label(&infos, "uncapped"), Some(None));
  assert_eq!(remaining_by_label(&infos, "once"), Some(Some(1)));
  assert_eq!(remaining_by_label(&infos, "times3"), Some(Some(3)));
  assert_eq!(remaining_by_label(&infos, "wild2"), Some(Some(2)));
  for info in &infos {
    let decoded = postcard_roundtrip(info);
    assert_eq!(decoded.remaining_calls, info.remaining_calls);
  }

  let async_infos = root_em.listeners_of::<DiagAsync>();
  assert_eq!(remaining_by_label(&async_infos, "async2"), Some(Some(2)));

  // Emit 1: once expires, times3 -> 2, wild2 -> 1
  root_em.emit::<DiagSync>(&1).unwrap();
  let infos = root_em.listeners_of::<DiagSync>();
  assert_eq!(remaining_by_label(&infos, "uncapped"), Some(None));
  assert_eq!(remaining_by_label(&infos, "once"), None);
  assert_eq!(remaining_by_label(&infos, "times3"), Some(Some(2)));
  assert_eq!(remaining_by_label(&infos, "wild2"), Some(Some(1)));

  // Emit 2 on child: times3 -> 1, wild2 expires
  child_em.emit::<DiagSync>(&2).unwrap();
  let infos = root_em.listeners_of::<DiagSync>();
  assert_eq!(remaining_by_label(&infos, "times3"), Some(Some(1)));
  assert_eq!(remaining_by_label(&infos, "wild2"), None);

  // Emit 3: times3 expires
  root_em.emit::<DiagSync>(&3).unwrap();
  let infos = root_em.listeners_of::<DiagSync>();
  assert_eq!(remaining_by_label(&infos, "times3"), None);

  // Async remaining_calls countdown
  root_em.emit_async::<DiagAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(remaining_by_label(&root_em.listeners_of::<DiagAsync>(), "async2"), Some(Some(1)));
  root_em.emit_async::<DiagAsync>(Arc::new(2)).await.unwrap();
  assert_eq!(remaining_by_label(&root_em.listeners_of::<DiagAsync>(), "async2"), None);

  // EventEmitter trace report matches Context trace report (including scope filtering)
  assert_eq!(root_em.event_trace_report(), root.event_trace_report());
  assert_eq!(child_em.event_trace_report(), child.event_trace_report());
  assert_eq!(root_em.event_trace_report().dispatch_count(), 5);
  assert_eq!(child_em.event_trace_report().dispatch_count(), 1);

  root.set_event_tracing(false);
  assert!(!root_em.is_event_tracing_enabled());
}

#[tokio::test]
async fn scoped_tls_sync_and_async_fast_path_isolation() {
  cordis_core::event_key!(ScSync1 => "sc/sync1", u32);
  cordis_core::event_key!(ScSync2 => "sc/sync2", u32);
  cordis_core::event_key!(ScSyncN => "sc/syncN", u32);
  cordis_core::event_key!(ScMut2 => "sc/mut2", MutSyncMode, Vec<&'static str>);
  cordis_core::event_key!(ScAsync1 => "sc/async1", AsyncMode, u32);
  cordis_core::event_key!(ScAsync2 => "sc/async2", AsyncMode, u32);
  cordis_core::event_key!(ScAsyncN => "sc/asyncN", AsyncMode, u32);
  cordis_core::event_key!(ScMutAsync2 => "sc/mutasync2", MutAsyncMode, Vec<&'static str>);

  let root = Context::new();
  let child_a = root.with_child_scope();
  let grandchild_a1 = child_a.with_child_scope();
  let child_b = root.with_child_scope();

  // 1-listener scoped sync (warms TLS past EVENT_TLS_PROMOTE_HITS)
  let log1 = log_new::<&'static str>();
  let _d1 = on_push!(child_a, ScSync1, log1, "a", EventOptions::default());
  for _ in 0..6 {
    root.emit::<ScSync1>(&1).unwrap();
    child_b.emit::<ScSync1>(&1).unwrap();
    child_a.emit::<ScSync1>(&1).unwrap();
    grandchild_a1.emit::<ScSync1>(&1).unwrap();
  }
  assert_eq!(log_take(&log1).len(), 12, "only child_a and grandchild_a1 must fire");

  // 2-listener scoped sync (FastSlice::Two)
  let log2 = log_new::<&'static str>();
  let _d2a = on_push!(child_a, ScSync2, log2, "a", EventOptions::default());
  let _d2b = on_push!(child_b, ScSync2, log2, "b", EventOptions::default());
  for _ in 0..6 {
    root.emit::<ScSync2>(&1).unwrap();
    assert!(log_take(&log2).is_empty());
    child_a.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&log2), vec!["a"]);
    grandchild_a1.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&log2), vec!["a"]);
    child_b.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&log2), vec!["b"]);
  }

  // 4-listener scoped sync (FastSlice::Many)
  let logn = log_new::<&'static str>();
  let _dna = on_push!(root, ScSyncN, logn, "root", EventOptions::default());
  let _dnb = on_push!(child_a, ScSyncN, logn, "a", EventOptions::default());
  let _dnc = on_push!(child_b, ScSyncN, logn, "b", EventOptions::default());
  let _dnd = on_push!(child_b, ScSyncN, logn, "global", EventOptions::global());
  for _ in 0..6 {
    root.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&logn), vec!["root", "global"]);
    grandchild_a1.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&logn), vec!["root", "a", "global"]);
    child_b.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&logn), vec!["root", "b", "global"]);
  }

  // 2-listener scoped MutSync (FastSlice::Two)
  let _dm1 = on_mut_push!(child_a, ScMut2, "a", EventOptions::default());
  let _dm2 = on_mut_push!(child_b, ScMut2, "b", EventOptions::default());
  for _ in 0..6 {
    let mut v = Vec::new();
    root.emit_mut::<ScMut2>(&mut v).unwrap();
    assert!(v.is_empty());
    grandchild_a1.emit_mut::<ScMut2>(&mut v).unwrap();
    assert_eq!(v, vec!["a"]);
    v.clear();
    child_b.emit_mut::<ScMut2>(&mut v).unwrap();
    assert_eq!(v, vec!["b"]);
  }

  // 1-listener, 2-listener, and 4-listener scoped Async (both ready and yielding futures)
  let alog1 = log_new::<&'static str>();
  let _da1 = on_async_push!(child_a, ScAsync1, alog1, "a", EventOptions::default());
  root.emit_async::<ScAsync1>(Arc::new(1)).await.unwrap();
  child_b.emit_async::<ScAsync1>(Arc::new(1)).await.unwrap();
  child_a.emit_async::<ScAsync1>(Arc::new(1)).await.unwrap();
  grandchild_a1.emit_async::<ScAsync1>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&alog1), vec!["a", "a"]);

  let alog2 = log_new::<&'static str>();
  let l2a = Arc::clone(&alog2);
  let _da2a = child_a
    .on_async_default::<ScAsync2, _, _>(move |_| {
      let l = Arc::clone(&l2a);
      async move {
        tokio::task::yield_now().await;
        l.lock().unwrap().push("a");
        Ok(())
      }
    })
    .unwrap();
  let l2b = Arc::clone(&alog2);
  let _da2b = child_b
    .on_async_default::<ScAsync2, _, _>(move |_| {
      let l = Arc::clone(&l2b);
      async move {
        tokio::task::yield_now().await;
        l.lock().unwrap().push("b");
        Ok(())
      }
    })
    .unwrap();
  root.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert!(log_take(&alog2).is_empty());
  grandchild_a1.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&alog2), vec!["a"]);
  child_b.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&alog2), vec!["b"]);

  let alogn = log_new::<&'static str>();
  let _dan1 = on_async_push!(root, ScAsyncN, alogn, "root", EventOptions::default());
  let _dan2 = on_async_push!(child_a, ScAsyncN, alogn, "a", EventOptions::default());
  let _dan3 = on_async_push!(child_b, ScAsyncN, alogn, "b", EventOptions::default());
  let _dan4 = on_async_push!(child_b, ScAsyncN, alogn, "global", EventOptions::global());
  grandchild_a1.emit_async::<ScAsyncN>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&alogn), vec!["root", "a", "global"]);
  child_b.emit_async_parallel::<ScAsyncN>(Arc::new(1), 4).await.unwrap();
  let mut got = log_take(&alogn);
  got.sort_unstable();
  assert_eq!(got, vec!["b", "global", "root"]);

  // 2-listener scoped MutAsync (with yielding future)
  let _dma1 = child_a
    .on_mut_async_default::<ScMutAsync2, _, _>(|mut p, c| async move {
      tokio::task::yield_now().await;
      p.push("a");
      Ok((p, c))
    })
    .unwrap();
  let _dma2 = child_b
    .on_mut_async_default::<ScMutAsync2, _, _>(|mut p, c| async move {
      tokio::task::yield_now().await;
      p.push("b");
      Ok((p, c))
    })
    .unwrap();
  assert_eq!(root.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (Vec::new(), false));
  assert_eq!(grandchild_a1.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (vec!["a"], false));
  assert_eq!(child_b.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (vec!["b"], false));
}

#[tokio::test]
async fn unregistered_emit_non_eviction_unmatched_tls_and_early_exit_has_hooks() {
  cordis_core::event_key!(HotReg => "tls/hot-registered", u32);
  cordis_core::event_key!(Miss00 => "tls/miss-00", u32);
  cordis_core::event_key!(Miss01 => "tls/miss-01", u32);
  cordis_core::event_key!(Miss02 => "tls/miss-02", u32);
  cordis_core::event_key!(Miss03 => "tls/miss-03", u32);
  cordis_core::event_key!(Miss04 => "tls/miss-04", u32);
  cordis_core::event_key!(Miss05 => "tls/miss-05", u32);
  cordis_core::event_key!(Miss06 => "tls/miss-06", u32);
  cordis_core::event_key!(Miss07 => "tls/miss-07", u32);
  cordis_core::event_key!(Miss08 => "tls/miss-08", u32);
  cordis_core::event_key!(Miss09 => "tls/miss-09", u32);
  cordis_core::event_key!(Miss10 => "tls/miss-10", u32);
  cordis_core::event_key!(Miss11 => "tls/miss-11", u32);
  cordis_core::event_key!(Miss12 => "tls/miss-12", u32);
  cordis_core::event_key!(Miss13 => "tls/miss-13", u32);
  cordis_core::event_key!(Miss14 => "tls/miss-14", u32);
  cordis_core::event_key!(Miss15 => "tls/miss-15", u32);
  cordis_core::event_key!(Miss16 => "tls/miss-16", u32);
  cordis_core::event_key!(Miss17 => "tls/miss-17", u32);
  cordis_core::event_key!(LazyAsync => "tls/lazy-async", AsyncMode, u32);

  let root = Context::new();
  let hot_hits = cnt_new();
  let _d_hot = on_cnt!(root, HotReg, hot_hits, EventOptions::default());

  // Warm HotReg into TLS
  for _ in 0..4 {
    root.emit::<HotReg>(&1).unwrap();
  }
  assert_eq!(hot_hits.load(Ordering::SeqCst), 4);

  // Emit 18 distinct unregistered events (>= 16 TLS slots -> guaranteed slot collision) repeatedly
  macro_rules! emit_all_misses {
    ($ctx:expr) => {
      for _ in 0..4 {
        $ctx.emit::<Miss00>(&0).unwrap();
        $ctx.emit::<Miss01>(&0).unwrap();
        $ctx.emit::<Miss02>(&0).unwrap();
        $ctx.emit::<Miss03>(&0).unwrap();
        $ctx.emit::<Miss04>(&0).unwrap();
        $ctx.emit::<Miss05>(&0).unwrap();
        $ctx.emit::<Miss06>(&0).unwrap();
        $ctx.emit::<Miss07>(&0).unwrap();
        $ctx.emit::<Miss08>(&0).unwrap();
        $ctx.emit::<Miss09>(&0).unwrap();
        $ctx.emit::<Miss10>(&0).unwrap();
        $ctx.emit::<Miss11>(&0).unwrap();
        $ctx.emit::<Miss12>(&0).unwrap();
        $ctx.emit::<Miss13>(&0).unwrap();
        $ctx.emit::<Miss14>(&0).unwrap();
        $ctx.emit::<Miss15>(&0).unwrap();
        $ctx.emit::<Miss16>(&0).unwrap();
        $ctx.emit::<Miss17>(&0).unwrap();
      }
    };
  }
  emit_all_misses!(root);
  root.emit::<HotReg>(&2).unwrap();
  assert_eq!(hot_hits.load(Ordering::SeqCst), 5);

  // Now register a listener on previously-missed Miss00: negative TLS cache must invalidate immediately
  let m0_hits = cnt_new();
  let d_m0 = on_cnt!(root, Miss00, m0_hits, EventOptions::default());
  root.emit::<Miss00>(&1).unwrap();
  assert_eq!(m0_hits.load(Ordering::SeqCst), 1);
  d_m0.dispose_sync().unwrap();

  // Repeat with an active unrelated wildcard so wildcard-miss TLS path is exercised too
  let _d_wild = root.on_pattern_default("other/*", |_| Ok(())).unwrap();
  emit_all_misses!(root);
  root.emit::<HotReg>(&3).unwrap();
  assert_eq!(hot_hits.load(Ordering::SeqCst), 6);

  // Verify has_hooks / has_hooks_of / lazy emit helpers
  assert!(root.has_hooks_of::<HotReg>());
  assert!(root.has_hooks_in_scope_of::<HotReg>());
  assert!(!root.has_hooks_of::<Miss01>());
  assert!(!root.has_hooks_in_scope_of::<Miss01>());
  let built = cnt_new();
  let b = Arc::clone(&built);
  root
    .emit_with::<Miss01>(move || {
      b.fetch_add(1, Ordering::SeqCst);
      1
    })
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);

  let b2 = Arc::clone(&built);
  root
    .emit_async_with::<LazyAsync>(move || {
      b2.fetch_add(1, Ordering::SeqCst);
      1
    })
    .await
    .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);
}

#[test]
fn weak_tls_listener_capturing_context_releases_root_and_bus_without_manual_clear() {
  cordis_core::event_key!(WeakTlsEv => "weak.tls.exact", u32);
  cordis_core::event_key!(WeakTlsWildEv => "weak-tls-wild/ping", u32);
  cordis_core::event_key!(WeakTlsBusSentinel => "weak.tls.sentinel", u32);

  // 1. OS worker thread stays alive & parked while Context + listeners drop.
  let root = Context::new();
  let bus_sentinel = Arc::new(111_u64);
  let weak_bus_sentinel = Arc::downgrade(&bus_sentinel);
  // Not disposed manually: drops if and only if RootState and EventBus drop cleanly.
  drop(
    root
      .on_default::<WeakTlsBusSentinel, _>(move |_| {
        let _keep = &bus_sentinel;
        Ok(())
      })
      .unwrap(),
  );

  let exact_tok = Arc::new(222_u64);
  let weak_exact_tok = Arc::downgrade(&exact_tok);
  let captured_exact = root.clone();
  let disp_exact = root
    .on_default::<WeakTlsEv, _>(move |_| {
      let _keep = (&exact_tok, &captured_exact);
      Ok(())
    })
    .unwrap();

  let wild_tok = Arc::new(333_u64);
  let weak_wild_tok = Arc::downgrade(&wild_tok);
  let captured_wild = root.clone();
  let disp_wild = root
    .on_pattern_default("weak-tls-wild/*", move |_| {
      let _keep = (&wild_tok, &captured_wild);
      Ok(())
    })
    .unwrap();

  let ((tx_warm, rx_warm), (tx_exit, rx_exit)) = (std::sync::mpsc::channel::<()>(), std::sync::mpsc::channel::<()>());
  let worker_ctx = root.clone();
  let worker = std::thread::spawn(move || {
    for i in 0..8_u32 {
      worker_ctx.emit::<WeakTlsEv>(&i).unwrap();
      worker_ctx.emit::<WeakTlsWildEv>(&i).unwrap();
      worker_ctx.emit::<WeakTlsBusSentinel>(&i).unwrap();
    }
    drop(worker_ctx);
    tx_warm.send(()).unwrap();
    rx_exit.recv().unwrap();
  });

  rx_warm.recv().unwrap();
  disp_exact.dispose_sync().unwrap();
  disp_wild.dispose_sync().unwrap();
  drop(root);

  // Worker thread is STILL ALIVE and has not cleared TLS; all Arcs must already be freed.
  assert_eq!(weak_exact_tok.strong_count(), 0, "exact listener capturing Context must not be retained by worker TLS");
  assert_eq!(weak_wild_tok.strong_count(), 0, "wildcard listener capturing Context must not be retained by worker TLS");
  assert_eq!(weak_bus_sentinel.strong_count(), 0, "RootState/EventBus must drop cleanly without waiting for worker thread exit");

  tx_exit.send(()).unwrap();
  worker.join().unwrap();

  // 2. Tokio runtime: promote on spawned tasks, dispose & drop while runtime stays alive.
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let root = Context::new();
    let rt_sentinel = Arc::new(444_u64);
    let weak_rt_sentinel = Arc::downgrade(&rt_sentinel);
    drop(
      root
        .on_default::<WeakTlsBusSentinel, _>(move |_| {
          let _keep = &rt_sentinel;
          Ok(())
        })
        .unwrap(),
    );

    let rt_tok = Arc::new(555_u64);
    let weak_rt_tok = Arc::downgrade(&rt_tok);
    let captured = root.clone();
    let disp = root
      .on_default::<WeakTlsEv, _>(move |_| {
        let _keep = (&rt_tok, &captured);
        Ok(())
      })
      .unwrap();

    let mut handles = Vec::new();
    for _ in 0..4 {
      let c = root.clone();
      handles.push(tokio::spawn(async move {
        for i in 0..8_u32 {
          c.emit::<WeakTlsEv>(&i).unwrap();
          c.emit::<WeakTlsBusSentinel>(&i).unwrap();
        }
      }));
    }
    for h in handles {
      h.await.unwrap();
    }

    disp.dispose_sync().unwrap();
    drop(root);

    assert_eq!(weak_rt_tok.strong_count(), 0, "Tokio worker TLS must not retain disposed listener capturing Context");
    assert_eq!(weak_rt_sentinel.strong_count(), 0, "Tokio worker TLS must not retain RootState/EventBus after Context drop");
  });
}

#[test]
fn cross_thread_context_clone_drop_preserves_other_bus_tls_and_no_counter_drift() {
  cordis_core::event_key!(HotBusEv => "cross.drop.hot", u32);
  cordis_core::event_key!(TempBusEv => "cross.drop.temp", u32);

  let hot_bus = Context::new();
  let hot_hits = cnt_new();
  let _hot_disp = on_cnt!(hot_bus, HotBusEv, hot_hits, EventOptions::default());

  // Create 65 unrelated contexts on main thread so at least one collides on (bus_id & 63) with hot_bus.
  let mut colliding_ctxs = Vec::with_capacity(65);
  let mut colliding_weaks = Vec::with_capacity(65);
  for _ in 0..65 {
    let c = Context::new();
    let tok = Arc::new(1_u64);
    colliding_weaks.push(Arc::downgrade(&tok));
    let _d = c
      .on_default::<TempBusEv, _>(move |_| {
        let _keep = &tok;
        Ok(())
      })
      .unwrap();
    colliding_ctxs.push((c, _d));
  }

  let (tx_drop, rx_drop) = std::sync::mpsc::channel::<Context>();
  let (tx_done, rx_done) = std::sync::mpsc::channel::<()>();
  let hot_worker = hot_bus.clone();
  let worker = std::thread::spawn(move || {
    // Warm hot_bus into this worker's TLS.
    for i in 0..8_u32 {
      hot_worker.emit::<HotBusEv>(&i).unwrap();
    }
    // Receive and drop clones created on another thread (previously caused 0.saturating_sub(1) == 0 TLS purges).
    while let Ok(foreign_ctx) = rx_drop.recv() {
      let _ = foreign_ctx.emit::<TempBusEv>(&1);
      drop(foreign_ctx);
    }
    // Hot bus continues emitting cleanly after all cross-thread drops.
    for i in 0..8_u32 {
      hot_worker.emit::<HotBusEv>(&i).unwrap();
    }
    drop(hot_worker);
    tx_done.send(()).unwrap();
  });

  // Send clones of hot_bus and all 65 colliding contexts to be dropped on worker thread.
  for _ in 0..16 {
    tx_drop.send(hot_bus.clone()).unwrap();
  }
  for (c, d) in colliding_ctxs {
    tx_drop.send(c).unwrap();
    d.dispose_sync().unwrap();
  }
  drop(tx_drop);
  rx_done.recv().unwrap();
  worker.join().unwrap();

  assert_eq!(hot_hits.load(Ordering::SeqCst), 16);
  for (idx, w) in colliding_weaks.iter().enumerate() {
    assert_eq!(w.strong_count(), 0, "unrelated context #{idx} listener must be released after cross-thread drop");
  }
}

#[test]
fn reentrant_sync_emit_mutates_and_disposes_listeners_without_refcell_conflict() {
  cordis_core::event_key!(ReentEv => "reentrant.tls.ev", u32);
  cordis_core::event_key!(ReentWildEv => "reentrant-tls-wild/a", u32);

  let root = Context::new();
  let outer_hits = cnt_new();
  let inner_hits = cnt_new();
  let wild_hits = cnt_new();

  let extra_disp: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let ctx_for_cb = root.clone();
  let oh = Arc::clone(&outer_hits);
  let ih = Arc::clone(&inner_hits);
  let ed = Arc::clone(&extra_disp);

  let _outer = root
    .on_default::<ReentEv, _>(move |depth| {
      oh.fetch_add(1, Ordering::SeqCst);
      if *depth == 1 {
        let ih2 = Arc::clone(&ih);
        let d = ctx_for_cb
          .on_default::<ReentEv, _>(move |_| {
            ih2.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
          .unwrap();
        *ed.lock().unwrap() = Some(d);
        // Re-entrant emit while inside TLS-warm callback must not conflict with RefCell borrow.
        ctx_for_cb.emit::<ReentEv>(&0).unwrap();
        if let Some(d) = ed.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
      }
      Ok(())
    })
    .unwrap();

  let ctx_for_wild = root.clone();
  let wh = Arc::clone(&wild_hits);
  let _wild = root
    .on_pattern_default("reentrant-tls-wild/*", move |_| {
      if wh.fetch_add(1, Ordering::SeqCst) == 5 {
        let d = ctx_for_wild.on_default::<ReentWildEv, _>(|_| Ok(())).unwrap();
        ctx_for_wild.emit::<ReentWildEv>(&0).unwrap();
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();

  // Warm both exact and wildcard TLS entries first.
  for _ in 0..5 {
    root.emit::<ReentEv>(&0).unwrap();
    root.emit::<ReentWildEv>(&0).unwrap();
  }
  // Trigger re-entrant mutation + nested emit + disposal from TLS-warm fast path.
  root.emit::<ReentEv>(&1).unwrap();
  root.emit::<ReentWildEv>(&1).unwrap();

  assert_eq!(outer_hits.load(Ordering::SeqCst), 7);
  assert_eq!(inner_hits.load(Ordering::SeqCst), 1);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 7);
}
