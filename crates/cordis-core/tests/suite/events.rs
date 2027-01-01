use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use cordis_core::prelude::{
  AsyncWildcardEvent, DispatchReport, EventControl, EventListenerKind, EventSubscriber, EventSubscriptions, ListenerInfo, ListenerTrace, MutAsyncMode, MutSyncMode, NewListenerEvent,
  RemoveListenerEvent, SkipReason, SkippedListener,
};
use cordis_core::{AbortController, AsyncCascadeMode, AsyncMode, Context, CoreError, Disposable, EventKey, EventOptions, RootHandle, SyncMode};

use crate::common::CountingObserver;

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
cordis_core::event_key!(MutSyncEv => "test/mut-sync", MutSyncMode, Vec<String>);
cordis_core::event_key!(MutSyncMismatch => "test/mut-sync", MutSyncMode, i32);
cordis_core::event_key!(MutSyncWrongMode => "test/mut-sync", SyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncEv => "test/mut-async", MutAsyncMode, Vec<String>);
cordis_core::event_key!(MutAsyncMismatch => "test/mut-async", MutAsyncMode, i32);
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
  let (root, log) = (RootHandle::new(), log_new::<String>());
  let child = root.with_child_scope();
  let d_child = on_push!(child, Ping, log, |v| format!("child:{v}"), EventOptions::default());
  let _d_global = on_push!(root, Ping, log, |v| format!("global:{v}"), EventOptions::global());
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
  assert_eq!((EventOptions::default().get_priority(), opt_p(-10).get_priority()), (0, -10));
  let chained = opt_p(100).with_prepend(true).with_global(true).with_label("audit");
  assert_eq!((chained.get_priority(), chained.is_prepend(), chained.is_global(), chained.get_label()), (100, true, true, Some("audit")));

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
  let root = RootHandle::new();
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

  let root = RootHandle::new();
  let (child, _sibling) = (root.with_child_scope(), root.with_child_scope());
  assert!(root.event_names().is_empty() && root.listeners_of::<Ping>().is_empty());

  let d_sync_late = root.on::<Ping, _>(|_| Ok(()), opt_pl(20, "late")).unwrap();
  let _d_sync_child = child.on::<Ping, _>(|_| Ok(()), opt_pl(0, "child-only")).unwrap();
  let _d_sync_global = root.once::<Ping, _>(|_| Ok(()), opt_pl(-10, "global-once").with_global(true)).unwrap();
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

  let root_in_scope = root.context().listeners_of::<Ping>();
  assert_eq!(root_in_scope.iter().map(|l| l.priority).collect::<Vec<_>>(), vec![-10, 20]);
  assert_eq!(child.listeners(Ping::NAME).len(), 1);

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
  *target_disp.lock().unwrap() = Some(on_push!(root, Ping, log, |v| format!("disposed-mid-emit:{v}"), opt_p(0).with_global(true)));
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
  let root = RootHandle::new();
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
  assert_eq!((root.context().listeners("user.*").len(), child.listeners("user.*").len(), root.listener_priority("user.*", &d_user), root.listener_priority("user.*", &d_any)), (1, 1, Some(-10), None));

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
    (root.listener_count_of::<UserCreated>(), root.has_hooks_of::<UserCreated>(), root.context().listeners_of::<UserCreated>().len(), child.listeners_of::<UserCreated>().len()),
    (4, true, 3, 1)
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

  let (root, order) = (RootHandle::new(), log_new::<String>());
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
  match sync_waiter.await {
    Err(CoreError::Panic(msg)) => assert!(msg.contains("sync-pred-boom"), "unexpected panic msg: {msg}"),
    other => panic!("expected CoreError::Panic, got {other:?}"),
  }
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
  match async_waiter.await {
    Err(CoreError::Panic(msg)) => assert!(msg.contains("async-pred-boom"), "unexpected panic msg: {msg}"),
    other => panic!("expected CoreError::Panic, got {other:?}"),
  }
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
    match w.await {
      Err(CoreError::Panic(msg)) => assert!(msg.contains("race-pred-boom"), "unexpected panic msg: {msg}"),
      other => panic!("expected CoreError::Panic, got {other:?}"),
    }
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

  let d_global_mut = root.on_mut::<MutSyncEv, _>(|_, _| Ok(()), EventOptions::global()).unwrap();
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

  let d_wild_global = root.on_pattern("test/*", |_| Ok(()), EventOptions::global()).unwrap();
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

use crate::common::DropCounter;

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
fn wildcard_backtracking_dos_protection() {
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
  // Repeatedly emit the adversarial 26-segment non-matching event to verify deterministic
  // O(P * E) DP matching without exponential backtracking or false hits in default `cargo test`.
  for _ in 0..32 {
    root.emit::<DosNonMatchingEvent>(&1).unwrap();
  }
  assert_eq!(hits.load(Ordering::Relaxed), 0);
  // Also verify matching multi-wildcard pattern with the same adversarial structure still triggers.
  let match_hits = cnt_new();
  let mh = Arc::clone(&match_hits);
  let dm = root
    .on_pattern(
      "a.**.a.**.a.**.a.**.a.**.a.**.a.**.b",
      move |_| {
        mh.fetch_add(1, Ordering::Relaxed);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  root.emit::<DosNonMatchingEvent>(&1).unwrap();
  assert_eq!((hits.load(Ordering::Relaxed), match_hits.load(Ordering::Relaxed)), (0, 1));
  dm.dispose_sync().unwrap();
  d.dispose_sync().unwrap();
}

#[test]
#[ignore = "latency benchmark for wildcard backtracking DoS protection"]
fn wildcard_backtracking_dos_protection_latency_bench() {
  #[cfg(debug_assertions)]
  const MAX_MS: u64 = 250;
  #[cfg(not(debug_assertions))]
  const MAX_MS: u64 = 50;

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
  let min_elapsed = (0..5)
    .map(|_| {
      let start = std::time::Instant::now();
      root.emit::<DosNonMatchingEvent>(&1).unwrap();
      start.elapsed()
    })
    .min()
    .unwrap();
  assert_eq!(hits.load(Ordering::Relaxed), 0);
  assert!(min_elapsed < std::time::Duration::from_millis(MAX_MS), "26-segment 7-wildcard non-matching emit min of 5 samples took {min_elapsed:?} (expected <{MAX_MS}ms)");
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

#[tokio::test]
async fn cascade_double_next_after_downstream_short_circuit_is_rejected() {
  let (root, log, inner_called) = (Context::new(), log_new::<&'static str>(), Arc::new(AtomicUsize::new(0)));
  let log0 = Arc::clone(&log);
  let _d0 = root
    .on_cascade_async::<CascadeEv, _>(
      move |_, next| {
        let log0 = Arc::clone(&log0);
        Box::pin(async move {
          log0.lock().unwrap().push("layer0:start");
          let first = next().await?;
          assert_eq!(first, "short-circuit");
          let err = next().await.expect_err("second next() after downstream short-circuit must fail");
          assert!(matches!(&err, CoreError::Custom(m) if m.contains("next() called multiple times")), "unexpected error: {err:?}");
          log0.lock().unwrap().push("layer0:done");
          Ok(first)
        })
      },
      opt_p(0),
    )
    .unwrap();

  let log1 = Arc::clone(&log);
  let _d1 = root
    .on_cascade_async::<CascadeEv, _>(
      move |_, _next| {
        let log1 = Arc::clone(&log1);
        Box::pin(async move {
          log1.lock().unwrap().push("layer1:short-circuit");
          Ok("short-circuit".into())
        })
      },
      opt_p(1),
    )
    .unwrap();

  let log2 = Arc::clone(&log);
  let _d2 = root
    .on_cascade_async::<CascadeEv, _>(
      move |_, next| {
        let log2 = Arc::clone(&log2);
        Box::pin(async move {
          log2.lock().unwrap().push("layer2:unexpected");
          next().await
        })
      },
      opt_p(2),
    )
    .unwrap();

  let ic = Arc::clone(&inner_called);
  let out = root
    .cascade_async::<CascadeEv, _>(Arc::new("go".into()), move || {
      ic.fetch_add(1, Ordering::SeqCst);
      Box::pin(async { Ok("inner".into()) })
    })
    .await
    .unwrap();
  assert_eq!(out, "short-circuit");
  assert_eq!(inner_called.load(Ordering::SeqCst), 0, "inner must not be called when layer 1 short-circuits");
  assert_eq!(log_take(&log), vec!["layer0:start", "layer1:short-circuit", "layer0:done"]);

  // Also verify traced path behaves identically.
  let ic = Arc::clone(&inner_called);
  let (out_traced, _report) = root
    .cascade_async_traced::<CascadeEv, _>(Arc::new("go".into()), move || {
      ic.fetch_add(1, Ordering::SeqCst);
      Box::pin(async { Ok("inner".into()) })
    })
    .await;
  assert_eq!(out_traced.unwrap(), "short-circuit");
  assert_eq!(inner_called.load(Ordering::SeqCst), 0, "inner must not be called on traced path either");
  assert_eq!(log_take(&log), vec!["layer0:start", "layer1:short-circuit", "layer0:done"]);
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

  let root = RootHandle::new();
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
  let _ = postcard_roundtrip(&report);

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
  let root = RootHandle::new();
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
  let root = RootHandle::new();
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
  assert!(root.bail::<BailEv, _>(&1).unwrap_err().to_string().contains("boom"));
  let rep = session.report();
  let d = &rep.dispatches[0];
  assert!(rep.has_errors() && d.stopped_by.is_none() && d.called.len() == 1 && d.called[0].error.is_some() && d.skipped[0].reason == SkipReason::PriorError);
  dispose_all([d1, d2]);
  session.clear();

  let d1 = root.on::<BailMismatch, _>(|_| Ok(Some(99)), opt_p(1)).unwrap();
  let d2 = root.on::<BailEv, _>(|_| Ok(None), opt_p(2)).unwrap();
  let mismatch_err = root.bail::<BailEv, _>(&1).unwrap_err();
  assert!(
    matches!(mismatch_err, CoreError::TypeMismatch { .. }) || mismatch_err.to_string().contains("mismatch") || mismatch_err.to_string().contains("type"),
    "unexpected mismatch error: {mismatch_err}"
  );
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
  assert!(root.bail_async::<AsyncBailEv, _>(Arc::new(1)).await.unwrap_err().to_string().contains("aboom"));
  let rep = session.report();
  assert!(rep.has_errors() && rep.dispatches[0].stopped_by.is_none() && rep.dispatches[0].skipped[0].reason == SkipReason::PriorError);
  dispose_all([d1, d2]);
}

#[tokio::test]
async fn wave7_cascade_async_traced_order_skips_short_circuit_mismatch_and_panic_parity() {
  cordis_core::event_key!(CascadeMismatch => "test/cascade", AsyncCascadeMode, String, u64);

  let root = RootHandle::new();
  let (child, session) = (root.with_child_scope(), root.trace_events());
  let _d_oos = child.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "oos")).unwrap();
  let _d1 = root.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("l1({})", next().await?)) }), opt_pl(2, "l1")).unwrap();
  let _d2 = root.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("l2({})", next().await?)) }), opt_pl(3, "l2")).unwrap();

  assert_eq!(root.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "l1(l2(core))");
  let d = &session.report().dispatches[0];
  assert_eq!(called_labels(d), vec![Some("l1"), Some("l2")]);
  assert!(d.called[0].event == "test/cascade" && d.skipped[0].event == "test/cascade");
  assert_eq!(skipped_pairs(d), vec![(Some("oos"), SkipReason::OutOfScope)]);

  let root2 = RootHandle::new();
  let s2 = root2.trace_events();
  let _sc1 = root2.on_cascade_async::<CascadeEv, _>(|_, _| Box::pin(async { Ok("short".into()) }), opt_pl(1, "sc1")).unwrap();
  let _sc2 = root2.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "sc2")).unwrap();
  assert_eq!(root2.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "short");
  let d2 = &s2.report().dispatches[0];
  assert!(d2.stopped_by.is_some() && d2.called.len() == 1);
  assert_eq!(skipped_pairs(d2), vec![(Some("sc2"), SkipReason::PropagationStopped)]);

  let root3 = RootHandle::new();
  let s3 = root3.trace_events();
  let _mm = root3.on_cascade_async::<CascadeMismatch, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "mm")).unwrap();
  let _after = root3.on_cascade_async::<CascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "after")).unwrap();
  let mm_err = root3.cascade_async::<CascadeEv, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.expect_err("mismatched cascade listener must fail");
  assert!(matches!(&mm_err, CoreError::Custom(m) if m.contains("mismatch") || m.contains("type")), "expected type mismatch error, got {mm_err:?}");
  let r3 = s3.report();
  assert!(r3.has_errors() && r3.dispatches[0].called.len() == 1 && r3.dispatches[0].called[0].error.is_some() && r3.dispatches[0].skipped[0].reason == SkipReason::PriorError);

  for traced in [false, true] {
    let ctx = RootHandle::new();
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

  let root = RootHandle::new();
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

  assert!(root.all_listeners().len() >= 6 && root.context().all_listeners().iter().all(|l| l.matches_scope));
  assert!(!root.context().all_listeners().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(child.all_listeners().iter().any(|l| l.label.as_deref() == Some("only-in-child")));
  assert!(!root.context().has_hooks("w7/child-only") && !root.context().has_hooks_of::<ChildOnlyEv>());
  assert!(child.has_hooks("w7/child-only") && child.has_hooks_of::<ChildOnlyEv>());
}

#[tokio::test]
async fn emit_async_delivers_to_async_wildcards_alongside_exact_listener() {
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

  root.emit_async::<FastAsyncWildEv>(Arc::new(10)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (11, 10, 10));

  d_any.dispose().await.unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(5)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (16, 10, 15));

  d_pat.dispose().await.unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(7)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst), pat_hits.load(Ordering::SeqCst)) == (23, 10, 15));

  let _d_any2 = root.on_any_async_default(wild_cb(&any_hits)).unwrap();
  root.emit_async::<FastAsyncWildEv>(Arc::new(3)).await.unwrap();
  assert!((exact_hits.load(Ordering::SeqCst), any_hits.load(Ordering::SeqCst)) == (26, 13));
}

#[test]
fn max_listeners_guard_hook_wildcards_and_priority_preservation() {
  let (root, warnings, order) = (RootHandle::new(), log_new::<cordis_core::MaxListenersWarning>(), log_new::<i32>());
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

#[test]
fn has_hooks_respects_exact_wildcard_pattern_buckets() {
  let root = Context::new();
  let _catch_all = root.on_any_default(|_| Ok(())).unwrap();
  assert!(root.has_hooks("**") && !root.has_hooks("user.*") && root.has_hooks("user.login"));
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let _pat = child.on_pattern_default("user.*", |_| Ok(())).unwrap();
  assert!(child.has_hooks("user.*") && !sibling.has_hooks("user.*") && !root.has_hooks("user.*"));
}

#[tokio::test]
async fn cascade_async_traced_prescan_mismatch_and_dropped_unpolled_next() {
  use std::future::ready;
  cordis_core::event_key!(CascadeMismatchEv => "cascade.mismatch.traced", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(CascadeMismatchWrong => "cascade.mismatch.traced", SyncMode, u32, ());

  let root = RootHandle::new();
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
  let (root, built, seen) = (RootHandle::new(), cnt_new(), cnt_new());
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
  let par_err = root
    .emit_async_parallel_with::<ParParityEv>(
      move || {
        b2.fetch_add(1, Ordering::SeqCst);
        7
      },
      2,
    )
    .await
    .expect_err("failing parallel listener must return AggregateError");
  assert!(!par_err.errors.is_empty(), "expected at least one error in AggregateError, got {par_err:?}");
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
  let (root, warnings) = (RootHandle::new(), log_new::<cordis_core::MaxListenersWarning>());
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
async fn smallbuf_overflow_multi_pattern_priority() {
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
}

#[test]
fn scoped_sync_and_mut_isolation_across_siblings_repeated_emits_and_wildcards() {
  cordis_core::event_key!(ScSync => "p0.iso.sync", u32);
  cordis_core::event_key!(ScMut => "p0.iso.mut", MutSyncMode, Vec<u32>);

  let (root, sync_hits, mut_hits, wild_hits) = (Context::new(), cnt_new(), cnt_new(), cnt_new());
  let (child_a, child_b) = (root.with_child_scope(), root.with_child_scope());
  let grandchild_a = child_a.with_child_scope();
  let _d_sync = on_cnt!(child_a, ScSync, sync_hits, EventOptions::default());
  let mh = Arc::clone(&mut_hits);
  let _d_mut = child_a
    .on_mut_default::<ScMut, _>(move |v, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      v.push(1);
      Ok(())
    })
    .unwrap();

  let mut buf = Vec::new();
  let run = |ctx: &Context, n: u32, buf: &mut Vec<u32>, exp: usize| {
    for i in 0..n {
      ctx.emit::<ScSync>(&i).unwrap();
      ctx.emit_mut::<ScMut>(buf).unwrap();
    }
    assert_eq!((sync_hits.load(Ordering::SeqCst), mut_hits.load(Ordering::SeqCst), buf.len()), (exp, exp, exp));
  };
  run(&root, 16, &mut buf, 0);
  run(&child_b, 16, &mut buf, 0);
  run(&child_a, 10, &mut buf, 10);
  run(&grandchild_a, 6, &mut buf, 16);
  run(&root, 8, &mut buf, 16);
  run(&child_b, 8, &mut buf, 16);

  let _d_unrel = root.on_pattern_default("unrelated.ns.*", |_| Ok(())).unwrap();
  run(&child_b, 12, &mut buf, 16);
  run(&child_a, 4, &mut buf, 20);

  let wh = Arc::clone(&wild_hits);
  let _d_wild = child_a
    .on_pattern_default("p0.iso.*", move |_| {
      wh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  run(&root, 8, &mut buf, 20);
  run(&child_b, 8, &mut buf, 20);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 0);
  child_a.emit::<ScSync>(&1).unwrap();
  assert_eq!((sync_hits.load(Ordering::SeqCst), wild_hits.load(Ordering::SeqCst)), (21, 1));
}

#[test]
fn cross_thread_disposal_reentrant_cleanup_and_zero_worker_retention() {
  cordis_core::event_key!(EvA => "p1.tls.ev_a", u32);
  cordis_core::event_key!(EvB => "p1.tls.ev_b", u32);
  cordis_core::event_key!(WildEv => "weak-tls-wild/ping", u32);
  cordis_core::event_key!(SentinelEv => "weak.tls.sentinel", u32);

  // 1. Temp clones + cross-thread disposal releases closure immediately.
  let (root, tok, hits) = (Context::new(), Arc::new(42_u64), cnt_new());
  let (wtok, h) = (Arc::downgrade(&tok), Arc::clone(&hits));
  let sub = root
    .on_default::<EvA, _>(move |_| {
      let _k = &tok;
      h.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _sb = root.on_default::<EvB, _>(|_| Ok(())).unwrap();
  for _ in 0..16 {
    let tmp = root.clone();
    tmp.emit::<EvA>(&1).unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 16);

  let ((tx_r, rx_r), (tx_g, rx_g), wctx) = (std::sync::mpsc::channel(), std::sync::mpsc::channel(), root.clone());
  let w = std::thread::spawn(move || {
    for _ in 0..8 {
      wctx.emit::<EvA>(&1).unwrap();
    }
    tx_r.send(()).unwrap();
    rx_g.recv().unwrap();
    wctx.emit::<EvA>(&1).unwrap();
  });
  rx_r.recv().unwrap();
  sub.dispose_sync().unwrap();
  tx_g.send(()).unwrap();
  w.join().unwrap();
  assert_eq!(wtok.strong_count(), 0);

  // 2. Parked worker + context-capturing exact & wildcard listeners drop without worker exit.
  let (bus, s_tok, e_tok, w_tok) = (Context::new(), Arc::new(1_u64), Arc::new(2_u64), Arc::new(3_u64));
  let (ws, we, ww) = (Arc::downgrade(&s_tok), Arc::downgrade(&e_tok), Arc::downgrade(&w_tok));
  drop(
    bus
      .on_default::<SentinelEv, _>(move |_| {
        let _k = &s_tok;
        Ok(())
      })
      .unwrap(),
  );
  let (ce, cw) = (bus.clone(), bus.clone());
  let de = bus
    .on_default::<EvA, _>(move |_| {
      let _k = (&e_tok, &ce);
      Ok(())
    })
    .unwrap();
  let dw = bus
    .on_pattern_default("weak-tls-wild/*", move |_| {
      let _k = (&w_tok, &cw);
      Ok(())
    })
    .unwrap();
  let ((tx_w, rx_w), (tx_x, rx_x), wb) = (std::sync::mpsc::channel(), std::sync::mpsc::channel(), bus.clone());
  let w2 = std::thread::spawn(move || {
    for i in 0..8_u32 {
      wb.emit::<EvA>(&i).unwrap();
      wb.emit::<WildEv>(&i).unwrap();
      wb.emit::<SentinelEv>(&i).unwrap();
    }
    drop(wb);
    tx_w.send(()).unwrap();
    rx_x.recv().unwrap();
  });
  rx_w.recv().unwrap();
  de.dispose_sync().unwrap();
  dw.dispose_sync().unwrap();
  drop(bus);
  assert_eq!((we.strong_count(), ww.strong_count(), ws.strong_count()), (0, 0, 0));
  tx_x.send(()).unwrap();
  w2.join().unwrap();

  // 3. Re-entrant cross-bus disposal & Tokio runtime worker release.
  let (ba, bb, tb) = (Context::new(), Context::new(), Arc::new(77_u64));
  let wtb = Arc::downgrade(&tb);
  let db = bb
    .on_default::<EvB, _>(move |_| {
      let _k = &tb;
      Ok(())
    })
    .unwrap();
  for _ in 0..4 {
    bb.emit::<EvB>(&1).unwrap();
  }
  let ds = Arc::new(Mutex::new(Some(db)));
  let _da = ba
    .on_default::<EvA, _>(move |_| {
      if let Some(d) = ds.lock().unwrap().take() {
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();
  for _ in 0..4 {
    ba.emit::<EvA>(&1).unwrap();
  }
  assert_eq!(wtb.strong_count(), 0);

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let (r, rs, rtok) = (Context::new(), Arc::new(4_u64), Arc::new(5_u64));
    let (wrs, wrtok, cap) = (Arc::downgrade(&rs), Arc::downgrade(&rtok), r.clone());
    drop(
      r.on_default::<SentinelEv, _>(move |_| {
        let _k = &rs;
        Ok(())
      })
      .unwrap(),
    );
    let d = r
      .on_default::<EvA, _>(move |_| {
        let _k = (&rtok, &cap);
        Ok(())
      })
      .unwrap();
    let mut hs = Vec::new();
    for _ in 0..4 {
      let c = r.clone();
      hs.push(tokio::spawn(async move {
        for i in 0..8_u32 {
          c.emit::<EvA>(&i).unwrap();
          c.emit::<SentinelEv>(&i).unwrap();
        }
      }));
    }
    for h in hs {
      h.await.unwrap();
    }
    d.dispose_sync().unwrap();
    drop(r);
    assert_eq!((wrtok.strong_count(), wrs.strong_count()), (0, 0));
  });

  // 4. Cross-thread foreign Context clone drops (65 colliding buses) preserve hot bus and release all.
  let (hot, hhits) = (Context::new(), cnt_new());
  let _hd = on_cnt!(hot, EvA, hhits, EventOptions::default());
  let mut cols = Vec::with_capacity(65);
  let mut cweaks = Vec::with_capacity(65);
  for _ in 0..65 {
    let (c, t) = (Context::new(), Arc::new(1_u64));
    cweaks.push(Arc::downgrade(&t));
    let d = c
      .on_default::<EvB, _>(move |_| {
        let _k = &t;
        Ok(())
      })
      .unwrap();
    cols.push((c, d));
  }
  let ((tx_d, rx_d), (tx_dn, rx_dn), hw) = (std::sync::mpsc::channel::<Context>(), std::sync::mpsc::channel(), hot.clone());
  let w3 = std::thread::spawn(move || {
    for i in 0..8_u32 {
      hw.emit::<EvA>(&i).unwrap();
    }
    while let Ok(fc) = rx_d.recv() {
      let _ = fc.emit::<EvB>(&1);
    }
    for i in 0..8_u32 {
      hw.emit::<EvA>(&i).unwrap();
    }
    drop(hw);
    tx_dn.send(()).unwrap();
  });
  for _ in 0..16 {
    tx_d.send(hot.clone()).unwrap();
  }
  for (c, d) in cols {
    tx_d.send(c).unwrap();
    d.dispose_sync().unwrap();
  }
  drop(tx_d);
  rx_dn.recv().unwrap();
  w3.join().unwrap();
  assert_eq!(hhits.load(Ordering::SeqCst), 16);
  assert!(cweaks.iter().all(|w| w.strong_count() == 0));
}

#[test]
fn p2_scoped_trace_session_isolation_truncation_and_max_listeners_lowering() {
  cordis_core::event_key!(TrEvA => "p2.trace.a", u32);
  cordis_core::event_key!(TrEvB => "p2.trace.b", u32);
  cordis_core::event_key!(CapEv => "p2.cap.ev", u32);

  let root = RootHandle::new();
  let (ca, cb) = (root.with_child_scope(), root.with_child_scope());
  let (_da, _db) = (ca.on_default::<TrEvA, _>(|_| Ok(())).unwrap(), cb.on_default::<TrEvB, _>(|_| Ok(())).unwrap());
  let sr = root.trace_events();
  ca.emit::<TrEvA>(&1).unwrap();
  cb.emit::<TrEvB>(&2).unwrap();
  let ra = ca.event_trace_report();
  assert!(ra.dispatches.len() == 1 && ra.dispatches[0].event == TrEvA::NAME && ra.not_called.is_empty() && ra.dropped_dispatches == 0 && !ra.is_truncated());
  assert_eq!(sr.finish().dispatches.len(), 2);

  root.set_event_trace_limit(2);
  let st = root.trace_events();
  for i in 0..5_u32 {
    ca.emit::<TrEvA>(&i).unwrap();
  }
  let rt = st.finish();
  assert!(rt.dispatches.len() == 2 && rt.dropped_dispatches == 3 && rt.is_truncated());

  root.set_event_trace_limit(0);
  let sz = root.trace_events();
  ca.emit::<TrEvA>(&1).unwrap();
  ca.emit::<TrEvA>(&2).unwrap();
  let rz = sz.finish();
  assert!(rz.dispatches.is_empty() && rz.dropped_dispatches == 2 && rz.is_truncated());

  let warnings = log_new::<cordis_core::MaxListenersWarning>();
  let w = Arc::clone(&warnings);
  root.set_max_listeners_hook(move |warn| w.lock().unwrap().push(warn.clone()));
  root.set_max_listeners(5);
  let mut hs: Vec<Disposable> = (0..5).map(|_| root.on_default::<CapEv, _>(|_| Ok(())).unwrap()).collect();
  assert!(warnings.lock().unwrap().is_empty());
  root.set_max_listeners(2);
  hs.push(root.on_default::<CapEv, _>(|_| Ok(())).unwrap());
  let ws = warnings.lock().unwrap();
  assert_eq!((ws.len(), ws[0].max, ws[0].count), (1, 2, 6));
  drop(ws);
  dispose_all(hs.drain(2..));
  for _ in 0..5 {
    root.on_default::<CapEv, _>(|_| Ok(())).unwrap().dispose_sync().unwrap();
  }
  assert_eq!(warnings.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn p2_bail_cascade_traced_all_listeners_order_o1_priority_and_readonly_emitter() {
  cordis_core::event_key!(BailSyncEv => "p2.bail.sync", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(BailAsyncEv => "p2.bail.async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(CascEv => "p2.cascade.traced", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(OrdA => "ord.a", u32);
  cordis_core::event_key!(OrdB => "ord.b", u32);
  cordis_core::event_key!(OrdAsync => "ord.async", AsyncMode, u32);

  let (root, other_bus) = (RootHandle::new(), Context::new());
  let _b1 = root.on::<BailSyncEv, _>(|_| Ok(None), opt_pl(1, "s1")).unwrap();
  let _b2 = root.on::<BailSyncEv, _>(|v| Ok(Some(*v * 2)), opt_pl(2, "s2")).unwrap();
  let _b3 = root.on::<BailSyncEv, _>(|_| Ok(Some(999)), opt_pl(3, "s3")).unwrap();
  let _ba1 = root.on_async::<BailAsyncEv, _, _>(|v| async move { Ok(Some(*v + 1)) }, opt_pl(1, "a1")).unwrap();
  let _ba2 = root.on_async::<BailAsyncEv, _, _>(|_| async { Ok(Some(0)) }, opt_pl(2, "a2")).unwrap();
  let _c1 = root.on_cascade_async::<CascEv, _>(|p, next| Box::pin(async move { Ok(*p + next().await?) }), opt_pl(1, "c1")).unwrap();
  let _c2 = root.on_cascade_async::<CascEv, _>(|p, _| Box::pin(async move { Ok(*p * 10) }), opt_pl(2, "c2")).unwrap();
  let _c3 = root.on_cascade_async::<CascEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(3, "c3")).unwrap();

  let sess = root.trace_events();
  let (sr, srep) = root.bail_traced::<BailSyncEv, _>(&21);
  assert!(sr.unwrap() == Some(42) && srep.called.len() == 2 && srep.skipped.len() == 1 && srep.is_propagation_stopped());
  let (ar, arep) = root.bail_async_traced::<BailAsyncEv, _>(Arc::new(41)).await;
  assert!(ar.unwrap() == Some(42) && arep.called.len() == 1 && arep.skipped.len() == 1 && arep.is_propagation_stopped());
  let (cr, crep) = root.cascade_async_traced::<CascEv, _>(Arc::new(5), || Box::pin(async { Ok(999) })).await;
  assert!(cr.unwrap() == 55 && crep.called.len() == 2 && crep.skipped.len() == 1 && crep.is_propagation_stopped());
  assert_eq!(sess.finish().dispatches.len(), 3);

  let (r2, child) = {
    let r = RootHandle::new();
    let c = r.with_child_scope();
    (r, c)
  };
  let d_b10 = r2.on::<OrdB, _>(|_| Ok(()), opt_pl(10, "b10")).unwrap();
  let _d_bn = r2.on::<OrdB, _>(|_| Ok(()), opt_pl(-5, "b-5")).unwrap();
  let _d_a2 = r2.on::<OrdA, _>(|_| Ok(()), opt_pl(0, "a-append")).unwrap();
  let _d_a1 = r2.on::<OrdA, _>(|_| Ok(()), opt_pl(0, "a-prepend").with_prepend(true)).unwrap();
  let d_wild = r2.on_pattern("ord.*", |_| Ok(()), opt_pl(7, "wild")).unwrap();
  let _d_child = child.on::<OrdA, _>(|_| Ok(()), opt_pl(5, "child-only")).unwrap();
  let d_other = other_bus.on::<OrdB, _>(|_| Ok(()), opt_p(3)).unwrap();

  let labels = |xs: Vec<ListenerInfo>| xs.into_iter().filter_map(|l| l.label).collect::<Vec<_>>();
  assert_eq!(labels(r2.all_listeners()), vec!["wild", "a-prepend", "a-append", "child-only", "b-5", "b10"]);
  assert_eq!(labels(r2.context().all_listeners()), vec!["wild", "a-prepend", "a-append", "b-5", "b10"]);
  assert_eq!(
    (
      r2.listener_priority_of::<OrdB>(&d_b10),
      r2.listener_priority_of::<OrdA>(&d_b10),
      r2.listener_priority("ord.*", &d_wild),
      r2.listener_priority("ord.a", &d_wild),
      r2.listener_priority("other.a", &d_wild),
      r2.listener_priority_of::<OrdB>(&d_other)
    ),
    (Some(10), None, Some(7), Some(7), None, None)
  );
  d_b10.dispose_sync().unwrap();
  assert_eq!(r2.listener_priority_of::<OrdB>(&d_b10), None);

  assert!(r2.has_any_hooks() && r2.has_hooks_of::<OrdA>() && r2.listener_count("ord.*") == 1 && r2.context().all_listeners().len() == 4);
  let ah = cnt_new();
  let ahc = Arc::clone(&ah);
  let _da = r2
    .on_async_default::<OrdAsync, _, _>(move |_| {
      let c = Arc::clone(&ahc);
      async move {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  r2.emit::<OrdA>(&1).unwrap();
  r2.emit_async::<OrdAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(ah.load(Ordering::SeqCst), 1);
  assert!(!r2.with_child_scope().has_hooks_of::<OrdA>());
}

#[tokio::test]
async fn remove_all_listeners_modes_scopes_reentrant_drops_and_reregistration() {
  cordis_core::event_key!(BulkA => "bulk.a", u32);
  cordis_core::event_key!(BulkB => "bulk.b", u32);

  let (root, ha, hb, hw) = (RootHandle::new(), cnt_new(), cnt_new(), cnt_new());
  let (child, sibling) = (root.with_child_scope(), root.with_child_scope());
  let d_a1 = on_cnt!(root, BulkA, ha, EventOptions::default());
  let d_ac = on_cnt!(child, BulkA, ha, EventOptions::default());
  let d_as = sibling.on_default::<BulkA, _>(|_| Ok(())).unwrap();
  let d_b = on_cnt!(root, BulkB, hb, EventOptions::default());
  let hwc = Arc::clone(&hw);
  let d_w1 = root
    .on_pattern_default("bulk.*", move |_| {
      hwc.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let d_w2 = root.on_any_default(|_| Ok(())).unwrap();

  for _ in 0..8 {
    root.emit::<BulkA>(&1).unwrap();
  }
  assert_eq!((ha.load(Ordering::Relaxed), hw.load(Ordering::Relaxed)), (8, 8));
  assert_eq!((root.context().remove_all_listeners_of::<BulkA>(), root.context().remove_all_listeners_of::<BulkA>()), (1, 0));
  d_a1.dispose_sync().unwrap();

  child.emit::<BulkA>(&1).unwrap();
  assert_eq!(ha.load(Ordering::Relaxed), 9);
  assert_eq!((root.remove_all_listeners_of::<BulkA>(), root.remove_all_listeners(Some(BulkA::NAME))), (2, 0));
  dispose_all([d_ac, d_as]);

  assert_eq!((root.remove_all_listeners(Some("bulk.*")), root.remove_all_listeners(Some("bulk.*"))), (1, 0));
  d_w1.dispose_sync().unwrap();
  root.emit::<BulkB>(&1).unwrap();
  assert_eq!((hb.load(Ordering::Relaxed), hw.load(Ordering::Relaxed)), (1, 9));
  assert_eq!(root.remove_all_listeners(None), 2);
  assert!(!root.has_any_hooks() && root.event_names().is_empty());
  dispose_all([d_b, d_w2]);

  // Re-entrant bulk removal inside once listener
  let (rr, sh, ccb) = (cnt_new(), cnt_new(), root.clone());
  let (rrc, shc) = (Arc::clone(&rr), Arc::clone(&sh));
  let d_once = root
    .once::<BulkA, _>(
      move |_| {
        rrc.store(ccb.remove_all_listeners(Some(BulkA::NAME)), Ordering::SeqCst);
        Ok(())
      },
      opt_p(1),
    )
    .unwrap();
  let d_sec = root
    .on::<BulkA, _>(
      move |_| {
        shc.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_p(2),
    )
    .unwrap();
  root.on_default::<BulkA, _>(|_| Ok(())).unwrap().dispose_sync().unwrap();
  root.emit::<BulkA>(&1).unwrap();
  assert_eq!((rr.load(Ordering::SeqCst), sh.load(Ordering::SeqCst), root.has_any_hooks()), (1, 0, false));
  dispose_all([d_once, d_sec]);

  // Idempotent on empty bus + all modes + DropCounter + streams + re-registration
  let r2 = RootHandle::new();
  assert_eq!(
    (
      r2.remove_all_listeners(None),
      r2.remove_all_listeners(Some(Ping::NAME)),
      r2.remove_all_listeners_of::<Ping>(),
      r2.remove_all_listeners(Some("user.*")),
      r2.remove_all_listeners(Some("invalid.*bad"))
    ),
    (0, 0, 0, 0, 0)
  );
  let (drops, sh2, ah2, ac) = (cnt_new(), cnt_new(), cnt_new(), AbortController::new());
  let (dc1, dc2, dc3) = (DropCounter(Arc::clone(&drops)), DropCounter(Arc::clone(&drops)), DropCounter(Arc::clone(&drops)));
  let s1 = Arc::clone(&sh2);
  let d_p1 = r2
    .on::<Ping, _>(
      move |_| {
        let _ = &dc1;
        s1.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_pl(10, "ping-1").with_signal(ac.signal()),
    )
    .unwrap();
  let _dp_o = r2.once::<Ping, _>(|_| Ok(()), opt_pl(-5, "ping-once")).unwrap();
  let _dp_c = r2.on::<Ping, _>(|_| Ok(()), opt_pl(0, "ping-cap").with_max_calls(3)).unwrap();
  let _d_op = on_cnt!(r2, OtherPing, sh2, EventOptions::default());
  let a2 = Arc::clone(&ah2);
  let _da = r2
    .on_async_default::<AsyncEv, _, _>(move |_| {
      let a = Arc::clone(&a2);
      async move {
        a.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _dm = on_mut_push!(r2, MutSyncEv, "m", EventOptions::default());
  let _dma = on_mut_async_push!(r2, MutAsyncEv, "ma", EventOptions::default());
  let _dc = r2.on_cascade_async_default::<CascadeEv, _>(|_, next| Box::pin(async move { Ok(format!("c({})", next().await?)) })).unwrap();
  let _dwu = r2
    .on_pattern(
      "user.*",
      move |_| {
        let _ = &dc2;
        Ok(())
      },
      opt_pl(0, "w-user"),
    )
    .unwrap();
  let _dwua = r2.on_pattern_async("user.*", |_| async { Ok(()) }, EventOptions::default()).unwrap();
  let _dwd = r2
    .on_pattern_default("user.**", move |_| {
      let _ = &dc3;
      Ok(())
    })
    .unwrap();
  let _dwa = r2.on_any_default(|_| Ok(())).unwrap();
  let _dws = r2.on_pattern_default("*", |_| Ok(())).unwrap();

  for _ in 0..3 {
    r2.emit::<OtherPing>(&1).unwrap();
  }
  assert_eq!(sh2.load(Ordering::SeqCst), 3);
  assert_eq!((r2.remove_all_listeners_of::<Ping>(), r2.listener_count_of::<Ping>(), drops.load(Ordering::SeqCst), r2.remove_all_listeners_of::<Ping>()), (3, 1, 1, 0));
  assert!(r2.listeners_of::<Ping>().iter().all(|l| l.kind == EventListenerKind::Wildcard) && r2.listener_priority_of::<Ping>(&d_p1).is_none());
  d_p1.dispose_sync().unwrap();
  assert_eq!(r2.remove_all_listeners(Some(OtherPing::NAME)), 1);
  r2.emit::<OtherPing>(&2).unwrap();
  assert_eq!(sh2.load(Ordering::SeqCst), 3);
  assert_eq!(
    (
      r2.remove_all_listeners(Some("user.*")),
      r2.listener_count("user.*"),
      drops.load(Ordering::SeqCst),
      r2.listener_count("user.**"),
      r2.listener_count("**"),
      r2.listener_count("*"),
      r2.remove_all_listeners(Some("user.*"))
    ),
    (2, 0, 2, 1, 1, 1, 0)
  );
  assert_eq!((r2.remove_all_listeners(None), drops.load(Ordering::SeqCst), r2.remove_all_listeners(None)), (7, 3, 0));
  assert!(!r2.has_any_hooks() && r2.event_names().is_empty());

  r2.emit_async::<AsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(ah2.load(Ordering::SeqCst), 0);
  let mut mv = Vec::new();
  assert!(!r2.emit_mut::<MutSyncEv>(&mut mv).unwrap() && mv.is_empty());
  assert_eq!(r2.emit_mut_async::<MutAsyncEv>(Vec::new()).await.unwrap(), (Vec::new(), false));
  assert_eq!(r2.cascade_async::<CascadeEv, _>(Arc::new("x".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap(), "core");

  let re = cnt_new();
  let _dr1 = on_cnt!(r2, OtherPing, re, EventOptions::default());
  let rec = Arc::clone(&re);
  let _dr2 = r2
    .on_pattern_default("user.*", move |_| {
      rec.fetch_add(10, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  r2.emit::<OtherPing>(&9).unwrap();
  r2.emit::<UserCreated>(&9).unwrap();
  assert_eq!((re.load(Ordering::SeqCst), r2.remove_all_listeners(None), r2.has_any_hooks()), (11, 2, false));
}

#[tokio::test]
async fn diagnostic_getters_remaining_calls_scoped_fast_paths_and_reentrancy() {
  cordis_core::event_key!(DiagSync => "diag/sync", u32);
  cordis_core::event_key!(DiagAsync => "diag/async", AsyncMode, u32);
  cordis_core::event_key!(ScSync1 => "sc/sync1", u32);
  cordis_core::event_key!(ScSync2 => "sc/sync2", u32);
  cordis_core::event_key!(ScSyncN => "sc/syncN", u32);
  cordis_core::event_key!(ScMut2 => "sc/mut2", MutSyncMode, Vec<&'static str>);
  cordis_core::event_key!(ScAsync1 => "sc/async1", AsyncMode, u32);
  cordis_core::event_key!(ScAsync2 => "sc/async2", AsyncMode, u32);
  cordis_core::event_key!(ScAsyncN => "sc/asyncN", AsyncMode, u32);
  cordis_core::event_key!(ScMutAsync2 => "sc/mutasync2", MutAsyncMode, Vec<&'static str>);
  cordis_core::event_key!(ReentEv => "reentrant.tls.ev", u32);
  cordis_core::event_key!(ReentWildEv => "reentrant-tls-wild/a", u32);

  // 1. Diagnostic getters & remaining_calls countdown
  let root = RootHandle::new();
  let (child, cem) = (root.with_child_scope(), root.with_child_scope());
  assert!(!root.is_event_tracing_enabled() && root.max_listeners() == 0 && root.event_trace_report().is_empty());
  root.set_max_listeners(42);
  root.set_event_trace_limit(128);
  root.set_event_tracing(true);
  assert_eq!((root.max_listeners(), cem.max_listeners(), root.event_trace_limit(), cem.event_trace_limit()), (42, 42, 128, 128));
  assert!(root.is_event_tracing_enabled() && cem.is_event_tracing_enabled());

  let _d1 = root.on::<DiagSync, _>(|_| Ok(()), opt_l("uncapped")).unwrap();
  let _d2 = root.once::<DiagSync, _>(|_| Ok(()), opt_l("once")).unwrap();
  let _d3 = root.on::<DiagSync, _>(|_| Ok(()), EventOptions::times(3).with_label("times3")).unwrap();
  let _d4 = child.on::<DiagSync, _>(|_| Ok(()), opt_l("child-only")).unwrap();
  let _d5 = root.on_async::<DiagAsync, _, _>(|_| async { Ok(()) }, EventOptions::max_calls(2).with_label("async2")).unwrap();
  let _d6 = root.on_pattern("diag/*", |_| Ok(()), EventOptions::max_calls(2).with_label("wild2")).unwrap();

  let rem_of = |infos: &[ListenerInfo], lbl: &str| infos.iter().find(|i| i.label.as_deref() == Some(lbl)).map(|i| i.remaining_calls);
  let infos = root.context().listeners_of::<DiagSync>();
  assert_eq!((rem_of(&infos, "uncapped"), rem_of(&infos, "once"), rem_of(&infos, "times3"), rem_of(&infos, "wild2")), (Some(None), Some(Some(1)), Some(Some(3)), Some(Some(2))));
  for info in &infos {
    assert_eq!(postcard_roundtrip(info).remaining_calls, info.remaining_calls);
  }
  assert_eq!(rem_of(&root.context().listeners_of::<DiagAsync>(), "async2"), Some(Some(2)));

  root.emit::<DiagSync>(&1).unwrap();
  let infos = root.context().listeners_of::<DiagSync>();
  assert_eq!((rem_of(&infos, "uncapped"), rem_of(&infos, "once"), rem_of(&infos, "times3"), rem_of(&infos, "wild2")), (Some(None), None, Some(Some(2)), Some(Some(1))));
  child.emit::<DiagSync>(&2).unwrap();
  let infos = root.context().listeners_of::<DiagSync>();
  assert_eq!((rem_of(&infos, "times3"), rem_of(&infos, "wild2")), (Some(Some(1)), None));
  root.emit::<DiagSync>(&3).unwrap();
  assert_eq!(rem_of(&root.context().listeners_of::<DiagSync>(), "times3"), None);

  root.emit_async::<DiagAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(rem_of(&root.context().listeners_of::<DiagAsync>(), "async2"), Some(Some(1)));
  root.emit_async::<DiagAsync>(Arc::new(2)).await.unwrap();
  assert_eq!(rem_of(&root.context().listeners_of::<DiagAsync>(), "async2"), None);
  assert_eq!((root.event_trace_report().dispatch_count(), child.event_trace_report().dispatch_count()), (5, 1));
  root.set_event_tracing(false);
  assert!(!root.is_event_tracing_enabled());

  // 2. Scoped 1/2/Many sync, mut_sync, async, parallel, and mut_async isolation
  let r2 = Context::new();
  let (ca, cb) = (r2.with_child_scope(), r2.with_child_scope());
  let gca = ca.with_child_scope();
  let (l1, l2, ln) = (log_new::<&'static str>(), log_new::<&'static str>(), log_new::<&'static str>());
  let _s1 = on_push!(ca, ScSync1, l1, "a", EventOptions::default());
  let (_s2a, _s2b) = (on_push!(ca, ScSync2, l2, "a", EventOptions::default()), on_push!(cb, ScSync2, l2, "b", EventOptions::default()));
  let (_sna, _snb, _snc, _snd) = (
    on_push!(r2, ScSyncN, ln, "root", EventOptions::default()),
    on_push!(ca, ScSyncN, ln, "a", EventOptions::default()),
    on_push!(cb, ScSyncN, ln, "b", EventOptions::default()),
    on_push!(r2, ScSyncN, ln, "global", EventOptions::global()),
  );
  let (_sm1, _sm2) = (on_mut_push!(ca, ScMut2, "a", EventOptions::default()), on_mut_push!(cb, ScMut2, "b", EventOptions::default()));
  for _ in 0..4 {
    for c in [&r2, &cb, &ca, &gca] {
      c.emit::<ScSync1>(&1).unwrap();
    }
    r2.emit::<ScSync2>(&1).unwrap();
    assert!(log_take(&l2).is_empty());
    ca.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&l2), vec!["a"]);
    gca.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&l2), vec!["a"]);
    cb.emit::<ScSync2>(&1).unwrap();
    assert_eq!(log_take(&l2), vec!["b"]);
    r2.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&ln), vec!["root", "global"]);
    gca.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&ln), vec!["root", "a", "global"]);
    cb.emit::<ScSyncN>(&1).unwrap();
    assert_eq!(log_take(&ln), vec!["root", "b", "global"]);
    let mut v = Vec::new();
    r2.emit_mut::<ScMut2>(&mut v).unwrap();
    assert!(v.is_empty());
    gca.emit_mut::<ScMut2>(&mut v).unwrap();
    assert_eq!(v, vec!["a"]);
    v.clear();
    cb.emit_mut::<ScMut2>(&mut v).unwrap();
    assert_eq!(v, vec!["b"]);
  }
  assert_eq!(log_take(&l1).len(), 8);

  let (al1, al2, aln) = (log_new::<&'static str>(), log_new::<&'static str>(), log_new::<&'static str>());
  let _a1 = on_async_push!(ca, ScAsync1, al1, "a", EventOptions::default());
  for c in [&r2, &cb, &ca, &gca] {
    c.emit_async::<ScAsync1>(Arc::new(1)).await.unwrap();
  }
  assert_eq!(log_take(&al1), vec!["a", "a"]);
  let (la2, lb2) = (Arc::clone(&al2), Arc::clone(&al2));
  let _a2a = ca
    .on_async_default::<ScAsync2, _, _>(move |_| {
      let l = Arc::clone(&la2);
      async move {
        tokio::task::yield_now().await;
        l.lock().unwrap().push("a");
        Ok(())
      }
    })
    .unwrap();
  let _a2b = cb
    .on_async_default::<ScAsync2, _, _>(move |_| {
      let l = Arc::clone(&lb2);
      async move {
        tokio::task::yield_now().await;
        l.lock().unwrap().push("b");
        Ok(())
      }
    })
    .unwrap();
  r2.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert!(log_take(&al2).is_empty());
  gca.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&al2), vec!["a"]);
  cb.emit_async::<ScAsync2>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&al2), vec!["b"]);
  let (_an1, _an2, _an3, _an4) = (
    on_async_push!(r2, ScAsyncN, aln, "root", EventOptions::default()),
    on_async_push!(ca, ScAsyncN, aln, "a", EventOptions::default()),
    on_async_push!(cb, ScAsyncN, aln, "b", EventOptions::default()),
    on_async_push!(r2, ScAsyncN, aln, "global", EventOptions::global()),
  );
  gca.emit_async::<ScAsyncN>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&aln), vec!["root", "a", "global"]);
  cb.emit_async_parallel::<ScAsyncN>(Arc::new(1), 4).await.unwrap();
  let mut got = log_take(&aln);
  got.sort_unstable();
  assert_eq!(got, vec!["b", "global", "root"]);
  let _ma1 = ca
    .on_mut_async_default::<ScMutAsync2, _, _>(|mut p, c| async move {
      tokio::task::yield_now().await;
      p.push("a");
      Ok((p, c))
    })
    .unwrap();
  let _ma2 = cb
    .on_mut_async_default::<ScMutAsync2, _, _>(|mut p, c| async move {
      tokio::task::yield_now().await;
      p.push("b");
      Ok((p, c))
    })
    .unwrap();
  assert_eq!(r2.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (Vec::new(), false));
  assert_eq!(gca.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (vec!["a"], false));
  assert_eq!(cb.emit_mut_async::<ScMutAsync2>(Vec::new()).await.unwrap(), (vec!["b"], false));

  // 3. Unregistered emits, lazy emit_with, and re-entrant sync emit + mutation + disposal
  let (r3, oh, ih, wh, built) = (Context::new(), cnt_new(), cnt_new(), cnt_new(), cnt_new());
  let (ohc, ihc, whc, c1, c2, bc) = (Arc::clone(&oh), Arc::clone(&ih), Arc::clone(&wh), r3.clone(), r3.clone(), Arc::clone(&built));
  let _ro = r3
    .on_default::<ReentEv, _>(move |depth| {
      ohc.fetch_add(1, Ordering::SeqCst);
      if *depth == 1 {
        let i2 = Arc::clone(&ihc);
        let d = c1
          .on_default::<ReentEv, _>(move |_| {
            i2.fetch_add(1, Ordering::SeqCst);
            Ok(())
          })
          .unwrap();
        c1.emit::<ReentEv>(&0).unwrap();
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();
  let _rw = r3
    .on_pattern_default("reentrant-tls-wild/*", move |_| {
      if whc.fetch_add(1, Ordering::SeqCst) == 5 {
        let d = c2.on_default::<ReentWildEv, _>(|_| Ok(())).unwrap();
        c2.emit::<ReentWildEv>(&0).unwrap();
        d.dispose_sync().unwrap();
      }
      Ok(())
    })
    .unwrap();
  for _ in 0..5 {
    r3.emit::<ReentEv>(&0).unwrap();
    r3.emit::<ReentWildEv>(&0).unwrap();
  }
  r3.emit::<ReentEv>(&1).unwrap();
  r3.emit::<ReentWildEv>(&1).unwrap();
  assert_eq!((oh.load(Ordering::SeqCst), ih.load(Ordering::SeqCst), wh.load(Ordering::SeqCst)), (7, 1, 7));
  assert!(r3.has_hooks_of::<ReentEv>() && !r3.has_hooks_of::<ScSync1>());
  r3.emit_with::<ScSync1>(move || {
    bc.fetch_add(1, Ordering::SeqCst);
    1
  })
  .unwrap();
  let bc2 = Arc::clone(&built);
  r3.emit_async_with::<ScAsync1>(move || {
    bc2.fetch_add(1, Ordering::SeqCst);
    1
  })
  .await
  .unwrap();
  assert_eq!(built.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn emitter_trace_events_and_listener_observer_parity_ordering_panic_safety_and_lifecycle() {
  use cordis_core::prelude::{EventListenerObserver, ListenerEvent};
  use std::time::Duration;

  cordis_core::event_key!(ObsSyncEv => "obs/sync", u32);
  cordis_core::event_key!(ObsMutEv => "obs/mut", MutSyncMode, Vec<&'static str>);
  cordis_core::event_key!(ObsAsyncEv => "obs/async", AsyncMode, u32);
  cordis_core::event_key!(ObsMutAsyncEv => "obs/mut-async", MutAsyncMode, Vec<&'static str>);
  cordis_core::event_key!(ObsBailEv => "obs/bail", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(ObsBailAsyncEv => "obs/bail-async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(ObsCascadeEv => "obs/cascade", AsyncCascadeMode, u32, u32);

  struct RecordingObserver {
    log: Arc<Mutex<Vec<String>>>,
  }
  impl EventListenerObserver for RecordingObserver {
    fn on_enter(&self, l: &ListenerEvent<'_>) {
      self.log.lock().unwrap().push(format!("enter:{}:{}:w={}", l.event, l.label.unwrap_or("-"), l.wildcard));
    }
    fn on_exit(&self, l: &ListenerEvent<'_>, _dur: Duration, stopped: bool, err: Option<&str>) {
      self.log.lock().unwrap().push(format!("exit:{}:{}:stop={stopped}:err={}", l.event, l.label.unwrap_or("-"), err.unwrap_or("")));
    }
  }

  let root = RootHandle::new();
  let child = root.with_child_scope();
  let _d_root = root.on::<ObsSyncEv, _>(|_| Ok(()), opt_l("root-sync")).unwrap();
  let _d_child = child.on::<ObsSyncEv, _>(|_| Ok(()), opt_l("child-sync")).unwrap();

  {
    let session = root.trace_events();
    assert!(child.is_event_tracing_enabled());
    root.emit::<ObsSyncEv>(&1).unwrap();
    child.emit::<ObsSyncEv>(&2).unwrap();
    let child_report = child.event_trace_report();
    assert_eq!(child_report.dispatch_count(), 1);
    assert_eq!(child_report.called.len(), 1);
    assert_eq!(child_report.called[0].label.as_deref(), Some("child-sync"));
    let report = session.finish();
    assert_eq!(report.dispatch_count(), 2);
    assert_eq!(report.called.len(), 3);
  }
  assert!(!child.is_event_tracing_enabled());

  let log = log_new::<String>();
  root.set_event_listener_observer(RecordingObserver { log: Arc::clone(&log) });
  assert!(root.has_event_listener_observer() && child.has_event_listener_observer());
  assert!(!root.is_event_tracing_enabled());

  let _d_wild = root.on_pattern("obs/*", |_| Ok(()), opt_pl(10, "wild")).unwrap();
  root.emit::<ObsSyncEv>(&7).unwrap();
  assert!(root.event_trace_report().is_empty(), "observer alone must not populate event trace report");
  assert_eq!(log_take(&log), vec!["enter:obs/sync:root-sync:w=false", "exit:obs/sync:root-sync:stop=false:err=", "enter:obs/sync:wild:w=true", "exit:obs/sync:wild:stop=false:err=",]);

  let _dm1 = root
    .on_mut::<ObsMutEv, _>(
      |v, c| {
        v.push("m1");
        c.stop_propagation();
        Ok(())
      },
      opt_pl(-5, "m1"),
    )
    .unwrap();
  let _dm2 = root
    .on_mut::<ObsMutEv, _>(
      |v, _| {
        v.push("m2");
        Ok(())
      },
      opt_pl(5, "m2"),
    )
    .unwrap();
  let mut payload = Vec::new();
  assert!(root.emit_mut::<ObsMutEv>(&mut payload).unwrap());
  assert_eq!(payload, vec!["m1"]);
  assert_eq!(log_take(&log), vec!["enter:obs/mut:m1:w=false", "exit:obs/mut:m1:stop=true:err="]);

  let _da = root.on_async::<ObsAsyncEv, _, _>(|_| async { Ok(()) }, opt_l("a1")).unwrap();
  root.emit_async::<ObsAsyncEv>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&log), vec!["enter:obs/async:a1:w=false", "exit:obs/async:a1:stop=false:err=", "enter:obs/async:wild:w=true", "exit:obs/async:wild:stop=false:err=",]);

  let _dma = root
    .on_mut_async::<ObsMutAsyncEv, _, _>(
      |mut v, c| async move {
        v.push("ma1");
        Ok((v, c))
      },
      opt_l("ma1"),
    )
    .unwrap();
  let (out_vec, stopped) = root.emit_mut_async::<ObsMutAsyncEv>(Vec::new()).await.unwrap();
  assert_eq!((out_vec, stopped), (vec!["ma1"], false));
  assert_eq!(log_take(&log), vec!["enter:obs/mut-async:ma1:w=false", "exit:obs/mut-async:ma1:stop=false:err=", "enter:obs/mut-async:wild:w=true", "exit:obs/mut-async:wild:stop=false:err=",]);

  let _db1 = root.on::<ObsBailEv, _>(|_| Ok(None), opt_pl(1, "b1")).unwrap();
  let _db2 = root.on::<ObsBailEv, _>(|v| Ok(Some(*v + 1)), opt_pl(2, "b2")).unwrap();
  let _db3 = root.on::<ObsBailEv, _>(|_| Ok(Some(999)), opt_pl(3, "b3")).unwrap();
  assert_eq!(root.bail::<ObsBailEv, _>(&10).unwrap(), Some(11));
  assert_eq!(log_take(&log), vec!["enter:obs/bail:b1:w=false", "exit:obs/bail:b1:stop=false:err=", "enter:obs/bail:b2:w=false", "exit:obs/bail:b2:stop=true:err="]);

  let _dba1 = root.on_async::<ObsBailAsyncEv, _, _>(|v| async move { Ok(Some(*v + 5)) }, opt_l("ba1")).unwrap();
  assert_eq!(root.bail_async::<ObsBailAsyncEv, _>(Arc::new(10)).await.unwrap(), Some(15));
  assert_eq!(log_take(&log), vec!["enter:obs/bail-async:ba1:w=false", "exit:obs/bail-async:ba1:stop=true:err="]);

  let _dc1 = root.on_cascade_async::<ObsCascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), opt_pl(1, "c1")).unwrap();
  let _dc2 = root.on_cascade_async::<ObsCascadeEv, _>(|v, next| Box::pin(async move { Ok(next().await? * (*v + 1)) }), opt_pl(2, "c2")).unwrap();
  let casc = root.cascade_async::<ObsCascadeEv, _>(Arc::new(2), || Box::pin(std::future::ready(Ok(10u32)))).await.unwrap();
  assert_eq!(casc, 32);
  assert_eq!(log_take(&log), vec!["enter:obs/cascade:c1:w=false", "enter:obs/cascade:c2:w=false", "exit:obs/cascade:c2:stop=false:err=", "exit:obs/cascade:c1:stop=false:err=",]);

  struct PanickingObserver;
  impl EventListenerObserver for PanickingObserver {
    fn on_enter(&self, _: &ListenerEvent<'_>) {
      panic!("observer enter boom");
    }
    fn on_exit(&self, _: &ListenerEvent<'_>, _: Duration, _: bool, _: Option<&str>) {
      panic!("observer exit boom");
    }
  }
  root.set_event_listener_observer(PanickingObserver);
  let ran = cnt_new();
  let _d_cnt = on_cnt!(root, ObsSyncEv, ran, EventOptions::default());
  root.emit::<ObsSyncEv>(&42).unwrap();
  assert_eq!(ran.load(Ordering::SeqCst), 1, "observer panic must not abort listener delivery");

  {
    let session = root.trace_events();
    root.clear_event_listener_observer();
    assert!(!root.has_event_listener_observer());
    assert!(root.is_event_tracing_enabled());
    root.emit::<ObsSyncEv>(&43).unwrap();
    let rep = session.finish();
    assert_eq!(rep.dispatch_count(), 1, "clearing observer while trace session is active must keep TRACE_ACTIVE_BIT set");
  }

  root.set_event_listener_observer(RecordingObserver { log: Arc::clone(&log) });
  {
    let _session = root.trace_events();
  }
  assert!(!root.is_event_tracing_enabled() && root.has_event_listener_observer());
  root.emit::<ObsSyncEv>(&44).unwrap();
  assert!(!log_take(&log).is_empty(), "ending trace session while observer is active must keep observer firing");

  root.clear_event_listener_observer();
  assert!(!root.has_event_listener_observer() && !root.is_event_tracing_enabled());
  root.emit::<ObsSyncEv>(&45).unwrap();
  assert!(log_take(&log).is_empty(), "zero-hook fallback must not invoke cleared observer");
}

#[tokio::test(start_paused = true)]
async fn observer_raii_exit_guard_async_cancellation_all_dispatchers_lifo_and_panic_safety() {
  use cordis_core::{EventListenerObserver, ListenerEvent};

  cordis_core::event_key!(CancelAsyncEv => "cancel/async", AsyncMode, u32);
  cordis_core::event_key!(CancelMutAsyncEv => "cancel/mut-async", MutAsyncMode, u32);
  cordis_core::event_key!(CancelBailAsyncEv => "cancel/bail-async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(CancelCascadeEv => "cancel/cascade", AsyncCascadeMode, u32, u32);

  struct LogObserver(Arc<Mutex<Vec<String>>>);
  impl EventListenerObserver for LogObserver {
    fn on_enter(&self, ev: &ListenerEvent<'_>) {
      self.0.lock().unwrap().push(format!("enter:{}:{}", ev.event, ev.label.unwrap_or("")));
    }
    fn on_exit(&self, ev: &ListenerEvent<'_>, _: std::time::Duration, stopped: bool, err: Option<&str>) {
      self.0.lock().unwrap().push(format!("exit:{}:{}:stop={stopped}:err={}", ev.event, ev.label.unwrap_or(""), err.unwrap_or("")));
    }
  }
  let take_log = |log: &Arc<Mutex<Vec<String>>>| std::mem::take(&mut *log.lock().unwrap());

  let root = RootHandle::new();
  let log = Arc::new(Mutex::new(Vec::new()));
  root.set_event_listener_observer(LogObserver(Arc::clone(&log)));

  // 1. Sequential emit_async cancelled via tokio::time::timeout (paused clock)
  let (e_tx, e_rx) = tokio::sync::oneshot::channel::<()>();
  let e_tx = Arc::new(Mutex::new(Some(e_tx)));
  let _d_seq = root
    .on_async::<CancelAsyncEv, _, _>(
      move |_| {
        let tx = e_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<(), CoreError>>().await
        }
      },
      opt_l("seq1"),
    )
    .unwrap();
  let res = tokio::time::timeout(std::time::Duration::from_millis(5), async {
    let mut fut = Box::pin(root.emit_async::<CancelAsyncEv>(Arc::new(1)));
    tokio::select! {
      _ = &mut fut => {}
      _ = e_rx => {
        // Stay pending until timeout cancels us.
        std::future::pending::<()>().await;
      }
    }
  })
  .await;
  assert!(res.is_err(), "timeout should cancel sequential emit_async");
  assert_eq!(take_log(&log), vec!["enter:cancel/async:seq1", "exit:cancel/async:seq1:stop=false:err=cancelled"]);
  _d_seq.dispose_sync().unwrap();

  // 2. Parallel emit_async_parallel (concurrency > 1) cancelled via explicit drop(fut)
  let (p1_tx, p1_rx) = tokio::sync::oneshot::channel::<()>();
  let (p2_tx, p2_rx) = tokio::sync::oneshot::channel::<()>();
  let (p1_tx, p2_tx) = (Arc::new(Mutex::new(Some(p1_tx))), Arc::new(Mutex::new(Some(p2_tx))));
  let _d_par1 = root
    .on_async::<CancelAsyncEv, _, _>(
      move |_| {
        let tx = p1_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<(), CoreError>>().await
        }
      },
      opt_pl(1, "par1"),
    )
    .unwrap();
  let _d_par2 = root
    .on_async::<CancelAsyncEv, _, _>(
      move |_| {
        let tx = p2_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<(), CoreError>>().await
        }
      },
      opt_pl(2, "par2"),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root.emit_async_parallel::<CancelAsyncEv>(Arc::new(2), 4));
    tokio::select! {
      _ = &mut fut => panic!("parallel emit should remain pending"),
      _ = async { let _ = tokio::join!(p1_rx, p2_rx); } => {}
    }
    drop(fut);
  }
  let par_events = take_log(&log);
  assert_eq!(par_events.iter().filter(|s| s.starts_with("enter:cancel/async:")).count(), 2);
  assert_eq!(par_events.iter().filter(|s| s.starts_with("exit:cancel/async:") && s.ends_with(":err=cancelled")).count(), 2);
  _d_par1.dispose_sync().unwrap();
  _d_par2.dispose_sync().unwrap();

  // 3. emit_mut_async cancelled via explicit drop(fut)
  let (m_tx, m_rx) = tokio::sync::oneshot::channel::<()>();
  let m_tx = Arc::new(Mutex::new(Some(m_tx)));
  let _d_mut = root
    .on_mut_async::<CancelMutAsyncEv, _, _>(
      move |v, c| {
        let tx = m_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<(u32, EventControl), CoreError>>().await.map(|_| (v, c))
        }
      },
      opt_l("mut1"),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root.emit_mut_async::<CancelMutAsyncEv>(7));
    tokio::select! { _ = &mut fut => panic!("emit_mut_async should stay pending"), _ = m_rx => {} }
    drop(fut);
  }
  assert_eq!(take_log(&log), vec!["enter:cancel/mut-async:mut1", "exit:cancel/mut-async:mut1:stop=false:err=cancelled"]);
  _d_mut.dispose_sync().unwrap();

  // 4. bail_async cancelled via explicit drop(fut)
  let (b_tx, b_rx) = tokio::sync::oneshot::channel::<()>();
  let b_tx = Arc::new(Mutex::new(Some(b_tx)));
  let _d_bail = root
    .on_async::<CancelBailAsyncEv, _, _>(
      move |_| {
        let tx = b_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<Option<u32>, CoreError>>().await
        }
      },
      opt_l("bail1"),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root.bail_async::<CancelBailAsyncEv, _>(Arc::new(3)));
    tokio::select! { _ = &mut fut => panic!("bail_async should stay pending"), _ = b_rx => {} }
    drop(fut);
  }
  assert_eq!(take_log(&log), vec!["enter:cancel/bail-async:bail1", "exit:cancel/bail-async:bail1:stop=false:err=cancelled"]);
  _d_bail.dispose_sync().unwrap();

  // 5. Multi-layer cascade_async cancellation exits in strict LIFO order
  let (c_tx, c_rx) = tokio::sync::oneshot::channel::<()>();
  let c_tx = Arc::new(Mutex::new(Some(c_tx)));
  let _dc1 = root.on_cascade_async::<CancelCascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "outer")).unwrap();
  let _dc2 = root
    .on_cascade_async::<CancelCascadeEv, _>(
      move |_, _| {
        let tx = c_tx.lock().unwrap().take();
        Box::pin(async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<u32, CoreError>>().await
        })
      },
      opt_pl(2, "inner"),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root.cascade_async::<CancelCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))));
    tokio::select! { _ = &mut fut => panic!("cascade_async should stay pending"), _ = c_rx => {} }
    drop(fut);
  }
  assert_eq!(
    take_log(&log),
    vec!["enter:cancel/cascade:outer", "enter:cancel/cascade:inner", "exit:cancel/cascade:inner:stop=false:err=cancelled", "exit:cancel/cascade:outer:stop=false:err=cancelled",]
  );
  _dc1.dispose_sync().unwrap();
  _dc2.dispose_sync().unwrap();

  // 6. Panicking cascade_async listener invokes on_exit exactly once per entered layer with real panic message (not cancelled)
  let _dp1 = root.on_cascade_async::<CancelCascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "p_outer")).unwrap();
  let _dp2 = root.on_cascade_async::<CancelCascadeEv, _>(|_, _| Box::pin(async move { panic!("cascade-layer-boom") }), opt_pl(2, "p_inner")).unwrap();
  let panic_err = root.cascade_async::<CancelCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))).await.expect_err("panicking cascade listener must return error");
  assert!(panic_err.to_string().contains("cascade-layer-boom"), "expected panic message, got {panic_err:?}");
  let panic_log = take_log(&log);
  assert_eq!(panic_log.iter().filter(|s| s.starts_with("enter:cancel/cascade:")).count(), 2);
  let exits: Vec<&String> = panic_log.iter().filter(|s| s.starts_with("exit:cancel/cascade:")).collect();
  assert_eq!(exits.len(), 2, "must not double-exit on panic: {panic_log:?}");
  assert!(exits.iter().any(|s| s.contains(":p_inner:") && s.contains("cascade-layer-boom") && !s.contains("err=cancelled")), "expected inner panic in on_exit, got: {exits:?}");
  assert!(exits.iter().any(|s| s.contains(":p_outer:") && s.ends_with("err=")), "expected outer layer not to double-attribute inner panic, got: {exits:?}");
  _dp1.dispose_sync().unwrap();
  _dp2.dispose_sync().unwrap();

  // 7. Panicking on_exit during cancellation does not abort and still runs OnceGuard cleanup
  struct PanicOnExitObserver;
  impl EventListenerObserver for PanicOnExitObserver {
    fn on_exit(&self, _: &ListenerEvent<'_>, _: std::time::Duration, _: bool, _: Option<&str>) {
      panic!("observer-exit-panic-on-cancel");
    }
  }
  root.set_event_listener_observer(PanicOnExitObserver);
  let (o_tx, o_rx) = tokio::sync::oneshot::channel::<()>();
  let o_tx = Arc::new(Mutex::new(Some(o_tx)));
  let _d_once = root
    .once_async::<CancelAsyncEv, _, _>(
      move |_| {
        let tx = o_tx.lock().unwrap().take();
        async move {
          if let Some(tx) = tx {
            let _ = tx.send(());
          }
          std::future::pending::<Result<(), CoreError>>().await
        }
      },
      EventOptions::default(),
    )
    .unwrap();
  {
    let mut fut = Box::pin(root.emit_async::<CancelAsyncEv>(Arc::new(9)));
    tokio::select! { _ = &mut fut => panic!("once_async should stay pending"), _ = o_rx => {} }
    drop(fut);
  }
  assert_eq!(root.listener_count_of::<CancelAsyncEv>(), 0, "OnceGuard must still clean up once listener even if observer on_exit panics");
}

#[tokio::test]
async fn fast_paths_par_pending_cascade_bail_and_single_disposal_wildcard_churn() {
  cordis_core::event_key!(FastParEv => "fast/par", AsyncMode, u32);
  cordis_core::event_key!(FastBailSyncEv => "fast/bail-sync", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(FastBailAsyncEv => "fast/bail-async", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(FastCasc2Ev => "fast/casc2", AsyncCascadeMode, u32, u32);

  let root = Context::new();
  // 1. emit_async_parallel with mixed immediately-ready and pending futures (lazy FuturesUnordered)
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let rx = Arc::new(Mutex::new(Some(rx)));
  let hits = cnt_new();
  let (h1, h2, h3) = (Arc::clone(&hits), Arc::clone(&hits), Arc::clone(&hits));
  let _d1 = root
    .on_async_default::<FastParEv, _, _>(move |v| {
      let h = Arc::clone(&h1);
      async move {
        h.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _d2 = root
    .on_async_default::<FastParEv, _, _>(move |v| {
      let (rx, h) = (rx.lock().unwrap().take(), Arc::clone(&h2));
      async move {
        if let Some(rx) = rx {
          let _ = rx.await;
        }
        h.fetch_add(*v as usize * 10, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _d3 = root
    .on_async_default::<FastParEv, _, _>(move |v| {
      let h = Arc::clone(&h3);
      async move {
        h.fetch_add(*v as usize * 100, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let mut par_fut = Box::pin(root.emit_async_parallel::<FastParEv>(Arc::new(2), 4));
  tokio::select! {
    res = &mut par_fut => panic!("parallel emit finished before oneshot release: {res:?}"),
    _ = tokio::task::yield_now() => {
      let _ = tx.send(());
    }
  }
  par_fut.await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 222);

  // 2. FastBail & FastBailAsync across 1, 2, and Many (4) listeners + scope filtering + panic isolation
  let child = root.with_child_scope();
  let b1 = root.on::<FastBailSyncEv, _>(|v| Ok((*v == 1).then_some(10)), EventOptions::priority(1)).unwrap();
  assert_eq!(root.bail::<FastBailSyncEv, _>(&1).unwrap(), Some(10));
  assert_eq!(root.bail::<FastBailSyncEv, _>(&2).unwrap(), None);
  let b2 = child.on::<FastBailSyncEv, _>(|v| Ok((*v == 2).then_some(20)), EventOptions::priority(2)).unwrap();
  assert_eq!(root.bail::<FastBailSyncEv, _>(&2).unwrap(), None);
  assert_eq!(child.bail::<FastBailSyncEv, _>(&2).unwrap(), Some(20));
  let b3 = root.on::<FastBailSyncEv, _>(|v| Ok((*v == 3).then_some(30)), EventOptions::priority(3)).unwrap();
  let b4 = root
    .on::<FastBailSyncEv, _>(
      |v| {
        if *v == 99 {
          panic!("bail-boom");
        }
        Ok((*v == 4).then_some(40))
      },
      EventOptions::priority(4),
    )
    .unwrap();
  assert_eq!(child.bail::<FastBailSyncEv, _>(&4).unwrap(), Some(40));
  let bail_err = root.bail::<FastBailSyncEv, _>(&99).expect_err("panicking bail listener must return error");
  assert!(bail_err.to_string().contains("bail-boom"), "expected panic message, got {bail_err:?}");
  for d in [b1, b2, b3, b4] {
    d.dispose_sync().unwrap();
  }
  assert_eq!(root.bail::<FastBailSyncEv, _>(&1).unwrap(), None);

  let ba1 = root.on_async::<FastBailAsyncEv, _, _>(|v| async move { Ok((*v == 1).then_some(100)) }, EventOptions::priority(1)).unwrap();
  assert_eq!(root.bail_async::<FastBailAsyncEv, _>(Arc::new(1)).await.unwrap(), Some(100));
  let ba2 = child.on_async::<FastBailAsyncEv, _, _>(|v| async move { Ok((*v == 2).then_some(200)) }, EventOptions::priority(2)).unwrap();
  let ba3 = root.on_async::<FastBailAsyncEv, _, _>(|v| async move { Ok((*v == 3).then_some(300)) }, EventOptions::priority(3)).unwrap();
  assert_eq!(root.bail_async::<FastBailAsyncEv, _>(Arc::new(2)).await.unwrap(), None);
  assert_eq!(child.bail_async::<FastBailAsyncEv, _>(Arc::new(2)).await.unwrap(), Some(200));
  assert_eq!(root.bail_async::<FastBailAsyncEv, _>(Arc::new(3)).await.unwrap(), Some(300));
  for d in [ba1, ba2, ba3] {
    d.dispose_sync().unwrap();
  }

  // 3. FastCascade double-next and panic recovery
  let c1 = root.on_cascade_async::<FastCasc2Ev, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), EventOptions::priority(1)).unwrap();
  let c2 = root.on_cascade_async::<FastCasc2Ev, _>(|v, next| Box::pin(async move { Ok(next().await? * *v) }), EventOptions::priority(2)).unwrap();
  assert_eq!(root.cascade_async::<FastCasc2Ev, _>(Arc::new(3), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 18);
  c1.dispose_sync().unwrap();
  assert_eq!(root.cascade_async::<FastCasc2Ev, _>(Arc::new(3), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 15);
  c2.dispose_sync().unwrap();

  // 4. Single-pattern wildcard churn (TrieSlot::Single <-> Trie <-> Empty)
  let wc = cnt_new();
  let wc_a = Arc::clone(&wc);
  let w1 = root
    .on_pattern_default("churn.*", move |_| {
      wc_a.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  cordis_core::event_key!(ChurnPing => "churn.ping", u32);
  root.emit::<ChurnPing>(&1).unwrap();
  assert_eq!(wc.load(Ordering::SeqCst), 1);
  let wc_b = Arc::clone(&wc);
  let w2 = root
    .on_pattern_default("**.ping", move |_| {
      wc_b.fetch_add(10, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.emit::<ChurnPing>(&1).unwrap();
  assert_eq!(wc.load(Ordering::SeqCst), 12);
  w1.dispose_sync().unwrap();
  root.emit::<ChurnPing>(&1).unwrap();
  assert_eq!(wc.load(Ordering::SeqCst), 22);
  w2.dispose_sync().unwrap();
  root.emit::<ChurnPing>(&1).unwrap();
  assert_eq!(wc.load(Ordering::SeqCst), 22);
}

#[tokio::test]
async fn introspection_parity_wildcard_postcard_mismatch_observer_and_ergonomics() {
  use cordis_core::{EventListenerObserver, ListenerEvent, ListenerInfo};

  cordis_core::event_key!(ParSyncEv => "parity/sync", u32);
  cordis_core::event_key!(ParSyncMismatch => "parity/sync", String);
  cordis_core::event_key!(ParMutEv => "scoped/mut", MutSyncMode, u32);
  cordis_core::event_key!(ParAsyncEv => "scoped/async", AsyncMode, u32);

  let root = RootHandle::new();
  let child = root.with_child_scope();
  let sibling = root.with_child_scope();

  // 1. ListenerInfo.wildcard + postcard round-trip + serde_json default backward compat
  let _d_exact = root.on::<ParSyncEv, _>(|_| Ok(()), EventOptions::label("exact-lbl")).unwrap();
  let _d_wild = root.on_pattern("parity/*", |_| Ok(()), EventOptions::label("wild-lbl")).unwrap();
  let infos = root.listeners_of::<ParSyncEv>();
  assert_eq!(infos.len(), 2);
  assert!(infos.iter().any(|i| i.label.as_deref() == Some("exact-lbl") && !i.wildcard));
  assert!(infos.iter().any(|i| i.label.as_deref() == Some("wild-lbl") && i.wildcard));
  let bytes = postcard::to_allocvec(&infos).expect("postcard serialize ListenerInfo");
  let decoded: Vec<ListenerInfo> = postcard::from_bytes(&bytes).expect("postcard deserialize ListenerInfo");
  assert_eq!(decoded, infos);

  // 2. Scoped counts & event_names on Context and EventEmitter + EventEmitter::report_error
  let _d_child = child
    .on_mut_default::<ParMutEv, _>(|v, c| {
      *v += 1;
      c.stop_propagation();
      Ok(())
    })
    .unwrap();
  assert_eq!(root.context().listener_count("scoped/mut"), 0);
  assert_eq!(child.listener_count("scoped/mut"), 1);
  assert_eq!(sibling.listener_count("scoped/mut"), 0);
  assert_eq!(child.listener_count_of::<ParMutEv>(), 1);
  assert_eq!(sibling.listener_count_of::<ParMutEv>(), 0);
  assert!(child.event_names().contains(&"scoped/mut".to_owned()));
  assert!(!sibling.event_names().contains(&"scoped/mut".to_owned()));

  let err_seen = Arc::new(Mutex::new(Vec::new()));
  let es = Arc::clone(&err_seen);
  let _d_err = root
    .on_error(move |rep| {
      es.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();
  child.report_error(CoreError::custom("child-reported"));
  assert!(err_seen.lock().unwrap().iter().any(|m| m.contains("child-reported")));

  // 3. Observer enter/exit fired on mismatch (TraceAcc::record_mismatch)
  struct MismatchObs(Arc<Mutex<Vec<String>>>);
  impl EventListenerObserver for MismatchObs {
    fn on_enter(&self, ev: &ListenerEvent<'_>) {
      self.0.lock().unwrap().push(format!("enter:{}", ev.label.unwrap_or("")));
    }
    fn on_exit(&self, ev: &ListenerEvent<'_>, _: std::time::Duration, _: bool, err: Option<&str>) {
      self.0.lock().unwrap().push(format!("exit:{}:has_err={}", ev.label.unwrap_or(""), err.is_some()));
    }
  }
  let mlog = Arc::new(Mutex::new(Vec::new()));
  root.set_event_listener_observer(MismatchObs(Arc::clone(&mlog)));
  let _ = root.emit::<ParSyncMismatch>(&"wrong-type".to_owned());
  let entries = std::mem::take(&mut *mlog.lock().unwrap());
  assert!(entries.contains(&"enter:exact-lbl".to_owned()), "mismatch must call observer on_enter: {entries:?}");
  assert!(entries.contains(&"exit:exact-lbl:has_err=true".to_owned()), "mismatch must call observer on_exit with error: {entries:?}");
  root.clear_event_listener_observer();

  // 4. dispose_epoch check in exact_count_hashed / has_hooks_hashed
  let d_tmp = root.on_async_default::<ParAsyncEv, _, _>(|_| async { Ok(()) }).unwrap();
  assert!(root.has_hooks_of::<ParAsyncEv>());
  assert_eq!(root.listener_count_of::<ParAsyncEv>(), 1);
  d_tmp.dispose_sync().unwrap();
  assert!(!root.has_hooks_of::<ParAsyncEv>());
  assert_eq!(root.listener_count_of::<ParAsyncEv>(), 0);

  // 5. Ergonomics: closure EventSubscriber, EventSubscriptions::{with_defaults, ctx, on_error}, EventControl::stop,
  //    wait_for_default, wait_for_async_default, EventStream::is_closed
  let ctrl = EventControl::default().stop();
  assert!(ctrl.is_propagation_stopped());

  let sub_err = cnt_new();
  let se = Arc::clone(&sub_err);
  let root_id = root.fiber().id();
  let sub_disp = root
    .subscribe(move |subs: &mut EventSubscriptions<'_>| {
      assert_eq!(subs.ctx().fiber().id(), root_id);
      subs.with_defaults(EventOptions::priority(50).with_label("def-lbl"));
      subs.on::<ParSyncEv, _>(|_| Ok(()), EventOptions::default())?;
      // Explicit per-call overrides must be preserved over defaults.
      subs.on::<ParSyncEv, _>(|_| Ok(()), EventOptions::priority(7).with_label("explicit-lbl"))?;
      subs.on_error(move |_| {
        se.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })?;
      Ok(())
    })
    .unwrap();
  let after_sub = root.listeners_of::<ParSyncEv>();
  assert!(after_sub.iter().any(|i| i.label.as_deref() == Some("def-lbl") && i.priority == 50));
  assert!(after_sub.iter().any(|i| i.label.as_deref() == Some("explicit-lbl") && i.priority == 7));
  root.report_error(CoreError::custom("sub-err"));
  assert_eq!(sub_err.load(Ordering::SeqCst), 1);
  sub_disp.dispose_sync().unwrap();

  let w_sync = root.wait_for_default::<ParSyncEv>();
  root.emit::<ParSyncEv>(&77).unwrap();
  assert_eq!(w_sync.await.unwrap(), 77);

  let w_async = root.wait_for_async_default::<ParAsyncEv>();
  root.emit_async::<ParAsyncEv>(Arc::new(88)).await.unwrap();
  assert_eq!(*w_async.await.unwrap(), 88);
}

#[test]
fn parked_worker_emitting_via_ref_does_not_leak_context_or_bus() {
  let dropped = Arc::new(AtomicUsize::new(0));
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  let (tx_done, rx_done) = std::sync::mpsc::channel::<()>();
  let (tx_release, rx_release) = std::sync::mpsc::channel::<()>();
  let root = Context::new();
  let flag = DropFlag(Arc::clone(&dropped));
  let _disp = root
    .on_default::<Ping, _>(move |v| {
      let _ = (&flag, *v);
      Ok(())
    })
    .unwrap();

  std::thread::scope(|s| {
    let ctx_ref: &Context = &root;
    let worker = s.spawn(move || {
      // Emit multiple times via &Context (no owned Context on this thread) to populate TLS lease cache.
      for i in 0..8 {
        ctx_ref.emit::<Ping>(&i).unwrap();
      }
      tx_done.send(()).unwrap();
      // Stay parked until main thread finishes checking drop while this thread is still alive.
      rx_release.recv().unwrap();
    });
    rx_done.recv().unwrap();
    // Dispose listener so the hook snapshot is replaced/dropped while worker stays parked.
    _disp.dispose_sync().unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1, "listener closure must drop immediately even while emitting worker thread stays parked");
    tx_release.send(()).unwrap();
    worker.join().unwrap();
  });

  // Second check: root Context dropped completely while a parked worker thread still holds a dead Weak<SnapLease>.
  let dropped2 = Arc::new(AtomicUsize::new(0));
  let (tx_done2, rx_done2) = std::sync::mpsc::channel::<()>();
  let (tx_release2, rx_release2) = std::sync::mpsc::channel::<()>();
  let root_box = Arc::new(Mutex::new(Some(Context::new())));
  let flag2 = DropFlag(Arc::clone(&dropped2));
  {
    let guard = root_box.lock().unwrap();
    let ctx = guard.as_ref().unwrap();
    let _d = ctx
      .on_default::<Ping, _>(move |v| {
        let _ = (&flag2, *v);
        Ok(())
      })
      .unwrap();
    drop(_d); // dropping Disposable leaves the listener registered on EventBus until root Context drops
  }
  let root_for_worker = Arc::clone(&root_box);
  let worker2 = std::thread::spawn(move || {
    {
      let guard = root_for_worker.lock().unwrap();
      let ctx_ref: &Context = guard.as_ref().unwrap();
      for i in 0..8 {
        ctx_ref.emit::<Ping>(&i).unwrap();
      }
    }
    tx_done2.send(()).unwrap();
    rx_release2.recv().unwrap();
  });
  rx_done2.recv().unwrap();
  // Drop the root Context while worker2 is alive and parked!
  drop(root_box.lock().unwrap().take());
  assert_eq!(dropped2.load(Ordering::SeqCst), 1, "root Context and EventBus must drop immediately while parked worker thread stays alive");
  tx_release2.send(()).unwrap();
  worker2.join().unwrap();
}

#[test]
fn slow_path_sync_event_dispatch_catches_panics() {
  cordis_core::event_key!(SlowSync => "test/slow-sync-panic", i32);
  cordis_core::event_key!(SlowMut => "test/slow-mut-panic", MutSyncMode, i32);

  // 1. once / max_calls slow path (SyncMode & MutSyncMode)
  {
    let root = Context::new();
    let seen = cnt_new();
    let s1 = Arc::clone(&seen);
    let _d1 = root
      .once_default::<SlowSync, _>(|_| {
        panic!("once sync boom");
      })
      .unwrap();
    let _d2 = root
      .on_default::<SlowSync, _>(move |v| {
        s1.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();

    let err = root.emit::<SlowSync>(&3).unwrap_err();
    assert_eq!(err.errors.len(), 1);
    assert!(err.errors[0].contains("once sync boom"));
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    // once listener was cleaned up so second emit succeeds cleanly
    root.emit::<SlowSync>(&4).unwrap();
    assert_eq!(seen.load(Ordering::SeqCst), 7);

    let _m1 = root
      .once_mut_default::<SlowMut, _>(|_, _| {
        panic!("once mut boom");
      })
      .unwrap();
    let _m2 = root
      .on_mut_default::<SlowMut, _>(|v, _| {
        *v += 10;
        Ok(())
      })
      .unwrap();
    let mut val = 1;
    let err = root.emit_mut::<SlowMut>(&mut val).unwrap_err();
    assert_eq!(err.errors.len(), 1);
    assert!(err.errors[0].contains("once mut boom"));
    assert_eq!(val, 11);
    root.emit_mut::<SlowMut>(&mut val).unwrap();
    assert_eq!(val, 21);
  }

  // 2. Active tracing & observer slow path
  {
    struct PanicObs(Arc<Mutex<Vec<Option<String>>>>);
    impl cordis_core::EventListenerObserver for PanicObs {
      fn on_exit(&self, _listener: &cordis_core::ListenerEvent<'_>, _duration: std::time::Duration, _stopped_propagation: bool, error: Option<&str>) {
        self.0.lock().unwrap().push(error.map(str::to_owned));
      }
    }

    let root = RootHandle::new();
    let obs_errs = log_new::<Option<String>>();
    root.set_event_listener_observer(PanicObs(Arc::clone(&obs_errs)));
    let session = root.trace_events();

    let seen = cnt_new();
    let s1 = Arc::clone(&seen);
    let _d1 = root.on::<SlowSync, _>(|_| panic!("traced sync boom"), opt_l("panicker")).unwrap();
    let _d2 = root
      .on::<SlowSync, _>(
        move |_| {
          s1.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        opt_l("survivor"),
      )
      .unwrap();

    let err = root.emit::<SlowSync>(&1).unwrap_err();
    assert!(err.errors[0].contains("traced sync boom"));
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    let rep = session.finish();
    assert!(rep.has_errors());
    assert_eq!(rep.called.len(), 2);
    assert!(rep.called[0].error.as_deref().is_some_and(|e| e.contains("traced sync boom")));
    assert!(rep.called[1].error.is_none());
    let logged = log_take(&obs_errs);
    assert_eq!(logged.len(), 2);
    assert!(logged[0].as_deref().is_some_and(|e| e.contains("traced sync boom")));
    assert!(logged[1].is_none());
    root.clear_event_listener_observer();
  }

  // 3. Explicit emit_traced and emit_mut_traced
  {
    let root = Context::new();
    let seen = cnt_new();
    let s1 = Arc::clone(&seen);
    let _d1 = root.on::<SlowSync, _>(|_| panic!("emit_traced boom"), opt_l("p1")).unwrap();
    let _d2 = root
      .on::<SlowSync, _>(
        move |_| {
          s1.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        opt_l("ok1"),
      )
      .unwrap();
    let rep = root.emit_traced::<SlowSync>(&1);
    assert!(rep.has_errors());
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert!(rep.called[0].error.as_deref().is_some_and(|e| e.contains("emit_traced boom")));

    let _m1 = root.on_mut::<SlowMut, _>(|_, _| panic!("emit_mut_traced boom"), opt_l("mp1")).unwrap();
    let _m2 = root
      .on_mut::<SlowMut, _>(
        |v, _| {
          *v += 5;
          Ok(())
        },
        opt_l("mok1"),
      )
      .unwrap();
    let mut v = 2;
    let mrep = root.emit_mut_traced::<SlowMut>(&mut v);
    assert!(mrep.has_errors());
    assert_eq!(v, 7);
    assert!(mrep.called[0].error.as_deref().is_some_and(|e| e.contains("emit_mut_traced boom")));
  }

  // 4. Co-registered wildcard slow path
  {
    let root = Context::new();
    let wild_hits = cnt_new();
    let wh = Arc::clone(&wild_hits);
    let _w = root
      .on_any_default(move |_| {
        wh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    let _d1 = root.on_default::<SlowSync, _>(|_| panic!("wild sync boom")).unwrap();
    let _m1 = root.on_mut_default::<SlowMut, _>(|_, _| panic!("wild mut boom")).unwrap();

    let err = root.emit::<SlowSync>(&1).unwrap_err();
    assert!(err.errors[0].contains("wild sync boom"));
    let mut v = 0;
    let merr = root.emit_mut::<SlowMut>(&mut v).unwrap_err();
    assert!(merr.errors[0].contains("wild mut boom"));
    assert_eq!(wild_hits.load(Ordering::SeqCst), 2);
  }
}

#[tokio::test]
async fn event_subscriptions_explicit_false_and_zero_override_defaults() {
  cordis_core::event_key!(MergeSync => "test/merge-opt-sync", i32);
  cordis_core::event_key!(MergeAsync => "test/merge-opt-async", AsyncMode, i32);

  // Semantic PartialEq compares resolved effective values and getters return effective values.
  let def = EventOptions::default();
  let explicit_defaults = EventOptions::default().with_prepend(false).with_global(false).with_priority(0);
  assert_eq!(def, EventOptions::priority(0));
  assert_eq!(def, explicit_defaults);
  assert_eq!((def.is_prepend(), def.is_global(), def.get_priority(), def.get_label(), def.get_max_calls(), def.get_signal().is_some()), (false, false, 0, None, None, false));
  assert_eq!((explicit_defaults.is_prepend(), explicit_defaults.is_global(), explicit_defaults.get_priority()), (false, false, 0));
  let ac = AbortController::new();
  let rich = EventOptions::prepend().with_global(true).with_priority(-5).with_label("lbl").with_max_calls(3).with_signal(ac.signal());
  assert_eq!((rich.is_prepend(), rich.is_global(), rich.get_priority(), rich.get_label(), rich.get_max_calls()), (true, true, -5, Some("lbl"), Some(3)));
  assert!(rich.get_signal().is_some_and(|s| s.ptr_eq(&ac.signal())));

  let root = RootHandle::new();
  let child = root.with_child_scope();
  let order = log_new::<&'static str>();

  let o1 = Arc::clone(&order);
  let o2 = Arc::clone(&order);
  let o3 = Arc::clone(&order);
  let o4 = Arc::clone(&order);
  let o5 = Arc::clone(&order);
  let o6 = Arc::clone(&order);

  let _sub = root
    .subscribe(move |reg: &mut EventSubscriptions<'_>| {
      reg.with_defaults(EventOptions::prepend().with_global(true).with_priority(10));
      // Inherits defaults: priority=10, global=true, prepend=true
      reg.on_default::<MergeSync, _>(move |_| {
        o1.lock().unwrap().push("inherited_first");
        Ok(())
      })?;
      // Explicit prepend(false) appends after inherited_first at priority=10, still global=true
      reg.on::<MergeSync, _>(
        move |_| {
          o2.lock().unwrap().push("append_at_10");
          Ok(())
        },
        EventOptions::default().with_prepend(false).with_label("append-10"),
      )?;
      // Explicit priority(0) runs BEFORE priority=10, still inherits global=true
      reg.on::<MergeSync, _>(
        move |_| {
          o3.lock().unwrap().push("explicit_prio_0");
          Ok(())
        },
        EventOptions::priority(0).with_label("prio-0"),
      )?;
      // Explicit global(false) does NOT hear root emits, only child emits
      reg.on::<MergeSync, _>(
        move |_| {
          o4.lock().unwrap().push("scoped_only");
          Ok(())
        },
        EventOptions::default().with_global(false).with_label("scoped-only"),
      )?;
      // Async listener with explicit priority(0) and global(false)
      reg.on_async::<MergeAsync, _, _>(
        move |_| {
          let o = Arc::clone(&o5);
          async move {
            o.lock().unwrap().push("async_scoped_0");
            Ok(())
          }
        },
        EventOptions::priority(0).with_global(false).with_label("async-scoped-0"),
      )?;
      reg.on_async_default::<MergeAsync, _, _>(move |_| {
        let o = Arc::clone(&o6);
        async move {
          o.lock().unwrap().push("async_default_10");
          Ok(())
        }
      })?;
      Ok(())
    })
    .unwrap();

  // Verify listener metadata
  let infos = root.listeners_of::<MergeSync>();
  let find = |lbl: &str| infos.iter().find(|i| i.label.as_deref() == Some(lbl)).unwrap();
  assert_eq!(find("prio-0").priority, 0);
  assert!(find("prio-0").global);
  assert_eq!(find("scoped-only").priority, 10);
  assert!(!find("scoped-only").global);
  assert_eq!(find("append-10").priority, 10);
  assert!(find("append-10").global);

  // Emit on root: all root-registered listeners fire in priority/prepend order (scoped_only prepended before inherited_first)
  root.emit::<MergeSync>(&1).unwrap();
  assert_eq!(log_take(&order), vec!["explicit_prio_0", "scoped_only", "inherited_first", "append_at_10"]);

  // Emit on child: root-scoped and global listeners both fire in priority/prepend order
  child.emit::<MergeSync>(&1).unwrap();
  assert_eq!(log_take(&order), vec!["explicit_prio_0", "scoped_only", "inherited_first", "append_at_10"]);

  // Async emit on root: async_scoped_0 (priority 0) runs before async_default_10 (priority 10)
  root.emit_async::<MergeAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&order), vec!["async_scoped_0", "async_default_10"]);

  // Async emit on child: async_scoped_0 (priority 0) runs before async_default_10 (priority 10)
  child.emit_async::<MergeAsync>(Arc::new(1)).await.unwrap();
  assert_eq!(log_take(&order), vec!["async_scoped_0", "async_default_10"]);
}

#[tokio::test]
async fn wave28_wildcard_matching_cursor_cache_invalidation_and_negative_cache() {
  cordis_core::event_key!(DotLead => ".a", u32);
  cordis_core::event_key!(DotTrail => "a.", u32);
  cordis_core::event_key!(DotMidEmpty => "a..b", u32);
  cordis_core::event_key!(DotOnly => ".", u32);
  cordis_core::event_key!(SlashTopic => "svc/auth/done", u32);
  cordis_core::event_key!(DotTopic => "svc.auth.done", u32);
  cordis_core::event_key!(UnmatchedDot => "svc.unmatched.topic", u32);
  cordis_core::event_key!(HotExact => "exact.hot.topic", u32);

  let ctx = Context::new();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));

  // Multi-segment `**` edge cases (empty segments & delimiter isolation)
  let s1 = Arc::clone(&seen);
  let d_lead_multi = ctx
    .on_pattern_default("**.a", move |ev| {
      s1.lock().unwrap().push(format!("lead:{}", ev.name));
      Ok(())
    })
    .unwrap();
  let s2 = Arc::clone(&seen);
  let d_trail_multi = ctx
    .on_pattern_default("a.**", move |ev| {
      s2.lock().unwrap().push(format!("trail:{}", ev.name));
      Ok(())
    })
    .unwrap();
  let s3 = Arc::clone(&seen);
  let d_mid_multi = ctx
    .on_pattern_default("a.**.b", move |ev| {
      s3.lock().unwrap().push(format!("mid:{}", ev.name));
      Ok(())
    })
    .unwrap();
  let s4 = Arc::clone(&seen);
  let d_single = ctx
    .on_pattern_default("a.*", move |ev| {
      s4.lock().unwrap().push(format!("single:{}", ev.name));
      Ok(())
    })
    .unwrap();

  ctx.emit::<DotLead>(&1).unwrap();
  ctx.emit::<DotTrail>(&1).unwrap();
  ctx.emit::<DotMidEmpty>(&1).unwrap();
  ctx.emit::<DotOnly>(&1).unwrap();
  ctx.emit::<SlashTopic>(&1).unwrap();
  let got = log_take(&seen);
  assert!(!got.contains(&"lead:.a".to_owned()), "multi-segment wildcard must reject empty leading segment");
  assert!(!got.contains(&"trail:a.".to_owned()), "multi-segment wildcard must reject empty trailing segment");
  assert!(!got.contains(&"mid:a..b".to_owned()), "multi-segment wildcard must reject empty middle segment");
  assert!(!got.iter().any(|x| x.starts_with("single:")));
  assert!(!got.iter().any(|x| x.ends_with("svc/auth/done")));
  d_lead_multi.dispose_sync().unwrap();
  d_trail_multi.dispose_sync().unwrap();
  d_mid_multi.dispose_sync().unwrap();
  d_single.dispose_sync().unwrap();

  // Negative cache hit -> invalidate on wildcard insert -> positive cache hit -> invalidate on once/dispose/remove_all
  let s_un = Arc::clone(&seen);
  let d_other = ctx
    .on_pattern_default("other.*", move |ev| {
      s_un.lock().unwrap().push(format!("other:{}", ev.name));
      Ok(())
    })
    .unwrap();
  // Exact topic with unrelated wildcard: prime clean_ep and hit fast path repeatedly
  let exact_hits = Arc::new(AtomicUsize::new(0));
  let eh = Arc::clone(&exact_hits);
  let _d_exact = ctx
    .on_default::<HotExact, _>(move |_| {
      eh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  for _ in 0..4 {
    ctx.emit::<UnmatchedDot>(&1).unwrap();
    ctx.emit::<HotExact>(&1).unwrap();
  }
  assert!(log_take(&seen).is_empty());
  assert_eq!(exact_hits.load(Ordering::Relaxed), 4);

  // Register matching wildcards with equal priority to verify (depth, pattern) tie-breaking + epoch invalidation
  let s_b = Arc::clone(&seen);
  let d_p2 = ctx
    .on_pattern_default("svc.*.done", move |_| {
      s_b.lock().unwrap().push("svc.*.done".to_owned());
      Ok(())
    })
    .unwrap();
  let s_a = Arc::clone(&seen);
  let d_p1 = ctx
    .on_pattern_default("**", move |_| {
      s_a.lock().unwrap().push("**".to_owned());
      Ok(())
    })
    .unwrap();
  let s_once = Arc::clone(&seen);
  let _d_once = ctx
    .once_pattern_default("svc.**.done", move |_| {
      s_once.lock().unwrap().push("once".to_owned());
      Ok(())
    })
    .unwrap();

  // First emit fires all three in (depth, pattern) order: "**" (0), "svc.**.done" (3, '*' < '.' ASCII), "svc.*.done" (3)
  ctx.emit::<DotTopic>(&1).unwrap();
  assert_eq!(log_take(&seen), vec!["**", "once", "svc.*.done"]);
  // Second emit hits updated cache after `once` cleanup invalidated epoch
  ctx.emit::<DotTopic>(&1).unwrap();
  assert_eq!(log_take(&seen), vec!["**", "svc.*.done"]);
  // HotExact also observes "**" after epoch bump
  ctx.emit::<HotExact>(&1).unwrap();
  assert_eq!(log_take(&seen), vec!["**"]);
  assert_eq!(exact_hits.load(Ordering::Relaxed), 5);

  d_p1.dispose_sync().unwrap();
  ctx.emit::<DotTopic>(&1).unwrap();
  assert_eq!(log_take(&seen), vec!["svc.*.done"]);

  // Bounded cache eviction: insert > 64 shards * 64 entries/shard (4,096) distinct names
  // via `listeners()` so at least one `resolve_cache` shard deterministically hits
  // `MAX_WILD_CACHE_PER_SHARD = 64` and executes its eviction branch.
  for i in 0..2_200 {
    let unmatched = format!("dyn.unmatched.{i}");
    assert!(ctx.listeners(&unmatched).is_empty());
    let matched = format!("svc.evict{i}.done");
    assert_eq!(ctx.listeners(&matched).len(), 1);
  }
  // Verify lookups for both wildcard-matched and unmatched names remain accurate after eviction
  for i in 0..64 {
    let unmatched = format!("dyn.unmatched.{i}");
    assert!(ctx.listeners(&unmatched).is_empty(), "unmatched lookup after eviction must remain empty: {unmatched}");
    let matched = format!("svc.evict{i}.done");
    assert_eq!(ctx.listeners(&matched).len(), 1, "matched lookup after eviction must still resolve: {matched}");
  }
  assert_eq!(ctx.listeners("other.evict").len(), 1);
  assert!(ctx.listeners("completely.fresh.unmatched").is_empty());
  ctx.emit::<DotTopic>(&1).unwrap();
  assert_eq!(log_take(&seen), vec!["svc.*.done"]);
  ctx.emit::<UnmatchedDot>(&1).unwrap();
  assert!(log_take(&seen).is_empty());
  assert_eq!(ctx.remove_all_listeners(Some("svc.*.done")), 1);
  ctx.emit::<DotTopic>(&1).unwrap();
  assert!(log_take(&seen).is_empty());
  d_p2.dispose_sync().unwrap();
  d_other.dispose_sync().unwrap();
}

#[test]
fn wave28_per_topic_slot_isolation_immediate_drop_and_concurrent_churn() {
  cordis_core::event_key!(HotTopic => "churn/hot-0", u64);
  cordis_core::event_key!(SameShardTopic => "churn/same-17", u64);

  let ctx = Context::new();
  let hot_hits = Arc::new(AtomicUsize::new(0));
  let hh = Arc::clone(&hot_hits);
  let _d_hot = ctx
    .on_default::<HotTopic, _>(move |_| {
      hh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  // Prime HotTopic snapshot
  ctx.emit::<HotTopic>(&1).unwrap();
  assert_eq!(hot_hits.load(Ordering::Relaxed), 1);

  // Immediate closure drop on SameShardTopic without another emit
  let token = Arc::new(());
  let t_cap = Arc::clone(&token);
  let d_same = ctx
    .on_default::<SameShardTopic, _>(move |_| {
      let _ = &t_cap;
      Ok(())
    })
    .unwrap();
  // Emit SameShardTopic once so it is published into ShardSnap + TopicSlot
  ctx.emit::<SameShardTopic>(&1).unwrap();
  assert_eq!(Arc::strong_count(&token), 2);
  d_same.dispose_sync().unwrap();
  assert_eq!(Arc::strong_count(&token), 1, "closure must drop immediately on dispose without another emit");

  // Concurrent hot emits + same-shard churn
  let stop = Arc::new(AtomicBool::new(false));
  let sc = Arc::clone(&stop);
  let c_churn = ctx.clone();
  let churner = std::thread::spawn(move || {
    for i in 0..500u64 {
      if sc.load(Ordering::Relaxed) {
        break;
      }
      let d = c_churn.on_default::<SameShardTopic, _>(|_| Ok(())).unwrap();
      if i % 4 == 0 {
        c_churn.emit::<SameShardTopic>(&i).unwrap();
      }
      d.dispose_sync().unwrap();
    }
  });
  let mut emitters = Vec::new();
  for _ in 0..3 {
    let c = ctx.clone();
    emitters.push(std::thread::spawn(move || {
      for i in 0..2_000u64 {
        c.emit::<HotTopic>(&i).unwrap();
      }
    }));
  }
  for e in emitters {
    e.join().unwrap();
  }
  stop.store(true, Ordering::Relaxed);
  churner.join().unwrap();
  assert_eq!(hot_hits.load(Ordering::Relaxed), 1 + 3 * 2_000);
}

#[tokio::test]
async fn wave28_cascade_fast_path_single_multi_depth65_disposal_panic_scope_and_traced_parity() {
  cordis_core::event_key!(SingleCascade => "wave28/cascade-single", AsyncCascadeMode, u64, u64);
  cordis_core::event_key!(MultiCascade => "wave28/cascade-multi", AsyncCascadeMode, u64, u64);
  cordis_core::event_key!(DeepCascade => "wave28/cascade-deep", AsyncCascadeMode, u64, u64);
  cordis_core::event_key!(CappedCascade => "wave28/cascade-capped", AsyncCascadeMode, u64, u64);

  let root = Context::new();
  let child = root.with_child_scope();

  // 1. Single-layer fast path (FastSlice::One): normal, short-circuit, duplicate next(), panics, scope
  let d1 = root
    .on_cascade_async_default::<SingleCascade, _>(|p, next| {
      Box::pin(async move {
        if *p == 99 {
          return Ok(999); // short-circuit
        }
        if *p == 77 {
          let _ = next().await?;
          return next().await; // duplicate next()
        }
        if *p == 88 {
          panic!("single async panic");
        }
        Ok(next().await? + *p)
      })
    })
    .unwrap();
  assert_eq!(root.cascade_async::<SingleCascade, _>(Arc::new(5), || Box::pin(std::future::ready(Ok(10)))).await.unwrap(), 15);
  assert_eq!(root.cascade_async::<SingleCascade, _>(Arc::new(99), || Box::pin(std::future::ready(Ok(10)))).await.unwrap(), 999);
  let dup_err = root.cascade_async::<SingleCascade, _>(Arc::new(77), || Box::pin(std::future::ready(Ok(10)))).await.unwrap_err();
  assert!(dup_err.to_string().contains("next() called multiple times"), "unexpected err: {dup_err}");
  let panic_err = root.cascade_async::<SingleCascade, _>(Arc::new(88), || Box::pin(std::future::ready(Ok(10)))).await.unwrap_err();
  assert!(matches!(panic_err, CoreError::Panic(_)));
  let inner_panic = root.cascade_async::<SingleCascade, _>(Arc::new(1), || -> cordis_core::BoxFuture<'static, Result<u64, CoreError>> { panic!("inner sync panic") }).await.unwrap_err();
  assert!(matches!(inner_panic, CoreError::Panic(_)));
  d1.dispose_sync().unwrap();

  // Scoped single-layer fast path: child listener skipped when emitted on root
  let _d_child_only = child.on_cascade_async_default::<SingleCascade, _>(|p, next| Box::pin(async move { Ok(next().await? + *p * 10) })).unwrap();
  assert_eq!(root.cascade_async::<SingleCascade, _>(Arc::new(3), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 1);
  assert_eq!(child.cascade_async::<SingleCascade, _>(Arc::new(3), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 31);

  // 2. Multi-layer fast path (FastSlice::Many): mid-flight disposal, duplicate next() after short-circuit, traced parity
  let disp_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let disp_cap = Arc::clone(&disp_slot);
  let _dm0 = root
    .on_cascade_async_default::<MultiCascade, _>(move |p, next| {
      let disp_cap = Arc::clone(&disp_cap);
      Box::pin(async move {
        if *p == 1 {
          if let Some(d) = disp_cap.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          return Ok(next().await? + 100);
        }
        if *p == 2 {
          let _ = next().await?;
          return next().await; // duplicate next() after downstream short-circuit
        }
        Ok(next().await? + 10)
      })
    })
    .unwrap();
  let dm1 = root
    .on_cascade_async_default::<MultiCascade, _>(|p, next| {
      Box::pin(async move {
        if *p == 2 {
          return Ok(42); // short-circuit
        }
        Ok(next().await? + 1)
      })
    })
    .unwrap();
  *disp_slot.lock().unwrap() = Some(dm1);

  // Duplicate next() after downstream short-circuit must fail
  let dup_sc = root.cascade_async::<MultiCascade, _>(Arc::new(2), || Box::pin(std::future::ready(Ok(0)))).await.unwrap_err();
  assert!(dup_sc.to_string().contains("next() called multiple times"), "unexpected err: {dup_sc}");

  // Traced parity on normal multi-layer call
  let untraced = root.cascade_async::<MultiCascade, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(5)))).await.unwrap();
  let (traced_res, rep) = root.cascade_async_traced::<MultiCascade, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(5)))).await;
  assert_eq!(untraced, 16);
  assert_eq!(traced_res.unwrap(), 16);
  assert_eq!(rep.called.len(), 2);

  // Mid-flight disposal: layer 0 disposes layer 1 before calling next()
  let mid_res = root.cascade_async::<MultiCascade, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(5)))).await.unwrap();
  assert_eq!(mid_res, 105);

  // 3. Depth > 64 (70 layers) + duplicate next() at layer 68
  let mut _deep_ds = Vec::with_capacity(70);
  for i in 0..70usize {
    _deep_ds.push(
      root
        .on_cascade_async_default::<DeepCascade, _>(move |p, next| {
          Box::pin(async move {
            if *p == 1 && i == 68 {
              let _ = next().await?;
              return next().await;
            }
            Ok(next().await? + 1)
          })
        })
        .unwrap(),
    );
  }
  assert_eq!(root.cascade_async::<DeepCascade, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(0)))).await.unwrap(), 70);
  let deep_dup = root.cascade_async::<DeepCascade, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))).await.unwrap_err();
  assert!(deep_dup.to_string().contains("next() called multiple times"), "unexpected err: {deep_dup}");

  // 4. Capped cascade layer (slow path with guarded `fired`)
  let _d_cap = root.on_cascade_async::<CappedCascade, _>(|_, next| Box::pin(async move { Ok(next().await? + 100) }), EventOptions::max_calls(1)).unwrap();
  assert_eq!(root.cascade_async::<CappedCascade, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 101);
  assert_eq!(root.cascade_async::<CappedCascade, _>(Arc::new(0), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 1);
}

#[tokio::test]
async fn wave29_once_cascade_async_mut_panic_shard_empty_and_wildcard_zero_retention() {
  cordis_core::event_key!(OnceCascEv => "w29/once-cascade", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(Mut2PanicEv => "w29/mut2-panic", MutSyncMode, u32);
  cordis_core::event_key!(ShardRecEvA => "w29/shard-a", SyncMode, u32);
  cordis_core::event_key!(ShardRecEvB => "w29/shard-b", SyncMode, u32);
  cordis_core::event_key!(WildExactEv => "w29/wild/exact", SyncMode, u32);
  cordis_core::event_key!(WildOnlyEv => "w29/wild/only", SyncMode, u32);

  let root = Context::new();

  // 1. once_cascade_async & once_cascade_async_default on Context and EventSubscriptions
  let _dc = root.once_cascade_async_default::<OnceCascEv, _>(|p, next| Box::pin(async move { Ok(next().await? + *p) })).unwrap();
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 1);
  assert_eq!(root.cascade_async::<OnceCascEv, _>(Arc::new(10), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 15);
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 0);
  assert_eq!(root.cascade_async::<OnceCascEv, _>(Arc::new(10), || Box::pin(std::future::ready(Ok(5)))).await.unwrap(), 5);

  let _d_subs = root
    .subscribe(|subs: &mut EventSubscriptions<'_>| {
      subs.once_cascade_async::<OnceCascEv, _>(|p, next| Box::pin(async move { Ok(next().await? + *p * 2) }), EventOptions::priority(1))?;
      subs.once_cascade_async_default::<OnceCascEv, _>(|p, next| Box::pin(async move { Ok(next().await? + *p * 3) }))?;
      Ok(())
    })
    .unwrap();
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 2);
  assert_eq!(root.cascade_async::<OnceCascEv, _>(Arc::new(2), || Box::pin(std::future::ready(Ok(1)))).await.unwrap(), 11);
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 0);

  // once_cascade_async cleanup on panic
  let _dp = root.once_cascade_async_default::<OnceCascEv, _>(|_, _| Box::pin(async move { panic!("once-cascade-panic") })).unwrap();
  let perr = root.cascade_async::<OnceCascEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))).await.unwrap_err();
  assert!(perr.to_string().contains("once-cascade-panic"), "unexpected err: {perr}");
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 0);

  // once_cascade_async cleanup on cancellation
  let (tx, rx) = tokio::sync::oneshot::channel::<()>();
  let tx = Arc::new(Mutex::new(Some(tx)));
  let _dcancel = root
    .once_cascade_async_default::<OnceCascEv, _>(move |_, _| {
      let tx = tx.lock().unwrap().take();
      Box::pin(async move {
        if let Some(tx) = tx {
          let _ = tx.send(());
        }
        std::future::pending::<Result<u32, CoreError>>().await
      })
    })
    .unwrap();
  {
    let mut fut = Box::pin(root.cascade_async::<OnceCascEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))));
    tokio::select! { _ = &mut fut => panic!("should stay pending"), _ = rx => {} }
    drop(fut);
  }
  assert_eq!(root.listener_count_of::<OnceCascEv>(), 0, "cancelled once_cascade_async must be cleaned up");

  // 2. 2-listener emit_mut: listener 0 panics -> listener 1 still runs and both error & mutation are observed
  let _dm0 = root
    .on_mut_default::<Mut2PanicEv, _>(|v, _| {
      *v += 10;
      panic!("mut-listener-0-boom");
    })
    .unwrap();
  let _dm1 = root
    .on_mut_default::<Mut2PanicEv, _>(|v, _| {
      *v += 5;
      Ok(())
    })
    .unwrap();
  let mut val = 1u32;
  let err = root.emit_mut::<Mut2PanicEv>(&mut val).unwrap_err();
  assert_eq!(val, 16, "listener 1 must still execute after listener 0 panics");
  assert!(err.to_string().contains("mut-listener-0-boom"), "unexpected err: {err}");
  _dm0.dispose_sync().unwrap();
  _dm1.dispose_sync().unwrap();

  // 2-listener emit_mut: listener 0 stops propagation then panics -> listener 1 must NOT run
  let l1_ran = Arc::new(AtomicBool::new(false));
  let l1_flag = Arc::clone(&l1_ran);
  let _dm0s = root
    .on_mut_default::<Mut2PanicEv, _>(|_, ctrl| {
      ctrl.stop_propagation();
      panic!("mut-stop-then-panic");
    })
    .unwrap();
  let _dm1s = root
    .on_mut_default::<Mut2PanicEv, _>(move |v, _| {
      l1_flag.store(true, Ordering::SeqCst);
      *v += 100;
      Ok(())
    })
    .unwrap();
  let mut val2 = 1u32;
  let err2 = root.emit_mut::<Mut2PanicEv>(&mut val2).unwrap_err();
  assert!(!l1_ran.load(Ordering::SeqCst), "listener 1 must not run if listener 0 stopped propagation before panicking");
  assert!(err2.to_string().contains("mut-stop-then-panic"), "unexpected err: {err2}");
  _dm0s.dispose_sync().unwrap();
  _dm1s.dispose_sync().unwrap();

  // 3. Emptied shard recovery (Single -> Empty -> Single and Map -> Single -> Empty -> Single)
  let hits = cnt_new();
  let h1 = Arc::clone(&hits);
  let da = root
    .on_default::<ShardRecEvA, _>(move |v| {
      h1.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.emit::<ShardRecEvA>(&3).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 3);
  da.dispose_sync().unwrap();
  root.emit::<ShardRecEvA>(&99).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 3);
  let h2 = Arc::clone(&hits);
  let da2 = root
    .on_default::<ShardRecEvA, _>(move |v| {
      h2.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let db = root.on_default::<ShardRecEvB, _>(|_| Ok(())).unwrap();
  root.emit::<ShardRecEvA>(&4).unwrap();
  root.emit::<ShardRecEvB>(&1).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 7);
  db.dispose_sync().unwrap();
  da2.dispose_sync().unwrap();
  root.emit::<ShardRecEvA>(&50).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 7);

  // 4. Zero-retention: negative wildcard transition clears wild_merged
  let sentinel_a = Arc::new(());
  let weak_a = Arc::downgrade(&sentinel_a);
  let _exact = root.on_default::<WildExactEv, _>(|_| Ok(())).unwrap();
  let dw_keep = root.on_pattern_default("other/*", |_| Ok(())).unwrap();
  let dw_a = root
    .on_pattern_default("w29/wild/*", move |_| {
      let _keep = &sentinel_a;
      Ok(())
    })
    .unwrap();
  root.emit::<WildExactEv>(&1).unwrap();
  dw_a.dispose_sync().unwrap();
  // Negative transition on WildExactEv (other/* keeps wildcard registry active)
  root.emit::<WildExactEv>(&2).unwrap();
  assert!(weak_a.upgrade().is_none(), "negative wildcard transition must clear HookSnap::wild_merged and drop disposed wildcard");

  // 5. Zero-retention: wildcard removal clears WildcardRegistry::resolve_cache immediately
  let sentinel_b = Arc::new(());
  let weak_b = Arc::downgrade(&sentinel_b);
  let dw_b = root
    .on_pattern_default("w29/wild/*", move |_| {
      let _keep = &sentinel_b;
      Ok(())
    })
    .unwrap();
  root.emit::<WildOnlyEv>(&1).unwrap();
  dw_b.dispose_sync().unwrap();
  assert!(weak_b.upgrade().is_none(), "removing wildcard must clear resolve_cache immediately without retaining disposed closure");
  dw_keep.dispose_sync().unwrap();

  // 6. Concurrent wildcard flush + readers (zero sleep)
  let conc_root = Context::new();
  let _ce = conc_root.on_default::<WildExactEv, _>(|_| Ok(())).unwrap();
  let bar = Arc::new(Barrier::new(4));
  let done = Arc::new(AtomicBool::new(false));
  let mut threads = Vec::new();
  for _ in 0..3 {
    let c = conc_root.clone();
    let b = Arc::clone(&bar);
    let d = Arc::clone(&done);
    threads.push(std::thread::spawn(move || {
      b.wait();
      while !d.load(Ordering::Acquire) {
        c.emit::<WildExactEv>(&1).unwrap();
      }
    }));
  }
  let c_writer = conc_root.clone();
  let b_writer = Arc::clone(&bar);
  let d_writer = Arc::clone(&done);
  threads.push(std::thread::spawn(move || {
    b_writer.wait();
    for i in 0..200u32 {
      let w = c_writer.on_pattern_default(if i % 2 == 0 { "w29/wild/*" } else { "w29/miss/*" }, |_| Ok(())).unwrap();
      c_writer.emit::<WildExactEv>(&i).unwrap();
      w.dispose_sync().unwrap();
    }
    d_writer.store(true, Ordering::Release);
  }));
  for t in threads {
    t.join().unwrap();
  }
}

#[tokio::test]
async fn wave30_wildcard_merge_cache_boundary_emit_async_and_emit_mut() {
  cordis_core::event_key!(AsyncMergeEv => "w30/async/merge", AsyncMode, u32);
  cordis_core::event_key!(MutMergeEv => "w30/mut/item", MutSyncMode, u32);
  cordis_core::event_key!(MutAsyncMergeEv => "w30/mut-async/item", MutAsyncMode, Vec<String>);

  // Part A: `emit_async` via `wild_merged[1]` (async + sync wildcards merged with exact listeners)
  let root = Context::new();
  let log = log_new();

  // Keep an unrelated async wildcard active so negative transitions exercise `clean_ep[1]`
  let l_other = Arc::clone(&log);
  let d_other_async = root
    .on_pattern_async_default("w30/other/*", move |_| {
      let l = Arc::clone(&l_other);
      async move {
        l.lock().unwrap().push("other-async".to_owned());
        Ok(())
      }
    })
    .unwrap();

  let l_e0 = Arc::clone(&log);
  let d_e0 = root
    .on_async::<AsyncMergeEv, _, _>(
      move |v| {
        let l = Arc::clone(&l_e0);
        async move {
          l.lock().unwrap().push(format!("exact0:{v}"));
          Ok(())
        }
      },
      opt_p(0),
    )
    .unwrap();
  let l_e10 = Arc::clone(&log);
  let d_e10 = root
    .on_async::<AsyncMergeEv, _, _>(
      move |v| {
        let l = Arc::clone(&l_e10);
        async move {
          l.lock().unwrap().push(format!("exact10:{v}"));
          Ok(())
        }
      },
      opt_p(10),
    )
    .unwrap();
  let l_e20 = Arc::clone(&log);
  let d_e20 = root
    .on_async::<AsyncMergeEv, _, _>(
      move |v| {
        let l = Arc::clone(&l_e20);
        async move {
          l.lock().unwrap().push(format!("exact20:{v}"));
          Ok(())
        }
      },
      opt_p(20),
    )
    .unwrap();

  // 1. Negative cache prime & hit on `clean_ep[1]`
  for round in 1..=3u32 {
    root.emit_async::<AsyncMergeEv>(Arc::new(round)).await.unwrap();
    assert_eq!(log_take(&log), vec![format!("exact0:{round}"), format!("exact10:{round}"), format!("exact20:{round}")]);
  }

  // 2. Positive transition into `wild_merged[1]`: mix async wildcard, equal-priority async wildcard, and sync wildcard
  let sentinel_async = Arc::new(());
  let weak_async = Arc::downgrade(&sentinel_async);
  let l_wa5 = Arc::clone(&log);
  let d_wa5 = root
    .on_pattern_async(
      "w30/async/*",
      move |ev| {
        let l = Arc::clone(&l_wa5);
        let _keep = Arc::clone(&sentinel_async);
        async move {
          let v = *ev.payload.downcast_ref::<u32>().unwrap();
          l.lock().unwrap().push(format!("wa5:{}:{v}", ev.name));
          Ok(())
        }
      },
      opt_p(5),
    )
    .unwrap();
  let l_wa10 = Arc::clone(&log);
  let d_wa10 = root
    .on_pattern_async(
      "w30/async/*",
      move |ev| {
        let l = Arc::clone(&l_wa10);
        async move {
          let v = *ev.payload.downcast_ref::<u32>().unwrap();
          l.lock().unwrap().push(format!("wa10:{v}"));
          Ok(())
        }
      },
      opt_p(10),
    )
    .unwrap();
  let l_ws15 = Arc::clone(&log);
  let d_ws15 = root
    .on_pattern(
      "w30/async/*",
      move |ev| {
        let v = *ev.payload.downcast_ref::<u32>().unwrap();
        l_ws15.lock().unwrap().push(format!("ws15:{v}"));
        Ok(())
      },
      opt_p(15),
    )
    .unwrap();

  // First emit populates `wild_merged[1]`; subsequent emits hit cached `wild_merged[1]`.
  // At equal priority (10), exact precedes wildcard (`exact[i].priority <= wild[j].priority`).
  for round in 10..=12u32 {
    root.emit_async::<AsyncMergeEv>(Arc::new(round)).await.unwrap();
    assert_eq!(
      log_take(&log),
      vec![format!("exact0:{round}"), format!("wa5:w30/async/merge:{round}"), format!("exact10:{round}"), format!("wa10:{round}"), format!("ws15:{round}"), format!("exact20:{round}"),]
    );
  }

  // `emit_async_parallel` also reads `wild_merged[1]` and invokes all merged listeners
  root.emit_async_parallel::<AsyncMergeEv>(Arc::new(99), 4).await.unwrap();
  let mut par_got = log_take(&log);
  par_got.sort();
  assert_eq!(par_got, vec!["exact0:99", "exact10:99", "exact20:99", "wa10:99", "wa5:w30/async/merge:99", "ws15:99"]);

  // 3. Invalidation via `once_pattern_async`
  let l_once = Arc::clone(&log);
  let _d_once_async = root
    .once_pattern_async(
      "w30/async/*",
      move |ev| {
        let l = Arc::clone(&l_once);
        async move {
          let v = *ev.payload.downcast_ref::<u32>().unwrap();
          l.lock().unwrap().push(format!("once7:{v}"));
          Ok(())
        }
      },
      opt_p(7),
    )
    .unwrap();
  root.emit_async::<AsyncMergeEv>(Arc::new(20)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:20", "wa5:w30/async/merge:20", "once7:20", "exact10:20", "wa10:20", "ws15:20", "exact20:20"]);
  // After once cleanup bumped `epochs[1]`, cache rebuilds without `once7`
  root.emit_async::<AsyncMergeEv>(Arc::new(21)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:21", "wa5:w30/async/merge:21", "exact10:21", "wa10:21", "ws15:21", "exact20:21"]);

  // 4. Invalidation on exact listener dispose + re-add (rebuilds `HookSnap` and `wild_merged[1]`)
  d_e10.dispose_sync().unwrap();
  root.emit_async::<AsyncMergeEv>(Arc::new(22)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:22", "wa5:w30/async/merge:22", "wa10:22", "ws15:22", "exact20:22"]);
  let l_e12 = Arc::clone(&log);
  let d_e12 = root
    .on_async::<AsyncMergeEv, _, _>(
      move |v| {
        let l = Arc::clone(&l_e12);
        async move {
          l.lock().unwrap().push(format!("exact12:{v}"));
          Ok(())
        }
      },
      opt_p(12),
    )
    .unwrap();
  root.emit_async::<AsyncMergeEv>(Arc::new(23)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:23", "wa5:w30/async/merge:23", "wa10:23", "exact12:23", "ws15:23", "exact20:23"]);

  // 5. Negative transition + zero-retention on `wild_merged[1]`
  d_wa5.dispose_sync().unwrap();
  d_wa10.dispose_sync().unwrap();
  d_ws15.dispose_sync().unwrap();
  // `d_other_async` keeps `wildcards.has_any_for(false)` true, forcing `load_wild_merged(..., false)`
  // to observe `None`, clear `wild_merged[1]`, and drop the disposed async wildcard closure.
  root.emit_async::<AsyncMergeEv>(Arc::new(24)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:24", "exact12:24", "exact20:24"]);
  assert!(weak_async.upgrade().is_none(), "negative transition must clear HookSnap::wild_merged[1] and drop disposed async wildcard");

  // 6. `remove_all_listeners` invalidation for `wild_merged[1]`
  let l_rm = Arc::clone(&log);
  let _d_rm = root
    .on_pattern_async(
      "w30/async/*",
      move |_| {
        let l = Arc::clone(&l_rm);
        async move {
          l.lock().unwrap().push("wa-rm".to_owned());
          Ok(())
        }
      },
      opt_p(1),
    )
    .unwrap();
  root.emit_async::<AsyncMergeEv>(Arc::new(25)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:25", "wa-rm", "exact12:25", "exact20:25"]);
  assert_eq!(root.remove_all_listeners(Some("w30/async/*")), 1);
  root.emit_async::<AsyncMergeEv>(Arc::new(26)).await.unwrap();
  assert_eq!(log_take(&log), vec!["exact0:26", "exact12:26", "exact20:26"]);

  d_e0.dispose_sync().unwrap();
  d_e12.dispose_sync().unwrap();
  d_e20.dispose_sync().unwrap();
  d_other_async.dispose_sync().unwrap();

  // Part B: `emit_mut` (`wild_merged[0]`) + isolation from `wild_merged[1]` (`listeners` / async wildcards)
  let mlog = log_new();
  let d_other_sync = root.on_pattern_default("w30/unrelated/*", |_| Ok(())).unwrap();

  let ml_e0 = Arc::clone(&mlog);
  let d_me0 = root
    .on_mut::<MutMergeEv, _>(
      move |v, ctrl| {
        *v += 1;
        ml_e0.lock().unwrap().push(format!("m0:{v}"));
        if *v == 101 {
          ctrl.stop_propagation();
        }
        Ok(())
      },
      opt_p(0),
    )
    .unwrap();
  let ml_e20 = Arc::clone(&mlog);
  let d_me20 = root
    .on_mut::<MutMergeEv, _>(
      move |v, ctrl| {
        *v *= 2;
        ml_e20.lock().unwrap().push(format!("m20:{v}"));
        if *v == 42 {
          ctrl.stop_propagation();
        }
        Ok(())
      },
      opt_p(20),
    )
    .unwrap();

  // 1. Negative cache prime & hit on `clean_ep[0]`
  for _ in 0..3 {
    let mut payload = 5u32;
    assert!(!root.emit_mut::<MutMergeEv>(&mut payload).unwrap());
    assert_eq!(payload, 12);
    assert_eq!(log_take(&mlog), vec!["m0:6", "m20:12"]);
  }

  // 2. Async wildcard populates `wild_merged[1]` (via `listeners`) without leaking into `emit_mut` (`wild_merged[0]`)
  let async_mut_hits = cnt_new();
  let amh = Arc::clone(&async_mut_hits);
  let d_mut_async_wild = root
    .on_pattern_async(
      "w30/mut/*",
      move |_| {
        amh.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
      },
      opt_p(10),
    )
    .unwrap();
  // Querying `listeners()` populates `wild_merged[1]` on the same `HookSnap`
  assert_eq!(root.listeners("w30/mut/item").len(), 3);
  let mut payload_iso = 5u32;
  assert!(!root.emit_mut::<MutMergeEv>(&mut payload_iso).unwrap());
  assert_eq!(payload_iso, 12);
  assert_eq!(log_take(&mlog), vec!["m0:6", "m20:12"]);
  assert_eq!(async_mut_hits.load(Ordering::SeqCst), 0, "async wildcard in wild_merged[1] must not fire on emit_mut");

  // 3. Matching sync wildcard populates `wild_merged[0]` alongside `wild_merged[1]`
  let sentinel_mut = Arc::new(());
  let weak_mut = Arc::downgrade(&sentinel_mut);
  let ml_w10 = Arc::clone(&mlog);
  let d_mw10 = root
    .on_pattern(
      "w30/mut/*",
      move |ev| {
        let _keep = &sentinel_mut;
        let seen_v = *ev.payload.downcast_ref::<u32>().unwrap();
        ml_w10.lock().unwrap().push(format!("mw10:{}:{seen_v}", ev.name));
        Ok(())
      },
      opt_p(10),
    )
    .unwrap();
  // Both `wild_merged[1]` (via `listeners`) and `wild_merged[0]` (via `emit_mut`) coexist cleanly
  assert_eq!(root.listeners("w30/mut/item").len(), 4);
  for _ in 0..3 {
    let mut payload = 5u32;
    assert!(!root.emit_mut::<MutMergeEv>(&mut payload).unwrap());
    assert_eq!(payload, 12);
    assert_eq!(log_take(&mlog), vec!["m0:6", "mw10:w30/mut/item:6", "m20:12"]);
  }
  assert_eq!(async_mut_hits.load(Ordering::SeqCst), 0);

  // 4. `stop_propagation()` before vs after wildcard priority on `wild_merged[0]`
  let mut stop_before = 100u32;
  assert!(root.emit_mut::<MutMergeEv>(&mut stop_before).unwrap());
  assert_eq!(stop_before, 101);
  assert_eq!(log_take(&mlog), vec!["m0:101"]);

  let mut stop_after = 20u32;
  assert!(root.emit_mut::<MutMergeEv>(&mut stop_after).unwrap());
  assert_eq!(stop_after, 42);
  assert_eq!(log_take(&mlog), vec!["m0:21", "mw10:w30/mut/item:21", "m20:42"]);

  // 5. `once_pattern` invalidation on `emit_mut`
  let ml_once = Arc::clone(&mlog);
  let _d_m_once = root
    .once_pattern(
      "w30/mut/*",
      move |ev| {
        let seen_v = *ev.payload.downcast_ref::<u32>().unwrap();
        ml_once.lock().unwrap().push(format!("monce5:{seen_v}"));
        Ok(())
      },
      opt_p(5),
    )
    .unwrap();
  let mut p_once = 5u32;
  assert!(!root.emit_mut::<MutMergeEv>(&mut p_once).unwrap());
  assert_eq!(p_once, 12);
  assert_eq!(log_take(&mlog), vec!["m0:6", "monce5:6", "mw10:w30/mut/item:6", "m20:12"]);
  let mut p_after_once = 5u32;
  assert!(!root.emit_mut::<MutMergeEv>(&mut p_after_once).unwrap());
  assert_eq!(log_take(&mlog), vec!["m0:6", "mw10:w30/mut/item:6", "m20:12"]);

  // 6. Negative transition + zero-retention on `wild_merged[0]` (and `wild_merged[1]` refresh)
  d_mw10.dispose_sync().unwrap();
  let mut p_neg = 5u32;
  assert!(!root.emit_mut::<MutMergeEv>(&mut p_neg).unwrap());
  assert_eq!(p_neg, 12);
  assert_eq!(log_take(&mlog), vec!["m0:6", "m20:12"]);
  // Refresh `wild_merged[1]` via `listeners()` as well so neither slot retains `d_mw10`
  assert_eq!(root.listeners("w30/mut/item").len(), 3);
  assert!(weak_mut.upgrade().is_none(), "negative transition must clear wild_merged slots and drop disposed sync wildcard");

  // 7. Exact `on_mut` listener removal invalidates cached merge cleanly
  d_me20.dispose_sync().unwrap();
  let mut p_exact_chg = 5u32;
  assert!(!root.emit_mut::<MutMergeEv>(&mut p_exact_chg).unwrap());
  assert_eq!(p_exact_chg, 6);
  assert_eq!(log_take(&mlog), vec!["m0:6"]);

  d_me0.dispose_sync().unwrap();
  d_mut_async_wild.dispose_sync().unwrap();
  d_other_sync.dispose_sync().unwrap();

  // Part C: `emit_mut_async` with sync + async wildcards (cache hit + invalidation)
  let ma_wild_sync = cnt_new();
  let ma_wild_async = cnt_new();
  let mws = Arc::clone(&ma_wild_sync);
  let mwa = Arc::clone(&ma_wild_async);
  let d_ma_e0 = root
    .on_mut_async::<MutAsyncMergeEv, _, _>(
      |mut v, ctrl| async move {
        v.push("ma0".to_owned());
        Ok((v, ctrl))
      },
      opt_p(0),
    )
    .unwrap();
  let d_ma_ws = root
    .on_pattern(
      "w30/mut-async/*",
      move |_| {
        mws.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_p(5),
    )
    .unwrap();
  let d_ma_wa = root
    .on_pattern_async(
      "w30/mut-async/*",
      move |_| {
        mwa.fetch_add(1, Ordering::SeqCst);
        async { Ok(()) }
      },
      opt_p(5),
    )
    .unwrap();
  let d_ma_e10 = root
    .on_mut_async::<MutAsyncMergeEv, _, _>(
      |mut v, ctrl| async move {
        v.push("ma10".to_owned());
        Ok((v, ctrl))
      },
      opt_p(10),
    )
    .unwrap();

  assert_eq!(root.listeners("w30/mut-async/item").len(), 4);
  for expected in 1..=2usize {
    let (out, stopped) = root.emit_mut_async::<MutAsyncMergeEv>(Vec::new()).await.unwrap();
    assert!(!stopped);
    assert_eq!(out, vec!["ma0", "ma10"]);
    assert_eq!(ma_wild_sync.load(Ordering::SeqCst), expected);
    assert_eq!(ma_wild_async.load(Ordering::SeqCst), 0);
  }
  d_ma_ws.dispose_sync().unwrap();
  let (out, stopped) = root.emit_mut_async::<MutAsyncMergeEv>(Vec::new()).await.unwrap();
  assert!(!stopped);
  assert_eq!(out, vec!["ma0", "ma10"]);
  assert_eq!(ma_wild_sync.load(Ordering::SeqCst), 2);
  assert_eq!(ma_wild_async.load(Ordering::SeqCst), 0);

  d_ma_wa.dispose_sync().unwrap();
  d_ma_e0.dispose_sync().unwrap();
  d_ma_e10.dispose_sync().unwrap();
}

#[tokio::test]
async fn drive_fast_fut_polls_pending_listeners_once_per_wake() {
  use crate::common::YieldOnce;

  cordis_core::event_key!(SinglePollMutEv => "w34/single-poll-mut", MutAsyncMode, Vec<&'static str>);
  cordis_core::event_key!(SinglePollAsyncEv => "w34/single-poll-async", AsyncMode, u32);

  let root = RootHandle::new();
  let (p1, p2) = (cnt_new(), cnt_new());
  let (c1, c2) = (Arc::clone(&p1), Arc::clone(&p2));
  let _dm1 = root
    .on_mut_async::<SinglePollMutEv, _, _>(
      move |mut v, ctrl| {
        v.push("l1");
        YieldOnce::new(Arc::clone(&c1), move |_| Ok((v, ctrl)))
      },
      opt_p(1),
    )
    .unwrap();
  let _dm2 = root
    .on_mut_async::<SinglePollMutEv, _, _>(
      move |mut v, ctrl| {
        v.push("l2");
        YieldOnce::new(Arc::clone(&c2), move |_| Ok((v, ctrl)))
      },
      opt_p(2),
    )
    .unwrap();

  let (out, stopped) = root.emit_mut_async::<SinglePollMutEv>(Vec::new()).await.unwrap();
  assert!(!stopped);
  assert_eq!(out, vec!["l1", "l2"]);
  assert_eq!(p1.load(Ordering::SeqCst), 2, "listener 1 must be polled exactly twice (Pending then Ready)");
  assert_eq!(p2.load(Ordering::SeqCst), 2, "listener 2 must be polled exactly twice (no double-poll on transition)");

  let (a1, a2) = (cnt_new(), cnt_new());
  let (ac1, ac2) = (Arc::clone(&a1), Arc::clone(&a2));
  let _da1 = root.on_async::<SinglePollAsyncEv, _, _>(move |_| YieldOnce::new(Arc::clone(&ac1), |_| Ok(())), opt_p(1)).unwrap();
  let _da2 = root.on_async::<SinglePollAsyncEv, _, _>(move |_| YieldOnce::new(Arc::clone(&ac2), |_| Ok(())), opt_p(2)).unwrap();

  root.emit_async::<SinglePollAsyncEv>(Arc::new(7)).await.unwrap();
  assert_eq!(a1.load(Ordering::SeqCst), 2, "async listener 1 must be polled exactly twice");
  assert_eq!(a2.load(Ordering::SeqCst), 2, "async listener 2 must be polled exactly twice");
}

#[tokio::test]
async fn cascade_async_traced_mismatch_invokes_listener_observer() {
  use cordis_core::prelude::{EventListenerObserver, ListenerEvent};
  use std::{future::ready, time::Duration};

  cordis_core::event_key!(CascObsEv => "w34/casc-obs", AsyncCascadeMode, u32, u32);
  cordis_core::event_key!(CascObsWrong => "w34/casc-obs", SyncMode, u32, ());

  type ObsRow = (String, Option<Duration>, bool);
  struct ObsLog(Arc<Mutex<Vec<ObsRow>>>);
  impl EventListenerObserver for ObsLog {
    fn on_enter(&self, l: &ListenerEvent<'_>) {
      self.0.lock().unwrap().push((format!("enter:{}:{}", l.event, l.label.unwrap_or("-")), None, false));
    }
    fn on_exit(&self, l: &ListenerEvent<'_>, dur: Duration, _stopped: bool, err: Option<&str>) {
      self.0.lock().unwrap().push((format!("exit:{}:{}", l.event, l.label.unwrap_or("-")), Some(dur), err.is_some()));
    }
  }

  let root = RootHandle::new();
  let log = Arc::new(Mutex::new(Vec::new()));
  root.set_event_listener_observer(ObsLog(Arc::clone(&log)));

  let _wrong = root.on::<CascObsWrong, _>(|_| Ok(()), opt_pl(1, "bad-kind")).unwrap();
  let (res, rep) = root.cascade_async_traced::<CascObsEv, _>(Arc::new(1), || Box::pin(ready(Ok(0)))).await;
  let casc_err = res.expect_err("wrong listener kind in cascade must fail");
  assert!(matches!(&casc_err, CoreError::Custom(_)), "expected Custom error for wrong listener kind, got {casc_err:?}");
  assert_eq!(rep.called.len(), 1);
  assert!(rep.called[0].error.is_some());

  let entries = log.lock().unwrap().clone();
  assert_eq!(entries.len(), 2);
  assert_eq!(entries[0], ("enter:w34/casc-obs:bad-kind".to_owned(), None, false));
  assert_eq!(entries[1], ("exit:w34/casc-obs:bad-kind".to_owned(), Some(Duration::ZERO), true));
  root.clear_event_listener_observer();
}

#[test]
fn concurrent_wildcard_cache_clear_and_populate_does_not_pin_stale_hooks() {
  use std::sync::atomic::AtomicBool;

  cordis_core::event_key!(WildRaceA => "w34.race.a", u32);
  cordis_core::event_key!(WildRaceB => "w34.race.b", u32);

  let root = RootHandle::new();
  let done = Arc::new(AtomicBool::new(false));
  let ctx_emit = root.context().clone();
  let done_emit = Arc::clone(&done);

  let emitter_thread = std::thread::spawn(move || {
    while !done_emit.load(Ordering::Relaxed) {
      let _ = ctx_emit.emit::<WildRaceA>(&1);
      let _ = ctx_emit.emit::<WildRaceB>(&2);
    }
  });

  let mut tokens = Vec::new();
  for _ in 0..200 {
    let token = Arc::new(());
    let t_cap = Arc::clone(&token);
    let d = root
      .on_pattern_default("w34.race.*", move |_| {
        let _keep = &t_cap;
        Ok(())
      })
      .unwrap();
    let _ = root.emit::<WildRaceA>(&1);
    d.dispose_sync().unwrap();
    tokens.push(token);
  }
  done.store(true, Ordering::Relaxed);
  emitter_thread.join().unwrap();

  // No disposed wildcard hook may remain pinned in WildcardRegistry::resolve_cache.
  for (i, token) in tokens.iter().enumerate() {
    assert_eq!(Arc::strong_count(token), 1, "stale wildcard hook #{i} remained pinned in resolve_cache");
  }
}

#[tokio::test]
async fn wave35a_pre_claim_error_filtering_preserves_budgets_traces_and_fallback() {
  use cordis_core::{Component, EffectOutput, ErrorEvent, FiberErrorReport, FiberSnapshot};
  let root = RootHandle::new();
  let a_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let b_ctx_slot = Arc::new(Mutex::new(None::<Context>));
  let typed_once_hits = Arc::new(AtomicUsize::new(0));
  let typed_cap2_hits = Arc::new(AtomicUsize::new(0));
  let wild_once_hits = Arc::new(AtomicUsize::new(0));

  let ac = Arc::clone(&a_ctx_slot);
  let toh = Arc::clone(&typed_once_hits);
  let tc2 = Arc::clone(&typed_cap2_hits);
  let woh = Arc::clone(&wild_once_hits);
  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        *ac.lock().unwrap() = Some(ctx.clone());
        let toh2 = Arc::clone(&toh);
        let _d1 = ctx.once_default::<ErrorEvent, _>(move |_| {
          toh2.fetch_add(1, Ordering::SeqCst);
          Ok(())
        })?;
        let tc2_2 = Arc::clone(&tc2);
        let _d2 = ctx.on::<ErrorEvent, _>(
          move |_| {
            tc2_2.fetch_add(1, Ordering::SeqCst);
            Ok(())
          },
          EventOptions::default().with_max_calls(2),
        )?;
        let woh2 = Arc::clone(&woh);
        let _d3 = ctx.once_any_default(move |ev| {
          if ev.name == ErrorEvent::NAME {
            woh2.fetch_add(1, Ordering::SeqCst);
          }
          Ok(())
        })?;
        Ok(EffectOutput::None)
      })
      .with_name("w35a-budget-a"),
    )
    .unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

  let bc = Arc::clone(&b_ctx_slot);
  let fiber_b = root
    .use_component(
      Component::new(move |ctx| {
        *bc.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("w35a-budget-b"),
    )
    .unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let a_ctx = a_ctx_slot.lock().unwrap().clone().unwrap();
  let b_ctx = b_ctx_slot.lock().unwrap().clone().unwrap();

  // 1. Non-ancestor errors from root and sibling B must NOT consume A's once/max_calls budgets,
  //    and traced dispatch must record all 3 of A's listeners as SkipReason::OutOfScope with 0 called.
  let rep_root = root.emit_traced::<ErrorEvent>(&FiberErrorReport::new(root.context(), CoreError::custom("root-err")));
  assert!(rep_root.called.is_empty(), "root error must not invoke non-ancestor child A listeners");
  assert_eq!(rep_root.skipped.len(), 3, "all 3 child A listeners must be recorded as skipped");
  assert!(rep_root.skipped.iter().all(|s| s.reason == SkipReason::OutOfScope));

  let session = root.trace_events();
  let rep_b = b_ctx.emit_traced::<ErrorEvent>(&FiberErrorReport::new(&b_ctx, CoreError::custom("sibling-b-err")));
  assert!(rep_b.called.is_empty());
  assert!(rep_b.skipped.is_empty(), "non-root sibling B must not see sibling A's skipped listeners");
  let trace_for_b = session.finish();
  assert_eq!(trace_for_b.dispatches.len(), 1);
  assert_eq!(trace_for_b.dispatches[0].skipped.len(), 3, "RootHandle trace session must still retain all 3 skipped listeners");
  assert!(trace_for_b.dispatches[0].skipped.iter().all(|s| s.reason == SkipReason::OutOfScope));

  // report_error on root and B must also leave budgets completely intact (0 handled -> stderr fallback path)
  root.report_error(CoreError::custom("root-fallback"));
  b_ctx.report_error(CoreError::custom("b-fallback"));
  assert_eq!((typed_once_hits.load(Ordering::SeqCst), typed_cap2_hits.load(Ordering::SeqCst), wild_once_hits.load(Ordering::SeqCst)), (0, 0, 0));

  // 2. Now A emits its own errors: once(1) fires once, wild_once(1) fires once, max_calls(2) fires twice!
  a_ctx.report_error(CoreError::custom("a-err-1"));
  assert_eq!((typed_once_hits.load(Ordering::SeqCst), typed_cap2_hits.load(Ordering::SeqCst), wild_once_hits.load(Ordering::SeqCst)), (1, 1, 1));
  a_ctx.report_error(CoreError::custom("a-err-2"));
  assert_eq!((typed_once_hits.load(Ordering::SeqCst), typed_cap2_hits.load(Ordering::SeqCst), wild_once_hits.load(Ordering::SeqCst)), (1, 2, 1));
  a_ctx.report_error(CoreError::custom("a-err-3"));
  assert_eq!((typed_once_hits.load(Ordering::SeqCst), typed_cap2_hits.load(Ordering::SeqCst), wild_once_hits.load(Ordering::SeqCst)), (1, 2, 1));

  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn fast_single_repopulation_concurrent_stress_all_six_modes() {
  use std::sync::{Barrier, atomic::AtomicBool};

  cordis_core::event_key!(RaceSyncA => "race/sync/a", SyncMode, u64);
  cordis_core::event_key!(RaceSyncB => "race/sync/b", SyncMode, u64);
  cordis_core::event_key!(RaceMutA => "race/mut/a", MutSyncMode, u64);
  cordis_core::event_key!(RaceAsyncA => "race/async/a", AsyncMode, u64);
  cordis_core::event_key!(RaceMutAsyncA => "race/mut_async/a", MutAsyncMode, u64);
  cordis_core::event_key!(RaceBailA => "race/bail/a", SyncMode, u64, Option<u64>);
  cordis_core::event_key!(RaceCascadeA => "race/cascade/a", AsyncCascadeMode, u64, u64);

  let root = RootHandle::new();
  let stop = Arc::new(AtomicBool::new(false));
  let bar = Arc::new(Barrier::new(5));

  let s1 = Arc::clone(&stop);
  let b1 = Arc::clone(&bar);
  let ctx1 = root.context().clone();
  let reader_sync = std::thread::spawn(move || {
    b1.wait();
    let mut i = 0u64;
    while !s1.load(Ordering::Relaxed) {
      let _ = ctx1.emit::<RaceSyncA>(&i);
      let mut m = i;
      let _ = ctx1.emit_mut::<RaceMutA>(&mut m);
      let _ = ctx1.bail::<RaceBailA, u64>(&i);
      i = i.wrapping_add(1);
    }
  });

  let s2 = Arc::clone(&stop);
  let b2 = Arc::clone(&bar);
  let ctx2 = root.context().clone();
  let reader_async = std::thread::spawn(move || {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    b2.wait();
    rt.block_on(async {
      let mut i = 0u64;
      while !s2.load(Ordering::Relaxed) {
        let _ = ctx2.emit_async::<RaceAsyncA>(Arc::new(i)).await;
        let _ = ctx2.emit_mut_async::<RaceMutAsyncA>(i).await;
        let _ = ctx2.cascade_async::<RaceCascadeA, _>(Arc::new(i), || Box::pin(async { Ok(0) })).await;
        i = i.wrapping_add(1);
      }
    });
  });

  let s3 = Arc::clone(&stop);
  let b3 = Arc::clone(&bar);
  let ctx3 = root.context().clone();
  let flag_toggler = std::thread::spawn(move || {
    b3.wait();
    for _ in 0..80 {
      if s3.load(Ordering::Relaxed) {
        break;
      }
      let d_w = ctx3.on_pattern_default("race/other/*", |_| Ok(())).unwrap();
      let _ = d_w.dispose_sync();
    }
  });

  let b4 = Arc::clone(&bar);
  let root_mut = root.clone();
  let mutator = std::thread::spawn(move || {
    b4.wait();
    for round in 0..80u64 {
      let d_s1 = root_mut.on_default::<RaceSyncA, _>(|_| Ok(())).unwrap();
      let d_m1 = root_mut
        .on_mut_default::<RaceMutA, _>(|v, _| {
          *v = v.wrapping_add(1);
          Ok(())
        })
        .unwrap();
      let d_a1 = root_mut.on_async_default::<RaceAsyncA, _, _>(|_| async { Ok(()) }).unwrap();
      let d_ma1 = root_mut.on_mut_async_default::<RaceMutAsyncA, _, _>(|v, c| async move { Ok((v.wrapping_add(1), c)) }).unwrap();
      let d_b1 = root_mut.on_default::<RaceBailA, _>(|_| Ok(None)).unwrap();
      let d_c1 = root_mut.on_cascade_async_default::<RaceCascadeA, _>(|_, next| Box::pin(async move { next().await })).unwrap();
      // Trigger trace flag toggle to force fast_single clearing & repopulation windows.
      if round % 3 == 0 {
        root_mut.set_event_tracing(true);
        root_mut.set_event_tracing(false);
      }
      // Exercise ShardSnap::Single -> Map promotion and full shard drain.
      let d_s2 = root_mut.on_default::<RaceSyncB, _>(|_| Ok(())).unwrap();
      let _ = d_s1.dispose_sync();
      let _ = d_s2.dispose_sync();
      let _ = d_m1.dispose_sync();
      let _ = d_a1.dispose_sync();
      let _ = d_ma1.dispose_sync();
      let _ = d_b1.dispose_sync();
      let _ = d_c1.dispose_sync();
    }
  });

  bar.wait();
  mutator.join().unwrap();
  stop.store(true, Ordering::Relaxed);
  reader_sync.join().unwrap();
  reader_async.join().unwrap();
  flag_toggler.join().unwrap();

  // After all concurrent mutations settle, register fresh active listeners across all 6 modes and verify zero loss.
  let (sync_hits, mut_hits, async_hits, mut_async_hits, bail_hits, casc_hits) = (cnt_new(), cnt_new(), cnt_new(), cnt_new(), cnt_new(), cnt_new());
  let (sh, mh, ah, mah, bh, ch) = (Arc::clone(&sync_hits), Arc::clone(&mut_hits), Arc::clone(&async_hits), Arc::clone(&mut_async_hits), Arc::clone(&bail_hits), Arc::clone(&casc_hits));
  let _ds = root
    .on_default::<RaceSyncA, _>(move |_| {
      sh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _dm = root
    .on_mut_default::<RaceMutA, _>(move |v, _| {
      mh.fetch_add(1, Ordering::SeqCst);
      *v += 10;
      Ok(())
    })
    .unwrap();
  let _da = root
    .on_async_default::<RaceAsyncA, _, _>(move |_| {
      let ah = Arc::clone(&ah);
      async move {
        ah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      }
    })
    .unwrap();
  let _dma = root
    .on_mut_async_default::<RaceMutAsyncA, _, _>(move |v, c| {
      let mah = Arc::clone(&mah);
      async move {
        mah.fetch_add(1, Ordering::SeqCst);
        Ok((v + 20, c))
      }
    })
    .unwrap();
  let _db = root
    .on_default::<RaceBailA, _>(move |v| {
      bh.fetch_add(1, Ordering::SeqCst);
      Ok(Some(*v + 1))
    })
    .unwrap();
  let _dc = root
    .on_cascade_async_default::<RaceCascadeA, _>(move |_, next| {
      let ch = Arc::clone(&ch);
      Box::pin(async move {
        ch.fetch_add(1, Ordering::SeqCst);
        Ok(next().await? + 5)
      })
    })
    .unwrap();

  root.emit::<RaceSyncA>(&1).unwrap();
  let mut mv = 0u64;
  root.emit_mut::<RaceMutA>(&mut mv).unwrap();
  root.emit_async::<RaceAsyncA>(Arc::new(1)).await.unwrap();
  let (mav, _) = root.emit_mut_async::<RaceMutAsyncA>(1).await.unwrap();
  let bv = root.bail::<RaceBailA, u64>(&41).unwrap();
  let cv = root.cascade_async::<RaceCascadeA, _>(Arc::new(1), || Box::pin(async { Ok(10) })).await.unwrap();

  assert_eq!((sync_hits.load(Ordering::SeqCst), mut_hits.load(Ordering::SeqCst), async_hits.load(Ordering::SeqCst)), (1, 1, 1));
  assert_eq!((mut_async_hits.load(Ordering::SeqCst), bail_hits.load(Ordering::SeqCst), casc_hits.load(Ordering::SeqCst)), (1, 1, 1));
  assert_eq!((mv, mav, bv, cv), (10, 21, Some(42), 15));
}

#[test]
fn event_tls_cache_drops_disposed_listener_on_parked_worker_without_reemit() {
  use std::sync::Barrier;

  cordis_core::event_key!(ParkedDropEv => "tls/parked/drop", SyncMode, u64);

  let root = Context::new();
  let sentinel = Arc::new(AtomicUsize::new(0));
  let weak_sentinel = Arc::downgrade(&sentinel);
  let disp = root
    .on_default::<ParkedDropEv, _>(move |v| {
      sentinel.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let emitted = Arc::new(Barrier::new(2));
  let release = Arc::new(Barrier::new(2));
  let (e_c, r_c, ctx_c) = (Arc::clone(&emitted), Arc::clone(&release), root.clone());
  let worker = std::thread::spawn(move || {
    // Emit twice to populate and hit EVENT_TLS on this worker thread.
    ctx_c.emit::<ParkedDropEv>(&1).unwrap();
    ctx_c.emit::<ParkedDropEv>(&2).unwrap();
    drop(ctx_c);
    // Signal main thread and remain parked without emitting again.
    e_c.wait();
    r_c.wait();
  });

  emitted.wait();
  assert!(weak_sentinel.upgrade().is_some(), "listener must still be alive before dispose");
  disp.dispose_sync().unwrap();
  assert!(weak_sentinel.upgrade().is_none(), "disposed listener must drop immediately even while emitting worker thread stays parked");

  release.wait();
  worker.join().unwrap();
}

#[test]
fn single_topic_shard_concurrent_insert_dispose_dispatch_and_visit_never_drops_events() {
  use std::sync::Barrier;

  cordis_core::event_key!(SingleShardEv => "single/shard/stress", SyncMode, u64);

  let root = Context::new();
  let active_hits = Arc::new(AtomicUsize::new(0));
  let ah = Arc::clone(&active_hits);
  let _active = root
    .on_default::<SingleShardEv, _>(move |v| {
      ah.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // Materialize ShardSnap::Single before spawning concurrent threads.
  root.emit::<SingleShardEv>(&1).unwrap();
  assert_eq!(active_hits.load(Ordering::SeqCst), 1);

  let iters = 400usize;
  let barrier = Arc::new(Barrier::new(4));
  let total_emits = Arc::new(AtomicUsize::new(1));

  let mut handles = Vec::new();
  // Thread 1: repeatedly inserts and disposes a second listener on the same single-topic shard.
  {
    let (b, ctx) = (Arc::clone(&barrier), root.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..iters {
        let d = ctx.on_default::<SingleShardEv, _>(|_| Ok(())).unwrap();
        d.dispose_sync().unwrap();
      }
    }));
  }
  // Thread 2: dispatches exact-topic events and verifies has_hooks_of never transiently drops to false.
  {
    let (b, ctx, emits) = (Arc::clone(&barrier), root.clone(), Arc::clone(&total_emits));
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..iters {
        assert!(ctx.has_hooks_of::<SingleShardEv>(), "active single-topic shard must never appear empty");
        ctx.emit::<SingleShardEv>(&1).unwrap();
        emits.fetch_add(1, Ordering::SeqCst);
      }
    }));
  }
  // Thread 3: iterates topics via event_names (visit_topics) and verifies topic never disappears.
  {
    let (b, ctx) = (Arc::clone(&barrier), root.clone());
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..iters {
        assert!(ctx.event_names().iter().any(|n| n == SingleShardEv::NAME), "visit_topics must never miss active single-topic shard");
      }
    }));
  }
  // Thread 4: dispatches exact-topic events via emit_traced (exercises load_topic_snap).
  {
    let (b, ctx, emits) = (Arc::clone(&barrier), root.clone(), Arc::clone(&total_emits));
    handles.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..iters {
        let rep = ctx.emit_traced::<SingleShardEv>(&1);
        assert!(!rep.has_errors() && !rep.called.is_empty(), "traced emit must never miss active listener");
        emits.fetch_add(1, Ordering::SeqCst);
      }
    }));
  }

  for h in handles {
    h.join().unwrap();
  }
  assert_eq!(active_hits.load(Ordering::SeqCst), total_emits.load(Ordering::SeqCst));
}

#[test]
fn single_topic_dirty_insert_promoted_to_map_flushes_both_listeners() {
  const PROMO_NAMES: [&str; 65] = [
    "promo/00", "promo/01", "promo/02", "promo/03", "promo/04", "promo/05", "promo/06", "promo/07", "promo/08", "promo/09", "promo/10", "promo/11", "promo/12", "promo/13", "promo/14", "promo/15",
    "promo/16", "promo/17", "promo/18", "promo/19", "promo/20", "promo/21", "promo/22", "promo/23", "promo/24", "promo/25", "promo/26", "promo/27", "promo/28", "promo/29", "promo/30", "promo/31",
    "promo/32", "promo/33", "promo/34", "promo/35", "promo/36", "promo/37", "promo/38", "promo/39", "promo/40", "promo/41", "promo/42", "promo/43", "promo/44", "promo/45", "promo/46", "promo/47",
    "promo/48", "promo/49", "promo/50", "promo/51", "promo/52", "promo/53", "promo/54", "promo/55", "promo/56", "promo/57", "promo/58", "promo/59", "promo/60", "promo/61", "promo/62", "promo/63",
    "promo/64",
  ];
  struct PromoEv<const N: usize>;
  impl<const N: usize> EventKey for PromoEv<N> {
    const NAME: &'static str = PROMO_NAMES[N];
    type Mode = SyncMode;
    type Payload = ();
    type Output = ();
  }

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));
  let h1 = Arc::clone(&hits);
  let _d1 = root
    .on_default::<PromoEv<0>, _>(move |()| {
      h1.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  // Materialize ShardSnap::Single for PromoEv<0>.
  root.emit::<PromoEv<0>>(&()).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Insert second listener on PromoEv<0> without flushing (marks b0.in_snap = false while snap stays Single).
  let h2 = Arc::clone(&hits);
  let _d2 = root
    .on_default::<PromoEv<0>, _>(move |()| {
      h2.fetch_add(10, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // Register 64 distinct topics before flushing: pigeonhole guarantees a shard collision with PromoEv<0>,
  // forcing ShardSnap::Single -> ShardSnap::Map promotion while b0.in_snap is false.
  let mut others = Vec::with_capacity(64);
  macro_rules! reg_others {
    ($($n:literal),* $(,)?) => {
      $(others.push(root.on_default::<PromoEv<$n>, _>(|()| Ok(())).unwrap());)*
    };
  }
  reg_others!(
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64
  );

  // Emit PromoEv<0>: promotion must mark slot0.dirty = true so both listeners run (+1 and +10).
  root.emit::<PromoEv<0>>(&()).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 12);
  drop(others);
}

#[test]
fn fast_single_transitions_flag_invalidation_and_concurrent_emit() {
  const FAST_NAMES: [&str; 8] = ["fast-single/0", "fast-single/1", "fast-single/2", "fast-single/3", "fast-single/4", "fast-single/5", "fast-single/6", "fast-single/7"];

  struct FastEv<const N: usize>;
  impl<const N: usize> EventKey for FastEv<N> {
    const NAME: &'static str = FAST_NAMES[N];
    type Mode = SyncMode;
    type Payload = usize;
    type Output = ();
  }

  let root = RootHandle::new();
  let hits = cnt_new();
  let h0 = Arc::clone(&hits);
  let d0 = root
    .on_default::<FastEv<0>, _>(move |v| {
      h0.fetch_add(*v, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // 1. Empty -> Single (populates fast_single on first emit).
  root.emit::<FastEv<0>>(&1).unwrap();
  root.emit::<FastEv<0>>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 3);

  // 2. Single -> Map (register sibling topics) -> Single (dispose siblings) -> Empty (dispose d0).
  let mut siblings = Vec::new();
  let sib_hits = cnt_new();
  macro_rules! reg_sibs {
    ($($n:literal),*) => {
      $(
        let sh = Arc::clone(&sib_hits);
        siblings.push(root.on_default::<FastEv<$n>, _>(move |v| { sh.fetch_add(*v, Ordering::SeqCst); Ok(()) }).unwrap());
      )*
    };
  }
  reg_sibs!(1, 2, 3, 4, 5, 6, 7);
  root.emit::<FastEv<0>>(&5).unwrap();
  root.emit::<FastEv<1>>(&10).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 8);
  assert_eq!(sib_hits.load(Ordering::SeqCst), 10);

  // Demote Map -> Single by disposing all siblings, then re-emit to exercise repopulate_fast_single.
  for s in siblings.drain(..) {
    s.dispose_sync().unwrap();
  }
  root.emit::<FastEv<0>>(&4).unwrap();
  root.emit::<FastEv<0>>(&4).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 16);

  // 3. Flag-bit invalidation: wildcard, observer, and traced emit must bypass fast_single, then repopulate cleanly.
  let wild_hits = cnt_new();
  let wh = Arc::clone(&wild_hits);
  let d_wild = root
    .on_pattern_default("fast-single/*", move |_| {
      wh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.emit::<FastEv<0>>(&1).unwrap();
  assert_eq!((hits.load(Ordering::SeqCst), wild_hits.load(Ordering::SeqCst)), (17, 1));
  d_wild.dispose_sync().unwrap();
  root.emit::<FastEv<0>>(&1).unwrap();
  assert_eq!((hits.load(Ordering::SeqCst), wild_hits.load(Ordering::SeqCst)), (18, 1));

  let obs_hits = cnt_new();
  root.set_event_listener_observer(CountingObserver(Arc::clone(&obs_hits)));
  root.emit::<FastEv<0>>(&1).unwrap();
  assert_eq!((hits.load(Ordering::SeqCst), obs_hits.load(Ordering::SeqCst)), (19, 1));
  root.clear_event_listener_observer();
  root.emit::<FastEv<0>>(&1).unwrap();
  assert_eq!((hits.load(Ordering::SeqCst), obs_hits.load(Ordering::SeqCst)), (20, 1));

  let session = root.trace_events();
  root.emit::<FastEv<0>>(&1).unwrap();
  let trace = session.finish();
  assert_eq!(trace.called.len(), 1);
  assert_eq!(hits.load(Ordering::SeqCst), 21);

  // 4. Concurrent emitters racing with wildcard + observer + sibling add/remove.
  let barrier = Arc::new(Barrier::new(5));
  let mut threads = Vec::new();
  for _ in 0..4 {
    let (ctx, b) = (root.clone(), Arc::clone(&barrier));
    threads.push(std::thread::spawn(move || {
      b.wait();
      for _ in 0..200 {
        ctx.emit::<FastEv<0>>(&1).unwrap();
      }
    }));
  }
  {
    let (ctx, b) = (root.clone(), Arc::clone(&barrier));
    let race_obs = cnt_new();
    threads.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..60 {
        let dw = ctx.on_pattern_default("fast-single/*", |_| Ok(())).unwrap();
        ctx.set_event_listener_observer(CountingObserver(Arc::clone(&race_obs)));
        let ds = ctx.on_default::<FastEv<1>, _>(|_| Ok(())).unwrap();
        if i % 3 == 0 {
          let session = ctx.trace_events();
          let _ = ctx.emit::<FastEv<0>>(&0);
          let _ = session.finish();
        }
        dw.dispose_sync().unwrap();
        ctx.clear_event_listener_observer();
        ds.dispose_sync().unwrap();
      }
    }));
  }
  for t in threads {
    t.join().unwrap();
  }
  assert_eq!(hits.load(Ordering::SeqCst), 21 + 4 * 200);

  // 5. Single -> Empty transition: disposing d0 clears fast_single and delivers zero further events.
  d0.dispose_sync().unwrap();
  root.emit::<FastEv<0>>(&99).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 21 + 4 * 200);
}

#[test]
fn exact_lazy_disposal_drops_immediately_and_rebuilds_on_emit() {
  struct DropFlag(Arc<AtomicUsize>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }
  cordis_core::event_key!(LazySingleEv => "lazy-dispose/single", u64);
  const MAP_NAMES: [&str; 65] = [
    "lazy-dispose/map-0", "lazy-dispose/map-1", "lazy-dispose/map-2", "lazy-dispose/map-3", "lazy-dispose/map-4", "lazy-dispose/map-5", "lazy-dispose/map-6", "lazy-dispose/map-7",
    "lazy-dispose/map-8", "lazy-dispose/map-9", "lazy-dispose/map-10", "lazy-dispose/map-11", "lazy-dispose/map-12", "lazy-dispose/map-13", "lazy-dispose/map-14", "lazy-dispose/map-15",
    "lazy-dispose/map-16", "lazy-dispose/map-17", "lazy-dispose/map-18", "lazy-dispose/map-19", "lazy-dispose/map-20", "lazy-dispose/map-21", "lazy-dispose/map-22", "lazy-dispose/map-23",
    "lazy-dispose/map-24", "lazy-dispose/map-25", "lazy-dispose/map-26", "lazy-dispose/map-27", "lazy-dispose/map-28", "lazy-dispose/map-29", "lazy-dispose/map-30", "lazy-dispose/map-31",
    "lazy-dispose/map-32", "lazy-dispose/map-33", "lazy-dispose/map-34", "lazy-dispose/map-35", "lazy-dispose/map-36", "lazy-dispose/map-37", "lazy-dispose/map-38", "lazy-dispose/map-39",
    "lazy-dispose/map-40", "lazy-dispose/map-41", "lazy-dispose/map-42", "lazy-dispose/map-43", "lazy-dispose/map-44", "lazy-dispose/map-45", "lazy-dispose/map-46", "lazy-dispose/map-47",
    "lazy-dispose/map-48", "lazy-dispose/map-49", "lazy-dispose/map-50", "lazy-dispose/map-51", "lazy-dispose/map-52", "lazy-dispose/map-53", "lazy-dispose/map-54", "lazy-dispose/map-55",
    "lazy-dispose/map-56", "lazy-dispose/map-57", "lazy-dispose/map-58", "lazy-dispose/map-59", "lazy-dispose/map-60", "lazy-dispose/map-61", "lazy-dispose/map-62", "lazy-dispose/map-63",
    "lazy-dispose/map-64",
  ];
  struct LazyMapEv<const N: usize>;
  impl<const N: usize> EventKey for LazyMapEv<N> {
    const NAME: &'static str = MAP_NAMES[N];
    type Mode = SyncMode;
    type Payload = u64;
    type Output = ();
  }

  // 1. ShardSnap::Single mode: dispose part of N listeners, verify immediate drop, has_any_hooks, emit, then dispose to empty.
  {
    let root = Context::new();
    let (dropped, hits) = (cnt_new(), cnt_new());
    let mut ds = Vec::new();
    for _ in 0..8 {
      let (flag, h) = (DropFlag(Arc::clone(&dropped)), Arc::clone(&hits));
      ds.push(
        root
          .on_default::<LazySingleEv, _>(move |v| {
            let _ = &flag;
            h.fetch_add(*v as usize, Ordering::SeqCst);
            Ok(())
          })
          .unwrap(),
      );
    }
    root.emit::<LazySingleEv>(&1).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 8);

    // Dispose 5 listeners without emitting in between; every closure must drop immediately.
    for d in ds.drain(..5) {
      d.dispose_sync().unwrap();
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 5);
    assert!(root.has_any_hooks());

    // Immediate emit rebuilds snapshot once for the remaining 3 listeners.
    root.emit::<LazySingleEv>(&10).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 8 + 30);

    // Insert a new listener (clearing b.in_snap while snap is Single), then dispose an old listener before emitting.
    let (flag_new, h_new) = (DropFlag(Arc::clone(&dropped)), Arc::clone(&hits));
    let d_new = root
      .on_default::<LazySingleEv, _>(move |v| {
        let _ = &flag_new;
        h_new.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    ds.remove(0).dispose_sync().unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 6);
    root.emit::<LazySingleEv>(&1).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 8 + 30 + 3);

    // Dispose all remaining listeners down to empty.
    for d in ds.drain(..) {
      d.dispose_sync().unwrap();
    }
    d_new.dispose_sync().unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 9);
    assert!(!root.has_any_hooks());
    root.emit::<LazySingleEv>(&100).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 8 + 30 + 3);
  }

  // 2. ShardSnap::Map mode (64 sibling topics guarantee same-shard collision): verify immediate drop, lazy rebuild, and empty prune.
  {
    let root = Context::new();
    let (dropped, hits) = (cnt_new(), cnt_new());
    let mut ds = Vec::new();
    for _ in 0..4 {
      let (flag, h) = (DropFlag(Arc::clone(&dropped)), Arc::clone(&hits));
      ds.push(
        root
          .on_default::<LazyMapEv<0>, _>(move |v| {
            let _ = &flag;
            h.fetch_add(*v as usize, Ordering::SeqCst);
            Ok(())
          })
          .unwrap(),
      );
    }
    let mut siblings = Vec::new();
    macro_rules! reg_sibs {
      ($($n:literal),*) => {
        $(siblings.push(root.on_default::<LazyMapEv<$n>, _>(|_| Ok(())).unwrap());)*
      };
    }
    reg_sibs!(
      1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
      51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64
    );
    root.emit::<LazyMapEv<0>>(&1).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 4);

    // Dispose 2 listeners in Map mode; closures must drop immediately before next emit.
    for d in ds.drain(..2) {
      d.dispose_sync().unwrap();
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 2);
    assert!(root.has_any_hooks());

    root.emit::<LazyMapEv<0>>(&5).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 4 + 10);

    // Dispose remaining listeners on LazyMapEv<0> and all siblings.
    for d in ds.drain(..) {
      d.dispose_sync().unwrap();
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 4);
    root.emit::<LazyMapEv<0>>(&5).unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 4 + 10);
    for s in siblings {
      s.dispose_sync().unwrap();
    }
    assert!(!root.has_any_hooks());
  }
}

#[test]
fn wave43a_concurrent_disposal_never_drops_live_listeners_single_and_map() {
  use std::sync::Barrier;

  cordis_core::event_key!(SingleEv => "wave43a.conc.single", u64);
  cordis_core::event_key!(MapEvA => "wave43a.prefix", u64);
  cordis_core::event_key!(MapEvB => "wave43a.prefix.sub69", u64);

  // 1. Single mode: 1 permanent listener + churn thread registering/disposing temporary listeners + 2 emitter threads.
  {
    let root = Context::new();
    let perm_hits = cnt_new();
    let ph = Arc::clone(&perm_hits);
    let _perm = root
      .on_default::<SingleEv, _>(move |_| {
        ph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      })
      .unwrap();

    const EMITTERS: usize = 2;
    const EMITS_PER_THREAD: usize = 4_000;
    let barrier = Arc::new(Barrier::new(EMITTERS + 1));
    let done = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..EMITTERS {
      let (ctx, b) = (root.clone(), Arc::clone(&barrier));
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..EMITS_PER_THREAD as u64 {
          ctx.emit::<SingleEv>(&i).unwrap();
        }
      }));
    }
    let churn_handle = {
      let (ctx, b, d) = (root.clone(), Arc::clone(&barrier), Arc::clone(&done));
      std::thread::spawn(move || {
        b.wait();
        while !d.load(Ordering::Relaxed) {
          let tmp1 = ctx.on_default::<SingleEv, _>(|_| Ok(())).unwrap();
          let tmp2 = ctx.on_default::<SingleEv, _>(|_| Ok(())).unwrap();
          tmp1.dispose_sync().unwrap();
          tmp2.dispose_sync().unwrap();
        }
      })
    };
    for h in handles {
      h.join().unwrap();
    }
    done.store(true, Ordering::Relaxed);
    churn_handle.join().unwrap();
    assert_eq!(perm_hits.load(Ordering::Relaxed), EMITTERS * EMITS_PER_THREAD);
  }

  // 2. Map mode: 2 topics in the same shard (MapEvA & MapEvB both hash to shard 49).
  {
    let root = Context::new();
    let perm_hits = cnt_new();
    let ph = Arc::clone(&perm_hits);
    let _perm_a = root
      .on_default::<MapEvA, _>(move |_| {
        ph.fetch_add(1, Ordering::Relaxed);
        Ok(())
      })
      .unwrap();
    let _perm_b = root.on_default::<MapEvB, _>(|_| Ok(())).unwrap();
    root.emit::<MapEvA>(&0).unwrap();
    root.emit::<MapEvB>(&0).unwrap();
    perm_hits.store(0, Ordering::SeqCst);

    const EMITTERS: usize = 2;
    const EMITS_PER_THREAD: usize = 4_000;
    let barrier = Arc::new(Barrier::new(EMITTERS + 1));
    let done = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for _ in 0..EMITTERS {
      let (ctx, b) = (root.clone(), Arc::clone(&barrier));
      handles.push(std::thread::spawn(move || {
        b.wait();
        for i in 0..EMITS_PER_THREAD as u64 {
          ctx.emit::<MapEvA>(&i).unwrap();
        }
      }));
    }
    let churn_handle = {
      let (ctx, b, d) = (root.clone(), Arc::clone(&barrier), Arc::clone(&done));
      std::thread::spawn(move || {
        b.wait();
        while !d.load(Ordering::Relaxed) {
          let tmp_a = ctx.on_default::<MapEvA, _>(|_| Ok(())).unwrap();
          let tmp_b = ctx.on_default::<MapEvB, _>(|_| Ok(())).unwrap();
          tmp_a.dispose_sync().unwrap();
          tmp_b.dispose_sync().unwrap();
        }
      })
    };
    for h in handles {
      h.join().unwrap();
    }
    done.store(true, Ordering::Relaxed);
    churn_handle.join().unwrap();
    assert_eq!(perm_hits.load(Ordering::Relaxed), EMITTERS * EMITS_PER_THREAD);
  }
}

#[test]
fn wave43a_aba_drain_reregister_never_reuses_stale_tls_snapshot() {
  cordis_core::event_key!(AbaEv => "wave43a.aba.topic", u64);

  let root = Context::new();
  for round in 0..100u64 {
    let old_hits = cnt_new();
    let new_hits = cnt_new();
    let oh = Arc::clone(&old_hits);
    let d1 = root
      .on_default::<AbaEv, _>(move |_| {
        oh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    // Warm EVENT_TLS on this thread.
    root.emit::<AbaEv>(&round).unwrap();
    assert_eq!(old_hits.load(Ordering::SeqCst), 1);

    // Drain shard completely to empty.
    d1.dispose_sync().unwrap();
    root.emit::<AbaEv>(&round).unwrap();
    assert_eq!(old_hits.load(Ordering::SeqCst), 1);

    // Re-register a brand-new listener on the exact same topic; version must NOT reset to ABA-collide.
    let nh = Arc::clone(&new_hits);
    let d2 = root
      .on_default::<AbaEv, _>(move |_| {
        nh.fetch_add(1, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    root.emit::<AbaEv>(&round).unwrap();
    assert_eq!(old_hits.load(Ordering::SeqCst), 1, "stale disposed listener must never be invoked in round {round}");
    assert_eq!(new_hits.load(Ordering::SeqCst), 1, "new listener must be invoked in round {round}");
    d2.dispose_sync().unwrap();
  }
}

#[test]
fn wave43a_tls_slot_topic_len_prevents_static_prefix_slice_aliasing() {
  const FULL_TOPIC: &str = "wave43a.prefix.sub69";
  const PREFIX_TOPIC: &str = FULL_TOPIC.split_at(14).0;
  assert_eq!(PREFIX_TOPIC, "wave43a.prefix");
  assert!(std::ptr::eq(FULL_TOPIC.as_ptr(), PREFIX_TOPIC.as_ptr()));
  assert_ne!(FULL_TOPIC.len(), PREFIX_TOPIC.len());

  struct FullEv;
  impl EventKey for FullEv {
    const NAME: &'static str = FULL_TOPIC;
    type Mode = SyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct PrefixEv;
  impl EventKey for PrefixEv {
    const NAME: &'static str = PREFIX_TOPIC;
    type Mode = SyncMode;
    type Payload = String;
    type Output = ();
  }

  let root = Context::new();
  let (full_hits, prefix_hits) = (cnt_new(), cnt_new());
  let fh = Arc::clone(&full_hits);
  let _d_full = root
    .on_default::<FullEv, _>(move |v| {
      fh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  // Warm EVENT_TLS with FULL_TOPIC (ptr == PREFIX_TOPIC.as_ptr(), len == 20).
  root.emit::<FullEv>(&7).unwrap();
  assert_eq!(full_hits.load(Ordering::SeqCst), 7);

  // Emit PREFIX_TOPIC (same ptr, same EventShard 49, different len == 14, different payload type String).
  // Must NOT hit FullEv's TLS slot or trigger a payload type mismatch error!
  root.emit::<PrefixEv>(&"hello".to_owned()).unwrap();
  assert_eq!(full_hits.load(Ordering::SeqCst), 7);

  // Register a listener on PREFIX_TOPIC and verify both dispatch independently without aliasing.
  let ph = Arc::clone(&prefix_hits);
  let _d_prefix = root
    .on_default::<PrefixEv, _>(move |s| {
      ph.fetch_add(s.len(), Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.emit::<FullEv>(&3).unwrap();
  root.emit::<PrefixEv>(&"world!".to_owned()).unwrap();
  assert_eq!(full_hits.load(Ordering::SeqCst), 10);
  assert_eq!(prefix_hits.load(Ordering::SeqCst), 6);
}

#[test]
fn wave43a_wildcard_flush_and_leading_wildcard_scaling() {
  cordis_core::event_key!(HitPref => "w43p-750/item", u32);
  cordis_core::event_key!(HitLead => "svc/w43l-420/done", u32);
  cordis_core::event_key!(MissEv => "unmatched/other/topic", u32);

  let root = Context::new();
  let (pref_hits, lead_hits) = (cnt_new(), cnt_new());
  let mut disps = Vec::with_capacity(1_500);
  for i in 0..1_000 {
    let ph = Arc::clone(&pref_hits);
    disps.push(
      root
        .on_pattern_default(format!("w43p-{i}/*"), move |_| {
          ph.fetch_add(1, Ordering::Relaxed);
          Ok(())
        })
        .unwrap(),
    );
  }
  for i in 0..500 {
    let lh = Arc::clone(&lead_hits);
    disps.push(
      root
        .on_pattern_default(format!("*/w43l-{i}/done"), move |_| {
          lh.fetch_add(1, Ordering::Relaxed);
          Ok(())
        })
        .unwrap(),
    );
  }

  root.emit::<HitPref>(&1).unwrap();
  root.emit::<HitLead>(&1).unwrap();
  root.emit::<MissEv>(&1).unwrap();
  assert_eq!(pref_hits.load(Ordering::Relaxed), 1);
  assert_eq!(lead_hits.load(Ordering::Relaxed), 1);

  for d in disps {
    d.dispose_sync().unwrap();
  }
  assert!(!root.has_any_hooks());
}

#[tokio::test]
async fn wave43a_collect_all_sync_serial_and_parallel_dispatch() {
  use tokio::sync::Notify;

  cordis_core::event_key!(SyncValEv => "wave43a.collect.sync", SyncMode, i32, i32);
  cordis_core::event_key!(SyncUnitEv => "wave43a.collect.unit", i32);
  cordis_core::event_key!(AsyncValEv => "wave43a.collect.async", AsyncMode, i32, String);

  let root = Context::new();

  // 1. Empty listeners return Ok(vec![]).
  assert_eq!(root.emit_collect::<SyncValEv>(&5).unwrap(), Vec::<i32>::new());
  assert_eq!(root.serial_collect::<AsyncValEv>(Arc::new(5)).await.unwrap(), Vec::<String>::new());
  assert_eq!(root.parallel_collect::<AsyncValEv>(Arc::new(5), 4).await.unwrap(), Vec::<String>::new());

  // 2. Sync emit_collect preserves lower-number-first priority order and handles once.
  let _d1 = root.on::<SyncValEv, _>(|v| Ok(*v + 10), opt_p(20)).unwrap();
  let _d2 = root.on::<SyncValEv, _>(|v| Ok(*v + 1), opt_p(5)).unwrap();
  let _d3 = root.once::<SyncValEv, _>(|v| Ok(*v + 5), opt_p(10)).unwrap();
  assert_eq!(root.emit_collect::<SyncValEv>(&100).unwrap(), vec![101, 105, 110]);
  assert_eq!(root.emit_collect::<SyncValEv>(&100).unwrap(), vec![101, 110]);

  // Unit output E::Output = () also works.
  let _du1 = root.on_default::<SyncUnitEv, _>(|_| Ok(())).unwrap();
  let _du2 = root.on_default::<SyncUnitEv, _>(|_| Ok(())).unwrap();
  assert_eq!(root.emit_collect::<SyncUnitEv>(&1).unwrap().len(), 2);

  // 3. Async serial_collect and parallel_collect preserve priority order even when parallel finishes out-of-order.
  let gate_first = Arc::new(Notify::new());
  let second_entered = Arc::new(Notify::new());
  let (gf1, gf2, se) = (Arc::clone(&gate_first), Arc::clone(&gate_first), Arc::clone(&second_entered));
  let _da1 = root
    .on_async::<AsyncValEv, _, _>(
      move |v| {
        let gf = Arc::clone(&gf1);
        async move {
          gf.notified().await;
          Ok(format!("p1:{}", *v))
        }
      },
      opt_p(1),
    )
    .unwrap();
  let _da2 = root
    .on_async::<AsyncValEv, _, _>(
      move |v| {
        let (gf, se) = (Arc::clone(&gf2), Arc::clone(&se));
        async move {
          se.notify_one();
          gf.notify_one();
          Ok(format!("p2:{}", *v))
        }
      },
      opt_p(2),
    )
    .unwrap();
  // In parallel_collect(concurrency = 2), p2 runs concurrently, unblocks p1, finishes BEFORE p1,
  // yet returned Vec preserves priority order [p1, p2]!
  let par_out = root.parallel_collect::<AsyncValEv>(Arc::new(42), 2).await.unwrap();
  assert_eq!(par_out, vec!["p1:42".to_owned(), "p2:42".to_owned()]);

  // Serial collect executes sequentially in priority order.
  let serial_ctx = Context::new();
  let order = log_new::<&'static str>();
  let (o1, o2) = (Arc::clone(&order), Arc::clone(&order));
  let _s1 = serial_ctx
    .on_async::<AsyncValEv, _, _>(
      move |v| {
        let o1 = Arc::clone(&o1);
        async move {
          o1.lock().unwrap().push("first");
          Ok(format!("s1:{}", *v))
        }
      },
      opt_p(-10),
    )
    .unwrap();
  let _s2 = serial_ctx
    .on_async::<AsyncValEv, _, _>(
      move |v| {
        let o2 = Arc::clone(&o2);
        async move {
          o2.lock().unwrap().push("second");
          Ok(format!("s2:{}", *v))
        }
      },
      opt_p(10),
    )
    .unwrap();
  let ser_out = serial_ctx.serial_collect::<AsyncValEv>(Arc::new(7)).await.unwrap();
  assert_eq!(ser_out, vec!["s1:7".to_owned(), "s2:7".to_owned()]);
  assert_eq!(*order.lock().unwrap(), vec!["first", "second"]);

  // 4. Error aggregation returns Err(AggregateError).
  let err_ctx = Context::new();
  let _e1 = err_ctx.on_default::<SyncValEv, _>(|v| Ok(*v)).unwrap();
  let _e2 = err_ctx.on_default::<SyncValEv, _>(|_| Err(CoreError::custom("collect-boom"))).unwrap();
  let agg = err_ctx.emit_collect::<SyncValEv>(&1).unwrap_err();
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("collect-boom"));
}

#[test]
fn sync_recursion_depth_guard_prevents_stack_overflow_and_resets_after_panic() {
  struct RecA;
  impl EventKey for RecA {
    const NAME: &'static str = "test/rec-a";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = u32;
  }
  struct RecMut;
  impl EventKey for RecMut {
    const NAME: &'static str = "test/rec-mut";
    type Mode = MutSyncMode;
    type Payload = u32;
    type Output = ();
  }
  struct RecBail;
  impl EventKey for RecBail {
    const NAME: &'static str = "test/rec-bail";
    type Mode = SyncMode;
    type Payload = u32;
    type Output = Option<u32>;
  }

  let root = Context::new();
  let (c1, c2, c3, c4) = (root.clone(), root.clone(), root.clone(), root.clone());
  let _da = root
    .on_default::<RecA, _>(move |n| {
      let mut m = *n + 1;
      c1.emit_mut::<RecMut>(&mut m).map_err(|e| CoreError::custom(e.to_string()))?;
      Ok(*n)
    })
    .unwrap();
  let _dm = root
    .on_mut_default::<RecMut, _>(move |n, _| {
      *n += 1;
      c2.emit_collect::<RecA>(n).map_err(|e| CoreError::custom(e.to_string()))?;
      Ok(())
    })
    .unwrap();
  let _db = root
    .on_default::<RecBail, _>(move |n| {
      c3.bail::<RecBail, u32>(&(*n + 1))?;
      Ok(None)
    })
    .unwrap();
  let _de = root
    .on_error(move |rep| {
      c4.report_error(CoreError::custom(format!("nested:{}", rep.error)));
      Ok(())
    })
    .unwrap();

  let emit_err = root.emit::<RecA>(&0).unwrap_err();
  assert!(emit_err.to_string().contains("exceeded maximum sync recursion depth"), "unexpected emit error: {emit_err}");

  let collect_err = root.emit_collect::<RecA>(&0).unwrap_err();
  assert!(collect_err.to_string().contains("exceeded maximum sync recursion depth"), "unexpected emit_collect error: {collect_err}");

  let mut v = 0u32;
  let mut_err = root.emit_mut::<RecMut>(&mut v).unwrap_err();
  assert!(mut_err.to_string().contains("exceeded maximum sync recursion depth"), "unexpected emit_mut error: {mut_err}");

  let bail_err = root.bail::<RecBail, u32>(&0).unwrap_err();
  assert!(bail_err.to_string().contains("exceeded maximum sync recursion depth"), "unexpected bail error: {bail_err}");

  // report_error recursion terminates safely without stack overflow or panic.
  root.report_error(CoreError::custom("initial-err"));

  // Verify depth resets cleanly after a panic inside a recursive listener.
  let root2 = Context::new();
  let panic_ctx = root2.clone();
  let hits = cnt_new();
  let h_cl = Arc::clone(&hits);
  let _dp = root2
    .on_default::<Ping, _>(move |n| {
      h_cl.fetch_add(1, Ordering::SeqCst);
      if *n > 0 && *n < 5 {
        let _ = panic_ctx.emit::<Ping>(&(*n + 1));
      } else if *n == 5 {
        panic!("recursive-boom");
      }
      Ok(())
    })
    .unwrap();
  let _ = root2.emit::<Ping>(&1);
  // After unwinding from the panic at depth 5, normal depth-1 emit must succeed cleanly.
  hits.store(0, Ordering::SeqCst);
  root2.emit::<Ping>(&0).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_register_abort_dispose_and_wildcard_cache_no_leak_or_pinning() {
  // 1. Concurrent register_entry with AbortSignal racing against abort() and dispose_sync().
  let root = Context::new();
  for _ in 0..32 {
    let ac = AbortController::new();
    let sig = ac.signal();
    let barrier = Arc::new(Barrier::new(2));
    let sentinel = Arc::new(AtomicUsize::new(1));
    let weak = Arc::downgrade(&sentinel);

    let (b2, ac2) = (Arc::clone(&barrier), ac.clone());
    let aborter = std::thread::spawn(move || {
      b2.wait();
      ac2.abort();
    });

    barrier.wait();
    let disp = root
      .on::<Ping, _>(
        move |_| {
          let _keep = &sentinel;
          Ok(())
        },
        EventOptions::signal(sig),
      )
      .unwrap();
    let _ = disp.dispose_sync();
    aborter.join().unwrap();

    assert_eq!(weak.strong_count(), 0, "aborted/disposed listener closure must not be leaked or pinned");
  }
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(!root.has_any_hooks());

  // 2. Concurrent wildcard disposal vs HookSnap::compute_and_cache_wild_merged population.
  let root2 = Context::new();
  let _exact = root2.on_default::<Ping, _>(|_| Ok(())).unwrap();
  let mut weaks = Vec::new();
  for _ in 0..32 {
    let sentinel = Arc::new(AtomicUsize::new(1));
    weaks.push(Arc::downgrade(&sentinel));
    let disp = root2
      .on_pattern_default("test/*", move |_| {
        let _keep = &sentinel;
        Ok(())
      })
      .unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let (emit_ctx, b2) = (root2.clone(), Arc::clone(&barrier));
    let emitter = std::thread::spawn(move || {
      b2.wait();
      for i in 0..32 {
        let _ = emit_ctx.emit::<Ping>(&i);
      }
    });
    barrier.wait();
    disp.dispose_sync().unwrap();
    emitter.join().unwrap();
  }
  // No disposed wildcard closure may remain pinned in HookSnap::wild_cache.
  for (i, w) in weaks.iter().enumerate() {
    assert_eq!(w.strong_count(), 0, "wildcard sentinel {i} remained pinned after disposal");
  }
}

#[tokio::test]
async fn collect_mismatch_errors_when_traced_and_preserves_once_and_max_calls_budgets() {
  struct SyncCollectI32;
  impl EventKey for SyncCollectI32 {
    const NAME: &'static str = "test/collect-mismatch-sync";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = i32;
  }
  struct SyncCollectStr;
  impl EventKey for SyncCollectStr {
    const NAME: &'static str = "test/collect-mismatch-sync";
    type Mode = SyncMode;
    type Payload = i32;
    type Output = String;
  }
  struct AsyncCollectI32;
  impl EventKey for AsyncCollectI32 {
    const NAME: &'static str = "test/collect-mismatch-async";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = i32;
  }
  struct AsyncCollectStr;
  impl EventKey for AsyncCollectStr {
    const NAME: &'static str = "test/collect-mismatch-async";
    type Mode = AsyncMode;
    type Payload = i32;
    type Output = String;
  }

  let root = RootHandle::new();
  let obs_errs = cnt_new();
  root.set_event_listener_observer(CountingObserver(Arc::clone(&obs_errs)));
  let _session = root.trace_events();

  let sync_once_calls = cnt_new();
  let sync_max_calls = cnt_new();
  let (soc, smc) = (Arc::clone(&sync_once_calls), Arc::clone(&sync_max_calls));
  let _s_once = root
    .once_default::<SyncCollectI32, _>(move |v| {
      soc.fetch_add(1, Ordering::SeqCst);
      Ok(*v + 1)
    })
    .unwrap();
  let _s_max = root
    .on::<SyncCollectI32, _>(
      move |v| {
        smc.fetch_add(1, Ordering::SeqCst);
        Ok(*v + 2)
      },
      EventOptions::max_calls(2),
    )
    .unwrap();

  // Mismatched output type under active tracing + observer MUST return Err(AggregateError)
  // and MUST NOT consume once or max_calls budgets.
  let sync_err = root.emit_collect::<SyncCollectStr>(&10).unwrap_err();
  assert_eq!(sync_err.errors.len(), 2);
  assert_eq!(sync_once_calls.load(Ordering::SeqCst), 0);
  assert_eq!(sync_max_calls.load(Ordering::SeqCst), 0);
  assert!(obs_errs.load(Ordering::SeqCst) >= 2);

  // Subsequent matching collect calls must still have their full once (1) and max_calls (2) budgets.
  assert_eq!(root.emit_collect::<SyncCollectI32>(&10).unwrap(), vec![11, 12]);
  assert_eq!(root.emit_collect::<SyncCollectI32>(&20).unwrap(), vec![22]);
  assert_eq!(root.emit_collect::<SyncCollectI32>(&30).unwrap(), Vec::<i32>::new());
  assert_eq!((sync_once_calls.load(Ordering::SeqCst), sync_max_calls.load(Ordering::SeqCst)), (1, 2));

  // Same verification for async serial_collect and parallel_collect.
  let async_once_calls = cnt_new();
  let async_max_calls = cnt_new();
  let (aoc, amc) = (Arc::clone(&async_once_calls), Arc::clone(&async_max_calls));
  let _a_once = root
    .once_async_default::<AsyncCollectI32, _, _>(move |v| {
      let aoc = Arc::clone(&aoc);
      async move {
        aoc.fetch_add(1, Ordering::SeqCst);
        Ok(*v + 10)
      }
    })
    .unwrap();
  let _a_max = root
    .on_async::<AsyncCollectI32, _, _>(
      move |v| {
        let amc = Arc::clone(&amc);
        async move {
          amc.fetch_add(1, Ordering::SeqCst);
          Ok(*v + 20)
        }
      },
      EventOptions::max_calls(2),
    )
    .unwrap();

  let ser_err = root.serial_collect::<AsyncCollectStr>(Arc::new(5)).await.unwrap_err();
  assert_eq!(ser_err.errors.len(), 2);
  let par_err = root.parallel_collect::<AsyncCollectStr>(Arc::new(5), 2).await.unwrap_err();
  assert_eq!(par_err.errors.len(), 2);
  assert_eq!((async_once_calls.load(Ordering::SeqCst), async_max_calls.load(Ordering::SeqCst)), (0, 0));

  assert_eq!(root.serial_collect::<AsyncCollectI32>(Arc::new(5)).await.unwrap(), vec![15, 25]);
  assert_eq!(root.parallel_collect::<AsyncCollectI32>(Arc::new(6), 2).await.unwrap(), vec![26]);
  assert_eq!(root.serial_collect::<AsyncCollectI32>(Arc::new(7)).await.unwrap(), Vec::<i32>::new());
  assert_eq!((async_once_calls.load(Ordering::SeqCst), async_max_calls.load(Ordering::SeqCst)), (1, 2));
}

#[test]
fn event_tls_zero_parked_worker_retention() {
  use std::sync::{Weak, mpsc};

  let (done_tx, done_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();
  let captured = Arc::new(String::from("listener-capture"));
  let weak_capture: Weak<String> = Arc::downgrade(&captured);

  let root = Context::new();
  let cap_move = captured;
  let _d = root
    .on_default::<Ping, _>(move |_| {
      let _ = cap_move.len();
      Ok(())
    })
    .unwrap();

  let worker_ctx = root.clone();
  let worker = std::thread::spawn(move || {
    // Emit multiple times to populate EventTlsState on this worker thread.
    for i in 0..4 {
      worker_ctx.emit::<Ping>(&i).unwrap();
    }
    drop(worker_ctx);
    done_tx.send(()).unwrap();
    // Stay parked while main thread drops Context and checks Weak::upgrade().
    release_rx.recv().unwrap();
  });

  done_rx.recv().unwrap();
  drop(_d);
  drop(root);

  assert!(weak_capture.upgrade().is_none(), "parked worker TLS must not retain strong references to listener captures");
  release_tx.send(()).unwrap();
  worker.join().unwrap();
}

#[test]
fn event_concurrent_register_and_dispose_leaks_zero_dead_hooks() {
  let root = Context::new();
  let rounds = 200;
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for t in 0..4usize {
    let (ctx, bar) = (root.clone(), Arc::clone(&barrier));
    handles.push(std::thread::spawn(move || {
      bar.wait();
      for i in 0..rounds {
        let d_exact = ctx.on_default::<Ping, _>(|_| Ok(())).unwrap();
        let d_wild = ctx.on_pattern_default("test/*", |_| Ok(())).unwrap();
        if (i + t) % 2 == 0 {
          let _ = ctx.emit::<Ping>(&(i as i32));
        }
        d_exact.dispose_sync().unwrap();
        d_wild.dispose_sync().unwrap();
      }
    }));
  }
  for h in handles {
    h.join().unwrap();
  }
  assert!(!root.has_any_hooks());
  assert_eq!(root.listener_count_of::<Ping>(), 0);
  assert!(root.all_listeners().is_empty());
}

#[test]
fn event_tls_sync_depth_limit_and_panic_unwind_reset() {
  let root = Context::new();
  let r_rec = root.clone();
  let _d_rec = root.on_default::<Ping, _>(move |n| r_rec.emit::<Ping>(&(n + 1)).map_err(|e| CoreError::custom(e.to_string()))).unwrap();
  let err = root.emit::<Ping>(&0).unwrap_err();
  assert!(err.errors.iter().any(|e| e.contains("depth") || e.contains("recursion")), "expected depth error, got {err:?}");
  _d_rec.dispose_sync().unwrap();

  // Depth counter must be cleanly reset even after hitting limit and after listener panics.
  let hits = cnt_new();
  let h1 = Arc::clone(&hits);
  let _d_panic = root.on_default::<Ping, _>(|_| panic!("tls-depth-panic")).unwrap();
  let panic_err = root.emit::<Ping>(&1).expect_err("panicking listener must return AggregateError");
  assert!(panic_err.errors.iter().any(|e| e.contains("tls-depth-panic")), "expected tls-depth-panic in {panic_err:?}");
  _d_panic.dispose_sync().unwrap();
  let _d_ok = on_cnt!(root, Ping, h1, EventOptions::default());
  root.emit::<Ping>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn event_fast_slice_one_two_many_scoped_error_and_cascade_ordering() {
  use cordis_core::{ErrorEvent, FiberErrorReport};

  let root = Context::new();
  let child = root.with_child_scope();
  let sibling = root.with_child_scope();

  // FastSlice::One -> Two -> Many ordering with scoped listeners
  let log = Arc::new(Mutex::new(Vec::<usize>::new()));
  let mut disps = Vec::new();
  for i in 1..=4usize {
    let l = Arc::clone(&log);
    let ctx = if i == 3 { &sibling } else { &child };
    disps.push(
      ctx
        .on::<Ping, _>(
          move |_| {
            l.lock().unwrap().push(i);
            Ok(())
          },
          EventOptions::priority(i as i32),
        )
        .unwrap(),
    );
    if i <= 2 {
      log.lock().unwrap().clear();
      child.emit::<Ping>(&0).unwrap();
      assert_eq!(*log.lock().unwrap(), (1..=i).collect::<Vec<_>>());
    }
  }
  log.lock().unwrap().clear();
  child.emit::<Ping>(&0).unwrap();
  assert_eq!(*log.lock().unwrap(), vec![1, 2, 4]);
  for d in disps {
    d.dispose_sync().unwrap();
  }

  // FiberErrorReport isolation on fast path
  let err_hits = cnt_new();
  let eh = Arc::clone(&err_hits);
  let _d_err = root
    .on_default::<ErrorEvent, _>(move |_| {
      eh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  root.emit::<ErrorEvent>(&FiberErrorReport::new(&root, CoreError::custom("e1"))).unwrap();
  assert_eq!(err_hits.load(Ordering::SeqCst), 1);

  // Multi-layer cascade_async ordering
  struct OrderCascade;
  impl EventKey for OrderCascade {
    const NAME: &'static str = "test/order-cascade";
    type Mode = AsyncCascadeMode;
    type Payload = ();
    type Output = Vec<usize>;
  }
  let mut c_disps = Vec::new();
  for layer in 1..=3usize {
    c_disps.push(
      root
        .on_cascade_async::<OrderCascade, _>(
          move |_, next| {
            Box::pin(async move {
              let mut out = vec![layer];
              out.extend(next().await?);
              out.push(layer * 10);
              Ok(out)
            })
          },
          EventOptions::priority(layer as i32),
        )
        .unwrap(),
    );
  }
  let res = root.cascade_async::<OrderCascade, _>(Arc::new(()), || Box::pin(async { Ok(vec![99]) })).await.unwrap();
  assert_eq!(res, vec![1, 2, 3, 99, 30, 20, 10]);
  for d in c_disps {
    d.dispose().await.unwrap();
  }
}

#[test]
fn evt_tls_slot_clears_dropped_bus_weak_lease_on_drop_gen_sweep() {
  cordis_core::event_key!(TlsDropEvA => "tls/drop_gen/a", SyncMode, u64);
  cordis_core::event_key!(TlsDropEvB => "tls/drop_gen/b", SyncMode, u64);

  // Keep a live bus warmed in EvtTlsSlot alongside a bus that will be dropped.
  let live_bus = Context::new();
  let live_hits = Arc::new(AtomicUsize::new(0));
  let lh = Arc::clone(&live_hits);
  let _d_live = live_bus
    .on_default::<TlsDropEvA, _>(move |v| {
      lh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  // First emit materializes fast_snap; second populates EvtTlsSlot; third hits EvtTlsSlot.
  live_bus.emit::<TlsDropEvA>(&1).unwrap();
  live_bus.emit::<TlsDropEvA>(&2).unwrap();
  live_bus.emit::<TlsDropEvA>(&3).unwrap();
  assert_eq!(live_hits.load(Ordering::SeqCst), 6);

  // Populate EvtTlsSlot with a short-lived bus, then drop it.
  let sentinel_weak = {
    let temp_bus = Context::new();
    let sentinel = Arc::new(AtomicUsize::new(0));
    let weak = Arc::downgrade(&sentinel);
    let _d = temp_bus
      .on_default::<TlsDropEvA, _>(move |v| {
        sentinel.fetch_add(*v as usize, Ordering::SeqCst);
        Ok(())
      })
      .unwrap();
    for i in 1..=3u64 {
      temp_bus.emit::<TlsDropEvA>(&i).unwrap();
    }
    weak
  };
  assert!(sentinel_weak.upgrade().is_none(), "dropped EventBus listener must release immediately");

  // Emit a different event on a fresh bus to trigger emit_sync_tls_miss and sweep_dropped_sync_slots
  // without colliding on the dropped bus's EvtTlsSlot hash bucket.
  let sweep_bus = Context::new();
  let sweep_hits = Arc::new(AtomicUsize::new(0));
  let sh = Arc::clone(&sweep_hits);
  let _d_sweep = sweep_bus
    .on_default::<TlsDropEvB, _>(move |v| {
      sh.fetch_add(*v as usize, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  sweep_bus.emit::<TlsDropEvB>(&10).unwrap();
  sweep_bus.emit::<TlsDropEvB>(&20).unwrap();
  assert_eq!(sweep_hits.load(Ordering::SeqCst), 30);

  // Live bus's EvtTlsSlot entry must remain intact and dispatch accurately after the sweep.
  live_bus.emit::<TlsDropEvA>(&4).unwrap();
  assert_eq!(live_hits.load(Ordering::SeqCst), 10);

  // Repeated create/populate/drop cycles across > EVT_TLS_SLOTS buses must never retain listeners
  // or dispatch to stale buses.
  let dropped_total = cnt_new();
  for round in 0..96u64 {
    {
      let bus = Context::new();
      let guard = DropCounter(Arc::clone(&dropped_total));
      let seen = Arc::new(AtomicUsize::new(0));
      let seen_c = Arc::clone(&seen);
      let _d = bus
        .on_default::<TlsDropEvA, _>(move |v| {
          let _ = &guard;
          seen_c.fetch_add(*v as usize, Ordering::SeqCst);
          Ok(())
        })
        .unwrap();
      bus.emit::<TlsDropEvA>(&1).unwrap();
      bus.emit::<TlsDropEvA>(&2).unwrap();
      assert_eq!(seen.load(Ordering::SeqCst), 3);
    }
    assert_eq!(dropped_total.load(Ordering::SeqCst), (round + 1) as usize);
  }
}

#[test]
fn traced_sync_recursion_depth_propagates_error_and_records_trace() {
  cordis_core::event_key!(DepthSyncEv => "depth/traced/sync", SyncMode, u64);
  cordis_core::event_key!(DepthMutEv => "depth/traced/mut", MutSyncMode, u64);
  cordis_core::event_key!(DepthBailEv => "depth/traced/bail", SyncMode, u64, Option<u64>);
  cordis_core::event_key!(DepthCollectEv => "depth/traced/collect", SyncMode, u64, u64);

  let root = RootHandle::new();
  let trace_hit = Arc::new(AtomicUsize::new(0));
  let hit_sync = Arc::clone(&trace_hit);
  let r1 = root.context().clone();
  let _d1 = root
    .on_default::<DepthSyncEv, _>(move |v| {
      let rep = r1.emit_traced::<DepthSyncEv>(&(*v + 1));
      if rep.has_errors() {
        hit_sync.fetch_add(1, Ordering::SeqCst);
        assert!(rep.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth"))));
      }
      Ok(())
    })
    .unwrap();
  root.set_event_tracing(true);
  let rep = root.emit_traced::<DepthSyncEv>(&0);
  assert!(!rep.has_errors());
  assert!(trace_hit.load(Ordering::SeqCst) >= 1, "emit_traced must report recursion depth error at limit");
  let recorded = root.event_trace_report();
  assert!(
    recorded.dispatches.iter().any(|d| d.event == DepthSyncEv::NAME && d.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth")))),
    "ambient trace must record depth-limit dispatch for emit_traced"
  );
  root.clear_event_trace();

  // emit_mut_traced
  let mut_hit = Arc::new(AtomicUsize::new(0));
  let mh = Arc::clone(&mut_hit);
  let r2 = root.context().clone();
  let _d2 = root
    .on_mut_default::<DepthMutEv, _>(move |v, _| {
      *v += 1;
      let mut next = *v;
      let rep = r2.emit_mut_traced::<DepthMutEv>(&mut next);
      if rep.has_errors() {
        mh.fetch_add(1, Ordering::SeqCst);
        assert!(rep.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth"))));
      }
      Ok(())
    })
    .unwrap();
  let mut val = 0u64;
  let _ = root.emit_mut_traced::<DepthMutEv>(&mut val);
  assert!(mut_hit.load(Ordering::SeqCst) >= 1, "emit_mut_traced must report recursion depth error at limit");
  let recorded = root.event_trace_report();
  assert!(
    recorded.dispatches.iter().any(|d| d.event == DepthMutEv::NAME && d.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth")))),
    "ambient trace must record depth-limit dispatch for emit_mut_traced"
  );
  root.clear_event_trace();

  // bail_traced
  let bail_hit = Arc::new(AtomicUsize::new(0));
  let bh = Arc::clone(&bail_hit);
  let r3 = root.context().clone();
  let _d3 = root
    .on_default::<DepthBailEv, _>(move |v| {
      let (res, rep) = r3.bail_traced::<DepthBailEv, _>(&(*v + 1));
      if res.is_err() {
        bh.fetch_add(1, Ordering::SeqCst);
        assert!(rep.has_errors(), "bail_traced report must include depth-limit error");
      }
      Ok(None)
    })
    .unwrap();
  let _ = root.bail_traced::<DepthBailEv, _>(&0);
  assert!(bail_hit.load(Ordering::SeqCst) >= 1, "bail_traced must return Err and error report at depth limit");
  let recorded = root.event_trace_report();
  assert!(
    recorded.dispatches.iter().any(|d| d.event == DepthBailEv::NAME && d.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth")))),
    "ambient trace must record depth-limit dispatch for bail_traced"
  );
  root.clear_event_trace();

  // emit_collect with ambient tracing
  let collect_hit = Arc::new(AtomicUsize::new(0));
  let ch = Arc::clone(&collect_hit);
  let r4 = root.context().clone();
  let _d4 = root
    .on_default::<DepthCollectEv, _>(move |v| {
      if r4.emit_collect::<DepthCollectEv>(&(*v + 1)).is_err() {
        ch.fetch_add(1, Ordering::SeqCst);
      }
      Ok(*v)
    })
    .unwrap();
  let _ = root.emit_collect::<DepthCollectEv>(&0);
  assert!(collect_hit.load(Ordering::SeqCst) >= 1, "emit_collect must return Err at depth limit");
  let recorded = root.event_trace_report();
  assert!(
    recorded.dispatches.iter().any(|d| d.event == DepthCollectEv::NAME && d.called.iter().any(|t| t.error.as_deref().is_some_and(|e| e.contains("recursion depth")))),
    "ambient trace must record depth-limit dispatch for emit_collect"
  );
}

#[tokio::test(flavor = "current_thread")]
async fn traced_cascade_preserves_priority_order_in_skipped_layers() {
  cordis_core::event_key!(CascadeSkipOrdEv => "cascade/traced/skip-order", AsyncCascadeMode, u64, u64);

  let root = Context::new();
  let other_scope = root.with_child_scope();

  // Priority 10: out-of-scope (skipped before priority 20 runs)
  let _d10 = other_scope
    .on_cascade_async::<CascadeSkipOrdEv, _>(
      |v, next| {
        Box::pin(async move {
          let r = next().await?;
          Ok(r + *v)
        })
      },
      EventOptions::priority(10),
    )
    .unwrap();
  // Priority 20: runs and short-circuits without calling next()
  let _d20 = root.on_cascade_async::<CascadeSkipOrdEv, _>(|v, _next| Box::pin(async move { Ok(*v * 10) }), EventOptions::priority(20)).unwrap();
  // Priority 30 and 40: unreached trailing layers
  let _d30 = root.on_cascade_async::<CascadeSkipOrdEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), EventOptions::priority(30)).unwrap();
  let _d40 = root.on_cascade_async::<CascadeSkipOrdEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v) }), EventOptions::priority(40)).unwrap();

  let (res, rep) = root.cascade_async_traced::<CascadeSkipOrdEv, _>(Arc::new(7), || Box::pin(async { Ok(0u64) })).await;
  assert_eq!(res.unwrap(), 70);
  assert_eq!(rep.called.len(), 1);
  assert_eq!(rep.called[0].priority, 20);
  let skip_prios: Vec<(i32, SkipReason)> = rep.skipped.iter().map(|s| (s.priority, s.reason)).collect();
  assert_eq!(
    skip_prios,
    vec![(10, SkipReason::OutOfScope), (30, SkipReason::PropagationStopped), (40, SkipReason::PropagationStopped)],
    "skipped layers in traced cascade must preserve priority order"
  );
}

#[test]
fn wildcard_multi_segment_rejects_empty_delimiter_segments() {
  cordis_core::event_key!(MsLead => ".alpha", SyncMode, u64);
  cordis_core::event_key!(MsTrail => "alpha.", SyncMode, u64);
  cordis_core::event_key!(MsMid => "alpha..beta", SyncMode, u64);
  cordis_core::event_key!(MsSlashEmpty => "svc//done", SyncMode, u64);
  cordis_core::event_key!(MsValid1 => "x.alpha", SyncMode, u64);
  cordis_core::event_key!(MsValid2 => "alpha.y", SyncMode, u64);
  cordis_core::event_key!(MsValid3 => "alpha.x.y.beta", SyncMode, u64);
  cordis_core::event_key!(MsSlashValid => "svc/auth/done", SyncMode, u64);

  let root = Context::new();
  let seen = log_new();
  let (s1, s2, s3, s4) = (Arc::clone(&seen), Arc::clone(&seen), Arc::clone(&seen), Arc::clone(&seen));
  let _d1 = root.on_pattern_default("**.alpha", move |ev| (s1.lock().unwrap().push(format!("lead:{}", ev.name)), Ok(())).1).unwrap();
  let _d2 = root.on_pattern_default("alpha.**", move |ev| (s2.lock().unwrap().push(format!("trail:{}", ev.name)), Ok(())).1).unwrap();
  let _d3 = root.on_pattern_default("alpha.**.beta", move |ev| (s3.lock().unwrap().push(format!("mid:{}", ev.name)), Ok(())).1).unwrap();
  let _d4 = root.on_pattern_default("svc/**/done", move |ev| (s4.lock().unwrap().push(format!("slash:{}", ev.name)), Ok(())).1).unwrap();

  root.emit::<MsLead>(&1).unwrap();
  root.emit::<MsTrail>(&1).unwrap();
  root.emit::<MsMid>(&1).unwrap();
  root.emit::<MsSlashEmpty>(&1).unwrap();
  assert!(log_take(&seen).is_empty(), "empty delimiter segments must never match multi-segment wildcards");

  root.emit::<MsValid1>(&1).unwrap();
  root.emit::<MsValid2>(&1).unwrap();
  root.emit::<MsValid3>(&1).unwrap();
  root.emit::<MsSlashValid>(&1).unwrap();
  let got = log_take(&seen);
  assert_eq!(got, vec!["lead:x.alpha", "trail:alpha.y", "trail:alpha.x.y.beta", "mid:alpha.x.y.beta", "slash:svc/auth/done"]);
}

#[tokio::test(flavor = "current_thread")]
async fn emit_async_parallel_and_parallel_collect_fast_path_semantics() {
  cordis_core::event_key!(ParFastEv => "par/fast/ev", AsyncMode, u64, u64);

  let root = Context::new();
  let hits = Arc::new(AtomicUsize::new(0));

  // Immediately-ready listeners with explicit priorities (lower number first)
  let h1 = Arc::clone(&hits);
  let _d1 = root
    .on_async::<ParFastEv, _, _>(
      move |v| {
        h1.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(*v + 10))
      },
      EventOptions::priority(10),
    )
    .unwrap();
  let h2 = Arc::clone(&hits);
  let _d2 = root
    .on_async::<ParFastEv, _, _>(
      move |v| {
        h2.fetch_add(1, Ordering::SeqCst);
        async move {
          tokio::task::yield_now().await;
          Ok(*v + 20)
        }
      },
      EventOptions::priority(20),
    )
    .unwrap();
  let h3 = Arc::clone(&hits);
  let _d3 = root
    .on_async::<ParFastEv, _, _>(
      move |v| {
        h3.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(*v + 30))
      },
      EventOptions::priority(30),
    )
    .unwrap();

  // Prime TLS and exercise parallel emit + collect (unbounded and bounded concurrency)
  root.emit_async_parallel::<ParFastEv>(Arc::new(1), 0).await.unwrap();
  root.emit_async_parallel::<ParFastEv>(Arc::new(2), 2).await.unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 6);

  let out_unbounded = root.parallel_collect::<ParFastEv>(Arc::new(5), 0).await.unwrap();
  assert_eq!(out_unbounded, vec![15, 25, 35]);

  let out_bounded = root.parallel_collect::<ParFastEv>(Arc::new(7), 2).await.unwrap();
  assert_eq!(out_bounded, vec![17, 27, 37]);

  let out_serial = root.serial_collect::<ParFastEv>(Arc::new(3)).await.unwrap();
  assert_eq!(out_serial, vec![13, 23, 33]);

  // With an unrelated async wildcard active, exact-topic fast path still produces identical results
  let _dw = root.on_pattern_async_default("unrelated/*", |_| async { Ok(()) }).unwrap();
  let out_after_wild = root.parallel_collect::<ParFastEv>(Arc::new(9), 0).await.unwrap();
  assert_eq!(out_after_wild, vec![19, 29, 39]);

  // Error aggregation on fast path
  let _d_err = root.on_async::<ParFastEv, _, _>(|_| std::future::ready(Err(CoreError::custom("par-boom"))), EventOptions::priority(40)).unwrap();
  let err = root.emit_async_parallel::<ParFastEv>(Arc::new(1), 0).await.unwrap_err();
  assert!(err.to_string().contains("par-boom"));
}

#[test]
fn sync_emit_rotating_topics_and_unrelated_wildcard_stay_correct() {
  macro_rules! def_rot {
    ($($name:ident => $lit:literal),+ $(,)?) => { $(cordis_core::event_key!($name => $lit, SyncMode, u64);)+ };
  }
  def_rot!(
    Rot0 => "rot/0", Rot1 => "rot/1", Rot2 => "rot/2", Rot3 => "rot/3",
    Rot4 => "rot/4", Rot5 => "rot/5", Rot6 => "rot/6", Rot7 => "rot/7",
    Rot8 => "rot/8", Rot9 => "rot/9", Rot10 => "rot/10", Rot11 => "rot/11",
    Rot12 => "rot/12", Rot13 => "rot/13", Rot14 => "rot/14", Rot15 => "rot/15",
    Rot16 => "rot/16", Rot17 => "rot/17", Rot18 => "rot/18", Rot19 => "rot/19",
  );

  let root = Context::new();
  let total = Arc::new(AtomicUsize::new(0));
  let mut _disps = Vec::new();
  macro_rules! reg_rot {
    ($($t:ident),+ $(,)?) => { $(
      let tc = Arc::clone(&total);
      _disps.push(root.on_default::<$t, _>(move |v| { tc.fetch_add(*v as usize, Ordering::Relaxed); Ok(()) }).unwrap());
    )+ };
  }
  reg_rot!(Rot0, Rot1, Rot2, Rot3, Rot4, Rot5, Rot6, Rot7, Rot8, Rot9, Rot10, Rot11, Rot12, Rot13, Rot14, Rot15, Rot16, Rot17, Rot18, Rot19);

  // Register an unrelated sync wildcard; exact topics must remain fast and accurate.
  let wild_hits = Arc::new(AtomicUsize::new(0));
  let wh = Arc::clone(&wild_hits);
  let _dw = root
    .on_pattern_default("other/*", move |_| {
      wh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();

  for _ in 0..4 {
    macro_rules! emit_rot { ($($t:ident),+ $(,)?) => { $(root.emit::<$t>(&1).unwrap();)+ }; }
    emit_rot!(Rot0, Rot1, Rot2, Rot3, Rot4, Rot5, Rot6, Rot7, Rot8, Rot9, Rot10, Rot11, Rot12, Rot13, Rot14, Rot15, Rot16, Rot17, Rot18, Rot19);
  }
  assert_eq!(total.load(Ordering::Relaxed), 80);
  assert_eq!(wild_hits.load(Ordering::Relaxed), 0);
}

#[test]
fn fast_packed_bail_sync_short_circuit_error_panic_scope_and_disposal() {
  cordis_core::event_key!(FastBailEv => "fast-packed/bail-sync", SyncMode, i32, Option<i32>);

  // Single listener fast path (FastSlice::One)
  let root = Context::new();
  let _d0 = root.on_default::<FastBailEv, _>(|v| Ok((*v > 0).then_some(*v * 2))).unwrap();
  assert_eq!(root.bail::<FastBailEv, _>(&0).unwrap(), None);
  assert_eq!(root.bail::<FastBailEv, _>(&5).unwrap(), Some(10));

  // Two listeners + mid-dispatch disposal (FastSlice::Two)
  let root2 = Context::new();
  let second_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let slot_c = Arc::clone(&second_slot);
  let calls = cnt_new();
  let c1 = Arc::clone(&calls);
  let _da = root2
    .on::<FastBailEv, _>(
      move |_| {
        if let Some(d) = slot_c.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(None)
      },
      opt_p(1),
    )
    .unwrap();
  let db = root2
    .on::<FastBailEv, _>(
      move |v| {
        c1.fetch_add(1, Ordering::SeqCst);
        Ok(Some(*v))
      },
      opt_p(2),
    )
    .unwrap();
  *second_slot.lock().unwrap() = Some(db);
  assert_eq!(root2.bail::<FastBailEv, _>(&7).unwrap(), None);
  assert_eq!(calls.load(Ordering::SeqCst), 0);

  // Many listeners: short-circuit, error stop, panic stop
  let root3 = Context::new();
  let log = log_new::<&'static str>();
  let (l1, l2, l3) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
  let _d1 = root3
    .on::<FastBailEv, _>(
      move |v| {
        l1.lock().unwrap().push("p1");
        if *v == -1 {
          return Err(CoreError::custom("bail-err"));
        }
        if *v == -2 {
          panic!("bail-panic");
        }
        Ok(None)
      },
      opt_p(1),
    )
    .unwrap();
  let _d2 = root3
    .on::<FastBailEv, _>(
      move |v| {
        l2.lock().unwrap().push("p2");
        Ok((*v > 10).then_some(*v + 1))
      },
      opt_p(2),
    )
    .unwrap();
  let _d3 = root3
    .on::<FastBailEv, _>(
      move |_| {
        l3.lock().unwrap().push("p3");
        Ok(Some(999))
      },
      opt_p(3),
    )
    .unwrap();
  assert_eq!(root3.bail::<FastBailEv, _>(&20).unwrap(), Some(21));
  assert_eq!(log_take(&log), vec!["p1", "p2"]);
  let err = root3.bail::<FastBailEv, _>(&-1).unwrap_err();
  assert!(err.to_string().contains("bail-err"));
  assert_eq!(log_take(&log), vec!["p1"]);
  let perr = root3.bail::<FastBailEv, _>(&-2).unwrap_err();
  assert!(perr.to_string().contains("bail-panic"));
  assert_eq!(log_take(&log), vec!["p1"]);

  // Scope isolation
  let root4 = Context::new();
  let child_a = root4.with_child_scope();
  let child_b = root4.with_child_scope();
  let _da = child_a.on::<FastBailEv, _>(|_| Ok(Some(1)), opt_p(1)).unwrap();
  let _db = child_b.on::<FastBailEv, _>(|_| Ok(Some(2)), opt_p(2)).unwrap();
  let _dg = root4.on::<FastBailEv, _>(|_| Ok(Some(3)), EventOptions::priority(3).with_global(true)).unwrap();
  assert_eq!(child_a.bail::<FastBailEv, _>(&0).unwrap(), Some(1));
  assert_eq!(child_b.bail::<FastBailEv, _>(&0).unwrap(), Some(2));
  assert_eq!(root4.bail::<FastBailEv, _>(&0).unwrap(), Some(3));
}

#[tokio::test]
async fn fast_packed_bail_async_short_circuit_pending_error_panic_scope_and_disposal() {
  cordis_core::event_key!(FastBailAsyncEv => "fast-packed/bail-async", AsyncMode, i32, Option<i32>);

  let root = Context::new();
  let log = log_new::<&'static str>();
  let (l1, l2, l3) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
  let _d1 = root
    .on_async::<FastBailAsyncEv, _, _>(
      move |v| {
        let l = Arc::clone(&l1);
        async move {
          tokio::task::yield_now().await;
          l.lock().unwrap().push("a1");
          if *v == -1 {
            return Err(CoreError::custom("async-bail-err"));
          }
          if *v == -2 {
            panic!("async-bail-panic");
          }
          Ok(None)
        }
      },
      opt_p(1),
    )
    .unwrap();
  let _d2 = root
    .on_async::<FastBailAsyncEv, _, _>(
      move |v| {
        let l = Arc::clone(&l2);
        async move {
          tokio::task::yield_now().await;
          l.lock().unwrap().push("a2");
          Ok((*v > 0).then_some(*v + 10))
        }
      },
      opt_p(2),
    )
    .unwrap();
  let _d3 = root
    .on_async::<FastBailAsyncEv, _, _>(
      move |_| {
        let l = Arc::clone(&l3);
        async move {
          l.lock().unwrap().push("a3");
          Ok(Some(999))
        }
      },
      opt_p(3),
    )
    .unwrap();

  assert_eq!(root.bail_async::<FastBailAsyncEv, _>(Arc::new(5)).await.unwrap(), Some(15));
  assert_eq!(log_take(&log), vec!["a1", "a2"]);
  let err = root.bail_async::<FastBailAsyncEv, _>(Arc::new(-1)).await.unwrap_err();
  assert!(err.to_string().contains("async-bail-err"));
  assert_eq!(log_take(&log), vec!["a1"]);
  let perr = root.bail_async::<FastBailAsyncEv, _>(Arc::new(-2)).await.unwrap_err();
  assert!(perr.to_string().contains("async-bail-panic"));
  assert_eq!(log_take(&log), vec!["a1"]);

  // Scope isolation + mid-dispatch disposal
  let root2 = Context::new();
  let child = root2.with_child_scope();
  let other = root2.with_child_scope();
  let disp_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let slot_c = Arc::clone(&disp_slot);
  let _d_other = other.on_async::<FastBailAsyncEv, _, _>(|_| std::future::ready(Ok(Some(100))), opt_p(0)).unwrap();
  let _d_first = child
    .on_async::<FastBailAsyncEv, _, _>(
      move |_| {
        let s = Arc::clone(&slot_c);
        async move {
          if let Some(d) = s.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          Ok(None)
        }
      },
      opt_p(1),
    )
    .unwrap();
  let d_victim = child.on_async::<FastBailAsyncEv, _, _>(|_| std::future::ready(Ok(Some(200))), opt_p(2)).unwrap();
  *disp_slot.lock().unwrap() = Some(d_victim);
  let _d_tail = child.on_async::<FastBailAsyncEv, _, _>(|_| std::future::ready(Ok(Some(300))), opt_p(3)).unwrap();
  assert_eq!(child.bail_async::<FastBailAsyncEv, _>(Arc::new(1)).await.unwrap(), Some(300));
}

#[test]
fn fast_packed_emit_collect_priority_errors_panics_and_unit() {
  cordis_core::event_key!(FastCollectEv => "fast-packed/collect-sync", SyncMode, i32, i32);
  cordis_core::event_key!(FastCollectUnitEv => "fast-packed/collect-unit", SyncMode, i32, ());

  let root = Context::new();
  let _d3 = root.on::<FastCollectEv, _>(|v| Ok(*v + 3), opt_p(30)).unwrap();
  let _d1 = root.on::<FastCollectEv, _>(|v| Ok(*v + 1), opt_p(10)).unwrap();
  let _d2 = root.on::<FastCollectEv, _>(|v| Ok(*v + 2), opt_p(20)).unwrap();
  assert_eq!(root.emit_collect::<FastCollectEv>(&10).unwrap(), vec![11, 12, 13]);

  // Unit output emit_collect stays on fast path without packing output_fast
  let _du1 = root.on_default::<FastCollectUnitEv, _>(|_| Ok(())).unwrap();
  let _du2 = root.on_default::<FastCollectUnitEv, _>(|_| Ok(())).unwrap();
  assert_eq!(root.emit_collect::<FastCollectUnitEv>(&1).unwrap().len(), 2);

  // Error + panic aggregation across remaining listeners
  let root2 = Context::new();
  let tail_ran = cnt_new();
  let tr = Arc::clone(&tail_ran);
  let _e1 = root2.on::<FastCollectEv, _>(|_| panic!("collect-panic-1"), opt_p(1)).unwrap();
  let _e2 = root2.on::<FastCollectEv, _>(|_| Err(CoreError::custom("collect-err-2")), opt_p(2)).unwrap();
  let _e3 = root2.on::<FastCollectEv, _>(|_| panic!("collect-panic-3"), opt_p(3)).unwrap();
  let _e4 = root2
    .on::<FastCollectEv, _>(
      move |v| {
        tr.fetch_add(1, Ordering::SeqCst);
        Ok(*v + 4)
      },
      opt_p(4),
    )
    .unwrap();
  let agg = root2.emit_collect::<FastCollectEv>(&5).unwrap_err();
  assert_eq!(tail_ran.load(Ordering::SeqCst), 1);
  assert_eq!(agg.errors.len(), 3);
  assert!(agg.errors[0].contains("collect-panic-1"));
  assert!(agg.errors[1].contains("collect-err-2"));
  assert!(agg.errors[2].contains("collect-panic-3"));
}

#[tokio::test]
async fn fast_packed_async_collect_priority_pending_errors_and_panics() {
  cordis_core::event_key!(FastCollectAsyncEv => "fast-packed/collect-async", AsyncMode, i32, i32);

  let root = Context::new();
  let _d3 = root
    .on_async::<FastCollectAsyncEv, _, _>(
      |v| async move {
        tokio::task::yield_now().await;
        Ok(*v + 30)
      },
      opt_p(30),
    )
    .unwrap();
  let _d1 = root
    .on_async::<FastCollectAsyncEv, _, _>(
      |v| async move {
        tokio::task::yield_now().await;
        Ok(*v + 10)
      },
      opt_p(10),
    )
    .unwrap();
  let _d2 = root.on_async::<FastCollectAsyncEv, _, _>(|v| std::future::ready(Ok(*v + 20)), opt_p(20)).unwrap();

  assert_eq!(root.serial_collect::<FastCollectAsyncEv>(Arc::new(1)).await.unwrap(), vec![11, 21, 31]);
  assert_eq!(root.parallel_collect::<FastCollectAsyncEv>(Arc::new(2), 2).await.unwrap(), vec![12, 22, 32]);

  // Aggregate errors and panics across remaining listeners
  let root2 = Context::new();
  let tail_ran = cnt_new();
  let tr = Arc::clone(&tail_ran);
  let _e1 = root2
    .on_async::<FastCollectAsyncEv, _, _>(
      |_| async {
        tokio::task::yield_now().await;
        panic!("async-collect-panic");
      },
      opt_p(1),
    )
    .unwrap();
  let _e2 = root2.on_async::<FastCollectAsyncEv, _, _>(|_| std::future::ready(Err(CoreError::custom("async-collect-err"))), opt_p(2)).unwrap();
  let _e3 = root2
    .on_async::<FastCollectAsyncEv, _, _>(
      move |v| {
        let t = Arc::clone(&tr);
        async move {
          t.fetch_add(1, Ordering::SeqCst);
          Ok(*v)
        }
      },
      opt_p(3),
    )
    .unwrap();
  let agg_s = root2.serial_collect::<FastCollectAsyncEv>(Arc::new(7)).await.unwrap_err();
  assert_eq!(agg_s.errors.len(), 2);
  let agg_p = root2.parallel_collect::<FastCollectAsyncEv>(Arc::new(7), 2).await.unwrap_err();
  assert_eq!(agg_p.errors.len(), 2);
  assert_eq!(tail_ran.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn fast_packed_bail_and_collect_slow_fallbacks() {
  cordis_core::event_key!(FbBailSync => "fast-packed/fb-bail-sync", SyncMode, i32, Option<i32>);
  cordis_core::event_key!(FbBailSyncWrong => "fast-packed/fb-bail-sync", SyncMode, i32, Option<String>);
  cordis_core::event_key!(FbBailAsync => "fast-packed/fb-bail-async", AsyncMode, i32, Option<i32>);
  cordis_core::event_key!(FbBailAsyncWrong => "fast-packed/fb-bail-async", AsyncMode, i32, Option<String>);
  cordis_core::event_key!(FbCollectSync => "fast-packed/fb-collect-sync", SyncMode, i32, i32);
  cordis_core::event_key!(FbCollectSyncWrong => "fast-packed/fb-collect-sync", SyncMode, i32, String);
  cordis_core::event_key!(FbCollectAsync => "fast-packed/fb-collect-async", AsyncMode, i32, i32);
  cordis_core::event_key!(FbCollectAsyncWrong => "fast-packed/fb-collect-async", AsyncMode, i32, String);

  let root = RootHandle::new();
  let ctx = root.context();
  let _d1 = ctx.on_default::<FbBailSync, _>(|v| Ok(Some(*v + 1))).unwrap();
  let _d2 = ctx.on_async_default::<FbBailAsync, _, _>(|v| std::future::ready(Ok(Some(*v + 2)))).unwrap();
  let _d3 = ctx.on_default::<FbCollectSync, _>(|v| Ok(*v + 3)).unwrap();
  let _d4 = ctx.on_async_default::<FbCollectAsync, _, _>(|v| std::future::ready(Ok(*v + 4))).unwrap();

  // Warm fast paths first
  assert_eq!(ctx.bail::<FbBailSync, _>(&1).unwrap(), Some(2));
  assert_eq!(ctx.bail_async::<FbBailAsync, _>(Arc::new(1)).await.unwrap(), Some(3));
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&1).unwrap(), vec![4]);
  assert_eq!(ctx.parallel_collect::<FbCollectAsync>(Arc::new(1), 2).await.unwrap(), vec![5]);

  // Mismatched output types fall back and return exact output type-mismatch errors
  let err_bail_sync = ctx.bail::<FbBailSyncWrong, _>(&1).unwrap_err();
  assert!(matches!(&err_bail_sync, CoreError::Custom(m) if m.contains("output type mismatch")), "unexpected bail sync mismatch error: {err_bail_sync:?}");
  let err_bail_async = ctx.bail_async::<FbBailAsyncWrong, _>(Arc::new(1)).await.unwrap_err();
  assert!(matches!(&err_bail_async, CoreError::Custom(m) if m.contains("output type mismatch")), "unexpected bail async mismatch error: {err_bail_async:?}");
  let err_collect_sync = ctx.emit_collect::<FbCollectSyncWrong>(&1).unwrap_err();
  assert_eq!(err_collect_sync.errors.len(), 1);
  assert!(err_collect_sync.errors[0].contains("output type mismatch"), "unexpected collect sync mismatch error: {:?}", err_collect_sync.errors);
  let err_collect_async = ctx.parallel_collect::<FbCollectAsyncWrong>(Arc::new(1), 2).await.unwrap_err();
  assert_eq!(err_collect_async.errors.len(), 1);
  assert!(err_collect_async.errors[0].contains("output type mismatch"), "unexpected collect async mismatch error: {:?}", err_collect_async.errors);

  // Observer fallback
  let obs_hits = cnt_new();
  root.set_event_listener_observer(CountingObserver(Arc::clone(&obs_hits)));
  assert_eq!(ctx.bail::<FbBailSync, _>(&2).unwrap(), Some(3));
  assert_eq!(ctx.bail_async::<FbBailAsync, _>(Arc::new(2)).await.unwrap(), Some(4));
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&2).unwrap(), vec![5]);
  assert_eq!(ctx.parallel_collect::<FbCollectAsync>(Arc::new(2), 2).await.unwrap(), vec![6]);
  assert_eq!(obs_hits.load(Ordering::SeqCst), 4);
  root.clear_event_listener_observer();

  // Tracing fallback
  let session = root.trace_events();
  assert_eq!(ctx.bail::<FbBailSync, _>(&3).unwrap(), Some(4));
  assert_eq!(ctx.bail_async::<FbBailAsync, _>(Arc::new(3)).await.unwrap(), Some(5));
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&3).unwrap(), vec![6]);
  assert_eq!(ctx.serial_collect::<FbCollectAsync>(Arc::new(3)).await.unwrap(), vec![7]);
  let rep = session.finish();
  assert_eq!(rep.dispatches.len(), 4);

  // Wildcard fallback for collect
  let wild_hits = cnt_new();
  let wh1 = Arc::clone(&wild_hits);
  let _ws = ctx
    .on_pattern_default("fast-packed/*", move |_| {
      wh1.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&4).unwrap(), vec![7]);
  assert_eq!(wild_hits.load(Ordering::SeqCst), 1);

  // Capped (once / max_calls) fallback
  let _once_sync = ctx.once::<FbBailSync, _>(|_| Ok(Some(99)), opt_p(-10)).unwrap();
  assert_eq!(ctx.bail::<FbBailSync, _>(&1).unwrap(), Some(99));
  assert_eq!(ctx.bail::<FbBailSync, _>(&1).unwrap(), Some(2));
  let _max2 = ctx.on::<FbCollectSync, _>(|_| Ok(100), EventOptions::priority(-10).with_max_calls(2)).unwrap();
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&1).unwrap(), vec![100, 4]);
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&1).unwrap(), vec![100, 4]);
  assert_eq!(ctx.emit_collect::<FbCollectSync>(&1).unwrap(), vec![4]);
}

#[tokio::test]
async fn output_fast_mismatched_first_hit_does_not_poison_cache() {
  cordis_core::event_key!(FhBailSync => "first-hit/bail-sync", SyncMode, i32, Option<i32>);
  cordis_core::event_key!(FhBailSyncWrong => "first-hit/bail-sync", SyncMode, i32, Option<String>);
  cordis_core::event_key!(FhBailAsync => "first-hit/bail-async", AsyncMode, i32, Option<i32>);
  cordis_core::event_key!(FhBailAsyncWrong => "first-hit/bail-async", AsyncMode, i32, Option<String>);
  cordis_core::event_key!(FhCollectSync => "first-hit/collect-sync", SyncMode, i32, i32);
  cordis_core::event_key!(FhCollectSyncWrong => "first-hit/collect-sync", SyncMode, i32, String);
  cordis_core::event_key!(FhCollectAsync => "first-hit/collect-async", AsyncMode, i32, i32);
  cordis_core::event_key!(FhCollectAsyncWrong => "first-hit/collect-async", AsyncMode, i32, String);

  let root = RootHandle::new();
  let ctx = root.context();
  let _d1 = ctx.on_default::<FhBailSync, _>(|v| Ok(Some(*v + 10))).unwrap();
  let _d2 = ctx.on_async_default::<FhBailAsync, _, _>(|v| std::future::ready(Ok(Some(*v + 20)))).unwrap();
  let _d3 = ctx.on_default::<FhCollectSync, _>(|v| Ok(*v + 30)).unwrap();
  let _d4 = ctx.on_async_default::<FhCollectAsync, _, _>(|v| std::future::ready(Ok(*v + 40))).unwrap();

  // Hit every fresh snapshot with a mismatched EventKey FIRST (before any valid call).
  let err_bs = ctx.bail::<FhBailSyncWrong, _>(&1).unwrap_err();
  assert!(matches!(&err_bs, CoreError::Custom(m) if m.contains("output type mismatch")), "unexpected error: {err_bs:?}");
  let err_ba = ctx.bail_async::<FhBailAsyncWrong, _>(Arc::new(1)).await.unwrap_err();
  assert!(matches!(&err_ba, CoreError::Custom(m) if m.contains("output type mismatch")), "unexpected error: {err_ba:?}");
  let err_cs = ctx.emit_collect::<FhCollectSyncWrong>(&1).unwrap_err();
  assert_eq!(err_cs.errors.len(), 1);
  assert!(err_cs.errors[0].contains("output type mismatch"), "unexpected error: {:?}", err_cs.errors);
  let err_cas = ctx.serial_collect::<FhCollectAsyncWrong>(Arc::new(1)).await.unwrap_err();
  assert_eq!(err_cas.errors.len(), 1);
  assert!(err_cas.errors[0].contains("output type mismatch"), "unexpected error: {:?}", err_cas.errors);
  let err_cap = ctx.parallel_collect::<FhCollectAsyncWrong>(Arc::new(1), 2).await.unwrap_err();
  assert_eq!(err_cap.errors.len(), 1);
  assert!(err_cap.errors[0].contains("output type mismatch"), "unexpected error: {:?}", err_cap.errors);

  // Valid calls must still succeed and populate output_fast (not permanently poisoned to None).
  for i in 1..=3_i32 {
    assert_eq!(ctx.bail::<FhBailSync, _>(&i).unwrap(), Some(i + 10));
    assert_eq!(ctx.bail_async::<FhBailAsync, _>(Arc::new(i)).await.unwrap(), Some(i + 20));
    assert_eq!(ctx.emit_collect::<FhCollectSync>(&i).unwrap(), vec![i + 30]);
    assert_eq!(ctx.serial_collect::<FhCollectAsync>(Arc::new(i)).await.unwrap(), vec![i + 40]);
    assert_eq!(ctx.parallel_collect::<FhCollectAsync>(Arc::new(i), 2).await.unwrap(), vec![i + 40]);
  }

  // Subsequent mismatched calls still fail cleanly without breaking subsequent valid calls.
  assert!(ctx.bail::<FhBailSyncWrong, _>(&5).is_err());
  assert!(ctx.bail_async::<FhBailAsyncWrong, _>(Arc::new(5)).await.is_err());
  assert!(ctx.emit_collect::<FhCollectSyncWrong>(&5).is_err());
  assert!(ctx.parallel_collect::<FhCollectAsyncWrong>(Arc::new(5), 2).await.is_err());
  assert_eq!(ctx.bail::<FhBailSync, _>(&5).unwrap(), Some(15));
  assert_eq!(ctx.bail_async::<FhBailAsync, _>(Arc::new(5)).await.unwrap(), Some(25));
  assert_eq!(ctx.emit_collect::<FhCollectSync>(&5).unwrap(), vec![35]);
  assert_eq!(ctx.parallel_collect::<FhCollectAsync>(Arc::new(5), 2).await.unwrap(), vec![45]);
}

#[tokio::test]
async fn unit_output_collect_rejects_non_unit_listeners_without_consuming_budgets() {
  cordis_core::event_key!(SyncVal => "unit-check/sync", SyncMode, i32, i32);
  cordis_core::event_key!(SyncUnit => "unit-check/sync", SyncMode, i32, ());
  cordis_core::event_key!(AsyncVal => "unit-check/async", AsyncMode, i32, i32);
  cordis_core::event_key!(AsyncUnit => "unit-check/async", AsyncMode, i32, ());

  // 1. Unbounded fast-path snapshots with non-unit listeners must reject unit-output collect.
  let root_fast = RootHandle::new();
  let ctx_fast = root_fast.context();
  let sync_fast_hits = cnt_new();
  let async_fast_hits = cnt_new();
  let sfh = Arc::clone(&sync_fast_hits);
  let _dsf = ctx_fast
    .on_default::<SyncVal, _>(move |v| {
      sfh.fetch_add(1, Ordering::SeqCst);
      Ok(*v + 1)
    })
    .unwrap();
  let afh = Arc::clone(&async_fast_hits);
  let _daf = ctx_fast
    .on_async_default::<AsyncVal, _, _>(move |v| {
      afh.fetch_add(1, Ordering::SeqCst);
      std::future::ready(Ok(*v + 2))
    })
    .unwrap();

  let err_sf = ctx_fast.emit_collect::<SyncUnit>(&5).unwrap_err();
  assert_eq!(err_sf.errors.len(), 1);
  assert!(err_sf.errors[0].contains("output type mismatch"), "unexpected sync fast error: {:?}", err_sf.errors);
  assert_eq!(sync_fast_hits.load(Ordering::SeqCst), 0);

  let err_afs = ctx_fast.serial_collect::<AsyncUnit>(Arc::new(5)).await.unwrap_err();
  assert_eq!(err_afs.errors.len(), 1);
  assert!(err_afs.errors[0].contains("output type mismatch"), "unexpected async serial fast error: {:?}", err_afs.errors);
  let err_afp = ctx_fast.parallel_collect::<AsyncUnit>(Arc::new(5), 2).await.unwrap_err();
  assert_eq!(err_afp.errors.len(), 1);
  assert!(err_afp.errors[0].contains("output type mismatch"), "unexpected async parallel fast error: {:?}", err_afp.errors);
  assert_eq!(async_fast_hits.load(Ordering::SeqCst), 0);

  // Real non-unit collect still works on the same snapshots.
  assert_eq!(ctx_fast.emit_collect::<SyncVal>(&5).unwrap(), vec![6]);
  assert_eq!(ctx_fast.serial_collect::<AsyncVal>(Arc::new(5)).await.unwrap(), vec![7]);
  assert_eq!(ctx_fast.parallel_collect::<AsyncVal>(Arc::new(5), 2).await.unwrap(), vec![7]);

  // 2. Capped (once / max_calls) non-unit listeners must NOT lose budgets on unit-output collect,
  //    while wildcard listeners still execute without pushing outputs.
  let root = RootHandle::new();
  let ctx = root.context();
  let sync_once_hits = cnt_new();
  let sync_cap2_hits = cnt_new();
  let sync_wild_hits = cnt_new();
  let async_once_hits = cnt_new();
  let async_cap2_hits = cnt_new();
  let async_wild_hits = cnt_new();

  let soh = Arc::clone(&sync_once_hits);
  let _d_so = ctx
    .once::<SyncVal, _>(
      move |v| {
        soh.fetch_add(1, Ordering::SeqCst);
        Ok(*v + 10)
      },
      opt_p(-10),
    )
    .unwrap();
  let sc2 = Arc::clone(&sync_cap2_hits);
  let _d_sc = ctx
    .on::<SyncVal, _>(
      move |v| {
        sc2.fetch_add(1, Ordering::SeqCst);
        Ok(*v + 20)
      },
      EventOptions::priority(0).with_max_calls(2),
    )
    .unwrap();
  let swh = Arc::clone(&sync_wild_hits);
  let _d_sw = ctx
    .on_pattern_default("unit-check/*", move |_| {
      swh.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();

  let aoh = Arc::clone(&async_once_hits);
  let _d_ao = ctx
    .once_async::<AsyncVal, _, _>(
      move |v| {
        aoh.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(*v + 30))
      },
      opt_p(-10),
    )
    .unwrap();
  let ac2 = Arc::clone(&async_cap2_hits);
  let _d_ac = ctx
    .on_async::<AsyncVal, _, _>(
      move |v| {
        ac2.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(*v + 40))
      },
      EventOptions::priority(0).with_max_calls(2),
    )
    .unwrap();
  let awh = Arc::clone(&async_wild_hits);
  let _d_aw = ctx
    .on_pattern_async_default("unit-check/*", move |_| {
      awh.fetch_add(1, Ordering::SeqCst);
      std::future::ready(Ok(()))
    })
    .unwrap();

  // Sync unit collect fails for both non-unit listeners, does not run them or consume budgets, but runs sync wildcard.
  let err_s = ctx.emit_collect::<SyncUnit>(&1).unwrap_err();
  assert_eq!(err_s.errors.len(), 2);
  assert!(err_s.errors.iter().all(|e| e.contains("output type mismatch")), "unexpected sync errors: {:?}", err_s.errors);
  assert_eq!((sync_once_hits.load(Ordering::SeqCst), sync_cap2_hits.load(Ordering::SeqCst), sync_wild_hits.load(Ordering::SeqCst)), (0, 0, 1));

  // Async unit collect (serial & parallel) fails for both non-unit listeners without consuming budgets, while running wildcards.
  let err_as = ctx.serial_collect::<AsyncUnit>(Arc::new(1)).await.unwrap_err();
  assert_eq!(err_as.errors.len(), 2);
  assert!(err_as.errors.iter().all(|e| e.contains("output type mismatch")), "unexpected async serial errors: {:?}", err_as.errors);
  let err_ap = ctx.parallel_collect::<AsyncUnit>(Arc::new(1), 2).await.unwrap_err();
  assert_eq!(err_ap.errors.len(), 2);
  assert!(err_ap.errors.iter().all(|e| e.contains("output type mismatch")), "unexpected async parallel errors: {:?}", err_ap.errors);
  assert_eq!((async_once_hits.load(Ordering::SeqCst), async_cap2_hits.load(Ordering::SeqCst), async_wild_hits.load(Ordering::SeqCst)), (0, 0, 2));

  // Budgets remain intact for valid non-unit collect calls.
  assert_eq!(ctx.emit_collect::<SyncVal>(&1).unwrap(), vec![11, 21]);
  assert_eq!(ctx.emit_collect::<SyncVal>(&2).unwrap(), vec![22]);
  assert_eq!(ctx.emit_collect::<SyncVal>(&3).unwrap(), Vec::<i32>::new());

  assert_eq!(ctx.serial_collect::<AsyncVal>(Arc::new(1)).await.unwrap(), vec![31, 41]);
  assert_eq!(ctx.parallel_collect::<AsyncVal>(Arc::new(2), 2).await.unwrap(), vec![42]);
  assert_eq!(ctx.parallel_collect::<AsyncVal>(Arc::new(3), 2).await.unwrap(), Vec::<i32>::new());
}

#[tokio::test]
async fn trace_report_dropped_dispatches_scoped_to_caller_fiber_and_scope() {
  use cordis_core::{Component, EffectOutput, FiberSnapshot};
  cordis_core::event_key!(TdEv => "trace-drop/ev", u32);

  let root = RootHandle::new();
  let a_slot = Arc::new(Mutex::new(None::<Context>));
  let b_slot = Arc::new(Mutex::new(None::<Context>));
  let gc_slot = Arc::new(Mutex::new(None::<Context>));

  let a_s = Arc::clone(&a_slot);
  let fiber_a = root
    .use_component(
      Component::new(move |ctx| {
        *a_s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("td-fiber-a"),
    )
    .unwrap();
  assert_eq!(fiber_a.settle().await, FiberSnapshot::Active);

  let b_s = Arc::clone(&b_slot);
  let fiber_b = root
    .use_component(
      Component::new(move |ctx| {
        *b_s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("td-fiber-b"),
    )
    .unwrap();
  assert_eq!(fiber_b.settle().await, FiberSnapshot::Active);

  let ctx_a = a_slot.lock().unwrap().clone().unwrap();
  let ctx_b = b_slot.lock().unwrap().clone().unwrap();

  let gc_s = Arc::clone(&gc_slot);
  let fiber_gc = ctx_a
    .use_component(
      Component::new(move |ctx| {
        *gc_s.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
      })
      .with_name("td-fiber-grandchild"),
    )
    .unwrap();
  assert_eq!(fiber_gc.settle().await, FiberSnapshot::Active);
  let ctx_gc = gc_slot.lock().unwrap().clone().unwrap();

  // 1. Root & sibling overflow must NOT appear as dropped_dispatches in isolated child fiber A.
  root.set_event_trace_limit(2);
  root.set_event_tracing(true);
  for i in 0..4_u32 {
    root.emit::<TdEv>(&i).unwrap();
    ctx_b.emit::<TdEv>(&i).unwrap();
  }
  let rep_root = root.context().event_trace_report();
  let rep_a = ctx_a.event_trace_report();
  let rep_b = ctx_b.event_trace_report();
  assert!(rep_root.dropped_dispatches == 6 && rep_root.is_truncated());
  assert!(rep_a.dropped_dispatches == 0 && !rep_a.is_truncated() && rep_a.dispatches.is_empty());
  assert!(rep_b.dropped_dispatches == 3 && rep_b.is_truncated());

  // 2. Descendant fiber drops are visible to ancestor fiber A, but ancestor drops are NOT visible to grandchild.
  ctx_gc.emit::<TdEv>(&10).unwrap();
  root.emit::<TdEv>(&11).unwrap();
  root.emit::<TdEv>(&12).unwrap(); // evicts ctx_gc's dispatch
  assert_eq!(ctx_gc.event_trace_report().dropped_dispatches, 1);
  assert!(ctx_gc.event_trace_report().is_truncated());
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 1);
  assert!(ctx_a.event_trace_report().is_truncated());
  assert_eq!(ctx_b.event_trace_report().dropped_dispatches, 4);

  ctx_a.emit::<TdEv>(&20).unwrap();
  root.emit::<TdEv>(&21).unwrap();
  root.emit::<TdEv>(&22).unwrap(); // evicts ctx_a's dispatch
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 2);
  assert_eq!(ctx_gc.event_trace_report().dropped_dispatches, 1);

  // 3. Sibling scope isolation on the same fiber.
  root.clear_event_trace();
  let (scope_a, scope_b) = (root.with_child_scope(), root.with_child_scope());
  for i in 0..4_u32 {
    scope_a.emit::<TdEv>(&i).unwrap();
  }
  let rep_sa = scope_a.event_trace_report();
  let rep_sb = scope_b.event_trace_report();
  assert!(rep_sa.dropped_dispatches == 2 && rep_sa.is_truncated());
  assert!(rep_sb.dropped_dispatches == 0 && !rep_sb.is_truncated());
  assert!(root.context().event_trace_report().dropped_dispatches == 2 && root.context().event_trace_report().is_truncated());

  // 4. Zero-limit tracing records scoped drops per origin without leaking across fibers/scopes.
  root.clear_event_trace();
  root.set_event_trace_limit(0);
  ctx_a.emit::<TdEv>(&1).unwrap();
  ctx_a.emit::<TdEv>(&2).unwrap();
  ctx_gc.emit::<TdEv>(&3).unwrap();
  ctx_b.emit::<TdEv>(&4).unwrap();
  scope_a.emit::<TdEv>(&5).unwrap();
  assert_eq!(ctx_gc.event_trace_report().dropped_dispatches, 1);
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 3);
  assert_eq!(ctx_b.event_trace_report().dropped_dispatches, 1);
  assert_eq!(scope_a.event_trace_report().dropped_dispatches, 1);
  assert_eq!(scope_b.event_trace_report().dropped_dispatches, 0);
  assert_eq!(root.context().event_trace_report().dropped_dispatches, 5);

  // 5. clear_event_trace during an active EventTraceSession must clear scoped drops and ignore
  //    subsequent eviction of pre-clear retained entries, while preserving the session's full count.
  root.set_event_tracing(false);
  root.clear_event_trace();
  root.set_event_trace_limit(2);
  let session = root.trace_events();
  ctx_a.emit::<TdEv>(&100).unwrap(); // seq 0 (evicted by seq 2)
  ctx_a.emit::<TdEv>(&101).unwrap(); // seq 1 (retained)
  ctx_a.emit::<TdEv>(&102).unwrap(); // seq 2 (retained)
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 1);

  root.clear_event_trace();
  let after_clear_a = ctx_a.event_trace_report();
  assert!(after_clear_a.dropped_dispatches == 0 && !after_clear_a.is_truncated() && after_clear_a.dispatches.is_empty());

  // Evict pre-clear retained dispatches (seqs 1 and 2) with root emits (seqs 3 and 4).
  root.emit::<TdEv>(&103).unwrap();
  root.emit::<TdEv>(&104).unwrap();
  let after_evict_preclear_a = ctx_a.event_trace_report();
  assert!(after_evict_preclear_a.dropped_dispatches == 0 && !after_evict_preclear_a.is_truncated());

  // Evict post-clear root dispatch (seq 3) with root emit (seq 5).
  root.emit::<TdEv>(&105).unwrap();
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 0);
  assert!(!ctx_a.event_trace_report().is_truncated());
  assert_eq!(root.context().event_trace_report().dropped_dispatches, 1);

  // Post-clear dispatch from A (seq 6) evicted by root emits (seqs 7 and 8) is tracked for A.
  ctx_a.emit::<TdEv>(&106).unwrap();
  root.emit::<TdEv>(&107).unwrap();
  root.emit::<TdEv>(&108).unwrap();
  assert_eq!(ctx_a.event_trace_report().dropped_dispatches, 1);
  assert!(ctx_a.event_trace_report().is_truncated());

  // Session still observes all 9 dispatches (2 retained, 7 dropped).
  let session_rep = session.finish();
  assert_eq!(session_rep.dispatches.len(), 2);
  assert_eq!(session_rep.dropped_dispatches, 7);
  assert!(session_rep.is_truncated());

  fiber_gc.dispose().await.unwrap();
  fiber_b.dispose().await.unwrap();
  fiber_a.dispose().await.unwrap();
}

#[tokio::test]
async fn eventbus_waiter_panic_cascade_dedup_and_sync_skipped_trace_filter() {
  // 1. wait_for_when / wait_for_async_when propagate CoreError::Panic on predicate panic while disposal still yields CoreError::Disposed.
  let root = Context::new();
  let child = root.use_component(cordis_core::Component::new(|_| Ok(cordis_core::EffectOutput::None)).with_name("wait-child")).unwrap();
  child.await_active().await.unwrap();
  let child_ctx = root.fiber_context(&child).unwrap();
  let disposed_waiter = child_ctx.wait_for_when::<JobDoneSync, _>(|p| p.0 == 42, EventOptions::default(), None);
  child.dispose().await.unwrap();
  assert_eq!(disposed_waiter.await, Err(CoreError::Disposed));

  // 2. Multi-layer cascade_async_traced attributes inner panic only to the panicking layer and preserves original panic message.
  cordis_core::event_key!(DedupCascadeEv => "dedup/cascade", AsyncCascadeMode, u32, u32);
  let _l1 = root.on_cascade_async::<DedupCascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "outer")).unwrap();
  let _l2 = root.on_cascade_async::<DedupCascadeEv, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "mid")).unwrap();
  let _l3 = root.on_cascade_async::<DedupCascadeEv, _>(|_, _| Box::pin(async move { panic!("inner-cascade-boom") }), opt_pl(3, "inner")).unwrap();
  let (res, rep) = root.cascade_async_traced::<DedupCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(0)))).await;
  match res {
    Err(CoreError::Panic(msg)) => assert!(msg.contains("inner-cascade-boom"), "expected original panic message, got: {msg}"),
    other => panic!("expected CoreError::Panic, got {other:?}"),
  }
  assert_eq!(rep.called.len(), 3);
  let outer = rep.called.iter().find(|c| c.label.as_deref() == Some("outer")).unwrap();
  let mid = rep.called.iter().find(|c| c.label.as_deref() == Some("mid")).unwrap();
  let inner = rep.called.iter().find(|c| c.label.as_deref() == Some("inner")).unwrap();
  assert!(outer.error.is_none(), "outer must not double-attribute inner panic: {:?}", outer.error);
  assert!(mid.error.is_none(), "mid must not double-attribute inner panic: {:?}", mid.error);
  assert!(inner.error.as_deref().is_some_and(|e| e.contains("inner-cascade-boom")), "inner must record panic: {:?}", inner.error);

  // 3. Sync-only emit_with skipped traces exclude out-of-scope exact async listeners while keeping MutAsync on emit_mut_async_with.
  cordis_core::event_key!(MixedSyncEv => "mixed/skip-filter", SyncMode, u32, ());
  cordis_core::event_key!(MixedAsyncEv => "mixed/skip-filter", AsyncMode, u32, ());
  cordis_core::event_key!(MixedMutAsyncEv => "mixed/skip-filter-mut", MutAsyncMode, u32, ());
  let root_h = cordis_core::RootHandle::new();
  let scope_a = root_h.with_child_scope();
  let scope_b = root_h.with_child_scope();
  let _exact_async = scope_b.on_async::<MixedAsyncEv, _, _>(|_| async { Ok(()) }, opt_pl(1, "exact-async")).unwrap();
  let _exact_sync = scope_b.on::<MixedSyncEv, _>(|_| Ok(()), opt_pl(2, "exact-sync")).unwrap();
  let _mut_async = scope_b.on_mut_async::<MixedMutAsyncEv, _, _>(|v, c| async move { Ok((v, c)) }, opt_pl(1, "mut-async")).unwrap();
  root_h.set_event_tracing(true);
  scope_a.emit_with::<MixedSyncEv>(|| 1).unwrap();
  let _ = scope_a.emit_mut_async_with::<MixedMutAsyncEv>(|| 1).await.unwrap();
  let trace = root_h.context().event_trace_report();
  let sync_disp = trace.dispatches.iter().find(|d| d.event == MixedSyncEv::NAME).unwrap();
  assert!(sync_disp.skipped.iter().any(|s| s.label.as_deref() == Some("exact-sync")));
  assert!(!sync_disp.skipped.iter().any(|s| s.label.as_deref() == Some("exact-async")), "exact async must be filtered from sync_only skipped trace");
  let mut_disp = trace.dispatches.iter().find(|d| d.event == MixedMutAsyncEv::NAME).unwrap();
  assert!(mut_disp.skipped.iter().any(|s| s.label.as_deref() == Some("mut-async")), "MutAsync must remain in emit_mut_async_with skipped trace");
}

#[tokio::test]
async fn trace_dropped_log_overlapping_windows_clear_and_overflow_fail_closed() {
  cordis_core::event_key!(RingEv => "trace/ring-drop", SyncMode, u32, ());
  let root = cordis_core::RootHandle::new();
  let scope_a = root.with_child_scope();
  let scope_b = root.with_child_scope();
  root.set_event_trace_limit(2);

  // 1. Overlapping trace sessions: later session must not overcount drops from before its start_seq.
  root.set_event_tracing(true);
  let sess_early = root.trace_events();
  for i in 0..5u32 {
    scope_a.emit::<RingEv>(&i).unwrap();
  }
  // Base seq is now 3 (0, 1, 2 dropped from scope_a).
  let sess_late = root.trace_events();
  // Emit 3 from scope_b (seqs 5, 6, 7), evicting seqs 3, 4 (scope_a) and 5 (scope_b).
  for i in 5..8u32 {
    scope_b.emit::<RingEv>(&i).unwrap();
  }
  // Manual clear during active sessions must preserve active session drops.
  root.clear_event_trace();
  assert_eq!(scope_a.event_trace_report().dropped_dispatches, 0);
  let early_rep = sess_early.finish();
  assert_eq!(early_rep.dropped_dispatches, 6);
  let late_rep = sess_late.finish();
  // sess_late started at seq 5; seq 5 was dropped, seqs 6 and 7 retained.
  assert_eq!(late_rep.dropped_dispatches, 1);

  // 2. High-volume fiber isolation past 4,096 drops (spills into overflow_by_origin) and fail-closed past 8,192 distinct origins.
  root.clear_event_trace();
  root.set_event_trace_limit(0);
  for i in 0..4200u32 {
    scope_a.emit::<RingEv>(&i).unwrap();
  }
  assert_eq!(scope_a.event_trace_report().dropped_dispatches, 4200);
  assert_eq!(scope_b.event_trace_report().dropped_dispatches, 0);

  // Create >8,192 distinct child scopes and drop 1 event from each to trigger parent-scope overflow aggregation.
  let probe_scope = root.with_child_scope();
  root.clear_event_trace();
  for i in 0..8300u32 {
    let sc = root.with_child_scope();
    sc.emit::<RingEv>(&i).unwrap();
  }
  let probe_rep = probe_scope.event_trace_report();
  assert!(probe_rep.dropped_dispatches > 0, "ancestor-bucket overflow conservatively attributes root overflow drops to child scope");
  let root_rep = root.event_trace_report();
  assert_eq!(root_rep.dropped_dispatches, 8300, "parent scope must receive all overflow drops from its children");
}

#[tokio::test]
async fn lazy_wildcard_registry_activation_concurrent_lookups_and_epoch_invalidation() {
  cordis_core::event_key!(ExactOnlyEv => "lazy/exact", SyncMode, u32, ());
  cordis_core::event_key!(WildHitEv => "lazy.wild.hit", SyncMode, u32, ());

  // 1. Exact-only context works without activating wildcards.
  let root = Context::new();
  let exact_hits = cnt_new();
  let eh = Arc::clone(&exact_hits);
  let _de = root
    .on_default::<ExactOnlyEv, _>(move |v| {
      eh.fetch_add(*v as usize, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  root.emit::<ExactOnlyEv>(&7).unwrap();
  assert_eq!(exact_hits.load(Ordering::Relaxed), 7);
  assert!(!root.has_hooks("lazy.*"));

  // 2. First wildcard registration activates WildcardRegistry lazily; concurrent lookups succeed.
  let wild_hits = cnt_new();
  let wh = Arc::clone(&wild_hits);
  let dw = root
    .on_pattern_default("lazy.wild.*", move |_| {
      wh.fetch_add(1, Ordering::Relaxed);
      Ok(())
    })
    .unwrap();
  let bar = Arc::new(Barrier::new(4));
  let mut threads = Vec::new();
  for _ in 0..4 {
    let ctx = root.clone();
    let b = Arc::clone(&bar);
    threads.push(std::thread::spawn(move || {
      b.wait();
      for i in 0..200u32 {
        ctx.emit::<WildHitEv>(&i).unwrap();
      }
    }));
  }
  for t in threads {
    t.join().unwrap();
  }
  assert_eq!(wild_hits.load(Ordering::Relaxed), 800);

  // 3. Removing wildcard invalidates cache epoch cleanly.
  dw.dispose_sync().unwrap();
  root.emit::<WildHitEv>(&1).unwrap();
  assert_eq!(wild_hits.load(Ordering::Relaxed), 800);
}

#[tokio::test]
async fn async_in_place_pending_wakeups_stop_errors_disposal_and_tls_invalidation() {
  cordis_core::event_key!(PendMutEv => "pend/mut", MutAsyncMode, Vec<u32>, ());
  cordis_core::event_key!(PendSeqEv => "pend/seq", AsyncMode, u32, ());
  cordis_core::event_key!(PendColEv => "pend/col", AsyncMode, u32, u32);
  cordis_core::event_key!(PendBailEv => "pend/bail", AsyncMode, u32, Option<u32>);
  cordis_core::event_key!(PendSyncBailEv => "pend/sync-bail", SyncMode, u32, Option<u32>);
  cordis_core::event_key!(PendCascadeEv => "pend/cascade", AsyncCascadeMode, u32, u32);

  let root = Context::new();

  // 1. emit_mut_async across 4 yielding listeners with stop_propagation on listener 3.
  for id in 1..=4u32 {
    let _ = root
      .on_mut_async_default::<PendMutEv, _, _>(move |mut v, mut ctrl| async move {
        tokio::task::yield_now().await;
        v.push(id);
        if id == 3 {
          ctrl.stop_propagation();
        }
        Ok((v, ctrl))
      })
      .unwrap();
  }
  let (out, stopped) = root.emit_mut_async::<PendMutEv>(Vec::new()).await.unwrap();
  assert_eq!(out, vec![1, 2, 3]);
  assert!(stopped);

  // 2. emit_async (seq) and emit_async_parallel across 4 yielding listeners with error aggregation and mid-dispatch disposal.
  let disp_holder: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let seq_hits = Arc::new(Mutex::new(Vec::new()));
  for id in 1..=4u32 {
    let hits = Arc::clone(&seq_hits);
    let dh = Arc::clone(&disp_holder);
    let d = root
      .on_async_default::<PendSeqEv, _, _>(move |_| {
        let hits = Arc::clone(&hits);
        let dh = Arc::clone(&dh);
        async move {
          tokio::task::yield_now().await;
          hits.lock().unwrap().push(id);
          if id == 1
            && let Some(target) = dh.lock().unwrap().take()
          {
            target.dispose_sync().unwrap();
          }
          if id == 2 { Err(CoreError::custom("seq-err-2")) } else { Ok(()) }
        }
      })
      .unwrap();
    if id == 3 {
      *disp_holder.lock().unwrap() = Some(d);
    } else {
      std::mem::forget(d);
    }
  }
  let err = root.emit_async::<PendSeqEv>(Arc::new(1)).await.unwrap_err();
  assert_eq!(err.errors, vec!["seq-err-2"]);
  assert_eq!(*seq_hits.lock().unwrap(), vec![1, 2, 4]);
  // Re-emit verifies TLS cache invalidation after disposal of listener 3.
  seq_hits.lock().unwrap().clear();
  let err_par = root.emit_async_parallel::<PendSeqEv>(Arc::new(2), 2).await.unwrap_err();
  assert_eq!(err_par.errors, vec!["seq-err-2"]);
  assert_eq!(seq_hits.lock().unwrap().len(), 3);

  // 3. serial_collect & parallel_collect across 5 yielding listeners preserving order.
  for id in 1..=5u32 {
    let _ = root
      .on_async_default::<PendColEv, _, _>(move |p| async move {
        for _ in 0..(6 - id) {
          tokio::task::yield_now().await;
        }
        Ok(*p + id)
      })
      .unwrap();
  }
  assert_eq!(root.serial_collect::<PendColEv>(Arc::new(10)).await.unwrap(), vec![11, 12, 13, 14, 15]);
  assert_eq!(root.parallel_collect::<PendColEv>(Arc::new(20), 2).await.unwrap(), vec![21, 22, 23, 24, 25]);

  // 4. bail_async & bail across multiple yielding/sync listeners.
  for id in 1..=4u32 {
    let _ = root
      .on_async_default::<PendBailEv, _, _>(move |p| async move {
        tokio::task::yield_now().await;
        Ok((id == *p).then_some(id * 10))
      })
      .unwrap();
    let _ = root.on_default::<PendSyncBailEv, _>(move |p| Ok((id == *p).then_some(id * 100))).unwrap();
  }
  assert_eq!(root.bail_async::<PendBailEv, _>(Arc::new(3)).await.unwrap(), Some(30));
  assert_eq!(root.bail_async::<PendBailEv, _>(Arc::new(9)).await.unwrap(), None);
  assert_eq!(root.bail::<PendSyncBailEv, _>(&4).unwrap(), Some(400));
  assert_eq!(root.bail::<PendSyncBailEv, _>(&9).unwrap(), None);

  // 5. cascade_async 3-layer fast path with mid-cascade disposal and duplicate next() error.
  let c_disp: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let cd = Arc::clone(&c_disp);
  let _c1 = root
    .on_cascade_async_default::<PendCascadeEv, _>(move |_, next| {
      let cd = Arc::clone(&cd);
      Box::pin(async move {
        if let Some(d) = cd.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        let v = next().await?;
        let dup = next().await;
        assert!(dup.is_err(), "duplicate next() must error");
        Ok(v + 1)
      })
    })
    .unwrap();
  let c2 = root.on_cascade_async_default::<PendCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 10) })).unwrap();
  let _c3 = root.on_cascade_async_default::<PendCascadeEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 100) })).unwrap();
  *c_disp.lock().unwrap() = Some(c2);
  let out_c = root.cascade_async::<PendCascadeEv, _>(Arc::new(1), || Box::pin(std::future::ready(Ok(1000)))).await.unwrap();
  // c2 was disposed before next() reached it, so only c1 (+1) and c3 (+100) ran on top of 1000.
  assert_eq!(out_c, 1101);
}

#[tokio::test]
async fn lifecycle_meta_events_new_and_remove_listener_timing_and_metadata() {
  cordis_core::event_key!(MetaPing => "meta.ping", u32);
  cordis_core::event_key!(MetaAsyncPing => "meta.async_ping", AsyncMode, u32);

  // Verify top-level re-exports alongside prelude imports.
  assert_eq!(cordis_core::NewListenerEvent::NAME, "newListener");
  assert_eq!(cordis_core::RemoveListenerEvent::NAME, "removeListener");

  let root = Context::new();
  let new_log: Arc<Mutex<Vec<(ListenerInfo, usize)>>> = log_new();
  let rem_log: Arc<Mutex<Vec<(ListenerInfo, usize)>>> = log_new();

  // First on_new_listener must NOT fire for its own registration.
  let root_c = root.clone();
  let nl = Arc::clone(&new_log);
  let d_new1 = root
    .on_new_listener(move |info| {
      let count_during = root_c.listener_count(&info.event);
      nl.lock().unwrap().push((info.clone(), count_during));
      Ok(())
    })
    .unwrap();
  assert!(new_log.lock().unwrap().is_empty());

  // Registering a second on_new_listener notifies the first with pre-insertion count == 1.
  let d_new2 = root.on_new_listener(|_| Ok(())).unwrap();
  {
    let items = log_take(&new_log);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].0.event, NewListenerEvent::NAME);
    assert_eq!(items[0].1, 1);
  }
  d_new2.dispose_sync().unwrap();

  let root_c = root.clone();
  let rl = Arc::clone(&rem_log);
  let d_rem = root
    .on_remove_listener(move |info| {
      let count_during = root_c.listener_count(&info.event);
      rl.lock().unwrap().push((info.clone(), count_during));
      Ok(())
    })
    .unwrap();
  // Registering d_rem emitted newListener for "removeListener".
  assert_eq!(log_take(&new_log).iter().map(|(i, _)| i.event.as_str()).collect::<Vec<_>>(), vec!["removeListener"]);

  // Verify pre-insertion timing: emitting MetaPing inside newListener does NOT invoke the new hook.
  let called = log_new::<u32>();
  let root_emit = root.clone();
  let d_emit_on_new = root
    .on_new_listener(move |info| {
      if info.event == MetaPing::NAME {
        root_emit.emit::<MetaPing>(&99).unwrap();
      }
      Ok(())
    })
    .unwrap();
  let _ = log_take(&new_log);

  let called_c = Arc::clone(&called);
  let d1 = root
    .on::<MetaPing, _>(
      move |v| {
        called_c.lock().unwrap().push(*v);
        Ok(())
      },
      EventOptions::priority(-5).with_label("first-ping"),
    )
    .unwrap();
  // Hook was not yet inserted during newListener, so emit(99) did not hit it.
  assert!(log_take(&called).is_empty());
  let new_items = log_take(&new_log);
  assert_eq!(new_items.len(), 1);
  assert_eq!(new_items[0].1, 0, "listener_count must exclude hook before insertion");
  let info1 = &new_items[0].0;
  assert_eq!(info1.event, MetaPing::NAME);
  assert_eq!(info1.kind, EventListenerKind::Sync);
  assert_eq!(info1.priority, -5);
  assert_eq!(info1.label.as_deref(), Some("first-ping"));
  assert!(!info1.once && !info1.wildcard && info1.remaining_calls.is_none() && info1.matches_scope);

  // Registering a second hook: emit(99) during newListener hits only d1, count is 1.
  let d2 = root.on::<MetaPing, _>(|_| Ok(()), EventOptions::max_calls(2)).unwrap();
  assert_eq!(log_take(&called), vec![99]);
  let new_items = log_take(&new_log);
  assert_eq!(new_items.len(), 1);
  assert_eq!(new_items[0].1, 1);
  assert_eq!(new_items[0].0.remaining_calls, Some(2));
  d_emit_on_new.dispose_sync().unwrap();
  let _ = log_take(&rem_log);

  // 1) Manual dispose_sync: removeListener fires once AFTER removal (count == 1).
  d1.dispose_sync().unwrap();
  d1.dispose_sync().unwrap();
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 1);
  assert_eq!(rem_items[0].0.event, MetaPing::NAME);
  assert_eq!(rem_items[0].0.label.as_deref(), Some("first-ping"));
  assert_eq!(rem_items[0].1, 1, "listener_count must reflect post-removal count");

  // 2) max_calls(2) exhaustion: first emit does not remove, second emit removes and fires removeListener.
  root.emit::<MetaPing>(&1).unwrap();
  assert!(rem_log.lock().unwrap().is_empty());
  root.emit::<MetaPing>(&2).unwrap();
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 1);
  assert_eq!(rem_items[0].0.event, MetaPing::NAME);
  assert_eq!(rem_items[0].0.remaining_calls, Some(0));
  assert_eq!(rem_items[0].1, 0);
  // Disposing already-exhausted handle must not emit removeListener again.
  d2.dispose_sync().unwrap();
  assert!(rem_log.lock().unwrap().is_empty());

  // 3) once (sync and async) exhaustion.
  let _d_once_sync = root.once_default::<MetaPing, _>(|_| Ok(())).unwrap();
  let _d_once_async = root.once_async_default::<MetaAsyncPing, _, _>(|_| async { Ok(()) }).unwrap();
  let _ = log_take(&new_log);
  root.emit::<MetaPing>(&3).unwrap();
  root.emit_async::<MetaAsyncPing>(Arc::new(4)).await.unwrap();
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 2);
  assert_eq!(rem_items[0].0.event, MetaPing::NAME);
  assert!(rem_items[0].0.once && rem_items[0].0.remaining_calls == Some(0) && rem_items[0].1 == 0);
  assert_eq!(rem_items[1].0.event, MetaAsyncPing::NAME);
  assert!(rem_items[1].0.once && rem_items[1].0.kind == EventListenerKind::Async && rem_items[1].1 == 0);

  // 4) AbortSignal removal.
  let ctrl = AbortController::new();
  let _d_sig = root.on::<MetaPing, _>(|_| Ok(()), EventOptions::signal(ctrl.signal())).unwrap();
  let _ = log_take(&new_log);
  ctrl.abort();
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 1);
  assert_eq!(rem_items[0].0.event, MetaPing::NAME);
  assert_eq!(rem_items[0].1, 0);

  // 5) Fiber teardown removal.
  let fib = root
    .use_component(cordis_core::Component::new(|ctx| {
      let _ = ctx.on_default::<MetaPing, _>(|_| Ok(()))?;
      Ok(cordis_core::EffectOutput::None)
    }))
    .unwrap();
  fib.await_active().await.unwrap();
  let _ = log_take(&new_log);
  fib.dispose().await.unwrap();
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 1);
  assert_eq!(rem_items[0].0.event, MetaPing::NAME);
  assert_eq!(rem_items[0].1, 0);

  // 6) remove_all_listeners (named) emits removeListener for each removed hook after removal.
  let _a = root.on_default::<MetaPing, _>(|_| Ok(())).unwrap();
  let _b = root.on_default::<MetaPing, _>(|_| Ok(())).unwrap();
  let _ = log_take(&new_log);
  assert_eq!(root.remove_all_listeners_of::<MetaPing>(), 2);
  let rem_items = log_take(&rem_log);
  assert_eq!(rem_items.len(), 2);
  assert!(rem_items.iter().all(|(i, c)| i.event == MetaPing::NAME && *c == 0));

  // 7) Aborting the hook during newListener prevents hook insertion.
  let cancel_ctrl = AbortController::new();
  let cancel_ctrl_c = cancel_ctrl.clone();
  let abort_hits = cnt_new();
  let d_abort_on_new = root
    .on_new_listener(move |info| {
      if info.label.as_deref() == Some("cancel-during-new") {
        cancel_ctrl_c.abort();
      }
      Ok(())
    })
    .unwrap();
  let ah = Arc::clone(&abort_hits);
  let _d_cancelled = root
    .on::<MetaPing, _>(
      move |_| {
        ah.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_l("cancel-during-new").with_signal(cancel_ctrl.signal()),
    )
    .unwrap();
  assert_eq!(root.listener_count_of::<MetaPing>(), 0);
  root.emit::<MetaPing>(&42).unwrap();
  assert_eq!(abort_hits.load(Ordering::SeqCst), 0);
  d_abort_on_new.dispose_sync().unwrap();

  dispose_all([d_new1, d_rem]);
}

#[tokio::test]
async fn lifecycle_meta_events_wildcards_scopes_subscriber_recursion_and_isolation() {
  cordis_core::event_key!(ScopeEv => "scope.ev", u32);
  cordis_core::event_key!(RecEv => "rec.ev", u32);

  let root = Context::new();

  // Wildcard hooks emit newListener/removeListener, while on_any/once_any do NOT receive meta-events.
  let wild_seen = log_new::<String>();
  let ws = Arc::clone(&wild_seen);
  let d_any = root
    .on_any_default(move |ev| {
      ws.lock().unwrap().push(ev.name.to_owned());
      Ok(())
    })
    .unwrap();
  let ws2 = Arc::clone(&wild_seen);
  let d_once_any = root
    .once_any_default(move |ev| {
      ws2.lock().unwrap().push(format!("once:{}", ev.name));
      Ok(())
    })
    .unwrap();

  let sub_new = log_new::<(String, bool)>();
  let sub_rem = log_new::<(String, bool)>();
  let sn = Arc::clone(&sub_new);
  let sr = Arc::clone(&sub_rem);
  let d_sub = root
    .subscribe(move |reg: &mut EventSubscriptions<'_>| {
      reg.on_new_listener(move |info| {
        sn.lock().unwrap().push((info.event.clone(), info.wildcard));
        Ok(())
      })?;
      reg.on_remove_listener(move |info| {
        sr.lock().unwrap().push((info.event.clone(), info.wildcard));
        Ok(())
      })?;
      Ok(())
    })
    .unwrap();
  let _ = log_take(&sub_new);

  let d_pat = root.on_pattern_default("user.*", |_| Ok(())).unwrap();
  let d_pat2 = root.on_any_default(|_| Ok(())).unwrap();
  assert_eq!(log_take(&sub_new), vec![("user.*".to_owned(), true), ("**".to_owned(), true)]);
  d_pat.dispose_sync().unwrap();
  d_pat2.dispose_sync().unwrap();
  assert_eq!(log_take(&sub_rem), vec![("user.*".to_owned(), true), ("**".to_owned(), true)]);
  // on_any and once_any must NEVER have observed newListener or removeListener.
  assert!(wild_seen.lock().unwrap().is_empty());

  // once::<NewListenerEvent> and once::<RemoveListenerEvent> fire once and auto-clean.
  let once_new = cnt_new();
  let once_rem = cnt_new();
  let on_c = Arc::clone(&once_new);
  let or_c = Arc::clone(&once_rem);
  let _ = root
    .once_default::<NewListenerEvent, _>(move |_| {
      on_c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let _ = root
    .once_default::<RemoveListenerEvent, _>(move |_| {
      or_c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let h1 = root.on_default::<ScopeEv, _>(|_| Ok(())).unwrap();
  let h2 = root.on_default::<ScopeEv, _>(|_| Ok(())).unwrap();
  // once_new fired once (for the RemoveListenerEvent registration above), not again for h1/h2.
  assert_eq!(once_new.load(Ordering::SeqCst), 1);
  h1.dispose_sync().unwrap();
  h2.dispose_sync().unwrap();
  // once_rem fired once (for once_new's own auto-removal or h1) and then auto-cleaned.
  assert_eq!(once_rem.load(Ordering::SeqCst), 1);
  dispose_all([d_sub, d_any, d_once_any]);

  // Scope isolation: root hears child A/B; child A hears child A and grandchild A, not root or child B.
  let child_a = root.with_child_scope();
  let grandchild_a = child_a.with_child_scope();
  let child_b = root.with_child_scope();
  let (root_ev, a_ev, b_ev) = (log_new::<String>(), log_new::<String>(), log_new::<String>());
  let (re, ae, be) = (Arc::clone(&root_ev), Arc::clone(&a_ev), Arc::clone(&b_ev));
  let _dr = root
    .on_new_listener(move |i| {
      re.lock().unwrap().push(i.label.clone().unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let _da = child_a
    .on_new_listener(move |i| {
      ae.lock().unwrap().push(i.label.clone().unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let _db = child_b
    .on_new_listener(move |i| {
      be.lock().unwrap().push(i.label.clone().unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let _ = (log_take(&root_ev), log_take(&a_ev), log_take(&b_ev));

  let _hr = root.on::<ScopeEv, _>(|_| Ok(()), opt_l("root")).unwrap();
  let _ha = child_a.on::<ScopeEv, _>(|_| Ok(()), opt_l("a")).unwrap();
  let _hga = grandchild_a.on::<ScopeEv, _>(|_| Ok(()), opt_l("ga")).unwrap();
  let _hb = child_b.on::<ScopeEv, _>(|_| Ok(()), opt_l("b")).unwrap();
  assert_eq!(log_take(&root_ev), vec!["root", "a", "ga", "b"]);
  assert_eq!(log_take(&a_ev), vec!["a", "ga"]);
  assert_eq!(log_take(&b_ev), vec!["b"]);

  // Error and panic isolation: failing/panicking meta-listeners do not break registration, teardown, or other meta-listeners.
  let iso_root = Context::new();
  let after_err = cnt_new();
  let ae = Arc::clone(&after_err);
  let _e1 = iso_root.on_new_listener(|_| Err(CoreError::custom("meta-new-err"))).unwrap();
  let _e2 = iso_root.on_new_listener(|_| panic!("meta-new-panic")).unwrap();
  let _e3 = iso_root
    .on_new_listener(move |_| {
      ae.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let rem_after_err = cnt_new();
  let rae = Arc::clone(&rem_after_err);
  let _r1 = iso_root.on_remove_listener(|_| Err(CoreError::custom("meta-rem-err"))).unwrap();
  let _r2 = iso_root.on_remove_listener(|_| panic!("meta-rem-panic")).unwrap();
  let _r3 = iso_root
    .on_remove_listener(move |_| {
      rae.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  after_err.store(0, Ordering::SeqCst);
  let iso_hit = cnt_new();
  let ih = Arc::clone(&iso_hit);
  let d_iso = iso_root
    .on_default::<ScopeEv, _>(move |_| {
      ih.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  assert_eq!(after_err.load(Ordering::SeqCst), 1);
  iso_root.emit::<ScopeEv>(&1).unwrap();
  assert_eq!(iso_hit.load(Ordering::SeqCst), 1);
  d_iso.dispose_sync().unwrap();
  assert_eq!(rem_after_err.load(Ordering::SeqCst), 1);
  assert_eq!(iso_root.listener_count_of::<ScopeEv>(), 0);

  // Recursion depth safety: recursive registration inside newListener stops cleanly at MAX_SYNC_EMIT_DEPTH.
  let rec_root = Context::new();
  let depth_hits = cnt_new();
  let dh = Arc::clone(&depth_hits);
  let rec_ctx = rec_root.clone();
  let _d_rec = rec_root
    .on_new_listener(move |info| {
      if info.event == RecEv::NAME {
        dh.fetch_add(1, Ordering::SeqCst);
        let _ = rec_ctx.on_default::<RecEv, _>(|_| Ok(()));
      }
      Ok(())
    })
    .unwrap();
  let _ = rec_root.on_default::<RecEv, _>(|_| Ok(())).unwrap();
  assert_eq!(depth_hits.load(Ordering::SeqCst), 64);

  // remove_all_listeners(None) tears down all hooks without panic even when removeListener itself is removed.
  assert!(rec_root.remove_all_listeners(None) >= 65);
  assert_eq!(rec_root.listener_count_of::<RecEv>(), 0);
}

#[test]
fn lifecycle_meta_events_lazy_producer_start_and_stop() {
  cordis_core::event_key!(StreamTick => "stream.tick", u64);

  let root = Context::new();
  let running = Arc::new(AtomicBool::new(false));
  let starts = cnt_new();
  let stops = cnt_new();

  let (r_ctx, run_n, st_n) = (root.clone(), Arc::clone(&running), Arc::clone(&starts));
  let _d_new = root
    .on_new_listener(move |info| {
      if info.event == StreamTick::NAME && r_ctx.listener_count_of::<StreamTick>() == 0 {
        run_n.store(true, Ordering::SeqCst);
        st_n.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  let (r_ctx, run_r, sp_r) = (root.clone(), Arc::clone(&running), Arc::clone(&stops));
  let _d_rem = root
    .on_remove_listener(move |info| {
      if info.event == StreamTick::NAME && r_ctx.listener_count_of::<StreamTick>() == 0 {
        run_r.store(false, Ordering::SeqCst);
        sp_r.fetch_add(1, Ordering::SeqCst);
      }
      Ok(())
    })
    .unwrap();

  assert!(!running.load(Ordering::SeqCst));
  let s1 = root.on_default::<StreamTick, _>(|_| Ok(())).unwrap();
  assert!(running.load(Ordering::SeqCst) && starts.load(Ordering::SeqCst) == 1 && stops.load(Ordering::SeqCst) == 0);

  // Second subscriber does not restart producer.
  let s2 = root.on_default::<StreamTick, _>(|_| Ok(())).unwrap();
  assert!(running.load(Ordering::SeqCst) && starts.load(Ordering::SeqCst) == 1 && stops.load(Ordering::SeqCst) == 0);

  // Removing first subscriber keeps producer running.
  s1.dispose_sync().unwrap();
  assert!(running.load(Ordering::SeqCst) && stops.load(Ordering::SeqCst) == 0);

  // Removing last subscriber stops producer.
  s2.dispose_sync().unwrap();
  assert!(!running.load(Ordering::SeqCst) && stops.load(Ordering::SeqCst) == 1);

  // Re-subscribing restarts producer cleanly.
  let s3 = root.on_default::<StreamTick, _>(|_| Ok(())).unwrap();
  assert!(running.load(Ordering::SeqCst) && starts.load(Ordering::SeqCst) == 2);
  s3.dispose_sync().unwrap();
  assert!(!running.load(Ordering::SeqCst) && stops.load(Ordering::SeqCst) == 2);
}

#[tokio::test]
async fn meta_events_fiber_subtree_isolation_lazy_skip_and_error_surfacing() {
  use cordis_core::{Component, EffectOutput};
  cordis_core::event_key!(IsoEv => "meta/iso-ev", i32);

  let root = RootHandle::new();
  let (a_new, a_rem) = (log_new::<String>(), log_new::<String>());
  let (b_new, root_new) = (log_new::<String>(), log_new::<String>());
  let (an, ar, bn, rn) = (Arc::clone(&a_new), Arc::clone(&a_rem), Arc::clone(&b_new), Arc::clone(&root_new));

  let child_a_ctx = Arc::new(Mutex::new(None::<Context>));
  let grand_a_ctx = Arc::new(Mutex::new(None::<Context>));
  let child_b_ctx = Arc::new(Mutex::new(None::<Context>));
  let (ca_slot, ga_slot, cb_slot) = (Arc::clone(&child_a_ctx), Arc::clone(&grand_a_ctx), Arc::clone(&child_b_ctx));

  let _fa = root
    .use_component(
      Component::new(move |ctx| {
        *ca_slot.lock().unwrap() = Some(ctx.clone());
        let an2 = Arc::clone(&an);
        let ar2 = Arc::clone(&ar);
        ctx
          .on_new_listener(move |info| {
            an2.lock().unwrap().push(info.label.clone().unwrap_or_default());
            Ok(())
          })
          .unwrap();
        ctx
          .on_remove_listener(move |info| {
            ar2.lock().unwrap().push(info.label.clone().unwrap_or_default());
            Ok(())
          })
          .unwrap();
        let ga_slot2 = Arc::clone(&ga_slot);
        ctx
          .use_component(
            Component::new(move |gctx| {
              *ga_slot2.lock().unwrap() = Some(gctx);
              Ok(EffectOutput::None)
            })
            .with_static_name("grand-a"),
          )
          .unwrap();
        Ok(EffectOutput::None)
      })
      .with_static_name("fiber-a"),
    )
    .unwrap();
  let _fb = root
    .use_component(
      Component::new(move |ctx| {
        *cb_slot.lock().unwrap() = Some(ctx.clone());
        let bn2 = Arc::clone(&bn);
        ctx
          .on_new_listener(move |info| {
            bn2.lock().unwrap().push(info.label.clone().unwrap_or_default());
            Ok(())
          })
          .unwrap();
        Ok(EffectOutput::None)
      })
      .with_static_name("fiber-b"),
    )
    .unwrap();
  root.flush().await;

  let _dr = root
    .on_new_listener(move |info| {
      rn.lock().unwrap().push(info.label.clone().unwrap_or_default());
      Ok(())
    })
    .unwrap();
  let _ = log_take(&a_new);
  let _ = log_take(&b_new);
  let _ = log_take(&root_new);

  let ca = child_a_ctx.lock().unwrap().clone().unwrap();
  let ga = grand_a_ctx.lock().unwrap().clone().unwrap();
  let cb = child_b_ctx.lock().unwrap().clone().unwrap();

  let d_root = root.on::<IsoEv, _>(|_| Ok(()), opt_l("from-root")).unwrap();
  let d_a = ca.on::<IsoEv, _>(|_| Ok(()), opt_l("from-a")).unwrap();
  let d_ga = ga.on::<IsoEv, _>(|_| Ok(()), opt_l("from-ga")).unwrap();
  let d_b = cb.on::<IsoEv, _>(|_| Ok(()), opt_l("from-b")).unwrap();

  assert_eq!(log_take(&a_new), vec!["from-a", "from-ga"]);
  assert_eq!(log_take(&b_new), vec!["from-b"]);
  assert_eq!(log_take(&root_new), vec!["from-root", "from-a", "from-ga", "from-b"]);

  dispose_all([d_root, d_b, d_ga, d_a]);
  assert_eq!(log_take(&a_rem), vec!["from-ga", "from-a"]);

  // Meta-listener error surfacing: captured in trace and observer, does not block subsequent meta-listeners.
  let seen_after_err = cnt_new();
  let obs_errors = log_new::<String>();
  struct MetaErrObs(Arc<Mutex<Vec<String>>>);
  impl cordis_core::EventListenerObserver for MetaErrObs {
    fn on_enter(&self, _ev: &cordis_core::ListenerEvent<'_>) {}
    fn on_exit(&self, _ev: &cordis_core::ListenerEvent<'_>, _duration: std::time::Duration, _stopped: bool, error: Option<&str>) {
      if let Some(e) = error {
        self.0.lock().unwrap().push(e.to_owned());
      }
    }
  }
  root.set_event_listener_observer(MetaErrObs(Arc::clone(&obs_errors)));
  let sess = root.trace_events();
  let sae = Arc::clone(&seen_after_err);
  let _d_err = root.on::<NewListenerEvent, _>(|_| Err(CoreError::custom("meta-boom")), opt_p(1)).unwrap();
  let _d_ok = root
    .on::<NewListenerEvent, _>(
      move |_| {
        sae.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      opt_p(2),
    )
    .unwrap();
  let _probe = root.on::<IsoEv, _>(|_| Ok(()), opt_l("probe")).unwrap();
  assert!(seen_after_err.load(Ordering::SeqCst) >= 1);
  assert!(obs_errors.lock().unwrap().iter().any(|e| e.contains("meta-boom")));
  let rep = sess.finish();
  assert!(rep.dispatches.iter().any(|d| d.event == NewListenerEvent::NAME && d.called.iter().any(|c| c.error.as_deref().is_some_and(|e| e.contains("meta-boom")))));
}

#[tokio::test]
async fn meta_events_pairing_abort_trace_observer_non_sync_and_remove_all() {
  cordis_core::event_key!(PairEv => "meta/pair-ev", i32);
  cordis_core::event_key!(NonSyncNew => "newListener", AsyncMode, i32);

  let root = RootHandle::new();
  // Non-sync listener on "newListener" must not break or interfere with sync meta-event tracking.
  let _ns = root.on_async_default::<NonSyncNew, _, _>(|_| async { Ok(()) }).unwrap();

  // Abort during NewListenerEvent callback pairs NewListenerEvent + RemoveListenerEvent cleanly.
  let events = log_new::<(&'static str, String)>();
  let ev_n = Arc::clone(&events);
  let ev_r = Arc::clone(&events);
  let ctrl = AbortController::new();
  let ctrl_in_cb = ctrl.clone();
  let _dn = root
    .on_new_listener(move |info| {
      ev_n.lock().unwrap().push(("new", info.label.clone().unwrap_or_default()));
      if info.label.as_deref() == Some("abort-mid-reg") {
        ctrl_in_cb.abort();
      }
      Ok(())
    })
    .unwrap();
  let _dr = root
    .on_remove_listener(move |info| {
      ev_r.lock().unwrap().push(("rem", info.label.clone().unwrap_or_default()));
      Ok(())
    })
    .unwrap();
  let _ = log_take(&events);

  let _d_aborted = root.on::<PairEv, _>(|_| Ok(()), EventOptions::default().with_label("abort-mid-reg").with_signal(ctrl.signal())).unwrap();
  assert_eq!(log_take(&events), vec![("new", "abort-mid-reg".to_owned()), ("rem", "abort-mid-reg".to_owned())]);
  assert_eq!(root.listener_count_of::<PairEv>(), 0, "mid-registration aborted listener must not remain registered");

  // once() exhaustion and remove_all_listeners emit paired meta-events.
  let _d_once = root.once::<PairEv, _>(|_| Ok(()), opt_l("once-pair")).unwrap();
  let _d_keep = root.on::<PairEv, _>(|_| Ok(()), opt_l("bulk-rem")).unwrap();
  root.emit::<PairEv>(&1).unwrap();
  assert_eq!(root.remove_all_listeners(Some(PairEv::NAME)), 1);
  let log = log_take(&events);
  assert_eq!(log.iter().filter(|(k, l)| *k == "new" && l == "once-pair").count(), 1);
  assert_eq!(log.iter().filter(|(k, l)| *k == "rem" && l == "once-pair").count(), 1);
  assert_eq!(log.iter().filter(|(k, l)| *k == "new" && l == "bulk-rem").count(), 1);
  assert_eq!(log.iter().filter(|(k, l)| *k == "rem" && l == "bulk-rem").count(), 1);
}

#[tokio::test]
async fn trace_drop_epochs_post_overflow_clear_and_parent_sibling_isolation() {
  cordis_core::event_key!(DropEpEv => "trace/drop-epoch", u32);
  let root = RootHandle::new();
  root.set_event_tracing(true);
  root.set_event_trace_limit(0);

  let parent_a = root.with_child_scope();
  let parent_b = root.with_child_scope();
  // Overflow >4,096 drops into overflow_by_origin on parent_a.
  for i in 0..4200u32 {
    parent_a.emit::<DropEpEv>(&i).unwrap();
  }
  assert_eq!(parent_a.event_trace_report().dropped_dispatches, 4200);

  // Clear and start a new session: pre-epoch overflow must NOT bleed into post-clear or new session reports.
  root.clear_event_trace();
  assert_eq!(parent_a.event_trace_report().dropped_dispatches, 0);
  let sess = root.trace_events();
  parent_a.emit::<DropEpEv>(&1).unwrap();
  assert_eq!(parent_a.event_trace_report().dropped_dispatches, 1);
  let srep = sess.finish();
  assert_eq!(srep.dropped_dispatches, 1);

  // Create >8,192 distinct grandchild scopes under parent_a: parent_a and root see all 8,300 drops, sibling parent_b sees 0.
  root.clear_event_trace();
  for i in 0..8300u32 {
    let gc = parent_a.with_child_scope();
    gc.emit::<DropEpEv>(&i).unwrap();
  }
  assert_eq!(parent_b.event_trace_report().dropped_dispatches, 0);
  assert_eq!(parent_a.event_trace_report().dropped_dispatches, 8300);
  assert_eq!(root.event_trace_report().dropped_dispatches, 8300);
}

#[tokio::test]
async fn cascade_async_traced_raw_panic_recovery_and_inner_await_attribution() {
  use futures_util::FutureExt;
  use std::panic::AssertUnwindSafe;

  cordis_core::event_key!(RawPanicCasc => "cascade/raw-panic", AsyncCascadeMode, String, String);

  // 1. Outer middleware catching unwind from next().await receives the exact raw panic payload under tracing.
  for traced in [false, true] {
    let root = RootHandle::new();
    let _sess = traced.then(|| root.trace_events());
    let _outer = root
      .on_cascade_async::<RawPanicCasc, _>(
        |_, next| {
          Box::pin(async move {
            match AssertUnwindSafe(next()).catch_unwind().await {
              Ok(res) => res,
              Err(payload) => {
                let msg = payload.downcast_ref::<&str>().copied().unwrap_or("wrong-payload-type");
                Ok(format!("recovered:{msg}"))
              }
            }
          })
        },
        opt_pl(1, "outer-catcher"),
      )
      .unwrap();
    let _inner_mw = root.on_cascade_async::<RawPanicCasc, _>(|_, _| Box::pin(async { panic!("raw-boom-msg") }), opt_pl(2, "inner-panicker")).unwrap();
    let out = root.cascade_async::<RawPanicCasc, _>(Arc::new("in".into()), || Box::pin(async { Ok("core".into()) })).await.unwrap();
    assert_eq!(out, "recovered:raw-boom-msg", "traced={traced}: outer catch_unwind must recover raw panic payload");
  }

  // 2. Async panic inside inner().await must NOT be attributed to middleware ListenerTrace or EventListenerObserver.
  type CascExitLog = Arc<Mutex<Vec<(Option<String>, Option<String>)>>>;
  let root = RootHandle::new();
  let obs_exits: CascExitLog = log_new();
  struct CascObs(CascExitLog);
  impl cordis_core::EventListenerObserver for CascObs {
    fn on_enter(&self, _ev: &cordis_core::ListenerEvent<'_>) {}
    fn on_exit(&self, ev: &cordis_core::ListenerEvent<'_>, _duration: std::time::Duration, _stopped: bool, error: Option<&str>) {
      self.0.lock().unwrap().push((ev.label.map(str::to_owned), error.map(str::to_owned)));
    }
  }
  root.set_event_listener_observer(CascObs(Arc::clone(&obs_exits)));
  let sess = root.trace_events();
  let _mw1 = root.on_cascade_async::<RawPanicCasc, _>(|_, next| Box::pin(async move { next().await }), opt_pl(1, "mw1")).unwrap();
  let _mw2 = root.on_cascade_async::<RawPanicCasc, _>(|_, next| Box::pin(async move { next().await }), opt_pl(2, "mw2")).unwrap();

  let err = root
    .cascade_async::<RawPanicCasc, _>(Arc::new("in".into()), || {
      Box::pin(async {
        tokio::task::yield_now().await;
        panic!("inner-await-boom")
      })
    })
    .await
    .unwrap_err();
  assert!(matches!(err, CoreError::Panic(ref m) if m.contains("inner-await-boom")));

  let rep = sess.finish();
  let d = rep.dispatches.iter().find(|d| d.event == RawPanicCasc::NAME).expect("cascade dispatch traced");
  assert!(d.called.iter().all(|c| c.error.is_none()), "inner().await panic must not be blamed on middleware spans: {:?}", d.called);
  let exits = obs_exits.lock().unwrap();
  assert!(exits.iter().all(|(_, e)| e.is_none()), "inner().await panic must not be blamed on middleware observer exits: {:?}", *exits);
}

#[tokio::test]
async fn event_hooks_inherit_nearest_named_ancestor_and_fallback_to_root() {
  use cordis_core::{Component, EffectOutput};
  let root = RootHandle::new();

  // 1. Named ancestor -> "" -> "apply" -> unnamed child: listener inherits "outer-plugin".
  let f_named = root
    .use_component(
      Component::new(|ctx| {
        ctx.use_component(
          Component::new(|ctx| {
            ctx.use_component(
              Component::new(|ctx| {
                ctx.use_component(Component::new(|ctx| {
                  ctx.on::<Ping, _>(|_| Ok(()), opt_pl(0, "deep-unnamed"))?;
                  Ok(EffectOutput::None)
                }))?;
                Ok(EffectOutput::None)
              })
              .with_name("apply"),
            )?;
            Ok(EffectOutput::None)
          })
          .with_name(""),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("outer-plugin"),
    )
    .unwrap();
  f_named.await_active().await.unwrap();

  // 2. Root -> "apply" -> "" -> unnamed child: falls back to "root".
  let f_root_fallback = root
    .use_component(
      Component::new(|ctx| {
        ctx.use_component(
          Component::new(|ctx| {
            ctx.use_component(Component::new(|ctx| {
              let scoped = ctx.with_child_scope();
              scoped.on::<Ping, _>(|_| Ok(()), opt_pl(1, "root-fallback-scoped"))?;
              Ok(EffectOutput::None)
            }))?;
            Ok(EffectOutput::None)
          })
          .with_name(""),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("apply"),
    )
    .unwrap();
  f_root_fallback.await_active().await.unwrap();

  // Verify ListenerInfo names.
  let listeners = root.listeners_of::<Ping>();
  let deep = listeners.iter().find(|l| l.label.as_deref() == Some("deep-unnamed")).expect("deep listener");
  let fallback = listeners.iter().find(|l| l.label.as_deref() == Some("root-fallback-scoped")).expect("fallback listener");
  assert_eq!(deep.fiber_name, "outer-plugin");
  assert_eq!(fallback.fiber_name, "root");

  // Verify ListenerTrace & SkippedListener names.
  let trace = root.trace_events();
  root.emit::<Ping>(&42).unwrap();
  let report = trace.finish();
  let dispatch = report.dispatches.iter().find(|d| d.event == Ping::NAME).expect("ping dispatch");
  assert_eq!(dispatch.called.iter().find(|c| c.label.as_deref() == Some("deep-unnamed")).unwrap().fiber_name, "outer-plugin");
  assert_eq!(dispatch.skipped.iter().find(|s| s.label.as_deref() == Some("root-fallback-scoped")).unwrap().fiber_name, "root");

  // Verify MaxListenersWarning inherits ancestor name.
  let warnings: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let w_ref = Arc::clone(&warnings);
  root.set_max_listeners(1);
  root.set_max_listeners_hook(move |w| {
    w_ref.lock().unwrap().push(w.fiber_name.clone());
  });
  let f_warn = root
    .use_component(
      Component::new(|ctx| {
        ctx.use_component(
          Component::new(|ctx| {
            ctx.on_default::<Ping, _>(|_| Ok(()))?;
            Ok(EffectOutput::None)
          })
          .with_name("apply"),
        )?;
        Ok(EffectOutput::None)
      })
      .with_name("warn-parent"),
    )
    .unwrap();
  f_warn.await_active().await.unwrap();
  assert!(warnings.lock().unwrap().iter().any(|n| n == "warn-parent"));

  for f in [f_warn, f_root_fallback, f_named] {
    f.dispose().await.unwrap();
  }
  root.flush().await;
}

#[test]
fn tracer_overflow_by_parent_matches_ancestors_and_bounds_across_epochs() {
  cordis_core::event_key!(OvEv => "trace/overflow/bound", SyncMode, u32, ());
  let root_handle = cordis_core::RootHandle::new();
  let root = root_handle.context();
  root_handle.set_event_tracing(true);
  root_handle.set_event_trace_limit(0);

  let parent_a = root.with_child_scope();
  let child_a = parent_a.with_child_scope();
  let parent_b = root.with_child_scope();
  let child_b = parent_b.with_child_scope();

  // Trigger overflow_by_parent under parent_a across 3 distinct epochs.
  let sess = root_handle.trace_events();
  for _epoch in 0..3 {
    for i in 0..4200u32 {
      let sc = parent_a.with_child_scope();
      sc.emit::<OvEv>(&i).unwrap();
    }
    root_handle.clear_event_trace(); // advances epoch while sess is active
  }
  // Emit one more batch in the latest epoch so live event_trace_report sees parent_a overflow.
  for i in 0..4200u32 {
    let sc = parent_a.with_child_scope();
    sc.emit::<OvEv>(&i).unwrap();
  }
  // child_a is a descendant of parent_a, so ancestor-bucket matching reports drops > 0.
  assert!(child_a.event_trace_report().dropped_dispatches > 0);
  // parent_b / child_b are disjoint subtrees (neither hears parent_a nor vice versa), and overflow_by_parent stays within parent_a.
  assert_eq!(parent_b.event_trace_report().dropped_dispatches, 0);
  assert_eq!(child_b.event_trace_report().dropped_dispatches, 0);
  let rep = sess.finish();
  assert!(rep.dropped_dispatches >= 4 * 4200);
}

#[test]
fn emit_mut_and_traced_early_stop_count_across_scoped_and_unscoped_listeners() {
  cordis_core::event_key!(StopMutEv => "mut/early/stop", MutSyncMode, Vec<u32>, ());
  let root = Context::new();
  let child = root.with_child_scope();

  // 4 unscoped listeners; listener 2 stops propagation.
  let _d1 = root
    .on_mut_default::<StopMutEv, _>(|v, _| {
      v.push(1);
      Ok(())
    })
    .unwrap();
  let _d2 = root
    .on_mut_default::<StopMutEv, _>(|v, ctrl| {
      v.push(2);
      ctrl.stop_propagation();
      Ok(())
    })
    .unwrap();
  let _d3 = root
    .on_mut_default::<StopMutEv, _>(|v, _| {
      v.push(3);
      Ok(())
    })
    .unwrap();
  let _d4 = root
    .on_mut_default::<StopMutEv, _>(|v, _| {
      v.push(4);
      Ok(())
    })
    .unwrap();

  let mut p = Vec::new();
  assert!(root.emit_mut::<StopMutEv>(&mut p).unwrap());
  assert_eq!(p, vec![1, 2]);

  // Add a scoped listener and verify traced & untraced early stop.
  let _d5 = child
    .on_mut_default::<StopMutEv, _>(|v, _| {
      v.push(5);
      Ok(())
    })
    .unwrap();
  let mut p2 = Vec::new();
  assert!(child.emit_mut::<StopMutEv>(&mut p2).unwrap());
  assert_eq!(p2, vec![1, 2]);

  let mut p3 = Vec::new();
  let rep = root.emit_mut_traced::<StopMutEv>(&mut p3);
  assert!(rep.stopped_by.is_some());
  assert_eq!(p3, vec![1, 2]);
  assert_eq!(rep.called.len(), 2);
  assert_eq!(rep.skipped.len(), 3);
}

#[tokio::test]
async fn packed_hook_state_meta_events_capped_remaining_and_fast_cascade_step() {
  cordis_core::event_key!(CapEv => "packed/cap", SyncMode, u32, ());
  cordis_core::event_key!(CascEv => "packed/cascade", AsyncCascadeMode, u32, u32);

  let root = Context::new();
  // 1. Capped listener remaining_calls accuracy with packed state bits.
  let hits = Arc::new(AtomicUsize::new(0));
  let h_c = Arc::clone(&hits);
  let _d_cap = root
    .on::<CapEv, _>(
      move |_| {
        h_c.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::max_calls(3),
    )
    .unwrap();
  assert_eq!(root.listeners(CapEv::NAME)[0].remaining_calls, Some(3));
  root.emit::<CapEv>(&1).unwrap();
  assert_eq!(root.listeners(CapEv::NAME)[0].remaining_calls, Some(2));
  root.emit::<CapEv>(&2).unwrap();
  assert_eq!(root.listeners(CapEv::NAME)[0].remaining_calls, Some(1));
  root.emit::<CapEv>(&3).unwrap();
  assert!(root.listeners(CapEv::NAME).is_empty());
  root.emit::<CapEv>(&4).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 3);

  // 2. Meta-listener add/remove counts stay balanced under concurrent reg+dispose.
  let added = Arc::new(AtomicUsize::new(0));
  let removed = Arc::new(AtomicUsize::new(0));
  let (a_c, r_c) = (Arc::clone(&added), Arc::clone(&removed));
  let d_rem = root
    .on_remove_listener(move |_| {
      r_c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let d_new = root
    .on_new_listener(move |_| {
      a_c.fetch_add(1, Ordering::SeqCst);
      Ok(())
    })
    .unwrap();
  let bar = Arc::new(Barrier::new(4));
  let mut threads = Vec::new();
  for _ in 0..4 {
    let (ctx_t, b_t) = (root.clone(), Arc::clone(&bar));
    threads.push(std::thread::spawn(move || {
      b_t.wait();
      for _ in 0..64 {
        let d = ctx_t.on_default::<CapEv, _>(|_| Ok(())).unwrap();
        d.dispose_sync().unwrap();
      }
    }));
  }
  for t in threads {
    t.join().unwrap();
  }
  assert_eq!(added.load(Ordering::SeqCst), 256);
  assert_eq!(removed.load(Ordering::SeqCst), 256);
  d_new.dispose_sync().unwrap();
  d_rem.dispose_sync().unwrap();

  // 3. FastCascadeStep mid-cascade listener disposal skips disposed layer cleanly.
  let l2_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let l2_c = Arc::clone(&l2_slot);
  let _c1 = root
    .on_cascade_async_default::<CascEv, _>(move |v, next| {
      let l2_c = Arc::clone(&l2_c);
      Box::pin(async move {
        if let Some(d) = l2_c.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(next().await? + *v)
      })
    })
    .unwrap();
  let c2 = root.on_cascade_async_default::<CascEv, _>(|_, next| Box::pin(async move { Ok(next().await? + 1000) })).unwrap();
  *l2_slot.lock().unwrap() = Some(c2);
  let _c3 = root.on_cascade_async_default::<CascEv, _>(|v, next| Box::pin(async move { Ok(next().await? + *v * 10) })).unwrap();
  let out = root.cascade_async::<CascEv, _>(Arc::new(2), || Box::pin(async { Ok(1) })).await.unwrap();
  // Layer 2 (+1000) was disposed mid-cascade, so result = 1 (inner) + 20 (layer 3) + 2 (layer 1) = 23.
  assert_eq!(out, 23);

  // 4. Duplicate next() call on FastCascadeStep returns an error.
  let dup_root = Context::new();
  let _dc1 = dup_root
    .on_cascade_async_default::<CascEv, _>(|_, next| {
      Box::pin(async move {
        let _ = next().await?;
        next().await
      })
    })
    .unwrap();
  let _dc2 = dup_root.on_cascade_async_default::<CascEv, _>(|_, next| Box::pin(async move { next().await })).unwrap();
  let err = dup_root.cascade_async::<CascEv, _>(Arc::new(1), || Box::pin(async { Ok(7) })).await.unwrap_err();
  assert!(err.to_string().contains("multiple times"));
}

#[tokio::test]
async fn wave4a_traced_cascade_zst_panic_inner_error_and_disposed_wildcard_skip() {
  struct ZstCascEv;
  impl EventKey for ZstCascEv {
    const NAME: &'static str = "wave4a/casc";
    type Payload = u64;
    type Mode = AsyncCascadeMode;
    type Output = u64;
  }
  struct ZstPanic;

  // 1. ZST panic inside inner middleware + outer middleware catching and panicking with ZST:
  //    inner panic is attributed to inner layer only; outer panic is attributed to outer layer.
  let root = Context::new();
  let _outer = root
    .on_cascade_async::<ZstCascEv, _>(
      |v, next| {
        Box::pin(async move {
          if *v == 1 {
            // Propagate inner panic — should be attributed to inner layer, not outer.
            let _ = next().await?;
            Ok(0)
          } else {
            // Swallow inner error/panic then throw our own ZST panic — must be attributed to outer!
            let _ = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(next())).await;
            std::panic::panic_any(ZstPanic);
          }
        })
      },
      EventOptions::label("outer"),
    )
    .unwrap();
  let _inner = root
    .on_cascade_async::<ZstCascEv, _>(
      |_, _| {
        Box::pin(async move {
          std::panic::panic_any(ZstPanic);
        })
      },
      EventOptions::label("inner"),
    )
    .unwrap();

  let (res_prop, rep_prop) = root.cascade_async_traced::<ZstCascEv, _>(Arc::new(1), || Box::pin(async { Ok(42) })).await;
  assert!(res_prop.is_err());
  assert!(rep_prop.has_errors());
  let inner_tr = rep_prop.called.iter().find(|t| t.label.as_deref() == Some("inner")).unwrap();
  assert!(inner_tr.error.is_some(), "inner layer must record ZST panic");

  let (res_rethrow, rep_rethrow) = root.cascade_async_traced::<ZstCascEv, _>(Arc::new(2), || Box::pin(async { Ok(42) })).await;
  assert!(res_rethrow.is_err());
  assert!(rep_rethrow.has_errors());
  let outer_tr = rep_rethrow.called.iter().find(|t| t.label.as_deref() == Some("outer")).unwrap();
  let inner_tr2 = rep_rethrow.called.iter().find(|t| t.label.as_deref() == Some("inner")).unwrap();
  assert!(inner_tr2.error.is_some(), "inner ZST panic must be recorded");
  assert!(outer_tr.error.is_some(), "outer ZST panic after swallowing inner must also be recorded");

  // 2. Async panic inside inner().await populates DispatchReport::inner_error, has_errors(), into_result().
  let root2 = Context::new();
  let _pass = root2.on_cascade_async::<ZstCascEv, _>(|_, next| Box::pin(async move { next().await }), EventOptions::label("pass")).unwrap();
  let (res_inner_panic, rep_inner_panic) = root2
    .cascade_async_traced::<ZstCascEv, _>(Arc::new(1), || {
      Box::pin(async move {
        panic!("async-inner-boom");
      })
    })
    .await;
  assert!(res_inner_panic.is_err());
  assert!(rep_inner_panic.inner_error.as_deref().is_some_and(|e| e.contains("async-inner-boom")), "expected inner_error, got {:?}", rep_inner_panic.inner_error);
  assert!(rep_inner_panic.has_errors());
  assert!(rep_inner_panic.clone().into_result().is_err());

  // 3. Mid-dispatch wildcard disposal under tracing records SkipReason::AlreadyFiredOrDisposed instead of phantom called entry.
  struct WSyncEv;
  impl EventKey for WSyncEv {
    const NAME: &'static str = "w4a/sync";
    type Payload = u64;
    type Mode = SyncMode;
    type Output = ();
  }
  struct WMutSyncEv;
  impl EventKey for WMutSyncEv {
    const NAME: &'static str = "w4a/mutsync";
    type Payload = u64;
    type Mode = MutSyncMode;
    type Output = ();
  }
  struct WAsyncEv;
  impl EventKey for WAsyncEv {
    const NAME: &'static str = "w4a/async";
    type Payload = u64;
    type Mode = AsyncMode;
    type Output = ();
  }
  struct WMutAsyncEv;
  impl EventKey for WMutAsyncEv {
    const NAME: &'static str = "w4a/mutasync";
    type Payload = u64;
    type Mode = MutAsyncMode;
    type Output = ();
  }

  let wroot = Context::new();
  // Sync: high-priority exact listener disposes lower-priority wildcard before it runs.
  let disp_slot: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));
  let ds1 = Arc::clone(&disp_slot);
  let _e1 = wroot
    .on::<WSyncEv, _>(
      move |_| {
        if let Some(d) = ds1.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::label("disposer").with_priority(-10),
    )
    .unwrap();
  let dw1 = wroot.on_pattern("w4a/*", |_| Ok(()), EventOptions::label("victim-wild").with_priority(0)).unwrap();
  *disp_slot.lock().unwrap() = Some(dw1);
  let rep_sync = wroot.emit_traced::<WSyncEv>(&1);
  assert!(!rep_sync.called.iter().any(|t| t.label.as_deref() == Some("victim-wild")));
  assert!(rep_sync.skipped.iter().any(|s| s.label.as_deref() == Some("victim-wild") && s.reason == SkipReason::AlreadyFiredOrDisposed));

  // MutSync: same mid-dispatch wildcard disposal.
  let ds2 = Arc::clone(&disp_slot);
  let _e2 = wroot
    .on_mut::<WMutSyncEv, _>(
      move |_, _| {
        if let Some(d) = ds2.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Ok(())
      },
      EventOptions::label("disposer-mut").with_priority(-10),
    )
    .unwrap();
  let dw2 = wroot.on_pattern("w4a/*", |_| Ok(()), EventOptions::label("victim-mut-wild").with_priority(0)).unwrap();
  *disp_slot.lock().unwrap() = Some(dw2);
  let mut mv = 1u64;
  let rep_mut = wroot.emit_mut_traced::<WMutSyncEv>(&mut mv);
  assert!(!rep_mut.called.iter().any(|t| t.label.as_deref() == Some("victim-mut-wild")));
  assert!(rep_mut.skipped.iter().any(|s| s.label.as_deref() == Some("victim-mut-wild") && s.reason == SkipReason::AlreadyFiredOrDisposed));

  // Async: high-priority async exact listener disposes lower-priority async wildcard.
  let ds3 = Arc::clone(&disp_slot);
  let _e3 = wroot
    .on_async::<WAsyncEv, _, _>(
      move |_| {
        let ds = Arc::clone(&ds3);
        async move {
          if let Some(d) = ds.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          Ok(())
        }
      },
      EventOptions::label("disposer-async").with_priority(-10),
    )
    .unwrap();
  let dw3 = wroot.on_pattern_async("w4a/*", |_| async { Ok(()) }, EventOptions::label("victim-async-wild").with_priority(0)).unwrap();
  *disp_slot.lock().unwrap() = Some(dw3);
  let rep_async = wroot.emit_async_traced::<WAsyncEv>(Arc::new(1)).await;
  assert!(!rep_async.called.iter().any(|t| t.label.as_deref() == Some("victim-async-wild")));
  assert!(rep_async.skipped.iter().any(|s| s.label.as_deref() == Some("victim-async-wild") && s.reason == SkipReason::AlreadyFiredOrDisposed));

  // MutAsync: high-priority mut-async exact listener disposes lower-priority wildcard.
  let ds4 = Arc::clone(&disp_slot);
  let _e4 = wroot
    .on_mut_async::<WMutAsyncEv, _, _>(
      move |v, c| {
        let ds = Arc::clone(&ds4);
        async move {
          if let Some(d) = ds.lock().unwrap().take() {
            d.dispose_sync().unwrap();
          }
          Ok((v, c))
        }
      },
      EventOptions::label("disposer-mut-async").with_priority(-10),
    )
    .unwrap();
  let dw4 = wroot.on_pattern("w4a/*", |_| Ok(()), EventOptions::label("victim-mut-async-wild").with_priority(0)).unwrap();
  *disp_slot.lock().unwrap() = Some(dw4);
  let (_, rep_mut_async) = wroot.emit_mut_async_traced::<WMutAsyncEv>(1).await;
  assert!(!rep_mut_async.called.iter().any(|t| t.label.as_deref() == Some("victim-mut-async-wild")));
  assert!(rep_mut_async.skipped.iter().any(|s| s.label.as_deref() == Some("victim-mut-async-wild") && s.reason == SkipReason::AlreadyFiredOrDisposed));
}
