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
  assert!(root.emit_with::<Ping>(&other_root, &3).is_err());

  // Type mismatch on same event name returns error (and does not panic).
  assert!(root.emit::<PingMismatch>(&"bad".to_owned()).is_err());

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
  assert!(aborted_waiter.await.is_err());

  // Listener cleanup: after disposing all listeners on a fresh root, count drops to 0.
  let clean_root = Context::new();
  let d = clean_root.on::<Ping, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_eq!(clean_root.listener_count_of::<Ping>(), 1);
  d.dispose_sync().unwrap();
  assert_eq!(clean_root.listener_count_of::<Ping>(), 0);
}
