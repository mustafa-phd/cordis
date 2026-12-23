use cordis_timer::NamedTimerError;

#[test]
fn named_timer_error_disposed_display_and_postcard_round_trip() {
  let err = NamedTimerError::Disposed;
  assert_eq!(err.to_string(), "Context has been disposed");
  let bytes = postcard::to_allocvec(&err).expect("serialize NamedTimerError::Disposed");
  let decoded: NamedTimerError = postcard::from_bytes(&bytes).expect("deserialize NamedTimerError::Disposed");
  assert_eq!(decoded, NamedTimerError::Disposed);
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::time::Duration;

  use cordis_core::{Context, Scoped};
  use cordis_timer::{ConflictPolicy, CronSchedule, NamedTimerError, NamedTimerKind, TimerService};

  use crate::common::yield_rounds;

  fn assert_all_named_apis_return_disposed(timer: &TimerService, policy: ConflictPolicy) {
    let sched = CronSchedule::parse("* * * * * *").unwrap();

    assert_eq!(timer.named_timeout_cb("t-sync", Duration::from_millis(10), policy, || {}).err(), Some(NamedTimerError::Disposed));
    assert_eq!(timer.named_interval_cb("i-sync", Duration::from_millis(10), policy, || {}).err(), Some(NamedTimerError::Disposed));
    assert_eq!(timer.named_cron_cb("c-sync", sched, policy, || {}).err(), Some(NamedTimerError::Disposed));
  }

  #[tokio::test(start_paused = true)]
  async fn disposed_service_returns_named_timer_error_disposed_for_all_named_apis() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    let _existing = timer.named_interval_cb("existing", Duration::from_millis(50), ConflictPolicy::Reject, || {}).unwrap();
    assert!(timer.get_named_timer("existing").is_some());

    root.fiber().dispose().await.unwrap();
    assert!(timer.is_disposed());

    // Previously registered timers are no longer accessible or mutable after disposal
    assert!(timer.get_named_timer("existing").is_none());
    assert!(!timer.pause_named_timer("existing"));
    assert!(!timer.resume_named_timer("existing"));

    // All named scheduling APIs return NamedTimerError::Disposed under both conflict policies
    assert_all_named_apis_return_disposed(&timer, ConflictPolicy::Reject);
    assert_all_named_apis_return_disposed(&timer, ConflictPolicy::Replace);
  }

  #[tokio::test(start_paused = true)]
  async fn scoped_disposal_returns_named_timer_error_disposed_for_caller_and_provider() {
    let provider = Context::new();
    let caller_a = Context::new();
    let caller_b = Context::new();

    let base = Arc::new(TimerService::for_context(&provider));
    let scoped_a = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_a.clone(), caller_a.clone()));
    let scoped_b = TimerService::from_scoped(&Scoped::new(Arc::clone(&base), provider.clone(), caller_b.clone(), caller_b.clone()));

    // Disposing caller_a makes scoped_a return Disposed while scoped_b still succeeds
    caller_a.fiber().dispose().await.unwrap();
    assert!(scoped_a.is_disposed());
    assert!(!scoped_b.is_disposed());
    assert_all_named_apis_return_disposed(&scoped_a, ConflictPolicy::Reject);
    assert_all_named_apis_return_disposed(&scoped_a, ConflictPolicy::Replace);

    let h_b = scoped_b.named_interval_cb("still-alive", Duration::from_millis(20), ConflictPolicy::Reject, || {}).expect("sibling caller must still be able to schedule named timers");
    assert!(scoped_b.get_named_timer("still-alive").is_some());
    assert!(base.get_named_timer("still-alive").is_none());

    // Disposing provider makes scoped_b return Disposed too
    provider.fiber().dispose().await.unwrap();
    assert!(scoped_b.is_disposed());
    assert!(scoped_b.get_named_timer("still-alive").is_none());
    assert_all_named_apis_return_disposed(&scoped_b, ConflictPolicy::Reject);
    assert_all_named_apis_return_disposed(&scoped_b, ConflictPolicy::Replace);

    h_b.dispose();
    caller_b.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn zero_duration_intervals_clamp_to_one_ms_without_spinning_or_hanging() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);

    // 1. interval_cb(Duration::ZERO) clamps to 1ms
    let sync_hits = Arc::new(AtomicUsize::new(0));
    let sh = Arc::clone(&sync_hits);
    let h_sync = timer.interval_cb(Duration::ZERO, move || {
      sh.fetch_add(1, Ordering::SeqCst);
    });

    // 2. named_interval_cb(Duration::ZERO) clamps to delay_ms = 1
    let named_sync_hits = Arc::new(AtomicUsize::new(0));
    let nsh = Arc::clone(&named_sync_hits);
    let h_named_sync = timer
      .named_interval_cb("zero-sync", Duration::ZERO, ConflictPolicy::Reject, move || {
        nsh.fetch_add(1, Ordering::SeqCst);
      })
      .unwrap();
    assert_eq!(timer.get_named_timer("zero-sync").unwrap().kind, NamedTimerKind::Interval { delay_ms: 1 });

    // 3. Sub-millisecond duration (500us) also clamps to delay_ms = 1
    let sub_ms_hits = Arc::new(AtomicUsize::new(0));
    let smh = Arc::clone(&sub_ms_hits);
    let h_sub_ms = timer
      .named_interval_cb("sub-ms", Duration::from_micros(500), ConflictPolicy::Reject, move || {
        smh.fetch_add(1, Ordering::SeqCst);
      })
      .unwrap();
    assert_eq!(timer.get_named_timer("sub-ms").unwrap().kind, NamedTimerKind::Interval { delay_ms: 1 });

    // At t = 0, yielding must not spin or fire prematurely
    yield_rounds(8).await;
    assert_eq!(sync_hits.load(Ordering::SeqCst), 0);
    assert_eq!(named_sync_hits.load(Ordering::SeqCst), 0);
    assert_eq!(sub_ms_hits.load(Ordering::SeqCst), 0);

    // Advance 1ms at a time for 3ms: each clamped interval fires once per ms
    for expected in 1..=3usize {
      tokio::time::advance(Duration::from_millis(1)).await;
      yield_rounds(4).await;
      assert_eq!(sync_hits.load(Ordering::SeqCst), expected);
      assert_eq!(named_sync_hits.load(Ordering::SeqCst), expected);
      assert_eq!(sub_ms_hits.load(Ordering::SeqCst), expected);
      assert_eq!(timer.get_named_timer("zero-sync").unwrap().run_count, expected as u64);
    }

    // Disposing stops all of them cleanly
    h_sync.dispose();
    h_named_sync.dispose();
    h_sub_ms.dispose();
    assert!(timer.get_named_timer("zero-sync").is_none());
    assert!(timer.get_named_timer("sub-ms").is_none());

    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(4).await;
    assert_eq!(sync_hits.load(Ordering::SeqCst), 3);
    assert_eq!(named_sync_hits.load(Ordering::SeqCst), 3);
    assert_eq!(sub_ms_hits.load(Ordering::SeqCst), 3);

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn paused_named_timeout_drops_callback_promptly_at_deadline() {
    use std::sync::atomic::AtomicBool;

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
      fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
      }
    }

    let root = Context::new();
    let timer = TimerService::for_context(&root);
    let ran = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let ran_c = Arc::clone(&ran);
    let guard = DropFlag(Arc::clone(&dropped));

    let _h = timer
      .named_timeout_cb("paused-drop", Duration::from_millis(250), ConflictPolicy::Reject, move || {
        let _keep = guard;
        ran_c.store(true, Ordering::SeqCst);
      })
      .expect("register named timeout");
    assert!(timer.pause_named_timer("paused-drop"));

    tokio::time::advance(Duration::from_millis(250)).await;
    yield_rounds(6).await;

    assert!(!ran.load(Ordering::SeqCst), "paused named timeout callback must not execute");
    assert!(dropped.load(Ordering::SeqCst), "paused named timeout callback must be dropped promptly at deadline");
    assert!(timer.get_named_timer("paused-drop").is_none(), "paused named timeout must be removed from registry after deadline");

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn fiber_disposal_immediately_drops_all_callbacks_and_cleans_registry() {
    use crate::common::DropCounter;

    let root = Context::new();
    let timer = TimerService::for_context(&root);
    let dropped = Arc::new(AtomicUsize::new(0));
    let hits = Arc::new(AtomicUsize::new(0));
    let sched = CronSchedule::parse("* * * * * *").unwrap();

    let mk = || {
      let (g, h) = (DropCounter(Arc::clone(&dropped)), Arc::clone(&hits));
      move || {
        let _keep = &g;
        h.fetch_add(1, Ordering::SeqCst);
      }
    };

    let _t = timer.timeout_cb(Duration::from_secs(60), mk());
    let _i = timer.interval_cb(Duration::from_secs(60), mk());
    let _c = timer.cron_cb(&sched, mk());
    let _nt = timer.named_timeout_cb("nt", Duration::from_secs(60), ConflictPolicy::Reject, mk()).unwrap();
    let _ni = timer.named_interval_cb("ni", Duration::from_secs(60), ConflictPolicy::Reject, mk()).unwrap();
    let _nc = timer.named_cron_cb("nc", sched, ConflictPolicy::Reject, mk()).unwrap();

    // Disposing the fiber must cancel, drain, drop all 6 callbacks, and clean the registry before returning (no extra yields).
    root.fiber().dispose().await.unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 6);
    assert!(timer.list_named_timers().is_empty());

    tokio::time::advance(Duration::from_secs(300)).await;
    yield_rounds(4).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn fiber_disposal_drains_in_flight_callback_and_stops_interval_immediately() {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use tokio::sync::oneshot;

    use crate::common::DropCounter;

    let root = Context::new();
    let timer = TimerService::for_context(&root);
    let ticks = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    let cb_done = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
    let entered_tx = Mutex::new(Some(entered_tx));
    let release_rx = Mutex::new(Some(release_rx));

    let (t_c, d_c) = (Arc::clone(&ticks), Arc::clone(&cb_done));
    let guard = DropCounter(Arc::clone(&dropped));
    let _h = timer.interval_cb(Duration::from_millis(1), move || {
      let _keep = &guard;
      if t_c.fetch_add(1, Ordering::SeqCst) == 0 {
        if let Some(tx) = entered_tx.lock().unwrap().take() {
          let _ = tx.send(());
        }
        if let Some(rx) = release_rx.lock().unwrap().take() {
          let _ = rx.recv();
        }
      }
      d_c.store(true, Ordering::SeqCst);
    });

    tokio::time::timeout(Duration::from_secs(5), entered_rx).await.expect("interval callback must start").unwrap();

    let dispose_done = Arc::new(AtomicBool::new(false));
    let (dd_c, root_c) = (Arc::clone(&dispose_done), root.clone());
    let dispose_handle = tokio::spawn(async move {
      root_c.fiber().dispose().await.unwrap();
      dd_c.store(true, Ordering::SeqCst);
    });

    while !timer.is_disposed() {
      tokio::task::yield_now().await;
    }
    yield_rounds(8).await;
    assert!(!cb_done.load(Ordering::SeqCst), "callback must still be blocked in-flight");
    assert!(!dispose_done.load(Ordering::SeqCst), "fiber.dispose() must block until in-flight callback finishes");
    assert!(!dispose_handle.is_finished(), "dispose task must remain pending while callback is in-flight");

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), dispose_handle).await.expect("fiber.dispose() must complete once callback returns").unwrap();

    assert!(cb_done.load(Ordering::SeqCst));
    assert!(dispose_done.load(Ordering::SeqCst));
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
  }

  #[tokio::test(start_paused = true)]
  async fn cancelling_unpolled_timers_does_not_hang_fiber_disposal() {
    let root = Context::new();
    let timer = TimerService::for_context(&root);
    let sched = CronSchedule::parse("* * * * * *").unwrap();

    timer.timeout_cb(Duration::from_secs(10), || {}).dispose();
    timer.interval_cb(Duration::from_secs(10), || {}).dispose();
    timer.cron_cb(&sched, || {}).dispose();
    timer.named_timeout_cb("u-t", Duration::from_secs(10), ConflictPolicy::Reject, || {}).unwrap().dispose();
    let _ = timer.named_interval_cb("u-i", Duration::from_secs(10), ConflictPolicy::Reject, || {}).unwrap();
    assert!(timer.delete_named_timer("u-i"));
    let _ = timer.named_cron_cb("u-c", sched, ConflictPolicy::Reject, || {}).unwrap();
    assert!(timer.delete_named_timer("u-c"));

    tokio::time::timeout(Duration::from_secs(1), root.fiber().dispose()).await.unwrap().unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn scoped_caller_disposal_immediately_frees_named_slot_for_sibling() {
    use crate::common::{DropCounter, scoped_pair};

    let (provider, caller_a, caller_b, _base, scoped_a, scoped_b) = scoped_pair();
    let dropped = Arc::new(AtomicUsize::new(0));
    let guard = DropCounter(Arc::clone(&dropped));

    let _ha = scoped_a
      .named_interval_cb("shared-slot", Duration::from_millis(50), ConflictPolicy::Reject, move || {
        let _keep = &guard;
      })
      .unwrap();

    caller_a.fiber().dispose().await.unwrap();
    assert_eq!(dropped.load(Ordering::SeqCst), 1);

    let hb = scoped_b.named_interval_cb("shared-slot", Duration::from_millis(50), ConflictPolicy::Reject, || {}).expect("sibling must be able to re-register immediately after caller_a disposal");
    hb.dispose();
    provider.fiber().dispose().await.unwrap();
    caller_b.fiber().dispose().await.unwrap();
  }
}
