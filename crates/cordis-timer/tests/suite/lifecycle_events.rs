use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::common::{clock_now_ms, ms, spawn_child_ctx, wait_notified};
use crate::common_async;
use cordis_core::{Context, CoreError, EventOptions};
use cordis_timer::{
  CronSchedule, DrainOutcome, FailurePolicy, JobContext, JobOptions, OverlapPolicy, ScheduleError, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload,
  TimerFailureReason, TimerHandle, TimerKind, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule, TimerService, TimerStartedEvent, TimerStartedPayload,
};
use tokio::sync::{Notify, mpsc};

async fn recv_id(rx: &mut mpsc::UnboundedReceiver<u64>, target: u64, what: &str) {
  common_async::timed(
    async {
      while let Some(id) = rx.recv().await {
        if id == target {
          return;
        }
      }
      panic!("channel closed while waiting for: {what}");
    },
    &format!("timed out waiting for: {what}"),
  )
  .await;
}

#[tokio::test(start_paused = true)]
async fn oneshot_interval_cron_and_schedule_in_emit_full_lifecycle() {
  let root = Context::new();
  let timer = TimerService;

  let started: Arc<Mutex<Vec<TimerStartedPayload>>> = Arc::new(Mutex::new(Vec::new()));
  let completed: Arc<Mutex<Vec<TimerCompletedPayload>>> = Arc::new(Mutex::new(Vec::new()));
  let removed: Arc<Mutex<Vec<TimerRemovedPayload>>> = Arc::new(Mutex::new(Vec::new()));
  let (start_tx, mut start_rx) = mpsc::unbounded_channel::<u64>();
  let (comp_tx, mut comp_rx) = mpsc::unbounded_channel::<u64>();
  let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();

  let s = Arc::clone(&started);
  let _d1 = root.on_default::<TimerStartedEvent, _>(move |p| {
    s.lock().unwrap().push(p.clone());
    let _ = start_tx.send(p.job_id);
    Ok(())
  });
  let c = Arc::clone(&completed);
  let _d2 = root.on_default::<TimerCompletedEvent, _>(move |p| {
    c.lock().unwrap().push(p.clone());
    let _ = comp_tx.send(p.job_id);
    Ok(())
  });
  let r = Arc::clone(&removed);
  let _d3 = root.on_default::<TimerRemovedEvent, _>(move |p| {
    r.lock().unwrap().push(p.clone());
    let _ = rem_tx.send(p.job_id);
    Ok(())
  });

  // 1. after_in (unnamed one-shot)
  let h_after = timer.after_in(&root, ms(50), async {
    tokio::time::sleep(ms(10)).await;
  });
  tokio::time::advance(ms(50)).await;
  recv_id(&mut start_rx, h_after.id(), "after_in started").await;
  tokio::time::advance(ms(10)).await;
  recv_id(&mut rem_rx, h_after.id(), "after_in removed").await;

  // 2. every_in (unnamed interval, manual cancel after 2 runs)
  let h_every = timer.every_in(&root, ms(30), || async {});
  tokio::time::advance(ms(30)).await;
  recv_id(&mut comp_rx, h_every.id(), "every_in run 1").await;
  tokio::time::advance(ms(30)).await;
  recv_id(&mut comp_rx, h_every.id(), "every_in run 2").await;
  h_every.cancel();
  recv_id(&mut rem_rx, h_every.id(), "every_in removed").await;

  // 3. cron_in (every second)
  let cron = CronSchedule::parse("* * * * * *").unwrap();
  let h_cron = timer.cron_in(&root, cron, || async {});
  tokio::time::advance(ms(1_100)).await;
  recv_id(&mut comp_rx, h_cron.id(), "cron_in 1 run").await;
  h_cron.cancel();
  recv_id(&mut rem_rx, h_cron.id(), "cron_in removed").await;

  // 4. schedule_in (named + grouped + max_runs + manual trigger)
  let h_sched = timer
    .schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("sync-job").with_group("sync").with_max_runs(2), || async {
      tokio::time::sleep(ms(5)).await;
    })
    .unwrap();
  assert!(h_sched.trigger());
  recv_id(&mut start_rx, h_sched.id(), "schedule_in manual run started").await;
  tokio::time::advance(ms(5)).await;
  recv_id(&mut comp_rx, h_sched.id(), "schedule_in manual run completed").await;
  tokio::time::advance(ms(100)).await;
  recv_id(&mut start_rx, h_sched.id(), "schedule_in scheduled run started").await;
  tokio::time::advance(ms(5)).await;
  recv_id(&mut rem_rx, h_sched.id(), "schedule_in removed").await;

  // 5. try_schedule_in (one-shot Ok)
  let h_try = timer.try_schedule_in(&root, TimerSchedule::After(ms(20)), JobOptions::new().with_name("try-ok").with_group("io"), || async { Ok::<(), CoreError>(()) }).unwrap();
  tokio::time::advance(ms(20)).await;
  recv_id(&mut rem_rx, h_try.id(), "try_schedule_in removed").await;

  {
    let starts = started.lock().unwrap();
    let comps = completed.lock().unwrap();
    let rems = removed.lock().unwrap();

    // Verify after_in
    let a_start = starts.iter().find(|e| e.job_id == h_after.id()).unwrap();
    assert_eq!(a_start.kind, TimerKind::After);
    assert_eq!(a_start.run_number, 1);
    assert!(!a_start.is_manual_trigger);
    assert!(a_start.name.is_none());
    assert!(a_start.group.is_none());
    let a_comp = comps.iter().find(|e| e.job_id == h_after.id()).unwrap();
    assert!(a_comp.duration >= ms(10));
    assert!(a_comp.timestamp_ms >= a_start.timestamp_ms);
    let a_rem = rems.iter().find(|e| e.job_id == h_after.id()).unwrap();
    assert_eq!(a_rem.reason, TimerRemovalReason::Completed);
    assert_eq!(a_rem.runs, 1);

    // Verify every_in
    let e_starts: Vec<_> = starts.iter().filter(|e| e.job_id == h_every.id()).collect();
    assert_eq!(e_starts.len(), 2);
    assert_eq!(e_starts[0].kind, TimerKind::Every);
    assert_eq!(e_starts[0].run_number, 1);
    assert_eq!(e_starts[1].run_number, 2);
    let e_rem = rems.iter().find(|e| e.job_id == h_every.id()).unwrap();
    assert_eq!(e_rem.reason, TimerRemovalReason::Cancelled);
    assert_eq!(e_rem.runs, 2);

    // Verify cron_in
    let c_start = starts.iter().find(|e| e.job_id == h_cron.id()).unwrap();
    assert_eq!(c_start.kind, TimerKind::Cron);
    assert_eq!(c_start.run_number, 1);

    // Verify schedule_in metadata & manual trigger
    let s_starts: Vec<_> = starts.iter().filter(|e| e.job_id == h_sched.id()).collect();
    assert_eq!(s_starts.len(), 2);
    assert!(s_starts[0].is_manual_trigger);
    assert!(!s_starts[1].is_manual_trigger);
    assert_eq!(s_starts[0].name.as_deref(), Some("sync-job"));
    assert_eq!(s_starts[0].group.as_deref(), Some("sync"));
    let s_rem = rems.iter().find(|e| e.job_id == h_sched.id()).unwrap();
    assert_eq!(s_rem.reason, TimerRemovalReason::MaxRuns);
    assert_eq!(s_rem.runs, 2);
    assert_eq!(s_rem.name.as_deref(), Some("sync-job"));
    assert_eq!(s_rem.group.as_deref(), Some("sync"));

    // Verify try_schedule_in
    let t_rem = rems.iter().find(|e| e.job_id == h_try.id()).unwrap();
    assert_eq!(t_rem.kind, TimerKind::After);
    assert_eq!(t_rem.name.as_deref(), Some("try-ok"));
    assert_eq!(t_rem.group.as_deref(), Some("io"));
    assert_eq!(t_rem.reason, TimerRemovalReason::Completed);
    assert_eq!(t_rem.runs, 1);
  }
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn failure_events_cover_error_panic_and_timeout() {
  let root = Context::new();
  let timer = TimerService;
  let _suppress_err = root.on_error(|_| Ok(()));

  let failed: Arc<Mutex<Vec<TimerFailedPayload>>> = Arc::new(Mutex::new(Vec::new()));
  let removed: Arc<Mutex<Vec<TimerRemovedPayload>>> = Arc::new(Mutex::new(Vec::new()));
  let observed_error_count = Arc::new(AtomicUsize::new(0));
  let (start_tx, mut start_rx) = mpsc::unbounded_channel::<u64>();
  let (fail_tx, mut fail_rx) = mpsc::unbounded_channel::<u64>();
  let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();

  let _d0 = root.on_default::<TimerStartedEvent, _>(move |p| {
    let _ = start_tx.send(p.job_id);
    Ok(())
  });
  let f = Arc::clone(&failed);
  let ec = Arc::clone(&observed_error_count);
  let _d1 = root.on_default::<TimerFailedEvent, _>(move |p| {
    if let Some(h) = TimerService.job(p.job_id) {
      ec.store(h.error_count() as usize, Ordering::SeqCst);
    }
    f.lock().unwrap().push(p.clone());
    let _ = fail_tx.send(p.job_id);
    Ok(())
  });
  let r = Arc::clone(&removed);
  let _d2 = root.on_default::<TimerRemovedEvent, _>(move |p| {
    r.lock().unwrap().push(p.clone());
    let _ = rem_tx.send(p.job_id);
    Ok(())
  });

  // 1. Returned error (repeating with max_consecutive_failures = 2)
  let h_err = timer
    .try_schedule_in(&root, TimerSchedule::Every(ms(20)), JobOptions::new().with_name("err-job").with_max_consecutive_failures(2), || async { Err::<(), CoreError>(CoreError::custom("boom-err")) })
    .unwrap();
  tokio::time::advance(ms(20)).await;
  recv_id(&mut fail_rx, h_err.id(), "err-job failure 1").await;
  tokio::time::advance(ms(20)).await;
  recv_id(&mut rem_rx, h_err.id(), "err-job removed").await;

  // 2. Panic (one-shot)
  let h_panic = timer
    .schedule_in(&root, TimerSchedule::After(ms(15)), JobOptions::new().with_name("panic-job"), || async {
      panic!("kaboom-panic");
    })
    .unwrap();
  tokio::time::advance(ms(15)).await;
  recv_id(&mut rem_rx, h_panic.id(), "panic-job removed").await;

  // 3. Timeout (one-shot with run_timeout)
  let h_timeout = timer
    .schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name("timeout-job").with_run_timeout(ms(25)), || async {
      std::future::pending::<()>().await;
    })
    .unwrap();
  tokio::time::advance(ms(10)).await;
  recv_id(&mut start_rx, h_timeout.id(), "timeout-job started").await;
  tokio::time::advance(ms(25)).await;
  recv_id(&mut rem_rx, h_timeout.id(), "timeout-job removed").await;

  {
    let fails = failed.lock().unwrap();
    let err_fails: Vec<_> = fails.iter().filter(|e| e.job_id == h_err.id()).collect();
    assert_eq!(err_fails.len(), 2);
    assert_eq!(err_fails[0].run_number, 1);
    assert_eq!(err_fails[0].consecutive_failures, 1);
    assert_eq!(err_fails[1].run_number, 2);
    assert_eq!(err_fails[1].consecutive_failures, 2);
    assert!(matches!(&err_fails[0].reason, TimerFailureReason::Error(msg) if msg.contains("boom-err")));
    assert!(observed_error_count.load(Ordering::SeqCst) >= 1);

    let panic_fail = fails.iter().find(|e| e.job_id == h_panic.id()).unwrap();
    assert_eq!(panic_fail.run_number, 1);
    assert_eq!(panic_fail.consecutive_failures, 1);
    assert!(matches!(&panic_fail.reason, TimerFailureReason::Panic(msg) if msg.contains("kaboom-panic")));

    let to_fail = fails.iter().find(|e| e.job_id == h_timeout.id()).unwrap();
    assert_eq!(to_fail.run_number, 1);
    assert_eq!(to_fail.reason, TimerFailureReason::Timeout(ms(25)));
    assert!(to_fail.duration >= ms(25));

    let rems = removed.lock().unwrap();
    for id in [h_err.id(), h_panic.id(), h_timeout.id()] {
      let rem = rems.iter().find(|e| e.job_id == id).unwrap();
      assert_eq!(rem.reason, TimerRemovalReason::FailureStopped);
    }
  }
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn wildcard_stream_wait_for_when_and_priority_ordering() {
  let root = Context::new();
  let timer = TimerService;

  let wildcard_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let priority_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

  let wl = Arc::clone(&wildcard_log);
  let _dw = root
    .on_pattern_default("timer/*", move |ev| {
      let tag = match ev.name {
        "timer/started" => {
          let p = ev.downcast_payload::<TimerStartedPayload>().expect("TimerStartedPayload");
          format!("started:{}", p.name.as_deref().unwrap_or(""))
        }
        "timer/completed" => {
          let p = ev.downcast_payload::<TimerCompletedPayload>().expect("TimerCompletedPayload");
          format!("completed:{}", p.name.as_deref().unwrap_or(""))
        }
        "timer/failed" => {
          let p = ev.downcast_payload::<TimerFailedPayload>().expect("TimerFailedPayload");
          format!("failed:{}", p.name.as_deref().unwrap_or(""))
        }
        "timer/removed" => {
          let p = ev.downcast_payload::<TimerRemovedPayload>().expect("TimerRemovedPayload");
          format!("removed:{}", p.name.as_deref().unwrap_or(""))
        }
        other => other.to_owned(),
      };
      wl.lock().unwrap().push(tag);
      Ok(())
    })
    .unwrap();

  // Lower priority number executes first in EventBus
  let pl1 = Arc::clone(&priority_log);
  let _dp1 = root.on::<TimerStartedEvent, _>(
    move |_| {
      pl1.lock().unwrap().push("p10");
      Ok(())
    },
    EventOptions::default().with_priority(10),
  );
  let pl2 = Arc::clone(&priority_log);
  let _dp2 = root.on::<TimerStartedEvent, _>(
    move |_| {
      pl2.lock().unwrap().push("p-5");
      Ok(())
    },
    EventOptions::default().with_priority(-5),
  );
  let pl3 = Arc::clone(&priority_log);
  let _dp3 = root.on::<TimerStartedEvent, _>(
    move |_| {
      pl3.lock().unwrap().push("p0");
      Ok(())
    },
    EventOptions::default().with_priority(0),
  );

  let wait_other = root.wait_for_when::<TimerRemovedEvent, _>(|p| p.name.as_deref() == Some("other-job"), EventOptions::default(), None);
  let wait_comp = root.wait_for_when::<TimerCompletedEvent, _>(|p| p.name.as_deref() == Some("target-job"), EventOptions::default(), None);
  let wait_fut = root.wait_for_when::<TimerRemovedEvent, _>(|p| p.name.as_deref() == Some("target-job"), EventOptions::default(), None);

  let _other = timer.schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name("other-job"), || async {}).unwrap();
  let target = timer.schedule_in(&root, TimerSchedule::After(ms(25)), JobOptions::new().with_name("target-job"), || async {}).unwrap();

  tokio::time::advance(ms(10)).await;
  let _ = wait_other.await.unwrap();
  tokio::time::advance(ms(15)).await;

  let waited_comp = wait_comp.await.unwrap();
  assert_eq!(waited_comp.job_id, target.id());
  assert_eq!(waited_comp.name.as_deref(), Some("target-job"));
  assert_eq!(waited_comp.run_number, 1);

  let waited = wait_fut.await.unwrap();
  assert_eq!(waited.job_id, target.id());
  assert_eq!(waited.name.as_deref(), Some("target-job"));
  assert_eq!(waited.reason, TimerRemovalReason::Completed);

  assert_eq!(*wildcard_log.lock().unwrap(), vec!["started:other-job", "completed:other-job", "removed:other-job", "started:target-job", "completed:target-job", "removed:target-job"]);
  assert_eq!(*priority_log.lock().unwrap(), vec!["p-5", "p0", "p10", "p-5", "p0", "p10"]);

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn reentrant_listeners_do_not_deadlock() {
  let root = Context::new();
  let timer = TimerService;

  let ran = Arc::new(AtomicUsize::new(0));
  let resched_ran = Arc::new(AtomicUsize::new(0));
  let observed_jobs = Arc::new(AtomicUsize::new(0));
  let trigger_done = Arc::new(Notify::new());
  let reuse1_removed = Arc::new(Notify::new());
  let resched_done = Arc::new(Notify::new());

  let h_pause_target: Arc<Mutex<Option<TimerHandle>>> = Arc::new(Mutex::new(None));
  let h_pause_c = Arc::clone(&h_pause_target);
  let obs_c = Arc::clone(&observed_jobs);

  let _d_start = root.on_default::<TimerStartedEvent, _>(move |p| {
    obs_c.fetch_add(TimerService.jobs().len(), Ordering::SeqCst);
    if p.name.as_deref() == Some("cancel-victim-trigger") {
      assert!(TimerService.cancel_by_name("cancel-victim"));
      if let Some(h) = h_pause_c.lock().unwrap().as_ref() {
        assert!(h.pause());
      }
    }
    Ok(())
  });

  // Re-schedule a job with the exact same name inside TimerRemovedEvent
  let root_c = root.clone();
  let rr = Arc::clone(&resched_ran);
  let r1_rem = Arc::clone(&reuse1_removed);
  let rd = Arc::clone(&resched_done);
  let resched_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let _d_rem = root.on_default::<TimerRemovedEvent, _>(move |p| {
    let _ = TimerService.jobs();
    if p.name.as_deref() == Some("reuse-name") && !resched_once.swap(true, Ordering::SeqCst) {
      assert!(!TimerService.has_job("reuse-name"));
      let rr2 = Arc::clone(&rr);
      let rd2 = Arc::clone(&rd);
      TimerService
        .schedule_in(&root_c, TimerSchedule::After(ms(15)), JobOptions::new().with_name("reuse-name"), move || {
          let (rr3, rd3) = (Arc::clone(&rr2), Arc::clone(&rd2));
          async move {
            rr3.fetch_add(1, Ordering::SeqCst);
            rd3.notify_one();
          }
        })
        .expect("re-scheduling same name in TimerRemovedEvent must succeed without DuplicateName");
      r1_rem.notify_one();
    }
    Ok(())
  });

  let victim = timer.schedule_in(&root, TimerSchedule::After(ms(500)), JobOptions::new().with_name("cancel-victim"), || async {}).unwrap();
  let pausee = timer.every_in(&root, ms(50), || async {});
  *h_pause_target.lock().unwrap() = Some(pausee.clone());

  let ran_c = Arc::clone(&ran);
  let td_c = Arc::clone(&trigger_done);
  let _trigger = timer
    .schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name("cancel-victim-trigger"), move || {
      let (r, td) = (Arc::clone(&ran_c), Arc::clone(&td_c));
      async move {
        r.fetch_add(1, Ordering::SeqCst);
        td.notify_one();
      }
    })
    .unwrap();

  let _reuse = timer.schedule_in(&root, TimerSchedule::After(ms(20)), JobOptions::new().with_name("reuse-name"), || async {}).unwrap();

  tokio::time::advance(ms(10)).await;
  wait_notified(&trigger_done, "cancel-victim-trigger ran").await;
  assert!(victim.is_cancelled());
  assert!(pausee.is_paused());
  assert_eq!(ran.load(Ordering::SeqCst), 1);
  assert!(observed_jobs.load(Ordering::SeqCst) >= 1);

  tokio::time::advance(ms(10)).await; // reuse-name #1 fires and re-schedules #2 for +15ms
  wait_notified(&reuse1_removed, "reuse-name #1 removed").await;
  tokio::time::advance(ms(15)).await; // reuse-name #2 fires
  wait_notified(&resched_done, "re-scheduled job ran").await;
  assert_eq!(resched_ran.load(Ordering::SeqCst), 1);

  pausee.cancel();
  assert!(timer.wait_idle(Some(Duration::from_secs(1))).await);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn listener_error_and_panic_isolation() {
  let root = Context::new();
  let timer = TimerService;
  let _suppress_err = root.on_error(|_| Ok(()));

  // Register panicking and error-returning listeners with higher priority (lower number)
  let _p1 = root.on::<TimerStartedEvent, _>(|_| panic!("started listener panic"), EventOptions::default().with_priority(-10));
  let _e1 = root.on::<TimerCompletedEvent, _>(|_| Err(CoreError::custom("completed listener err")), EventOptions::default().with_priority(-10));
  let _p2 = root.on::<TimerFailedEvent, _>(|_| panic!("failed listener panic"), EventOptions::default().with_priority(-10));
  let _p3 = root.on::<TimerRemovedEvent, _>(|_| panic!("removed listener panic"), EventOptions::default().with_priority(-10));

  // Downstream healthy listeners must still run
  let healthy_starts = Arc::new(AtomicUsize::new(0));
  let healthy_comps = Arc::new(AtomicUsize::new(0));
  let healthy_fails = Arc::new(AtomicUsize::new(0));
  let healthy_rems = Arc::new(AtomicUsize::new(0));
  let (comp_tx, mut comp_rx) = mpsc::unbounded_channel::<u64>();
  let (fail_tx, mut fail_rx) = mpsc::unbounded_channel::<u64>();
  let rem_notify = Arc::new(Notify::new());

  let hs = Arc::clone(&healthy_starts);
  let _h1 = root.on_default::<TimerStartedEvent, _>(move |_| {
    hs.fetch_add(1, Ordering::SeqCst);
    Ok(())
  });
  let hc = Arc::clone(&healthy_comps);
  let _h2 = root.on_default::<TimerCompletedEvent, _>(move |p| {
    hc.fetch_add(1, Ordering::SeqCst);
    let _ = comp_tx.send(p.job_id);
    Ok(())
  });
  let hf = Arc::clone(&healthy_fails);
  let _h3 = root.on_default::<TimerFailedEvent, _>(move |p| {
    hf.fetch_add(1, Ordering::SeqCst);
    let _ = fail_tx.send(p.job_id);
    Ok(())
  });
  let hr = Arc::clone(&healthy_rems);
  let rn = Arc::clone(&rem_notify);
  let _h4 = root.on_default::<TimerRemovedEvent, _>(move |_| {
    hr.fetch_add(1, Ordering::SeqCst);
    rn.notify_one();
    Ok(())
  });

  let call_count = Arc::new(AtomicUsize::new(0));
  let cc = Arc::clone(&call_count);
  let handle = timer
    .try_schedule_in(&root, TimerSchedule::Every(ms(20)), JobOptions::new().with_max_runs(3), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst);
      async move { if n == 1 { Err(CoreError::custom("run 2 failed")) } else { Ok(()) } }
    })
    .unwrap();

  tokio::time::advance(ms(20)).await;
  recv_id(&mut comp_rx, handle.id(), "isolated job run 1").await;
  tokio::time::advance(ms(20)).await;
  recv_id(&mut fail_rx, handle.id(), "isolated job run 2 failed").await;
  tokio::time::advance(ms(20)).await;
  wait_notified(&rem_notify, "isolated job removed").await;

  assert_eq!(handle.runs(), 3);
  assert_eq!(handle.error_count(), 1);
  assert_eq!(handle.consecutive_failures(), 0);
  assert!(!handle.is_active());
  assert_eq!(healthy_starts.load(Ordering::SeqCst), 3);
  assert_eq!(healthy_comps.load(Ordering::SeqCst), 2);
  assert_eq!(healthy_fails.load(Ordering::SeqCst), 1);
  assert_eq!(healthy_rems.load(Ordering::SeqCst), 1);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn removal_emitted_at_most_once_across_all_terminal_paths() {
  let root = Context::new();
  let timer = TimerService;
  let _suppress_err = root.on_error(|_| Ok(()));

  let removals: Arc<Mutex<HashMap<u64, Vec<TimerRemovalReason>>>> = Arc::new(Mutex::new(HashMap::new()));
  let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();
  let rc = Arc::clone(&removals);
  let _dr = root.on_default::<TimerRemovedEvent, _>(move |p| {
    rc.lock().unwrap().entry(p.job_id).or_default().push(p.reason);
    let _ = rem_tx.send(p.job_id);
    Ok(())
  });

  // 1. Normal completion (named & unnamed one-shot)
  let h_norm_unnamed = timer.after_in(&root, ms(10), async {});
  let h_norm_named = timer.schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name("norm-named"), || async {}).unwrap();
  tokio::time::advance(ms(10)).await;
  let mut norm_rem = [false, false];
  while !(norm_rem[0] && norm_rem[1]) {
    let id = tokio::time::timeout(Duration::from_secs(5), rem_rx.recv()).await.expect("timed out waiting for normal removals").expect("rem channel closed");
    if id == h_norm_unnamed.id() {
      norm_rem[0] = true;
    } else if id == h_norm_named.id() {
      norm_rem[1] = true;
    }
  }

  // 2. Manual cancel (waiting + repeated cancel calls)
  let h_cancel_wait = timer.after_in(&root, ms(500), async {});
  h_cancel_wait.cancel();
  h_cancel_wait.cancel();
  recv_id(&mut rem_rx, h_cancel_wait.id(), "h_cancel_wait removed").await;

  // 3. Manual cancel while running
  let cancel_run_started = Arc::new(Notify::new());
  let crs = Arc::clone(&cancel_run_started);
  let h_cancel_run = timer.after_in(&root, ms(10), async move {
    crs.notify_one();
    std::future::pending::<()>().await;
  });
  tokio::time::advance(ms(10)).await;
  wait_notified(&cancel_run_started, "h_cancel_run started").await;
  h_cancel_run.cancel();
  h_cancel_run.cancel();
  recv_id(&mut rem_rx, h_cancel_run.id(), "h_cancel_run removed").await;

  // 4. cancel_by_name and cancel_group
  let h_cancel_name = timer.schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_name("by-name"), || async {}).unwrap();
  assert!(timer.cancel_by_name("by-name"));
  recv_id(&mut rem_rx, h_cancel_name.id(), "h_cancel_name removed").await;
  let h_cancel_grp = timer.schedule_in(&root, TimerSchedule::Every(ms(100)), JobOptions::new().with_group("grp-x"), || async {}).unwrap();
  assert_eq!(timer.cancel_group("grp-x"), 1);
  recv_id(&mut rem_rx, h_cancel_grp.id(), "h_cancel_grp removed").await;

  // 5. Fiber disposal (waiting + running)
  let (child_fiber, child_ctx) = spawn_child_ctx(&root).await;
  let h_fiber_after = timer.after_in(&child_ctx, ms(500), async {});
  let h_fiber_every = timer.every_in(&child_ctx, ms(500), || async {});
  child_fiber.dispose().await.unwrap();
  let mut fiber_rem = [false, false];
  while !(fiber_rem[0] && fiber_rem[1]) {
    let id = tokio::time::timeout(Duration::from_secs(5), rem_rx.recv()).await.expect("timed out waiting for fiber disposal removals").expect("rem channel closed");
    if id == h_fiber_after.id() {
      fiber_rem[0] = true;
    } else if id == h_fiber_every.id() {
      fiber_rem[1] = true;
    }
  }

  // Failed registration on disposed context must NOT emit any removal event
  let before_failed_reg: usize = removals.lock().unwrap().values().map(Vec::len).sum();
  assert_eq!(timer.schedule_in(&child_ctx, TimerSchedule::After(ms(10)), JobOptions::new(), || async {}).unwrap_err(), ScheduleError::InactiveContext);
  assert_eq!(removals.lock().unwrap().values().map(Vec::len).sum::<usize>(), before_failed_reg);

  // 6. Max runs (including AllowAll overlap)
  let h_max = timer.schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_max_runs(2).with_overlap(OverlapPolicy::AllowAll), || async {}).unwrap();
  tokio::time::advance(ms(10)).await;
  tokio::time::advance(ms(10)).await;
  recv_id(&mut rem_rx, h_max.id(), "h_max removed").await;

  // 7. FailurePolicy::StopOnError
  let h_fail_stop = timer
    .try_schedule_in(&root, TimerSchedule::Every(ms(10)), JobOptions::new().with_failure_policy(FailurePolicy::StopOnError), || async { Err::<(), CoreError>(CoreError::custom("stop")) })
    .unwrap();
  tokio::time::advance(ms(10)).await;
  recv_id(&mut rem_rx, h_fail_stop.id(), "h_fail_stop removed").await;

  // 8. Drain (waiting job + in-flight cooperative job)
  let h_drain_wait = timer.after_in(&root, ms(500), async {});
  let inflight_started = Arc::new(Notify::new());
  let isc = Arc::clone(&inflight_started);
  let h_drain_run = timer.every_in_with_context(&root, ms(10), move |jctx: JobContext| {
    let n = Arc::clone(&isc);
    async move {
      n.notify_one();
      jctx.cancelled().await;
    }
  });
  tokio::time::advance(ms(10)).await;
  wait_notified(&inflight_started, "h_drain_run started").await;
  assert_eq!(timer.drain(Some(Duration::from_secs(5))).await, DrainOutcome::Idle);
  let mut drain_rem = [false, false];
  while !(drain_rem[0] && drain_rem[1]) {
    let id = tokio::time::timeout(Duration::from_secs(5), rem_rx.recv()).await.expect("timed out waiting for drain removals").expect("rem channel closed");
    if id == h_drain_wait.id() {
      drain_rem[0] = true;
    } else if id == h_drain_run.id() {
      drain_rem[1] = true;
    }
  }

  let expected = [
    (h_norm_unnamed.id(), TimerRemovalReason::Completed),
    (h_norm_named.id(), TimerRemovalReason::Completed),
    (h_cancel_wait.id(), TimerRemovalReason::Cancelled),
    (h_cancel_run.id(), TimerRemovalReason::Cancelled),
    (h_cancel_name.id(), TimerRemovalReason::Cancelled),
    (h_cancel_grp.id(), TimerRemovalReason::Cancelled),
    (h_fiber_after.id(), TimerRemovalReason::FiberDisposed),
    (h_fiber_every.id(), TimerRemovalReason::FiberDisposed),
    (h_max.id(), TimerRemovalReason::MaxRuns),
    (h_fail_stop.id(), TimerRemovalReason::FailureStopped),
    (h_drain_wait.id(), TimerRemovalReason::Drained),
    (h_drain_run.id(), TimerRemovalReason::Drained),
  ];

  {
    let map = removals.lock().unwrap();
    for (id, reason) in expected {
      let got = map.get(&id).unwrap_or_else(|| panic!("missing removal event for job {id} (expected {reason:?})"));
      assert_eq!(got.as_slice(), &[reason], "job {id} must emit removal exactly once with {reason:?}, got {got:?}");
    }
    assert_eq!(map.len(), expected.len(), "no extra spurious removal events may be emitted");
  }
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[test]
fn job_options_preserves_clone_debug_eq() {
  fn assert_traits<T: Clone + std::fmt::Debug + PartialEq + Eq>() {}
  assert_traits::<JobOptions>();
  let a = JobOptions::new().with_name("a").with_group("g").with_max_runs(3);
  let b = a.clone();
  assert_eq!(a, b);
  assert!(!format!("{a:?}").is_empty());
}

#[tokio::test(start_paused = true)]
async fn defer_eviction_while_allow_all_and_cancel_other_runs_active() {
  let root = Context::new();
  let timer = TimerService;

  let removals: Arc<Mutex<HashMap<u64, Vec<TimerRemovalReason>>>> = Arc::new(Mutex::new(HashMap::new()));
  let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();
  let rc = Arc::clone(&removals);
  let _dr = root.on_default::<TimerRemovedEvent, _>(move |p| {
    rc.lock().unwrap().entry(p.job_id).or_default().push(p.reason);
    let _ = rem_tx.send(p.job_id);
    Ok(())
  });

  for (label, policy) in [("allow-all", OverlapPolicy::AllowAll), ("cancel-other", OverlapPolicy::CancelOther)] {
    // 1. Resume running job past end_at_ms: must stay active and keep unique name until run finishes
    {
      let name = format!("defer-resume-end-{label}");
      let started = Arc::new(Notify::new());
      let gate = Arc::new(Notify::new());
      let (st, gt) = (Arc::clone(&started), Arc::clone(&gate));
      let end_at = clock_now_ms(&root, &timer) + 120;
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), JobOptions::new().with_name(&name).with_overlap(policy).with_end_at_ms(end_at), move || {
          let (st, gt) = (Arc::clone(&st), Arc::clone(&gt));
          async move {
            st.notify_one();
            gt.notified().await;
          }
        })
        .unwrap();
      tokio::time::advance(ms(50)).await;
      wait_notified(&started, "resume-end run start").await;
      assert!(h.pause());
      tokio::time::advance(ms(80)).await;
      assert!(h.resume());
      assert!(h.is_active(), "{label} resume past end_at must stay active while running");
      assert!(h.is_running());
      assert_eq!(h.next_run(), None);
      assert_eq!(timer.schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name(&name), || async {}).unwrap_err(), ScheduleError::DuplicateName);
      while let Ok(id) = rem_rx.try_recv() {
        assert_ne!(id, h.id(), "{label} must not emit TimerRemovedEvent while run is active");
      }
      gate.notify_waiters();
      recv_id(&mut rem_rx, h.id(), "resume-end deferred removal").await;
      assert!(!h.is_active());
      assert!(!h.is_running());
      assert_eq!(removals.lock().unwrap().get(&h.id()).map(Vec::as_slice), Some(&[TimerRemovalReason::Completed][..]));
      let reuse = timer.schedule_in(&root, TimerSchedule::After(ms(100)), JobOptions::new().with_name(&name), || async {}).expect("name released after deferred eviction");
      reuse.cancel();
      recv_id(&mut rem_rx, reuse.id(), "reuse cancel").await;
    }

    // 2. Reschedule running job past end_at_ms: must stay active and keep unique name until run finishes
    {
      let name = format!("defer-resched-end-{label}");
      let started = Arc::new(Notify::new());
      let gate = Arc::new(Notify::new());
      let (st, gt) = (Arc::clone(&started), Arc::clone(&gate));
      let end_at = clock_now_ms(&root, &timer) + 120;
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), JobOptions::new().with_name(&name).with_overlap(policy).with_end_at_ms(end_at), move || {
          let (st, gt) = (Arc::clone(&st), Arc::clone(&gt));
          async move {
            st.notify_one();
            gt.notified().await;
          }
        })
        .unwrap();
      tokio::time::advance(ms(50)).await;
      wait_notified(&started, "resched-end run start").await;
      h.reschedule(TimerSchedule::Every(ms(200))).unwrap();
      assert!(h.is_active(), "{label} reschedule past end_at must stay active while running");
      assert!(h.is_running());
      assert_eq!(h.next_run(), None);
      assert_eq!(timer.schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name(&name), || async {}).unwrap_err(), ScheduleError::DuplicateName);
      while let Ok(id) = rem_rx.try_recv() {
        assert_ne!(id, h.id(), "{label} must not emit TimerRemovedEvent while run is active");
      }
      gate.notify_waiters();
      recv_id(&mut rem_rx, h.id(), "resched-end deferred removal").await;
      assert!(!h.is_active());
      assert!(!h.is_running());
      assert_eq!(removals.lock().unwrap().get(&h.id()).map(Vec::as_slice), Some(&[TimerRemovalReason::Completed][..]));
    }

    // 3. Running job at max_runs resumed/rescheduled: must stay active until run finishes and emit MaxRuns
    {
      let name = format!("defer-max-runs-{label}");
      let started = Arc::new(Notify::new());
      let gate = Arc::new(Notify::new());
      let (st, gt) = (Arc::clone(&started), Arc::clone(&gate));
      let h = timer
        .schedule_in(&root, TimerSchedule::Every(ms(50)), JobOptions::new().with_name(&name).with_overlap(policy).with_max_runs(2), move || {
          let (st, gt) = (Arc::clone(&st), Arc::clone(&gt));
          async move {
            st.notify_one();
            gt.notified().await;
          }
        })
        .unwrap();
      tokio::time::advance(ms(50)).await;
      wait_notified(&started, "max-runs run 1 start").await;
      assert!(h.pause());
      assert!(h.trigger());
      wait_notified(&started, "max-runs run 2 start").await;
      assert!(h.resume());
      assert_eq!(h.reschedule(TimerSchedule::Every(ms(100))), Err(ScheduleError::UnsupportedReschedule));
      assert!(h.is_active(), "{label} at max_runs must stay active while running");
      assert!(h.is_running());
      assert_eq!(timer.schedule_in(&root, TimerSchedule::After(ms(10)), JobOptions::new().with_name(&name), || async {}).unwrap_err(), ScheduleError::DuplicateName);
      while let Ok(id) = rem_rx.try_recv() {
        assert_ne!(id, h.id(), "{label} must not emit TimerRemovedEvent while run is active");
      }
      gate.notify_waiters();
      recv_id(&mut rem_rx, h.id(), "max-runs deferred removal").await;
      assert!(!h.is_active());
      assert!(!h.is_running());
      assert_eq!(removals.lock().unwrap().get(&h.id()).map(Vec::as_slice), Some(&[TimerRemovalReason::MaxRuns][..]));
    }
  }

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cancel_other_chained_max_runs_finishes_without_cancelled_flag() {
  let root = Context::new();
  let timer = TimerService;

  let removals: Arc<Mutex<HashMap<u64, Vec<TimerRemovalReason>>>> = Arc::new(Mutex::new(HashMap::new()));
  let (rem_tx, mut rem_rx) = mpsc::unbounded_channel::<u64>();
  let rc = Arc::clone(&removals);
  let _dr = root.on_default::<TimerRemovedEvent, _>(move |p| {
    rc.lock().unwrap().entry(p.job_id).or_default().push(p.reason);
    let _ = rem_tx.send(p.job_id);
    Ok(())
  });

  let started = Arc::new(Notify::new());
  let gate = Arc::new(Notify::new());
  let run_idx = Arc::new(AtomicUsize::new(0));
  let (st, gt, ri) = (Arc::clone(&started), Arc::clone(&gate), Arc::clone(&run_idx));
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(ms(50)), JobOptions::new().with_overlap(OverlapPolicy::CancelOther).with_cancel_grace_period(ms(500)).with_max_runs(2), move || {
      let (st, gt, n) = (Arc::clone(&st), Arc::clone(&gt), ri.fetch_add(1, Ordering::SeqCst));
      async move {
        st.notify_one();
        if n == 0 {
          gt.notified().await;
        }
      }
    })
    .unwrap();

  // Run 1 starts at t=50ms and blocks on gate.
  tokio::time::advance(ms(50)).await;
  wait_notified(&started, "cancel-other run 1 started").await;
  assert_eq!(h.runs(), 1);

  // Advance to t=100ms so a chained run wakes waiting on run 1, then release run 1 so chained run 2 hits max_runs=2.
  tokio::time::advance(ms(50)).await;
  tokio::task::yield_now().await;
  gate.notify_one();
  wait_notified(&started, "cancel-other chained run 2 started").await;
  recv_id(&mut rem_rx, h.id(), "cancel-other max_runs removal").await;

  assert_eq!(h.runs(), 2);
  assert!(!h.is_active(), "CancelOther max_runs must report !is_active()");
  assert!(!h.is_cancelled(), "CancelOther max_runs must report is_cancelled() == false");
  assert_eq!(removals.lock().unwrap().get(&h.id()).map(Vec::as_slice), Some(&[TimerRemovalReason::MaxRuns][..]));
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}
