use crate::common::{adv_ms, clock_now_ms, recv_msg as recv_tick, yield_until};
use cordis_core::Context;
use cordis_timer::{CronSchedule, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY, ExclusionCalendar, JobOptions, MisfirePolicy, TimerHandle, TimerSchedule, TimerService};
use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::test(start_paused = true)]
async fn at_misfire_threshold_fires_within_window_and_skips_past_window() {
  assert_eq!(DEFAULT_MISFIRE_THRESHOLD, Duration::ZERO);
  assert_eq!(DEFAULT_PRIORITY, 0);

  let (root, timer) = (Context::new(), TimerService);
  let now_ms = clock_now_ms(&root, &timer);
  let threshold = Duration::from_millis(500);

  // 1. 50 ms late with 500 ms misfire_threshold -> executes.
  let (tx_50, mut rx_50) = mpsc::unbounded_channel::<()>();
  let h_50 = timer
    .schedule_in(&root, TimerSchedule::At(now_ms - 50), JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(threshold).with_priority(-5), move || {
      let tx = tx_50.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_50.misfire_threshold(), Some(threshold));
  assert_eq!(h_50.priority(), Some(-5));
  adv_ms(1).await;
  assert_eq!(rx_50.try_recv(), Ok(()), "50 ms late At within 500 ms threshold must fire");
  yield_until(|| !h_50.is_active(), "h_50 completed").await;
  assert_eq!(h_50.runs(), 1);

  // 2. Exact boundary: 500 ms late with 500 ms threshold -> executes.
  let now2_ms = clock_now_ms(&root, &timer);
  let (tx_500, mut rx_500) = mpsc::unbounded_channel::<()>();
  let h_500 = timer
    .schedule_in(&root, TimerSchedule::At(now2_ms - 500), JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(threshold), move || {
      let tx = tx_500.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  adv_ms(1).await;
  assert_eq!(rx_500.try_recv(), Ok(()), "exact boundary 500 ms late At must fire");
  yield_until(|| !h_500.is_active(), "h_500 completed").await;
  assert_eq!(h_500.runs(), 1);

  // 3. 501 ms and 600 ms late with 500 ms threshold -> skipped and evicted immediately.
  for late_ms in [501i64, 600] {
    let now_late = clock_now_ms(&root, &timer);
    let runs = Arc::new(AtomicUsize::new(0));
    let runs_c = Arc::clone(&runs);
    let h_skip = timer
      .schedule_in(&root, TimerSchedule::At(now_late - late_ms), JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(threshold), move || {
        let c = Arc::clone(&runs_c);
        async move {
          c.fetch_add(1, Ordering::Relaxed);
        }
      })
      .unwrap();
    assert!(!h_skip.is_active(), "{late_ms} ms late At must be skipped");
    assert_eq!(h_skip.runs(), 0);
    assert_eq!(runs.load(Ordering::Relaxed), 0);
  }

  // 4. Within misfire_threshold still honors ExclusionCalendar and end_at_ms.
  let now3_ms = clock_now_ms(&root, &timer);
  let cal = Arc::new(ExclusionCalendar::new().exclude_range_ms(now3_ms - 1_000, now3_ms + 2_000).unwrap());
  let (tx_cal, mut rx_cal) = mpsc::unbounded_channel::<()>();
  let h_cal = timer
    .schedule_in(&root, TimerSchedule::At(now3_ms - 50), JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(threshold).with_exclusion_calendar(cal), move || {
      let tx = tx_cal.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_cal.next_run(), Some(now3_ms + 2_000));
  adv_ms(1_999).await;
  assert_eq!(rx_cal.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(rx_cal.try_recv(), Ok(()));
  yield_until(|| !h_cal.is_active(), "calendar-shifted At within threshold completed").await;

  let now4_ms = clock_now_ms(&root, &timer);
  let h_end =
    timer.schedule_in(&root, TimerSchedule::At(now4_ms - 50), JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(threshold).with_end_at_ms(now4_ms - 10), || async {}).unwrap();
  assert!(!h_end.is_active(), "At past end_at_ms must be evicted even within misfire_threshold");
  assert_eq!(h_end.runs(), 0);

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_misfire_threshold_fires_within_window_and_skips_past_window() {
  let (root, timer) = (Context::new(), TimerService);
  let schedule_slow_every = |sleep_first_ms: u64, opts: JobOptions| {
    let (tx, rx) = mpsc::unbounded_channel::<u64>();
    let n = Arc::new(AtomicUsize::new(0));
    let n_cl = Arc::clone(&n);
    let h = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(100)), opts, move || {
        let idx = n_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send(idx as u64);
          if idx == 1 {
            tokio::time::sleep(Duration::from_millis(sleep_first_ms)).await;
          }
        }
      })
      .unwrap();
    (h, rx)
  };

  // 1. 30 ms late (sleep 130 ms on 100 ms period) within 50 ms threshold -> tick 2 fires immediately, tick 3 resumes grid 70 ms later.
  let (h_within, mut rx_within) = schedule_slow_every(130, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(50)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_within, "within tick 1").await, 1);
  adv_ms(130).await;
  assert_eq!(recv_tick(&mut rx_within, "within immediate tick 2").await, 2);
  yield_until(|| !h_within.is_running(), "within tick 2 finish").await;
  adv_ms(69).await;
  assert_eq!(rx_within.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_within, "within grid-aligned tick 3").await, 3);
  h_within.cancel();

  // 2. 60 ms late (sleep 160 ms on 100 ms period) exceeds 50 ms threshold -> tick 2 skipped, next tick fires 40 ms later on grid.
  let (h_past, mut rx_past) = schedule_slow_every(160, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(50)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_past, "past tick 1").await, 1);
  adv_ms(160).await;
  yield_until(|| !h_past.is_running(), "past tick 1 finish").await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty), "60 ms late tick must be skipped");
  adv_ms(39).await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_past, "past grid-aligned tick 2").await, 2);
  h_past.cancel();

  // 3. Within threshold still respects end_at_ms.
  let now_ms = clock_now_ms(&root, &timer);
  let (h_end, mut rx_end) = schedule_slow_every(130, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(50)).with_end_at_ms(now_ms + 200));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_end, "end_at tick 1").await, 1);
  adv_ms(130).await;
  yield_until(|| !h_end.is_active(), "end_at eviction").await;
  assert_eq!(rx_end.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  assert_eq!(h_end.runs(), 1);

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_misfire_threshold_multi_period_overrun_aligns_with_cron() {
  let (root, timer) = (Context::new(), TimerService);
  let schedule_slow_every = |sleep_first_ms: u64, opts: JobOptions| {
    let (tx, rx) = mpsc::unbounded_channel::<u64>();
    let n = Arc::new(AtomicUsize::new(0));
    let n_cl = Arc::clone(&n);
    let h = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(100)), opts, move || {
        let idx = n_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send(idx as u64);
          if idx == 1 {
            tokio::time::sleep(Duration::from_millis(sleep_first_ms)).await;
          }
        }
      })
      .unwrap();
    (h, rx)
  };

  // 1. Overrun 2 periods (sleep 230 ms on 100 ms period, 50 ms threshold):
  // +100 ms slot is 130 ms late (skipped), +200 ms slot is 30 ms late (within 50 ms -> fires immediately),
  // then next tick resumes grid 70 ms later.
  let (h_within, mut rx_within) = schedule_slow_every(230, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(50)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_within, "multi within tick 1").await, 1);
  adv_ms(230).await;
  assert_eq!(recv_tick(&mut rx_within, "multi within immediate tick 2").await, 2);
  yield_until(|| !h_within.is_running(), "multi within tick 2 finish").await;
  assert_eq!(rx_within.try_recv(), Err(mpsc::error::TryRecvError::Empty), "only the eligible slot within threshold should fire");
  adv_ms(69).await;
  assert_eq!(rx_within.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_within, "multi within grid tick 3").await, 3);
  h_within.cancel();

  // 2. Overrun 2 periods outside grace window (sleep 260 ms on 100 ms period, 50 ms threshold):
  // +100 ms slot is 160 ms late, +200 ms slot is 60 ms late -> both skipped, next tick fires 40 ms later on grid.
  let (h_past, mut rx_past) = schedule_slow_every(260, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(50)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_past, "multi past tick 1").await, 1);
  adv_ms(260).await;
  yield_until(|| !h_past.is_running(), "multi past tick 1 finish").await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty), "all missed slots exceed 50 ms threshold");
  adv_ms(39).await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_past, "multi past grid tick 2").await, 2);
  h_past.cancel();

  // 3. Multi-period overrun with threshold > period (sleep 330 ms on 100 ms period, 150 ms threshold):
  // +100 ms slot is 230 ms late (skipped), +200 ms (130 ms late) & +300 ms (30 ms late) both fire immediately,
  // then next tick resumes grid 70 ms later.
  let (h_wide, mut rx_wide) = schedule_slow_every(330, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(150)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_wide, "wide tick 1").await, 1);
  adv_ms(330).await;
  assert_eq!(recv_tick(&mut rx_wide, "wide eligible tick 2").await, 2);
  assert_eq!(recv_tick(&mut rx_wide, "wide eligible tick 3").await, 3);
  yield_until(|| !h_wide.is_running(), "wide tick 3 finish").await;
  assert_eq!(rx_wide.try_recv(), Err(mpsc::error::TryRecvError::Empty), "no extra immediate ticks beyond grace window");
  adv_ms(69).await;
  assert_eq!(rx_wide.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_wide, "wide grid tick 4").await, 4);
  h_wide.cancel();

  // 4. MisfirePolicy::Burst with misfire_threshold still bursts all missed slots (does not skip older ones).
  let (h_burst, mut rx_burst) = schedule_slow_every(230, JobOptions::new().with_misfire(MisfirePolicy::Burst).with_misfire_threshold(Duration::from_millis(50)));
  adv_ms(100).await;
  assert_eq!(recv_tick(&mut rx_burst, "burst tick 1").await, 1);
  adv_ms(230).await;
  assert_eq!(recv_tick(&mut rx_burst, "burst missed tick 2").await, 2);
  assert_eq!(recv_tick(&mut rx_burst, "burst missed tick 3").await, 3);
  yield_until(|| !h_burst.is_running(), "burst tick 3 finish").await;
  assert_eq!(rx_burst.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  h_burst.cancel();

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn cron_misfire_threshold_fires_within_window_and_skips_past_window() {
  let (root, timer) = (Context::new(), TimerService);
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  let schedule_slow_cron = |sleep_first_ms: u64, opts: JobOptions| {
    let (tx, rx) = mpsc::unbounded_channel::<u64>();
    let n = Arc::new(AtomicUsize::new(0));
    let n_cl = Arc::clone(&n);
    let h = timer
      .schedule_in(&root, TimerSchedule::Cron(every_sec.clone()), opts, move || {
        let idx = n_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send(idx as u64);
          if idx == 1 {
            tokio::time::sleep(Duration::from_millis(sleep_first_ms)).await;
          }
        }
      })
      .unwrap();
    (h, rx)
  };
  let advance_to_first = |h: &TimerHandle| {
    let first = h.next_run().expect("cron next_run");
    let now_ms = clock_now_ms(&root, &timer);
    Duration::from_millis(first.saturating_sub(now_ms).max(1) as u64)
  };

  // 1. 200 ms late (sleep 1200 ms on 1s cron) within 500 ms threshold -> tick 2 fires immediately, tick 3 fires 800 ms later.
  let (h_within, mut rx_within) = schedule_slow_cron(1_200, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(500)));
  tokio::time::advance(advance_to_first(&h_within)).await;
  assert_eq!(recv_tick(&mut rx_within, "cron within tick 1").await, 1);
  adv_ms(1_200).await;
  assert_eq!(recv_tick(&mut rx_within, "cron within immediate tick 2").await, 2);
  yield_until(|| !h_within.is_running(), "cron within tick 2 finish").await;
  adv_ms(799).await;
  assert_eq!(rx_within.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_within, "cron within boundary tick 3").await, 3);
  h_within.cancel();

  // 2. 600 ms late (sleep 1600 ms on 1s cron) exceeds 500 ms threshold -> tick 2 skipped, next tick fires 400 ms later.
  let (h_past, mut rx_past) = schedule_slow_cron(1_600, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(500)));
  tokio::time::advance(advance_to_first(&h_past)).await;
  assert_eq!(recv_tick(&mut rx_past, "cron past tick 1").await, 1);
  adv_ms(1_600).await;
  yield_until(|| !h_past.is_running(), "cron past tick 1 finish").await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty), "600 ms late cron tick must be skipped");
  adv_ms(399).await;
  assert_eq!(rx_past.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  adv_ms(1).await;
  assert_eq!(recv_tick(&mut rx_past, "cron past next boundary tick 2").await, 2);
  h_past.cancel();

  // 3. Sleep 2200 ms: +1s tick is 1200 ms late (skipped), +2s tick is 200 ms late (fires once immediately).
  let (h_multi, mut rx_multi) = schedule_slow_cron(2_200, JobOptions::new().with_misfire(MisfirePolicy::Skip).with_misfire_threshold(Duration::from_millis(500)));
  tokio::time::advance(advance_to_first(&h_multi)).await;
  assert_eq!(recv_tick(&mut rx_multi, "cron multi tick 1").await, 1);
  adv_ms(2_200).await;
  assert_eq!(recv_tick(&mut rx_multi, "cron multi recent tick 2").await, 2);
  yield_until(|| !h_multi.is_running(), "cron multi tick 2 finish").await;
  assert_eq!(rx_multi.try_recv(), Err(mpsc::error::TryRecvError::Empty), "only the tick within threshold should fire");
  h_multi.cancel();

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn simultaneous_expirations_dispatch_in_ascending_priority_order() {
  let (root, timer) = (Context::new(), TimerService);
  let order = Arc::new(Mutex::new(Vec::<i32>::new()));

  // Schedule 12 After jobs at the exact same deadline in scrambled priority order (including default None == 0).
  let priorities: &[Option<i32>] = &[Some(50), Some(-10), None, Some(100), Some(-100), Some(5), Some(1), Some(-1), Some(20), Some(-20), Some(10), Some(i32::MIN)];
  for &prio in priorities {
    let order_c = Arc::clone(&order);
    let expected_val = prio.unwrap_or(DEFAULT_PRIORITY);
    let mut opts = JobOptions::new();
    if let Some(p) = prio {
      opts = opts.with_priority(p);
    }
    timer
      .schedule_in(&root, TimerSchedule::After(Duration::from_millis(100)), opts, move || {
        let o = Arc::clone(&order_c);
        async move {
          o.lock().unwrap().push(expected_val);
        }
      })
      .unwrap();
  }

  adv_ms(100).await;
  yield_until(|| timer.active_count() == 0, "all priority After jobs completed").await;
  assert_eq!(*order.lock().unwrap(), vec![i32::MIN, -100, -20, -10, -1, 0, 1, 5, 10, 20, 50, 100]);

  // Verify priority ordering across simultaneous Cron jobs + group cancellation compaction.
  let cron_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();
  let mut handles = Vec::new();
  for (label, prio, group) in [("low", 10, "keep"), ("cancelled-1", -50, "drop"), ("high", -5, "keep"), ("cancelled-2", 0, "drop"), ("default", 0, "keep"), ("critical", -20, "keep")] {
    let o = Arc::clone(&cron_order);
    let mut opts = JobOptions::new().with_group(group).with_max_runs(1);
    if label != "default" {
      opts = opts.with_priority(prio);
    }
    handles.push(
      timer
        .schedule_in(&root, TimerSchedule::Cron(every_sec.clone()), opts, move || {
          let o = Arc::clone(&o);
          async move {
            o.lock().unwrap().push(label);
          }
        })
        .unwrap(),
    );
  }
  assert_eq!(timer.cancel_group("drop"), 2);
  let first = handles[0].next_run().expect("cron next_run");
  let now_ms = clock_now_ms(&root, &timer);
  adv_ms(first.saturating_sub(now_ms).max(1) as u64).await;
  yield_until(|| timer.active_count() == 0, "all priority Cron jobs completed").await;
  assert_eq!(*cron_order.lock().unwrap(), vec!["critical", "high", "default", "low"]);

  // Verify priority ordering for simultaneous Every jobs across multiple ticks and after reschedule.
  let every_order = Arc::new(Mutex::new(Vec::<i32>::new()));
  for prio in [30, -10, 10, -30] {
    let o = Arc::clone(&every_order);
    timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_priority(prio).with_max_runs(2), move || {
        let o = Arc::clone(&o);
        async move {
          o.lock().unwrap().push(prio);
        }
      })
      .unwrap();
  }
  adv_ms(50).await;
  assert_eq!(*every_order.lock().unwrap(), vec![-30, -10, 10, 30]);
  adv_ms(50).await;
  yield_until(|| timer.active_count() == 0, "all priority Every jobs completed").await;
  assert_eq!(*every_order.lock().unwrap(), vec![-30, -10, 10, 30, -30, -10, 10, 30]);

  root.fiber().dispose().await.unwrap();
}
