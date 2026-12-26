#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, CoreError, EffectOutput, ErrorEvent, Service as _};
use cordis_timer::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};
#[cfg(feature = "cron-tz")]
use cordis_timer::{CronTimeZone, DstFoldPolicy, DstGapPolicy, DstPolicy, DstRule, DstTransition, MAX_TIMEZONE_BYTES};
#[cfg(not(target_arch = "wasm32"))]
use cordis_timer::{DrainOutcome, FailurePolicy, JobOptions, MisfirePolicy, ScheduleError, TimerHandle, TimerKind, TimerSchedule, TimerService};
#[cfg(not(target_arch = "wasm32"))]
use tokio::sync::{mpsc, oneshot};

fn utc(year: i64, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> i64 {
  let y = year - i64::from(month <= 2);
  let era = (if y >= 0 { y } else { y - 399 }) / 400;
  let yoe = (y - era * 400) as u64;
  let doy = (153 * (if month > 2 { u64::from(month) - 3 } else { u64::from(month) + 9 }) + 2) / 5 + u64::from(day) - 1;
  let days = era * 146_097 + (yoe * 365 + yoe / 4 - yoe / 100 + doy) as i64 - 719_468;
  days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec)
}

fn upcoming(sched: &CronSchedule, mut after: i64, n: usize) -> Vec<i64> {
  (0..n)
    .map(|_| {
      let next = sched.next_utc_secs_after(after).expect("expected next run");
      after = next;
      next
    })
    .collect()
}

#[test]
fn cron_parsing_presets_names_wildcards_and_next_runs() {
  // 5-field, 6-field, presets, and case-insensitive month/weekday names.
  let every_5m: CronSchedule = "*/5 * * * *".parse().unwrap();
  assert_eq!(every_5m.expression(), "*/5 * * * *");
  assert_eq!(every_5m.to_string(), "*/5 * * * *");
  assert_eq!(upcoming(&every_5m, utc(2026, 3, 15, 10, 2, 30), 2), vec![utc(2026, 3, 15, 10, 5, 0), utc(2026, 3, 15, 10, 10, 0)]);

  let sec_step = CronSchedule::parse("*/15 0 12 * * *").unwrap();
  assert_eq!(sec_step.next_utc_millis_after(utc(2026, 3, 15, 12, 0, 0) * 1000 + 500), Some(utc(2026, 3, 15, 12, 0, 15) * 1000));

  for preset in ["@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly", "@DAILY"] {
    assert!(CronSchedule::parse(preset).is_ok(), "preset {preset} failed");
  }
  assert_eq!(CronSchedule::parse("@hourly").unwrap().next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 1, 0, 0)));

  let named = CronSchedule::parse("0 0 9 * jan-dec sun,MON-fri").unwrap();
  assert_eq!(named.next_utc_secs_after(utc(2026, 6, 1, 8, 59, 59)), Some(utc(2026, 6, 1, 9, 0, 0)));

  // Question mark wildcards.
  let q_dom = CronSchedule::parse("0 0 ? * MON").unwrap();
  assert_eq!(q_dom.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 5, 0, 0, 0)));
  let q_dow = CronSchedule::parse("0 0 15 * ?").unwrap();
  assert_eq!(q_dow.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 15, 0, 0, 0)));
}

#[test]
fn cron_extended_specifiers_vixie_or_leap_years_and_pre_1970() {
  // L, L-N, LW, nW nearest-weekday boundaries, dL, d#n, Vixie OR, leap-year jump, pre-1970, DOW 7.
  let last_day = CronSchedule::parse("0 0 L * *").unwrap();
  assert_eq!(upcoming(&last_day, utc(2024, 1, 30, 0, 0, 0), 3), vec![utc(2024, 1, 31, 0, 0, 0), utc(2024, 2, 29, 0, 0, 0), utc(2024, 3, 31, 0, 0, 0)]);

  for (expr, after, expected) in [
    ("0 0 L-2 * *", utc(2025, 2, 1, 0, 0, 0), utc(2025, 2, 26, 0, 0, 0)),
    ("0 0 LW * *", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),  // Jan 31 2026 is Sat -> Fri 30
    ("0 0 1W * *", utc(2025, 1, 31, 0, 0, 0), utc(2025, 2, 3, 0, 0, 0)),  // Feb 1 2025 is Sat -> Mon 3
    ("0 0 31W * *", utc(2025, 8, 1, 0, 0, 0), utc(2025, 8, 29, 0, 0, 0)), // Aug 31 2025 is Sun -> Fri 29
    ("0 0 * * 5L", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 30, 0, 0, 0)),  // last Friday
    ("0 0 * * 1#3", utc(2026, 1, 1, 0, 0, 0), utc(2026, 1, 19, 0, 0, 0)), // 3rd Monday
    ("0 0 31 2 MON", utc(2026, 2, 1, 0, 0, 0), utc(2026, 2, 2, 0, 0, 0)), // Vixie OR
    ("0 0 29 2 *", utc(2096, 2, 29, 0, 0, 0), utc(2104, 2, 29, 0, 0, 0)), // 8-year leap jump skipping 2100
    ("0 0 29 2 *", utc(1968, 1, 1, 0, 0, 0), utc(1968, 2, 29, 0, 0, 0)),  // pre-1970 negative epoch
    ("0 0 * * 7/2", utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0)),  // DOW 7 with step
  ] {
    assert_eq!(CronSchedule::parse(expr).unwrap().next_utc_secs_after(after), Some(expected), "failed for {expr}");
  }

  // Impossible DOM (Feb 31) rejected when DOW is wildcard; timestamp overflow returns None.
  assert!(CronSchedule::parse("0 0 31 2 *").unwrap_err().to_string().contains("can never occur"));
  assert_eq!(CronSchedule::parse("0 0 29 2 *").unwrap().next_utc_secs_after(i64::MAX), None);
}

#[test]
fn cron_offsets_validation_and_postcard_wire_bounds() {
  // Fixed UTC offset + postcard round-trip.
  let sched = CronSchedule::parse_with_offset("0 9 L-1 * 5L", 9 * 3600).unwrap();
  assert_eq!(sched.utc_offset_secs(), 9 * 3600);
  let wire = postcard::to_allocvec(&sched).unwrap();
  let rt: CronSchedule = postcard::from_bytes(&wire).unwrap();
  assert_eq!(rt, sched);
  assert_eq!(rt.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));

  // Offset bounds.
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS).is_ok());
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS - 1).unwrap_err().to_string().contains("out of range"));
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS + 1).unwrap_err().to_string().contains("out of range"));

  // Invalid expressions & extended tokens.
  for bad in [
    "", "@nope", "* * * *", "* * * * * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5- * * * *", "-2 * * * *", "1-2-3 * * * *", "0 0 L-0 * *", "0 0 L-31 * *", "0 0 32W * *", "0 0 * * 1#0",
    "0 0 * * 1#6", "0 0 * * 1#2#3", "0 0 * * 8L", "1,,2 * * * *", "0 0 30-31 2 *",
  ] {
    let err = CronSchedule::parse(bad).unwrap_err();
    assert!(!err.to_string().is_empty(), "expected descriptive error for {bad:?}");
  }

  // Oversized expression & excessive segments rejected in parse and postcard.
  let oversized = format!("{} * * * *", "0,".repeat(MAX_CRON_EXPR_BYTES));
  assert!(CronSchedule::parse(&oversized).unwrap_err().to_string().contains("exceeds maximum"));
  let too_many_segs = format!("{} * * * *", vec!["0"; MAX_CRON_FIELD_SEGMENTS + 1].join(","));
  assert!(CronSchedule::parse(&too_many_segs).unwrap_err().to_string().contains("too many segments"));

  let bad_wire = postcard::to_allocvec(&(&oversized, 0i32)).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_wire), Err(postcard::Error::SerdeDeCustom));
  let bad_off_wire = postcard::to_allocvec(&("* * * * *", MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_off_wire), Err(postcard::Error::SerdeDeCustom));

  // CronError serde round-trip & length bound.
  let err = CronSchedule::parse("").unwrap_err();
  let err_wire = postcard::to_allocvec(&err).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&err_wire).unwrap(), err);
  let huge_err_wire = postcard::to_allocvec(&"x".repeat(4097)).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&huge_err_wire), Err(postcard::Error::SerdeDeCustom));
}

#[test]
fn cron_wrap_around_ranges_dow7_and_postcard_roundtrip() {
  // Hours wrap-around: 22-02 -> 22, 23, 0, 1, 2.
  let overnight = CronSchedule::parse("0 22-02 * * *").unwrap();
  assert_eq!(
    upcoming(&overnight, utc(2026, 1, 1, 21, 59, 59), 6),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 1, 23, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 1, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );

  // Hours wrap-around with continuous step: 22-04/2 -> 22, 0, 2, 4.
  let overnight_step = CronSchedule::parse("0 22-04/2 * * *").unwrap();
  assert_eq!(
    upcoming(&overnight_step, utc(2026, 1, 1, 21, 59, 59), 5),
    vec![utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 4, 0, 0), utc(2026, 1, 2, 22, 0, 0)]
  );

  // Seconds wrap-around with continuous step: 55-05/5 -> 55, 0, 5.
  let sec_wrap = CronSchedule::parse("55-05/5 * * * * *").unwrap();
  assert_eq!(upcoming(&sec_wrap, utc(2026, 1, 1, 0, 0, 54), 4), vec![utc(2026, 1, 1, 0, 0, 55), utc(2026, 1, 1, 0, 1, 0), utc(2026, 1, 1, 0, 1, 5), utc(2026, 1, 1, 0, 1, 55)]);

  // Minutes descending range: 5-2 -> 5..=59, 0..=2 (skips 3 and 4).
  let min_wrap = CronSchedule::parse("5-2 * * * *").unwrap();
  assert_eq!(upcoming(&min_wrap, utc(2026, 1, 1, 0, 1, 59), 3), vec![utc(2026, 1, 1, 0, 2, 0), utc(2026, 1, 1, 0, 5, 0), utc(2026, 1, 1, 0, 6, 0)]);

  // Day-of-month wrap-around: 28-2 -> 28, 29, 30, 31, 1, 2 (respecting month lengths).
  let dom_wrap = CronSchedule::parse("0 0 28-2 * *").unwrap();
  assert_eq!(upcoming(&dom_wrap, utc(2026, 2, 27, 0, 0, 0), 4), vec![utc(2026, 2, 28, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0), utc(2026, 3, 2, 0, 0, 0), utc(2026, 3, 28, 0, 0, 0)]);

  // Month wrap-around: NOV-FEB -> 11, 12, 1, 2.
  let winter = CronSchedule::parse("0 0 1 NOV-FEB *").unwrap();
  assert_eq!(
    upcoming(&winter, utc(2026, 10, 31, 0, 0, 0), 5),
    vec![utc(2026, 11, 1, 0, 0, 0), utc(2026, 12, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2027, 2, 1, 0, 0, 0), utc(2027, 11, 1, 0, 0, 0)]
  );

  // Weekday wrap-around: FRI-MON (2026-01-02 is Fri, 03 Sat, 04 Sun, 05 Mon).
  let fri_mon = CronSchedule::parse("0 0 * * FRI-MON").unwrap();
  assert_eq!(upcoming(&fri_mon, utc(2026, 1, 1, 0, 0, 0), 5), vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)]);

  // SAT-SUN -> Sat (03), Sun (04), next Sat (10).
  let weekend = CronSchedule::parse("0 0 * * SAT-SUN").unwrap();
  assert_eq!(upcoming(&weekend, utc(2026, 1, 1, 0, 0, 0), 3), vec![utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 10, 0, 0, 0)]);

  // DOW 7 edge cases: 0-7 must match all 7 days; 5-7, FRI-7, and FRI-0 must match Fri, Sat, Sun.
  let all_days = CronSchedule::parse("0 0 * * 0-7").unwrap();
  assert_eq!(upcoming(&all_days, utc(2026, 1, 3, 0, 0, 0), 7), (4..=10).map(|d| utc(2026, 1, d, 0, 0, 0)).collect::<Vec<_>>());
  let fri_7 = CronSchedule::parse("0 0 * * FRI-7").unwrap();
  let five_7 = CronSchedule::parse("0 0 * * 5-7").unwrap();
  let fri_0 = CronSchedule::parse("0 0 * * FRI-0").unwrap();
  let expected_fri_sun = vec![utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 3, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)];
  assert_eq!(upcoming(&fri_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&five_7, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);
  assert_eq!(upcoming(&fri_0, utc(2026, 1, 1, 0, 0, 0), 4), expected_fri_sun);

  // 7-2 -> Sun, Mon, Tue; 7-7 -> Sun only; 1-7/2 matches 1-0/2 (Mon, Wed, Fri, Sun).
  let sun_tue = CronSchedule::parse("0 0 * * 7-2").unwrap();
  assert_eq!(upcoming(&sun_tue, utc(2026, 1, 3, 0, 0, 0), 4), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 5, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let sun_only = CronSchedule::parse("0 0 * * 7-7").unwrap();
  assert_eq!(upcoming(&sun_only, utc(2026, 1, 3, 0, 0, 0), 2), vec![utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]);
  let step_1_7 = CronSchedule::parse("0 0 * * 1-7/2").unwrap();
  let step_1_0 = CronSchedule::parse("0 0 * * 1-0/2").unwrap();
  assert_eq!(upcoming(&step_1_7, utc(2026, 1, 4, 0, 0, 0), 4), upcoming(&step_1_0, utc(2026, 1, 4, 0, 0, 0), 4));

  // Postcard round-trip preserves wrap-around expression and offset.
  let wire_sched = CronSchedule::parse_with_offset("0 22-02 * NOV-FEB FRI-MON", -18_000).unwrap();
  let bytes = postcard::to_allocvec(&wire_sched).unwrap();
  let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
  assert_eq!(decoded, wire_sched);
  assert_eq!(decoded.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), wire_sched.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)));
}

#[cfg(not(target_arch = "wasm32"))]
async fn recv_tick<T>(rx: &mut mpsc::UnboundedReceiver<T>, what: &str) -> T {
  tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap_or_else(|_| panic!("timed out waiting for {what}")).unwrap_or_else(|| panic!("{what} channel closed"))
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_notified(notify: &tokio::sync::Notify, what: &str) {
  tokio::time::timeout(Duration::from_secs(5), notify.notified()).await.unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_notified_wall(notify: &tokio::sync::Notify, what: &str) {
  let deadline = std::time::Instant::now() + Duration::from_secs(5);
  let mut fut = std::pin::pin!(notify.notified());
  std::future::poll_fn(|cx| {
    if std::future::Future::poll(fut.as_mut(), cx).is_ready() {
      return std::task::Poll::Ready(());
    }
    assert!(std::time::Instant::now() < deadline, "timed out waiting for {what}");
    std::task::Poll::Pending
  })
  .await;
}

#[cfg(not(target_arch = "wasm32"))]
async fn recv_oneshot<T>(rx: oneshot::Receiver<T>, what: &str) -> Result<T, oneshot::error::RecvError> {
  tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

#[cfg(not(target_arch = "wasm32"))]
async fn spawn_child_ctx(root: &Context) -> (cordis_core::Fiber, Context) {
  let slot = Arc::new(Mutex::new(None::<Context>));
  let s = Arc::clone(&slot);
  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *s.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  let ctx = slot.lock().unwrap().clone().unwrap();
  (child, ctx)
}

#[cfg(not(target_arch = "wasm32"))]
fn clock_now_ms(root: &Context, timer: &TimerService) -> i64 {
  let probe = timer.after_in(root, Duration::ZERO, async {});
  let now = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  now
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn after_fires_once_handles_zero_delay_cancel_and_disposal() {
  assert_eq!(TimerService::NAME, "std:timer");
  let root = Context::new();
  let timer = TimerService;

  // 1. Normal firing + completed handle stays uncancelled after fiber disposal.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let tx1 = tx.clone();
  let fired = Arc::new(AtomicUsize::new(0));
  let f1 = Arc::clone(&fired);
  let h_done = timer.after_in(&root, Duration::from_millis(50), async move {
    f1.fetch_add(1, Ordering::SeqCst);
    let _ = tx1.send(());
  });
  assert!(h_done.is_active());
  tokio::time::advance(Duration::from_millis(49)).await;
  assert!(rx.try_recv().is_err());
  assert_eq!(fired.load(Ordering::SeqCst), 0);
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "after_in 50ms tick").await;
  assert!(rx.try_recv().is_err());
  assert_eq!(fired.load(Ordering::SeqCst), 1);
  assert!(!h_done.is_active() && !h_done.is_cancelled());

  // 2. Zero duration fires promptly.
  let tx2 = tx.clone();
  let f2 = Arc::clone(&fired);
  let h_zero = timer.after_in(&root, Duration::ZERO, async move {
    f2.fetch_add(1, Ordering::SeqCst);
    let _ = tx2.send(());
  });
  recv_tick(&mut rx, "after_in zero-delay tick").await;
  assert!(rx.try_recv().is_err());
  assert_eq!(fired.load(Ordering::SeqCst), 2);
  assert!(!h_zero.is_active() && !h_zero.is_cancelled());

  // 3. Explicit cancel/dispose drops abort subscription and prevents firing.
  let cancelled_fired = Arc::new(AtomicUsize::new(0));
  let cf = Arc::clone(&cancelled_fired);
  let h_cancel = timer.after_in(&root, Duration::from_millis(100), async move {
    cf.fetch_add(1, Ordering::SeqCst);
    let _ = tx.send(());
  });
  h_cancel.dispose();
  assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
  tokio::time::advance(Duration::from_millis(200)).await;
  assert!(rx.try_recv().is_err());
  assert_eq!(cancelled_fired.load(Ordering::SeqCst), 0);

  // 4. Sleeping timer becomes cancelled on fiber disposal while completed timer stays uncancelled.
  let h_sleep = timer.after_in(&root, Duration::from_secs(10), async {});
  assert!(h_sleep.is_active());
  root.fiber().dispose().await.unwrap();
  assert!(h_sleep.is_cancelled() && !h_sleep.is_active());
  assert!(!h_done.is_cancelled());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn every_repeats_non_overlapping_clamps_zero_and_cancels() {
  let root = Context::new();
  let timer = TimerService;

  // Non-overlapping delay: callback takes 30ms on a 20ms period -> next tick is 20ms AFTER completion.
  let (tick_tx, mut tick_rx) = mpsc::unbounded_channel();
  let (done_tx, mut done_rx) = mpsc::unbounded_channel();
  let ticks = Arc::new(AtomicUsize::new(0));
  let t = Arc::clone(&ticks);
  let h = timer.every_in(&root, Duration::from_millis(20), move || {
    let (t, tick_tx, done_tx) = (Arc::clone(&t), tick_tx.clone(), done_tx.clone());
    async move {
      t.fetch_add(1, Ordering::SeqCst);
      let _ = tick_tx.send(());
      tokio::time::sleep(Duration::from_millis(30)).await;
      let _ = done_tx.send(());
    }
  });
  tokio::time::advance(Duration::from_millis(20)).await;
  recv_tick(&mut tick_rx, "every_in first tick").await;
  assert_eq!(ticks.load(Ordering::SeqCst), 1);
  tokio::time::advance(Duration::from_millis(30)).await; // callback finishes at t=50ms, schedules next at t=70ms
  recv_tick(&mut done_rx, "every_in first callback completion").await;
  assert_eq!(ticks.load(Ordering::SeqCst), 1);
  tokio::time::advance(Duration::from_millis(19)).await;
  assert!(tick_rx.try_recv().is_err());
  assert_eq!(ticks.load(Ordering::SeqCst), 1);
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut tick_rx, "every_in second tick").await;
  assert!(tick_rx.try_recv().is_err());
  assert_eq!(ticks.load(Ordering::SeqCst), 2);
  h.cancel();
  assert!(h.is_cancelled() && !h.is_active());

  // Zero duration clamps to 1ms deterministically under paused clock.
  let (ztick_tx, mut ztick_rx) = mpsc::unbounded_channel();
  let zticks = Arc::new(AtomicUsize::new(0));
  let zt = Arc::clone(&zticks);
  let hz = timer.every_in(&root, Duration::ZERO, move || {
    let (zt, ztick_tx) = (Arc::clone(&zt), ztick_tx.clone());
    async move {
      zt.fetch_add(1, Ordering::SeqCst);
      let _ = ztick_tx.send(());
    }
  });
  for expected in 1..=5usize {
    tokio::time::advance(Duration::from_millis(1)).await;
    recv_tick(&mut ztick_rx, "every_in 1ms clamped tick").await;
    assert!(ztick_rx.try_recv().is_err());
    assert_eq!(zticks.load(Ordering::SeqCst), expected);
  }
  hz.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_in_smoke_and_extreme_duration_max() {
  let root = Context::new();
  let timer = TimerService;
  let h_cron = timer.cron_in(&root, CronSchedule::parse("0 0 0 1 1 *").unwrap(), || async {});
  assert!(h_cron.is_active());
  let hmax = timer.after_in(&root, Duration::MAX, async {});
  tokio::time::advance(Duration::from_secs(1)).await;
  assert!(hmax.is_active());
  hmax.cancel();
  root.fiber().dispose().await.unwrap();
  assert!(h_cron.is_cancelled());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn panic_isolation_and_error_event_reporting() {
  let root = Context::new();
  let timer = TimerService;
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let (err_tx, mut err_rx) = mpsc::unbounded_channel();
  let ec = Arc::clone(&errors);
  let _sub = root.on::<ErrorEvent, _>(
    move |rep| {
      let msg = rep.error.to_string();
      ec.lock().unwrap().push(msg.clone());
      let _ = err_tx.send(msg);
      Ok(())
    },
    cordis_core::EventOptions::default(),
  );

  // 1. after_in panic reports to ErrorEvent without affecting concurrent timer.
  let (ok_tx, mut ok_rx) = mpsc::unbounded_channel();
  let ok_ran = Arc::new(AtomicBool::new(false));
  let okc = Arc::clone(&ok_ran);
  let hp = timer.after_in(&root, Duration::from_millis(10), async { panic!("after boom") });
  let _hok = timer.after_in(&root, Duration::from_millis(10), async move {
    okc.store(true, Ordering::SeqCst);
    let _ = ok_tx.send(());
  });
  tokio::time::advance(Duration::from_millis(10)).await;
  recv_tick(&mut err_rx, "after_in panic report").await;
  recv_tick(&mut ok_rx, "concurrent after_in tick").await;
  assert!(ok_ran.load(Ordering::SeqCst));
  assert!(hp.is_cancelled() && !hp.is_active());

  // 2. every_in survives sync and async panics and continues firing.
  let (succ_tx, mut succ_rx) = mpsc::unbounded_channel();
  let calls = Arc::new(AtomicUsize::new(0));
  let successes = Arc::new(AtomicUsize::new(0));
  let (cc, sc) = (Arc::clone(&calls), Arc::clone(&successes));
  let he = timer.every_in(&root, Duration::from_millis(10), move || {
    let n = cc.fetch_add(1, Ordering::SeqCst);
    if n == 0 {
      panic!("every sync boom");
    }
    let (sc, succ_tx) = (Arc::clone(&sc), succ_tx.clone());
    async move {
      if n == 1 {
        panic!("every async boom");
      }
      sc.fetch_add(1, Ordering::SeqCst);
      let _ = succ_tx.send(());
    }
  });
  for i in 0..4usize {
    tokio::time::advance(Duration::from_millis(10)).await;
    if i < 2 {
      recv_tick(&mut err_rx, "every_in panic report").await;
    } else {
      recv_tick(&mut succ_rx, "every_in success tick").await;
    }
  }
  assert_eq!(calls.load(Ordering::SeqCst), 4);
  assert_eq!(successes.load(Ordering::SeqCst), 2);
  he.cancel();

  let errs = errors.lock().unwrap().clone();
  assert_eq!(errs.len(), 3, "expected 3 panic reports, got {errs:?}");
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn scoped_panic_delivers_to_matching_listener_only() {
  let root = Context::new();
  let timer = TimerService;
  let scope_a = root.with_child_scope();
  let scope_b = root.with_child_scope();

  let errors_a = Arc::new(Mutex::new(Vec::<String>::new()));
  let errors_b = Arc::new(Mutex::new(Vec::<String>::new()));
  let (err_a_tx, mut err_a_rx) = mpsc::unbounded_channel();
  let ea = Arc::clone(&errors_a);
  let eb = Arc::clone(&errors_b);
  let _sub_a = scope_a
    .on_error(move |rep| {
      ea.lock().unwrap().push(rep.error.to_string());
      let _ = err_a_tx.send(());
      Ok(())
    })
    .unwrap();
  let _sub_b = scope_b
    .on_error(move |rep| {
      eb.lock().unwrap().push(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  let hp = timer.after_in(&scope_a, Duration::from_millis(10), async {
    panic!("scoped-a-boom");
  });
  tokio::time::advance(Duration::from_millis(10)).await;
  recv_tick(&mut err_a_rx, "scope_a panic delivery").await;

  assert!(hp.is_cancelled() && !hp.is_active());
  let got_a = errors_a.lock().unwrap().clone();
  let got_b = errors_b.lock().unwrap().clone();
  assert_eq!(got_a.len(), 1, "expected matching scope listener to receive panic, got {got_a:?}");
  assert!(got_a[0].contains("timer after panicked: scoped-a-boom"), "unexpected error message: {}", got_a[0]);
  assert!(got_b.is_empty(), "unrelated sibling scope listener must not receive panic, got {got_b:?}");

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn isolated_scope_panic_falls_back_to_stderr_when_only_sibling_listens() {
  const PROBE_ENV: &str = "CORDIS_TIMER_STDERR_FALLBACK_PROBE";
  const PANIC_MSG: &str = "isolated-sibling-stderr-probe";

  if std::env::var_os(PROBE_ENV).is_some() {
    let root = Context::new();
    let timer = TimerService;
    let sibling_scope = root.with_child_scope();
    let timer_scope = root.with_child_scope();

    let sibling_errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let se = Arc::clone(&sibling_errors);
    let _sub = sibling_scope
      .on_error(move |rep| {
        se.lock().unwrap().push(rep.error.to_string());
        Ok(())
      })
      .unwrap();

    // Root-wide listener count is non-zero because of the sibling scope,
    // even though timer_scope itself has zero matching listeners.
    assert!(timer_scope.has_hooks_of::<ErrorEvent>());

    let (done_tx, done_rx) = oneshot::channel::<()>();
    let hp = timer.after_in(&timer_scope, Duration::from_millis(10), async move {
      let _drop_on_unwind = done_tx;
      panic!("{PANIC_MSG}");
    });
    tokio::time::advance(Duration::from_millis(10)).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await.expect("panicking timer must unwind");

    assert!(hp.is_cancelled() && !hp.is_active());
    assert!(sibling_errors.lock().unwrap().is_empty(), "sibling scope listener must not receive timer_scope panic");
    root.fiber().dispose().await.unwrap();
    return;
  }

  let exe = std::env::current_exe().expect("current test binary path");
  let output = std::process::Command::new(exe)
    .args(["--exact", "isolated_scope_panic_falls_back_to_stderr_when_only_sibling_listens", "--nocapture"])
    .env(PROBE_ENV, "1")
    .output()
    .expect("spawn stderr fallback probe subprocess");

  assert!(
    output.status.success(),
    "stderr fallback probe subprocess failed: status={:?}\nstdout={}\nstderr={}",
    output.status,
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(stderr.contains("[cordis] error in "), "expected Context::report_error stderr fallback prefix, got stderr:\n{stderr}");
  assert!(stderr.contains(&format!("timer after panicked: {PANIC_MSG}")), "expected panic message in Context::report_error stderr fallback, got stderr:\n{stderr}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn fiber_scoping_stale_contexts_and_self_disposal_without_deadlock() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Stale generation context rejects scheduling with cancelled handle.
  let ctxs = Arc::new(Mutex::new(Vec::<Context>::new()));
  let cc = Arc::clone(&ctxs);
  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      cc.lock().unwrap().push(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  child.restart().unwrap();
  child.await_active().await.unwrap();
  let (stale_ctx, fresh_ctx) = {
    let g = ctxs.lock().unwrap();
    (g[0].clone(), g[1].clone())
  };

  let h_stale = timer.after_in(&stale_ctx, Duration::from_millis(1), async {});
  assert!(h_stale.is_cancelled() && !h_stale.is_active());

  // 2. Child fiber disposal cancels child timer while root timer stays active.
  let h_child = timer.every_in(&fresh_ctx, Duration::from_millis(50), || async {});
  let h_root = timer.every_in(&root, Duration::from_millis(50), || async {});
  child.dispose().await.unwrap();
  assert!(h_child.is_cancelled() && !h_child.is_active());
  assert!(h_root.is_active());
  h_root.cancel();

  // 3. Self-disposal from inside a timer callback completes without deadlock.
  let dropped = Arc::new(AtomicBool::new(false));
  let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
  let dropped_tx = Arc::new(Mutex::new(Some(dropped_tx)));
  let dc = Arc::clone(&dropped);
  let self_child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      let dc = Arc::clone(&dc);
      let dtx = Arc::clone(&dropped_tx);
      let c = ctx.clone();
      let _: TimerHandle = TimerService.after_in(&ctx, Duration::from_millis(10), async move {
        struct DropFlag(Arc<AtomicBool>, Option<oneshot::Sender<()>>);
        impl Drop for DropFlag {
          fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            if let Some(tx) = self.1.take() {
              let _ = tx.send(());
            }
          }
        }
        let _flag = DropFlag(dc, dtx.lock().unwrap().take());
        let _ = c.fiber().dispose().await;
      });
      Ok(EffectOutput::None)
    })
    .unwrap();
  self_child.await_active().await.unwrap();
  tokio::time::advance(Duration::from_millis(10)).await;
  tokio::time::timeout(Duration::from_secs(5), dropped_rx).await.expect("self-disposing timer must unwind").expect("drop signal");
  self_child.dispose().await.unwrap();
  assert!(dropped.load(Ordering::SeqCst), "self-disposing timer callback must unwind/drop without deadlock");
  assert_eq!(self_child.state(), cordis_core::FiberState::Disposed);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn cancel_state_concurrent_cancel_and_finish_races() {
  let root = Context::new();
  let timer = TimerService;
  for _ in 0..64 {
    let gate = Arc::new(std::sync::Barrier::new(2));
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let g_task = Arc::clone(&gate);
    let handle = timer.after_in(&root, Duration::ZERO, async move {
      let _drop_done = done_tx;
      g_task.wait();
    });
    let h_cancel = handle.clone();
    let canceler = std::thread::spawn(move || {
      gate.wait();
      h_cancel.cancel();
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), done_rx).await.expect("raced timer must settle");
    canceler.join().unwrap();
    assert!(!handle.is_active(), "settled handle must never remain active");
    assert!(handle.is_cancelled(), "explicitly cancelled handle must report cancelled");
  }
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn centralized_scheduler_ordering_early_preemption_and_bulk_cancellation() {
  let root = Context::new();
  let timer = TimerService;
  let order = Arc::new(Mutex::new(Vec::<usize>::new()));
  let (tx, mut rx) = mpsc::unbounded_channel();

  // Schedule a far-future timer first, then bulk out-of-order timers to verify heap ordering & Notify preemption.
  let h_far = timer.after_in(&root, Duration::from_secs(3600), async {});
  let mut handles = Vec::new();
  for i in (1..=200usize).rev() {
    let ord = Arc::clone(&order);
    let tx = tx.clone();
    let h = timer.after_in(&root, Duration::from_millis(i as u64), async move {
      ord.lock().unwrap().push(i);
      let _ = tx.send(i);
    });
    handles.push((i, h));
  }
  assert_eq!(timer.active_count(), 201);

  // Cancel all even-numbered timers before they fire.
  for (i, h) in &handles {
    if i % 2 == 0 {
      h.cancel();
    }
  }
  assert_eq!(timer.active_count(), 101);

  // Schedule an earlier 1ms timer AFTER all others and verify immediate preemption.
  let (early_tx, mut early_rx) = mpsc::unbounded_channel();
  let _h_early = timer.after_in(&root, Duration::from_millis(1), async move {
    let _ = early_tx.send(());
  });

  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut early_rx, "preempting 1ms timer").await;
  let first = recv_tick(&mut rx, "first odd timer").await;
  assert_eq!(first, 1);

  tokio::time::advance(Duration::from_millis(200)).await;
  for _ in 1..100 {
    recv_tick(&mut rx, "odd bulk timer").await;
  }
  assert!(rx.try_recv().is_err());

  let expected: Vec<usize> = (1..=200).filter(|i| i % 2 == 1).collect();
  assert_eq!(*order.lock().unwrap(), expected);

  h_far.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_fires_accurately_over_long_interval_without_idle_polling() {
  let root = Context::new();
  let timer = TimerService;
  let (tx, mut rx) = mpsc::unbounded_channel();

  // Every minute on second 0 (> 30s old polling slice).
  let sched = CronSchedule::parse("0 * * * * *").unwrap();
  let h = timer.cron_in(&root, sched, move || {
    let tx = tx.clone();
    async move {
      let _ = tx.send(());
    }
  });

  assert_eq!(h.kind(), Some(TimerKind::Cron));
  assert!(h.is_active() && !h.is_paused() && !h.is_running());
  assert_eq!(h.runs(), 0);
  assert_eq!(h.previous_run(), None);

  let first_next = h.next_run().expect("cron must report next_run");
  let upcoming_three = h.next_runs(3);
  assert_eq!(upcoming_three, vec![first_next, first_next + 60_000, first_next + 120_000]);

  let now_ms = clock_now_ms(&root, &timer);
  let delta_ms = (first_next - now_ms).max(1) as u64;

  if delta_ms > 1 {
    tokio::time::advance(Duration::from_millis(delta_ms - 1)).await;
    assert!(rx.try_recv().is_err());
    assert_eq!(h.runs(), 0);
  }

  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "first minute-boundary cron tick").await;
  assert_eq!(h.runs(), 1);
  assert!(h.previous_run().is_some());
  assert_eq!(h.next_run(), Some(first_next + 60_000));

  tokio::time::advance(Duration::from_millis(59_999)).await;
  assert!(rx.try_recv().is_err());
  assert_eq!(h.runs(), 1);

  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "second minute-boundary cron tick").await;
  assert_eq!(h.runs(), 2);
  assert_eq!(h.next_run(), Some(first_next + 120_000));

  h.cancel();
  assert_eq!(h.next_run(), None);
  assert!(h.next_runs(3).is_empty());
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn pause_resume_and_is_paused_across_timer_kinds() {
  let root = Context::new();
  let timer = TimerService;

  // 1. after_in preserves remaining delay across pause/resume.
  let (after_tx, mut after_rx) = mpsc::unbounded_channel();
  let h_after = timer.after_in(&root, Duration::from_millis(100), async move {
    let _ = after_tx.send(());
  });
  assert!(h_after.next_run().is_some());
  assert_eq!(h_after.next_runs(5).len(), 1);

  tokio::time::advance(Duration::from_millis(40)).await;
  assert!(h_after.pause());
  assert!(!h_after.pause()); // already paused
  assert!(h_after.is_paused() && h_after.is_active());
  assert_eq!(h_after.next_run(), None);
  assert!(h_after.next_runs(2).is_empty());

  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(after_rx.try_recv().is_err());

  assert!(h_after.resume());
  assert!(!h_after.resume()); // already resumed
  assert!(!h_after.is_paused());
  assert!(h_after.next_run().is_some());

  tokio::time::advance(Duration::from_millis(59)).await;
  assert!(after_rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut after_rx, "resumed after_in tick").await;
  assert_eq!(h_after.runs(), 1);
  assert!(!h_after.is_active() && !h_after.is_paused());

  // 2. every_in pauses and resumes without firing while paused.
  let (every_tx, mut every_rx) = mpsc::unbounded_channel();
  let h_every = timer.every_in(&root, Duration::from_millis(50), move || {
    let tx = every_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert_eq!(h_every.next_runs(3).len(), 3);
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut every_rx, "every_in tick before pause").await;
  assert_eq!(h_every.runs(), 1);

  assert!(h_every.pause());
  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(every_rx.try_recv().is_err());
  assert_eq!(h_every.runs(), 1);

  assert!(h_every.resume());
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut every_rx, "every_in tick after resume").await;
  assert_eq!(h_every.runs(), 2);
  h_every.cancel();

  // 3. cron_in skips ticks while paused and resumes on next future schedule instant.
  let (cron_tx, mut cron_rx) = mpsc::unbounded_channel();
  let h_cron = timer.cron_in(&root, CronSchedule::parse("* * * * * *").unwrap(), move || {
    let tx = cron_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert!(h_cron.pause());
  tokio::time::advance(Duration::from_secs(10)).await;
  assert!(cron_rx.try_recv().is_err());
  assert_eq!(h_cron.runs(), 0);

  assert!(h_cron.resume());
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut cron_rx, "resumed cron_in tick").await;
  assert_eq!(h_cron.runs(), 1);
  h_cron.cancel();

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn trigger_fires_on_demand_for_active_and_paused_jobs() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Triggering after_in fires immediately once and finishes without a duplicate delayed firing.
  let (after_tx, mut after_rx) = mpsc::unbounded_channel();
  let h_after = timer.after_in(&root, Duration::from_secs(60), async move {
    let _ = after_tx.send(());
  });
  assert!(h_after.trigger());
  recv_tick(&mut after_rx, "triggered after_in").await;
  assert_eq!(h_after.runs(), 1);
  assert!(h_after.previous_run().is_some());
  assert!(!h_after.is_active() && !h_after.is_cancelled());
  assert!(!h_after.trigger());
  tokio::time::advance(Duration::from_secs(60)).await;
  assert!(after_rx.try_recv().is_err());

  // 2. Triggering a paused every_in runs on demand without unpausing regular ticks.
  let (every_tx, mut every_rx) = mpsc::unbounded_channel();
  let h_every = timer.every_in(&root, Duration::from_millis(100), move || {
    let tx = every_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert!(h_every.pause());
  assert!(h_every.trigger());
  recv_tick(&mut every_rx, "triggered paused every_in").await;
  assert_eq!(h_every.runs(), 1);
  assert!(h_every.is_paused());
  tokio::time::advance(Duration::from_millis(500)).await;
  assert!(every_rx.try_recv().is_err());
  h_every.cancel();

  // 3. Triggering a paused cron_in runs on demand without unpausing.
  let (cron_tx, mut cron_rx) = mpsc::unbounded_channel();
  let h_cron = timer.cron_in(&root, CronSchedule::parse("0 0 * * * *").unwrap(), move || {
    let tx = cron_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert!(h_cron.pause());
  assert!(h_cron.trigger());
  recv_tick(&mut cron_rx, "triggered paused cron_in").await;
  assert_eq!(h_cron.runs(), 1);
  assert!(h_cron.previous_run().is_some());
  assert!(h_cron.is_paused());
  h_cron.cancel();

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn service_job_lookup_listing_and_fiber_scoped_introspection() {
  let root = Context::new();
  let timer = TimerService;

  let (child, child_ctx) = spawn_child_ctx(&root).await;

  let h_root = timer.after_in(&root, Duration::from_secs(30), async {});
  let h_every = timer.every_in(&child_ctx, Duration::from_secs(10), || async {});
  let h_cron = timer.cron_in(&child_ctx, CronSchedule::parse("0 0 * * * *").unwrap(), || async {});

  assert_ne!(h_root.id(), 0);
  assert!(h_root.id() < h_every.id() && h_every.id() < h_cron.id());
  assert_eq!(h_root.kind(), Some(TimerKind::After));
  assert_eq!(h_every.kind(), Some(TimerKind::Every));
  assert_eq!(h_cron.kind(), Some(TimerKind::Cron));

  assert_eq!(timer.active_count(), 3);
  let all_ids: Vec<u64> = timer.jobs().iter().map(TimerHandle::id).collect();
  assert_eq!(all_ids, vec![h_root.id(), h_every.id(), h_cron.id()]);
  assert_eq!(timer.jobs_in(&root).len(), 1);
  assert_eq!(timer.jobs_in(&child_ctx).len(), 2);

  // Lookup by ID and control via looked-up handle.
  assert!(timer.job(0).is_none());
  assert!(timer.job(u64::MAX).is_none());
  let looked_up = timer.job(h_every.id()).expect("job lookup should succeed");
  assert!(looked_up.pause());
  assert!(h_every.is_paused());
  assert!(looked_up.resume());
  assert!(!h_every.is_paused());

  // Child disposal cleans up child-scoped jobs while root job remains.
  child.dispose().await.unwrap();
  assert!(timer.jobs_in(&child_ctx).is_empty());
  assert!(timer.job(h_every.id()).is_none());
  assert!(timer.job(h_cron.id()).is_none());
  assert_eq!(timer.active_count(), 1);
  assert_eq!(timer.job(h_root.id()).map(|h| h.id()), Some(h_root.id()));

  root.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_in_multi_minute_and_multi_hour_virtual_clock_jumps() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Multi-minute cron (every 15 minutes = 900,000 ms): verify boundary precision, cursor advancement, and multi-tick jump.
  const FIFTEEN_MIN_MS: i64 = 15 * 60 * 1000;
  let (min_tx, mut min_rx) = mpsc::unbounded_channel();
  let h_min = timer.cron_in(&root, CronSchedule::parse("0 */15 * * * *").unwrap(), move || {
    let tx = min_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert_eq!(h_min.kind(), Some(TimerKind::Cron));
  assert_eq!(h_min.runs(), 0);
  assert_eq!(h_min.previous_run(), None);

  let first_min = h_min.next_run().expect("15m cron must report next_run");
  assert_eq!(h_min.next_runs(3), vec![first_min, first_min + FIFTEEN_MIN_MS, first_min + 2 * FIFTEEN_MIN_MS]);

  let delta_ms = (first_min - clock_now_ms(&root, &timer)).max(1) as u64;
  if delta_ms > 5 {
    tokio::time::advance(Duration::from_millis(delta_ms - 5)).await;
    assert!(min_rx.try_recv().is_err());
    assert_eq!(h_min.runs(), 0);
  }
  tokio::time::advance(Duration::from_millis(delta_ms.min(5))).await;
  recv_tick(&mut min_rx, "15m cron tick 1").await;
  assert!(min_rx.try_recv().is_err());
  assert_eq!(h_min.runs(), 1);
  assert!(h_min.previous_run().is_some());
  assert_eq!(h_min.next_run(), Some(first_min + FIFTEEN_MIN_MS));

  // Step across 2nd and 3rd 15-minute boundaries, checking no premature or spurious ticks.
  for tick in 2..=3u64 {
    let rem_ms = (h_min.next_run().unwrap() - h_min.previous_run().unwrap()).max(1) as u64;
    tokio::time::advance(Duration::from_millis(rem_ms.saturating_sub(5))).await;
    assert!(min_rx.try_recv().is_err());
    assert_eq!(h_min.runs(), tick - 1);
    tokio::time::advance(Duration::from_millis(5)).await;
    recv_tick(&mut min_rx, "15m cron boundary tick").await;
    assert!(min_rx.try_recv().is_err());
    assert_eq!(h_min.runs(), tick);
    assert_eq!(h_min.next_run(), Some(first_min + tick as i64 * FIFTEEN_MIN_MS));
  }

  // Single 30-minute overshoot jump fires once without bursting and advances cursor strictly past now to +45m.
  tokio::time::advance(Duration::from_secs(30 * 60)).await;
  recv_tick(&mut min_rx, "15m cron overshoot tick 4").await;
  assert!(min_rx.try_recv().is_err());
  assert_eq!(h_min.runs(), 4);
  assert_eq!(h_min.next_run(), Some(first_min + 5 * FIFTEEN_MIN_MS));

  // Next 15-minute tick after overshoot resumes normally with zero missed/spurious ticks.
  tokio::time::advance(Duration::from_millis(FIFTEEN_MIN_MS as u64)).await;
  recv_tick(&mut min_rx, "15m cron post-overshoot tick 5").await;
  assert!(min_rx.try_recv().is_err());
  assert_eq!(h_min.runs(), 5);
  assert_eq!(h_min.next_run(), Some(first_min + 6 * FIFTEEN_MIN_MS));
  h_min.cancel();

  // 2. Multi-hour cron (every 2 hours = 7,200,000 ms): verify multi-hour virtual-clock jumps & cursor advancement.
  const TWO_HOUR_MS: i64 = 2 * 3600 * 1000;
  let (hr_tx, mut hr_rx) = mpsc::unbounded_channel();
  let h_hr = timer.cron_in(&root, CronSchedule::parse("0 0 */2 * * *").unwrap(), move || {
    let tx = hr_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let first_hr = h_hr.next_run().expect("2h cron must report next_run");
  assert_eq!(h_hr.next_runs(3), vec![first_hr, first_hr + TWO_HOUR_MS, first_hr + 2 * TWO_HOUR_MS]);

  // Advance to first 2-hour boundary relative to virtual clock at h_min's 5th tick.
  let hr_delta = (first_hr - h_min.previous_run().unwrap()).max(1) as u64;
  if hr_delta > 5 {
    tokio::time::advance(Duration::from_millis(hr_delta - 5)).await;
    assert!(hr_rx.try_recv().is_err());
    assert_eq!(h_hr.runs(), 0);
  }
  tokio::time::advance(Duration::from_millis(hr_delta.min(5))).await;
  recv_tick(&mut hr_rx, "2h cron tick 1").await;
  assert!(hr_rx.try_recv().is_err());
  assert_eq!(h_hr.runs(), 1);
  assert_eq!(h_hr.next_run(), Some(first_hr + TWO_HOUR_MS));

  for tick in 2..=3u64 {
    let rem_ms = (h_hr.next_run().unwrap() - h_hr.previous_run().unwrap()).max(1) as u64;
    tokio::time::advance(Duration::from_millis(rem_ms.saturating_sub(5))).await;
    assert!(hr_rx.try_recv().is_err());
    assert_eq!(h_hr.runs(), tick - 1);
    tokio::time::advance(Duration::from_millis(5)).await;
    recv_tick(&mut hr_rx, "2h cron boundary tick").await;
    assert!(hr_rx.try_recv().is_err());
    assert_eq!(h_hr.runs(), tick);
    assert_eq!(h_hr.next_run(), Some(first_hr + tick as i64 * TWO_HOUR_MS));
  }

  h_hr.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_in_disposed_context_early_return_and_immediate_cancellation() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Scheduling cron_in on an already-disposed child Context returns an inactive cancelled handle immediately.
  let disposed_slot = Arc::new(Mutex::new(None::<Context>));
  let slot = Arc::clone(&disposed_slot);
  let dead_child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *slot.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  dead_child.await_active().await.unwrap();
  let dead_ctx = disposed_slot.lock().unwrap().clone().unwrap();
  dead_child.dispose().await.unwrap();

  let dead_fired = Arc::new(AtomicUsize::new(0));
  let df = Arc::clone(&dead_fired);
  let h_dead = timer.cron_in(&dead_ctx, CronSchedule::parse("* * * * * *").unwrap(), move || {
    let df = Arc::clone(&df);
    async move {
      df.fetch_add(1, Ordering::SeqCst);
    }
  });
  assert_eq!(h_dead.id(), 0);
  assert_eq!(h_dead.kind(), None);
  assert!(h_dead.is_cancelled() && !h_dead.is_active());
  assert_eq!(h_dead.next_run(), None);
  assert!(h_dead.next_runs(3).is_empty());
  assert_eq!(timer.active_count(), 0);

  tokio::time::advance(Duration::from_secs(5)).await;
  assert_eq!(dead_fired.load(Ordering::SeqCst), 0);

  // 2. Disposing a live Context cancels its scheduled cron jobs immediately without firing again,
  //    while a cron job on the live root Context continues firing normally.
  let live_slot = Arc::new(Mutex::new(None::<Context>));
  let lslot = Arc::clone(&live_slot);
  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *lslot.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  let child_ctx = live_slot.lock().unwrap().clone().unwrap();

  let (child_tx, mut child_rx) = mpsc::unbounded_channel();
  let (pending_tx, mut pending_rx) = mpsc::unbounded_channel();
  let (root_tx, mut root_rx) = mpsc::unbounded_channel();

  let h_child_active = timer.cron_in(&child_ctx, CronSchedule::parse("* * * * * *").unwrap(), move || {
    let tx = child_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let h_root = timer.cron_in(&root, CronSchedule::parse("* * * * * *").unwrap(), move || {
    let tx = root_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });

  // Let the 1-second crons fire once, then register a pending child cron before disposing child_ctx.
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut child_rx, "child cron initial tick").await;
  recv_tick(&mut root_rx, "root cron initial tick").await;
  let h_child_pending = timer.cron_in(&child_ctx, CronSchedule::parse("0 */5 * * * *").unwrap(), move || {
    let tx = pending_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert_eq!(h_child_active.runs(), 1);
  assert_eq!(h_child_pending.runs(), 0);

  child.dispose().await.unwrap();
  assert!(h_child_active.is_cancelled() && !h_child_active.is_active());
  assert!(h_child_pending.is_cancelled() && !h_child_pending.is_active());
  assert_eq!(h_child_active.next_run(), None);
  assert_eq!(h_child_pending.next_run(), None);
  assert!(timer.jobs_in(&child_ctx).is_empty());
  assert!(timer.job(h_child_active.id()).is_none());
  assert!(timer.job(h_child_pending.id()).is_none());
  assert!(h_root.is_active());

  // Advance 10 minutes: disposed child crons must never fire again; root cron keeps firing.
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut root_rx, "root cron tick after child disposal").await;
  tokio::time::advance(Duration::from_secs(10 * 60)).await;
  assert!(child_rx.try_recv().is_err());
  assert!(pending_rx.try_recv().is_err());
  assert_eq!(h_child_active.runs(), 1);
  assert_eq!(h_child_pending.runs(), 0);
  assert!(h_root.runs() >= 2);

  h_root.cancel();
  root.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn cron_in_panic_isolation_reports_errors_and_keeps_scheduler_healthy() {
  let root = Context::new();
  let timer = TimerService;

  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let (err_tx, mut err_rx) = mpsc::unbounded_channel();
  let ec = Arc::clone(&errors);
  let _sub = root
    .on_error(move |rep| {
      let msg = rep.error.to_string();
      ec.lock().unwrap().push(msg.clone());
      let _ = err_tx.send(msg);
      Ok(())
    })
    .unwrap();

  // 1. cron_in (every minute) survives sync and async panics, reports them to Context::report_error, and keeps firing.
  const ONE_MIN_MS: i64 = 60_000;
  let (cron_ok_tx, mut cron_ok_rx) = mpsc::unbounded_channel();
  let cron_calls = Arc::new(AtomicUsize::new(0));
  let cc = Arc::clone(&cron_calls);
  let h_cron = timer.cron_in(&root, CronSchedule::parse("0 * * * * *").unwrap(), move || {
    let n = cc.fetch_add(1, Ordering::SeqCst);
    if n == 0 {
      panic!("cron sync boom");
    }
    let tx = cron_ok_tx.clone();
    async move {
      if n == 1 {
        panic!("cron async boom");
      }
      let _ = tx.send(n);
    }
  });

  // Tick 1: sync panic inside cron_in callback closure.
  let first_cron = h_cron.next_run().expect("cron next_run");
  let first_delta = (first_cron - clock_now_ms(&root, &timer)).max(1) as u64;
  tokio::time::advance(Duration::from_millis(first_delta)).await;
  let err_cron_sync = recv_tick(&mut err_rx, "cron_in sync panic report").await;
  assert!(err_cron_sync.contains("timer cron panicked: cron sync boom"), "unexpected error: {err_cron_sync}");
  tokio::task::yield_now().await;
  assert!(h_cron.is_active() && !h_cron.is_cancelled());
  assert_eq!(h_cron.next_run(), Some(first_cron + ONE_MIN_MS));

  // 2. While cron_in is scheduled 60s out, concurrent panicking after_in & every_in run on the same scheduler.
  let h_after_panic = timer.after_in(&root, Duration::from_millis(50), async {
    panic!("after concurrent boom");
  });
  let every_calls = Arc::new(AtomicUsize::new(0));
  let evc = Arc::clone(&every_calls);
  let (every_ok_tx, mut every_ok_rx) = mpsc::unbounded_channel();
  let h_every_panic = timer.every_in(&root, Duration::from_millis(100), move || {
    let n = evc.fetch_add(1, Ordering::SeqCst);
    let tx = every_ok_tx.clone();
    async move {
      if n == 0 {
        panic!("every concurrent boom");
      }
      let _ = tx.send(n);
    }
  });

  tokio::time::advance(Duration::from_millis(50)).await;
  let err_after = recv_tick(&mut err_rx, "after_in panic report").await;
  assert!(err_after.contains("timer after panicked: after concurrent boom"), "unexpected error: {err_after}");
  assert!(h_after_panic.is_cancelled() && !h_after_panic.is_active());

  tokio::time::advance(Duration::from_millis(50)).await;
  let err_every = recv_tick(&mut err_rx, "every_in panic report").await;
  assert!(err_every.contains("timer every panicked: every concurrent boom"), "unexpected error: {err_every}");
  assert!(h_every_panic.is_active());

  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut every_ok_rx, "every_in recovery tick").await, 1);
  h_every_panic.cancel();

  // Tick 2: async panic inside cron_in future; scheduler must keep cron_in alive and advance cursor.
  tokio::time::advance(Duration::from_millis((ONE_MIN_MS - 200) as u64)).await;
  let err_cron_async = recv_tick(&mut err_rx, "cron_in async panic report").await;
  assert!(err_cron_async.contains("timer cron panicked: cron async boom"), "unexpected error: {err_cron_async}");
  tokio::task::yield_now().await;
  assert!(h_cron.is_active() && !h_cron.is_cancelled());
  assert_eq!(h_cron.next_run(), Some(first_cron + 2 * ONE_MIN_MS));

  // Ticks 3 & 4: healthy subsequent cron ticks succeed cleanly.
  tokio::time::advance(Duration::from_millis(ONE_MIN_MS as u64)).await;
  assert_eq!(recv_tick(&mut cron_ok_rx, "cron_in healthy tick 3").await, 2);
  assert_eq!(h_cron.next_run(), Some(first_cron + 3 * ONE_MIN_MS));

  tokio::time::advance(Duration::from_millis(ONE_MIN_MS as u64)).await;
  assert_eq!(recv_tick(&mut cron_ok_rx, "cron_in healthy tick 4").await, 3);
  assert_eq!(h_cron.runs(), 4);
  assert_eq!(cron_calls.load(Ordering::SeqCst), 4);
  assert_eq!(errors.lock().unwrap().len(), 4);

  h_cron.cancel();
  root.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
async fn wait_for_alive_tasks(metrics: &tokio::runtime::RuntimeMetrics, expected: usize, context: &str) {
  let deadline = std::time::Instant::now() + Duration::from_secs(5);
  while metrics.num_alive_tasks() != expected {
    assert!(std::time::Instant::now() < deadline, "timed out waiting for {context}: expected {expected} alive tasks, got {}", metrics.num_alive_tasks());
    tokio::task::yield_now().await;
  }
}

#[cfg(not(target_arch = "wasm32"))]
async fn yield_until(mut ready: impl FnMut() -> bool, context: &str) {
  const MAX_YIELDS: usize = 1_000_000;
  let deadline = std::time::Instant::now() + Duration::from_secs(5);
  for _ in 0..MAX_YIELDS {
    if ready() {
      return;
    }
    assert!(std::time::Instant::now() < deadline, "timed out waiting for {context}");
    tokio::task::yield_now().await;
  }
  assert!(ready(), "exceeded {MAX_YIELDS} yields waiting for {context}");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multithreaded_driver_exit_never_spawns_duplicate_drivers() {
  let handle = tokio::runtime::Handle::current();
  let metrics = handle.metrics();
  let root = Context::new();
  let timer = TimerService;
  let baseline = metrics.num_alive_tasks();

  const ROUNDS: usize = 60;
  const WORKERS: usize = 4;
  const OPS_PER_WORKER: usize = 8;
  let fired = Arc::new(AtomicUsize::new(0));

  for round in 0..ROUNDS {
    let barrier = Arc::new(tokio::sync::Barrier::new(WORKERS));
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let mut joins = Vec::with_capacity(WORKERS);

    for worker in 0..WORKERS {
      let b = Arc::clone(&barrier);
      let ctx = root.clone();
      let fired = Arc::clone(&fired);
      let tx = done_tx.clone();
      joins.push(tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), b.wait()).await.expect("timed out waiting at worker barrier");
        for i in 0..OPS_PER_WORKER {
          // Interleave schedule+immediate-cancel (forcing idle driver exit) with zero-delay fires.
          let ephemeral = timer.after_in(&ctx, Duration::from_secs(60), async {});
          ephemeral.cancel();

          let f = Arc::clone(&fired);
          let tx_i = tx.clone();
          let _h = timer.after_in(&ctx, Duration::ZERO, async move {
            f.fetch_add(1, Ordering::SeqCst);
            let _ = tx_i.send((worker, i));
          });

          if (round + worker + i) % 3 == 0 {
            let h_rep = timer.every_in(&ctx, Duration::from_secs(60), || async {});
            let _ = h_rep.pause();
            let _ = h_rep.resume();
            h_rep.cancel();
          }
        }
      }));
    }
    drop(done_tx);

    for j in joins {
      tokio::time::timeout(Duration::from_secs(5), j).await.expect("timed out joining worker task").expect("worker task must not panic");
    }
    for _ in 0..(WORKERS * OPS_PER_WORKER) {
      recv_tick(&mut done_rx, "multithreaded zero-delay after_in").await;
    }

    // Hold a single long-lived sentinel job: strictly one driver task may be alive.
    let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});
    assert!(sentinel.is_active());
    assert!(timer.job(sentinel.id()).is_some());
    assert!(timer.wait_idle(Some(Duration::from_secs(5))).await);
    wait_for_alive_tasks(&metrics, baseline + 1, "single driver task with sentinel active").await;
    assert_eq!(timer.active_count(), 1);

    sentinel.cancel();
    assert_eq!(timer.active_count(), 0);
    wait_for_alive_tasks(&metrics, baseline, "driver exit after sentinel cancel").await;
  }

  assert_eq!(fired.load(Ordering::SeqCst), ROUNDS * WORKERS * OPS_PER_WORKER);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
  wait_for_alive_tasks(&metrics, baseline, "clean shutdown with zero leaked drivers").await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multithreaded_driver_exit_never_hides_active_jobs_from_introspection() {
  let rt_handle = tokio::runtime::Handle::current();
  let metrics = rt_handle.metrics();
  let root = Context::new();
  let timer = TimerService;
  let baseline = metrics.num_alive_tasks();

  let stop = Arc::new(AtomicBool::new(false));
  let mut churn_threads = Vec::new();
  for _ in 0..2 {
    let stop = Arc::clone(&stop);
    let ctx = root.clone();
    let h = rt_handle.clone();
    churn_threads.push(std::thread::spawn(move || {
      let _guard = h.enter();
      while !stop.load(Ordering::Acquire) {
        let job = timer.after_in(&ctx, Duration::from_secs(60), async {});
        job.cancel();
        std::thread::yield_now();
      }
    }));
  }

  let mut churn_tasks = Vec::new();
  for _ in 0..2 {
    let stop = Arc::clone(&stop);
    let ctx = root.clone();
    churn_tasks.push(tokio::spawn(async move {
      while !stop.load(Ordering::Acquire) {
        let job = timer.after_in(&ctx, Duration::from_secs(60), async {});
        job.cancel();
        tokio::task::yield_now().await;
      }
    }));
  }

  let cron = CronSchedule::parse("0 0 0 1 1 *").unwrap();
  for _ in 0..300 {
    let h_after = timer.after_in(&root, Duration::from_secs(3600), async {});
    let h_every = timer.every_in(&root, Duration::from_secs(3600), || async {});
    let h_cron = timer.cron_in(&root, cron.clone(), || async {});

    let all_jobs = timer.jobs();
    let fiber_jobs = timer.jobs_in(&root);
    let count = timer.active_count();
    assert!(count >= 3, "expected at least 3 active jobs, got {count}");

    for h in [&h_after, &h_every, &h_cron] {
      assert!(h.is_active(), "newly scheduled job {} must be active", h.id());
      assert!(timer.job(h.id()).is_some(), "active job {} must not be hidden from TimerService::job", h.id());
      assert!(all_jobs.iter().any(|j| j.id() == h.id()), "active job {} must not be hidden from TimerService::jobs", h.id());
      assert!(fiber_jobs.iter().any(|j| j.id() == h.id()), "active job {} must not be hidden from TimerService::jobs_in", h.id());
    }

    h_after.cancel();
    h_every.cancel();
    h_cron.cancel();
    tokio::task::yield_now().await;
  }

  stop.store(true, Ordering::Release);
  for t in churn_threads {
    t.join().expect("churn thread must not panic");
  }
  for task in churn_tasks {
    tokio::time::timeout(Duration::from_secs(5), task).await.expect("timed out joining churn task").expect("churn task must not panic");
  }

  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  assert!(timer.jobs_in(&root).is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after introspection race test").await;
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn trigger_dedup_jobs_in_ordering_active_count_and_concurrent_disposal() {
  let root = Context::new();
  let timer = TimerService;

  // 1. O(1) trigger_queued dedup: duplicate trigger() before driver pops returns false; re-trigger after completion succeeds.
  let (trig_tx, mut trig_rx) = mpsc::unbounded_channel();
  let h_trig = timer.every_in(&root, Duration::from_secs(3600), move || {
    let tx = trig_tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  assert!(h_trig.trigger(), "first manual trigger must be accepted");
  assert!(!h_trig.trigger(), "duplicate queued manual trigger must be rejected");
  recv_tick(&mut trig_rx, "first manual trigger").await;
  // Yield so complete_repeat_job re-arms callback.
  tokio::task::yield_now().await;
  assert!(h_trig.trigger(), "trigger after completion must be accepted again");
  recv_tick(&mut trig_rx, "second manual trigger").await;
  h_trig.cancel();
  assert_eq!(timer.active_count(), 0);

  // 2. jobs_in returns strictly sorted job IDs per fiber and active_count tracks insert/cancel/oneshot accurately.
  let c1_slot = Arc::new(Mutex::new(None::<Context>));
  let c2_slot = Arc::new(Mutex::new(None::<Context>));
  let (c1s, c2s) = (Arc::clone(&c1_slot), Arc::clone(&c2_slot));
  let f1 = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *c1s.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  let f2 = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *c2s.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  f1.await_active().await.unwrap();
  f2.await_active().await.unwrap();
  let ctx1 = c1_slot.lock().unwrap().clone().unwrap();
  let ctx2 = c2_slot.lock().unwrap().clone().unwrap();

  let h1a = timer.after_in(&ctx1, Duration::from_secs(60), async {});
  let h2a = timer.after_in(&ctx2, Duration::from_secs(60), async {});
  let h1b = timer.every_in(&ctx1, Duration::from_secs(60), || async {});
  let (shot_tx, mut shot_rx) = mpsc::unbounded_channel();
  let h1c = timer.after_in(&ctx1, Duration::from_millis(10), async move {
    let _ = shot_tx.send(());
  });
  assert_eq!(timer.active_count(), 4);
  let f1_ids: Vec<u64> = timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect();
  assert_eq!(f1_ids, vec![h1a.id(), h1b.id(), h1c.id()]);
  let f2_ids: Vec<u64> = timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect();
  assert_eq!(f2_ids, vec![h2a.id()]);

  tokio::time::advance(Duration::from_millis(10)).await;
  recv_tick(&mut shot_rx, "oneshot fire").await;
  assert_eq!(timer.active_count(), 3);
  assert_eq!(timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h1a.id(), h1b.id()]);

  // 3. Disposing fiber 1 evicts all its jobs from jobs_in and decrements active_count accurately.
  f1.dispose().await.unwrap();
  assert!(timer.jobs_in(&ctx1).is_empty());
  assert_eq!(timer.active_count(), 1);
  assert_eq!(timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h2a.id()]);

  // 4. Scheduling on already-disposed fiber returns cancelled handle and never bumps active_count.
  let h_dead = timer.after_in(&ctx1, Duration::from_millis(5), async {});
  assert!(h_dead.is_cancelled() && !h_dead.is_active());
  assert_eq!(timer.active_count(), 1);

  f2.dispose().await.unwrap();
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeating_timer_completion_lock_ordering_prevents_trigger_and_resume_races() {
  let root = Context::new();
  let timer = TimerService;
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let completed = Arc::new(AtomicUsize::new(0));

  let (e_cl, r_cl, c_cl) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&completed));
  let handle = timer.every_in(&root, Duration::from_secs(3600), move || {
    let (e, r, c) = (Arc::clone(&e_cl), Arc::clone(&r_cl), Arc::clone(&c_cl));
    async move {
      e.notify_one();
      wait_notified(&r, "repeating timer callback release").await;
      c.fetch_add(1, Ordering::AcqRel);
    }
  });

  // Repeatedly release an in-flight callback while concurrently racing trigger() and pause()/resume()
  // across worker threads to verify FLAG_RUNNING is never cleared before callback restoration.
  let mut expected = 0usize;
  for round in 1..=40 {
    assert!(handle.trigger() || handle.is_running());
    wait_notified(&entered, "repeating timer callback entry").await;
    assert!(handle.is_running());

    let h_race = handle.clone();
    let racer = tokio::spawn(async move {
      for _ in 0..64 {
        if h_race.pause() {
          let _ = h_race.resume();
        }
        tokio::task::yield_now().await;
      }
    });

    expected += 1;
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), racer).await.expect("timed out joining racer task").unwrap();

    // Wait until the round's callback finishes and FLAG_RUNNING is cleared under the lock.
    yield_until(|| completed.load(Ordering::Acquire) >= expected && !handle.is_running(), "repeating timer callback completion and FLAG_RUNNING clear").await;
    assert!(handle.is_active(), "repeating timer must remain active after round {round}");
    // Immediately after !is_running(), callback slot must already be restored so trigger() succeeds.
    assert!(handle.trigger(), "callback slot must be restored when FLAG_RUNNING clears (round {round})");
    wait_notified(&entered, "re-triggered repeating timer callback entry").await;
    tokio::task::yield_now().await;
    assert!(handle.is_running(), "newly triggered invocation must remain marked running (round {round})");
    expected += 1;
    release.notify_one();
    yield_until(|| completed.load(Ordering::Acquire) >= expected && !handle.is_running(), "re-triggered repeating timer callback completion and FLAG_RUNNING clear").await;
  }

  handle.cancel();
  root.fiber().dispose().await.unwrap();
  assert_eq!(timer.active_count(), 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn oneshot_in_flight_visibility_completion_and_pause_rejection() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline = metrics.num_alive_tasks();
  let root = Context::new();
  let timer = TimerService;

  let (_child, child_ctx) = spawn_child_ctx(&root).await;

  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  let handle = timer.after_in(&child_ctx, Duration::from_millis(20), async move {
    e_cl.notify_one();
    wait_notified(&r_cl, "oneshot visibility callback release").await;
  });

  tokio::time::advance(Duration::from_millis(20)).await;
  wait_notified(&entered, "oneshot visibility callback entry").await;

  // While the async callback is running, the one-shot job must remain visible across all service APIs.
  assert!(handle.is_active());
  assert!(handle.is_running());
  assert!(!handle.is_cancelled());
  assert_eq!(timer.active_count(), 1);
  assert!(timer.job(handle.id()).is_some_and(|h| h.id() == handle.id() && h.is_running()));
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![handle.id()]);
  assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![handle.id()]);
  assert!(timer.jobs_in(&root).is_empty());

  // Pausing or re-triggering a running one-shot timer must be rejected.
  assert!(!handle.pause(), "pause() must return false on a running one-shot timer");
  assert!(!handle.is_paused());
  assert!(!handle.trigger(), "trigger() must return false on a running one-shot timer");

  // Normal completion evicts the job and wakes the idle driver to exit cleanly.
  release.notify_one();
  yield_until(|| !handle.is_running(), "oneshot normal completion to clear FLAG_RUNNING").await;

  assert!(!handle.is_active());
  assert!(!handle.is_running());
  assert!(!handle.is_cancelled());
  assert_eq!(handle.runs(), 1);
  assert_eq!(timer.active_count(), 0);
  assert!(timer.job(handle.id()).is_none());
  assert!(timer.jobs().is_empty());
  assert!(timer.jobs_in(&child_ctx).is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot normal completion").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn oneshot_in_flight_panic_and_cancellation_evict_and_wake_driver() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline = metrics.num_alive_tasks();
  let root = Context::new();
  let timer = TimerService;

  let (err_tx, mut err_rx) = mpsc::unbounded_channel();
  let _err_sub = root
    .on_error(move |rep| {
      let _ = err_tx.send(rep.error.to_string());
      Ok(())
    })
    .unwrap();

  // 1. Panicking one-shot callback stays visible while in-flight, then evicts and wakes the driver on panic.
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  let h_panic = timer.after_in(&root, Duration::from_millis(10), async move {
    e_cl.notify_one();
    wait_notified(&r_cl, "oneshot panic callback release").await;
    panic!("oneshot in-flight boom");
  });

  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&entered, "oneshot panic callback entry").await;
  assert!(h_panic.is_active() && h_panic.is_running());
  assert_eq!(timer.active_count(), 1);
  assert!(timer.job(h_panic.id()).is_some());
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_panic.id()]);
  assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_panic.id()]);
  assert!(!h_panic.pause());

  release.notify_one();
  let msg = recv_tick(&mut err_rx, "oneshot panic error event").await;
  assert!(msg.contains("oneshot in-flight boom"), "unexpected panic message: {msg}");
  yield_until(|| !h_panic.is_running(), "oneshot panic to clear FLAG_RUNNING").await;

  assert!(!h_panic.is_active());
  assert!(!h_panic.is_running());
  assert!(h_panic.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  assert!(timer.job(h_panic.id()).is_none());
  assert!(timer.jobs().is_empty());
  assert!(timer.jobs_in(&root).is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot panic").await;

  // 2. Cancelling an in-flight one-shot timer decrements active_count exactly once and preserves sibling jobs.
  let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});
  let entered_cancel = Arc::new(tokio::sync::Notify::new());
  let ec = Arc::clone(&entered_cancel);
  let h_cancel = timer.after_in(&root, Duration::from_millis(10), async move {
    ec.notify_one();
    std::future::pending::<()>().await;
  });

  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&entered_cancel, "oneshot cancel callback entry").await;
  assert!(h_cancel.is_active() && h_cancel.is_running());
  assert_eq!(timer.active_count(), 2);
  assert!(timer.job(h_cancel.id()).is_some());
  assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![sentinel.id(), h_cancel.id()]);
  assert!(!h_cancel.pause());

  h_cancel.cancel();
  assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
  assert_eq!(timer.active_count(), 1);
  assert!(timer.job(h_cancel.id()).is_none());

  yield_until(|| !h_cancel.is_running(), "oneshot cancellation to clear FLAG_RUNNING").await;

  // CallbackExitGuard::drop after cancel must not double-decrement active_count.
  assert_eq!(timer.active_count(), 1);
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![sentinel.id()]);
  assert!(timer.job(sentinel.id()).is_some());

  sentinel.cancel();
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after oneshot cancellation").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn unreachable_cron_under_paused_virtual_time_evicts_and_allows_continued_scheduling() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline = metrics.num_alive_tasks();
  let root = Context::new();
  let timer = TimerService;

  // Establish a scheduler with a paused sentinel so virtual time advancement saturates VirtualClock::now_ms().
  let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});
  assert!(sentinel.pause());
  assert_eq!(timer.active_count(), 1);

  // Advance virtual time far enough that VirtualClock::now_ms() saturates to i64::MAX,
  // making any cron schedule unreachable (next_utc_millis_after returns None).
  tokio::time::advance(Duration::from_secs(10_000_000_000_000_000)).await;

  let cron_fired = Arc::new(AtomicUsize::new(0));
  let cf = Arc::clone(&cron_fired);
  let h_unreachable = timer.cron_in(&root, CronSchedule::parse("0 0 0 29 2 *").unwrap(), move || {
    let cf = Arc::clone(&cf);
    async move {
      cf.fetch_add(1, Ordering::SeqCst);
    }
  });
  assert!(!h_unreachable.is_active(), "unreachable cron must not remain active");
  assert!(!h_unreachable.is_cancelled(), "unreachable cron must finish cleanly rather than report cancelled");
  assert_eq!(h_unreachable.next_run(), None);
  assert!(h_unreachable.next_runs(3).is_empty());
  assert_eq!(timer.active_count(), 1, "only the sentinel job should remain counted");
  assert!(timer.job(h_unreachable.id()).is_none());

  // Cancel sentinel and wait for the driver to exit and remove the saturated scheduler from SCHEDULERS.
  sentinel.cancel();
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after unreachable cron and sentinel cancel").await;

  // Scheduling a new timer on the same runtime must create a fresh Scheduler (with a fresh VirtualClock,
  // not the old saturated one) and fire normally under paused virtual time.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let before_ms = cordis_core::now_epoch_ms() as i64;
  let h_fresh = timer.after_in(&root, Duration::from_millis(250), async move {
    let _ = tx.send(());
  });
  assert!(h_fresh.is_active());
  let next_run = h_fresh.next_run().expect("fresh timer must report next_run");
  assert!(next_run < before_ms + 60_000, "fresh scheduler must have reset VirtualClock instead of reusing leaked saturated scheduler (next_run={next_run}, before_ms={before_ms})");

  tokio::time::advance(Duration::from_millis(250)).await;
  recv_tick(&mut rx, "fresh after_in tick after unreachable cron").await;
  assert_eq!(cron_fired.load(Ordering::SeqCst), 0);
  assert!(!h_fresh.is_active() && !h_fresh.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer completes").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn concurrent_context_disposal_during_registration_prunes_idle_scheduler() {
  let rt_handle = tokio::runtime::Handle::current();
  let metrics = rt_handle.metrics();
  let root = Context::new();
  let timer = TimerService;
  let baseline = metrics.num_alive_tasks();

  let cron = CronSchedule::parse("0 0 0 1 1 *").unwrap();
  for round in 0..80usize {
    let (child, child_ctx) = spawn_child_ctx(&root).await;

    let gate = Arc::new(std::sync::Barrier::new(2));
    let g_reg = Arc::clone(&gate);
    let reg_handle = rt_handle.clone();
    let reg_cron = cron.clone();
    let registrar = std::thread::spawn(move || {
      let _enter = reg_handle.enter();
      g_reg.wait();
      match round % 3 {
        0 => timer.after_in(&child_ctx, Duration::from_secs(3600), async {}),
        1 => timer.every_in(&child_ctx, Duration::from_secs(3600), || async {}),
        _ => timer.cron_in(&child_ctx, reg_cron, || async {}),
      }
    });

    gate.wait();
    child.dispose().await.unwrap();
    let h = registrar.join().expect("registrar thread must not panic");
    assert!(h.is_cancelled() && !h.is_active(), "disposed registration must settle as cancelled (round {round})");
    assert_eq!(timer.active_count(), 0);
    assert!(timer.jobs().is_empty());
    wait_for_alive_tasks(&metrics, baseline, "idle scheduler cleanup after concurrent disposal").await;

    // Advance paused virtual time by 1 hour: if an idle Scheduler leaked in SCHEDULERS during
    // the raced registration, its VirtualClock would carry a +1h lead into the next timer's next_run().
    tokio::time::advance(Duration::from_secs(3600)).await;
    let before_ms = cordis_core::now_epoch_ms() as i64;
    let probe = timer.after_in(&root, Duration::from_secs(1), async {});
    let probe_next = probe.next_run().expect("probe timer must report next_run");
    assert!(probe_next < before_ms + 60_000, "leaked idle scheduler retained stale VirtualClock lead after round {round} (probe_next={probe_next}, before_ms={before_ms})");
    probe.cancel();
    wait_for_alive_tasks(&metrics, baseline, "driver exit after probe cancel").await;
  }

  // Verify continued normal scheduling on the same runtime after concurrent disposal churn.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h_ok = timer.after_in(&root, Duration::from_millis(50), async move {
    let _ = tx.send(());
  });
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut rx, "normal after_in tick after concurrent disposal churn").await;
  assert!(!h_ok.is_active() && !h_ok.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  wait_for_alive_tasks(&metrics, baseline, "driver exit after post-churn normal timer").await;

  root.fiber().dispose().await.unwrap();
}

#[test]
fn cron_boundary_wrap_steps_u32_overflow_and_all_days_wild_fast_path() {
  // 1. Wrap-around stepped ranges (start > end, step > 1) and u32::MAX step saturation.
  let wrap_step_cases: &[(&str, i64, &[i64])] = &[
    ("0 22-02/10 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("0 22-02/5 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("0 22-02/4 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 2, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("58-3/3 * * * *", utc(2026, 1, 1, 0, 57, 59), &[utc(2026, 1, 1, 0, 58, 0), utc(2026, 1, 1, 1, 1, 0), utc(2026, 1, 1, 1, 58, 0)]),
    ("0 0 30-2/2 * *", utc(2026, 1, 29, 0, 0, 0), &[utc(2026, 1, 30, 0, 0, 0), utc(2026, 2, 1, 0, 0, 0), utc(2026, 3, 1, 0, 0, 0), utc(2026, 3, 30, 0, 0, 0)]),
    ("0 0 1 NOV-FEB/2 *", utc(2026, 10, 31, 0, 0, 0), &[utc(2026, 11, 1, 0, 0, 0), utc(2027, 1, 1, 0, 0, 0), utc(2027, 11, 1, 0, 0, 0)]),
    ("0 0 * * FRI-TUE/2", utc(2026, 1, 1, 0, 0, 0), &[utc(2026, 1, 2, 0, 0, 0), utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 9, 0, 0, 0)]),
    ("0 0 * * 7-2/2", utc(2026, 1, 3, 0, 0, 0), &[utc(2026, 1, 4, 0, 0, 0), utc(2026, 1, 6, 0, 0, 0), utc(2026, 1, 11, 0, 0, 0)]),
    ("0 22-02/4294967295 * * *", utc(2026, 1, 1, 21, 59, 59), &[utc(2026, 1, 1, 22, 0, 0), utc(2026, 1, 2, 22, 0, 0)]),
    ("1-5/4294967295 * * * *", utc(2026, 1, 1, 0, 0, 59), &[utc(2026, 1, 1, 0, 1, 0), utc(2026, 1, 1, 1, 1, 0)]),
  ];
  for &(expr, after, expected) in wrap_step_cases {
    let sched = CronSchedule::parse(expr).unwrap_or_else(|e| panic!("expected valid cron {expr:?}: {e}"));
    assert_eq!(upcoming(&sched, after, expected.len()), expected, "wrap-step mismatch for {expr:?}");
  }

  // 2. parse_u32 overflow boundaries: u32::MAX parses (valid step, out-of-range value); u32::MAX + 1 & mul-10 overflow reject as invalid token.
  let max_step = CronSchedule::parse("*/4294967295 * * * *").unwrap();
  assert_eq!(upcoming(&max_step, utc(2026, 1, 1, 0, 0, 0), 2), vec![utc(2026, 1, 1, 1, 0, 0), utc(2026, 1, 1, 2, 0, 0)]);
  let max_val_err = CronSchedule::parse("4294967295 * * * *").unwrap_err().to_string();
  assert!(max_val_err.contains("out of range"), "expected out-of-range error for u32::MAX value, got: {max_val_err}");

  for overflow_expr in ["*/4294967296 * * * *", "4294967296 * * * *", "*/4294967300 * * * *", "*/99999999999 * * * *", "0 0 L-4294967296 * *", "0 0 4294967296W * *", "0 0 * * 1#4294967296"] {
    let err = CronSchedule::parse(overflow_expr).unwrap_err().to_string();
    assert!(err.contains("invalid token"), "expected parse_u32 overflow rejection for {overflow_expr:?}, got: {err}");
  }

  // 3. ALL_DAYS_WILD calendar-free fast path: same-day advances, midnight/leap/year/pre-1970/offset rollovers, overflow None, and non-wildcard parity.
  let fast_path_cases: &[(&str, i32, i64, Option<i64>)] = &[
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 15, 9), Some(utc(2026, 6, 10, 8, 15, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 15, 30), Some(utc(2026, 6, 10, 8, 45, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 8, 45, 30), Some(utc(2026, 6, 10, 20, 15, 10))),
    ("10,30 15,45 8,20 * * *", 0, utc(2026, 6, 10, 20, 45, 30), Some(utc(2026, 6, 11, 8, 15, 10))),
    ("0 0 0 ? 1-12 ?", 0, utc(2024, 2, 28, 23, 59, 59), Some(utc(2024, 2, 29, 0, 0, 0))),
    ("0 0 0 * JAN-DEC ?", 0, utc(2025, 2, 28, 23, 59, 59), Some(utc(2025, 3, 1, 0, 0, 0))),
    ("0 0 0 ? * *", 0, utc(2025, 12, 31, 23, 59, 59), Some(utc(2026, 1, 1, 0, 0, 0))),
    ("0 0 0 * * *", 0, utc(1969, 12, 31, 23, 59, 59), Some(utc(1970, 1, 1, 0, 0, 0))),
    ("0 0 0 * * *", 19_800, utc(2026, 6, 10, 18, 29, 59), Some(utc(2026, 6, 10, 18, 30, 0))),
    ("0 0 0 * * *", -18_000, utc(2026, 6, 11, 4, 59, 59), Some(utc(2026, 6, 11, 5, 0, 0))),
    ("0 0 0 * * *", 0, i64::MAX, None),
    ("0 0 0 * * *", 0, i64::MAX - 10, None),
    ("0 0 0 * * *", 3600, i64::MAX - 3600, None),
  ];
  for &(expr, offset, after, expected) in fast_path_cases {
    let sched = CronSchedule::parse_with_offset(expr, offset).unwrap_or_else(|e| panic!("failed to parse {expr:?}: {e}"));
    assert_eq!(sched.next_utc_secs_after(after), expected, "fast-path mismatch for {expr:?} offset={offset} after={after}");
  }

  // Verify calendar-free fast path matches the full calendar path bit-for-bit on boundary dates.
  let fast = CronSchedule::parse("5 30 23 * * *").unwrap();
  let slow = CronSchedule::parse("5 30 23 1-31 * *").unwrap();
  for probe in [utc(1969, 12, 31, 23, 30, 5), utc(2024, 2, 28, 23, 30, 5), utc(2025, 2, 28, 23, 30, 5), utc(2026, 12, 31, 23, 30, 5)] {
    assert_eq!(fast.next_utc_secs_after(probe), slow.next_utc_secs_after(probe), "fast vs calendar path diverged at {probe}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn sole_unreachable_cron_eviction_wakes_driver_and_prunes_scheduler() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline = metrics.num_alive_tasks();
  let root = Context::new();
  let timer = TimerService;

  // 1. Sole paused cron job becomes unreachable upon resume(): schedule_or_evict must wake the parked driver and prune SCHEDULERS.
  let h_resume = timer.cron_in(&root, CronSchedule::parse("0 0 0 29 2 *").unwrap(), || async {});
  assert!(h_resume.is_active());
  assert_eq!(timer.active_count(), 1);
  wait_for_alive_tasks(&metrics, baseline + 1, "single driver alive for sole cron job").await;

  assert!(h_resume.pause());
  // Advance virtual time far enough to saturate VirtualClock::now_ms() to i64::MAX while the driver is parked.
  tokio::time::advance(Duration::from_secs(10_000_000_000_000_000)).await;
  assert!(h_resume.resume());

  assert!(!h_resume.is_active() && !h_resume.is_cancelled(), "unreachable cron must finish cleanly on resume");
  assert_eq!(h_resume.next_run(), None);
  assert_eq!(timer.active_count(), 0);
  assert!(timer.job(h_resume.id()).is_none());
  assert!(timer.jobs().is_empty());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after sole unreachable cron eviction on resume").await;

  // Confirm the empty saturated Scheduler was removed from SCHEDULERS by verifying a fresh VirtualClock on the next timer.
  let before_ms = cordis_core::now_epoch_ms() as i64;
  let (tx1, mut rx1) = mpsc::unbounded_channel();
  let h_fresh1 = timer.after_in(&root, Duration::from_millis(50), async move {
    let _ = tx1.send(());
  });
  let next1 = h_fresh1.next_run().expect("fresh timer must report next_run");
  assert!(next1 < before_ms + 60_000, "leaked saturated Scheduler after resume eviction (next1={next1}, before_ms={before_ms})");
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut rx1, "fresh timer after resume eviction").await;
  wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer 1").await;

  // 2. Sole running cron job becomes unreachable upon callback completion: complete_repeat_job -> schedule_or_evict must also wake and prune.
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e_cl, r_cl) = (Arc::clone(&entered), Arc::clone(&release));
  let h_complete = timer.cron_in(&root, CronSchedule::parse("0 0 0 29 2 *").unwrap(), move || {
    let (e, r) = (Arc::clone(&e_cl), Arc::clone(&r_cl));
    async move {
      e.notify_one();
      wait_notified_wall(&r, "sole unreachable cron callback release").await;
    }
  });
  assert!(h_complete.trigger());
  wait_notified(&entered, "sole unreachable cron callback entry").await;
  assert!(h_complete.is_running());

  tokio::time::advance(Duration::from_secs(10_000_000_000_000_000)).await;
  release.notify_one();
  yield_until(|| !h_complete.is_running(), "sole unreachable cron callback completion").await;

  assert!(!h_complete.is_active() && !h_complete.is_cancelled(), "unreachable cron must finish cleanly on completion");
  assert_eq!(timer.active_count(), 0);
  assert!(timer.job(h_complete.id()).is_none());
  wait_for_alive_tasks(&metrics, baseline, "driver exit after sole unreachable cron eviction on completion").await;

  let before_ms2 = cordis_core::now_epoch_ms() as i64;
  let (tx2, mut rx2) = mpsc::unbounded_channel();
  let h_fresh2 = timer.after_in(&root, Duration::from_millis(50), async move {
    let _ = tx2.send(());
  });
  let next2 = h_fresh2.next_run().expect("fresh timer 2 must report next_run");
  assert!(next2 < before_ms2 + 60_000, "leaked saturated Scheduler after completion eviction (next2={next2}, before_ms2={before_ms2})");
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut rx2, "fresh timer after completion eviction").await;
  wait_for_alive_tasks(&metrics, baseline, "driver exit after fresh timer 2").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn by_fiber_swap_remove_reindexing_under_out_of_order_cancellation() {
  let root = Context::new();
  let timer = TimerService;

  let child_slot = Arc::new(Mutex::new(None::<Context>));
  let slot = Arc::clone(&child_slot);
  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *slot.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  let child_ctx = child_slot.lock().unwrap().clone().unwrap();

  // Hold an unrelated root sentinel to verify cross-fiber isolation throughout all permutations.
  let root_sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});

  // Table of out-of-order cancellation permutations exercising swap_remove head, middle, tail, and moved-tail re-indexing.
  let permutations: &[(&str, &[usize])] = &[
    ("head-then-swapped-tail", &[0, 4, 1, 3, 2]),
    ("middle-out-swapped-chain", &[2, 4, 0, 3, 1]),
    ("tail-first-no-move", &[4, 3, 2, 1, 0]),
    ("head-first-repeated-swap", &[0, 1, 2, 3, 4]),
    ("alternating-ends", &[0, 4, 3, 1, 2]),
  ];

  for &(label, order) in permutations {
    let handles: Vec<TimerHandle> = (0..5)
      .map(|i| match i % 3 {
        0 => timer.after_in(&child_ctx, Duration::from_secs(3600), async {}),
        1 => timer.every_in(&child_ctx, Duration::from_secs(3600), || async {}),
        _ => timer.cron_in(&child_ctx, CronSchedule::parse("0 0 0 1 1 *").unwrap(), || async {}),
      })
      .collect();
    let mut alive: Vec<u64> = handles.iter().map(TimerHandle::id).collect();
    assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), alive, "{label}: initial jobs_in");
    assert_eq!(timer.active_count(), 6, "{label}: initial active_count");

    for &idx in order {
      let id = handles[idx].id();
      handles[idx].cancel();
      alive.retain(|&x| x != id);
      assert!(timer.job(id).is_none(), "{label}: cancelled job {id} must be evicted");
      assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), alive, "{label}: jobs_in after cancelling idx={idx}");
      assert_eq!(timer.active_count(), 1 + alive.len(), "{label}: active_count after cancelling idx={idx}");
      assert_eq!(timer.jobs_in(&root).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![root_sentinel.id()], "{label}: root sentinel preserved");
    }
    assert!(timer.jobs_in(&child_ctx).is_empty(), "{label}: fiber list must be empty");
  }

  // Re-adding jobs after emptying by_fiber & fiber_subs must re-subscribe so child disposal still cancels them.
  let h_re1 = timer.after_in(&child_ctx, Duration::from_secs(3600), async {});
  let h_re2 = timer.after_in(&child_ctx, Duration::from_secs(3600), async {});
  let h_re3 = timer.after_in(&child_ctx, Duration::from_secs(3600), async {});
  h_re1.cancel(); // swaps h_re3 into slot 0
  assert_eq!(timer.jobs_in(&child_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_re2.id(), h_re3.id()]);

  child.dispose().await.unwrap();
  assert!(h_re2.is_cancelled() && h_re3.is_cancelled(), "re-subscribed fiber must cancel remaining jobs on dispose");
  assert!(timer.jobs_in(&child_ctx).is_empty());
  assert_eq!(timer.active_count(), 1);

  root_sentinel.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn restarted_fiber_preserves_new_generation_timers_and_isolates_jobs_in() {
  let root = Context::new();
  let timer = TimerService;

  type GenRecord = (Context, TimerHandle, TimerHandle);
  let gens = Arc::new(Mutex::new(Vec::<GenRecord>::new()));
  let (tx, mut rx) = mpsc::unbounded_channel::<u64>();
  let (gens_cl, tx_cl) = (Arc::clone(&gens), tx.clone());

  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      let gen_id = ctx.generation();
      let tx_after = tx_cl.clone();
      let tx_every = tx_cl.clone();
      let h_after = TimerService.after_in(&ctx, Duration::from_millis(40), async move {
        let _ = tx_after.send(gen_id * 10 + 1);
      });
      let h_every = TimerService.every_in(&ctx, Duration::from_millis(60), move || {
        let tx = tx_every.clone();
        async move {
          let _ = tx.send(gen_id * 10 + 2);
        }
      });
      gens_cl.lock().unwrap().push((ctx, h_after, h_every));
      Ok(EffectOutput::None)
    })
    .unwrap();

  child.await_active().await.unwrap();
  let (ctx1, h1_after, h1_every) = gens.lock().unwrap()[0].clone();
  assert!(h1_after.is_active() && h1_every.is_active());
  assert_eq!(timer.jobs_in(&ctx1).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h1_after.id(), h1_every.id()]);

  // Restart the fiber to generation 2 before generation 1's timers fire.
  child.restart().unwrap();
  child.await_active().await.unwrap();
  let (ctx2, h2_after, h2_every) = gens.lock().unwrap()[1].clone();
  assert_ne!(ctx1.generation(), ctx2.generation());

  // Old generation's timers are cancelled and absent from jobs_in(&ctx1).
  assert!(h1_after.is_cancelled() && !h1_after.is_active());
  assert!(h1_every.is_cancelled() && !h1_every.is_active());
  assert!(timer.jobs_in(&ctx1).is_empty(), "stale generation context must not observe restarted fiber's live timers");

  // New generation's timers are active, visible in jobs_in(&ctx2), and fire on schedule.
  assert!(h2_after.is_active() && !h2_after.is_cancelled());
  assert!(h2_every.is_active() && !h2_every.is_cancelled());
  assert_eq!(timer.jobs_in(&ctx2).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h2_after.id(), h2_every.id()]);
  assert_eq!(timer.active_count(), 2);

  tokio::time::advance(Duration::from_millis(40)).await;
  assert_eq!(recv_tick(&mut rx, "gen2 after_in tick").await, ctx2.generation() * 10 + 1);
  tokio::time::advance(Duration::from_millis(20)).await;
  assert_eq!(recv_tick(&mut rx, "gen2 every_in tick").await, ctx2.generation() * 10 + 2);
  assert!(rx.try_recv().is_err(), "cancelled gen1 timers must never fire");

  // Disposing the restarted fiber cancels gen2's remaining live timer via gen2's own AbortSubscription.
  child.dispose().await.unwrap();
  assert!(h2_every.is_cancelled() && !h2_every.is_active());
  assert!(timer.jobs_in(&ctx2).is_empty());
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_fiber_overlapping_old_generation_abort_preserves_live_timers() {
  let rt_handle = tokio::runtime::Handle::current();
  let root = Context::new();
  let timer = TimerService;

  type GenSlot = (Context, TimerHandle, TimerHandle, Arc<AtomicUsize>);
  let current_gen = Arc::new(Mutex::new(None::<GenSlot>));
  let gen_slot = Arc::clone(&current_gen);

  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      let ticks = Arc::new(AtomicUsize::new(0));
      let t = Arc::clone(&ticks);
      let h_after = TimerService.after_in(&ctx, Duration::from_secs(3600), async {});
      let h_every = TimerService.every_in(&ctx, Duration::from_secs(3600), move || {
        let t = Arc::clone(&t);
        async move {
          t.fetch_add(1, Ordering::AcqRel);
        }
      });
      *gen_slot.lock().unwrap() = Some((ctx, h_after, h_every, ticks));
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();

  // Repeatedly race old-generation timer registrations (and their late abort/cleanup callbacks)
  // against fiber.restart() + new-generation timer registration.
  for round in 0..64usize {
    let (old_ctx, old_after, old_every, _) = current_gen.lock().unwrap().clone().expect("active generation slot");
    let old_gen = old_ctx.generation();

    let gate = Arc::new(std::sync::Barrier::new(2));
    let g_race = Arc::clone(&gate);
    let race_handle = rt_handle.clone();
    let stale_ctx = old_ctx.clone();
    let racer = std::thread::spawn(move || {
      let _enter = race_handle.enter();
      g_race.wait();
      let mut raced = Vec::with_capacity(8);
      for i in 0..8usize {
        let h = if i % 2 == 0 { TimerService.after_in(&stale_ctx, Duration::from_secs(3600), async {}) } else { TimerService.every_in(&stale_ctx, Duration::from_secs(3600), || async {}) };
        raced.push(h);
      }
      raced
    });

    gate.wait();
    child.restart().unwrap();
    child.await_active().await.unwrap();
    let raced_handles = racer.join().expect("racer thread must not panic");

    let (new_ctx, new_after, new_every, new_ticks) = current_gen.lock().unwrap().clone().expect("restarted generation slot");
    assert!(new_ctx.generation() > old_gen, "restart must advance fiber generation (round {round})");

    // Old-generation timers (both pre-existing and raced) must be cancelled and evicted.
    assert!(old_after.is_cancelled() && !old_after.is_active(), "old after timer must be cancelled (round {round})");
    assert!(old_every.is_cancelled() && !old_every.is_active(), "old every timer must be cancelled (round {round})");
    for h in &raced_handles {
      assert!(h.is_cancelled() && !h.is_active(), "raced stale-generation timer must be cancelled (round {round})");
      assert!(timer.job(h.id()).is_none(), "raced stale-generation timer must be evicted (round {round})");
    }
    assert!(timer.jobs_in(&old_ctx).is_empty(), "old generation must have no remaining jobs (round {round})");

    // New-generation timers must remain intact, introspectable, and triggerable.
    assert!(new_after.is_active() && !new_after.is_cancelled(), "new after timer must stay active (round {round})");
    assert!(new_every.is_active() && !new_every.is_cancelled(), "new every timer must stay active (round {round})");
    assert_eq!(timer.jobs_in(&new_ctx).into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![new_after.id(), new_every.id()], "new generation jobs_in mismatch (round {round})");
    assert_eq!(timer.active_count(), 2, "only the 2 new-generation timers must remain active (round {round})");

    assert!(new_every.trigger(), "new generation repeating timer must remain triggerable (round {round})");
    yield_until(|| new_ticks.load(Ordering::Acquire) >= 1 && !new_every.is_running(), "restarted generation triggered callback completion").await;
  }

  let (final_ctx, final_after, final_every, _) = current_gen.lock().unwrap().clone().expect("final generation slot");
  child.dispose().await.unwrap();
  assert!(final_after.is_cancelled() && final_every.is_cancelled());
  assert!(timer.jobs_in(&final_ctx).is_empty());
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn schedule_in_validates_window_and_runtime_availability() {
  let root = Context::new();
  let timer = TimerService;

  let bad_window = JobOptions::new().with_name("bad-win").with_start_at_ms(2_000).with_end_at_ms(1_000);
  let err = timer.schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), bad_window, || async {}).unwrap_err();
  assert_eq!(err, ScheduleError::InvalidWindow);
  assert!(!err.to_string().is_empty());

  let err = timer.schedule_in(&root, TimerSchedule::After(Duration::from_millis(10)), JobOptions::new().with_name("no-rt"), || async {}).unwrap_err();
  assert_eq!(err, ScheduleError::RuntimeUnavailable);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn named_timers_lookup_duplicate_rejection_cancel_completion_and_fiber_disposal() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Register named job, verify O(1) lookup and atomic duplicate rejection.
  let ticks = Arc::new(AtomicUsize::new(0));
  let t1 = Arc::clone(&ticks);
  let h1 = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("sync-job"), move || {
      let t = Arc::clone(&t1);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert_eq!(h1.name(), Some("sync-job"));
  assert!(timer.has_job("sync-job"));
  assert_eq!(timer.job_by_name("sync-job").unwrap().id(), h1.id());
  assert!(!timer.has_job("missing"));
  assert!(timer.job_by_name("missing").is_none());

  let dup_err = timer.schedule_in(&root, TimerSchedule::Every(Duration::from_millis(10)), JobOptions::new().with_name("sync-job"), || async {}).unwrap_err();
  assert_eq!(dup_err, ScheduleError::DuplicateName);
  assert!(h1.is_active());
  assert_eq!(timer.job_by_name("sync-job").unwrap().id(), h1.id());

  // 2. cancel_by_name evicts name immediately and allows reuse.
  assert!(timer.cancel_by_name("sync-job"));
  assert!(!timer.cancel_by_name("sync-job"));
  assert!(h1.is_cancelled() && !h1.is_active());
  assert!(!timer.has_job("sync-job"));
  assert!(timer.job_by_name("sync-job").is_none());

  let (done_tx, mut done_rx) = mpsc::unbounded_channel();
  let h2 = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(25)), JobOptions::new().with_name("sync-job"), move || {
      let tx = done_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_ne!(h2.id(), h1.id());
  assert!(timer.has_job("sync-job"));

  // 3. Natural completion of one-shot evicts name so it can be reused.
  tokio::time::advance(Duration::from_millis(25)).await;
  recv_tick(&mut done_rx, "named after_in completion").await;
  yield_until(|| !h2.is_active() && !timer.has_job("sync-job"), "named oneshot eviction").await;
  assert!(!h2.is_cancelled());

  // 4. Child fiber disposal evicts all named jobs owned by that fiber.
  let (child, cctx) = spawn_child_ctx(&root).await;

  let h_child = timer.schedule_in(&cctx, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new().with_name("child-job"), || async {}).unwrap();
  assert!(timer.has_job("child-job"));

  child.dispose().await.unwrap();
  assert!(h_child.is_cancelled());
  assert!(!timer.has_job("child-job"));

  // Disposed context returns InactiveContext; name can now be reused on root.
  let stale_err = timer.schedule_in(&cctx, TimerSchedule::After(Duration::from_millis(10)), JobOptions::new().with_name("child-job"), || async {}).unwrap_err();
  assert_eq!(stale_err, ScheduleError::InactiveContext);

  let h_reused = timer.schedule_in(&root, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new().with_name("child-job"), || async {}).unwrap();
  assert!(timer.has_job("child-job"));
  h_reused.cancel();
  assert!(!timer.has_job("child-job"));

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn execution_bounds_max_runs_start_at_end_at_and_next_runs() {
  let root = Context::new();
  let timer = TimerService;

  // 1. max_runs == 0 finishes immediately and evicts name.
  let zero_fired = Arc::new(AtomicUsize::new(0));
  let zf = Arc::clone(&zero_fired);
  let h_zero = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(10)), JobOptions::new().with_name("zero-runs").with_max_runs(0), move || {
      let zf = Arc::clone(&zf);
      async move {
        zf.fetch_add(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  assert!(!h_zero.is_active() && !h_zero.is_cancelled());
  assert_eq!(h_zero.max_runs(), Some(0));
  assert_eq!(h_zero.next_run(), None);
  assert!(h_zero.next_runs(5).is_empty());
  assert!(!timer.has_job("zero-runs"));
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(zero_fired.load(Ordering::SeqCst), 0);

  // 2. max_runs == 3 caps executions, updates next_runs, auto-finishes, and evicts name.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h_cap = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(20)), JobOptions::new().with_name("capped").with_max_runs(3), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_cap.max_runs(), Some(3));
  assert_eq!(h_cap.next_runs(10).len(), 3);

  for expected in 1..=3u64 {
    tokio::time::advance(Duration::from_millis(20)).await;
    recv_tick(&mut rx, "capped every tick").await;
    assert_eq!(h_cap.runs(), expected);
    if expected < 3 {
      yield_until(|| !h_cap.is_running(), "capped callback settle").await;
      assert_eq!(h_cap.next_runs(10).len(), (3 - expected) as usize);
    }
  }
  yield_until(|| !h_cap.is_active() && !timer.has_job("capped"), "capped auto-finish and eviction").await;
  assert!(!h_cap.is_cancelled());
  assert_eq!(h_cap.next_run(), None);
  assert!(h_cap.next_runs(5).is_empty());
  assert!(!h_cap.trigger());
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(rx.try_recv().is_err());

  // 3. start_at_ms + end_at_ms window on Every.
  let base_ms = clock_now_ms(&root, &timer);
  let start_ms = base_ms + 200;
  let end_ms = base_ms + 300;
  let (w_tx, mut w_rx) = mpsc::unbounded_channel();
  let h_win = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("windowed").with_start_at_ms(start_ms).with_end_at_ms(end_ms), move || {
      let tx = w_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_win.start_at(), Some(start_ms));
  assert_eq!(h_win.end_at(), Some(end_ms));
  assert_eq!(h_win.next_run(), Some(start_ms));
  assert_eq!(h_win.next_runs(10), vec![start_ms, start_ms + 50, start_ms + 100]);

  // Does not fire before start_at_ms.
  tokio::time::advance(Duration::from_millis(199)).await;
  assert!(w_rx.try_recv().is_err());
  assert_eq!(h_win.runs(), 0);

  // Fires at start_ms, start_ms + 50, start_ms + 100 (= end_ms).
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut w_rx, "windowed first tick at start_at").await;
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut w_rx, "windowed second tick").await;
  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut w_rx, "windowed third tick at end_at").await;

  yield_until(|| !h_win.is_active() && !timer.has_job("windowed"), "windowed auto-stop after end_at").await;
  assert_eq!(h_win.runs(), 3);
  assert_eq!(h_win.next_run(), None);
  assert!(h_win.next_runs(5).is_empty());
  tokio::time::advance(Duration::from_millis(200)).await;
  assert!(w_rx.try_recv().is_err());

  // 4. Cron with start_at_ms, end_at_ms, and max_runs.
  let now_ms = clock_now_ms(&root, &timer);
  let aligned_start = ((now_ms / 1_000) + 5) * 1_000;
  let aligned_end = aligned_start + 3_000;
  let (c_tx, mut c_rx) = mpsc::unbounded_channel();
  let h_cron = timer
    .schedule_in(
      &root,
      TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()),
      JobOptions::new().with_name("bounded-cron").with_start_at_ms(aligned_start).with_end_at_ms(aligned_end).with_max_runs(2),
      move || {
        let tx = c_tx.clone();
        async move {
          let _ = tx.send(());
        }
      },
    )
    .unwrap();
  assert_eq!(h_cron.next_runs(10), vec![aligned_start, aligned_start + 1_000]);

  let wait_ms = (aligned_start - now_ms).max(1) as u64;
  if wait_ms > 1 {
    tokio::time::advance(Duration::from_millis(wait_ms - 1)).await;
    assert!(c_rx.try_recv().is_err());
  }
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut c_rx, "bounded cron tick 1").await;
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut c_rx, "bounded cron tick 2").await;
  yield_until(|| !h_cron.is_active() && !timer.has_job("bounded-cron"), "bounded cron auto-finish").await;
  assert_eq!(h_cron.runs(), 2);
  assert_eq!(h_cron.next_run(), None);

  // 5. After with end_at_ms before target finishes immediately without firing.
  let h_past = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(10)), JobOptions::new().with_name("past-after").with_end_at_ms(now_ms + 1_000), || async {}).unwrap();
  assert!(!h_past.is_active() && !h_past.is_cancelled());
  assert_eq!(h_past.next_run(), None);
  assert!(!timer.has_job("past-after"));

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn reschedule_in_place_idle_paused_running_and_unsupported() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Idle Every(500ms) rescheduled to Every(25ms): preserves id, name, runs, and wakes driver early.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("adaptive"), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  let orig_id = h.id();

  tokio::time::advance(Duration::from_millis(10)).await;
  assert!(rx.try_recv().is_err());

  h.reschedule(TimerSchedule::Every(Duration::from_millis(25))).unwrap();
  assert_eq!(h.id(), orig_id);
  assert_eq!(h.name(), Some("adaptive"));
  assert_eq!(h.runs(), 0);
  assert_eq!(h.kind(), Some(TimerKind::Every));

  tokio::time::advance(Duration::from_millis(24)).await;
  assert!(rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "rescheduled faster every tick 1").await;
  assert_eq!(h.runs(), 1);

  // 2. reschedule_by_name transitions Every -> Cron -> Every while preserving ID, name, and runs.
  assert_eq!(timer.reschedule_by_name("nonexistent", TimerSchedule::Every(Duration::from_millis(10))), Ok(false));
  assert_eq!(timer.reschedule_by_name("adaptive", TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap())), Ok(true));
  assert_eq!(h.id(), orig_id);
  assert_eq!(h.name(), Some("adaptive"));
  assert_eq!(h.runs(), 1);
  assert_eq!(h.kind(), Some(TimerKind::Cron));
  assert!(h.next_run().is_some());

  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut rx, "rescheduled cron tick").await;
  assert_eq!(h.runs(), 2);

  // 3. Rescheduling while paused keeps job paused and applies new cadence on resume.
  assert!(h.pause());
  assert!(h.is_paused());
  h.reschedule(TimerSchedule::Every(Duration::from_millis(40))).unwrap();
  assert!(h.is_paused());
  assert_eq!(h.kind(), Some(TimerKind::Every));
  assert_eq!(h.next_run(), None);

  tokio::time::advance(Duration::from_millis(200)).await;
  assert!(rx.try_recv().is_err());
  assert_eq!(h.runs(), 2);

  assert!(h.resume());
  tokio::time::advance(Duration::from_millis(39)).await;
  assert!(rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "resumed rescheduled every tick").await;
  assert_eq!(h.runs(), 3);
  h.cancel();

  // 4. Rescheduling while callback is currently running preserves non-overlapping execution.
  let (started_tx, mut started_rx) = mpsc::unbounded_channel();
  let (release_tx, release_rx) = oneshot::channel::<()>();
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let in_flight = Arc::new(AtomicUsize::new(0));
  let max_in_flight = Arc::new(AtomicUsize::new(0));
  let (inf_c, max_c) = (Arc::clone(&in_flight), Arc::clone(&max_in_flight));
  let h_run = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("in-flight-resched"), move || {
      let started_tx = started_tx.clone();
      let release_rx = Arc::clone(&release_rx);
      let (inf_c, max_c) = (Arc::clone(&inf_c), Arc::clone(&max_c));
      async move {
        let cur = inf_c.fetch_add(1, Ordering::SeqCst) + 1;
        max_c.fetch_max(cur, Ordering::SeqCst);
        let _ = started_tx.send(());
        let gate = release_rx.lock().unwrap().take();
        if let Some(rx) = gate {
          let _ = recv_oneshot(rx, "in-flight reschedule callback release").await;
        }
        inf_c.fetch_sub(1, Ordering::SeqCst);
      }
    })
    .unwrap();
  let run_id = h_run.id();

  tokio::time::advance(Duration::from_millis(500)).await;
  recv_tick(&mut started_rx, "first running callback start").await;
  assert!(h_run.is_running());
  assert_eq!(h_run.runs(), 1);

  // Reschedule to 30ms while the first callback is still blocked.
  h_run.reschedule(TimerSchedule::Every(Duration::from_millis(30))).unwrap();
  assert_eq!(h_run.id(), run_id);
  assert_eq!(h_run.runs(), 1);

  // Even after advancing 100ms while blocked, callback must not overlap.
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(started_rx.try_recv().is_err());
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

  // Release first callback; next tick must fire 30ms after completion.
  let _ = release_tx.send(());
  yield_until(|| !h_run.is_running(), "first callback completion after release").await;
  tokio::time::advance(Duration::from_millis(29)).await;
  assert!(started_rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut started_rx, "post-completion rescheduled tick").await;
  assert_eq!(h_run.runs(), 2);
  assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

  // Repeating job cannot be rescheduled to one-shot After.
  assert_eq!(h_run.reschedule(TimerSchedule::After(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));
  h_run.cancel();
  assert_eq!(h_run.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));

  // 5. Completed or consumed one-shot After returns UnsupportedReschedule.
  let (aft_start_tx, mut aft_start_rx) = mpsc::unbounded_channel();
  let (aft_rel_tx, aft_rel_rx) = oneshot::channel::<()>();
  let aft_rel_rx = Arc::new(Mutex::new(Some(aft_rel_rx)));
  let h_after = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(20)), JobOptions::new().with_name("oneshot-resched"), move || {
      let tx = aft_start_tx.clone();
      let rx = Arc::clone(&aft_rel_rx);
      async move {
        let _ = tx.send(());
        let gate = rx.lock().unwrap().take();
        if let Some(rx) = gate {
          let _ = recv_oneshot(rx, "oneshot reschedule callback release").await;
        }
      }
    })
    .unwrap();
  // Incompatible After -> Every rejected.
  assert_eq!(h_after.reschedule(TimerSchedule::Every(Duration::from_millis(10))), Err(ScheduleError::UnsupportedReschedule));

  tokio::time::advance(Duration::from_millis(20)).await;
  recv_tick(&mut aft_start_rx, "oneshot running start").await;
  assert!(h_after.is_running());
  // Consumed (in-flight) After rejected.
  assert_eq!(h_after.reschedule(TimerSchedule::After(Duration::from_millis(50))), Err(ScheduleError::UnsupportedReschedule));

  let _ = aft_rel_tx.send(());
  yield_until(|| !h_after.is_active(), "oneshot completion").await;
  // Completed After rejected.
  assert_eq!(h_after.reschedule(TimerSchedule::After(Duration::from_millis(50))), Err(ScheduleError::UnsupportedReschedule));

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn slab_slot_reuse_after_cancel_does_not_fire_prematurely() {
  const SLOT_MASK: u64 = (1u64 << 24) - 1;
  let root = Context::new();
  let timer = TimerService;

  // Hold a long sentinel so the scheduler stays live and the free list is reused.
  let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});

  let h_short = timer.after_in(&root, Duration::from_millis(50), async {});
  let short_slot = h_short.id() & SLOT_MASK;
  h_short.cancel();

  let (tx, mut rx) = mpsc::unbounded_channel();
  let h_long = timer.after_in(&root, Duration::from_millis(500), async move {
    let _ = tx.send(());
  });
  assert_eq!(h_long.id() & SLOT_MASK, short_slot, "long timer must reuse cancelled short timer's slab slot");

  tokio::time::advance(Duration::from_millis(50)).await;
  assert!(rx.try_recv().is_err(), "reused slot must not fire at cancelled short timer's 50ms deadline");
  assert!(h_long.is_active());

  tokio::time::advance(Duration::from_millis(449)).await;
  assert!(rx.try_recv().is_err(), "reused slot must not fire before its own 500ms deadline");

  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "long timer on reused slot").await;
  assert!(!h_long.is_active() && !h_long.is_cancelled());

  sentinel.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn slab_slot_reuse_after_cancel_fiber_does_not_fire_prematurely() {
  const SLOT_MASK: u64 = (1u64 << 24) - 1;
  let root = Context::new();
  let timer = TimerService;

  let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});

  let child_slot = Arc::new(Mutex::new(None::<Context>));
  let slot_ref = Arc::clone(&child_slot);
  let child = root
    .inject(cordis_core::Inject::default(), move |ctx| {
      *slot_ref.lock().unwrap() = Some(ctx);
      Ok(EffectOutput::None)
    })
    .unwrap();
  child.await_active().await.unwrap();
  let child_ctx = child_slot.lock().unwrap().clone().unwrap();

  let h_child = timer.after_in(&child_ctx, Duration::from_millis(50), async {});
  let recycled_slot = h_child.id() & SLOT_MASK;
  let recycled_shard = (h_child.id() >> 24) & 31;
  child.dispose().await.unwrap();
  assert!(h_child.is_cancelled());

  // Spawn child fibers until one lands on the same shard as the disposed child to verify intra-shard slab slot reuse.
  let mut same_shard_ctx = None;
  let mut extra_children = Vec::new();
  for _ in 0..64 {
    let (c, ctx) = spawn_child_ctx(&root).await;
    let probe = timer.after_in(&ctx, Duration::from_secs(3600), async {});
    let shard = (probe.id() >> 24) & 31;
    probe.cancel();
    if shard == recycled_shard {
      same_shard_ctx = Some((c, ctx));
      break;
    }
    extra_children.push(c);
  }
  let (same_child, reuse_ctx) = same_shard_ctx.expect("expected a child fiber mapping to the same shard");
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h_long = timer.after_in(&reuse_ctx, Duration::from_millis(500), async move {
    let _ = tx.send(());
  });
  assert_eq!(h_long.id() & SLOT_MASK, recycled_slot, "new timer must reuse cancel_fiber-evicted slab slot");

  tokio::time::advance(Duration::from_millis(50)).await;
  assert!(rx.try_recv().is_err(), "reused slot from cancel_fiber must not fire at 50ms");
  tokio::time::advance(Duration::from_millis(449)).await;
  assert!(rx.try_recv().is_err(), "reused slot from cancel_fiber must not fire before 500ms");
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "long timer on cancel_fiber reused slot").await;

  same_child.dispose().await.unwrap();
  for c in extra_children {
    c.dispose().await.unwrap();
  }
  sentinel.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn heap_compact_marked_drops_fiber_entries_and_preserves_reused_slot() {
  const SLOT_MASK: u64 = (1u64 << 24) - 1;
  let root = Context::new();
  let (child, child_ctx) = spawn_child_ctx(&root).await;
  let timer = TimerService;

  let sentinel = timer.after_in(&root, Duration::from_secs(3600), async {});
  let cancelled_hits = Arc::new(AtomicUsize::new(0));

  // Schedule 100 timers on child_ctx so disposing child triggers cancel_fiber -> heap_compact_marked.
  let mut child_slots = Vec::with_capacity(100);
  for _ in 0..100 {
    let ch = Arc::clone(&cancelled_hits);
    let h = timer.after_in(&child_ctx, Duration::from_millis(100), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });
    child_slots.push(h.id() & SLOT_MASK);
  }

  child.dispose().await.unwrap();
  assert_eq!(timer.active_count(), 1);

  // New live timer reuses one of the slab slots freed by cancel_fiber + heap_compact_marked.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h_live = timer.after_in(&root, Duration::from_millis(500), async move {
    let _ = tx.send(());
  });
  assert!(child_slots.contains(&(h_live.id() & SLOT_MASK)), "live timer must reuse a slab slot freed by cancel_fiber");

  // Advancing past 100ms must not fire any disposed child entry or h_live; h_live must fire only at 500ms.
  tokio::time::advance(Duration::from_millis(100)).await;
  assert!(rx.try_recv().is_err(), "heap_compact_marked must have dropped disposed 100ms entries on reused slot");
  assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
  tokio::time::advance(Duration::from_millis(399)).await;
  assert!(rx.try_recv().is_err(), "h_live must not fire before 500ms");
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "live 500ms timer after heap_compact_marked").await;
  assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);

  sentinel.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn misfire_policies_every_delay_skip_burst_and_fire_once_now() {
  let root = Context::new();
  let timer = TimerService;

  // Helper: schedule Every(100ms) where tick 1 sleeps 250ms (finishing at t=350ms, missing t=200ms and t=300ms).
  let schedule_slow_first = |opts: JobOptions| {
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
            tokio::time::sleep(Duration::from_millis(250)).await;
          }
        }
      })
      .unwrap();
    (h, rx)
  };

  // 1. Delay (explicit & default): finishes at t=350ms -> next tick at t=450ms (100ms after completion).
  let (h_delay, mut rx_delay) = schedule_slow_first(JobOptions::new().with_misfire(MisfirePolicy::Delay));
  assert_eq!(h_delay.misfire(), Some(MisfirePolicy::Delay));
  assert_eq!(h_delay.run_timeout(), None);
  assert_eq!(h_delay.jitter(), None);
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut rx_delay, "delay tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(250)).await;
  yield_until(|| !h_delay.is_running(), "delay tick 1 finish").await;
  tokio::time::advance(Duration::from_millis(99)).await;
  assert!(rx_delay.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_delay, "delay tick 2").await, 2);
  h_delay.cancel();

  // 2. Skip: finishes at t=350ms -> skips t=200ms & t=300ms, aligns to grid t=400ms (50ms later).
  let (h_skip, mut rx_skip) = schedule_slow_first(JobOptions::new().with_misfire(MisfirePolicy::Skip));
  assert_eq!(h_skip.misfire(), Some(MisfirePolicy::Skip));
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut rx_skip, "skip tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(250)).await;
  yield_until(|| !h_skip.is_running(), "skip tick 1 finish").await;
  tokio::time::advance(Duration::from_millis(49)).await;
  assert!(rx_skip.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_skip, "skip tick 2 aligned to grid").await, 2);
  h_skip.cancel();

  // 3. Burst: finishes at t=350ms -> catches up t=200ms & t=300ms immediately, then resumes on grid t=400ms.
  let (h_burst, mut rx_burst) = schedule_slow_first(JobOptions::new().with_misfire(MisfirePolicy::Burst));
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut rx_burst, "burst tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(250)).await;
  assert_eq!(recv_tick(&mut rx_burst, "burst catch-up tick 2").await, 2);
  assert_eq!(recv_tick(&mut rx_burst, "burst catch-up tick 3").await, 3);
  yield_until(|| !h_burst.is_running(), "burst catch-up settle").await;
  assert!(rx_burst.try_recv().is_err(), "burst must not overshoot past caught-up grid");
  tokio::time::advance(Duration::from_millis(49)).await;
  assert!(rx_burst.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_burst, "burst resumed grid tick 4").await, 4);
  h_burst.cancel();

  // 4. Burst respects max_runs during catch-up.
  let (h_burst_cap, mut rx_burst_cap) = schedule_slow_first(JobOptions::new().with_misfire(MisfirePolicy::Burst).with_max_runs(2));
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut rx_burst_cap, "burst max_runs tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(250)).await;
  assert_eq!(recv_tick(&mut rx_burst_cap, "burst max_runs tick 2").await, 2);
  yield_until(|| !h_burst_cap.is_active(), "burst max_runs auto-finish").await;
  assert!(rx_burst_cap.try_recv().is_err());
  assert_eq!(h_burst_cap.runs(), 2);

  // 5. FireOnceNow: finishes at t=350ms -> fires exactly ONE immediate catch-up tick, then next at t=450ms.
  let (h_once, mut rx_once) = schedule_slow_first(JobOptions::new().with_misfire(MisfirePolicy::FireOnceNow));
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut rx_once, "fire_once_now tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(250)).await;
  assert_eq!(recv_tick(&mut rx_once, "fire_once_now catch-up tick 2").await, 2);
  yield_until(|| !h_once.is_running(), "fire_once_now catch-up settle").await;
  assert!(rx_once.try_recv().is_err(), "fire_once_now must fire only one catch-up tick");
  tokio::time::advance(Duration::from_millis(99)).await;
  assert!(rx_once.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_once, "fire_once_now resumed tick 3").await, 3);
  h_once.cancel();

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn misfire_policies_cron_delay_skip_burst_and_fire_once_now() {
  let root = Context::new();
  let timer = TimerService;
  let every_sec = CronSchedule::parse("* * * * * *").unwrap();

  let schedule_slow_cron = |opts: JobOptions| {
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
            // Sleep 3500ms, missing +1s, +2s, +3s cron boundaries.
            tokio::time::sleep(Duration::from_millis(3500)).await;
          }
        }
      })
      .unwrap();
    (h, rx)
  };

  // Helper to advance precisely to the first cron boundary.
  let advance_to_first = |h: &TimerHandle| {
    let first = h.next_run().expect("cron next_run");
    let probe = timer.after_in(&root, Duration::ZERO, async {});
    let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    probe.cancel();
    Duration::from_millis(first.saturating_sub(now_ms).max(1) as u64)
  };

  // 1. Skip (and Delay): skips +1s, +2s, +3s and fires next at +4s (500ms after completion).
  for policy in [MisfirePolicy::Skip, MisfirePolicy::Delay] {
    let (h, mut rx) = schedule_slow_cron(JobOptions::new().with_misfire(policy));
    tokio::time::advance(advance_to_first(&h)).await;
    assert_eq!(recv_tick(&mut rx, "cron skip/delay tick 1").await, 1);
    tokio::time::advance(Duration::from_millis(3500)).await;
    yield_until(|| !h.is_running(), "cron skip/delay tick 1 finish").await;
    assert!(rx.try_recv().is_err());
    tokio::time::advance(Duration::from_millis(499)).await;
    assert!(rx.try_recv().is_err());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(recv_tick(&mut rx, "cron skip/delay next boundary tick 2").await, 2);
    h.cancel();
  }

  // 2. Burst: catches up all 3 missed ticks (+1s, +2s, +3s) immediately, then fires +4s 500ms later.
  let (h_burst, mut rx_burst) = schedule_slow_cron(JobOptions::new().with_misfire(MisfirePolicy::Burst));
  tokio::time::advance(advance_to_first(&h_burst)).await;
  assert_eq!(recv_tick(&mut rx_burst, "cron burst tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(3500)).await;
  assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 2").await, 2);
  assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 3").await, 3);
  assert_eq!(recv_tick(&mut rx_burst, "cron burst catch-up 4").await, 4);
  yield_until(|| !h_burst.is_running(), "cron burst catch-up settle").await;
  assert!(rx_burst.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(499)).await;
  assert!(rx_burst.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_burst, "cron burst resumed tick 5").await, 5);
  h_burst.cancel();

  // 3. FireOnceNow: fires ONE immediate catch-up tick at +3500ms, then resumes at +4s (500ms later).
  let (h_once, mut rx_once) = schedule_slow_cron(JobOptions::new().with_misfire(MisfirePolicy::FireOnceNow));
  tokio::time::advance(advance_to_first(&h_once)).await;
  assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(3500)).await;
  assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now catch-up 2").await, 2);
  yield_until(|| !h_once.is_running(), "cron fire_once_now settle").await;
  assert!(rx_once.try_recv().is_err(), "cron FireOnceNow must fire only one catch-up tick");
  tokio::time::advance(Duration::from_millis(499)).await;
  assert!(rx_once.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  assert_eq!(recv_tick(&mut rx_once, "cron fire_once_now resumed tick 3").await, 3);
  h_once.cancel();

  // 4. FireOnceNow respects end_at_ms when overdue and past end_at_ms.
  let probe = timer.after_in(&root, Duration::ZERO, async {});
  let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  let end_ms = ((now_ms / 1_000) + 2) * 1_000;
  let (h_end, mut rx_end) = schedule_slow_cron(JobOptions::new().with_misfire(MisfirePolicy::FireOnceNow).with_end_at_ms(end_ms));
  tokio::time::advance(advance_to_first(&h_end)).await;
  assert_eq!(recv_tick(&mut rx_end, "cron end_at tick 1").await, 1);
  tokio::time::advance(Duration::from_millis(3500)).await;
  yield_until(|| !h_end.is_active(), "cron end_at eviction").await;
  assert!(rx_end.try_recv().is_err());
  assert_eq!(h_end.runs(), 1);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn run_timeout_validation_and_recovery_for_every_cron_and_after() {
  struct DropFlag(Arc<AtomicBool>);
  impl Drop for DropFlag {
    fn drop(&mut self) {
      self.0.store(true, Ordering::SeqCst);
    }
  }

  let root = Context::new();
  let timer = TimerService;

  // 1. Zero-duration run_timeout is rejected consistently.
  let err = timer.schedule_in(&root, TimerSchedule::After(Duration::from_millis(10)), JobOptions::new().with_run_timeout(Duration::ZERO), || async {}).unwrap_err();
  assert_eq!(err, ScheduleError::InvalidTimeout);
  assert!(!err.to_string().is_empty());

  let (err_tx, mut err_rx) = mpsc::unbounded_channel::<CoreError>();
  let _err_sub = root
    .on_error(move |rep| {
      let _ = err_tx.send(rep.error.clone());
      Ok(())
    })
    .unwrap();

  // 2. Every: hung callback times out, drops future, reports CoreError::Timeout, and resumes next tick.
  let every_dropped = Arc::new(AtomicBool::new(false));
  let every_calls = Arc::new(AtomicUsize::new(0));
  let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<usize>();
  let (ed, ec) = (Arc::clone(&every_dropped), Arc::clone(&every_calls));
  let h_every = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(100)), JobOptions::new().with_name("hung-every").with_run_timeout(Duration::from_millis(30)), move || {
      let n = ec.fetch_add(1, Ordering::SeqCst) + 1;
      let ed = Arc::clone(&ed);
      let tx = ev_tx.clone();
      async move {
        let _ = tx.send(n);
        if n == 1 {
          let _flag = DropFlag(ed);
          std::future::pending::<()>().await;
        }
      }
    })
    .unwrap();
  assert_eq!(h_every.run_timeout(), Some(Duration::from_millis(30)));

  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut ev_rx, "every tick 1 start").await, 1);
  assert!(h_every.is_running());

  tokio::time::advance(Duration::from_millis(30)).await;
  let timeout_err = recv_tick(&mut err_rx, "every timeout error").await;
  assert_eq!(timeout_err, CoreError::Timeout { component: Some("hung-every".into()), phase: "timer every".into(), timeout_ms: Some(30) });
  yield_until(|| !h_every.is_running(), "every timeout clear FLAG_RUNNING").await;
  assert!(every_dropped.load(Ordering::SeqCst), "timed-out Every future must be dropped");
  assert!(h_every.is_active());

  // Next tick fires 100ms after timeout completion (Delay default).
  tokio::time::advance(Duration::from_millis(100)).await;
  assert_eq!(recv_tick(&mut ev_rx, "every tick 2 recovery").await, 2);
  h_every.cancel();

  // 3. Cron: hung callback times out, drops future, reports CoreError::Timeout, and fires next boundary.
  let cron_dropped = Arc::new(AtomicBool::new(false));
  let cron_calls = Arc::new(AtomicUsize::new(0));
  let (cr_tx, mut cr_rx) = mpsc::unbounded_channel::<usize>();
  let (cd, cc) = (Arc::clone(&cron_dropped), Arc::clone(&cron_calls));
  let h_cron = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_name("hung-cron").with_run_timeout(Duration::from_millis(50)), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst) + 1;
      let cd = Arc::clone(&cd);
      let tx = cr_tx.clone();
      async move {
        let _ = tx.send(n);
        if n == 1 {
          let _flag = DropFlag(cd);
          std::future::pending::<()>().await;
        }
      }
    })
    .unwrap();

  let first = h_cron.next_run().expect("cron next_run");
  let probe = timer.after_in(&root, Duration::ZERO, async {});
  let now_ms = probe.next_run().unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
  probe.cancel();
  tokio::time::advance(Duration::from_millis(first.saturating_sub(now_ms).max(1) as u64)).await;
  assert_eq!(recv_tick(&mut cr_rx, "cron tick 1 start").await, 1);

  tokio::time::advance(Duration::from_millis(50)).await;
  let cron_err = recv_tick(&mut err_rx, "cron timeout error").await;
  assert_eq!(cron_err, CoreError::Timeout { component: Some("hung-cron".into()), phase: "timer cron".into(), timeout_ms: Some(50) });
  yield_until(|| !h_cron.is_running(), "cron timeout clear FLAG_RUNNING").await;
  assert!(cron_dropped.load(Ordering::SeqCst), "timed-out Cron future must be dropped");
  assert!(h_cron.is_active());

  tokio::time::advance(Duration::from_millis(950)).await;
  assert_eq!(recv_tick(&mut cr_rx, "cron tick 2 recovery").await, 2);
  h_cron.cancel();

  // 4. After: hung callback times out, drops future, reports CoreError::Timeout, and evicts cleanly.
  let after_dropped = Arc::new(AtomicBool::new(false));
  let ad = Arc::clone(&after_dropped);
  let (af_tx, mut af_rx) = mpsc::unbounded_channel::<()>();
  let h_after = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(20)), JobOptions::new().with_name("hung-after").with_run_timeout(Duration::from_millis(30)), move || {
      let ad = Arc::clone(&ad);
      let tx = af_tx.clone();
      async move {
        let _ = tx.send(());
        let _flag = DropFlag(ad);
        std::future::pending::<()>().await;
      }
    })
    .unwrap();

  tokio::time::advance(Duration::from_millis(20)).await;
  recv_tick(&mut af_rx, "after tick start").await;
  assert!(h_after.is_running());

  tokio::time::advance(Duration::from_millis(30)).await;
  let after_err = recv_tick(&mut err_rx, "after timeout error").await;
  assert_eq!(after_err, CoreError::Timeout { component: Some("hung-after".into()), phase: "timer after".into(), timeout_ms: Some(30) });
  yield_until(|| !h_after.is_active() && !h_after.is_running(), "after timeout eviction").await;
  assert!(after_dropped.load(Ordering::SeqCst), "timed-out After future must be dropped");
  assert!(timer.job(h_after.id()).is_none());
  assert!(!timer.has_job("hung-after"));
  assert_eq!(timer.active_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn jitter_is_bounded_distinct_across_jobs_and_drift_free() {
  let root = Context::new();
  let timer = TimerService;

  // 1. 16 identical-period jobs with jitter(40ms) fire within [100ms, 140ms] at distinct instants.
  let base = tokio::time::Instant::now();
  let (tx, mut rx) = mpsc::unbounded_channel::<(usize, Duration)>();
  let mut handles = Vec::new();
  for i in 0..16usize {
    let tx = tx.clone();
    let h = timer
      .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(100)), JobOptions::new().with_jitter(Duration::from_millis(40)), move || {
        let tx = tx.clone();
        async move {
          let _ = tx.send((i, tokio::time::Instant::now().saturating_duration_since(base)));
        }
      })
      .unwrap();
    assert_eq!(h.jitter(), Some(Duration::from_millis(40)));
    handles.push(h);
  }

  let mut first_fires = vec![None; 16];
  for _ in 0..150 {
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    while let Ok((i, elapsed)) = rx.try_recv() {
      if first_fires[i].is_none() {
        first_fires[i] = Some(elapsed);
      }
    }
    if first_fires.iter().all(Option::is_some) {
      break;
    }
  }
  let mut distinct = std::collections::BTreeSet::new();
  for (i, fired_at) in first_fires.into_iter().enumerate() {
    let d = fired_at.unwrap_or_else(|| panic!("job {i} did not fire within jitter window"));
    assert!(d >= Duration::from_millis(100) && d <= Duration::from_millis(140), "job {i} fired outside [100ms, 140ms]: {d:?}");
    distinct.insert(d);
  }
  assert!(distinct.len() > 1, "jittered jobs should produce distinct wakeups, got {distinct:?}");
  for h in handles {
    h.cancel();
  }

  // 2. Multi-tick drift-free check: 10 ticks of Every(100ms) + jitter(40ms) stay anchored to k*100ms + [0, 40ms].
  let drift_base = tokio::time::Instant::now();
  let (dtx, mut drx) = mpsc::unbounded_channel::<Duration>();
  let h_drift = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(100)), JobOptions::new().with_jitter(Duration::from_millis(40)).with_max_runs(10), move || {
      let tx = dtx.clone();
      async move {
        let _ = tx.send(tokio::time::Instant::now().saturating_duration_since(drift_base));
      }
    })
    .unwrap();

  let mut tick_times = Vec::with_capacity(10);
  for _ in 0..1100 {
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    while let Ok(elapsed) = drx.try_recv() {
      tick_times.push(elapsed);
    }
    if tick_times.len() == 10 {
      break;
    }
  }
  assert_eq!(tick_times.len(), 10);
  for (idx, &elapsed) in tick_times.iter().enumerate() {
    let k = (idx as u64) + 1;
    let lo = Duration::from_millis(k * 100);
    let hi = Duration::from_millis(k * 100 + 40);
    assert!(elapsed >= lo && elapsed <= hi, "tick {k} drifted outside [{lo:?}, {hi:?}]: {elapsed:?}");
  }
  yield_until(|| !h_drift.is_active(), "drift test max_runs finish").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn max_runs_zero_and_point_in_time_window_boundaries() {
  let root = Context::new();
  let timer = TimerService;

  // 1. max_runs = Some(0) finishes immediately across After, Every, and Cron without firing or holding names.
  let zero_hits = Arc::new(AtomicUsize::new(0));
  for (name, sched) in [
    ("zero-after", TimerSchedule::After(Duration::from_millis(10))),
    ("zero-every", TimerSchedule::Every(Duration::from_millis(10))),
    ("zero-cron", TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap())),
  ] {
    let zh = Arc::clone(&zero_hits);
    let h = timer
      .schedule_in(&root, sched, JobOptions::new().with_name(name).with_max_runs(0), move || {
        let zh = Arc::clone(&zh);
        async move {
          zh.fetch_add(1, Ordering::SeqCst);
        }
      })
      .unwrap();
    assert!(!h.is_active() && !h.is_cancelled(), "{name} must finish immediately");
    assert_eq!(h.max_runs(), Some(0));
    assert_eq!(h.next_run(), None);
    assert!(h.next_runs(4).is_empty());
    assert!(!h.trigger(), "trigger() must reject max_runs=0 job {name}");
    assert!(!timer.has_job(name), "{name} must be evicted immediately");
  }
  assert_eq!(timer.active_count(), 0);
  tokio::time::advance(Duration::from_secs(2)).await;
  assert_eq!(zero_hits.load(Ordering::SeqCst), 0);

  // 2. start_at_ms == end_at_ms point-in-time window for Every: fires once at exact instant, then auto-finishes.
  let base_ms = clock_now_ms(&root, &timer);
  let exact_ms = base_ms + 100;
  let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
  let h_eq_every = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(25)), JobOptions::new().with_name("eq-every").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), move || {
      let tx = ev_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_eq_every.next_run(), Some(exact_ms));
  assert_eq!(h_eq_every.next_runs(5), vec![exact_ms]);

  // 3. start_at_ms == end_at_ms for After: clamped target <= exact_ms fires once; target > exact_ms finishes immediately.
  let (aft_tx, mut aft_rx) = mpsc::unbounded_channel();
  let h_eq_after = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(50)), JobOptions::new().with_name("eq-after").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), move || {
      let tx = aft_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_eq_after.next_run(), Some(exact_ms));

  let h_eq_after_miss =
    timer.schedule_in(&root, TimerSchedule::After(Duration::from_millis(200)), JobOptions::new().with_name("eq-after-miss").with_start_at_ms(exact_ms).with_end_at_ms(exact_ms), || async {}).unwrap();
  assert!(!h_eq_after_miss.is_active() && !h_eq_after_miss.is_cancelled());
  assert!(!timer.has_job("eq-after-miss"));

  tokio::time::advance(Duration::from_millis(99)).await;
  assert!(ev_rx.try_recv().is_err());
  assert!(aft_rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut ev_rx, "point-in-time Every tick").await;
  recv_tick(&mut aft_rx, "point-in-time After tick").await;
  yield_until(|| !h_eq_every.is_active() && !h_eq_after.is_active(), "point-in-time Every/After finish").await;
  assert_eq!((h_eq_every.runs(), h_eq_after.runs()), (1, 1));
  assert!(!timer.has_job("eq-every") && !timer.has_job("eq-after"));

  // 4. start_at_ms == end_at_ms for Cron: fires once when aligned to a matching second, finishes immediately when off-second.
  let now_ms = clock_now_ms(&root, &timer);
  let cron_sec = ((now_ms / 1_000) + 3) * 1_000;
  let h_eq_cron_miss = timer
    .schedule_in(
      &root,
      TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()),
      JobOptions::new().with_name("eq-cron-miss").with_start_at_ms(cron_sec + 500).with_end_at_ms(cron_sec + 500),
      || async {},
    )
    .unwrap();
  assert!(!h_eq_cron_miss.is_active() && !h_eq_cron_miss.is_cancelled());
  assert!(!timer.has_job("eq-cron-miss"));

  let (cr_tx, mut cr_rx) = mpsc::unbounded_channel();
  let h_eq_cron = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap()), JobOptions::new().with_name("eq-cron").with_start_at_ms(cron_sec).with_end_at_ms(cron_sec), move || {
      let tx = cr_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  assert_eq!(h_eq_cron.next_run(), Some(cron_sec));
  assert_eq!(h_eq_cron.next_runs(5), vec![cron_sec]);
  let delta = (cron_sec - now_ms).max(1) as u64;
  tokio::time::advance(Duration::from_millis(delta)).await;
  recv_tick(&mut cr_rx, "point-in-time Cron tick").await;
  yield_until(|| !h_eq_cron.is_active() && !timer.has_job("eq-cron"), "point-in-time Cron finish").await;
  assert_eq!(h_eq_cron.runs(), 1);
  tokio::time::advance(Duration::from_secs(2)).await;
  assert!(cr_rx.try_recv().is_err());

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn four_ary_heap_compact_marked_preserves_deadline_order_and_indices() {
  let root = Context::new();
  let (child, child_ctx) = spawn_child_ctx(&root).await;
  let timer = TimerService;
  let (tx, mut rx) = mpsc::unbounded_channel::<usize>();
  let cancelled_hits = Arc::new(AtomicUsize::new(0));

  // Schedule 20 surviving timers on root in reverse deadline order (100ms..=290ms, step 10ms)
  // interleaved with 200 child-fiber timers spanning earlier and later deadlines.
  const SURVIVORS: usize = 20;
  const DISPOSED_COUNT: usize = 200;
  for i in 0..DISPOSED_COUNT / 2 {
    let ch = Arc::clone(&cancelled_hits);
    let _ = timer.after_in(&child_ctx, Duration::from_millis(50 + i as u64), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });
  }
  for i in (0..SURVIVORS).rev() {
    let tx = tx.clone();
    let delay_ms = 100 + (i as u64) * 10;
    let _ = timer.after_in(&root, Duration::from_millis(delay_ms), async move {
      let _ = tx.send(i);
    });
  }
  let extra_cancel = {
    let ch = Arc::clone(&cancelled_hits);
    timer.after_in(&root, Duration::from_millis(155), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    })
  };
  for i in 0..DISPOSED_COUNT / 2 {
    let ch = Arc::clone(&cancelled_hits);
    let _ = timer.after_in(&child_ctx, Duration::from_millis(500 + i as u64), async move {
      ch.fetch_add(1, Ordering::SeqCst);
    });
  }

  // Disposing child triggers cancel_fiber -> SchedulerInner::heap_compact_marked().
  child.dispose().await.unwrap();
  assert_eq!(timer.active_count(), SURVIVORS + 1);

  // Cancel a surviving timer post-compaction to verify heap_idx back-pointers were updated accurately.
  extra_cancel.cancel();
  assert_eq!(timer.active_count(), SURVIVORS);

  // Advance across all 20 surviving timers and verify the compacted 4-ary heap fires them in exact deadline order.
  let mut fired = Vec::with_capacity(SURVIVORS);
  tokio::time::advance(Duration::from_millis(300)).await;
  for _ in 0..SURVIVORS {
    fired.push(recv_tick(&mut rx, "post-compact_marked surviving timer").await);
  }
  assert_eq!(fired, (0..SURVIVORS).collect::<Vec<_>>());

  tokio::time::advance(Duration::from_secs(2)).await;
  assert!(rx.try_recv().is_err());
  assert_eq!(cancelled_hits.load(Ordering::SeqCst), 0);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_spring_forward_gaps_northern_and_southern_hemispheres() {
  // 1. America/New_York: 2026-03-08 02:00 EST (-5) -> 03:00 EDT (-4) at 07:00:00Z.
  let ny_shift = CronSchedule::parse_in_timezone("30 2 * * *", "America/New_York").unwrap();
  assert_eq!(ny_shift.dst_policy(), DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::First));
  let ny_skip = ny_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));

  // Before gap: 2026-03-07 02:30 EST = 07:30Z; 2026-03-08 02:30 is skipped -> ShiftForward fires at 07:00Z (03:00 EDT);
  // 2026-03-09 02:30 EDT = 06:30Z.
  assert_eq!(upcoming(&ny_shift, utc(2026, 3, 7, 7, 29, 59), 3), vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 9, 6, 30, 0)]);
  // Exact boundary seconds around the 07:00:00Z transition.
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 58)), Some(utc(2026, 3, 8, 7, 0, 0)));
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 59)), Some(utc(2026, 3, 8, 7, 0, 0)));
  assert_eq!(ny_shift.next_utc_secs_after(utc(2026, 3, 8, 7, 0, 0)), Some(utc(2026, 3, 9, 6, 30, 0)));

  // Skip policy drops 2026-03-08 02:30 completely and advances to 2026-03-09 02:30 EDT (06:30Z).
  assert_eq!(upcoming(&ny_skip, utc(2026, 3, 7, 7, 29, 59), 2), vec![utc(2026, 3, 7, 7, 30, 0), utc(2026, 3, 9, 6, 30, 0)]);
  assert_eq!(ny_skip.next_utc_secs_after(utc(2026, 3, 8, 6, 59, 59)), Some(utc(2026, 3, 9, 6, 30, 0)));

  // Every 15 minutes across the spring-forward gap: 01:45 EST (06:45Z) -> 03:00 EDT (07:00Z) -> 03:15 EDT (07:15Z).
  let ny_15m = CronSchedule::parse_in_timezone("*/15 * * * *", "America/New_York").unwrap();
  assert_eq!(upcoming(&ny_15m, utc(2026, 3, 8, 6, 30, 0), 4), vec![utc(2026, 3, 8, 6, 45, 0), utc(2026, 3, 8, 7, 0, 0), utc(2026, 3, 8, 7, 15, 0), utc(2026, 3, 8, 7, 30, 0)]);

  // 2. Europe/London: 2026-03-29 01:00 GMT (0) -> 02:00 BST (+1) at 01:00:00Z.
  let lon_shift = CronSchedule::parse_in_timezone("30 1 * * *", "Europe/London").unwrap();
  let lon_skip = lon_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(lon_shift.next_utc_secs_after(utc(2026, 3, 29, 0, 59, 59)), Some(utc(2026, 3, 29, 1, 0, 0)));
  assert_eq!(lon_skip.next_utc_secs_after(utc(2026, 3, 29, 0, 59, 59)), Some(utc(2026, 3, 30, 0, 30, 0)));

  // 3. Australia/Sydney (Southern Hemisphere): 2026-10-04 02:00 AEST (+10) -> 03:00 AEDT (+11) at 2026-10-03T16:00:00Z.
  let syd_shift = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Sydney").unwrap();
  let syd_skip = syd_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(upcoming(&syd_shift, utc(2026, 10, 3, 15, 0, 0), 2), vec![utc(2026, 10, 3, 16, 0, 0), utc(2026, 10, 4, 15, 30, 0)]);
  assert_eq!(syd_skip.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 4, 15, 30, 0)));

  // 4. Australia/Lord_Howe (30-min DST): 2026-10-04 02:00 LHST (+10:30) -> 02:30 LHDT (+11:00) at 2026-10-03T15:30:00Z.
  let lh_shift = CronSchedule::parse_in_timezone("15 2 * * *", "Australia/Lord_Howe").unwrap();
  let lh_skip = lh_shift.clone().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(upcoming(&lh_shift, utc(2026, 10, 3, 15, 0, 0), 2), vec![utc(2026, 10, 3, 15, 30, 0), utc(2026, 10, 4, 15, 15, 0)]);
  assert_eq!(lh_skip.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 4, 15, 15, 0)));
  // 02:30 exists in Lord Howe on transition day (not in the 30-min gap [02:00, 02:30)).
  let lh_0230 = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::default().with_gap(DstGapPolicy::Skip));
  assert_eq!(lh_0230.next_utc_secs_after(utc(2026, 10, 3, 15, 0, 0)), Some(utc(2026, 10, 3, 15, 30, 0)));
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_fall_back_folds_first_second_and_both() {
  // 1. America/New_York: 2026-11-01 02:00 EDT (-4) -> 01:00 EST (-5) at 06:00:00Z.
  // Ambiguous local interval [01:00, 02:00):
  //   01:30 EDT = 05:30:00Z (First), 01:30 EST = 06:30:00Z (Second), next day 01:30 EST = 2026-11-02T06:30:00Z.
  let ny_first = CronSchedule::parse_in_timezone("30 1 * * *", "America/New_York").unwrap();
  let ny_second = ny_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
  let ny_both = ny_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));

  assert_eq!(upcoming(&ny_first, utc(2026, 11, 1, 4, 59, 59), 2), vec![utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);
  // Mid-fold cursor in second half (06:00:01Z = 01:00:01 EST): First must NOT fire 01:30 EST.
  assert_eq!(ny_first.next_utc_secs_after(utc(2026, 11, 1, 6, 0, 0)), Some(utc(2026, 11, 2, 6, 30, 0)));

  assert_eq!(upcoming(&ny_second, utc(2026, 11, 1, 4, 0, 0), 2), vec![utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);
  // Mid-fold cursor in first half (05:45:00Z = 01:45 EDT): Second MUST still fire 01:30 EST (06:30Z).
  assert_eq!(ny_second.next_utc_secs_after(utc(2026, 11, 1, 5, 45, 0)), Some(utc(2026, 11, 1, 6, 30, 0)));

  assert_eq!(upcoming(&ny_both, utc(2026, 11, 1, 4, 59, 59), 3), vec![utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 2, 6, 30, 0)]);

  // Every 15 minutes across the fold under First, Second, and Both.
  let ny_15_first = CronSchedule::parse_in_timezone("*/15 * * * *", "America/New_York").unwrap();
  let ny_15_second = ny_15_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Second));
  let ny_15_both = ny_15_first.clone().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(
    upcoming(&ny_15_first, utc(2026, 11, 1, 4, 45, 0), 5),
    vec![utc(2026, 11, 1, 5, 0, 0), utc(2026, 11, 1, 5, 15, 0), utc(2026, 11, 1, 5, 30, 0), utc(2026, 11, 1, 5, 45, 0), utc(2026, 11, 1, 7, 0, 0)]
  );
  assert_eq!(
    upcoming(&ny_15_second, utc(2026, 11, 1, 4, 45, 0), 5),
    vec![utc(2026, 11, 1, 6, 0, 0), utc(2026, 11, 1, 6, 15, 0), utc(2026, 11, 1, 6, 30, 0), utc(2026, 11, 1, 6, 45, 0), utc(2026, 11, 1, 7, 0, 0)]
  );
  assert_eq!(
    upcoming(&ny_15_both, utc(2026, 11, 1, 4, 45, 0), 9),
    vec![
      utc(2026, 11, 1, 5, 0, 0),
      utc(2026, 11, 1, 5, 15, 0),
      utc(2026, 11, 1, 5, 30, 0),
      utc(2026, 11, 1, 5, 45, 0),
      utc(2026, 11, 1, 6, 0, 0),
      utc(2026, 11, 1, 6, 15, 0),
      utc(2026, 11, 1, 6, 30, 0),
      utc(2026, 11, 1, 6, 45, 0),
      utc(2026, 11, 1, 7, 0, 0),
    ]
  );

  // 2. Europe/Berlin: 2026-10-25 03:00 CEST (+2) -> 02:00 CET (+1) at 01:00:00Z.
  let ber_both = CronSchedule::parse_in_timezone("30 2 * * *", "Europe/Berlin").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&ber_both, utc(2026, 10, 24, 23, 59, 59), 2), vec![utc(2026, 10, 25, 0, 30, 0), utc(2026, 10, 25, 1, 30, 0)]);

  // 3. Australia/Sydney (Southern Hemisphere): 2026-04-05 03:00 AEDT (+11) -> 02:00 AEST (+10) at 2026-04-04T16:00:00Z.
  let syd_both = CronSchedule::parse_in_timezone("30 2 * * *", "Australia/Sydney").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&syd_both, utc(2026, 4, 4, 15, 0, 0), 2), vec![utc(2026, 4, 4, 15, 30, 0), utc(2026, 4, 4, 16, 30, 0)]);

  // 4. Australia/Lord_Howe (30-min fold): 2026-04-05 02:00 LHDT (+11:00) -> 01:30 LHST (+10:30) at 2026-04-04T15:00:00Z.
  // Fold is [01:30, 02:00): 01:45 LHDT = 14:45Z, 01:45 LHST = 15:15Z.
  let lh_both = CronSchedule::parse_in_timezone("45 1 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::default().with_fold(DstFoldPolicy::Both));
  assert_eq!(upcoming(&lh_both, utc(2026, 4, 4, 14, 0, 0), 2), vec![utc(2026, 4, 4, 14, 45, 0), utc(2026, 4, 4, 15, 15, 0)]);
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_daily_weekly_wall_clock_invariance_and_leap_years() {
  // Daily 09:00 America/New_York shifts 14:00Z (EST) -> 13:00Z (EDT) on 2026-03-08 and back on 2026-11-01.
  let ny_9am = CronSchedule::parse_in_timezone("0 9 * * *", "America/New_York").unwrap();
  assert_eq!(upcoming(&ny_9am, utc(2026, 3, 7, 13, 59, 59), 3), vec![utc(2026, 3, 7, 14, 0, 0), utc(2026, 3, 8, 13, 0, 0), utc(2026, 3, 9, 13, 0, 0)]);
  assert_eq!(upcoming(&ny_9am, utc(2026, 10, 31, 12, 59, 59), 3), vec![utc(2026, 10, 31, 13, 0, 0), utc(2026, 11, 1, 14, 0, 0), utc(2026, 11, 2, 14, 0, 0)]);

  // Weekly 09:00 MON in Europe/Paris across spring (2026-03-29) and fall (2026-10-25).
  let par_mon = CronSchedule::parse_in_timezone("0 9 * * MON", "Europe/Paris").unwrap();
  assert_eq!(upcoming(&par_mon, utc(2026, 3, 23, 7, 59, 59), 2), vec![utc(2026, 3, 23, 8, 0, 0), utc(2026, 3, 30, 7, 0, 0)]);
  assert_eq!(upcoming(&par_mon, utc(2026, 10, 19, 6, 59, 59), 2), vec![utc(2026, 10, 19, 7, 0, 0), utc(2026, 10, 26, 8, 0, 0)]);

  // Pacific/Chatham (45-min offset: +12:45 standard, +13:45 DST).
  let chatham = CronSchedule::parse_in_timezone("0 14 * * *", "Pacific/Chatham").unwrap();
  assert_eq!(chatham.next_utc_secs_after(utc(2026, 7, 1, 0, 0, 0)), Some(utc(2026, 7, 1, 1, 15, 0))); // 14:00 +12:45 = 01:15Z
  assert_eq!(chatham.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 1, 0, 15, 0))); // 14:00 +13:45 = 00:15Z

  // Europe/Dublin negative DST (IST +1 in summer, GMT 0 in winter).
  let dublin = CronSchedule::parse_in_timezone("0 9 * * *", "Europe/Dublin").unwrap();
  assert_eq!(dublin.next_utc_secs_after(utc(2026, 1, 15, 0, 0, 0)), Some(utc(2026, 1, 15, 9, 0, 0)));
  assert_eq!(dublin.next_utc_secs_after(utc(2026, 7, 15, 0, 0, 0)), Some(utc(2026, 7, 15, 8, 0, 0)));

  // Leap year Feb 29 across DST zones (including 8-year jump 2096 -> 2104 skipping 2100).
  let ny_leap = CronSchedule::parse_in_timezone("0 9 29 2 *", "America/New_York").unwrap();
  assert_eq!(ny_leap.next_utc_secs_after(utc(2024, 2, 29, 14, 0, 0)), Some(utc(2028, 2, 29, 14, 0, 0)));
  assert_eq!(ny_leap.next_utc_secs_after(utc(2096, 2, 29, 14, 0, 0)), Some(utc(2104, 2, 29, 14, 0, 0)));
  // Sydney is in DST (+11) on Feb 29: 2024-02-29 09:00 AEDT = 2024-02-28 22:00Z.
  let syd_leap = CronSchedule::parse_in_timezone("0 9 29 2 *", "Australia/Sydney").unwrap();
  assert_eq!(syd_leap.next_utc_secs_after(utc(2024, 2, 28, 0, 0, 0)), Some(utc(2024, 2, 28, 22, 0, 0)));

  // POSIX Julian1 (J60 = always Mar 1) vs Julian0 (59 = Feb 29 in leap year, Mar 1 in non-leap year).
  let tz_j1 = CronTimeZone::parse("TST0TDT,J60/2,J305/2").unwrap();
  let tz_j0 = CronTimeZone::parse("TST0TDT,59/2,304/2").unwrap();
  // In leap year 2024: J60 is Mar 1 (so Feb 29 12:00Z is still std=0), whereas 59 is Feb 29 (so Feb 29 12:00Z is dst=+3600).
  assert_eq!(tz_j1.offset_at_utc(utc(2024, 2, 29, 12, 0, 0)), 0);
  assert_eq!(tz_j1.offset_at_utc(utc(2024, 3, 1, 12, 0, 0)), 3600);
  assert_eq!(tz_j0.offset_at_utc(utc(2024, 2, 29, 12, 0, 0)), 3600);
  // In non-leap year 2025: both J60 and 59 are Mar 1.
  assert_eq!(tz_j1.offset_at_utc(utc(2025, 2, 28, 12, 0, 0)), 0);
  assert_eq!(tz_j0.offset_at_utc(utc(2025, 2, 28, 12, 0, 0)), 0);
  assert_eq!(tz_j0.offset_at_utc(utc(2025, 3, 1, 12, 0, 0)), 3600);
}

#[cfg(feature = "cron-tz")]
#[test]
fn dst_posix_tz_parsing_validation_and_postcard_roundtrip() {
  // POSIX strings match built-in IANA aliases exactly.
  assert_eq!(CronTimeZone::parse("EST5EDT,M3.2.0,M11.1.0").unwrap(), CronTimeZone::parse("America/New_York").unwrap());
  assert_eq!(CronTimeZone::parse("CET-1CEST,M3.5.0,M10.5.0/3").unwrap(), CronTimeZone::parse("Europe/Berlin").unwrap());
  assert_eq!(CronTimeZone::parse("GMT0BST,M3.5.0/1,M10.5.0").unwrap(), CronTimeZone::parse("Europe/London").unwrap());
  assert_eq!(CronTimeZone::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").unwrap(), CronTimeZone::parse("Australia/Sydney").unwrap());
  assert_eq!(CronTimeZone::parse("LHST-10:30LHDT-11,M10.1.0,M4.1.0").unwrap(), CronTimeZone::parse("Australia/Lord_Howe").unwrap());
  assert_eq!(CronTimeZone::parse("NZST-12NZDT,M9.5.0,M4.1.0/3").unwrap(), CronTimeZone::parse("Pacific/Auckland").unwrap());
  assert_eq!(CronTimeZone::parse("JST-9").unwrap(), CronTimeZone::FixedOffset(9 * 3600));
  assert_eq!(CronTimeZone::parse("UTC0").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("<+0530>-5:30").unwrap(), CronTimeZone::FixedOffset(5 * 3600 + 1800));
  assert_eq!(CronTimeZone::parse("UTC").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("Etc/UTC").unwrap(), CronTimeZone::Utc);
  assert_eq!(CronTimeZone::parse("Asia/Tokyo").unwrap(), CronTimeZone::FixedOffset(9 * 3600));
  assert_eq!(CronTimeZone::parse("Asia/Shanghai").unwrap(), CronTimeZone::FixedOffset(8 * 3600));

  // Invalid, unknown, empty, malformed, and oversized timezone strings are rejected.
  let oversized = "A".repeat(MAX_TIMEZONE_BYTES + 1);
  for bad in [
    "",
    " ",
    "UTC ",
    " UTC",
    "Mars/Olympus",
    "America/Not_A_City",
    "EST",
    "EST5EDT",
    "EST5EDT,M3.2.0",
    "EST5EDT,M13.1.0,M11.1.0",
    "EST5EDT,M0.1.0,M11.1.0",
    "EST5EDT,M3.6.0,M11.1.0",
    "EST5EDT,M3.2.7,M11.1.0",
    "EST5EDT,J0,J100",
    "EST5EDT,J366,J100",
    "EST5EDT,366,100",
    "EST5EDT,M3.2.0,M3.2.0",
    "EST5EST5,M3.2.0,M11.1.0",
    "EST25",
    "EST-25",
    "EST5EDT,M3.2.0/200,M11.1.0",
    "EST5EDT,M3.2.0,M11.1.0,extra",
    "<+1>-1",
    oversized.as_str(),
  ] {
    let err = CronTimeZone::parse(bad).unwrap_err();
    assert!(!err.to_string().is_empty(), "expected descriptive error for timezone {bad:?}");
  }

  // Postcard wire round-trip for UTC, FixedOffset, and DST + DstPolicy.
  let policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::Both);
  for sched in [
    CronSchedule::parse("0 9 * * *").unwrap(),
    CronSchedule::parse_with_offset("0 9 * * *", 5 * 3600 + 1800).unwrap(),
    CronSchedule::parse_in_timezone("30 2 * * *", "America/New_York").unwrap().with_dst_policy(policy),
    CronSchedule::parse_in_timezone("15 2 * * *", "Australia/Lord_Howe").unwrap().with_dst_policy(DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Second)),
    CronSchedule::parse_in_timezone("0 12 * * *", "TST0TDT,J60/2,J305/2").unwrap(),
    CronSchedule::parse_in_timezone("0 12 * * *", "TST0TDT,59/2,304/2").unwrap(),
  ] {
    let bytes = postcard::to_allocvec(&sched).unwrap();
    let decoded: CronSchedule = postcard::from_bytes(&bytes).unwrap();
    assert_eq!(decoded, sched);
    assert_eq!(decoded.next_utc_secs_after(utc(2026, 3, 8, 6, 0, 0)), sched.next_utc_secs_after(utc(2026, 3, 8, 6, 0, 0)));
  }

  // Crafted invalid wire payloads are rejected on deserialization.
  let bad_fixed_wire = postcard::to_allocvec(&CronTimeZone::FixedOffset(MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert_eq!(postcard::from_bytes::<CronTimeZone>(&bad_fixed_wire), Err(postcard::Error::SerdeDeCustom));

  let bad_rule =
    DstRule::new(0, 3600, DstTransition::MonthWeekDay { month: 3, week: 2, weekday: 0, time_secs: 7200 }, DstTransition::MonthWeekDay { month: 11, week: 1, weekday: 0, time_secs: 7200 }).unwrap();
  let mut bad_sched_wire = postcard::to_allocvec(&("0 9 * * *", CronTimeZone::FixedOffset(MIN_UTC_OFFSET_SECS - 1), DstPolicy::default())).unwrap();
  assert_eq!(postcard::from_bytes::<CronSchedule>(&bad_sched_wire), Err(postcard::Error::SerdeDeCustom));
  bad_sched_wire = postcard::to_allocvec(&("0 9 * * *", CronTimeZone::Dst(bad_rule), DstPolicy::default())).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_sched_wire).is_ok());

  // Direct invalid DstTransition wire payload (month=13).
  #[derive(serde::Serialize)]
  enum BadTransition {
    MonthWeekDay { month: u8, week: u8, weekday: u8, time_secs: i32 },
  }
  let bad_tr_wire = postcard::to_allocvec(&BadTransition::MonthWeekDay { month: 13, week: 1, weekday: 0, time_secs: 7200 }).unwrap();
  assert_eq!(postcard::from_bytes::<DstTransition>(&bad_tr_wire), Err(postcard::Error::SerdeDeCustom));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "cron-tz"))]
#[tokio::test(start_paused = true)]
async fn service_job_options_timezone_dst_policy_and_next_runs_across_transitions() {
  let root = Context::new();
  let timer = TimerService;

  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let base_cron = CronSchedule::parse("30 2 * * *").unwrap();

  // Invalid timezone in JobOptions is rejected cleanly with ScheduleError::InvalidTimezone.
  let bad_res = timer.schedule_in(&root, TimerSchedule::Cron(base_cron.clone()), JobOptions::new().with_timezone(CronTimeZone::FixedOffset(MAX_UTC_OFFSET_SECS + 1)), || async {});
  assert_eq!(bad_res.unwrap_err(), ScheduleError::InvalidTimezone);

  // Schedule across 2027-03-14 America/New_York spring-forward (02:00 EST -> 03:00 EDT at 07:00:00Z).
  let start_spring_ms = utc(2027, 3, 13, 0, 0, 0) * 1000;
  let h_shift =
    timer.schedule_in(&root, TimerSchedule::Cron(base_cron.clone()), JobOptions::new().with_name("ny-spring-shift").with_timezone(ny).with_start_at_ms(start_spring_ms), || async {}).unwrap();
  assert_eq!(h_shift.timezone(), Some(ny));
  assert_eq!(h_shift.dst_policy(), None);
  assert_eq!(h_shift.next_runs(3), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 14, 7, 0, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);

  let skip_policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First);
  let h_skip = timer
    .schedule_in(&root, TimerSchedule::Cron(base_cron), JobOptions::new().with_name("ny-spring-skip").with_timezone(ny).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms), || async {})
    .unwrap();
  assert_eq!(h_skip.dst_policy(), Some(skip_policy));
  assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);

  // Schedule across 2027-11-07 America/New_York fall-back (02:00 EDT -> 01:00 EST at 06:00:00Z) with Both policy.
  let start_fall_ms = utc(2027, 11, 7, 4, 0, 0) * 1000;
  let both_policy = DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both);
  let h_fold = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("30 1 * * *").unwrap()), JobOptions::new().with_timezone(ny).with_dst_policy(both_policy).with_start_at_ms(start_fall_ms), || async {})
    .unwrap();
  assert_eq!(h_fold.next_runs(3), vec![utc(2027, 11, 7, 5, 30, 0) * 1000, utc(2027, 11, 7, 6, 30, 0) * 1000, utc(2027, 11, 8, 6, 30, 0) * 1000]);

  // Verify cron_in respects a pre-configured DST-aware CronSchedule and fires accurately via the driver.
  let now_ms = clock_now_ms(&root, &timer);
  let (tx, mut rx) = mpsc::unbounded_channel();
  let ny_every_min = CronSchedule::parse_in_timezone("0 * * * * *", "America/New_York").unwrap();
  let h_cron = timer.cron_in(&root, ny_every_min.clone(), move || {
    let tx = tx.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let expected_first = ny_every_min.next_utc_millis_after(now_ms).unwrap();
  assert_eq!(h_cron.next_run(), Some(expected_first));
  let delta_ms = (expected_first - now_ms).max(1) as u64;
  tokio::time::advance(Duration::from_millis(delta_ms)).await;
  recv_tick(&mut rx, "DST-aware cron_in tick").await;
  assert_eq!(h_cron.runs(), 1);

  h_shift.cancel();
  h_skip.cancel();
  h_fold.cancel();
  h_cron.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "cron-tz"))]
#[tokio::test(start_paused = true)]
async fn cron_reschedule_preserves_job_options_timezone_and_dst_policy() {
  let root = Context::new();
  let timer = TimerService;

  let ny = CronTimeZone::parse("America/New_York").unwrap();
  let skip_policy = DstPolicy::new(DstGapPolicy::Skip, DstFoldPolicy::First);
  let both_policy = DstPolicy::new(DstGapPolicy::ShiftForward, DstFoldPolicy::Both);

  // 1. Cron -> Cron reschedule via TimerHandle::reschedule preserves timezone + Skip gap policy across 2027-03-14 spring-forward.
  let start_spring_ms = utc(2027, 3, 13, 0, 0, 0) * 1000;
  let h_skip = timer
    .schedule_in(
      &root,
      TimerSchedule::Cron(CronSchedule::parse("30 2 * * *").unwrap()),
      JobOptions::new().with_name("resched-ny-skip").with_timezone(ny).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms),
      || async {},
    )
    .unwrap();
  assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 30, 0) * 1000, utc(2027, 3, 15, 6, 30, 0) * 1000]);

  // Reschedule with a plain UTC CronSchedule (default timezone & DST policy): job options must still apply.
  h_skip.reschedule(TimerSchedule::Cron(CronSchedule::parse("45 2 * * *").unwrap())).unwrap();
  assert_eq!(h_skip.timezone(), Some(ny));
  assert_eq!(h_skip.dst_policy(), Some(skip_policy));
  assert_eq!(h_skip.next_runs(2), vec![utc(2027, 3, 13, 7, 45, 0) * 1000, utc(2027, 3, 15, 6, 45, 0) * 1000]);

  // 2. Cron -> Cron reschedule via TimerService::reschedule_by_name preserves timezone + Both fold policy across 2027-11-07 fall-back.
  let start_fall_ms = utc(2027, 11, 7, 4, 0, 0) * 1000;
  let h_fold = timer
    .schedule_in(
      &root,
      TimerSchedule::Cron(CronSchedule::parse("30 1 * * *").unwrap()),
      JobOptions::new().with_name("resched-ny-fold").with_timezone(ny).with_dst_policy(both_policy).with_start_at_ms(start_fall_ms),
      || async {},
    )
    .unwrap();
  assert_eq!(timer.reschedule_by_name("resched-ny-fold", TimerSchedule::Cron(CronSchedule::parse("15 1 * * *").unwrap())), Ok(true));
  assert_eq!(h_fold.timezone(), Some(ny));
  assert_eq!(h_fold.dst_policy(), Some(both_policy));
  assert_eq!(h_fold.next_runs(3), vec![utc(2027, 11, 7, 5, 15, 0) * 1000, utc(2027, 11, 7, 6, 15, 0) * 1000, utc(2027, 11, 8, 6, 15, 0) * 1000]);

  // 3. Every -> Cron reschedule also applies JobOptions timezone + DST policy.
  let h_every = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_secs(3600)),
      JobOptions::new().with_name("resched-every-to-cron").with_timezone(ny).with_dst_policy(skip_policy).with_start_at_ms(start_spring_ms),
      || async {},
    )
    .unwrap();
  h_every.reschedule(TimerSchedule::Cron(CronSchedule::parse("20 2 * * *").unwrap())).unwrap();
  assert_eq!(h_every.timezone(), Some(ny));
  assert_eq!(h_every.dst_policy(), Some(skip_policy));
  assert_eq!(h_every.next_runs(2), vec![utc(2027, 3, 13, 7, 20, 0) * 1000, utc(2027, 3, 15, 6, 20, 0) * 1000]);

  h_skip.cancel();
  h_fold.cancel();
  h_every.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn jobs_ordering_and_active_list_integrity_after_spike_and_drain() {
  let root = Context::new();
  let (child_a, ctx_a) = spawn_child_ctx(&root).await;
  let (child_b, ctx_b) = spawn_child_ctx(&root).await;
  let timer = TimerService;

  // Keep handles at head, middle, and tail positions across multiple fibers.
  let keep_1 = timer.after_in(&root, Duration::from_secs(3600), async {});
  let spike_before: Vec<_> = (0..200).map(|_| timer.after_in(&ctx_b, Duration::from_secs(3600), async {})).collect();
  let keep_2 = timer.every_in(&ctx_a, Duration::from_secs(600), || async {});

  // Schedule short-lived oneshots that will complete via batched pending_evictions.
  let completed = Arc::new(AtomicUsize::new(0));
  let all_done = Arc::new(tokio::sync::Notify::new());
  const ONESHOT_SPIKE: usize = 300;
  for _ in 0..ONESHOT_SPIKE {
    let completed = Arc::clone(&completed);
    let all_done = Arc::clone(&all_done);
    let _ = timer.after_in(&root, Duration::from_millis(5), async move {
      if completed.fetch_add(1, Ordering::AcqRel) + 1 == ONESHOT_SPIKE {
        all_done.notify_one();
      }
    });
  }

  let keep_3 = timer.after_in(&root, Duration::from_secs(3600), async {});
  let spike_after: Vec<_> =
    (0..500).map(|i| if i % 2 == 0 { timer.after_in(&root, Duration::from_secs(3600), async {}) } else { timer.after_in(&ctx_b, Duration::from_secs(3600), async {}) }).collect();
  let keep_4 = timer.after_in(&ctx_a, Duration::from_secs(3600), async {});

  // Schedule staggered surviving timers in reverse deadline order across root and ctx_a
  // so child_b.dispose() triggers cancel_fiber -> heap_compact_marked across surviving deadlines.
  const ORDERED_SURVIVORS: usize = 8;
  let (surv_tx, mut surv_rx) = mpsc::unbounded_channel::<usize>();
  let mut ordered_ids = Vec::with_capacity(ORDERED_SURVIVORS);
  for i in (0..ORDERED_SURVIVORS).rev() {
    let tx = surv_tx.clone();
    let delay_ms = 50 + (i as u64) * 15;
    let ctx = if i % 2 == 0 { &root } else { &ctx_a };
    let h = timer.after_in(ctx, Duration::from_millis(delay_ms), async move {
      let _ = tx.send(i);
    });
    ordered_ids.push(h.id());
  }

  // Cancel half the spike directly, dispose child_b to unlink via cancel_fiber + heap_compact_marked, and let oneshots complete.
  for (i, h) in spike_before.iter().enumerate() {
    if i % 2 == 0 {
      h.cancel();
    }
  }
  for (i, h) in spike_after.iter().enumerate() {
    if i % 2 == 0 {
      h.cancel();
    }
  }
  child_b.dispose().await.unwrap();

  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&all_done, "oneshot spike completion").await;

  let mut expected_ids = vec![keep_1.id(), keep_2.id(), keep_3.id(), keep_4.id()];
  expected_ids.extend_from_slice(&ordered_ids);
  let listed_ids: Vec<u64> = timer.jobs().into_iter().map(|h| h.id()).collect();
  assert_eq!(listed_ids, expected_ids);
  assert_eq!(timer.active_count(), 4 + ORDERED_SURVIVORS);
  assert!(timer.jobs().iter().all(TimerHandle::is_active));

  // Advance virtual time in steps past all staggered surviving timers and verify exact deadline firing order after heap_compact_marked.
  let mut fired_order = Vec::with_capacity(ORDERED_SURVIVORS);
  for _ in 0..14 {
    tokio::time::advance(Duration::from_millis(15)).await;
    while let Ok(v) = surv_rx.try_recv() {
      fired_order.push(v);
    }
  }
  while fired_order.len() < ORDERED_SURVIVORS {
    fired_order.push(recv_tick(&mut surv_rx, "post-cancel_fiber surviving timer").await);
  }
  assert_eq!(fired_order, (0..ORDERED_SURVIVORS).collect::<Vec<_>>());
  assert!(surv_rx.try_recv().is_err());

  let keep_ids = vec![keep_1.id(), keep_2.id(), keep_3.id(), keep_4.id()];
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), keep_ids);
  assert_eq!(timer.active_count(), 4);

  // Unlink middle, head, tail, and last remaining node from active list.
  keep_3.cancel();
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_1.id(), keep_2.id(), keep_4.id()]);
  keep_4.cancel();
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_1.id(), keep_2.id()]);
  keep_1.cancel();
  assert_eq!(timer.jobs().into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![keep_2.id()]);
  child_a.dispose().await.unwrap();
  assert!(timer.jobs().is_empty());
  assert_eq!(timer.active_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn named_cancel_and_reschedule_cover_active_inactive_paused_and_running_states() {
  let root = Context::new();
  let timer = TimerService;

  // Missing names.
  assert!(!timer.cancel_by_name("does-not-exist"));
  assert_eq!(timer.reschedule_by_name("does-not-exist", TimerSchedule::After(Duration::from_secs(1))), Ok(false));

  // Active named repeating timer: single-lock reschedule_by_name preserves ID/name and updates firing period.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(60)), JobOptions::new().with_name("named-repeat"), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  let orig_id = h.id();
  let first_next = h.next_run().unwrap();

  assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(Duration::from_millis(20))), Ok(true));
  assert_eq!(h.id(), orig_id);
  assert_eq!(h.name(), Some("named-repeat"));
  assert!(h.next_run().unwrap() < first_next);

  tokio::time::advance(Duration::from_millis(25)).await;
  recv_tick(&mut rx, "rescheduled named repeat tick").await;
  assert_eq!(h.runs(), 1);

  // Paused named timer: reschedule_by_name succeeds and keeps paused state until resumed.
  assert!(h.pause());
  assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(Duration::from_millis(15))), Ok(true));
  assert!(h.is_paused());
  assert_eq!(h.next_run(), None);
  assert!(h.resume());
  tokio::time::advance(Duration::from_millis(20)).await;
  recv_tick(&mut rx, "resumed rescheduled named repeat tick").await;
  assert_eq!(h.runs(), 2);

  // Single-lock cancel_by_name cancels once and returns false on subsequent call.
  assert!(timer.cancel_by_name("named-repeat"));
  assert!(!timer.cancel_by_name("named-repeat"));
  assert_eq!(timer.reschedule_by_name("named-repeat", TimerSchedule::Every(Duration::from_millis(10))), Ok(false));
  assert!(h.is_cancelled());
  assert!(timer.job_by_name("named-repeat").is_none());

  // Completed named oneshot: returns false / Ok(false) and allows immediate name reuse.
  let done = Arc::new(tokio::sync::Notify::new());
  let done_clone = Arc::clone(&done);
  let _oneshot = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(5)), JobOptions::new().with_name("named-oneshot"), move || {
      let done = Arc::clone(&done_clone);
      async move {
        done.notify_one();
      }
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&done, "named oneshot completion").await;
  tokio::task::yield_now().await;

  assert!(timer.job_by_name("named-oneshot").is_none());
  assert!(!timer.cancel_by_name("named-oneshot"));
  assert_eq!(timer.reschedule_by_name("named-oneshot", TimerSchedule::After(Duration::from_secs(1))), Ok(false));

  let reused = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("named-oneshot"), || async {}).unwrap();
  assert!(reused.is_active());
  assert!(timer.cancel_by_name("named-oneshot"));

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn running_oneshot_cancellation_by_handle_name_and_fiber_preserves_exact_state() {
  struct DropSignal(Option<oneshot::Sender<()>>);
  impl Drop for DropSignal {
    fn drop(&mut self) {
      if let Some(tx) = self.0.take() {
        let _ = tx.send(());
      }
    }
  }

  let root = Context::new();
  let timer = TimerService;

  // (a) Cancel running oneshot by handle.
  let (started_tx, started_rx) = oneshot::channel();
  let (dropped_tx, dropped_rx) = oneshot::channel();
  let started_slot = Arc::new(Mutex::new(Some(started_tx)));
  let dropped_slot = Arc::new(Mutex::new(Some(dropped_tx)));
  let h1 = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(5)), JobOptions::new().with_name("run-cancel-handle"), move || {
      let started = started_slot.lock().unwrap().take();
      let dropped = dropped_slot.lock().unwrap().take();
      async move {
        let _guard = DropSignal(dropped);
        if let Some(tx) = started {
          let _ = tx.send(());
        }
        std::future::pending::<()>().await;
      }
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(5)).await;
  recv_oneshot(started_rx, "h1 started").await.unwrap();
  assert!(h1.is_running());
  assert_eq!(timer.active_count(), 1);
  assert_eq!(timer.reschedule_by_name("run-cancel-handle", TimerSchedule::After(Duration::from_secs(5))), Err(ScheduleError::UnsupportedReschedule));

  h1.cancel();
  recv_oneshot(dropped_rx, "h1 future dropped").await.unwrap();
  assert!(h1.is_cancelled());
  assert!(!h1.is_active());
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  assert!(timer.job_by_name("run-cancel-handle").is_none());

  // (b) Cancel running oneshot by name (single-lock cancel_by_name).
  let (started_tx, started_rx) = oneshot::channel();
  let (dropped_tx, dropped_rx) = oneshot::channel();
  let started_slot = Arc::new(Mutex::new(Some(started_tx)));
  let dropped_slot = Arc::new(Mutex::new(Some(dropped_tx)));
  let h2 = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(5)), JobOptions::new().with_name("run-cancel-name"), move || {
      let started = started_slot.lock().unwrap().take();
      let dropped = dropped_slot.lock().unwrap().take();
      async move {
        let _guard = DropSignal(dropped);
        if let Some(tx) = started {
          let _ = tx.send(());
        }
        std::future::pending::<()>().await;
      }
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(5)).await;
  recv_oneshot(started_rx, "h2 started").await.unwrap();
  assert!(timer.cancel_by_name("run-cancel-name"));
  recv_oneshot(dropped_rx, "h2 future dropped").await.unwrap();
  assert!(h2.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());

  // (c) Cancel running oneshot via fiber disposal.
  let (child, child_ctx) = spawn_child_ctx(&root).await;
  let (started_tx, started_rx) = oneshot::channel();
  let (dropped_tx, dropped_rx) = oneshot::channel();
  let h3 = timer.after_in(&child_ctx, Duration::from_millis(5), async move {
    let _guard = DropSignal(Some(dropped_tx));
    let _ = started_tx.send(());
    std::future::pending::<()>().await;
  });
  tokio::time::advance(Duration::from_millis(5)).await;
  recv_oneshot(started_rx, "h3 started").await.unwrap();
  assert_eq!(timer.jobs_in(&child_ctx).len(), 1);
  child.dispose().await.unwrap();
  recv_oneshot(dropped_rx, "h3 future dropped").await.unwrap();
  assert!(h3.is_cancelled());
  assert_eq!(timer.active_count(), 0);
  assert!(timer.jobs().is_empty());
  assert!(timer.jobs_in(&child_ctx).is_empty());

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batched_oneshot_burst_evicts_and_prunes_idle_scheduler_cleanly() {
  let root = Context::new();
  let timer = TimerService;

  // Burst past PENDING_EVICT_WAKE_THRESHOLD so both threshold and active_count==0 wakeups are exercised.
  const BURST: usize = 400;
  let done = Arc::new(AtomicUsize::new(0));
  let all_done = Arc::new(tokio::sync::Notify::new());
  for _ in 0..BURST {
    let done = Arc::clone(&done);
    let all_done = Arc::clone(&all_done);
    let _ = timer.after_in(&root, Duration::ZERO, async move {
      if done.fetch_add(1, Ordering::AcqRel) + 1 == BURST {
        all_done.notify_one();
      }
    });
  }
  wait_notified(&all_done, "oneshot burst completion").await;

  // Yield until CallbackExitGuard::drop finishes for the final task.
  yield_until(|| timer.active_count() == 0, "oneshot burst active_count drain").await;
  assert!(timer.jobs().is_empty());

  // Exercise the concurrent running-oneshot completion + paused-timer cancellation race:
  // active_count reaches 0 across two threads while heap is empty.
  let gate = Arc::new(tokio::sync::Notify::new());
  let (started_tx, started_rx) = oneshot::channel();
  let (finished_tx, finished_rx) = oneshot::channel();
  let gate_clone = Arc::clone(&gate);
  let _running = timer.after_in(&root, Duration::ZERO, async move {
    let _ = started_tx.send(());
    wait_notified(&gate_clone, "gated oneshot release").await;
    let _ = finished_tx.send(());
  });
  let paused = timer.after_in(&root, Duration::from_secs(3600), async {});
  assert!(paused.pause());
  recv_oneshot(started_rx, "gated oneshot started").await.unwrap();

  gate.notify_one();
  paused.cancel();
  recv_oneshot(finished_rx, "gated oneshot finished").await.unwrap();
  yield_until(|| timer.active_count() == 0, "gated oneshot active_count drain").await;
  assert!(timer.jobs().is_empty());

  // Scheduling a fresh timer after idle pruning must still fire cleanly.
  let (after_tx, after_rx) = oneshot::channel();
  let _fresh = timer.after_in(&root, Duration::ZERO, async move {
    let _ = after_tx.send(42u32);
  });
  assert_eq!(recv_oneshot(after_rx, "post-prune fresh oneshot").await.unwrap(), 42);
  yield_until(|| timer.active_count() == 0, "post-prune fresh oneshot active_count drain").await;
  assert!(timer.jobs().is_empty());

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
struct CustomTimerErr(&'static str);

#[cfg(not(target_arch = "wasm32"))]
impl From<CustomTimerErr> for CoreError {
  fn from(err: CustomTimerErr) -> Self {
    Self::custom(err.0)
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn failure_policy_validation_and_inactive_handle_telemetry() {
  let root = Context::new();
  let timer = TimerService;

  // Reject zero max_consecutive_failures.
  let err = timer.schedule_in(&root, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_max_consecutive_failures(0), || async {}).unwrap_err();
  assert_eq!(err, ScheduleError::InvalidFailurePolicy);
  assert!(!err.to_string().is_empty());

  // Reject zero initial_delay.
  let err = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_secs(1)),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::ZERO, max_delay: Duration::from_secs(1), multiplier: 2 }),
      || async {},
    )
    .unwrap_err();
  assert_eq!(err, ScheduleError::InvalidFailurePolicy);

  // Reject max_delay < initial_delay.
  let err = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_secs(1)),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_secs(5), max_delay: Duration::from_secs(1), multiplier: 2 }),
      || async {},
    )
    .unwrap_err();
  assert_eq!(err, ScheduleError::InvalidFailurePolicy);

  // Reject multiplier == 0.
  let err = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_secs(1)),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_secs(1), max_delay: Duration::from_secs(5), multiplier: 0 }),
      || async {},
    )
    .unwrap_err();
  assert_eq!(err, ScheduleError::InvalidFailurePolicy);

  // Valid constant backoff (multiplier == 1, max_delay == initial_delay) is accepted.
  let policy = FailurePolicy::Backoff { initial_delay: Duration::from_millis(50), max_delay: Duration::from_millis(50), multiplier: 1 };
  let h = timer
    .try_schedule_in(&root, TimerSchedule::Every(Duration::from_secs(1)), JobOptions::new().with_failure_policy(policy).with_max_consecutive_failures(2), || async { Ok::<(), CustomTimerErr>(()) })
    .unwrap();
  assert_eq!(h.failure_policy(), Some(policy));
  assert_eq!(h.max_consecutive_failures(), Some(2));
  assert_eq!(h.error_count(), 0);
  assert_eq!(h.consecutive_failures(), 0);
  assert_eq!(h.last_error_at(), None);
  assert_eq!(h.last_run_duration(), None);
  h.cancel();

  // Inactive handle telemetry defaults.
  let (child, child_ctx) = spawn_child_ctx(&root).await;
  child.dispose().await.unwrap();
  let inactive = timer.after_in(&child_ctx, Duration::from_secs(1), async {});
  assert_eq!(inactive.error_count(), 0);
  assert_eq!(inactive.consecutive_failures(), 0);
  assert_eq!(inactive.last_error_at(), None);
  assert_eq!(inactive.last_run_duration(), None);
  assert_eq!(inactive.failure_policy(), None);
  assert_eq!(inactive.max_consecutive_failures(), None);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn failure_policy_stop_on_error_halts_on_err_panic_and_timeout() {
  let root = Context::new();
  let timer = TimerService;
  let errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let err_log = Arc::clone(&errors);
  let _err_sub = root.on_default::<ErrorEvent, _>(move |ev| {
    err_log.lock().unwrap().push(ev.error.to_string());
    Ok(())
  });

  // 1. StopOnError on fallible Err return.
  let (tx1, mut rx1) = mpsc::unbounded_channel();
  let h_err = timer
    .try_schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("stop-err").with_failure_policy(FailurePolicy::StopOnError), move || {
      let tx = tx1.clone();
      async move {
        tokio::time::sleep(Duration::from_millis(12)).await;
        let _ = tx.send(());
        Err(CustomTimerErr("boom-err"))
      }
    })
    .unwrap();

  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::time::advance(Duration::from_millis(12)).await;
  recv_tick(&mut rx1, "stop-err run").await;
  yield_until(|| !h_err.is_active(), "stop-err eviction").await;
  assert!(!h_err.is_active());
  assert!(!h_err.is_cancelled());
  assert_eq!(h_err.runs(), 1);
  assert_eq!(h_err.error_count(), 1);
  assert_eq!(h_err.consecutive_failures(), 1);
  assert!(h_err.last_error_at().is_some());
  assert_eq!(h_err.last_run_duration(), Some(Duration::from_millis(12)));
  assert!(!timer.has_job("stop-err"));

  // Advancing further must not re-fire.
  tokio::time::advance(Duration::from_millis(200)).await;
  tokio::task::yield_now().await;
  assert_eq!(h_err.runs(), 1);

  // 2. StopOnError on panic.
  let (tx2, mut rx2) = mpsc::unbounded_channel();
  let h_panic = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_name("stop-panic").with_failure_policy(FailurePolicy::StopOnError), move || {
      let tx = tx2.clone();
      async move {
        let _ = tx.send(());
        panic!("boom-panic");
      }
    })
    .unwrap();

  tokio::time::advance(Duration::from_millis(50)).await;
  recv_tick(&mut rx2, "stop-panic run").await;
  yield_until(|| !h_panic.is_active(), "stop-panic eviction").await;
  assert!(!h_panic.is_active());
  assert!(!h_panic.is_cancelled());
  assert_eq!(h_panic.runs(), 1);
  assert_eq!(h_panic.error_count(), 1);
  assert_eq!(h_panic.consecutive_failures(), 1);
  assert!(h_panic.last_error_at().is_some());
  assert_eq!(h_panic.last_run_duration(), Some(Duration::ZERO));
  assert!(!timer.has_job("stop-panic"));

  // 3. StopOnError on timeout.
  let h_timeout = timer
    .schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new().with_name("stop-timeout").with_run_timeout(Duration::from_millis(20)).with_failure_policy(FailurePolicy::StopOnError),
      || async {
        std::future::pending::<()>().await;
      },
    )
    .unwrap();

  tokio::time::advance(Duration::from_millis(50)).await;
  tokio::time::advance(Duration::from_millis(20)).await;
  yield_until(|| !h_timeout.is_active(), "stop-timeout eviction").await;
  assert!(!h_timeout.is_active());
  assert!(!h_timeout.is_cancelled());
  assert_eq!(h_timeout.runs(), 1);
  assert_eq!(h_timeout.error_count(), 1);
  assert_eq!(h_timeout.consecutive_failures(), 1);
  assert!(h_timeout.last_error_at().is_some());
  assert_eq!(h_timeout.last_run_duration(), Some(Duration::from_millis(20)));
  assert!(!timer.has_job("stop-timeout"));
  assert_eq!(timer.active_count(), 0);

  {
    let recorded = errors.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(recorded[0].contains("boom-err"));
    assert!(recorded[1].contains("boom-panic"));
    assert!(recorded[2].contains("timed out") || recorded[2].contains("timeout") || recorded[2].contains("Timeout"));
  }

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn failure_policy_backoff_progression_cap_recovery_and_circuit_breaker() {
  let root = Context::new();
  let timer = TimerService;
  let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));

  // 1. Exponential backoff progression, cap, and cadence recovery on Every.
  let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
  let attempt = Arc::new(AtomicUsize::new(0));
  let attempt_cl = Arc::clone(&attempt);
  let h = timer
    .try_schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(1_000)),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_millis(100), max_delay: Duration::from_millis(350), multiplier: 2 }),
      move || {
        let n = attempt_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n <= 4 { Err(CustomTimerErr("transient")) } else { Ok(()) }
        }
      },
    )
    .unwrap();

  let t0 = tokio::time::Instant::now();
  // Run 1 at +1000ms -> fails (streak=1, next backoff=100ms).
  tokio::time::advance(Duration::from_millis(1_000)).await;
  let (n1, at1) = recv_tick(&mut rx, "run 1").await;
  assert_eq!(n1, 1);
  assert_eq!(at1.duration_since(t0), Duration::from_millis(1_000));
  yield_until(|| h.consecutive_failures() == 1 && !h.is_running(), "run 1 complete").await;

  // Run 2 at +100ms -> fails (streak=2, next backoff=200ms).
  tokio::time::advance(Duration::from_millis(99)).await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err(), "backoff 1 must not fire early");
  tokio::time::advance(Duration::from_millis(1)).await;
  let (n2, at2) = recv_tick(&mut rx, "run 2").await;
  assert_eq!(n2, 2);
  assert_eq!(at2.duration_since(at1), Duration::from_millis(100));
  yield_until(|| h.consecutive_failures() == 2 && !h.is_running(), "run 2 complete").await;

  // Run 3 at +200ms -> fails (streak=3, next backoff=min(400, 350)=350ms).
  tokio::time::advance(Duration::from_millis(199)).await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err(), "backoff 2 must not fire early");
  tokio::time::advance(Duration::from_millis(1)).await;
  let (n3, at3) = recv_tick(&mut rx, "run 3").await;
  assert_eq!(n3, 3);
  assert_eq!(at3.duration_since(at2), Duration::from_millis(200));
  yield_until(|| h.consecutive_failures() == 3 && !h.is_running(), "run 3 complete").await;

  // Run 4 at +350ms (capped) -> fails (streak=4, next backoff=350ms).
  tokio::time::advance(Duration::from_millis(349)).await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err(), "backoff 3 must not fire early");
  tokio::time::advance(Duration::from_millis(1)).await;
  let (n4, at4) = recv_tick(&mut rx, "run 4").await;
  assert_eq!(n4, 4);
  assert_eq!(at4.duration_since(at3), Duration::from_millis(350));
  yield_until(|| h.consecutive_failures() == 4 && !h.is_running(), "run 4 complete").await;

  // Run 5 at +350ms (still capped) -> succeeds! Consecutive failures reset to 0, normal 1000ms cadence resumes.
  tokio::time::advance(Duration::from_millis(350)).await;
  let (n5, at5) = recv_tick(&mut rx, "run 5").await;
  assert_eq!(n5, 5);
  assert_eq!(at5.duration_since(at4), Duration::from_millis(350));
  yield_until(|| h.consecutive_failures() == 0 && !h.is_running(), "run 5 recovery").await;
  assert_eq!(h.error_count(), 4);
  assert_eq!(h.consecutive_failures(), 0);
  assert!(h.last_error_at().is_some());

  // Run 6 resumes normal 1000ms cadence (not 350ms).
  tokio::time::advance(Duration::from_millis(500)).await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err(), "normal cadence must not fire at backoff interval");
  tokio::time::advance(Duration::from_millis(500)).await;
  let (n6, at6) = recv_tick(&mut rx, "run 6").await;
  assert_eq!(n6, 6);
  assert_eq!(at6.duration_since(at5), Duration::from_millis(1_000));
  h.cancel();

  // 2. max_consecutive_failures circuit breaker with mid-streak recovery.
  let (tx_cb, mut rx_cb) = mpsc::unbounded_channel::<usize>();
  let cb_n = Arc::new(AtomicUsize::new(0));
  let cb_n_cl = Arc::clone(&cb_n);
  let h_cb = timer
    .try_schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new()
        .with_name("circuit-breaker")
        .with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_millis(40), max_delay: Duration::from_millis(200), multiplier: 2 })
        .with_max_consecutive_failures(3),
      move || {
        let n = cb_n_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx_cb.clone();
        async move {
          let _ = tx.send(n);
          // Fail on 1, 2; succeed on 3 (resets streak); fail on 4, 5, 6 (trips circuit breaker on 6).
          if n == 3 { Ok(()) } else { Err(CustomTimerErr("down")) }
        }
      },
    )
    .unwrap();

  // Run 1 (+50ms, fail streak 1), Run 2 (+40ms, fail streak 2), Run 3 (+80ms, ok -> streak 0).
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 1").await, 1);
  tokio::time::advance(Duration::from_millis(40)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 2").await, 2);
  tokio::time::advance(Duration::from_millis(80)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 3").await, 3);
  yield_until(|| h_cb.consecutive_failures() == 0 && h_cb.runs() == 3 && !h_cb.is_running(), "cb 3 reset").await;
  assert!(h_cb.is_active());
  assert_eq!(h_cb.error_count(), 2);

  // Run 4 (+50ms, fail streak 1), Run 5 (+40ms, fail streak 2), Run 6 (+80ms, fail streak 3 -> evict).
  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 4").await, 4);
  tokio::time::advance(Duration::from_millis(40)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 5").await, 5);
  tokio::time::advance(Duration::from_millis(80)).await;
  assert_eq!(recv_tick(&mut rx_cb, "cb 6").await, 6);
  yield_until(|| !h_cb.is_active(), "cb eviction").await;

  assert!(!h_cb.is_active());
  assert!(!h_cb.is_cancelled());
  assert_eq!(h_cb.runs(), 6);
  assert_eq!(h_cb.error_count(), 5);
  assert_eq!(h_cb.consecutive_failures(), 3);
  assert!(!timer.has_job("circuit-breaker"));
  assert_eq!(timer.active_count(), 0);

  tokio::time::advance(Duration::from_secs(5)).await;
  tokio::task::yield_now().await;
  assert_eq!(h_cb.runs(), 6);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn try_schedule_in_after_cron_backoff_and_end_at_bounds() {
  let root = Context::new();
  let timer = TimerService;
  let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));

  // 1. Fallible one-shot After records error telemetry and evicts.
  let h_after = timer
    .try_schedule_in(&root, TimerSchedule::After(Duration::from_millis(25)), JobOptions::new(), || async {
      tokio::time::sleep(Duration::from_millis(5)).await;
      Err(CustomTimerErr("oneshot-fail"))
    })
    .unwrap();
  tokio::time::advance(Duration::from_millis(25)).await;
  tokio::time::advance(Duration::from_millis(5)).await;
  yield_until(|| !h_after.is_active() && timer.active_count() == 0, "after fail evict").await;
  assert_eq!(h_after.runs(), 1);
  assert_eq!(h_after.error_count(), 1);
  assert_eq!(h_after.consecutive_failures(), 1);
  assert!(h_after.last_error_at().is_some());
  assert_eq!(h_after.last_run_duration(), Some(Duration::from_millis(5)));

  // 2. Cron job with Backoff retries on backoff delay and resumes normal cron cadence after recovery.
  let cron = CronSchedule::parse("* * * * * *").unwrap();
  let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
  let n_cron = Arc::new(AtomicUsize::new(0));
  let n_cron_cl = Arc::clone(&n_cron);
  let h_cron = timer
    .try_schedule_in(
      &root,
      TimerSchedule::Cron(cron),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_millis(120), max_delay: Duration::from_millis(500), multiplier: 2 }),
      move || {
        let n = n_cron_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let tx = tx.clone();
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n == 1 { Err(CustomTimerErr("cron-err")) } else { Ok(()) }
        }
      },
    )
    .unwrap();

  tokio::time::advance(Duration::from_secs(2)).await;
  let (c1, t1) = recv_tick(&mut rx, "cron run 1").await;
  assert_eq!(c1, 1);
  yield_until(|| h_cron.consecutive_failures() == 1 && !h_cron.is_running(), "cron run 1 failed").await;

  // Backoff fires 120ms after run 1 and succeeds.
  tokio::time::advance(Duration::from_millis(120)).await;
  let (c2, t2) = recv_tick(&mut rx, "cron run 2 backoff").await;
  assert_eq!(c2, 2);
  assert_eq!(t2.duration_since(t1), Duration::from_millis(120));
  yield_until(|| h_cron.consecutive_failures() == 0 && !h_cron.is_running(), "cron run 2 recovered").await;
  assert_eq!(h_cron.error_count(), 1);

  // Next run resumes normal 1s cron cadence.
  tokio::time::advance(Duration::from_secs(2)).await;
  let (c3, _) = recv_tick(&mut rx, "cron run 3 normal").await;
  assert_eq!(c3, 3);
  h_cron.cancel();

  // 3. Backoff respects end_at_ms and evicts when backoff exceeds end_at_ms.
  let now_ms = clock_now_ms(&root, &timer);
  let h_end = timer
    .try_schedule_in(
      &root,
      TimerSchedule::Every(Duration::from_millis(50)),
      JobOptions::new().with_end_at_ms(now_ms + 100).with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_millis(200), max_delay: Duration::from_millis(500), multiplier: 2 }),
      || async { Err(CustomTimerErr("end-at-fail")) },
    )
    .unwrap();
  tokio::time::advance(Duration::from_millis(50)).await;
  yield_until(|| !h_end.is_active(), "end_at backoff eviction").await;
  assert!(!h_end.is_active());
  assert_eq!(h_end.runs(), 1);
  assert_eq!(h_end.error_count(), 1);
  assert_eq!(timer.active_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn reschedule_invalidates_queued_triggers_for_idle_and_paused_repeating_jobs() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Idle Every: trigger() -> reschedule() invalidates the queued manual trigger and preserves the new heap deadline.
  let (tx_ev, mut rx_ev) = mpsc::unbounded_channel();
  let h_ev = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("idle-every-trig"), move || {
      let tx = tx_ev.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h_ev.trigger());
  h_ev.reschedule(TimerSchedule::Every(Duration::from_millis(80))).unwrap();

  tokio::task::yield_now().await;
  assert!(rx_ev.try_recv().is_err(), "stale manual trigger must not fire after reschedule");
  assert_eq!(h_ev.runs(), 0);

  tokio::time::advance(Duration::from_millis(79)).await;
  tokio::task::yield_now().await;
  assert!(rx_ev.try_recv().is_err(), "rescheduled Every must not fire before 80ms");

  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx_ev, "rescheduled idle Every tick").await;
  assert_eq!(h_ev.runs(), 1);
  h_ev.cancel();

  // 2. Idle Cron: trigger() -> reschedule() invalidates the queued manual trigger and fires at the new cron schedule.
  let (tx_cr, mut rx_cr) = mpsc::unbounded_channel();
  let h_cr = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("*/5 * * * * *").unwrap()), JobOptions::new().with_name("idle-cron-trig"), move || {
      let tx = tx_cr.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h_cr.trigger());
  h_cr.reschedule(TimerSchedule::Cron(CronSchedule::parse("*/2 * * * * *").unwrap())).unwrap();

  tokio::task::yield_now().await;
  assert!(rx_cr.try_recv().is_err(), "stale manual trigger must not fire after Cron reschedule");
  assert_eq!(h_cr.runs(), 0);
  assert!(h_cr.next_run().is_some());

  tokio::time::advance(Duration::from_secs(2)).await;
  recv_tick(&mut rx_cr, "rescheduled idle Cron tick").await;
  assert_eq!(h_cr.runs(), 1);
  h_cr.cancel();

  // 3. Paused Every: pause -> trigger() -> reschedule() drops the queued trigger and stays paused until resume().
  let (tx_pe, mut rx_pe) = mpsc::unbounded_channel();
  let h_pe = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("paused-every-trig"), move || {
      let tx = tx_pe.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h_pe.pause());
  assert!(h_pe.trigger());
  h_pe.reschedule(TimerSchedule::Every(Duration::from_millis(60))).unwrap();
  assert!(h_pe.is_paused());
  assert_eq!(h_pe.next_run(), None);

  tokio::time::advance(Duration::from_millis(200)).await;
  tokio::task::yield_now().await;
  assert!(rx_pe.try_recv().is_err(), "paused Every must not fire stale trigger after reschedule");
  assert_eq!(h_pe.runs(), 0);

  assert!(h_pe.resume());
  tokio::time::advance(Duration::from_millis(59)).await;
  tokio::task::yield_now().await;
  assert!(rx_pe.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx_pe, "resumed paused Every after trigger+reschedule").await;
  assert_eq!(h_pe.runs(), 1);
  h_pe.cancel();

  // 4. Paused Cron: pause -> trigger() -> reschedule() drops the queued trigger and stays paused until resume().
  let (tx_pc, mut rx_pc) = mpsc::unbounded_channel();
  let h_pc = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("*/5 * * * * *").unwrap()), JobOptions::new().with_name("paused-cron-trig"), move || {
      let tx = tx_pc.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h_pc.pause());
  assert!(h_pc.trigger());
  h_pc.reschedule(TimerSchedule::Cron(CronSchedule::parse("* * * * * *").unwrap())).unwrap();
  assert!(h_pc.is_paused());
  assert_eq!(h_pc.next_run(), None);

  tokio::time::advance(Duration::from_secs(3)).await;
  tokio::task::yield_now().await;
  assert!(rx_pc.try_recv().is_err(), "paused Cron must not fire stale trigger after reschedule");
  assert_eq!(h_pc.runs(), 0);

  assert!(h_pc.resume());
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut rx_pc, "resumed paused Cron after trigger+reschedule").await;
  assert_eq!(h_pc.runs(), 1);
  h_pc.cancel();

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn trigger_reschedule_trigger_dispatches_once_and_after_rejects_reschedule_while_triggered() {
  let root = Context::new();
  let timer = TimerService;

  // 1. trigger -> reschedule -> trigger before driver drains leaves two queue entries but dispatches once.
  let (tx, mut rx) = mpsc::unbounded_channel();
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("double-queue-trig"), move || {
      let tx = tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h.trigger());
  h.reschedule(TimerSchedule::Every(Duration::from_millis(90))).unwrap();
  assert!(h.trigger(), "second trigger after reschedule must succeed");

  recv_tick(&mut rx, "single manual trigger after reschedule").await;
  yield_until(|| !h.is_running(), "single trigger completion").await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err(), "duplicate queue entry must be skipped without a second dispatch");
  assert_eq!(h.runs(), 1);

  // Subsequent cadence follows the rescheduled 90ms interval.
  tokio::time::advance(Duration::from_millis(89)).await;
  tokio::task::yield_now().await;
  assert!(rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut rx, "post-trigger rescheduled cadence tick").await;
  assert_eq!(h.runs(), 2);
  h.cancel();

  // 2. JobBody::After rejects reschedule while a manual trigger is queued, and the queued trigger still runs.
  let (aft_tx, mut aft_rx) = mpsc::unbounded_channel();
  let h_after = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_millis(500)), JobOptions::new().with_name("after-triggered-resched"), move || {
      let tx = aft_tx.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  assert!(h_after.trigger());
  assert_eq!(h_after.reschedule(TimerSchedule::After(Duration::from_millis(100))), Err(ScheduleError::UnsupportedReschedule));
  assert_eq!(timer.reschedule_by_name("after-triggered-resched", TimerSchedule::After(Duration::from_millis(100))), Err(ScheduleError::UnsupportedReschedule));

  recv_tick(&mut aft_rx, "triggered After still executes after rejected reschedule").await;
  yield_until(|| !h_after.is_active(), "triggered After eviction").await;
  assert_eq!(h_after.runs(), 1);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn reschedule_while_running_clears_stale_next_run_until_completion() {
  let root = Context::new();
  let timer = TimerService;

  let (started_tx, mut started_rx) = mpsc::unbounded_channel();
  let (release_tx, release_rx) = oneshot::channel::<()>();
  let release_rx = Arc::new(Mutex::new(Some(release_rx)));
  let h = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(500)), JobOptions::new().with_name("running-next-run"), move || {
      let started_tx = started_tx.clone();
      let release_rx = Arc::clone(&release_rx);
      async move {
        let _ = started_tx.send(());
        let gate = release_rx.lock().unwrap().take();
        if let Some(rx) = gate {
          let _ = recv_oneshot(rx, "running reschedule gate").await;
        }
      }
    })
    .unwrap();

  assert!(h.next_run().is_some());
  tokio::time::advance(Duration::from_millis(500)).await;
  recv_tick(&mut started_rx, "running callback started").await;
  assert!(h.is_running());

  h.reschedule(TimerSchedule::Every(Duration::from_millis(45))).unwrap();
  assert!(h.is_running());
  assert_eq!(h.next_run(), None, "rescheduling a running job must clear stale next_run()");

  let _ = release_tx.send(());
  yield_until(|| !h.is_running(), "running callback finished").await;
  assert!(h.next_run().is_some(), "next_run() must be repopulated after completion");

  tokio::time::advance(Duration::from_millis(44)).await;
  tokio::task::yield_now().await;
  assert!(started_rx.try_recv().is_err());
  tokio::time::advance(Duration::from_millis(1)).await;
  recv_tick(&mut started_rx, "rescheduled tick after running completion").await;
  assert_eq!(h.runs(), 2);
  h.cancel();

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn timer_ops_in_tls_destructor_do_not_panic() {
  struct TlsTeardownGuard {
    handle: tokio::runtime::Handle,
    ctx: Context,
    ran: Arc<AtomicBool>,
  }

  impl Drop for TlsTeardownGuard {
    fn drop(&mut self) {
      let _enter = self.handle.enter();
      let timer = TimerService;
      assert_eq!(timer.active_count(), 1);
      assert!(timer.cancel_by_name("tls-teardown-target"));
      let scheduled = timer.after_in(&self.ctx, Duration::from_secs(60), async {});
      assert_eq!(timer.active_count(), 1);
      scheduled.cancel();
      assert_eq!(timer.active_count(), 0);
      self.ran.store(true, Ordering::Release);
    }
  }

  thread_local! {
    static TEARDOWN_GUARD: std::cell::RefCell<Option<TlsTeardownGuard>> = const { std::cell::RefCell::new(None) };
  }

  let root = Context::new();
  let timer = TimerService;
  let _target = timer.schedule_in(&root, TimerSchedule::After(Duration::from_secs(60)), JobOptions::new().with_name("tls-teardown-target"), || async {}).unwrap();
  assert_eq!(timer.active_count(), 1);

  let handle = tokio::runtime::Handle::current();
  let ctx = root.clone();
  let ran = Arc::new(AtomicBool::new(false));
  let ran_in_thread = Arc::clone(&ran);

  let join = std::thread::spawn(move || {
    // 1. Initialize Tokio's runtime-enter TLS first so it is torn down last.
    {
      let _enter = handle.enter();
    }
    // 2. Register our TLS destructor second so it runs after CACHED_SCHED is destroyed.
    TEARDOWN_GUARD.with(|slot| {
      *slot.borrow_mut() = Some(TlsTeardownGuard { handle: handle.clone(), ctx, ran: ran_in_thread });
    });
    // 3. Populate cordis-timer's CACHED_SCHED TLS last so LIFO teardown destroys it first.
    let _enter = handle.enter();
    assert_eq!(TimerService.active_count(), 1);
  });

  join.join().expect("thread must exit cleanly when timer ops run in a TLS destructor");
  assert!(ran.load(Ordering::Acquire), "TLS destructor must have executed");
  assert_eq!(timer.active_count(), 0);

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn paused_cron_backoff_preserved_on_resume() {
  let root = Context::new();
  let timer = TimerService;
  let _err_sub = root.on_default::<ErrorEvent, _>(|_| Ok(()));

  // 1. Cron fails while paused (paused during callback execution): resume must honor saved 250ms backoff instead of waiting 60s.
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (tx, mut rx) = mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
  let attempt = Arc::new(AtomicUsize::new(0));
  let (e_cl, r_cl, a_cl) = (Arc::clone(&entered), Arc::clone(&release), Arc::clone(&attempt));
  let h = timer
    .try_schedule_in(
      &root,
      TimerSchedule::Cron(CronSchedule::parse("0 * * * * *").unwrap()),
      JobOptions::new().with_failure_policy(FailurePolicy::Backoff { initial_delay: Duration::from_millis(250), max_delay: Duration::from_secs(2), multiplier: 2 }),
      move || {
        let n = a_cl.fetch_add(1, Ordering::SeqCst) + 1;
        let (e, r, tx) = (Arc::clone(&e_cl), Arc::clone(&r_cl), tx.clone());
        async move {
          let _ = tx.send((n, tokio::time::Instant::now()));
          if n == 1 {
            e.notify_one();
            wait_notified(&r, "paused cron backoff release").await;
            Err(CustomTimerErr("paused-cron-err"))
          } else if n == 2 {
            Err(CustomTimerErr("mid-backoff-err"))
          } else {
            Ok(())
          }
        }
      },
    )
    .unwrap();

  // Trigger run 1, pause while running, then release so it fails while paused.
  assert!(h.trigger());
  wait_notified(&entered, "cron run 1 entered").await;
  let (n1, _) = recv_tick(&mut rx, "cron run 1 start").await;
  assert_eq!(n1, 1);
  assert!(h.pause());
  assert!(h.is_paused());
  release.notify_one();
  yield_until(|| !h.is_running() && h.consecutive_failures() == 1, "cron run 1 fail while paused").await;

  // Must not fire while paused even after advancing 10s.
  tokio::time::advance(Duration::from_secs(10)).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h.runs(), 1);

  // Resume: must fire after the saved 250ms backoff (not the next 60s minute boundary).
  let resume_at = tokio::time::Instant::now();
  assert!(h.resume());
  tokio::time::advance(Duration::from_millis(249)).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  tokio::time::advance(Duration::from_millis(1)).await;
  let (n2, at2) = recv_tick(&mut rx, "cron run 2 resumed backoff").await;
  assert_eq!(n2, 2);
  assert_eq!(at2.duration_since(resume_at), Duration::from_millis(250));
  yield_until(|| !h.is_running() && h.consecutive_failures() == 2, "cron run 2 fail into 500ms backoff").await;

  // 2. Pause mid-backoff (500ms backoff, pause after 150ms -> 350ms remaining) and resume after 5s.
  tokio::time::advance(Duration::from_millis(150)).await;
  assert!(h.pause());
  tokio::time::advance(Duration::from_secs(5)).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));

  let resume2_at = tokio::time::Instant::now();
  assert!(h.resume());
  tokio::time::advance(Duration::from_millis(349)).await;
  assert_eq!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  tokio::time::advance(Duration::from_millis(1)).await;
  let (n3, at3) = recv_tick(&mut rx, "cron run 3 resumed mid-backoff").await;
  assert_eq!(n3, 3);
  assert_eq!(at3.duration_since(resume2_at), Duration::from_millis(350));
  yield_until(|| !h.is_running() && h.consecutive_failures() == 0, "cron run 3 recovered").await;

  // After recovery, normal 60s cron cadence resumes.
  let next_cron = h.next_run().expect("recovered cron must schedule next boundary");
  assert!(next_cron % 60_000 == 0, "recovered cron must align to minute boundary, got {next_cron}");

  h.cancel();
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn virtual_clock_drift_resync_forward_backward_deadband_and_window_bounds() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Deadband filtering (< 50ms drift ignored) + Backward NTP step delays cron until wall clock reaches target.
  let (tx_back, mut rx_back) = mpsc::unbounded_channel::<()>();
  let h_back = timer.cron_in(&root, CronSchedule::parse("0 * * * * *").unwrap(), move || {
    let tx = tx_back.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let target_ms = h_back.next_run().expect("cron next_run");
  let start_ms = clock_now_ms(&root, &timer);
  let wait_ms = (target_ms - start_ms).max(1) as u64;

  // Small 20ms shift is inside the 50ms deadband and does not perturb wall-clock tracking.
  timer.__test_shift_wall_clock_ms(20);
  // Shift backward by 45s (net -44,980ms, well past deadband).
  timer.__test_shift_wall_clock_ms(-45_000);

  // Advance by original wait_ms: driver wakes, detects backward drift, and must NOT fire early.
  tokio::time::advance(Duration::from_millis(wait_ms)).await;
  tokio::task::yield_now().await;
  assert_eq!(rx_back.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h_back.runs(), 0);

  // Advance another 44s: still before wall-clock target.
  tokio::time::advance(Duration::from_secs(44)).await;
  tokio::task::yield_now().await;
  assert_eq!(rx_back.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h_back.runs(), 0);

  // Advance final 2s: wall clock reaches target_ms and cron fires cleanly.
  tokio::time::advance(Duration::from_secs(2)).await;
  recv_tick(&mut rx_back, "backward-drift aligned cron tick").await;
  assert_eq!(h_back.runs(), 1);
  h_back.cancel();

  // 2. Forward step (simulated 1-hour host suspend): 60s wall-clock sleep chunk recovers without waiting an hour,
  //    firing an hourly cron and expiring a windowed end_at_ms job.
  let (tx_hr, mut rx_hr) = mpsc::unbounded_channel::<()>();
  let h_hr = timer.cron_in(&root, CronSchedule::parse("0 0 * * * *").unwrap(), move || {
    let tx = tx_hr.clone();
    async move {
      let _ = tx.send(());
    }
  });
  let now_ms = clock_now_ms(&root, &timer);
  let (tx_win, mut rx_win) = mpsc::unbounded_channel::<()>();
  let h_win = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(300)), JobOptions::new().with_name("suspend-window").with_end_at_ms(now_ms + 120_000), move || {
      let tx = tx_win.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  // Simulate 1-hour host suspend while driver is sleeping.
  timer.__test_shift_wall_clock_ms(3_600_000);
  // Advance only 60s (the wall-clock sleep chunk cap), NOT 3600s!
  tokio::time::advance(Duration::from_secs(60)).await;
  recv_tick(&mut rx_hr, "post-suspend hourly cron recovery").await;
  assert_eq!(h_hr.runs(), 1);

  // Windowed job past end_at_ms must be evicted and dropped without firing.
  yield_until(|| !h_win.is_active() && !timer.has_job("suspend-window"), "post-suspend expired window eviction").await;
  assert_eq!(rx_win.try_recv(), Err(mpsc::error::TryRecvError::Disconnected));
  assert_eq!(h_win.runs(), 0);

  h_hr.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn job_groups_bulk_list_pause_resume_cancel_and_empty_cleanup() {
  let root = Context::new();
  let (child, child_ctx) = spawn_child_ctx(&root).await;
  let timer = TimerService;

  assert!(timer.jobs_in_group("missing").is_empty());
  assert_eq!(timer.pause_group("missing"), 0);
  assert_eq!(timer.resume_group("missing"), 0);
  assert_eq!(timer.cancel_group("missing"), 0);

  let (sync_tx, mut sync_rx) = mpsc::unbounded_channel::<&'static str>();
  let (clean_tx, mut clean_rx) = mpsc::unbounded_channel::<&'static str>();
  let (solo_tx, mut solo_rx) = mpsc::unbounded_channel::<()>();

  let st1 = sync_tx.clone();
  let h_s1 = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_group("sync"), move || {
      let tx = st1.clone();
      async move {
        let _ = tx.send("s1");
      }
    })
    .unwrap();
  let st2 = sync_tx.clone();
  let h_s2 = timer
    .schedule_in(&child_ctx, TimerSchedule::After(Duration::from_millis(80)), JobOptions::new().with_group("sync"), move || {
      let tx = st2.clone();
      async move {
        let _ = tx.send("s2");
      }
    })
    .unwrap();
  let ct1 = clean_tx.clone();
  let h_c1 = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_millis(50)), JobOptions::new().with_group("cleanup"), move || {
      let tx = ct1.clone();
      async move {
        let _ = tx.send("c1");
      }
    })
    .unwrap();
  let ct2 = clean_tx.clone();
  let h_c2 = timer
    .schedule_in(&child_ctx, TimerSchedule::After(Duration::from_millis(30)), JobOptions::new().with_group("cleanup"), move || {
      let tx = ct2.clone();
      async move {
        let _ = tx.send("c2");
      }
    })
    .unwrap();
  let h_solo = timer.after_in(&root, Duration::from_millis(50), async move {
    let _ = solo_tx.send(());
  });

  assert_eq!(h_s1.group(), Some("sync"));
  assert_eq!(h_c1.group(), Some("cleanup"));
  assert_eq!(h_solo.group(), None);
  assert_eq!(timer.__test_group_map_len(), 2);
  assert_eq!(timer.jobs_in_group("sync").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_s1.id(), h_s2.id()]);
  assert_eq!(timer.jobs_in_group("cleanup").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_c1.id(), h_c2.id()]);

  // Pause "sync" only: "cleanup" and ungrouped jobs keep firing.
  assert_eq!(timer.pause_group("sync"), 2);
  assert_eq!(timer.pause_group("sync"), 0);
  assert!(h_s1.is_paused() && h_s2.is_paused());
  assert!(!h_c1.is_paused() && !h_solo.is_paused());

  tokio::time::advance(Duration::from_millis(50)).await;
  assert_eq!(recv_tick(&mut clean_rx, "cleanup oneshot c2").await, "c2");
  assert_eq!(recv_tick(&mut clean_rx, "cleanup every c1").await, "c1");
  recv_tick(&mut solo_rx, "ungrouped solo").await;
  assert_eq!(sync_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  yield_until(|| !h_c2.is_active(), "c2 natural completion").await;
  assert_eq!(timer.jobs_in_group("cleanup").into_iter().map(|h| h.id()).collect::<Vec<_>>(), vec![h_c1.id()]);

  // Resume "sync": both jobs fire on their remaining delays (50ms and 80ms).
  assert_eq!(timer.resume_group("sync"), 2);
  assert_eq!(timer.resume_group("sync"), 0);
  assert!(!h_s1.is_paused() && !h_s2.is_paused());
  tokio::time::advance(Duration::from_millis(80)).await;
  assert_eq!(recv_tick(&mut sync_rx, "resumed sync tick 1").await, "s1");
  assert_eq!(recv_tick(&mut sync_rx, "resumed sync tick 2").await, "s2");
  yield_until(|| !h_s2.is_active(), "s2 completion").await;

  // Cancel "sync": removes remaining s1 and cleans up the empty "sync" map entry while leaving "cleanup" intact.
  assert_eq!(timer.cancel_group("sync"), 1);
  assert_eq!(timer.cancel_group("sync"), 0);
  assert!(h_s1.is_cancelled());
  assert!(timer.jobs_in_group("sync").is_empty());
  assert_eq!(timer.__test_group_map_len(), 1);
  assert!(h_c1.is_active());

  // Fiber disposal unlinks grouped jobs and removes empty group map entries.
  let h_c3 = timer.schedule_in(&child_ctx, TimerSchedule::Every(Duration::from_secs(10)), JobOptions::new().with_group("child-only"), || async {}).unwrap();
  assert_eq!(timer.__test_group_map_len(), 2);
  child.dispose().await.unwrap();
  assert!(h_c3.is_cancelled());
  assert!(timer.jobs_in_group("child-only").is_empty());
  assert_eq!(timer.__test_group_map_len(), 1);

  h_c1.cancel();
  assert_eq!(timer.__test_group_map_len(), 0);
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn wait_idle_and_drain_clean_completion_and_timeout() {
  let metrics = tokio::runtime::Handle::current().metrics();
  let baseline = metrics.num_alive_tasks();
  let root = Context::new();
  let timer = TimerService;

  // 1. wait_idle returns true immediately when nothing is running.
  assert!(timer.wait_idle(Some(Duration::ZERO)).await);
  assert_eq!(timer.drain(Some(Duration::ZERO)).await, DrainOutcome::Idle);

  // 2. wait_idle awaits in-flight callbacks without halting future scheduling.
  let entered = Arc::new(tokio::sync::Notify::new());
  let release = Arc::new(tokio::sync::Notify::new());
  let (e1, r1) = (Arc::clone(&entered), Arc::clone(&release));
  let h_rep = timer.every_in(&root, Duration::from_millis(50), move || {
    let (e, r) = (Arc::clone(&e1), Arc::clone(&r1));
    async move {
      e.notify_one();
      wait_notified(&r, "wait_idle repeat release").await;
    }
  });
  tokio::time::advance(Duration::from_millis(50)).await;
  wait_notified(&entered, "wait_idle repeat entered").await;
  assert!(h_rep.is_running());

  // Times out while callback is still blocked.
  assert!(!timer.wait_idle(Some(Duration::from_millis(10))).await);

  // Completes immediately once callback is released, and repeating job stays active.
  let wait_task = tokio::spawn(async move { TimerService.wait_idle(Some(Duration::from_secs(5))).await });
  tokio::task::yield_now().await;
  release.notify_one();
  assert!(wait_task.await.unwrap());
  assert!(h_rep.is_active());

  // 3. drain() halts queued/due triggers, rejects new schedules with ScheduleError::Draining, and awaits in-flight callback.
  let entered2 = Arc::new(tokio::sync::Notify::new());
  let release2 = Arc::new(tokio::sync::Notify::new());
  let (e2, r2) = (Arc::clone(&entered2), Arc::clone(&release2));
  let h_inflight = timer.after_in(&root, Duration::from_millis(10), async move {
    e2.notify_one();
    wait_notified(&r2, "drain in-flight release").await;
  });
  let pending_fired = Arc::new(AtomicUsize::new(0));
  let pf = Arc::clone(&pending_fired);
  let h_pending = timer.after_in(&root, Duration::from_millis(20), async move {
    pf.fetch_add(1, Ordering::SeqCst);
  });

  tokio::time::advance(Duration::from_millis(10)).await;
  wait_notified(&entered2, "drain in-flight entered").await;
  assert!(h_inflight.is_running());
  assert!(h_pending.trigger()); // queued trigger must be dropped by drain

  let mut drain_fut = std::pin::pin!(timer.drain(Some(Duration::from_secs(5))));
  // First poll enters drain_inner synchronously: sets draining=true, drops queued triggers, and cancels non-running jobs.
  assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(std::future::Future::poll(drain_fut.as_mut(), cx).is_pending())).await, "drain must wait while h_inflight is running");

  // New schedules, triggers, and reschedules are rejected while draining.
  let err = timer.schedule_in(&root, TimerSchedule::After(Duration::from_millis(10)), JobOptions::new(), || async {}).unwrap_err();
  assert_eq!(err, ScheduleError::Draining);
  assert!(!err.to_string().is_empty());
  assert!(!h_rep.trigger());
  assert!(h_pending.is_cancelled());

  // Release the in-flight callback -> drain resolves cleanly as Idle and prunes scheduler.
  release2.notify_one();
  let outcome = drain_fut.await;
  assert_eq!(outcome, DrainOutcome::Idle);
  assert!(outcome.is_idle());
  assert_eq!(pending_fired.load(Ordering::SeqCst), 0);
  assert_eq!(timer.active_count(), 0);
  wait_for_alive_tasks(&metrics, baseline, "driver exit after clean drain").await;

  // 4. After drain pruned the scheduler, a fresh schedule works, and drain timeout returns TimedOut without deadlock.
  let entered3 = Arc::new(tokio::sync::Notify::new());
  let release3 = Arc::new(tokio::sync::Notify::new());
  let (e3, r3) = (Arc::clone(&entered3), Arc::clone(&release3));
  let h_slow = timer.after_in(&root, Duration::from_millis(5), async move {
    e3.notify_one();
    wait_notified(&r3, "drain timeout release").await;
  });
  tokio::time::advance(Duration::from_millis(5)).await;
  wait_notified(&entered3, "drain timeout entered").await;
  assert!(h_slow.is_running());

  let timed_out = timer.drain(Some(Duration::from_millis(30))).await;
  assert_eq!(timed_out, DrainOutcome::TimedOut { remaining: 1 });
  assert!(!timed_out.is_idle());

  // Releasing the slow callback afterwards lets wait_idle succeed and driver exit cleanly.
  release3.notify_one();
  assert!(timer.wait_idle(Some(Duration::from_secs(5))).await);
  assert_eq!(timer.active_count(), 0);
  wait_for_alive_tasks(&metrics, baseline, "driver exit after timed-out drain finishes").await;

  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn wall_clock_drift_start_at_ms_and_end_at_only_relative_timers() {
  let root = Context::new();
  let timer = TimerService;

  // 1. Backward wall-clock step must NOT stall relative Every/After jobs that only set end_at_ms.
  let now_ms = clock_now_ms(&root, &timer);
  let (tx_ev, mut rx_ev) = mpsc::unbounded_channel::<()>();
  let h_ev = timer
    .schedule_in(&root, TimerSchedule::Every(Duration::from_secs(5)), JobOptions::new().with_end_at_ms(now_ms + 300_000), move || {
      let tx = tx_ev.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  let (tx_af, mut rx_af) = mpsc::unbounded_channel::<()>();
  let h_af = timer
    .schedule_in(&root, TimerSchedule::After(Duration::from_secs(5)), JobOptions::new().with_end_at_ms(now_ms + 300_000), move || {
      let tx = tx_af.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  let before_next = h_ev.next_run().expect("next_run before backward shift");
  // Step wall clock backward by 1 hour; trigger a quick wake so driver runs realign_wall_clock_jobs.
  timer.__test_shift_wall_clock_ms(-3_600_000);
  let (tx_poke, mut rx_poke) = mpsc::unbounded_channel::<()>();
  let _poke = timer.after_in(&root, Duration::from_secs(1), async move {
    let _ = tx_poke.send(());
  });
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut rx_poke, "poke after backward shift").await;

  let after_next = h_ev.next_run().expect("next_run after backward shift");
  assert!(after_next < before_next - 3_500_000, "next_run must reflect shifted UTC wall clock (before={before_next}, after={after_next})");

  // Advancing the remaining 4s must fire both relative timers on schedule (NOT stalled by 1 hour).
  tokio::time::advance(Duration::from_secs(4)).await;
  recv_tick(&mut rx_ev, "end_at-only Every after backward shift").await;
  recv_tick(&mut rx_af, "end_at-only After after backward shift").await;
  assert_eq!(h_ev.runs(), 1);
  assert_eq!(h_af.runs(), 1);
  h_ev.cancel();

  // 2. Forward wall-clock step unlocks a start_at_ms-gated job within the 60s wall-clock chunk cap.
  let base_ms = clock_now_ms(&root, &timer);
  let (tx_fwd, mut rx_fwd) = mpsc::unbounded_channel::<()>();
  let h_fwd = timer
    .schedule_in(&root, TimerSchedule::After(Duration::ZERO), JobOptions::new().with_start_at_ms(base_ms + 600_000), move || {
      let tx = tx_fwd.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  timer.__test_shift_wall_clock_ms(600_000);
  tokio::time::advance(Duration::from_secs(60)).await;
  recv_tick(&mut rx_fwd, "start_at_ms forward wall-clock unlock").await;
  assert_eq!(h_fwd.runs(), 1);

  // 3. Backward wall-clock step delays a start_at_ms-gated job until wall clock reaches start_at_ms.
  let base2_ms = clock_now_ms(&root, &timer);
  let (tx_bwd, mut rx_bwd) = mpsc::unbounded_channel::<()>();
  let h_bwd = timer
    .schedule_in(&root, TimerSchedule::After(Duration::ZERO), JobOptions::new().with_start_at_ms(base2_ms + 30_000), move || {
      let tx = tx_bwd.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();
  timer.__test_shift_wall_clock_ms(-20_000);
  tokio::time::advance(Duration::from_secs(30)).await;
  tokio::task::yield_now().await;
  assert_eq!(rx_bwd.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h_bwd.runs(), 0);
  tokio::time::advance(Duration::from_secs(20)).await;
  recv_tick(&mut rx_bwd, "start_at_ms backward wall-clock delayed fire").await;
  assert_eq!(h_bwd.runs(), 1);

  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(start_paused = true)]
async fn wall_clock_drift_cron_misfire_policies_on_forward_step() {
  let root = Context::new();
  let timer = TimerService;

  let (tx_skip, mut rx_skip) = mpsc::unbounded_channel::<()>();
  let h_skip = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("0 * * * * *").unwrap()), JobOptions::new().with_misfire(MisfirePolicy::Skip), move || {
      let tx = tx_skip.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  let (tx_burst, mut rx_burst) = mpsc::unbounded_channel::<()>();
  let h_burst = timer
    .schedule_in(&root, TimerSchedule::Cron(CronSchedule::parse("0 * * * * *").unwrap()), JobOptions::new().with_misfire(MisfirePolicy::Burst).with_max_runs(3), move || {
      let tx = tx_burst.clone();
      async move {
        let _ = tx.send(());
      }
    })
    .unwrap();

  // Jump wall clock forward by 3 minutes; advance 1s via a poke timer to trigger immediate resync.
  timer.__test_shift_wall_clock_ms(180_000);
  let (tx_poke, mut rx_poke) = mpsc::unbounded_channel::<()>();
  let _poke = timer.after_in(&root, Duration::from_secs(1), async move {
    let _ = tx_poke.send(());
  });
  tokio::time::advance(Duration::from_secs(1)).await;
  recv_tick(&mut rx_poke, "misfire resync poke").await;

  // Skip policy fires once and schedules next strictly after shifted wall clock.
  recv_tick(&mut rx_skip, "cron Skip after forward jump").await;
  assert_eq!(rx_skip.try_recv(), Err(mpsc::error::TryRecvError::Empty));
  assert_eq!(h_skip.runs(), 1);

  // Burst policy catches up all 3 missed minute ticks without advancing virtual time further.
  for i in 0..3 {
    recv_tick(&mut rx_burst, &format!("cron Burst catch-up tick {i}")).await;
  }
  assert_eq!(h_burst.runs(), 3);
  yield_until(|| !h_burst.is_active(), "burst cron completion").await;

  h_skip.cancel();
  assert_eq!(timer.active_count(), 0);
  root.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wall_clock_drift_real_runtime_resync_without_sleep_polling() {
  let root = Context::new();
  let timer = TimerService;

  let (tx, mut rx) = mpsc::unbounded_channel::<()>();
  let h = timer.cron_in(&root, CronSchedule::parse("0 * * * * *").unwrap(), move || {
    let tx = tx.clone();
    async move {
      let _ = tx.send(());
    }
  });

  // Shift UTC wall clock forward by 2 minutes on a real (non-paused) runtime, then wake driver via a zero-delay timer.
  timer.__test_shift_wall_clock_ms(120_000);
  let _wake = timer.after_in(&root, Duration::ZERO, async {});

  recv_tick(&mut rx, "real-runtime cron fired immediately after forward wall-clock shift").await;
  assert_eq!(h.runs(), 1);

  h.cancel();
  root.fiber().dispose().await.unwrap();
}
