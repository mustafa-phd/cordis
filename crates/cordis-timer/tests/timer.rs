#![forbid(unsafe_code)]

use cordis_timer::{CronError, CronSchedule, MAX_CRON_EXPR_BYTES, MAX_CRON_FIELD_SEGMENTS, MAX_UTC_OFFSET_SECS, MIN_UTC_OFFSET_SECS};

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
  // L, L-N, LW, nW nearest-weekday boundaries (Sat 1st -> Mon 3rd; Sun 31st -> Fri 29th).
  let last_day = CronSchedule::parse("0 0 L * *").unwrap();
  assert_eq!(upcoming(&last_day, utc(2024, 1, 30, 0, 0, 0), 3), vec![utc(2024, 1, 31, 0, 0, 0), utc(2024, 2, 29, 0, 0, 0), utc(2024, 3, 31, 0, 0, 0)]);

  let l_minus = CronSchedule::parse("0 0 L-2 * *").unwrap();
  assert_eq!(l_minus.next_utc_secs_after(utc(2025, 2, 1, 0, 0, 0)), Some(utc(2025, 2, 26, 0, 0, 0)));

  let lw = CronSchedule::parse("0 0 LW * *").unwrap();
  assert_eq!(lw.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 30, 0, 0, 0))); // Jan 31 2026 is Sat -> Fri 30

  let nw1 = CronSchedule::parse("0 0 1W * *").unwrap();
  assert_eq!(nw1.next_utc_secs_after(utc(2025, 1, 31, 0, 0, 0)), Some(utc(2025, 2, 3, 0, 0, 0))); // Feb 1 2025 is Sat -> Mon 3

  let nw31 = CronSchedule::parse("0 0 31W * *").unwrap();
  assert_eq!(nw31.next_utc_secs_after(utc(2025, 8, 1, 0, 0, 0)), Some(utc(2025, 8, 29, 0, 0, 0))); // Aug 31 2025 is Sun -> Fri 29

  // dL (last Friday) and d#n (3rd Monday).
  let last_fri = CronSchedule::parse("0 0 * * 5L").unwrap();
  assert_eq!(last_fri.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 30, 0, 0, 0)));
  let third_mon = CronSchedule::parse("0 0 * * 1#3").unwrap();
  assert_eq!(third_mon.next_utc_secs_after(utc(2026, 1, 1, 0, 0, 0)), Some(utc(2026, 1, 19, 0, 0, 0)));

  // Vixie OR semantics: impossible DOM (Feb 31) allowed when DOW is explicit, rejected when DOW is wildcard.
  assert!(CronSchedule::parse("0 0 31 2 *").is_err());
  let vixie = CronSchedule::parse("0 0 31 2 MON").unwrap();
  assert_eq!(vixie.next_utc_secs_after(utc(2026, 2, 1, 0, 0, 0)), Some(utc(2026, 2, 2, 0, 0, 0)));

  // Leap-year 8-year jump (2096 -> 2104, skipping non-leap 2100) and pre-1970 negative epoch.
  let feb29 = CronSchedule::parse("0 0 29 2 *").unwrap();
  assert_eq!(feb29.next_utc_secs_after(utc(2096, 2, 29, 0, 0, 0)), Some(utc(2104, 2, 29, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(utc(1968, 1, 1, 0, 0, 0)), Some(utc(1968, 2, 29, 0, 0, 0)));

  // DOW 7 (Sunday) with step and timestamp overflow.
  let dow7 = CronSchedule::parse("0 0 * * 7/2").unwrap();
  assert_eq!(dow7.next_utc_secs_after(utc(2026, 1, 3, 0, 0, 0)), Some(utc(2026, 1, 4, 0, 0, 0)));
  assert_eq!(feb29.next_utc_secs_after(i64::MAX), None);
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
  assert!(CronSchedule::parse_with_offset("* * * * *", MIN_UTC_OFFSET_SECS - 1).is_err());
  assert!(CronSchedule::parse_with_offset("* * * * *", MAX_UTC_OFFSET_SECS + 1).is_err());

  // Invalid expressions & extended tokens.
  for bad in [
    "", "@nope", "* * * *", "* * * * * * *", "60 * * * *", "* 24 * * *", "*/0 * * * *", "5-2 * * * *", "0 0 L-0 * *", "0 0 L-31 * *", "0 0 32W * *", "0 0 * * 1#0", "0 0 * * 1#6", "0 0 * * 1#2#3",
    "0 0 * * 8L", "1,,2 * * * *",
  ] {
    assert!(CronSchedule::parse(bad).is_err(), "expected error for {bad:?}");
  }

  // Oversized expression & excessive segments rejected in parse and postcard.
  let oversized = format!("{} * * * *", "0,".repeat(MAX_CRON_EXPR_BYTES));
  assert!(CronSchedule::parse(&oversized).is_err());
  let too_many_segs = format!("{} * * * *", vec!["0"; MAX_CRON_FIELD_SEGMENTS + 1].join(","));
  assert!(CronSchedule::parse(&too_many_segs).is_err());

  let bad_wire = postcard::to_allocvec(&(&oversized, 0i32)).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_wire).is_err());
  let bad_off_wire = postcard::to_allocvec(&("* * * * *", MAX_UTC_OFFSET_SECS + 1)).unwrap();
  assert!(postcard::from_bytes::<CronSchedule>(&bad_off_wire).is_err());

  // CronError serde round-trip & length bound.
  let err = CronSchedule::parse("").unwrap_err();
  let err_wire = postcard::to_allocvec(&err).unwrap();
  assert_eq!(postcard::from_bytes::<CronError>(&err_wire).unwrap(), err);
  let huge_err_wire = postcard::to_allocvec(&"x".repeat(4097)).unwrap();
  assert!(postcard::from_bytes::<CronError>(&huge_err_wire).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
mod runtime_tests {
  use super::*;
  use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use cordis_core::{Context, EffectOutput, ErrorEvent, Service as _};
  use cordis_timer::{TimerHandle, TimerService, cron_with_clock};

  async fn yield_rounds(n: usize) {
    for _ in 0..n {
      tokio::task::yield_now().await;
    }
  }

  fn virtual_clock(base_ms: i64) -> impl Fn() -> i64 + Send + 'static {
    move || base_ms
  }

  #[tokio::test(start_paused = true)]
  async fn after_fires_once_handles_zero_delay_cancel_and_disposal() {
    assert_eq!(TimerService::NAME, "std:timer");
    let root = Context::new();
    let timer = TimerService;

    // 1. Normal firing + completed handle stays uncancelled after fiber disposal.
    let fired = Arc::new(AtomicUsize::new(0));
    let f1 = Arc::clone(&fired);
    let h_done = timer.after_in(&root, Duration::from_millis(50), async move {
      f1.fetch_add(1, Ordering::SeqCst);
    });
    assert!(h_done.is_active());
    tokio::time::advance(Duration::from_millis(49)).await;
    yield_rounds(3).await;
    assert_eq!(fired.load(Ordering::SeqCst), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    yield_rounds(4).await;
    assert_eq!(fired.load(Ordering::SeqCst), 1);
    assert!(!h_done.is_active() && !h_done.is_cancelled());

    // 2. Zero duration fires promptly.
    let f2 = Arc::clone(&fired);
    let h_zero = timer.after_in(&root, Duration::ZERO, async move {
      f2.fetch_add(1, Ordering::SeqCst);
    });
    yield_rounds(4).await;
    assert_eq!(fired.load(Ordering::SeqCst), 2);
    assert!(!h_zero.is_active() && !h_zero.is_cancelled());

    // 3. Explicit cancel/dispose drops abort subscription and prevents firing.
    let cancelled_fired = Arc::new(AtomicUsize::new(0));
    let cf = Arc::clone(&cancelled_fired);
    let h_cancel = timer.after_in(&root, Duration::from_millis(100), async move {
      cf.fetch_add(1, Ordering::SeqCst);
    });
    h_cancel.dispose();
    assert!(h_cancel.is_cancelled() && !h_cancel.is_active());
    tokio::time::advance(Duration::from_millis(200)).await;
    yield_rounds(4).await;
    assert_eq!(cancelled_fired.load(Ordering::SeqCst), 0);

    // 4. Sleeping timer becomes cancelled on fiber disposal while completed timer stays uncancelled.
    let h_sleep = timer.after_in(&root, Duration::from_secs(10), async {});
    assert!(h_sleep.is_active());
    root.fiber().dispose().await.unwrap();
    assert!(h_sleep.is_cancelled() && !h_sleep.is_active());
    assert!(!h_done.is_cancelled());
  }

  #[tokio::test(start_paused = true)]
  async fn every_repeats_non_overlapping_clamps_zero_and_cancels() {
    let root = Context::new();
    let timer = TimerService;

    // Non-overlapping delay: callback takes 30ms on a 20ms period -> next tick is 20ms AFTER completion.
    let ticks = Arc::new(AtomicUsize::new(0));
    let t = Arc::clone(&ticks);
    let h = timer.every_in(&root, Duration::from_millis(20), move || {
      let t = Arc::clone(&t);
      async move {
        t.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(30)).await;
      }
    });
    tokio::time::advance(Duration::from_millis(20)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(30)).await; // callback finishes at t=50ms, schedules next at t=70ms
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(19)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(1)).await;
    yield_rounds(4).await;
    assert_eq!(ticks.load(Ordering::SeqCst), 2);
    h.cancel();
    yield_rounds(4).await;
    assert!(h.is_cancelled() && !h.is_active());

    // Zero duration clamps to 1ms deterministically under paused clock.
    let zticks = Arc::new(AtomicUsize::new(0));
    let zt = Arc::clone(&zticks);
    let hz = timer.every_in(&root, Duration::ZERO, move || {
      let zt = Arc::clone(&zt);
      async move {
        zt.fetch_add(1, Ordering::SeqCst);
      }
    });
    tokio::time::advance(Duration::from_millis(5)).await;
    yield_rounds(6).await;
    let c = zticks.load(Ordering::SeqCst);
    assert!((1..=6).contains(&c), "expected 1ms clamped ticks, got {c}");
    hz.cancel();
    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn cron_accuracy_missed_ticks_clock_jumps_pre_1970_and_exhaustion() {
    let root = Context::new();

    // 1. Accurate firing + skips missed ticks (no backlog burst) + stops on cancel.
    let base_ms = utc(2026, 6, 1, 0, 0, 0) * 1000;
    let sched = CronSchedule::parse("* * * * * *").unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let h = cron_with_clock(&root, sched, virtual_clock(base_ms), move || {
      let c = Arc::clone(&c);
      async move {
        c.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(2500)).await;
      }
    });
    tokio::time::advance(Duration::from_secs(1)).await;
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(2500)).await; // callback finishes at t=3.5s, schedules next at t=4.0s
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_millis(500)).await;
    yield_rounds(4).await;
    assert_eq!(count.load(Ordering::SeqCst), 2, "must skip missed ticks without burst");
    h.cancel();
    yield_rounds(4).await;
    assert!(h.is_cancelled());

    // 2. Forward & backward wall-clock jumps.
    let clock = Arc::new(AtomicI64::new(utc(2026, 6, 1, 0, 0, 0) * 1000));
    let c_read = Arc::clone(&clock);
    let jcount = Arc::new(AtomicUsize::new(0));
    let jc = Arc::clone(&jcount);
    let hj = cron_with_clock(
      &root,
      CronSchedule::parse("0 * * * * *").unwrap(),
      move || c_read.load(Ordering::SeqCst),
      move || {
        let jc = Arc::clone(&jc);
        async move {
          jc.fetch_add(1, Ordering::SeqCst);
        }
      },
    );
    yield_rounds(3).await;
    // Jump forward 5 minutes -> fires once (no 5-tick burst).
    clock.fetch_add(300_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(31)).await;
    yield_rounds(4).await;
    assert_eq!(jcount.load(Ordering::SeqCst), 1);
    // Jump backward 2 minutes -> does NOT fire early.
    clock.fetch_sub(120_000, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(31)).await;
    yield_rounds(4).await;
    assert_eq!(jcount.load(Ordering::SeqCst), 1);
    hj.cancel();

    // 3. Pre-1970 negative epoch fires deterministically.
    let pre = Arc::new(AtomicUsize::new(0));
    let pc = Arc::clone(&pre);
    let hp = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(1969, 12, 31, 23, 59, 58) * 1000), move || {
      let pc = Arc::clone(&pc);
      async move {
        pc.fetch_add(1, Ordering::SeqCst);
      }
    });
    tokio::time::advance(Duration::from_secs(2)).await;
    yield_rounds(4).await;
    assert!(pre.load(Ordering::SeqCst) >= 1);
    hp.cancel();

    // 4. Exhausted schedule & extreme Duration::MAX do not panic and exit cleanly.
    let he = cron_with_clock(&root, CronSchedule::parse("0 0 29 2 *").unwrap(), || i64::MAX - 1000, || async {});
    yield_rounds(4).await;
    assert!(!he.is_active() && !he.is_cancelled());
    let hmax = TimerService.after_in(&root, Duration::MAX, async {});
    yield_rounds(3).await;
    hmax.cancel();

    root.fiber().dispose().await.unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn panic_isolation_and_error_event_reporting() {
    let root = Context::new();
    let timer = TimerService;
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let ec = Arc::clone(&errors);
    let _sub = root.events().on::<ErrorEvent, _>(
      move |rep| {
        ec.lock().unwrap().push(rep.error.to_string());
        Ok(())
      },
      cordis_core::EventOptions::default(),
    );

    // 1. after_in panic reports to ErrorEvent without affecting concurrent timer.
    let ok_ran = Arc::new(AtomicBool::new(false));
    let okc = Arc::clone(&ok_ran);
    let hp = timer.after_in(&root, Duration::from_millis(10), async { panic!("after boom") });
    let _hok = timer.after_in(&root, Duration::from_millis(10), async move {
      okc.store(true, Ordering::SeqCst);
    });
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(6).await;
    assert!(ok_ran.load(Ordering::SeqCst));
    assert!(hp.is_cancelled() && !hp.is_active());

    // 2. every_in survives sync and async panics and continues firing.
    let calls = Arc::new(AtomicUsize::new(0));
    let successes = Arc::new(AtomicUsize::new(0));
    let (cc, sc) = (Arc::clone(&calls), Arc::clone(&successes));
    let he = timer.every_in(&root, Duration::from_millis(10), move || {
      let n = cc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("every sync boom");
      }
      let sc = Arc::clone(&sc);
      async move {
        if n == 1 {
          panic!("every async boom");
        }
        sc.fetch_add(1, Ordering::SeqCst);
      }
    });
    for _ in 0..4 {
      tokio::time::advance(Duration::from_millis(10)).await;
      yield_rounds(4).await;
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert_eq!(successes.load(Ordering::SeqCst), 2);
    he.cancel();

    // 3. cron_with_clock survives sync and async panics.
    let ccalls = Arc::new(AtomicUsize::new(0));
    let csucc = Arc::new(AtomicUsize::new(0));
    let (ccc, csc) = (Arc::clone(&ccalls), Arc::clone(&csucc));
    let hc = cron_with_clock(&root, CronSchedule::parse("* * * * * *").unwrap(), virtual_clock(utc(2026, 6, 1, 0, 0, 0) * 1000), move || {
      let n = ccc.fetch_add(1, Ordering::SeqCst);
      if n == 0 {
        panic!("cron sync boom");
      }
      let csc = Arc::clone(&csc);
      async move {
        if n == 1 {
          panic!("cron async boom");
        }
        csc.fetch_add(1, Ordering::SeqCst);
      }
    });
    for _ in 0..3 {
      tokio::time::advance(Duration::from_secs(1)).await;
      yield_rounds(4).await;
    }
    assert_eq!(ccalls.load(Ordering::SeqCst), 3);
    assert_eq!(csucc.load(Ordering::SeqCst), 1);
    hc.cancel();

    let errs = errors.lock().unwrap().clone();
    assert_eq!(errs.len(), 5, "expected 5 panic reports, got {errs:?}");
    root.fiber().dispose().await.unwrap();
  }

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
    let dc = Arc::clone(&dropped);
    let self_child = root
      .inject(cordis_core::Inject::default(), move |ctx| {
        let dc = Arc::clone(&dc);
        let c = ctx.clone();
        let _: TimerHandle = TimerService.after_in(&ctx, Duration::from_millis(10), async move {
          struct DropFlag(Arc<AtomicBool>);
          impl Drop for DropFlag {
            fn drop(&mut self) {
              self.0.store(true, Ordering::SeqCst);
            }
          }
          let _flag = DropFlag(dc);
          let _ = c.fiber().dispose().await;
        });
        Ok(EffectOutput::None)
      })
      .unwrap();
    self_child.await_active().await.unwrap();
    tokio::time::advance(Duration::from_millis(10)).await;
    yield_rounds(8).await;
    assert!(dropped.load(Ordering::SeqCst), "self-disposing timer callback must unwind/drop without deadlock");
    assert_eq!(self_child.state(), cordis_core::FiberState::Disposed);

    root.fiber().dispose().await.unwrap();
  }
}
