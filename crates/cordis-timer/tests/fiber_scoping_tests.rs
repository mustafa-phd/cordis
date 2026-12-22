#![cfg(not(target_arch = "wasm32"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordis_core::{Component, Context, EffectOutput, Fiber};
use cordis_timer::{
    ConflictPolicy, CronSchedule, OverlapPolicy, TimerError, TimerExt, TimerService,
};
use tokio::sync::Notify;

async fn advance(ms: u64) {
    tokio::time::advance(Duration::from_millis(ms)).await;
    tokio::task::yield_now().await;
}

async fn mount_timer_provider(root: &Context) -> (Fiber, Context) {
    let provider_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&provider_slot);
    let component = Component::new(move |ctx: Context| {
        let timer = Arc::new(TimerService::for_context(&ctx));
        ctx.provide(timer)?;
        *slot.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/timer");
    let fiber = root.use_component(component).unwrap();
    let _ = fiber.settle().await;
    let ctx = provider_slot.lock().unwrap().take().unwrap();
    (fiber, ctx)
}

async fn mount_plugin(root: &Context, name: &'static str) -> (Fiber, Context) {
    let plugin_slot: Arc<Mutex<Option<Context>>> = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&plugin_slot);
    let component = Component::new(move |ctx: Context| {
        *slot.lock().unwrap() = Some(ctx);
        Ok(EffectOutput::None)
    })
    .with_name(name);
    let fiber = root.use_component(component).unwrap();
    let _ = fiber.settle().await;
    let ctx = plugin_slot.lock().unwrap().take().unwrap();
    (fiber, ctx)
}

#[tokio::test(start_paused = true)]
async fn child_plugin_disposal_cancels_all_child_timers_while_sibling_continues() {
    let root = Context::new();
    let (_provider_fiber, provider_ctx) = mount_timer_provider(&root).await;
    let (plugin_a_fiber, plugin_a_ctx) = mount_plugin(&root, "plugin-a").await;
    let (_plugin_b_fiber, plugin_b_ctx) = mount_plugin(&root, "plugin-b").await;

    let timer_a = plugin_a_ctx
        .get_service::<TimerService>()
        .expect("plugin-a should resolve std:timer");
    let timer_b = plugin_b_ctx
        .get_service::<TimerService>()
        .expect("plugin-b should resolve std:timer");

    // Plugin A schedules all timer kinds via TimerExt on Scoped<TimerService>.
    let a_timeout_fut = {
        let t = TimerService::from_scoped(&timer_a);
        tokio::spawn(async move { t.timeout(Duration::from_secs(60)).await })
    };

    let a_timeout_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_timeout_cb);
    let _a_to_handle = timer_a.timeout_cb(Duration::from_millis(500), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    let a_interval_stream = timer_a.interval(Duration::from_millis(100));
    let a_stream_waiter = {
        let s = a_interval_stream.clone();
        tokio::spawn(async move { s.next().await })
    };

    let a_interval_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_interval_cb);
    let _a_int_handle = timer_a.interval_cb(Duration::from_millis(100), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    let a_cron_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_cron_cb);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let _a_cron_handle = timer_a.cron_cb(&every_sec, move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    let a_named_int_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_named_int_cb);
    let _a_named_int = timer_a
        .named_interval_cb(
            "plugin-a-poll",
            Duration::from_millis(100),
            ConflictPolicy::Reject,
            move || {
                c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    let a_named_to_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_named_to_cb);
    let _a_named_to = timer_a
        .named_timeout_cb(
            "plugin-a-oneshot",
            Duration::from_millis(500),
            ConflictPolicy::Reject,
            move || {
                c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    let a_throttle_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_throttle_cb);
    let a_throttle = timer_a.throttle(Duration::from_millis(200), false, move |()| {
        c.fetch_add(1, Ordering::SeqCst);
    });
    a_throttle.call(()); // leading execution (count = 1)
    a_throttle.call(()); // schedules trailing execution

    let a_debounce_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&a_debounce_cb);
    let a_debounce = timer_a.debounce(Duration::from_millis(200), move |()| {
        c.fetch_add(1, Ordering::SeqCst);
    });
    a_debounce.call(());

    // Plugin B schedules sibling timers that must continue firing after Plugin A is disposed.
    let b_interval_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&b_interval_cb);
    let _b_int_handle = timer_b.interval_cb(Duration::from_millis(100), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    let b_named_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&b_named_cb);
    let _b_named_handle = timer_b
        .named_interval_cb(
            "plugin-b-poll",
            Duration::from_millis(100),
            ConflictPolicy::Reject,
            move || {
                c.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();

    let b_timeout_cb = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&b_timeout_cb);
    let _b_to_handle = timer_b.timeout_cb(Duration::from_millis(500), move || {
        c.fetch_add(1, Ordering::SeqCst);
    });

    tokio::task::yield_now().await;

    // Confirm both plugins are active before disposal.
    advance(100).await;
    assert_eq!(a_stream_waiter.await.unwrap(), Ok(Some(())));
    assert_eq!(a_interval_cb.load(Ordering::SeqCst), 1);
    assert_eq!(a_named_int_cb.load(Ordering::SeqCst), 1);
    assert_eq!(b_interval_cb.load(Ordering::SeqCst), 1);
    assert_eq!(b_named_cb.load(Ordering::SeqCst), 1);
    assert!(timer_a.has_named_timer("plugin-a-poll"));
    assert!(timer_a.has_named_timer("plugin-a-oneshot"));
    assert!(timer_b.has_named_timer("plugin-b-poll"));

    // Queue another read on Plugin A's interval stream before disposing Plugin A.
    let a_stream_waiter2 = {
        let s = a_interval_stream.clone();
        tokio::spawn(async move { s.next().await })
    };
    tokio::task::yield_now().await;

    let provider_listeners_before = provider_ctx.fiber().signal().listener_count();
    let plugin_a_listeners_before = plugin_a_ctx.fiber().signal().listener_count();
    assert!(plugin_a_listeners_before >= 8);
    assert!(provider_listeners_before > plugin_a_listeners_before);

    // Dispose ONLY Plugin A's fiber.
    plugin_a_fiber.dispose().await.unwrap();

    // Pending Plugin A futures/streams fail immediately with TimerError::Disposed.
    assert_eq!(a_timeout_fut.await.unwrap(), Err(TimerError::Disposed));
    assert_eq!(a_stream_waiter2.await.unwrap(), Err(TimerError::Disposed));

    // Plugin A's abort listeners are completely drained, and provider fiber dropped all of Plugin A's listeners.
    assert_eq!(plugin_a_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(
        provider_ctx.fiber().signal().listener_count(),
        provider_listeners_before - plugin_a_listeners_before
    );

    // Plugin A's named timers are gone while Plugin B's named timer remains intact.
    assert!(!timer_b.has_named_timer("plugin-a-poll"));
    assert!(!timer_b.has_named_timer("plugin-a-oneshot"));
    assert!(timer_b.has_named_timer("plugin-b-poll"));

    // Advance time well past all deadlines: Plugin A stays completely silent, Plugin B keeps firing.
    advance(2_000).await;
    assert_eq!(a_timeout_cb.load(Ordering::SeqCst), 0);
    assert_eq!(a_interval_cb.load(Ordering::SeqCst), 1);
    assert_eq!(a_cron_cb.load(Ordering::SeqCst), 0);
    assert_eq!(a_named_int_cb.load(Ordering::SeqCst), 1);
    assert_eq!(a_named_to_cb.load(Ordering::SeqCst), 0);
    assert_eq!(a_throttle_cb.load(Ordering::SeqCst), 1); // only the leading call before dispose
    assert_eq!(a_debounce_cb.load(Ordering::SeqCst), 0);

    assert_eq!(b_interval_cb.load(Ordering::SeqCst), 21);
    assert_eq!(b_named_cb.load(Ordering::SeqCst), 21);
    assert_eq!(b_timeout_cb.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn provider_fiber_disposal_cancels_active_timers_across_all_dependent_fibers() {
    let root = Context::new();
    let (provider_fiber, provider_ctx) = mount_timer_provider(&root).await;
    let (_plugin_a_fiber, plugin_a_ctx) = mount_plugin(&root, "plugin-a").await;
    let (_plugin_b_fiber, plugin_b_ctx) = mount_plugin(&root, "plugin-b").await;

    let timer_a = plugin_a_ctx
        .get_service::<TimerService>()
        .expect("plugin-a should resolve std:timer");
    let timer_b = plugin_b_ctx
        .get_service::<TimerService>()
        .expect("plugin-b should resolve std:timer");

    let a_timeout_fut = {
        let t = TimerService::from_scoped(&timer_a);
        tokio::spawn(async move { t.timeout(Duration::from_secs(30)).await })
    };
    let b_timeout_fut = {
        let t = TimerService::from_scoped(&timer_b);
        tokio::spawn(async move { t.timeout(Duration::from_secs(30)).await })
    };

    let a_stream = timer_a.interval(Duration::from_millis(200));
    let a_stream_fut = {
        let s = a_stream.clone();
        tokio::spawn(async move { s.next().await })
    };

    let fired_a = Arc::new(AtomicUsize::new(0));
    let fa1 = Arc::clone(&fired_a);
    let _a_int = timer_a.interval_cb(Duration::from_millis(100), move || {
        fa1.fetch_add(1, Ordering::SeqCst);
    });
    let fa2 = Arc::clone(&fired_a);
    let _a_named = timer_a
        .named_interval_cb(
            "a-job",
            Duration::from_millis(100),
            ConflictPolicy::Reject,
            move || {
                fa2.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
    let fa3 = Arc::clone(&fired_a);
    let a_deb = timer_a.debounce(Duration::from_millis(150), move |()| {
        fa3.fetch_add(1, Ordering::SeqCst);
    });
    a_deb.call(());

    let fired_b = Arc::new(AtomicUsize::new(0));
    let fb1 = Arc::clone(&fired_b);
    let _b_to = timer_b.timeout_cb(Duration::from_millis(100), move || {
        fb1.fetch_add(1, Ordering::SeqCst);
    });
    let fb2 = Arc::clone(&fired_b);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();
    let _b_cron = timer_b.cron_cb(&every_sec, move || {
        fb2.fetch_add(1, Ordering::SeqCst);
    });

    tokio::task::yield_now().await;

    // Dispose the provider `@cordisjs/timer` fiber.
    provider_fiber.dispose().await.unwrap();

    // All pending futures and streams across every dependent fiber immediately reject with Disposed.
    assert_eq!(a_timeout_fut.await.unwrap(), Err(TimerError::Disposed));
    assert_eq!(b_timeout_fut.await.unwrap(), Err(TimerError::Disposed));
    assert_eq!(a_stream_fut.await.unwrap(), Err(TimerError::Disposed));

    // All abort listeners across provider and dependent fibers are released.
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(plugin_a_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(plugin_b_ctx.fiber().signal().listener_count(), 0);

    // Advance time well past all deadlines: zero callbacks fire in any dependent fiber.
    advance(5_000).await;
    assert_eq!(fired_a.load(Ordering::SeqCst), 0);
    assert_eq!(fired_b.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ten_thousand_completed_oneshot_timeouts_leave_zero_stale_abort_listeners() {
    const ITERATIONS: usize = 10_000;

    let root = Context::new();
    let (_provider_fiber, provider_ctx) = mount_timer_provider(&root).await;
    let (_plugin_fiber, plugin_ctx) = mount_plugin(&root, "oneshot-plugin").await;
    let scoped = plugin_ctx
        .get_service::<TimerService>()
        .expect("plugin should resolve std:timer");

    // 1. 10,000 callback-based one-shot timeouts via Scoped<TimerService> (dual-signal mode).
    let fired = Arc::new(AtomicUsize::new(0));
    let all_done = Arc::new(Notify::new());
    for _ in 0..ITERATIONS {
        let f = Arc::clone(&fired);
        let done = Arc::clone(&all_done);
        scoped.timeout_cb(Duration::ZERO, move || {
            if f.fetch_add(1, Ordering::AcqRel) + 1 == ITERATIONS {
                done.notify_one();
            }
        });
    }

    while fired.load(Ordering::Acquire) < ITERATIONS {
        all_done.notified().await;
    }
    tokio::task::yield_now().await;

    assert_eq!(fired.load(Ordering::Acquire), ITERATIONS);
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 0);

    // 2. 10,000 future-based one-shot timeouts via Scoped<TimerService>.
    for _ in 0..ITERATIONS {
        scoped.timeout(Duration::ZERO).await.unwrap();
    }
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 0);
}

struct DropCounter(Arc<AtomicUsize>);

impl Drop for DropCounter {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn dropping_recurring_timer_handles_preserves_fiber_cleanup_on_timer_service() {
    let root = Context::new();
    let (plugin_fiber, plugin_ctx) = mount_plugin(&root, "direct-recurring").await;
    let timer = TimerService::for_context(&plugin_ctx);
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();

    // Explicit TimerHandle::dispose still cancels immediately, drops callbacks, and drains listeners.
    let explicit_ticks = Arc::new(AtomicUsize::new(0));
    let explicit_drops = Arc::new(AtomicUsize::new(0));
    let explicit_interval = {
        let ticks = Arc::clone(&explicit_ticks);
        let guard = DropCounter(Arc::clone(&explicit_drops));
        timer.interval_cb(Duration::from_millis(100), move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        })
    };
    let explicit_cron = {
        let ticks = Arc::clone(&explicit_ticks);
        let guard = DropCounter(Arc::clone(&explicit_drops));
        timer.cron_cb(&every_sec, move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        })
    };
    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 2);

    explicit_interval.dispose();
    explicit_cron.dispose();
    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(explicit_drops.load(Ordering::SeqCst), 2);

    // Schedule all four recurring timer kinds and immediately drop their TimerHandles.
    let interval_cb_ticks = Arc::new(AtomicUsize::new(0));
    let interval_async_ticks = Arc::new(AtomicUsize::new(0));
    let cron_cb_ticks = Arc::new(AtomicUsize::new(0));
    let cron_async_ticks = Arc::new(AtomicUsize::new(0));
    let callback_drops = Arc::new(AtomicUsize::new(0));

    {
        let ticks = Arc::clone(&interval_cb_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(timer.interval_cb(Duration::from_millis(100), move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        }));
    }
    {
        let ticks = Arc::clone(&interval_async_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(
            timer.interval_async(Duration::from_millis(100), OverlapPolicy::Skip, move || {
                let _ = &guard;
                let ticks = Arc::clone(&ticks);
                async move {
                    ticks.fetch_add(1, Ordering::SeqCst);
                }
            }),
        );
    }
    {
        let ticks = Arc::clone(&cron_cb_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(timer.cron_cb(&every_sec, move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        }));
    }
    {
        let ticks = Arc::clone(&cron_async_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(timer.cron_async(&every_sec, OverlapPolicy::Allow, move || {
            let _ = &guard;
            let ticks = Arc::clone(&ticks);
            async move {
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 4);
    assert_eq!(callback_drops.load(Ordering::SeqCst), 0);

    // Confirm intervals fire while the fiber is alive (and disposed timers stay silent).
    advance(100).await;
    tokio::task::yield_now().await;
    assert_eq!(interval_cb_ticks.load(Ordering::SeqCst), 1);
    assert_eq!(interval_async_ticks.load(Ordering::SeqCst), 1);
    assert_eq!(explicit_ticks.load(Ordering::SeqCst), 0);

    // Dispose the fiber: all four callbacks drop immediately and all abort listeners drain to zero.
    plugin_fiber.dispose().await.unwrap();
    tokio::task::yield_now().await;

    assert_eq!(callback_drops.load(Ordering::SeqCst), 4);
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);

    let int_cb_after_dispose = interval_cb_ticks.load(Ordering::SeqCst);
    let int_async_after_dispose = interval_async_ticks.load(Ordering::SeqCst);
    let cron_cb_after_dispose = cron_cb_ticks.load(Ordering::SeqCst);
    let cron_async_after_dispose = cron_async_ticks.load(Ordering::SeqCst);

    // Advancing well past future interval and cron deadlines produces zero additional ticks.
    advance(5_000).await;
    tokio::task::yield_now().await;

    assert_eq!(
        interval_cb_ticks.load(Ordering::SeqCst),
        int_cb_after_dispose
    );
    assert_eq!(
        interval_async_ticks.load(Ordering::SeqCst),
        int_async_after_dispose
    );
    assert_eq!(cron_cb_ticks.load(Ordering::SeqCst), cron_cb_after_dispose);
    assert_eq!(
        cron_async_ticks.load(Ordering::SeqCst),
        cron_async_after_dispose
    );
    assert_eq!(explicit_ticks.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn dropping_recurring_timer_handles_preserves_fiber_cleanup_on_scoped_timer_service() {
    let root = Context::new();
    let (_provider_fiber, provider_ctx) = mount_timer_provider(&root).await;
    let (plugin_fiber, plugin_ctx) = mount_plugin(&root, "scoped-recurring").await;
    let scoped = plugin_ctx
        .get_service::<TimerService>()
        .expect("plugin should resolve std:timer");
    let every_sec = CronSchedule::parse("* * * * * *").unwrap();

    // Explicit TimerHandle::dispose still works on Scoped<TimerService>.
    let explicit_ticks = Arc::new(AtomicUsize::new(0));
    let explicit_drops = Arc::new(AtomicUsize::new(0));
    let explicit_interval = {
        let ticks = Arc::clone(&explicit_ticks);
        let guard = DropCounter(Arc::clone(&explicit_drops));
        scoped.interval_cb(Duration::from_millis(100), move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        })
    };
    let explicit_cron = {
        let ticks = Arc::clone(&explicit_ticks);
        let guard = DropCounter(Arc::clone(&explicit_drops));
        scoped.cron_cb(&every_sec, move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        })
    };
    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 2);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 2);

    explicit_interval.dispose();
    explicit_cron.dispose();
    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(explicit_drops.load(Ordering::SeqCst), 2);

    // Schedule all four recurring timer kinds via TimerExt and drop their TimerHandles.
    let interval_cb_ticks = Arc::new(AtomicUsize::new(0));
    let interval_async_ticks = Arc::new(AtomicUsize::new(0));
    let cron_cb_ticks = Arc::new(AtomicUsize::new(0));
    let cron_async_ticks = Arc::new(AtomicUsize::new(0));
    let callback_drops = Arc::new(AtomicUsize::new(0));

    {
        let ticks = Arc::clone(&interval_cb_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(scoped.interval_cb(Duration::from_millis(100), move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        }));
    }
    {
        let ticks = Arc::clone(&interval_async_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(
            scoped.interval_async(Duration::from_millis(100), OverlapPolicy::Skip, move || {
                let _ = &guard;
                let ticks = Arc::clone(&ticks);
                async move {
                    ticks.fetch_add(1, Ordering::SeqCst);
                }
            }),
        );
    }
    {
        let ticks = Arc::clone(&cron_cb_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(scoped.cron_cb(&every_sec, move || {
            let _ = &guard;
            ticks.fetch_add(1, Ordering::SeqCst);
        }));
    }
    {
        let ticks = Arc::clone(&cron_async_ticks);
        let guard = DropCounter(Arc::clone(&callback_drops));
        drop(
            scoped.cron_async(&every_sec, OverlapPolicy::Allow, move || {
                let _ = &guard;
                let ticks = Arc::clone(&ticks);
                async move {
                    ticks.fetch_add(1, Ordering::SeqCst);
                }
            }),
        );
    }

    tokio::task::yield_now().await;
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 4);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 4);
    assert_eq!(callback_drops.load(Ordering::SeqCst), 0);

    // Confirm intervals fire while the plugin fiber is alive.
    advance(100).await;
    tokio::task::yield_now().await;
    assert_eq!(interval_cb_ticks.load(Ordering::SeqCst), 1);
    assert_eq!(interval_async_ticks.load(Ordering::SeqCst), 1);
    assert_eq!(explicit_ticks.load(Ordering::SeqCst), 0);

    // Dispose the plugin fiber: callbacks drop immediately and both plugin & provider listeners drain to zero.
    plugin_fiber.dispose().await.unwrap();
    tokio::task::yield_now().await;

    assert_eq!(callback_drops.load(Ordering::SeqCst), 4);
    assert_eq!(plugin_ctx.fiber().signal().listener_count(), 0);
    assert_eq!(provider_ctx.fiber().signal().listener_count(), 0);

    let int_cb_after_dispose = interval_cb_ticks.load(Ordering::SeqCst);
    let int_async_after_dispose = interval_async_ticks.load(Ordering::SeqCst);
    let cron_cb_after_dispose = cron_cb_ticks.load(Ordering::SeqCst);
    let cron_async_after_dispose = cron_async_ticks.load(Ordering::SeqCst);

    // Advancing well past future interval and cron deadlines produces zero additional ticks.
    advance(5_000).await;
    tokio::task::yield_now().await;

    assert_eq!(
        interval_cb_ticks.load(Ordering::SeqCst),
        int_cb_after_dispose
    );
    assert_eq!(
        interval_async_ticks.load(Ordering::SeqCst),
        int_async_after_dispose
    );
    assert_eq!(cron_cb_ticks.load(Ordering::SeqCst), cron_cb_after_dispose);
    assert_eq!(
        cron_async_ticks.load(Ordering::SeqCst),
        cron_async_after_dispose
    );
    assert_eq!(explicit_ticks.load(Ordering::SeqCst), 0);
}
