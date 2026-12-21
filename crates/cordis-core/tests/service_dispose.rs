use cordis_core::{
    Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Service, SyncMode,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

struct TrackedProvider {
    closed: Arc<AtomicBool>,
    timeline: Arc<Mutex<Vec<String>>>,
}

impl Service for TrackedProvider {
    const NAME: &'static str = "foo";
    type Metadata = ();
}

impl TrackedProvider {
    fn read(&self) {
        let state = if self.closed.load(Ordering::SeqCst) {
            "closed"
        } else {
            "open"
        };
        self.timeline
            .lock()
            .unwrap()
            .push(format!("consumer read: {state}"));
    }
}

#[tokio::test]
async fn retains_provider_resources_during_consumer_cleanup() {
    let root = Context::new();
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(Notify::new());

    let c_p = Arc::clone(&closed);
    let t_p = Arc::clone(&timeline);
    let provider = root
        .use_component(Component::new(move |ctx| {
            ctx.provide(Arc::new(TrackedProvider {
                closed: Arc::clone(&c_p),
                timeline: Arc::clone(&t_p),
            }))?;
            let c_d = Arc::clone(&c_p);
            let t_d = Arc::clone(&t_p);
            Ok(EffectOutput::sync(move || {
                c_d.store(true, Ordering::SeqCst);
                t_d.lock().unwrap().push("provider closed".to_owned());
                Ok(())
            }))
        }))
        .unwrap();
    provider.await_active().await.unwrap();

    let gate_c = Arc::clone(&gate);
    let consumer = root
        .inject(["foo"], move |ctx| {
            let g = Arc::clone(&gate_c);
            let c = ctx.clone();
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    g.notified().await;
                    c.service::<TrackedProvider>().unwrap().read();
                    Ok(())
                })
            }))
        })
        .unwrap();
    consumer.await_active().await.unwrap();

    let dispose_task = provider.dispose();
    tokio::pin!(dispose_task);
    // Drive scheduler via select/tick until quiescent
    tokio::select! {
        _ = &mut dispose_task => panic!("provider should not finish before consumer gate opens"),
        _ = root.tick() => {}
    }
    assert!(!closed.load(Ordering::SeqCst));

    gate.notify_one();
    dispose_task.await.unwrap();

    assert!(closed.load(Ordering::SeqCst));
    assert_eq!(
        *timeline.lock().unwrap(),
        vec!["consumer read: open", "provider closed"]
    );
}

#[tokio::test]
async fn retains_transitive_dependencies_while_middle_consumer_drains() {
    let root = Context::new();
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(Notify::new());

    let c_p = Arc::clone(&closed);
    let t_p = Arc::clone(&timeline);
    let t_leaf = Arc::clone(&timeline);
    let g_leaf = Arc::clone(&gate);

    let owner = root
        .use_component(Component::new(move |ctx| {
            let c1 = Arc::clone(&c_p);
            let t1 = Arc::clone(&t_p);
            ctx.use_component(Component::new(move |c| {
                c.provide(Arc::new(TrackedProvider {
                    closed: Arc::clone(&c1),
                    timeline: Arc::clone(&t1),
                }))?;
                let c2 = Arc::clone(&c1);
                let t2 = Arc::clone(&t1);
                Ok(EffectOutput::sync(move || {
                    c2.store(true, Ordering::SeqCst);
                    t2.lock().unwrap().push("provider closed".to_owned());
                    Ok(())
                }))
            }))?;

            ctx.inject(["foo"], |c| {
                c.provide_named("bar", Arc::new(()))?;
                let c_disp = c.clone();
                Ok(EffectOutput::sync(move || {
                    c_disp.service::<TrackedProvider>().unwrap().read();
                    Ok(())
                }))
            })?;

            let t3 = Arc::clone(&t_leaf);
            let g3 = Arc::clone(&g_leaf);
            ctx.inject(["bar"], move |_c| {
                let t4 = Arc::clone(&t3);
                let g4 = Arc::clone(&g3);
                Ok(EffectOutput::async_disposer(move || {
                    Box::pin(async move {
                        t4.lock().unwrap().push("consumer draining".to_owned());
                        g4.notified().await;
                        t4.lock().unwrap().push("consumer finished".to_owned());
                        Ok(())
                    })
                }))
            })?;

            Ok(EffectOutput::None)
        }))
        .unwrap();

    owner.await_active().await.unwrap();
    root.flush().await;

    let dispose_task = owner.dispose();
    tokio::pin!(dispose_task);
    tokio::select! {
        _ = &mut dispose_task => panic!("owner should wait for transitive drain"),
        _ = root.tick() => {}
    }
    assert!(!closed.load(Ordering::SeqCst));

    gate.notify_one();
    dispose_task.await.unwrap();

    assert_eq!(
        *timeline.lock().unwrap(),
        vec![
            "consumer draining",
            "consumer finished",
            "consumer read: open",
            "provider closed",
        ]
    );
}

#[tokio::test]
async fn releases_dependencies_after_cleanup_error_and_keeps_provider_listeners_alive() {
    struct CustomEvent;
    impl EventKey for CustomEvent {
        const NAME: &'static str = "custom-event";
        type Mode = SyncMode;
        type Payload = ();
        type Output = ();
    }

    let root = Context::new();
    let timeline = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicBool::new(false));
    let received = Arc::new(AtomicBool::new(false));
    let reported = Arc::new(Mutex::new(Vec::new()));

    let rep_cb = Arc::clone(&reported);
    let _err_disp = root
        .components()
        .on_error(move |report| {
            rep_cb.lock().unwrap().push(report.error.to_string());
            Ok(())
        })
        .unwrap();

    let c_p = Arc::clone(&closed);
    let t_p = Arc::clone(&timeline);
    let r_p = Arc::clone(&received);
    let provider = root
        .use_component(Component::new(move |ctx| {
            ctx.provide(Arc::new(TrackedProvider {
                closed: Arc::clone(&c_p),
                timeline: Arc::clone(&t_p),
            }))?;
            let r = Arc::clone(&r_p);
            ctx.on::<CustomEvent, _>(
                move |_| {
                    r.store(true, Ordering::SeqCst);
                    Ok(())
                },
                EventOptions::default(),
            )?;
            let c_d = Arc::clone(&c_p);
            let t_d = Arc::clone(&t_p);
            Ok(EffectOutput::sync(move || {
                c_d.store(true, Ordering::SeqCst);
                t_d.lock().unwrap().push("provider closed".to_owned());
                Ok(())
            }))
        }))
        .unwrap();
    provider.await_active().await.unwrap();

    let consumer = root
        .inject(["foo"], |ctx| {
            let c = ctx.clone();
            Ok(EffectOutput::sync(move || {
                c.service::<TrackedProvider>().unwrap().read();
                c.emit::<CustomEvent>(&()).unwrap();
                Err(CoreError::custom("cleanup failed"))
            }))
        })
        .unwrap();
    consumer.await_active().await.unwrap();

    provider.dispose().await.unwrap();
    assert!(received.load(Ordering::SeqCst));
    assert_eq!(
        *timeline.lock().unwrap(),
        vec!["consumer read: open", "provider closed"]
    );
    {
        let items = reported.lock().unwrap();
        assert_eq!(items.len(), 1);
        assert!(
            items[0].starts_with("cleanup failed (at "),
            "unexpected reported error: {}",
            items[0]
        );
    }
}
