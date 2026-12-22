use cordis_core::context::Context;
use cordis_core::error::CoreError;
use cordis_core::events::*;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::fiber::Disposable;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::lock::lock;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Mutex;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(not(target_arch = "wasm32"))]
struct SerialEvent;
#[cfg(not(target_arch = "wasm32"))]
impl EventKey for SerialEvent {
    const NAME: &'static str = "test/serial";
    type Mode = AsyncMode;
    type Payload = u32;
    type Output = ();
}

#[cfg(not(target_arch = "wasm32"))]
struct WaterfallEvent;
#[cfg(not(target_arch = "wasm32"))]
impl EventKey for WaterfallEvent {
    const NAME: &'static str = "test/waterfall";
    type Mode = WaterfallMode;
    type Payload = String;
    type Output = String;
}

#[derive(Debug, Clone)]
struct CountingPayload {
    value: u32,
    ser_calls: Arc<AtomicUsize>,
}

impl Serialize for CountingPayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.ser_calls.fetch_add(1, Ordering::SeqCst);
        self.value.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CountingPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u32::deserialize(deserializer)?;
        Ok(Self {
            value,
            ser_calls: Arc::new(AtomicUsize::new(0)),
        })
    }
}

struct CountingEvent;
impl EventKey for CountingEvent {
    const NAME: &'static str = "test/counting";
    type Mode = SyncMode;
    type Payload = CountingPayload;
    type Output = ();
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireNote {
    text: String,
    code: u32,
}

#[cfg(not(target_arch = "wasm32"))]
struct WireNoteSyncEvent;
#[cfg(not(target_arch = "wasm32"))]
impl EventKey for WireNoteSyncEvent {
    const NAME: &'static str = "test/wire-note";
    type Mode = SyncMode;
    type Payload = WireNote;
    type Output = ();
}

#[cfg(not(target_arch = "wasm32"))]
struct WireNoteAsyncEvent;
#[cfg(not(target_arch = "wasm32"))]
impl EventKey for WireNoteAsyncEvent {
    const NAME: &'static str = "test/wire-note-async";
    type Mode = AsyncMode;
    type Payload = WireNote;
    type Output = ();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_serial_runs_sequentially_skips_disposed_and_collects_errors() {
    let ctx = Context::new();
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let second_disposable: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

    let log1 = Arc::clone(&log);
    let disp_holder = Arc::clone(&second_disposable);
    let _d1 = ctx
        .events()
        .on_async::<SerialEvent, _>(
            move |_| {
                let log1 = Arc::clone(&log1);
                let disp_holder = Arc::clone(&disp_holder);
                Box::pin(async move {
                    lock(&log1).push("first:start");
                    tokio::task::yield_now().await;
                    if let Some(d) = lock(&disp_holder).take() {
                        let _ = d.dispose_sync();
                    }
                    lock(&log1).push("first:end");
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let log2 = Arc::clone(&log);
    let d2 = ctx
        .events()
        .on_async::<SerialEvent, _>(
            move |_| {
                let log2 = Arc::clone(&log2);
                Box::pin(async move {
                    lock(&log2).push("second:should-not-run");
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    *lock(&second_disposable) = Some(d2);

    let log3 = Arc::clone(&log);
    let _d3 = ctx
        .events()
        .on_async::<SerialEvent, _>(
            move |_| {
                let log3 = Arc::clone(&log3);
                Box::pin(async move {
                    lock(&log3).push("third:err");
                    Err(CoreError::custom("third failed"))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let log4 = Arc::clone(&log);
    let _d4 = ctx
        .events()
        .on::<SerialEvent, _>(
            move |_| {
                lock(&log4).push("fourth:panic");
                panic!("boom in serial");
            },
            EventOptions::default(),
        )
        .unwrap();

    let err = ctx
        .events()
        .emit_serial::<SerialEvent>(Arc::new(7))
        .await
        .expect_err("should collect errors from third and fourth listeners");
    assert_eq!(err.errors.len(), 2);
    assert!(err.errors[0].contains("third failed"));
    assert!(err.errors[1].contains("boom in serial"));
    assert_eq!(
        *lock(&log),
        vec!["first:start", "first:end", "third:err", "fourth:panic"]
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn waterfall_sync_and_async_respects_order_prepend_filter_disposal_and_short_circuit() {
    let root = Context::new();
    let child_a = root.extend();
    let child_b = root.extend();
    let child_a_for_filter = child_a.clone();
    let filtered_source = root.with_filter(move |c| c.ptr_eq(&child_a_for_filter));

    let _d1 = child_a
        .events()
        .on_map::<WaterfallEvent, _>(|v| Ok(format!("{v}+a")), EventOptions::default())
        .unwrap();
    let _d2 = child_a
        .events()
        .on_map::<WaterfallEvent, _>(|v| Ok(format!("pre:{v}")), EventOptions::prepend())
        .unwrap();
    let _d_filtered_out = child_b
        .events()
        .on_map::<WaterfallEvent, _>(|v| Ok(format!("{v}+b")), EventOptions::default())
        .unwrap();

    let sync_res = root
        .events()
        .waterfall_filtered::<WaterfallEvent>(Some(&filtered_source), None, "init".to_owned())
        .unwrap();
    assert_eq!(sync_res, "pre:init+a");

    // Async waterfall composes sync `on_map` and async `on_map_async`, and short-circuits on error.
    let _d_async = child_a
        .events()
        .on_map_async::<WaterfallEvent, _>(
            |v| {
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    Ok(format!("{v}+async"))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let async_res = root
        .events()
        .waterfall_async_filtered::<WaterfallEvent>(Some(&filtered_source), None, "init".to_owned())
        .await
        .unwrap();
    assert_eq!(async_res, "pre:init+a+async");

    // Error short-circuits subsequent stages.
    let ran_after_err = Arc::new(AtomicBool::new(false));
    let _d_err = child_a
        .events()
        .on_map::<WaterfallEvent, _>(
            |_| Err(CoreError::custom("stop pipeline")),
            EventOptions::default(),
        )
        .unwrap();
    let ran_flag = Arc::clone(&ran_after_err);
    let _d_after = child_a
        .events()
        .on_map::<WaterfallEvent, _>(
            move |v| {
                ran_flag.store(true, Ordering::SeqCst);
                Ok(v)
            },
            EventOptions::default(),
        )
        .unwrap();

    let err = root
        .events()
        .waterfall_async_filtered::<WaterfallEvent>(Some(&filtered_source), None, "init".to_owned())
        .await
        .expect_err("waterfall must short-circuit on first error");
    assert!(err.to_string().contains("stop pipeline"));
    assert!(!ran_after_err.load(Ordering::SeqCst));
}

#[test]
fn lazy_codec_zero_overhead_when_no_raw_listeners_and_single_encode_for_multiple_raw() {
    let ctx = Context::new();
    ctx.events().register_codec::<CountingEvent>();
    assert!(ctx.events().has_codec(CountingEvent::NAME));

    let typed_hits = Arc::new(AtomicUsize::new(0));
    let typed_hits_clone = Arc::clone(&typed_hits);
    let _typed = ctx
        .events()
        .on::<CountingEvent, _>(
            move |p| {
                assert_eq!(p.value, 99);
                typed_hits_clone.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    // With zero raw listeners, `emit` must perform ZERO serialization calls.
    let ser_calls = Arc::new(AtomicUsize::new(0));
    let payload = CountingPayload {
        value: 99,
        ser_calls: Arc::clone(&ser_calls),
    };
    ctx.events().emit::<CountingEvent>(&payload).unwrap();
    assert_eq!(typed_hits.load(Ordering::SeqCst), 1);
    assert_eq!(ser_calls.load(Ordering::SeqCst), 0);

    // Attach two raw listeners: `emit` must encode exactly ONCE and share `Arc<[u8]>`.
    let raw_hits = Arc::new(AtomicUsize::new(0));
    let r1 = Arc::clone(&raw_hits);
    let d_raw1 = ctx
        .events()
        .on_raw(
            CountingEvent::NAME,
            move |bytes| {
                let decoded: u32 = cordis_core::codec::decode_postcard(&bytes)
                    .map_err(|err| CoreError::custom(err.to_string()))?;
                assert_eq!(decoded, 99);
                r1.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    let r2 = Arc::clone(&raw_hits);
    let d_raw2 = ctx
        .events()
        .on_raw(
            CountingEvent::NAME,
            move |bytes| {
                let decoded: u32 = cordis_core::codec::decode_postcard(&bytes)
                    .map_err(|err| CoreError::custom(err.to_string()))?;
                assert_eq!(decoded, 99);
                r2.fetch_add(1, Ordering::SeqCst);
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    ctx.events().emit::<CountingEvent>(&payload).unwrap();
    assert_eq!(typed_hits.load(Ordering::SeqCst), 2);
    assert_eq!(raw_hits.load(Ordering::SeqCst), 2);
    assert_eq!(ser_calls.load(Ordering::SeqCst), 1);

    // Dispose both raw listeners -> back to ZERO serialization overhead.
    d_raw1.dispose_sync().unwrap();
    d_raw2.dispose_sync().unwrap();
    ctx.events().emit::<CountingEvent>(&payload).unwrap();
    assert_eq!(ser_calls.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_and_emit_raw_async_decode_once_and_deliver_to_unregistered_topics() {
    let ctx = Context::new();
    ctx.events().register_codec::<WireNoteSyncEvent>();
    ctx.events().register_codec::<WireNoteAsyncEvent>();

    let sync_seen = Arc::new(Mutex::new(Vec::<WireNote>::new()));
    let s1 = Arc::clone(&sync_seen);
    let _l1 = ctx
        .events()
        .on::<WireNoteSyncEvent, _>(
            move |note| {
                lock(&s1).push(note.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    let s2 = Arc::clone(&sync_seen);
    let _l2 = ctx
        .events()
        .on::<WireNoteSyncEvent, _>(
            move |note| {
                lock(&s2).push(note.clone());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();

    let note = WireNote {
        text: "hello-wire".to_owned(),
        code: 200,
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
    ctx.events()
        .emit_raw(WireNoteSyncEvent::NAME, Arc::clone(&encoded))
        .unwrap();
    assert_eq!(lock(&sync_seen).len(), 2);
    assert_eq!(lock(&sync_seen)[0], note);

    // Async typed listener receives `emit_raw_async`.
    let async_seen = Arc::new(Mutex::new(Vec::<WireNote>::new()));
    let a1 = Arc::clone(&async_seen);
    let _la = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |note| {
                let a1 = Arc::clone(&a1);
                Box::pin(async move {
                    lock(&a1).push((*note).clone());
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    ctx.events()
        .emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded))
        .await
        .unwrap();
    assert_eq!(*lock(&async_seen), vec![note]);

    // Unregistered topic delivers raw bytes directly to `on_raw` without error.
    let raw_seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let r1 = Arc::clone(&raw_seen);
    let _lr = ctx
        .events()
        .on_raw(
            "unregistered/topic",
            move |bytes| {
                lock(&r1).push(bytes.to_vec());
                Ok(())
            },
            EventOptions::default(),
        )
        .unwrap();
    ctx.events()
        .emit_raw("unregistered/topic", Arc::from(&b"raw-bytes"[..]))
        .unwrap();
    assert_eq!(*lock(&raw_seen), vec![b"raw-bytes".to_vec()]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_async_runs_async_listeners_concurrently() {
    let ctx = Context::new();
    ctx.events().register_codec::<WireNoteAsyncEvent>();

    let listener_count = 4usize;
    let barrier = Arc::new(tokio::sync::Barrier::new(listener_count));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let mut disposables = Vec::with_capacity(listener_count);

    for _ in 0..listener_count {
        let barrier = Arc::clone(&barrier);
        let in_flight = Arc::clone(&in_flight);
        let max_in_flight = Arc::clone(&max_in_flight);
        disposables.push(
            ctx.events()
                .on_async::<WireNoteAsyncEvent, _>(
                    move |_| {
                        let barrier = Arc::clone(&barrier);
                        let in_flight = Arc::clone(&in_flight);
                        let max_in_flight = Arc::clone(&max_in_flight);
                        Box::pin(async move {
                            let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            max_in_flight.fetch_max(current, Ordering::SeqCst);
                            // A barrier wait can only complete if all listeners are polled
                            // concurrently by `join_all`; sequential awaiting would time out.
                            barrier.wait().await;
                            in_flight.fetch_sub(1, Ordering::SeqCst);
                            Ok(())
                        })
                    },
                    EventOptions::default(),
                )
                .unwrap(),
        );
    }

    let note = WireNote {
        text: "concurrent".to_owned(),
        code: 201,
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        ctx.events()
            .emit_raw_async(WireNoteAsyncEvent::NAME, encoded),
    )
    .await
    .expect("emit_raw_async must fan out async listeners concurrently")
    .unwrap();

    assert_eq!(max_in_flight.load(Ordering::SeqCst), listener_count);
    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    drop(disposables);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_async_mixed_dispatch_error_order_and_inline_disposal() {
    let ctx = Context::new();
    ctx.events().register_codec::<WireNoteAsyncEvent>();

    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let victim_disposable: Arc<Mutex<Option<Disposable>>> = Arc::new(Mutex::new(None));

    // 1. Pre-async Raw listener (runs inline) disposes listener #4 and returns an error.
    let log1 = Arc::clone(&log);
    let victim_holder = Arc::clone(&victim_disposable);
    let _d1 = ctx
        .events()
        .on_raw(
            WireNoteAsyncEvent::NAME,
            move |_| {
                lock(&log1).push("raw-before");
                if let Some(d) = lock(&victim_holder).take() {
                    let _ = d.dispose_sync();
                }
                Err(CoreError::custom("err-1-raw-before"))
            },
            EventOptions::default(),
        )
        .unwrap();

    // 2. Pre-async Sync listener (runs inline) returns an error.
    let log2 = Arc::clone(&log);
    let _d2 = ctx
        .events()
        .on::<WireNoteAsyncEvent, _>(
            move |note| {
                assert_eq!(note.code, 42);
                lock(&log2).push("sync-before");
                Err(CoreError::custom("err-2-sync-before"))
            },
            EventOptions::default(),
        )
        .unwrap();

    // 3. First Async listener yields before returning an error.
    let log3 = Arc::clone(&log);
    let _d3 = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |note| {
                let log3 = Arc::clone(&log3);
                Box::pin(async move {
                    assert_eq!(note.text, "mixed");
                    tokio::task::yield_now().await;
                    lock(&log3).push("async-1");
                    Err(CoreError::custom("err-3-async-1"))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    // 4. Victim Async listener disposed by #1 before its slot is constructed.
    let log4 = Arc::clone(&log);
    let victim = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| {
                let log4 = Arc::clone(&log4);
                Box::pin(async move {
                    lock(&log4).push("victim-should-not-run");
                    Err(CoreError::custom("err-victim"))
                })
            },
            EventOptions::default(),
        )
        .unwrap();
    *lock(&victim_disposable) = Some(victim);

    // 5. Post-async Raw listener (queued into `futs`) returns an error.
    let log5 = Arc::clone(&log);
    let _d5 = ctx
        .events()
        .on_raw(
            WireNoteAsyncEvent::NAME,
            move |_| {
                lock(&log5).push("raw-after");
                Err(CoreError::custom("err-4-raw-after"))
            },
            EventOptions::default(),
        )
        .unwrap();

    // 6. Post-async Sync listener (queued into `futs`) returns an error.
    let log6 = Arc::clone(&log);
    let _d6 = ctx
        .events()
        .on::<WireNoteAsyncEvent, _>(
            move |note| {
                assert_eq!(note.code, 42);
                lock(&log6).push("sync-after");
                Err(CoreError::custom("err-5-sync-after"))
            },
            EventOptions::default(),
        )
        .unwrap();

    // 7. Second Async listener completes immediately with an error.
    let log7 = Arc::clone(&log);
    let _d7 = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| {
                let log7 = Arc::clone(&log7);
                Box::pin(async move {
                    lock(&log7).push("async-2");
                    Err(CoreError::custom("err-6-async-2"))
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let note = WireNote {
        text: "mixed".to_owned(),
        code: 42,
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
    let agg = ctx
        .events()
        .emit_raw_async(WireNoteAsyncEvent::NAME, encoded)
        .await
        .unwrap_err();

    let recorded = lock(&log).clone();
    assert!(!recorded.contains(&"victim-should-not-run"));
    assert_eq!(recorded.len(), 6);
    assert_eq!(recorded[0], "raw-before");
    assert_eq!(recorded[1], "sync-before");

    // Error order follows deterministic registration order regardless of async completion timing.
    assert_eq!(agg.event, WireNoteAsyncEvent::NAME);
    let expected_prefixes = [
        "err-1-raw-before",
        "err-2-sync-before",
        "err-3-async-1",
        "err-4-raw-after",
        "err-5-sync-after",
        "err-6-async-2",
    ];
    assert_eq!(agg.errors.len(), expected_prefixes.len());
    for (actual, prefix) in agg.errors.iter().zip(expected_prefixes) {
        assert!(
            actual.starts_with(prefix),
            "expected error starting with {prefix:?}, got {actual:?}"
        );
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_async_isolates_creation_and_poll_panics() {
    let ctx = Context::new();
    ctx.events().register_codec::<WireNoteAsyncEvent>();

    let survivor_ran = Arc::new(AtomicBool::new(false));

    // 1. Panics while constructing the future.
    let _d1 = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| -> BoxFuture<'static, Result<(), CoreError>> {
                panic!("raw-async-create-panic");
            },
            EventOptions::default(),
        )
        .unwrap();

    // 2. Panics while polling the future after a yield.
    let _d2 = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| {
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    panic!("raw-async-poll-panic");
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    // 3. Sibling listener must still run to completion.
    let survivor = Arc::clone(&survivor_ran);
    let _d3 = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| {
                let survivor = Arc::clone(&survivor);
                Box::pin(async move {
                    tokio::task::yield_now().await;
                    survivor.store(true, Ordering::SeqCst);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    let note = WireNote {
        text: "panic".to_owned(),
        code: 500,
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
    let agg = ctx
        .events()
        .emit_raw_async(WireNoteAsyncEvent::NAME, encoded)
        .await
        .unwrap_err();

    assert!(survivor_ran.load(Ordering::SeqCst));
    assert_eq!(agg.errors.len(), 2);
    assert!(agg.errors[0].contains("raw-async-create-panic"));
    assert!(agg.errors[1].contains("raw-async-poll-panic"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_async_ignores_once_skip_errors() {
    let ctx = Context::new();
    ctx.events().register_codec::<WireNoteAsyncEvent>();

    let once_count = Arc::new(AtomicUsize::new(0));
    let once_count_clone = Arc::clone(&once_count);
    let _d_once = ctx
        .events()
        .once_async::<WireNoteAsyncEvent, _>(
            move |_| {
                let once_count_clone = Arc::clone(&once_count_clone);
                Box::pin(async move {
                    once_count_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            },
            EventOptions::default(),
        )
        .unwrap();

    // Explicit `__cordis_once_skip__` sentinel from both async and queued sync listeners
    // must be filtered out rather than aggregated as errors.
    let _d_skip_async = ctx
        .events()
        .on_async::<WireNoteAsyncEvent, _>(
            move |_| Box::pin(async { Err(CoreError::Custom("__cordis_once_skip__".to_owned())) }),
            EventOptions::default(),
        )
        .unwrap();
    let _d_skip_sync = ctx
        .events()
        .on::<WireNoteAsyncEvent, _>(
            move |_| Err(CoreError::Custom("__cordis_once_skip__".to_owned())),
            EventOptions::default(),
        )
        .unwrap();

    let note = WireNote {
        text: "once".to_owned(),
        code: 1,
    };
    let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
    let events = ctx.events();
    let (r1, r2) = tokio::join!(
        events.emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded)),
        events.emit_raw_async(WireNoteAsyncEvent::NAME, Arc::clone(&encoded)),
    );
    r1.unwrap();
    r2.unwrap();
    assert_eq!(once_count.load(Ordering::SeqCst), 1);
}
