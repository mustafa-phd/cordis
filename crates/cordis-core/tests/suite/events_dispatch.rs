use crate::common::{noop_component, postcard_roundtrip, strings};
use crate::define_event;
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::lock::lock;
use cordis_core::{AggregateError, AsyncCascadeMode, CascadeMode, Component, Context, CoreError, EffectOutput, EventKey, EventOptions, Inject, Service, SyncMode};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// Core dispatch, modes, and errors
// ---------------------------------------------------------------------------

define_event!(NumEvent, "test/num", SyncMode, i32);
define_event!(CascadeEvent, "test/cascade", CascadeMode, i32, i32);

const _: () = assert!(std::mem::size_of::<CoreError>() <= 16);
const _: () = assert!(std::mem::size_of::<Result<(), CoreError>>() <= 16);

#[test]
fn core_error_is_boxed_and_niche_optimized() {
  assert!(std::mem::size_of::<CoreError>() <= 16);
  assert!(std::mem::size_of::<Result<(), CoreError>>() <= 16);
  assert_eq!(std::mem::size_of::<CoreError>(), std::mem::size_of::<usize>(), "CoreError should be a single boxed pointer");
  assert_eq!(std::mem::size_of::<Result<(), CoreError>>(), std::mem::size_of::<usize>(), "Result<(), CoreError> should use Box niche optimization");
}

#[tokio::test]
async fn on_prepend_once_and_bucket_cleanup() {
  let root = Context::new();
  let order = Arc::new(Mutex::new(Vec::new()));

  let listen = |name: &'static str, prepend: bool| {
    let o = Arc::clone(&order);
    root
      .on::<NumEvent, _>(
        move |_| {
          o.lock().unwrap().push(name);
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let d_a = listen("a", false);
  let d_b = listen("b", true);
  let d_c = listen("c", false);
  let d_d = listen("d", true);

  root.emit::<NumEvent>(&0).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["d", "b", "a", "c"]);

  order.lock().unwrap().clear();
  d_b.dispose_sync().unwrap();
  root.emit::<NumEvent>(&0).unwrap();
  assert_eq!(*order.lock().unwrap(), vec!["d", "a", "c"]);

  d_a.dispose_sync().unwrap();
  d_c.dispose_sync().unwrap();
  assert!(root.events().has_hooks(NumEvent::NAME));
  d_d.dispose_sync().unwrap();
  assert!(!root.events().has_hooks(NumEvent::NAME));
}

#[tokio::test]
async fn once_runs_once_under_recursion_and_concurrent_bail_async() {
  let root = Context::new();
  let nested = Arc::new(AtomicBool::new(false));
  let root_clone = root.clone();
  root
    .on::<NumEvent, _>(
      move |v| {
        if !nested.swap(true, Ordering::SeqCst) {
          root_clone.emit::<NumEvent>(v).unwrap();
        }
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let count = Arc::new(AtomicUsize::new(0));
  let count_cb = Arc::clone(&count);
  root
    .once::<NumEvent, _>(
      move |_| {
        count_cb.fetch_add(1, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  root.emit::<NumEvent>(&1).unwrap();
  assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn emit_collects_aggregate_error_and_skips_removed_listeners() {
  let root = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));
  let disp_holder: Arc<Mutex<Option<cordis_core::Disposable>>> = Arc::new(Mutex::new(None));

  let dh = Arc::clone(&disp_holder);
  root
    .on::<NumEvent, _>(
      move |_| {
        if let Some(d) = dh.lock().unwrap().take() {
          d.dispose_sync().unwrap();
        }
        Err(CoreError::custom("first failed"))
      },
      EventOptions::default(),
    )
    .unwrap();

  let removed_called = Arc::new(AtomicBool::new(false));
  let rc = Arc::clone(&removed_called);
  let d_removed = root
    .on::<NumEvent, _>(
      move |_| {
        rc.store(true, Ordering::SeqCst);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  *disp_holder.lock().unwrap() = Some(d_removed);

  let calls_cb = Arc::clone(&calls);
  root
    .on::<NumEvent, _>(
      move |_| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        Err(CoreError::custom("third failed"))
      },
      EventOptions::default(),
    )
    .unwrap();

  let agg = root.emit::<NumEvent>(&0).unwrap_err();
  assert!(!removed_called.load(Ordering::SeqCst));
  assert_eq!(calls.load(Ordering::SeqCst), 1);
  assert_eq!(agg.errors.len(), 2);
  assert_eq!(agg.errors[0], "first failed");
  assert_eq!(agg.errors[1], "third failed");
}

#[tokio::test]
async fn bail_cascade_async_and_fiber_auto_cleanup() {
  let root = Context::new();
  root.events().on_cascade::<CascadeEvent, _>(|v, next| Ok(v + next()? * 2), EventOptions::default()).unwrap();
  assert_eq!(root.events().cascade::<CascadeEvent, _>(&3, || Ok(5)).unwrap(), 13);

  let bad_root = Context::new();
  bad_root
    .events()
    .on_cascade::<CascadeEvent, _>(
      |_v, next| {
        let _ = next()?;
        next()
      },
      EventOptions::default(),
    )
    .unwrap();
  let err = bad_root.events().cascade::<CascadeEvent, _>(&1, || Ok(1)).unwrap_err();
  assert!(err.to_string().contains("next() called multiple times"), "unexpected error: {err}");

  let hits = Arc::new(AtomicUsize::new(0));
  let hits_cb = Arc::clone(&hits);
  let child = root
    .use_component(Component::new(move |ctx| {
      let h = Arc::clone(&hits_cb);
      ctx.on::<NumEvent, _>(
        move |_| {
          h.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  child.await_active().await.unwrap();

  root.emit::<NumEvent>(&1).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  child.dispose().await.unwrap();
  root.emit::<NumEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn name_collision_with_incompatible_modes_returns_error() {
  define_event!(SyncShared, "collision/shared", SyncMode, ());
  define_event!(CascadeShared, "collision/shared", CascadeMode, ());
  define_event!(AsyncCascadeShared, "collision/shared", AsyncCascadeMode, ());

  let ctx = Context::new();
  ctx.on::<SyncShared, _>(|_| Ok(()), EventOptions::default()).unwrap();
  let err = ctx.events().cascade::<CascadeShared, _>(&(), || Ok(())).unwrap_err();
  assert!(err.to_string().contains("incompatible sync listener"));

  let ctx = Context::new();
  ctx.events().on_cascade::<CascadeShared, _>(|_, next| next(), EventOptions::default()).unwrap();
  let err = ctx.events().cascade_async::<AsyncCascadeShared, _>(Arc::new(()), || Box::pin(async { Ok(()) })).await.unwrap_err();
  assert!(err.to_string().contains("incompatible cascade listener"));
}

#[tokio::test]
async fn aggregate_error_display_lists_all_listener_causes_and_preserves_serde() {
  let agg = AggregateError::new("demo", vec!["a failed".into(), "b failed".into()]);
  assert_eq!(agg.to_string(), "one or more listeners of event \"demo\" failed:\n  - a failed\n  - b failed");
  assert_eq!(CoreError::from(agg.clone()).to_string(), agg.to_string());

  let empty = AggregateError::new("demo", vec![]);
  assert_eq!(empty.to_string(), "one or more listeners of event \"demo\" failed");

  postcard_roundtrip(&agg);
  postcard_roundtrip(&CoreError::from(agg));

  let ctx = Context::new();
  ctx.on::<NumEvent, _>(|_| Err(CoreError::custom("sync cause 1")), EventOptions::default()).unwrap();
  ctx.on::<NumEvent, _>(|_| Err(CoreError::custom("sync cause 2")), EventOptions::default()).unwrap();
  let sync_msg = ctx.emit::<NumEvent>(&1).unwrap_err().to_string();
  assert!(sync_msg.contains(NumEvent::NAME), "got: {sync_msg}");
  assert!(sync_msg.contains("sync cause 1"), "got: {sync_msg}");
  assert!(sync_msg.contains("sync cause 2"), "got: {sync_msg}");
}

#[tokio::test]
async fn event_downcast_failures_include_event_name_role_and_expected_type() {
  define_event!(SyncIntPayload, "mismatch/sync-payload", SyncMode, i32);
  define_event!(SyncStrPayload, "mismatch/sync-payload", SyncMode, String);
  define_event!(SyncBailIntOut, "mismatch/bail-sync", SyncMode, (), Option<i32>);
  define_event!(SyncBailStrOut, "mismatch/bail-sync", SyncMode, (), Option<String>);
  define_event!(CascadeIntPayload, "mismatch/cascade-payload", CascadeMode, i32);
  define_event!(CascadeStrPayload, "mismatch/cascade-payload", CascadeMode, String);
  define_event!(CascadeIntOut, "mismatch/cascade-output", CascadeMode, (), i32);
  define_event!(CascadeStrOut, "mismatch/cascade-output", CascadeMode, (), String);
  define_event!(AsyncCascadeIntPayload, "mismatch/cascade-async-payload", AsyncCascadeMode, i32);
  define_event!(AsyncCascadeStrPayload, "mismatch/cascade-async-payload", AsyncCascadeMode, String);
  define_event!(AsyncCascadeIntOut, "mismatch/cascade-async-output", AsyncCascadeMode, (), i32);
  define_event!(AsyncCascadeStrOut, "mismatch/cascade-async-output", AsyncCascadeMode, (), String);

  let assert_diag = |msg: &str, name: &str, role: &str, expected_type: &str| {
    assert!(msg.contains(name), "missing event name {name:?} in: {msg}");
    assert!(msg.contains(role), "missing role {role:?} in: {msg}");
    assert!(msg.contains(expected_type), "missing type {expected_type:?} in: {msg}");
  };

  let ctx = Context::new();
  ctx.on::<SyncIntPayload, _>(|_| Ok(()), EventOptions::default()).unwrap();
  assert_diag(&ctx.emit::<SyncStrPayload>(&"bad".into()).unwrap_err().to_string(), SyncIntPayload::NAME, "payload", std::any::type_name::<i32>());

  let ctx = Context::new();
  ctx.events().on_cascade::<CascadeIntPayload, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(&ctx.events().cascade::<CascadeStrPayload, _>(&"bad".into(), || Ok(())).unwrap_err().to_string(), CascadeIntPayload::NAME, "payload", std::any::type_name::<i32>());

  let ctx = Context::new();
  ctx.events().on_cascade::<CascadeIntOut, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(&ctx.events().cascade::<CascadeStrOut, _>(&(), || Ok("wrong".into())).unwrap_err().to_string(), CascadeIntOut::NAME, "cascade output", std::any::type_name::<i32>());

  let ctx = Context::new();
  ctx.events().on_cascade_async::<AsyncCascadeIntPayload, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.events().cascade_async::<AsyncCascadeStrPayload, _>(Arc::new("bad".into()), || Box::pin(async { Ok(()) })).await.unwrap_err().to_string(),
    AsyncCascadeIntPayload::NAME,
    "payload",
    std::any::type_name::<i32>(),
  );

  let ctx = Context::new();
  ctx.events().on_cascade_async::<AsyncCascadeIntOut, _>(|_, next| next(), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.events().cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || Box::pin(async { Ok("wrong".into()) })).await.unwrap_err().to_string(),
    AsyncCascadeIntOut::NAME,
    "cascade output",
    std::any::type_name::<i32>(),
  );

  let ctx = Context::new();
  ctx.on::<SyncBailIntOut, _>(|_| Ok(Some(7)), EventOptions::default()).unwrap();
  assert_diag(&ctx.events().bail::<SyncBailStrOut, String>(&()).unwrap_err().to_string(), SyncBailStrOut::NAME, "bail output", std::any::type_name::<Option<String>>());

  let ctx = Context::new();
  ctx.events().on_cascade::<CascadeIntOut, _>(|_, _next| Ok(42), EventOptions::default()).unwrap();
  assert_diag(&ctx.events().cascade::<CascadeStrOut, _>(&(), || Ok("unused".into())).unwrap_err().to_string(), CascadeStrOut::NAME, "cascade output", std::any::type_name::<String>());

  let ctx = Context::new();
  ctx.events().on_cascade_async::<AsyncCascadeIntOut, _>(|_, _next| Box::pin(async { Ok(42) }), EventOptions::default()).unwrap();
  assert_diag(
    &ctx.events().cascade_async::<AsyncCascadeStrOut, _>(Arc::new(()), || Box::pin(async { Ok("unused".into()) })).await.unwrap_err().to_string(),
    AsyncCascadeStrOut::NAME,
    "cascade output",
    std::any::type_name::<String>(),
  );
}

// ---------------------------------------------------------------------------
// Lazy codec & raw event unit tests
// ---------------------------------------------------------------------------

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
    Ok(Self { value: u32::deserialize(deserializer)?, ser_calls: Arc::new(AtomicUsize::new(0)) })
  }
}

define_event!(CountingEvent, "test/counting", SyncMode, CountingPayload);

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireNote {
  text: String,
  code: u32,
}

#[cfg(not(target_arch = "wasm32"))]
define_event!(WireNoteSyncEvent, "test/wire-note", SyncMode, WireNote);

#[test]
fn lazy_codec_zero_overhead_when_no_raw_listeners_and_single_encode_for_multiple_raw() {
  let ctx = Context::new();
  ctx.events().register_codec::<CountingEvent>();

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

  let ser_calls = Arc::new(AtomicUsize::new(0));
  let payload = CountingPayload { value: 99, ser_calls: Arc::clone(&ser_calls) };
  ctx.events().emit::<CountingEvent>(&payload).unwrap();
  assert_eq!(typed_hits.load(Ordering::SeqCst), 1);
  assert_eq!(ser_calls.load(Ordering::SeqCst), 0);

  let raw_hits = Arc::new(AtomicUsize::new(0));
  let attach_raw = || {
    let rh = Arc::clone(&raw_hits);
    ctx
      .events()
      .on_raw(
        CountingEvent::NAME,
        move |bytes| {
          let decoded: u32 = cordis_core::codec::decode_postcard(&bytes).map_err(|err| CoreError::custom(err.to_string()))?;
          assert_eq!(decoded, 99);
          rh.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap()
  };
  let d_raw1 = attach_raw();
  let d_raw2 = attach_raw();

  ctx.events().emit::<CountingEvent>(&payload).unwrap();
  assert_eq!(typed_hits.load(Ordering::SeqCst), 2);
  assert_eq!(raw_hits.load(Ordering::SeqCst), 2);
  assert_eq!(ser_calls.load(Ordering::SeqCst), 1);

  d_raw1.dispose_sync().unwrap();
  d_raw2.dispose_sync().unwrap();
  ctx.events().emit::<CountingEvent>(&payload).unwrap();
  assert_eq!(ser_calls.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn emit_raw_decodes_once_and_delivers_to_unregistered_topics() {
  let ctx = Context::new();
  ctx.events().register_codec::<WireNoteSyncEvent>();

  let sync_seen = Arc::new(Mutex::new(Vec::<WireNote>::new()));
  let attach_typed = || {
    let s = Arc::clone(&sync_seen);
    ctx
      .events()
      .on::<WireNoteSyncEvent, _>(
        move |note| {
          lock(&s).push(note.clone());
          Ok(())
        },
        EventOptions::default(),
      )
      .unwrap()
  };
  let _l1 = attach_typed();
  let _l2 = attach_typed();

  let note = WireNote { text: "hello-wire".to_owned(), code: 200 };
  let encoded: Arc<[u8]> = Arc::from(cordis_core::codec::encode_postcard(&note).unwrap());
  ctx.events().emit_raw(WireNoteSyncEvent::NAME, Arc::clone(&encoded)).unwrap();
  assert_eq!(lock(&sync_seen).len(), 2);
  assert_eq!(lock(&sync_seen)[0], note);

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
  ctx.events().emit_raw("unregistered/topic", Arc::from(&b"raw-bytes"[..])).unwrap();
  assert_eq!(*lock(&raw_seen), vec![b"raw-bytes".to_vec()]);
}

// ---------------------------------------------------------------------------
// TypeId fast path
// ---------------------------------------------------------------------------

define_event!(FastEmitEvent, "fast-path/emit", SyncMode, u64);
define_event!(FastBailEvent, "fast-path/bail", SyncMode, u32, Option<String>);
define_event!(FastCascadeEvent, "fast-path/cascade", CascadeMode, i32, Vec<String>);
define_event!(FastAsyncCascadeEvent, "fast-path/cascade-async", AsyncCascadeMode, i32, Vec<String>);

#[test]
fn typed_emit_prepend_once_disposal_and_panic_capture() {
  let ctx = Context::new();
  let emitter = ctx.events();

  emitter.emit::<FastEmitEvent>(&0).unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let log = Arc::new(Mutex::new(Vec::<String>::new()));
  let reg = |prefix: &'static str, opts: EventOptions, once: bool| {
    let l = Arc::clone(&log);
    let cb = move |v: &u64| {
      l.lock().unwrap().push(format!("{prefix}:{v}"));
      Ok(())
    };
    if once { emitter.once::<FastEmitEvent, _>(cb, opts).unwrap() } else { emitter.on::<FastEmitEvent, _>(cb, opts).unwrap() }
  };

  let d_append = reg("append", EventOptions::default(), false);
  let d_prepend = reg("prepend", EventOptions::prepend(), false);
  let _d_once = reg("once", EventOptions::default(), true);
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 3);

  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:1", "append:1", "once:1"]);
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 2);

  log.lock().unwrap().clear();
  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:2", "append:2"]);

  let d_panic = emitter.on::<FastEmitEvent, _>(|_| panic!("boom-typed"), EventOptions::default()).unwrap();
  log.lock().unwrap().clear();
  let agg = emitter.emit::<FastEmitEvent>(&3).unwrap_err();
  assert_eq!(*log.lock().unwrap(), vec!["prepend:3", "append:3"]);
  assert_eq!(agg.errors.len(), 1);
  assert!(agg.errors[0].contains("boom-typed"), "got: {}", agg.errors[0]);

  d_panic.dispose_sync().unwrap();
  d_prepend.dispose_sync().unwrap();
  d_append.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  assert_eq!(emitter.listener_count(FastEmitEvent::NAME), 0);

  let d_fresh = reg("fresh", EventOptions::default(), false);
  log.lock().unwrap().clear();
  emitter.emit::<FastEmitEvent>(&4).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["fresh:4"]);
  d_fresh.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
}

#[test]
fn typed_bail_and_non_void_emit_fast_path_with_prepend_and_once() {
  let ctx = Context::new();
  let emitter = ctx.events();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&1).unwrap(), None);

  let calls = Arc::new(Mutex::new(Vec::<&'static str>::new()));
  let reg = |tag: &'static str, trigger: u32, ret: &'static str, opts: EventOptions, once: bool| {
    let c = Arc::clone(&calls);
    let cb = move |v: &u32| {
      c.lock().unwrap().push(tag);
      Ok((*v == trigger).then(|| ret.to_owned()))
    };
    if once { emitter.once::<FastBailEvent, _>(cb, opts).unwrap() } else { emitter.on::<FastBailEvent, _>(cb, opts).unwrap() }
  };

  let d1 = reg("append", 10, "from-append", EventOptions::default(), false);
  let d2 = reg("prepend", 20, "from-prepend", EventOptions::prepend(), false);
  let _d3 = reg("once", 30, "from-once", EventOptions::default(), true);

  assert_eq!(emitter.bail::<FastBailEvent, _>(&20).unwrap().as_deref(), Some("from-prepend"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend"]);

  calls.lock().unwrap().clear();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&10).unwrap().as_deref(), Some("from-append"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append"]);

  calls.lock().unwrap().clear();
  assert_eq!(emitter.bail::<FastBailEvent, _>(&30).unwrap().as_deref(), Some("from-once"));
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append", "once"]);

  calls.lock().unwrap().clear();
  emitter.emit::<FastBailEvent>(&99).unwrap();
  assert_eq!(*calls.lock().unwrap(), vec!["prepend", "append"]);

  let d_err = emitter.on::<FastBailEvent, _>(|_| Err(CoreError::custom("bail-fail")), EventOptions::prepend()).unwrap();
  let err = emitter.bail::<FastBailEvent, _>(&20).unwrap_err();
  assert!(err.to_string().contains("bail-fail"));

  d_err.dispose_sync().unwrap();
  d1.dispose_sync().unwrap();
  d2.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastBailEvent::NAME));
}

#[tokio::test]
async fn typed_cascade_and_cascade_async_waterfall_prepend_disposal_and_errors() {
  let ctx = Context::new();
  let emitter = ctx.events();

  assert_eq!(emitter.cascade::<FastCascadeEvent, _>(&1, || Ok(vec!["inner".into()])).unwrap(), vec!["inner"]);
  assert_eq!(emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(1), || Box::pin(async { Ok(vec!["inner".into()]) })).await.unwrap(), vec!["inner"]);

  let d_append = emitter
    .on_cascade::<FastCascadeEvent, _>(
      |v, next| {
        let mut out = vec![format!("append-in:{v}")];
        out.extend(next()?);
        out.push("append-out".into());
        Ok(out)
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_prepend = emitter
    .on_cascade::<FastCascadeEvent, _>(
      |v, next| {
        let mut out = vec![format!("prepend-in:{v}")];
        out.extend(next()?);
        out.push("prepend-out".into());
        Ok(out)
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert_eq!(emitter.cascade::<FastCascadeEvent, _>(&7, || Ok(vec!["core".into()])).unwrap(), vec!["prepend-in:7", "append-in:7", "core", "append-out", "prepend-out"]);
  assert_eq!(emitter.cascade::<FastCascadeEvent, _>(&8, || Ok(vec!["core".into()])).unwrap(), vec!["prepend-in:8", "append-in:8", "core", "append-out", "prepend-out"]);

  d_prepend.dispose_sync().unwrap();
  assert_eq!(emitter.cascade::<FastCascadeEvent, _>(&9, || Ok(vec!["core".into()])).unwrap(), vec!["append-in:9", "core", "append-out"]);
  d_append.dispose_sync().unwrap();
  assert!(!emitter.has_hooks(FastCascadeEvent::NAME));

  let d_async_a = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |v, next| {
        Box::pin(async move {
          let mut out = vec![format!("async-a-in:{v}")];
          out.extend(next().await?);
          out.push("async-a-out".into());
          Ok(out)
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let d_async_p = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |v, next| {
        Box::pin(async move {
          let mut out = vec![format!("async-p-in:{v}")];
          out.extend(next().await?);
          out.push("async-p-out".into());
          Ok(out)
        })
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert_eq!(
    emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(5), || Box::pin(async { Ok(vec!["core".into()]) })).await.unwrap(),
    vec!["async-p-in:5", "async-a-in:5", "core", "async-a-out", "async-p-out"]
  );

  d_async_a.dispose().await.unwrap();
  d_async_p.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastAsyncCascadeEvent::NAME));

  let d_bad = emitter
    .on_cascade_async::<FastAsyncCascadeEvent, _>(
      |_, next| {
        Box::pin(async move {
          let _ = next().await?;
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  let err = emitter.cascade_async::<FastAsyncCascadeEvent, _>(Arc::new(1), || Box::pin(async { Ok(vec![]) })).await.unwrap_err();
  assert!(err.to_string().contains("next() called multiple times"), "got: {err}");
  d_bad.dispose().await.unwrap();

  let hits = Arc::new(AtomicUsize::new(0));
  let h = Arc::clone(&hits);
  let fiber = ctx
    .use_component(Component::new(move |c| {
      let h = Arc::clone(&h);
      c.on::<FastEmitEvent, _>(
        move |_| {
          h.fetch_add(1, Ordering::SeqCst);
          Ok(())
        },
        EventOptions::default(),
      )?;
      Ok(EffectOutput::None)
    }))
    .unwrap();
  fiber.await_active().await.unwrap();
  emitter.emit::<FastEmitEvent>(&1).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
  fiber.dispose().await.unwrap();
  assert!(!emitter.has_hooks(FastEmitEvent::NAME));
  emitter.emit::<FastEmitEvent>(&2).unwrap();
  assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "raw-events")]
#[tokio::test]
async fn typed_fast_path_transitions_cleanly_across_raw_listener_attach_and_dispose() {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct Msg {
    id: u32,
  }
  define_event!(BridgeEvent, "fast-path/raw-bridge", SyncMode, Msg);

  let ctx = Context::new();
  let emitter = ctx.events();
  emitter.register_codec::<BridgeEvent>();

  let typed_ids = Arc::new(Mutex::new(Vec::<u32>::new()));
  let raw_ids = Arc::new(Mutex::new(Vec::<u32>::new()));

  let ti = Arc::clone(&typed_ids);
  let d_typed = emitter
    .on::<BridgeEvent, _>(
      move |m| {
        ti.lock().unwrap().push(m.id);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  emitter.emit::<BridgeEvent>(&Msg { id: 1 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1]);

  let ri = Arc::clone(&raw_ids);
  let d_raw = emitter
    .on_raw(
      BridgeEvent::NAME,
      move |bytes| {
        let m: Msg = cordis_core::decode_postcard(&bytes).unwrap();
        ri.lock().unwrap().push(m.id);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();
  emitter.emit::<BridgeEvent>(&Msg { id: 2 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2]);

  let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&Msg { id: 3 }).unwrap());
  emitter.emit_raw(BridgeEvent::NAME, encoded).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2, 3]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2, 3]);

  d_raw.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(BridgeEvent::NAME), 1);
  emitter.emit::<BridgeEvent>(&Msg { id: 4 }).unwrap();
  assert_eq!(*typed_ids.lock().unwrap(), vec![1, 2, 3, 4]);
  assert_eq!(*raw_ids.lock().unwrap(), vec![2, 3]);

  d_typed.dispose().await.unwrap();
  assert!(!emitter.has_hooks(BridgeEvent::NAME));
}

// ---------------------------------------------------------------------------
// O(1) arenas, TypeId/name parity, raw-events interop & shift-free intercept
// ---------------------------------------------------------------------------

define_event!(OrderEvent, "o1/order", SyncMode, u32);
define_event!(SharedNamePrimary, "o1/shared-topic", SyncMode, String);
define_event!(SharedNameAlias, "o1/shared-topic", SyncMode, String);
define_event!(TypedCascadeEvent, "o1/cascade", CascadeMode, (), Vec<&'static str>);
define_event!(TypedCascadeAsyncEvent, "o1/cascade-async", AsyncCascadeMode, (), Vec<&'static str>);

#[cfg(feature = "raw-events")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RawInteropPayload {
  seq: u32,
  tag: String,
}

#[cfg(feature = "raw-events")]
define_event!(RawInteropEvent, "o1/raw-interop", SyncMode, RawInteropPayload);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TraceMeta {
  layers: Vec<String>,
}

struct TraceService;
impl Service for TraceService {
  const NAME: &'static str = "o1-trace-service";
  type Metadata = TraceMeta;

  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    TraceMeta { layers: values.iter().flat_map(|v| v.layers.iter().cloned()).collect() }
  }
}

#[tokio::test]
async fn hook_bucket_prepend_append_remove_order_and_aba_safe_disposal() {
  let root = Context::new();
  let emitter = root.events();
  let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

  let reg = |tag: &'static str, prepend: bool| {
    let log = Arc::clone(&log);
    emitter
      .on::<OrderEvent, _>(
        move |_| {
          log.lock().unwrap().push(tag);
          Ok(())
        },
        EventOptions { prepend, global: false },
      )
      .unwrap()
  };

  let d_a1 = reg("a1", false);
  let d_a2 = reg("a2", false);
  let d_p1 = reg("p1", true);
  let d_a3 = reg("a3", false);
  let d_p2 = reg("p2", true);

  assert!(emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 5);

  emitter.emit::<OrderEvent>(&1).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p2", "p1", "a1", "a2", "a3"]);

  d_p2.dispose().await.unwrap();
  d_a1.dispose().await.unwrap();
  d_a3.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 2);

  let d_p3 = reg("p3", true);
  let d_a4 = reg("a4", false);
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

  d_p2.dispose().await.unwrap();
  d_a1.dispose().await.unwrap();
  d_a3.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 4);

  log.lock().unwrap().clear();
  emitter.emit::<OrderEvent>(&2).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["p3", "p1", "a2", "a4"]);

  d_p3.dispose().await.unwrap();
  d_p1.dispose().await.unwrap();
  d_a2.dispose().await.unwrap();
  d_a4.dispose().await.unwrap();
  assert!(!emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);

  let d_fresh = reg("fresh", false);
  d_p3.dispose().await.unwrap();
  d_a4.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 1);

  log.lock().unwrap().clear();
  emitter.emit::<OrderEvent>(&3).unwrap();
  assert_eq!(*log.lock().unwrap(), vec!["fresh"]);

  d_fresh.dispose().await.unwrap();
  assert!(!emitter.has_hooks(OrderEvent::NAME));
}

#[tokio::test]
async fn type_id_and_name_bucket_parity_with_shared_event_names() {
  let root = Context::new();
  let emitter = root.events();
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));

  let s1 = Arc::clone(&seen);
  let d1 = emitter
    .on::<SharedNamePrimary, _>(
      move |msg| {
        s1.lock().unwrap().push(format!("primary:{msg}"));
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  emitter.emit::<SharedNameAlias>(&"hello".to_owned()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["primary:hello"]);

  let s2 = Arc::clone(&seen);
  let d2 = emitter
    .on::<SharedNameAlias, _>(
      move |msg| {
        s2.lock().unwrap().push(format!("alias:{msg}"));
        Ok(())
      },
      EventOptions::prepend(),
    )
    .unwrap();

  assert!(emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 2);

  seen.lock().unwrap().clear();
  emitter.emit::<SharedNamePrimary>(&"both".to_owned()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["alias:both", "primary:both"]);

  d1.dispose().await.unwrap();
  assert!(emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 1);

  seen.lock().unwrap().clear();
  emitter.emit::<SharedNamePrimary>(&"after-d1".to_owned()).unwrap();
  assert_eq!(*seen.lock().unwrap(), vec!["alias:after-d1"]);

  d2.dispose().await.unwrap();
  assert!(!emitter.has_hooks(SharedNamePrimary::NAME));
  assert_eq!(emitter.listener_count(SharedNamePrimary::NAME), 0);

  seen.lock().unwrap().clear();
  emitter.emit::<SharedNamePrimary>(&"none".to_owned()).unwrap();
  emitter.emit::<SharedNameAlias>(&"none".to_owned()).unwrap();
  assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn type_id_routing_covers_cascade_modes() {
  let root = Context::new();
  let emitter = root.events();

  let d_c1 = emitter
    .on_cascade::<TypedCascadeEvent, _>(
      |_, next| {
        let mut v = vec!["outer-before"];
        v.extend(next()?);
        v.push("outer-after");
        Ok(v)
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(emitter.cascade::<TypedCascadeEvent, _>(&(), || Ok(vec!["inner"])).unwrap(), vec!["outer-before", "inner", "outer-after"]);
  d_c1.dispose().await.unwrap();
  assert!(!emitter.has_hooks(TypedCascadeEvent::NAME));

  let d_ca1 = emitter
    .on_cascade_async::<TypedCascadeAsyncEvent, _>(
      |_, next| {
        Box::pin(async move {
          let mut v = vec!["async-before"];
          v.extend(next().await?);
          v.push("async-after");
          Ok(v)
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(emitter.cascade_async::<TypedCascadeAsyncEvent, _>(Arc::new(()), || Box::pin(async { Ok(vec!["inner"]) })).await.unwrap(), vec!["async-before", "inner", "async-after"]);
  d_ca1.dispose().await.unwrap();
  assert!(!emitter.has_hooks(TypedCascadeAsyncEvent::NAME));
}

#[test]
fn concurrent_event_register_dispose_and_emit_keeps_buckets_consistent() {
  let root = Context::new();
  let emitter = root.events();
  let hits = Arc::new(AtomicUsize::new(0));

  let mut handles = Vec::new();
  for worker in 0..8usize {
    let emitter = emitter.clone();
    let hits = Arc::clone(&hits);
    handles.push(std::thread::spawn(move || {
      let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
      for iter in 0..60u32 {
        let h = Arc::clone(&hits);
        let d = emitter
          .on::<OrderEvent, _>(
            move |_| {
              h.fetch_add(1, Ordering::Relaxed);
              Ok(())
            },
            EventOptions { prepend: (worker + iter as usize).is_multiple_of(2), global: false },
          )
          .unwrap();
        emitter.emit::<OrderEvent>(&iter).unwrap();
        rt.block_on(d.dispose()).unwrap();
      }
    }));
  }

  for handle in handles {
    handle.join().unwrap();
  }

  assert!(hits.load(Ordering::Relaxed) >= 8 * 60);
  assert!(!emitter.has_hooks(OrderEvent::NAME));
  assert_eq!(emitter.listener_count(OrderEvent::NAME), 0);
}

#[cfg(feature = "raw-events")]
#[tokio::test]
async fn raw_events_interop_stays_synchronized_with_type_id_routing() {
  let root = Context::new();
  let emitter = root.events();
  emitter.register_codec::<RawInteropEvent>();

  let raw_seen = Arc::new(Mutex::new(Vec::<RawInteropPayload>::new()));
  let rs = Arc::clone(&raw_seen);
  let d_raw = emitter
    .on_raw(
      RawInteropEvent::NAME,
      move |bytes| {
        let decoded: RawInteropPayload = cordis_core::decode_postcard(&bytes).unwrap();
        rs.lock().unwrap().push(decoded);
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  let payload = RawInteropPayload { seq: 1, tag: "typed->raw".to_owned() };
  emitter.emit::<RawInteropEvent>(&payload).unwrap();
  assert_eq!(*raw_seen.lock().unwrap(), vec![payload.clone()]);

  let typed_seen = Arc::new(Mutex::new(Vec::<RawInteropPayload>::new()));
  let ts = Arc::clone(&typed_seen);
  let d_typed = emitter
    .on::<RawInteropEvent, _>(
      move |p| {
        ts.lock().unwrap().push(p.clone());
        Ok(())
      },
      EventOptions::default(),
    )
    .unwrap();

  assert_eq!(emitter.listener_count(RawInteropEvent::NAME), 2);
  let payload2 = RawInteropPayload { seq: 2, tag: "raw->both".to_owned() };
  let encoded: Arc<[u8]> = Arc::from(cordis_core::encode_postcard(&payload2).unwrap());
  emitter.emit_raw(RawInteropEvent::NAME, encoded).unwrap();
  assert_eq!(*raw_seen.lock().unwrap(), vec![payload, payload2.clone()]);
  assert_eq!(*typed_seen.lock().unwrap(), vec![payload2]);

  d_typed.dispose().await.unwrap();
  assert_eq!(emitter.listener_count(RawInteropEvent::NAME), 1);
  let payload3 = RawInteropPayload { seq: 3, tag: "typed->raw-after-dispose".to_owned() };
  emitter.emit::<RawInteropEvent>(&payload3).unwrap();
  assert_eq!(raw_seen.lock().unwrap().last(), Some(&payload3));

  d_raw.dispose().await.unwrap();
  assert!(!emitter.has_hooks(RawInteropEvent::NAME));
}

#[tokio::test]
async fn intercept_merge_preserves_declaring_fiber_and_nested_layer_precedence() {
  let root = Context::new();
  root
    .use_component(
      Component::new(|ctx| {
        ctx.provide(Arc::new(TraceService))?;
        Ok(EffectOutput::None)
      })
      .with_name("TraceProvider"),
    )
    .unwrap()
    .await_active()
    .await
    .unwrap();

  let consumer_fiber = root.use_component(noop_component("TraceConsumer").with_inject(Inject::empty().with::<TraceService>(TraceMeta { layers: strings(&["inject-meta"]) }))).unwrap();
  consumer_fiber.await_active().await.unwrap();
  let consumer_ctx = consumer_fiber.ctx();

  let svc = consumer_ctx.service::<TraceService>().unwrap();
  assert_eq!(svc.resolve_intercept(), TraceMeta { layers: strings(&["inject-meta"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &consumer_ctx), TraceMeta { layers: strings(&["inject-meta"]) });

  let layered = consumer_ctx
    .intercept::<TraceService>(TraceMeta { layers: strings(&["outer"]) })
    .intercept::<TraceService>(TraceMeta { layers: strings(&["mid"]) })
    .intercept::<TraceService>(TraceMeta { layers: strings(&["inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &layered), TraceMeta { layers: strings(&["inject-meta", "outer", "mid", "inner"]) });

  let use_site_only = root.intercept::<TraceService>(TraceMeta { layers: strings(&["site-outer"]) }).intercept::<TraceService>(TraceMeta { layers: strings(&["site-inner"]) });
  assert_eq!(svc.resolve_intercept_with_caller(&use_site_only, Some(&consumer_ctx)), TraceMeta { layers: strings(&["inject-meta", "site-outer", "site-inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &use_site_only), TraceMeta { layers: strings(&["site-outer", "site-inner"]) });
  assert_eq!(Service::resolve_intercept(&*svc, &root), TraceMeta::default());
}
