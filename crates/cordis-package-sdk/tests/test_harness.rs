#![forbid(unsafe_code)]
#![cfg(all(not(target_arch = "wasm32"), feature = "runtime", feature = "std"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::{RecordedLog, TestHarness, http_request};

const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

#[test]
fn from_chunks_respects_max_bytes_for_smaller_equal_and_oversized_chunks() {
  let harness = TestHarness::new();
  let pulled_items = Arc::new(AtomicUsize::new(0));
  let pulled_items_cb = Arc::clone(&pulled_items);

  HttpRouter::new()
    .stream_get("/smaller", |_| Ok(HttpStreamBody::ok().from_chunks(vec![b"hi".to_vec(), b"!".to_vec()])))
    .stream_get("/equal", |_| Ok(HttpStreamBody::ok().from_chunks(vec![b"abcd".to_vec(), b"efgh".to_vec()])))
    .stream_get("/oversized", move |_| {
      let counter = Arc::clone(&pulled_items_cb);
      let iter = [b"0123456789".to_vec(), b"abcdef".to_vec()].into_iter().inspect(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
      });
      Ok(HttpStreamBody::ok().from_chunks(iter))
    })
    .register()
    .expect("register streaming routes");

  // Smaller than max_bytes: each chunk yielded whole.
  let small = harness.dispatch_http_stream(&http_request("GET", "/smaller"), Some(16)).unwrap();
  assert_eq!(small.chunks, vec![b"hi".to_vec(), b"!".to_vec()]);
  assert_eq!(small.body, b"hi!");

  // Equal to max_bytes: each chunk yielded whole without extra empty pulls.
  let equal = harness.dispatch_http_stream(&http_request("GET", "/equal"), Some(4)).unwrap();
  assert_eq!(equal.chunks, vec![b"abcd".to_vec(), b"efgh".to_vec()]);
  assert_eq!(equal.body, b"abcdefgh");

  // Oversized chunks: sliced to at most max_bytes per pull, retaining remainder before advancing iterator.
  let open = harness.open_http_stream(&http_request("GET", "/oversized")).unwrap();
  assert!(!open.eof);
  // Peekable checked first element once in `from_chunks`.
  assert_eq!(pulled_items.load(Ordering::SeqCst), 1);

  let c1 = harness.pull_http_stream_chunk(open.stream_id, Some(4)).unwrap();
  assert_eq!(c1.chunk, b"0123");
  assert!(!c1.eof);
  assert_eq!(pulled_items.load(Ordering::SeqCst), 1, "iterator must not advance while remainder exists");

  let c2 = harness.pull_http_stream_chunk(open.stream_id, Some(4)).unwrap();
  assert_eq!(c2.chunk, b"4567");
  assert!(!c2.eof);
  assert_eq!(pulled_items.load(Ordering::SeqCst), 1, "iterator must not advance while remainder exists");

  // Final 2 bytes of first buffer; iterator peeks second buffer so eof is false.
  let c3 = harness.pull_http_stream_chunk(open.stream_id, Some(4)).unwrap();
  assert_eq!(c3.chunk, b"89");
  assert!(!c3.eof);
  assert_eq!(pulled_items.load(Ordering::SeqCst), 2);

  // Pull remaining bytes of second buffer with None (unbounded) after earlier bounded pulls.
  let c4 = harness.pull_http_stream_chunk(open.stream_id, Some(2)).unwrap();
  assert_eq!(c4.chunk, b"ab");
  assert!(!c4.eof);

  let c5 = harness.pull_http_stream_chunk(open.stream_id, None).unwrap();
  assert_eq!(c5.chunk, b"cdef");
  assert!(c5.eof);
}

#[test]
fn from_chunks_skips_empty_chunks_and_handles_mixed_sizes_and_zero_budget() {
  let harness = TestHarness::new();

  HttpRouter::new()
    .stream_get("/all-empty", |_| Ok(HttpStreamBody::ok().from_chunks(vec![Vec::new(), Vec::new()])))
    .stream_get("/mixed-empty", |_| Ok(HttpStreamBody::ok().from_chunks(vec![Vec::new(), b"a".to_vec(), Vec::new(), Vec::new(), b"bcdef".to_vec(), Vec::new(), b"g".to_vec(), Vec::new()])))
    .stream_get("/zero-budget", |_| Ok(HttpStreamBody::ok().from_chunks(vec![b"xyz".to_vec()])))
    .register()
    .expect("register routes");

  // All-empty iterator marks immediate EOF and does not register an active stream.
  let all_empty = harness.open_http_stream(&http_request("GET", "/all-empty")).unwrap();
  assert!(all_empty.eof);
  assert!(all_empty.initial_chunk.is_empty());
  assert!(harness.pull_http_stream_chunk(all_empty.stream_id, Some(8)).is_err());

  // Mixed sizes with leading, middle, and trailing empty chunks.
  let mixed = harness.dispatch_http_stream(&http_request("GET", "/mixed-empty"), Some(3)).unwrap();
  assert_eq!(mixed.chunks, vec![b"a".to_vec(), b"bcd".to_vec(), b"ef".to_vec(), b"g".to_vec()]);
  assert_eq!(mixed.body, b"abcdefg");

  // max_bytes == Some(0) clamps safely to 1 byte per pull, making forward progress without data loss.
  let zero = harness.dispatch_http_stream(&http_request("GET", "/zero-budget"), Some(0)).unwrap();
  assert_eq!(zero.chunks, vec![b"x".to_vec(), b"y".to_vec(), b"z".to_vec()]);
  assert_eq!(zero.body, b"xyz");
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DemoConfig {
  prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PingReq {
  name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PingRes {
  reply: String,
}

struct DemoPlugin;

impl CordisPlugin for DemoPlugin {
  type Config = DemoConfig;

  fn apply(config: Self::Config) -> Result<(), String> {
    info(&format!("applying {}", config.prefix));

    let prefix_ev = config.prefix.clone();
    on::<String, _>("user.created", move |user| {
      let kv = KvStore::open("users");
      kv.set_str(&user, &prefix_ev)?;
      emit("user.welcomed", &format!("{prefix_ev}:{user}")).map_err(|e| e.to_string())?;
      Ok(())
    })
    .map_err(|e| e.to_string())?;

    let prefix_svc = config.prefix.clone();
    ServiceRouter::new()
      .method("ping", move |req: PingReq| {
        debug(&format!("ping from {}", req.name));
        Ok(PingRes { reply: format!("{}:{}", prefix_svc, req.name) })
      })
      .register("demo.rpc")
      .map_err(|e| e.to_string())?;

    let prefix_http = config.prefix.clone();
    HttpRouter::new()
      .get("/users/:id", move |req| {
        let id = req.param("id").unwrap_or("unknown");
        let val = KvStore::open("users").get_str(id)?.unwrap_or_else(|| String::from("missing"));
        Ok(HttpResponseEnvelope::text(format!("{prefix_http}:{id}={val}")))
      })
      .stream_get("/stream/:tag", |req| {
        let tag = req.param("tag").unwrap_or("none").to_string();
        Ok(HttpStreamBody::sse().initial_chunk(format!("tag:{tag}:").into_bytes()).from_chunks(vec![b"hello-world".to_vec()]).on_close(|| {
          info("stream closed");
        }))
      })
      .register()?;

    on_dispose(|| {
      warn("disposing demo plugin");
      let _ = emit("demo.disposed", &true);
    });

    Ok(())
  }
}

#[test]
fn test_harness_runs_full_plugin_end_to_end_natively() {
  use std::cell::RefCell;
  use std::collections::BTreeMap;
  use std::rc::Rc;

  type KvMap = BTreeMap<(String, String), Vec<u8>>;
  let harness = TestHarness::new();
  let kv_store: Rc<RefCell<KvMap>> = Rc::new(RefCell::new(BTreeMap::new()));

  let kv_set = Rc::clone(&kv_store);
  harness.mock_method::<kv::KvSetRequest, (), _>(SERVICE_KV, "set", move |req| {
    kv_set.borrow_mut().insert((req.store, req.key), req.value);
    Ok(())
  });
  let kv_get = Rc::clone(&kv_store);
  harness.mock_method::<kv::KvGetRequest, kv::KvGetResponse, _>(SERVICE_KV, "get", move |req| {
    let value = kv_get.borrow().get(&(req.store, req.key)).cloned();
    Ok(kv::KvGetResponse { value })
  });

  harness.apply_plugin::<DemoPlugin>(DemoConfig { prefix: String::from("hi") }).expect("apply plugin");

  assert_eq!(harness.subscriptions(), vec!["user.created"]);
  assert_eq!(harness.provided_services(), vec!["demo.rpc"]);
  assert_eq!(harness.routes().len(), 2);
  assert_eq!(harness.routes()[0].kind, HttpRouteKind::Buffered);
  assert_eq!(harness.routes()[0].path, "/users/:id");
  assert_eq!(harness.routes()[1].kind, HttpRouteKind::Streaming);
  assert_eq!(harness.routes()[1].path, "/stream/:tag");

  // 1. Dispatch incoming event -> writes to mocked KV + emits follow-up event.
  harness.dispatch_plugin_event::<DemoPlugin, _>("user.created", &"alice").expect("dispatch event");
  let welcomed = harness.emitted_events_for("user.welcomed");
  assert_eq!(welcomed.len(), 1);
  assert_eq!(welcomed[0].decode::<String>().unwrap(), "hi:alice");

  // 2. Dispatch incoming ServiceRouter RPC call.
  let pong: PingRes = harness.dispatch_plugin_call::<DemoPlugin, _, _>("demo.rpc", "ping", &PingReq { name: String::from("bob") }).expect("dispatch rpc");
  assert_eq!(pong, PingRes { reply: String::from("hi:bob") });

  // 3. Dispatch buffered HTTP route with :id path param reading from mocked KV.
  let http_res = harness.dispatch_http(&http_request("GET", "/users/alice")).expect("dispatch buffered http");
  assert_eq!(http_res.status, 200);
  assert_eq!(http_res.body, b"hi:alice=hi");

  // 4. Dispatch streaming HTTP route with chunk budget smaller than chunk size.
  let stream_res = harness.dispatch_http_stream(&http_request("GET", "/stream/news"), Some(5)).expect("dispatch streaming http");
  assert_eq!(stream_res.status, 200);
  assert_eq!(stream_res.initial_chunk, b"tag:news:");
  assert_eq!(stream_res.chunks, vec![b"hello".to_vec(), b"-worl".to_vec(), b"d".to_vec()]);
  assert_eq!(stream_res.body, b"tag:news:hello-world");

  // 5. Explicit dispose runs disposers while host hooks still capture logs and emits.
  harness.dispose_plugin::<DemoPlugin>();
  assert!(harness.logs().contains(&RecordedLog { level: HostLogLevel::Info, message: String::from("applying hi") }));
  assert!(harness.logs().contains(&RecordedLog { level: HostLogLevel::Debug, message: String::from("ping from bob") }));
  assert!(harness.logs().contains(&RecordedLog { level: HostLogLevel::Info, message: String::from("stream closed") }));
  assert!(harness.logs().contains(&RecordedLog { level: HostLogLevel::Warn, message: String::from("disposing demo plugin") }));
  let disposed = harness.emitted_events_for("demo.disposed");
  assert_eq!(disposed.len(), 1);
  assert!(disposed[0].decode::<bool>().unwrap());
}

#[test]
fn test_harness_mock_precedence_reentrancy_and_hooks() {
  let harness = TestHarness::new();

  harness.mock_call_fallback(|svc, method, _| Ok(format!("fallback:{svc}.{method}").into_bytes())).mock_service_raw("svc.a", |method, _| Ok(format!("service:{method}").into_bytes())).mock_method_raw(
    "svc.a",
    "special",
    |_| {
      // Reentrant host log and nested host call inside a mock handler must not panic.
      info("inside special mock");
      let nested = call_raw("svc.b", "other", b"")?;
      Ok(nested)
    },
  );

  assert_eq!(call_raw("svc.a", "normal", b"").unwrap(), b"service:normal");
  assert_eq!(call_raw("svc.a", "special", b"").unwrap(), b"fallback:svc.b.other");
  assert_eq!(harness.logs(), vec![RecordedLog { level: HostLogLevel::Info, message: String::from("inside special mock") }]);

  // Route unregistration updates harness.routes().
  let ids = HttpRouter::new().get("/temp", |_| Ok(HttpResponseEnvelope::text("ok"))).register().unwrap();
  assert_eq!(harness.routes().len(), 1);
  assert!(rpc::server::unregister_route(ids[0]).unwrap());
  assert!(harness.routes().is_empty());
  assert!(harness.dispatch_http(&http_request("GET", "/temp")).is_err());

  // Custom subscribe/emit/provide hooks can inspect or fail host operations.
  harness
    .on_subscribe(|topic| if topic == "denied" { Err(String::from("subscribe denied")) } else { Ok(()) })
    .on_emit(|_topic, _payload| Ok(42))
    .on_provide(|svc| if svc == "bad.svc" { Err(String::from("provide denied")) } else { Ok(()) });

  assert_eq!(on_raw("denied", |_| Ok(())).unwrap_err(), GuestError::Host(String::from("subscribe denied")));
  assert_eq!(emit("ok.topic", &1u32).unwrap(), 42);
  assert_eq!(provide("bad.svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(String::from("provide denied")));
}

#[test]
fn test_harness_raii_isolation_panic_safety_and_legacy_helpers() {
  // Outside a harness, host operations preserve UNSUPPORTED_HOST_MSG.
  assert_eq!(on_raw("outside", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(emit_raw("outside", b"x").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(provide("outside", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(call_raw("outside", "m", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);

  // Nested harnesses isolate runtime state and host hooks cleanly.
  {
    let outer = TestHarness::new();
    on_raw("outer.topic", |_| Ok(())).unwrap();
    info("outer log");

    {
      let inner = TestHarness::new();
      assert!(inner.subscriptions().is_empty());
      assert!(inner.logs().is_empty());
      on_raw("inner.topic", |_| Ok(())).unwrap();
      info("inner log");
      assert_eq!(inner.subscriptions(), vec!["inner.topic"]);

      // Legacy #[doc(hidden)] helpers nest cleanly inside TestHarness and restore it on exit.
      let seen = cordis_package_sdk::runtime::with_host_call_handler(|svc, method, _| Ok(format!("{svc}:{method}").into_bytes()), || call_raw("legacy", "op", b"").unwrap());
      assert_eq!(seen, b"legacy:op");
    }

    assert_eq!(outer.subscriptions(), vec!["outer.topic"]);
    assert_eq!(outer.logs(), vec![RecordedLog { level: HostLogLevel::Info, message: String::from("outer log") }]);
  }

  // Panic unwinding inside a harness still runs disposers and restores unsupported host stubs.
  let disposed_on_panic = Arc::new(AtomicUsize::new(0));
  let d_cb = Arc::clone(&disposed_on_panic);
  let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
    let _harness = TestHarness::new();
    on_dispose(move || {
      d_cb.fetch_add(1, Ordering::SeqCst);
    });
    on_raw("panic.topic", |_| Ok(())).unwrap();
    panic!("simulated test failure");
  }));
  assert!(res.is_err());
  assert_eq!(disposed_on_panic.load(Ordering::SeqCst), 1);

  // After drop / unwind, host stubs return UNSUPPORTED_HOST_MSG again.
  assert_eq!(on_raw("after", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(emit_raw("after", b"x").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(provide("after", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
  assert_eq!(call_raw("after", "m", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);
}
