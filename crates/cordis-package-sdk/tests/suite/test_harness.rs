use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_package_sdk::prelude::*;
use cordis_package_sdk::testing::{RecordedLog, TestHarness, http_request};

use crate::common::UNSUPPORTED_HOST_MSG;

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

#[test]
fn http_request_stream_finish_ownership_transfer_and_boundary_paths() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let harness = TestHarness::new();
  let next_id = Rc::new(RefCell::new(500u64));
  let writes = Rc::new(RefCell::new(Vec::<(u64, Vec<u8>)>::new()));
  let finishes = Rc::new(RefCell::new(Vec::<u64>::new()));
  let closes = Rc::new(RefCell::new(Vec::<u64>::new()));

  let next_id_cb = Rc::clone(&next_id);
  let writes_cb = Rc::clone(&writes);
  let finishes_cb = Rc::clone(&finishes);
  let closes_cb = Rc::clone(&closes);

  harness
    .mock_method::<http::HttpStreamRequestOpenRequest, http::HttpStreamRequestOpenResponse, _>(SERVICE_HTTP, "stream_request_open", move |_| {
      let mut id = next_id_cb.borrow_mut();
      let assigned = *id;
      *id += 1;
      Ok(http::HttpStreamRequestOpenResponse { stream_id: assigned })
    })
    .mock_method::<http::HttpStreamWriteRequest, http::HttpStreamWriteResponse, _>(SERVICE_HTTP, "stream_write", move |req| {
      writes_cb.borrow_mut().push((req.stream_id, req.chunk.clone()));
      match req.stream_id {
        // Simulate partial write for >3-byte chunks and 0 written for empty chunks.
        500 => Ok(http::HttpStreamWriteResponse { written: u32::try_from(req.chunk.len().min(3)).expect("fits u32") }),
        501 => Err(String::from("transient write backpressure")),
        other => Err(format!("unexpected write stream_id {other}")),
      }
    })
    .mock_method::<http::HttpStreamFinishRequest, http::HttpStreamOpenResponse, _>(SERVICE_HTTP, "stream_finish", move |req| {
      finishes_cb.borrow_mut().push(req.stream_id);
      match req.stream_id {
        // Reuse the same stream_id (500) to verify HttpRequestStream::drop does not close it on transfer.
        500 => Ok(http::HttpStreamOpenResponse { stream_id: 500, status: 200, headers: vec![(String::from("x-reused"), String::from("yes"))] }),
        501 => Err(String::from("upload aborted on finish")),
        502 => Ok(http::HttpStreamOpenResponse { stream_id: 602, status: 413, headers: vec![(String::from("x-reason"), String::from("too-large"))] }),
        other => Err(format!("unexpected finish stream_id {other}")),
      }
    })
    .mock_method::<http::HttpStreamReadRequest, http::HttpStreamReadResponse, _>(SERVICE_HTTP, "stream_read", |req| match req.stream_id {
      500 => Ok(http::HttpStreamReadResponse { chunk: b"ok".to_vec(), eof: false }),
      602 => Err(String::from("HTTP stream 602 already closed")),
      other => Err(format!("unexpected read stream_id {other}")),
    })
    .mock_method::<http::HttpStreamCloseRequest, http::HttpStreamCloseResponse, _>(SERVICE_HTTP, "stream_close", move |req| {
      closes_cb.borrow_mut().push(req.stream_id);
      Ok(http::HttpStreamCloseResponse { closed: true })
    });

  let open_req = http::HttpStreamRequestOpenRequest::post("https://example.test/upload");

  // 1) Partial chunk + empty chunk writes followed by finish() reusing the same stream_id.
  let mut req_500 = HttpRequestStream::open(&open_req).expect("open 500");
  assert_eq!(req_500.stream_id(), 500);
  assert_eq!(req_500.write(b"abcdef").expect("partial write"), 3);
  assert_eq!(req_500.write(b"").expect("empty chunk write"), 0);
  assert_eq!(req_500.write(b"def").expect("remainder write"), 3);

  let mut resp_500 = req_500.finish().expect("finish transfers ownership with reused stream_id");
  assert!(closes.borrow().is_empty(), "finish() must not emit stream_close on ownership transfer");
  assert_eq!(resp_500.stream_id(), 500);
  assert!(resp_500.is_success());
  assert_eq!(resp_500.header("x-reused"), Some("yes"));
  assert_eq!(resp_500.read(Some(16)).expect("read reused stream").chunk, b"ok");
  assert!(!resp_500.is_closed());
  drop(resp_500);
  assert_eq!(*closes.borrow(), vec![500]);

  // 2) Non-terminal write error leaves stream open; subsequent finish() error propagates without double-close.
  let mut req_501 = HttpRequestStream::open(&open_req).expect("open 501");
  assert_eq!(req_501.write(b"bad").unwrap_err(), "transient write backpressure");
  assert!(!req_501.is_closed());
  assert_eq!(req_501.finish().unwrap_err(), "upload aborted on finish");
  assert_eq!(*closes.borrow(), vec![500], "failed finish() must not emit stream_close on drop");

  // 3) Empty-body finish() returning non-2xx response whose read() hits a host-closed error suppresses drop close.
  let req_502 = HttpRequestStream::open(&open_req).expect("open 502");
  let mut resp_602 = req_502.finish().expect("finish 502 into 413 response");
  assert_eq!(resp_602.stream_id(), 602);
  assert!(resp_602.is_client_error());
  assert_eq!(resp_602.header("x-reason"), Some("too-large"));
  assert!(resp_602.read(Some(64)).unwrap_err().contains("already closed"));
  assert!(resp_602.is_closed());
  drop(resp_602);

  assert_eq!(*writes.borrow(), vec![(500, b"abcdef".to_vec()), (500, Vec::new()), (500, b"def".to_vec()), (501, b"bad".to_vec())]);
  assert_eq!(*finishes.borrow(), vec![500, 501, 502]);
  assert_eq!(*closes.borrow(), vec![500]);
}

#[test]
fn test_harness_builtin_env_variables_and_kv_fakes() {
  let harness = TestHarness::new();

  // Seed env and variables via chainable helpers and verify isolation + sorted list_keys.
  harness.set_env("Z_KEY", "z-env").set_env("A_KEY", "a-env").set_variable("Z_VAR", "z-var").set_variable("A_VAR", "a-var").set_variable("A_KEY", "a-from-vars");

  assert_eq!(rpc::env::get("A_KEY").unwrap(), Some(String::from("a-env")));
  assert_eq!(rpc::env::get("Z_VAR").unwrap(), None);
  assert_eq!(rpc::env::list().unwrap(), vec!["A_KEY", "Z_KEY"]);

  assert_eq!(rpc::variables::get("A_KEY").unwrap(), Some(String::from("a-from-vars")));
  assert_eq!(rpc::variables::get("Z_KEY").unwrap(), None);
  assert_eq!(rpc::variables::list().unwrap(), vec!["A_KEY", "A_VAR", "Z_VAR"]);

  // Seed KV via harness helper and exercise all 8 SERVICE_KV operations across two isolated stores.
  harness.kv_set("cache", "beta", b"two").kv_set("cache", "alpha", b"one").kv_set("other", "alpha", b"other-one");
  assert_eq!(harness.kv_get("cache", "alpha"), Some(b"one".to_vec()));
  assert_eq!(harness.kv_get("cache", "missing"), None);

  let cache = KvStore::open("cache");
  let other = KvStore::open("other");
  assert_eq!(cache.get("alpha").unwrap(), Some(b"one".to_vec()));
  assert_eq!(cache.get("missing").unwrap(), None);
  assert!(cache.exists("alpha").unwrap());
  assert!(!cache.exists("missing").unwrap());

  cache.set("user:2", b"bob").unwrap();
  cache.set_with_ttl("user:1", b"alice", 5_000).unwrap();
  assert_eq!(harness.kv_get("cache", "user:1"), Some(b"alice".to_vec()));
  assert_eq!(cache.list_keys().unwrap(), vec!["alpha", "beta", "user:1", "user:2"]);
  assert_eq!(cache.list_keys_prefix("user:").unwrap(), vec!["user:1", "user:2"]);
  assert_eq!(other.list_keys().unwrap(), vec!["alpha"]);
  assert!(KvStore::open("empty").list_keys().unwrap().is_empty());

  // set_with_ttl(..., 0) removes the entry.
  cache.set_with_ttl("user:2", b"gone", 0).unwrap();
  assert!(!cache.exists("user:2").unwrap());
  assert!(cache.delete("user:1").unwrap());
  assert!(!cache.delete("user:1").unwrap());
  assert_eq!(harness.kv_get("cache", "user:1"), None);
}

#[test]
fn test_harness_builtin_kv_increment_edge_cases() {
  let harness = TestHarness::new();
  let counters = KvStore::open("counters");

  // Missing key starts at 0; negative deltas and whitespace-padded integers work.
  assert_eq!(counters.increment("hits", 5, None).unwrap(), 5);
  assert_eq!(harness.kv_get("counters", "hits"), Some(b"5".to_vec()));
  assert_eq!(counters.increment("hits", -8, None).unwrap(), -3);
  assert_eq!(harness.kv_get("counters", "hits"), Some(b"-3".to_vec()));

  harness.kv_set("counters", "padded", b" 41 ");
  assert_eq!(counters.increment("padded", 1, None).unwrap(), 42);

  // Non-integer and invalid UTF-8 bytes fail without mutating stored bytes.
  harness.kv_set("counters", "bad_str", b"not-a-number");
  assert!(counters.increment("bad_str", 1, None).is_err());
  assert_eq!(harness.kv_get("counters", "bad_str"), Some(b"not-a-number".to_vec()));

  harness.kv_set("counters", "bad_utf8", vec![0xff, 0xfe]);
  assert!(counters.increment("bad_utf8", 1, None).is_err());
  assert_eq!(harness.kv_get("counters", "bad_utf8"), Some(vec![0xff, 0xfe]));

  // i64 positive and negative overflow fail without mutating stored bytes.
  harness.kv_set("counters", "max", i64::MAX.to_string().into_bytes());
  assert!(counters.increment("max", 1, None).is_err());
  assert_eq!(harness.kv_get("counters", "max"), Some(i64::MAX.to_string().into_bytes()));

  harness.kv_set("counters", "min", i64::MIN.to_string().into_bytes());
  assert!(counters.increment("min", -1, None).is_err());
  assert_eq!(harness.kv_get("counters", "min"), Some(i64::MIN.to_string().into_bytes()));

  // ttl_ms == Some(0) computes the incremented result and removes the key.
  assert_eq!(counters.increment("ephemeral", 7, Some(0)).unwrap(), 7);
  assert_eq!(harness.kv_get("counters", "ephemeral"), None);
}

#[test]
fn test_harness_manual_mocks_override_builtin_fakes() {
  let harness = TestHarness::new();
  harness.set_env("MODE", "builtin").set_variable("FLAG", "builtin").kv_set("s", "k", b"builtin");

  // Method mock overrides only the targeted method; other methods on the same service use the built-in fake.
  harness.mock_method::<kv::KvGetRequest, kv::KvGetResponse, _>(SERVICE_KV, "get", |_| Ok(kv::KvGetResponse { value: Some(b"overridden".to_vec()) }));
  assert_eq!(KvStore::open("s").get("k").unwrap(), Some(b"overridden".to_vec()));
  assert!(KvStore::open("s").exists("k").unwrap());

  // Service mock overrides the entire service over built-in fakes.
  harness.mock_service_raw(SERVICE_ENV, |method, _| {
    assert_eq!(method, "get");
    encode(&env::EnvGetResponse { value: Some(String::from("from-service-mock")) }).map_err(|e| e.to_string())
  });
  assert_eq!(rpc::env::get("MODE").unwrap(), Some(String::from("from-service-mock")));

  // Unknown methods on a built-in service still fall through to mock_call_fallback.
  harness.mock_call_fallback(|svc, method, _| Ok(format!("fallback:{svc}.{method}").into_bytes()));
  assert_eq!(call_raw(SERVICE_VARIABLES, "unknown_op", b"").unwrap(), b"fallback:variables.unknown_op");
  assert_eq!(rpc::variables::get("FLAG").unwrap(), Some(String::from("builtin")));
}

#[test]
fn http_router_head_options_any_and_wildcard_dispatch_precedence() {
  let harness = TestHarness::new();

  // Register wildcard and ALL routes BEFORE exact and :param routes to verify precedence is order-independent.
  HttpRouter::new()
    .any("/items/*rest", |req| Ok(HttpResponseEnvelope::text(format!("all-wc:{}:{}", req.method, req.param("rest").unwrap_or("<missing>")))))
    .any("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("all-param:{}:{}", req.method, req.param("id").unwrap_or("<missing>")))))
    .any("/items/special", |req| Ok(HttpResponseEnvelope::text(format!("all-exact:{}", req.method))))
    .get("/items/*rest/ignored-suffix", |req| Ok(HttpResponseEnvelope::text(format!("get-wc:{}", req.param("rest").unwrap_or("<missing>")))))
    .get("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("get-param:{}", req.param("id").unwrap_or("<missing>")))))
    .get("/items/special", |_| Ok(HttpResponseEnvelope::text("get-exact")))
    .get("/anon/*", |req| Ok(HttpResponseEnvelope::text(format!("anon:{}", req.params.len()))))
    .head("/ping", |_| Ok(HttpResponseEnvelope::text("")))
    .options("/ping", |_| Ok(HttpResponseEnvelope::text("ALLOW")))
    .stream_head("/s/head", |_| Ok(HttpStreamBody::ok().from_chunks(vec![b"sh".to_vec()])))
    .stream_options("/s/opt", |_| Ok(HttpStreamBody::ok().from_chunks(vec![b"so".to_vec()])))
    .stream_any("/s/any/*tail", |req| Ok(HttpStreamBody::ok().from_chunks(vec![format!("{}:{}", req.method, req.param("tail").unwrap_or("")).into_bytes()])))
    .register()
    .expect("register router");

  // Verify registered method names for head, options, and any helpers.
  let routes = harness.routes();
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Buffered && r.method == "HEAD" && r.path == "/ping"));
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Buffered && r.method == "OPTIONS" && r.path == "/ping"));
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Buffered && r.method == "ALL" && r.path == "/items/*rest"));
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Streaming && r.method == "HEAD" && r.path == "/s/head"));
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Streaming && r.method == "OPTIONS" && r.path == "/s/opt"));
  assert!(routes.iter().any(|r| r.kind == HttpRouteKind::Streaming && r.method == "ALL" && r.path == "/s/any/*tail"));

  // Exact HTTP method precedence: exact path > :param > * wildcard.
  assert_eq!(harness.dispatch_http(&http_request("GET", "/items/special")).unwrap().body, b"get-exact");
  assert_eq!(harness.dispatch_http(&http_request("GET", "/items/42")).unwrap().body, b"get-param:42");
  assert_eq!(harness.dispatch_http(&http_request("GET", "/items/a/b/c")).unwrap().body, b"get-wc:a/b/c");
  // Empty wildcard tail at path end captures "" (and ignores trailing pattern segments after *rest).
  assert_eq!(harness.dispatch_http(&http_request("GET", "/items")).unwrap().body, b"get-wc:");
  assert_eq!(harness.dispatch_http(&http_request("GET", "/items/")).unwrap().body, b"get-wc:");
  // Unnamed * wildcard matches without inserting a param.
  assert_eq!(harness.dispatch_http(&http_request("GET", "/anon")).unwrap().body, b"anon:0");
  assert_eq!(harness.dispatch_http(&http_request("GET", "/anon/x/y")).unwrap().body, b"anon:0");

  // ALL method fallback preserves exact > :param > * precedence when no exact method matches.
  assert_eq!(harness.dispatch_http(&http_request("POST", "/items/special")).unwrap().body, b"all-exact:POST");
  assert_eq!(harness.dispatch_http(&http_request("DELETE", "/items/99")).unwrap().body, b"all-param:DELETE:99");
  assert_eq!(harness.dispatch_http(&http_request("PUT", "/items/x/y")).unwrap().body, b"all-wc:PUT:x/y");
  assert_eq!(harness.dispatch_http(&http_request("PATCH", "/items")).unwrap().body, b"all-wc:PATCH:");

  // Buffered HEAD / OPTIONS and streaming HEAD / OPTIONS / ANY dispatch.
  assert_eq!(harness.dispatch_http(&http_request("HEAD", "/ping")).unwrap().status, 200);
  assert_eq!(harness.dispatch_http(&http_request("OPTIONS", "/ping")).unwrap().body, b"ALLOW");
  assert_eq!(harness.dispatch_http_stream(&http_request("HEAD", "/s/head"), None).unwrap().body, b"sh");
  assert_eq!(harness.dispatch_http_stream(&http_request("OPTIONS", "/s/opt"), None).unwrap().body, b"so");
  assert_eq!(harness.dispatch_http_stream(&http_request("DELETE", "/s/any/a/b"), None).unwrap().body, b"DELETE:a/b");
  assert_eq!(harness.dispatch_http_stream(&http_request("POST", "/s/any"), None).unwrap().body, b"POST:");
}

#[test]
fn test_harness_builtin_kv_pagination_cas_and_batch() {
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct Counter {
    count: u32,
  }

  let harness = TestHarness::new();
  let store = KvStore::open("app");

  // set_many + get_many + list_keys_page (including empty-string key cursor).
  store
    .set_many(&[
      kv::KvSetEntry { key: String::new(), value: b"empty".to_vec(), ttl_ms: None },
      kv::KvSetEntry { key: String::from("a:1"), value: b"one".to_vec(), ttl_ms: None },
      kv::KvSetEntry { key: String::from("a:2"), value: b"two".to_vec(), ttl_ms: None },
      kv::KvSetEntry { key: String::from("b:1"), value: b"three".to_vec(), ttl_ms: None },
    ])
    .unwrap();
  assert_eq!(harness.kv_get("app", "a:1").as_deref(), Some(b"one".as_slice()));
  assert_eq!(store.get_many(&["a:2", "missing", "a:1"]).unwrap(), vec![Some(b"two".to_vec()), None, Some(b"one".to_vec())]);

  let p0 = store.list_keys_page(None, None, Some(1)).unwrap();
  assert_eq!(p0, kv::KvListKeysPageResponse { keys: vec![String::new()], next_cursor: Some(String::new()) });
  let p1 = store.list_keys_page(None, p0.next_cursor.as_deref(), Some(2)).unwrap();
  assert_eq!(p1, kv::KvListKeysPageResponse { keys: vec![String::from("a:1"), String::from("a:2")], next_cursor: Some(String::from("a:2")) });
  let p2 = store.list_keys_page(Some("a:"), Some("a:1"), Some(5)).unwrap();
  assert_eq!(p2, kv::KvListKeysPageResponse { keys: vec![String::from("a:2")], next_cursor: None });

  // get_versioned_postcard + compare_and_swap_postcard.
  assert!(store.get_versioned_postcard::<Counter>("c").unwrap().is_none());
  let v1 = match store.compare_and_swap_postcard("c", None, &Counter { count: 1 }, None).unwrap() {
    kv::KvCasResult::Swapped { version } => version,
    other => panic!("expected Swapped, got {other:?}"),
  };
  assert_eq!(store.compare_and_swap_postcard("c", None, &Counter { count: 2 }, None).unwrap(), kv::KvCasResult::Conflict { current_version: Some(v1) });
  let (val, ver) = store.get_versioned_postcard::<Counter>("c").unwrap().expect("counter present");
  assert_eq!((val, ver), (Counter { count: 1 }, v1));
  let v2 = match store.compare_and_swap_postcard("c", Some(v1), &Counter { count: 2 }, None).unwrap() {
    kv::KvCasResult::Swapped { version } => version,
    other => panic!("expected Swapped, got {other:?}"),
  };
  assert!(v2 > v1);

  // delete_many.
  assert_eq!(store.delete_many(&["a:1", "a:1", "missing", "b:1"]).unwrap(), 2);
  assert!(!store.exists("a:1").unwrap());
  assert!(!store.exists("b:1").unwrap());
}
