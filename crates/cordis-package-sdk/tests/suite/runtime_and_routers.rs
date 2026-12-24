mod local_callback_dispatch {
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{self, dispatch_call};
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use cordis_package_sdk::services::ssr::HeadElement;

  use crate::common::ResetGuard;

  #[test]
  fn local_callback_registers_without_host_provide_and_dispatches_via_default_plugin_on_call() {
    let _guard = ResetGuard::new();

    assert!(provide(SERVICE_SERVER, |_method, _payload| Ok(Vec::new())).is_err());
    assert!(provide(SERVICE_SSR, |_method, _payload| Ok(Vec::new())).is_err());

    struct DefaultCallPlugin;
    impl CordisPlugin for DefaultCallPlugin {
      type Config = ();
      fn apply(_config: Self::Config) -> Result<(), String> {
        Ok(())
      }
    }

    register_callback_raw(SERVICE_SERVER, "health", |payload| {
      let mut out = b"ok:".to_vec();
      out.extend_from_slice(payload);
      Ok(out)
    });

    let reply = DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").expect("default on_call should dispatch local callback");
    assert_eq!(reply, b"ok:ping");

    let missing_method = DefaultCallPlugin::on_call(SERVICE_SERVER, "missing_route", b"").unwrap_err();
    assert!(missing_method.contains(SERVICE_SERVER), "error should mention service: {missing_method}");
    assert!(missing_method.contains("missing_route"), "error should mention method: {missing_method}");

    let missing_service = dispatch_call("unknown_svc", "op", b"").unwrap_err();
    assert!(missing_service.contains("unknown_svc"), "error should mention service: {missing_service}");
    assert!(missing_service.contains("op"), "error should mention method: {missing_service}");

    DefaultCallPlugin::dispose();
    assert!(DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").is_err());
  }

  #[test]
  fn o1_callback_table_routes_many_service_method_pairs_replacement_and_reentrancy() {
    let _guard = ResetGuard::new();

    for i in 0..256u32 {
      let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
      let method = format!("route_{i}");
      register_callback::<u32, u32, _>(svc, &method, move |x| Ok(x + i));
    }

    for i in [0u32, 1, 7, 128, 255] {
      let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
      let method = format!("route_{i}");
      let raw = dispatch_call(svc, &method, &encode(&10u32).unwrap()).expect("dispatch should succeed");
      assert_eq!(decode::<u32>(&raw).unwrap(), 10 + i);
    }

    register_callback::<u32, u32, _>(SERVICE_SERVER, "route_0", |x| Ok(x * 100));
    let replaced = dispatch_call(SERVICE_SERVER, "route_0", &encode(&4u32).unwrap()).unwrap();
    assert_eq!(decode::<u32>(&replaced).unwrap(), 400);

    register_callback::<u32, u32, _>(SERVICE_SERVER, "outer", |x| {
      let inner_bytes = dispatch_call(SERVICE_SSR, "route_1", &encode(&x).map_err(|e| e.to_string())?)?;
      let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
      Ok(inner_val * 2)
    });
    let nested = dispatch_call(SERVICE_SERVER, "outer", &encode(&5u32).unwrap()).unwrap();
    assert_eq!(decode::<u32>(&nested).unwrap(), (5 + 1) * 2);
  }

  #[test]
  fn rpc_server_buffered_route_typed_postcard_roundtrip_errors_and_unregister() {
    let _guard = ResetGuard::new();

    rpc::server::on_route("route:echo", |req| {
      let id = req.params.get("id").cloned().unwrap_or_default();
      if id == "fail" {
        return Err(String::from("simulated handler failure"));
      }
      let body = format!("{}:{}:{}", req.method, id, String::from_utf8_lossy(&req.body));
      Ok(HttpResponseEnvelope::text(body))
    });

    let req = HttpRequestEnvelope {
      method: String::from("POST"),
      url: String::from("/items/42?verbose=1"),
      path: String::from("/items/42"),
      query: vec![(String::from("verbose"), String::from("1"))],
      headers: vec![(String::from("x-test"), String::from("1"))],
      params: BTreeMap::from([(String::from("id"), String::from("42"))]),
      body: b"hello".to_vec(),
    };

    let raw_resp = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).expect("buffered route callback");
    let resp: HttpResponseEnvelope = decode(&raw_resp).expect("decode HttpResponseEnvelope");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"POST:42:hello");

    let mut err_req = req.clone();
    err_req.params.insert(String::from("id"), String::from("fail"));
    let err = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&err_req).unwrap()).unwrap_err();
    assert_eq!(err, "simulated handler failure");

    let mut bad_payload = encode(&req).unwrap();
    bad_payload.push(0xFF);
    assert!(dispatch_call(SERVICE_SERVER, "route:echo", &bad_payload).is_err());

    assert!(rpc::server::off_route("route:echo"));
    assert!(!rpc::server::off_route("route:echo"));
    assert!(dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).is_err());
  }

  #[test]
  fn rpc_server_streaming_route_chunk_pull_and_close_flow() {
    let _guard = ResetGuard::new();

    let streams: Arc<Mutex<BTreeMap<u64, Vec<Vec<u8>>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let closed_ids: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

    let open_streams = Arc::clone(&streams);
    rpc::server::on_streaming_route("route:stream", move |req| {
      let stream_id = 77u64;
      open_streams.lock().unwrap().insert(stream_id, vec![b"chunk-2".to_vec(), b"chunk-1".to_vec()]);
      Ok(HttpStreamRouteResponse {
        status: 200,
        status_text: String::new(),
        headers: vec![(String::from("content-type"), String::from("text/plain"))],
        stream_id,
        initial_chunk: format!("init:{}", req.path).into_bytes(),
        eof: false,
      })
    });

    let pull_streams = Arc::clone(&streams);
    rpc::server::on_stream_chunk(move |req| {
      let mut guard = pull_streams.lock().unwrap();
      let Some(queue) = guard.get_mut(&req.stream_id) else {
        return Err(format!("unknown stream {}", req.stream_id));
      };
      let chunk = queue.pop().unwrap_or_default();
      let eof = queue.is_empty();
      Ok(HttpStreamChunkResponse { chunk, eof })
    });

    let close_streams = Arc::clone(&streams);
    let close_log = Arc::clone(&closed_ids);
    rpc::server::on_stream_close(move |req| {
      let removed = close_streams.lock().unwrap().remove(&req.stream_id).is_some();
      close_log.lock().unwrap().push(req.stream_id);
      Ok(HttpStreamRouteCloseResponse { closed: removed })
    });

    let req = HttpRequestEnvelope {
      method: String::from("GET"),
      url: String::from("/events"),
      path: String::from("/events"),
      query: Vec::new(),
      headers: Vec::new(),
      params: BTreeMap::new(),
      body: Vec::new(),
    };

    let open_bytes = dispatch_call(SERVICE_SERVER, "route:stream", &encode(&req).unwrap()).expect("streaming open");
    let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
    assert_eq!(open.status, 200);
    assert_eq!(open.stream_id, 77);
    assert_eq!(open.initial_chunk, b"init:/events");
    assert!(!open.eof);

    let pull1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 1");
    let pull1: HttpStreamChunkResponse = decode(&pull1_bytes).unwrap();
    assert_eq!(pull1.chunk, b"chunk-1");
    assert!(!pull1.eof);

    let pull2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 2");
    let pull2: HttpStreamChunkResponse = decode(&pull2_bytes).unwrap();
    assert_eq!(pull2.chunk, b"chunk-2");
    assert!(pull2.eof);

    let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close");
    let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
    assert!(close_resp.closed);
    assert_eq!(*closed_ids.lock().unwrap(), vec![77]);

    assert!(rpc::server::off_stream_chunk());
    assert!(!rpc::server::off_stream_chunk());
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: None }).unwrap()).is_err());

    let close2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close still bound");
    let close2: HttpStreamRouteCloseResponse = decode(&close2_bytes).unwrap();
    assert!(!close2.closed);

    assert!(rpc::server::off_stream_close());
    assert!(rpc::server::off_route("route:stream"));
  }

  #[test]
  fn rpc_ssr_head_hook_and_dynamic_slot_provider_wire_compatibility_and_cleanup() {
    let _guard = ResetGuard::new();

    rpc::ssr::on_head_hook("head:seo", |path, title| {
      Ok(vec![
        HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") },
        HeadElement::Link { rel: String::from("canonical"), href: format!("https://example.test{path}") },
      ])
    });

    #[derive(Debug, Serialize, Deserialize)]
    struct BannerProps {
      user: String,
      unread: u32,
    }

    rpc::ssr::on_slot_provider("slot:banner", |slot_name, props| {
      let parsed: BannerProps = decode(&props).map_err(|e| e.to_string())?;
      Ok(format!("[{slot_name}] hello {} ({})", parsed.user, parsed.unread))
    });

    let head_payload = encode(&("/docs", "Cordis Docs")).unwrap();
    let head_reply = dispatch_call(SERVICE_SSR, "head:seo", &head_payload).expect("head hook dispatch");
    let elements: Vec<HeadElement> = decode(&head_reply).expect("decode Vec<HeadElement>");
    assert_eq!(
      elements,
      vec![
        HeadElement::Meta { name: String::from("description"), content: String::from("Cordis Docs @ /docs") },
        HeadElement::Link { rel: String::from("canonical"), href: String::from("https://example.test/docs") },
      ]
    );

    let props_bytes = encode(&BannerProps { user: String::from("alice"), unread: 3 }).unwrap();
    let slot_payload = encode(&("header-banner", props_bytes.as_slice())).unwrap();
    let slot_reply = dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).expect("slot provider dispatch");
    let rendered: String = decode(&slot_reply).expect("decode String");
    assert_eq!(rendered, "[header-banner] hello alice (3)");

    assert!(rpc::ssr::off_head_hook("head:seo"));
    assert!(!rpc::ssr::off_head_hook("head:seo"));
    assert!(dispatch_call(SERVICE_SSR, "head:seo", &head_payload).is_err());
    assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_ok());

    assert!(rpc::ssr::off_slot_provider("slot:banner"));
    assert!(!rpc::ssr::off_slot_provider("slot:banner"));
    assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_err());
  }

  #[test]
  fn failed_host_registration_does_not_leak_local_callbacks() {
    let _guard = ResetGuard::new();

    assert!(rpc::server::register_route_handler("GET", "/a", "ev:a", |_| Ok(HttpResponseEnvelope::text("a"))).is_err());
    assert!(!rpc::server::off_route("ev:a"));

    assert!(
      rpc::server::register_streaming_route_handler("GET", "/b", "ev:b", |_| {
        Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 1, initial_chunk: Vec::new(), eof: true })
      })
      .is_err()
    );
    assert!(!rpc::server::off_route("ev:b"));

    assert!(rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new())).is_err());
    assert!(!rpc::ssr::off_head_hook("ev:head"));

    assert!(rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new())).is_err());
    assert!(!rpc::ssr::off_slot_provider("ev:slot"));
  }

  #[test]
  fn run_disposers_clears_all_local_callbacks_and_runs_disposers_lifo() {
    let _guard = ResetGuard::new();

    let order = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order);
    on_dispose(move || o1.lock().unwrap().push(1));
    let o2 = Arc::clone(&order);
    on_dispose(move || o2.lock().unwrap().push(2));

    register_callback_raw(SERVICE_SERVER, "cb1", |_| Ok(vec![1]));
    register_callback_raw(SERVICE_SSR, "cb2", |_| Ok(vec![2]));
    assert_eq!(dispatch_call(SERVICE_SERVER, "cb1", b"").unwrap(), vec![1]);
    assert_eq!(dispatch_call(SERVICE_SSR, "cb2", b"").unwrap(), vec![2]);

    runtime::run_disposers();

    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
    assert!(!unregister_callback(SERVICE_SERVER, "cb1"));
    assert!(!unregister_callback(SERVICE_SSR, "cb2"));
    assert!(dispatch_call(SERVICE_SERVER, "cb1", b"").is_err());
    assert!(dispatch_call(SERVICE_SSR, "cb2", b"").is_err());
  }
}

mod rpc_contract {
  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::services::http::HttpStreamOpenResponse;
  use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger, env, fs, http, kv, server, ssr, timer, variables};

  use crate::common::UNSUPPORTED_HOST_MSG;

  #[test]
  fn borrowed_rpc_request_tuples_match_owned_wire_structs_byte_for_byte() {
    fn assert_wire_parity<B: Serialize, O: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(borrowed: &B, owned: &O) {
      let borrowed_bytes = encode(borrowed).expect("encode borrowed");
      let owned_bytes = encode(owned).expect("encode owned");
      assert_eq!(borrowed_bytes, owned_bytes);
      let decoded: O = decode(&borrowed_bytes).expect("decode borrowed into owned");
      assert_eq!(decoded, *owned);
    }

    assert_wire_parity(&("/a/b",), &fs::ReadFileRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/a/b",), &fs::StatRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/a/b",), &fs::ReadDirRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/w", b"bytes".as_slice()), &fs::WriteFileRequest { path: String::from("/w"), data: b"bytes".to_vec() });
    assert_wire_parity(&("/d", true), &fs::MkdirRequest { path: String::from("/d"), recursive: true });
    assert_wire_parity(&("/r", true, false), &fs::RemoveRequest { path: String::from("/r"), recursive: true, force: false });
    assert_wire_parity(&("/old", "/new"), &fs::RenameRequest { from: String::from("/old"), to: String::from("/new") });
    assert_wire_parity(&("GET", "https://example.test/ping", &[] as &[(&str, &str)], &[] as &[u8], None::<u64>), &http::HttpRequest::get("https://example.test/ping"));
    assert_wire_parity(&("POST", "https://example.test/raw", &[] as &[(&str, &str)], b"abc".as_slice(), None::<u64>), &http::HttpRequest::post("https://example.test/raw").body(b"abc".to_vec()));
    let postcard_body = encode(&42u32).unwrap();
    assert_wire_parity(
      &("POST", "https://example.test/rpc", &[("content-type", server::POSTCARD_CONTENT_TYPE)][..], postcard_body.as_slice(), Some(1500u64)),
      &http::HttpRequest::post("https://example.test/rpc").body_postcard(&42u32).unwrap().timeout_ms(1500),
    );
    assert_wire_parity(&(9u64, b"abc".as_slice()), &http::HttpStreamWriteRequest { stream_id: 9, chunk: b"abc".to_vec() });
    assert_wire_parity(&(logger::LogLevel::Trace, "sdk", "hello", &[("k", "v")][..]), &logger::LogEntry::trace("sdk", "hello").field("k", "v"));
    assert_wire_parity(&("nightly",), &timer::NamedTimerRequest { name: String::from("nightly") });
    assert_wire_parity(&("RUST_LOG",), &env::EnvGetRequest { key: String::from("RUST_LOG") });
    assert_wire_parity(&("s", "k"), &kv::KvGetRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s", "k"), &kv::KvDeleteRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s", "k"), &kv::KvExistsRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s",), &kv::KvListKeysRequest { store: String::from("s") });
    assert_wire_parity(&("s", "pre:"), &kv::KvListKeysPrefixRequest { store: String::from("s"), prefix: String::from("pre:") });
    assert_wire_parity(
      &("s", Some("pre:"), Some("pre:1"), Some(25u32)),
      &kv::KvListKeysPageRequest { store: String::from("s"), prefix: Some(String::from("pre:")), cursor: Some(String::from("pre:1")), limit: Some(25) },
    );
    assert_wire_parity(&("s", "k", b"val".as_slice()), &kv::KvSetRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec() });
    assert_wire_parity(&("s", "k", b"val".as_slice(), 5_000u64), &kv::KvSetWithTtlRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec(), ttl_ms: 5_000 });
    assert_wire_parity(&("s", "cnt", -3i64, Some(1_000u64)), &kv::KvIncrementRequest { store: String::from("s"), key: String::from("cnt"), delta: -3, ttl_ms: Some(1_000) });
    assert_wire_parity(&("s", "k"), &kv::KvGetVersionedRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(
      &("s", "k", Some(7u64), b"val".as_slice(), Some(500u64)),
      &kv::KvCompareAndSwapRequest { store: String::from("s"), key: String::from("k"), expected_version: Some(7), value: b"val".to_vec(), ttl_ms: Some(500) },
    );
    assert_wire_parity(&("s", &["k1", "k2"][..]), &kv::KvGetManyRequest { store: String::from("s"), keys: vec![String::from("k1"), String::from("k2")] });
    let batch_entries = vec![kv::KvSetEntry { key: String::from("k1"), value: b"v1".to_vec(), ttl_ms: Some(100) }];
    assert_wire_parity(&("s", batch_entries.as_slice()), &kv::KvSetManyRequest { store: String::from("s"), entries: batch_entries.clone() });
    assert_wire_parity(&("s", &["k1", "k2"][..]), &kv::KvDeleteManyRequest { store: String::from("s"), keys: vec![String::from("k1"), String::from("k2")] });
    assert_wire_parity(&("API_URL",), &variables::VariableGetRequest { key: String::from("API_URL") });
    assert_wire_parity(&("GET", "/items", "ev.items"), &server::RegisterRouteRequest { method: String::from("GET"), path: String::from("/items"), event_name: String::from("ev.items") });
    assert_wire_parity(&("head.seo", 10i32), &ssr::RegisterHeadHookRequest { event_name: String::from("head.seo"), priority: 10 });
  }

  #[test]
  fn rpc_clients_accept_borrowed_and_owned_inputs_and_enforce_wire_bounds() {
    let owned_path = String::from("/tmp/file");
    let owned_bytes = b"hello".to_vec();

    assert_eq!(rpc::fs::read_file("/tmp/file").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::read_file(&owned_path).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::write_file("/tmp/file", b"hello").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::write_file(owned_path.clone(), owned_bytes.clone()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::stat("/tmp/file").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::read_dir("/tmp").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::mkdir("/tmp/dir", true).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::remove("/tmp/dir", true, true).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::rename("/a", "/b").unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::http::request(&http::HttpRequest::get("https://example.test/")).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_open(&http::HttpStreamOpenRequest::get("https://example.test/stream")).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_read(1, Some(64)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_close(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(
      rpc::http::stream_request_open(&http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/up"), headers: Vec::new(), timeout_ms: None })
        .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(rpc::http::stream_write(1, b"chunk").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_write(1, owned_bytes.clone()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_finish(1).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::timer::schedule(&timer::ScheduleTimerRequest { delay_ms: 10, event_name: String::from("t:ev"), payload: Vec::new(), repeat: false }).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::cancel(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(
      rpc::timer::schedule_cron(&timer::ScheduleCronRequest { expression: String::from("* * * * *"), utc_offset_secs: 0, event_name: String::from("t:cron"), payload: Vec::new() }).unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(
      rpc::timer::schedule_named(&timer::ScheduleNamedTimerRequest {
        name: String::from("job"),
        kind: timer::NamedTimerKind::Timeout { delay_ms: 10 },
        policy: timer::ConflictPolicy::Reject,
        event_name: String::from("t:named"),
        payload: Vec::new(),
      })
      .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(rpc::timer::cancel_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::pause_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::resume_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::get_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::list_named().unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::logger::log(&logger::LogEntry { level: logger::LogLevel::Info, target: String::from("sdk"), message: String::from("hi"), fields: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::env::get("HOME").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::env::list().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::variables::get("TOKEN").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::variables::list().unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::kv::get("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::set("s", "k", b"v").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::set_with_ttl("s", "k", &owned_bytes, 1000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::delete("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::exists("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::list_keys("s").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::list_keys_prefix("s", "p:").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::list_keys_page("s", Some("p:"), None, Some(10)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::increment("s", "k", 1, None).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::get_versioned("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::compare_and_swap("s", "k", None, b"v", None).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::get_many("s", &["k1", "k2"]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::set_many("s", &[kv::KvSetEntry { key: String::from("k1"), value: b"v1".to_vec(), ttl_ms: None }]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::delete_many("s", &["k1"]).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::server::register_route("GET", "/x", "ev.x").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::server::register_streaming_route("GET", "/y", "ev.y").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::server::unregister_route(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::register_head_hook("head.x", 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::unregister_head_hook(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::register_slot_provider("slot", ssr::SlotProviderSource::Text(String::from("hi")), 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::unregister_slot_provider(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: String::from("f"), path: String::from("/"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: String::from("t"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    let err = rpc::fs::write_file("/big", &oversized).unwrap_err();
    assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
    let err = rpc::kv::set("s", "big", &oversized).unwrap_err();
    assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
  }

  #[test]
  fn kv_store_scoped_handle_typed_helpers_and_wire_bounds() {
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Profile {
      id: u64,
      name: String,
    }

    let store = KvStore::open("sessions");
    let owned_store = RootKvStore::open(String::from("sessions"));
    assert_eq!(store, owned_store);
    assert_eq!(store.clone().name(), "sessions");
    assert!(format!("{store:?}").contains("sessions"));

    let key = String::from("user:1");
    let val_bytes = b"raw-bytes".to_vec();
    let profile = Profile { id: 7, name: String::from("alice") };

    assert_eq!(store.get("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get(&key).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set("user:1", b"v").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set(&key, &val_bytes).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_with_ttl(&key, &val_bytes, 5_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.delete("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.exists("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.list_keys().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.list_keys_prefix("user:").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.list_keys_page(Some("user:"), None, Some(5)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.increment("counter", 1, Some(1_000)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get_versioned("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.compare_and_swap("user:1", None, b"v", None).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get_many(&["user:1", "user:2"]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_many(&[kv::KvSetEntry { key: String::from("user:1"), value: b"v".to_vec(), ttl_ms: None }]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.delete_many(&["user:1"]).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(store.get_postcard::<Profile>("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get_versioned_postcard::<Profile>("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_postcard("user:1", &profile).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_postcard_with_ttl("user:1", &profile, 60_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.compare_and_swap_postcard("user:1", None, &profile, None).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get_str("greeting").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_str("greeting", "hello").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_str(&key, String::from("owned")).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    let oversized_str = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
    assert!(store.set_postcard("big", &oversized).unwrap_err().contains("exceeds limit"));
    assert!(store.set_postcard_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
    assert!(store.set_str("big", &oversized_str).unwrap_err().contains("exceeds limit"));
    assert!(store.set("big", &oversized).unwrap_err().contains("exceeds limit"));
    assert!(store.set_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
  }

  #[test]
  fn kv_store_real_host_handler_execution_all_helpers_and_error_paths() {
    use cordis_package_sdk::services::kv::{
      KvCasResult, KvCompareAndSwapRequest, KvCompareAndSwapResponse, KvDeleteManyRequest, KvDeleteManyResponse, KvGetManyRequest, KvGetManyResponse, KvGetRequest, KvGetResponse,
      KvGetVersionedRequest, KvGetVersionedResponse, KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry, KvSetManyRequest, KvSetRequest, KvSetWithTtlRequest, KvVersionedValue,
    };
    use cordis_package_sdk::with_host_call_handler;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct UserRecord {
      id: u64,
      role: String,
    }

    let store = KvStore::open("app");

    // 1. Happy-path stateful host handler exercising all 11 KvStore helpers end-to-end.
    let mut mem: BTreeMap<String, (Vec<u8>, u64, Option<u64>)> = BTreeMap::new();
    let mut next_ver = 0u64;
    with_host_call_handler(
      move |service, method, payload| {
        assert_eq!(service, SERVICE_KV);
        match method {
          "set" => {
            let req: KvSetRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            next_ver += 1;
            mem.insert(req.key, (req.value, next_ver, None));
            encode(&()).map_err(|e| e.to_string())
          }
          "set_with_ttl" => {
            let req: KvSetWithTtlRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            next_ver += 1;
            mem.insert(req.key, (req.value, next_ver, Some(req.ttl_ms)));
            encode(&()).map_err(|e| e.to_string())
          }
          "get" => {
            let req: KvGetRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let value = mem.get(&req.key).map(|(v, _, _)| v.clone());
            encode(&KvGetResponse { value }).map_err(|e| e.to_string())
          }
          "get_versioned" => {
            let req: KvGetVersionedRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let entry = mem.get(&req.key).map(|(v, ver, _)| KvVersionedValue { value: v.clone(), version: *ver });
            encode(&KvGetVersionedResponse { entry }).map_err(|e| e.to_string())
          }
          "compare_and_swap" => {
            let req: KvCompareAndSwapRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let cur_ver = mem.get(&req.key).map(|(_, ver, _)| *ver);
            let result = if cur_ver == req.expected_version {
              next_ver += 1;
              mem.insert(req.key, (req.value, next_ver, req.ttl_ms));
              KvCasResult::Swapped { version: next_ver }
            } else {
              KvCasResult::Conflict { current_version: cur_ver }
            };
            encode(&KvCompareAndSwapResponse { result }).map_err(|e| e.to_string())
          }
          "list_keys_page" => {
            let req: KvListKeysPageRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let prefix = req.prefix.as_deref().unwrap_or("");
            let matching: Vec<String> = mem.keys().filter(|k| k.starts_with(prefix) && req.cursor.as_deref().is_none_or(|c| k.as_str() > c)).cloned().collect();
            let lim = req.limit.map(|l| l as usize).unwrap_or(matching.len());
            let has_more = matching.len() > lim;
            let keys: Vec<String> = matching.into_iter().take(lim).collect();
            let next_cursor = if has_more { keys.last().cloned() } else { None };
            encode(&KvListKeysPageResponse { keys, next_cursor }).map_err(|e| e.to_string())
          }
          "get_many" => {
            let req: KvGetManyRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let values = req.keys.iter().map(|k| mem.get(k).map(|(v, _, _)| v.clone())).collect();
            encode(&KvGetManyResponse { values }).map_err(|e| e.to_string())
          }
          "set_many" => {
            let req: KvSetManyRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            for entry in req.entries {
              if entry.ttl_ms == Some(0) {
                mem.remove(&entry.key);
              } else {
                next_ver += 1;
                mem.insert(entry.key, (entry.value, next_ver, entry.ttl_ms));
              }
            }
            encode(&()).map_err(|e| e.to_string())
          }
          "delete_many" => {
            let req: KvDeleteManyRequest = decode(payload).map_err(|e| e.to_string())?;
            assert_eq!(req.store, "app");
            let mut deleted = 0u32;
            for key in req.keys {
              if mem.remove(&key).is_some() {
                deleted += 1;
              }
            }
            encode(&KvDeleteManyResponse { deleted }).map_err(|e| e.to_string())
          }
          other => Err(format!("unexpected method: {other}")),
        }
      },
      || {
        let alice = UserRecord { id: 1, role: String::from("admin") };
        let bob = UserRecord { id: 2, role: String::from("editor") };
        let bob_v2 = UserRecord { id: 2, role: String::from("owner") };

        // set_postcard & get_postcard
        store.set_postcard("u:1", &alice).unwrap();
        assert_eq!(store.get_postcard::<UserRecord>("u:1").unwrap(), Some(alice.clone()));
        assert_eq!(store.get_postcard::<UserRecord>("u:missing").unwrap(), None);

        // set_postcard_with_ttl & get_versioned_postcard
        store.set_postcard_with_ttl("u:2", &bob, 30_000).unwrap();
        let (got_bob, ver_bob) = store.get_versioned_postcard::<UserRecord>("u:2").unwrap().expect("versioned entry");
        assert_eq!(got_bob, bob);
        assert_eq!(store.get_versioned_postcard::<UserRecord>("u:missing").unwrap(), None);

        // compare_and_swap_postcard (conflict + swap)
        assert_eq!(store.compare_and_swap_postcard("u:2", Some(ver_bob + 99), &bob_v2, None).unwrap(), KvCasResult::Conflict { current_version: Some(ver_bob) });
        let swapped = store.compare_and_swap_postcard("u:2", Some(ver_bob), &bob_v2, Some(60_000)).unwrap();
        let new_ver = match swapped {
          KvCasResult::Swapped { version } => version,
          other => panic!("expected Swapped, got {other:?}"),
        };
        assert_eq!(store.get_versioned_postcard::<UserRecord>("u:2").unwrap(), Some((bob_v2.clone(), new_ver)));

        // set_str & get_str
        store.set_str("msg:hello", "world").unwrap();
        assert_eq!(store.get_str("msg:hello").unwrap().as_deref(), Some("world"));
        assert_eq!(store.get_str("msg:absent").unwrap(), None);

        // set_many & get_many
        store.set_many(&[KvSetEntry { key: String::from("u:3"), value: b"v3".to_vec(), ttl_ms: None }, KvSetEntry { key: String::from("u:4"), value: b"v4".to_vec(), ttl_ms: Some(1_000) }]).unwrap();
        let many = store.get_many(&["u:3", "u:missing", "u:4"]).unwrap();
        assert_eq!(many, vec![Some(b"v3".to_vec()), None, Some(b"v4".to_vec())]);

        // list_keys_page
        let p1 = store.list_keys_page(Some("u:"), None, Some(2)).unwrap();
        assert_eq!(p1.keys, vec!["u:1", "u:2"]);
        assert_eq!(p1.next_cursor.as_deref(), Some("u:2"));
        let p2 = store.list_keys_page(Some("u:"), p1.next_cursor.as_deref(), Some(10)).unwrap();
        assert_eq!(p2.keys, vec!["u:3", "u:4"]);
        assert_eq!(p2.next_cursor, None);

        // delete_many
        assert_eq!(store.delete_many(&["u:3", "u:missing", "u:4", "u:3"]).unwrap(), 2);
        assert_eq!(store.get_many(&["u:3", "u:4"]).unwrap(), vec![None, None]);
      },
    );

    // 2. Decode error paths (corrupt/invalid UTF-8 or corrupt postcard payloads returned by host).
    with_host_call_handler(
      |_service, method, _payload| match method {
        "get" => encode(&KvGetResponse { value: Some(vec![0xff, 0xfe, 0xfd]) }).map_err(|e| e.to_string()),
        "get_versioned" => encode(&KvGetVersionedResponse { entry: Some(KvVersionedValue { value: vec![0xff, 0xfe], version: 7 }) }).map_err(|e| e.to_string()),
        _ => Ok(vec![0xff, 0xff, 0xff]),
      },
      || {
        assert!(store.get_postcard::<UserRecord>("bad").unwrap_err().contains("postcard"));
        assert!(store.get_versioned_postcard::<UserRecord>("bad").unwrap_err().contains("postcard"));
        assert!(store.get_str("bad-utf8").unwrap_err().contains("utf-8"));
        assert!(store.list_keys_page(None, None, Some(1)).unwrap_err().contains("postcard"));
        assert!(store.get_many(&["k"]).unwrap_err().contains("postcard"));
        assert!(store.delete_many(&["k"]).unwrap_err().contains("postcard"));
        assert!(store.compare_and_swap_postcard("k", None, &UserRecord { id: 1, role: String::from("x") }, None).unwrap_err().contains("postcard"));
      },
    );

    // 3. Host error propagation across all 11 helpers.
    with_host_call_handler(
      |_service, method, _payload| Err(format!("denied:{method}")),
      || {
        let rec = UserRecord { id: 9, role: String::from("guest") };
        assert_eq!(store.get_postcard::<UserRecord>("k").unwrap_err(), "denied:get");
        assert_eq!(store.get_versioned_postcard::<UserRecord>("k").unwrap_err(), "denied:get_versioned");
        assert_eq!(store.set_postcard("k", &rec).unwrap_err(), "denied:set");
        assert_eq!(store.set_postcard_with_ttl("k", &rec, 500).unwrap_err(), "denied:set_with_ttl");
        assert_eq!(store.compare_and_swap_postcard("k", None, &rec, None).unwrap_err(), "denied:compare_and_swap");
        assert_eq!(store.get_str("k").unwrap_err(), "denied:get");
        assert_eq!(store.set_str("k", "v").unwrap_err(), "denied:set");
        assert_eq!(store.list_keys_page(None, None, Some(1)).unwrap_err(), "denied:list_keys_page");
        assert_eq!(store.get_many(&["k"]).unwrap_err(), "denied:get_many");
        assert_eq!(store.set_many(&[KvSetEntry { key: String::from("k"), value: b"v".to_vec(), ttl_ms: None }]).unwrap_err(), "denied:set_many");
        assert_eq!(store.delete_many(&["k"]).unwrap_err(), "denied:delete_many");
      },
    );

    // After with_host_call_handler exits, default native stub behavior is restored.
    assert_eq!(store.get_str("k").unwrap_err(), UNSUPPORTED_HOST_MSG);
  }

  #[test]
  fn rpc_logger_level_helpers_and_scoped_logger_handle() {
    let scoped = Logger::new("auth").with_field("service", "oauth").with_fields([("region", "us-west")]);
    let root_scoped = RootLogger::new(String::from("auth")).with_field("service", "oauth").with_field("region", "us-west");
    assert_eq!(scoped, root_scoped);
    assert_eq!(scoped.clone().target(), "auth");
    assert_eq!(scoped.default_fields(), &[(String::from("service"), String::from("oauth")), (String::from("region"), String::from("us-west"))]);
    assert!(format!("{scoped:?}").contains("auth"));
    assert_eq!(scoped.entry(logger::LogLevel::Info, "boot"), logger::LogEntry::info("auth", "boot").field("service", "oauth").field("region", "us-west"));

    // Without a WASM host, all logger helpers return UNSUPPORTED_HOST_MSG.
    assert_eq!(rpc::logger::error("t", "e").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::warn("t", "w").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::info("t", "i").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::debug("t", "d").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::trace("t", "tr").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.error("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.warn("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.info("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.debug("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.trace("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.error_with("no host", [("code", "500")]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.warn_with("no host", [("retry", "1")]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.info_with("no host", [("user", "alice")]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.debug_with("no host", [("ms", "12")]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.trace_with("no host", [("k", "v")]).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized_msg = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
    assert!(rpc::logger::info("t", &oversized_msg).unwrap_err().contains("exceeds limit"));
    assert!(scoped.error(&oversized_msg).unwrap_err().contains("exceeds limit"));
    assert_eq!(scoped.default_fields().len(), 2);
  }

  #[test]
  fn http_shortcuts_and_raii_stream_guards_enforce_close_idempotency_and_drop() {
    #[derive(Serialize)]
    struct Body {
      ok: bool,
    }

    let owned_url = String::from("https://example.test/ping");
    assert_eq!(rpc::http::get("https://example.test/ping").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::get(&owned_url).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::post_bytes("https://example.test/raw", b"abc".to_vec()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::post_postcard("https://example.test/rpc", &Body { ok: true }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(rpc::http::post_bytes("https://example.test/big", oversized.clone()).unwrap_err().contains("exceeds limit"));
    assert!(rpc::http::post_postcard("https://example.test/big", &oversized).unwrap_err().contains("exceeds limit"));

    assert_eq!(HttpResponseStream::open(&http::HttpStreamOpenRequest::get("https://example.test/stream")).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let open_resp = HttpStreamOpenResponse { stream_id: 42, status: 200, headers: vec![(String::from("Content-Type"), String::from("text/plain")), (String::from("X-Trace"), String::from("abc"))] };
    let mut resp_stream: HttpResponseStream = open_resp.into();
    assert_eq!(resp_stream.stream_id(), 42);
    assert_eq!(resp_stream.status(), 200);
    assert!(resp_stream.is_success());
    assert!(!resp_stream.is_client_error());
    assert!(!resp_stream.is_server_error());
    assert_eq!(resp_stream.header("content-type"), Some("text/plain"));
    assert_eq!(resp_stream.header("X-TRACE"), Some("abc"));
    assert_eq!(resp_stream.header("x-missing"), None);
    assert_eq!(resp_stream.headers(), &[(String::from("Content-Type"), String::from("text/plain")), (String::from("X-Trace"), String::from("abc"))]);
    assert!(!resp_stream.is_closed());
    assert_eq!(resp_stream.read(Some(1024)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(resp_stream.read(None).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(resp_stream.close().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(resp_stream.is_closed());
    assert!(!resp_stream.close().unwrap());
    assert!(resp_stream.read(Some(64)).unwrap_err().contains("already closed"));
    assert!(resp_stream.read_all(1024).unwrap_err().contains("already closed"));
    drop(resp_stream);

    let mut err_404: HttpResponseStream = HttpStreamOpenResponse { stream_id: 43, status: 404, headers: Vec::new() }.into();
    assert!(!err_404.is_success());
    assert!(err_404.is_client_error());
    assert!(!err_404.is_server_error());
    assert_eq!(err_404.read_all(64).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(err_404.is_closed());

    let err_503: HttpResponseStream = HttpStreamOpenResponse { stream_id: 44, status: 503, headers: Vec::new() }.into();
    assert!(!err_503.is_success());
    assert!(!err_503.is_client_error());
    assert!(err_503.is_server_error());
    drop(err_503);

    let unclosed_resp = RootRespStream::from_stream_id(99);
    assert_eq!(unclosed_resp.stream_id(), 99);
    assert_eq!(unclosed_resp.status(), 0);
    assert!(unclosed_resp.headers().is_empty());
    assert!(!unclosed_resp.is_closed());
    drop(unclosed_resp);

    let req_open = http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
    assert_eq!(HttpRequestStream::open(&req_open).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let mut req_stream = RootReqStream::from_stream_id(7);
    assert_eq!(req_stream.stream_id(), 7);
    assert!(!req_stream.is_closed());
    assert_eq!(req_stream.write(b"part-1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(req_stream.write(vec![1u8, 2, 3]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(req_stream.write(&oversized).unwrap_err().contains("exceeds limit"));

    assert_eq!(req_stream.close().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(req_stream.is_closed());
    assert!(!req_stream.close().unwrap());
    assert!(req_stream.write(b"after-close").unwrap_err().contains("already closed"));
    assert!(req_stream.finish().unwrap_err().contains("already closed"));

    let finish_stream = HttpRequestStream::from_stream_id(8);
    assert_eq!(finish_stream.finish().unwrap_err(), UNSUPPORTED_HOST_MSG);

    let unclosed_req = HttpRequestStream::from_stream_id(9);
    drop(unclosed_req);
  }
}

mod runtime_and_plugin_contract {
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
  use cordis_package_sdk::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use cordis_package_sdk::ssr::HeadElement;

  use crate::common::{UNSUPPORTED_HOST_MSG, dispatch_http, make_http_request};

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct PluginConfig {
    greeting: String,
  }

  #[test]
  fn host_runtime_log_level_wrappers_are_accessible_across_all_reexport_paths() {
    // Prelude re-exports
    trace("p-trace");
    debug("p-debug");
    info("p-info");
    warn("p-warn");
    error("p-error");

    // Crate-root re-exports
    cordis_package_sdk::trace("r-trace");
    cordis_package_sdk::debug("r-debug");
    cordis_package_sdk::info("r-info");
    cordis_package_sdk::warn("r-warn");
    cordis_package_sdk::error("r-error");

    // runtime module direct functions
    cordis_package_sdk::runtime::trace("rt-trace");
    cordis_package_sdk::runtime::debug("rt-debug");
    cordis_package_sdk::runtime::info("rt-info");
    cordis_package_sdk::runtime::warn("rt-warn");
    cordis_package_sdk::runtime::error("rt-error");
  }

  #[test]
  fn non_wasm32_host_stubs_return_expected_errors_and_defaults() {
    run_disposers();

    for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
      log(lvl, "native noop");
    }
    trace("noop-trace");
    debug("noop-debug");
    info("noop-info");
    warn("noop-warn");
    error("noop-error");

    assert_eq!(emit_raw("topic.a", b"payload").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(emit("topic.a", &42u32).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

    assert_eq!(on_raw("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(on::<u32, _>("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(provide("custom.svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(call_raw("custom.svc", "ping", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(call::<u32, u32>("custom.svc", "ping", &1).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

    assert_eq!(rpc::server::register_route_handler("GET", "/a", "route_a", |_| Ok(HttpResponseEnvelope::text("ok"))).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::server::off_route("route_a"));

    assert_eq!(
      rpc::server::register_streaming_route_handler("GET", "/s", "stream_a", |_| Ok(HttpStreamRouteResponse {
        status: 200,
        status_text: String::new(),
        headers: Vec::new(),
        stream_id: 1,
        initial_chunk: Vec::new(),
        eof: true,
      }))
      .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert!(!rpc::server::off_route("stream_a"));

    assert_eq!(rpc::ssr::register_head_hook_handler("head_a", 0, |_, _| Ok(Vec::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::ssr::off_head_hook("head_a"));

    assert_eq!(rpc::ssr::register_slot_provider_handler("sidebar", "slot_a", 0, |_, _| Ok(String::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::ssr::off_slot_provider("slot_a"));
  }

  #[test]
  fn local_callback_dispatch_isolation_errors_reentrancy_and_cleanup() {
    run_disposers();

    let missing_err = dispatch_call("server", "missing", b"").unwrap_err();
    assert!(missing_err.contains("server") && missing_err.contains("missing"), "unexpected error: {missing_err}");
    dispatch_event("unsubscribed.topic", b"").unwrap();

    register_callback(SERVICE_SERVER, "echo", |n: u32| Ok(n + 1));
    register_callback(SERVICE_SSR, "echo", |n: u32| Ok(n + 10));
    register_callback_raw(SERVICE_SERVER, "raw", |bytes| Ok(bytes.iter().rev().copied().collect()));

    let s1: u32 = decode(&dispatch_call(SERVICE_SERVER, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
    let s2: u32 = decode(&dispatch_call(SERVICE_SSR, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
    assert_eq!(s1, 6);
    assert_eq!(s2, 15);
    assert_eq!(dispatch_call(SERVICE_SERVER, "raw", b"abc").unwrap(), b"cba");

    assert!(dispatch_call(SERVICE_SERVER, "echo", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err(String::from("boom")) });
    assert_eq!(dispatch_call(SERVICE_SERVER, "fail", &encode(&()).unwrap()).unwrap_err(), "boom");

    register_callback(SERVICE_SERVER, "outer", |n: u32| {
      let inner_bytes = dispatch_call(SERVICE_SSR, "echo", &encode(&n).unwrap())?;
      let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
      Ok(inner_val * 2)
    });
    let outer_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "outer", &encode(&3u32).unwrap()).unwrap()).unwrap();
    assert_eq!(outer_val, 26);

    register_callback(SERVICE_SERVER, "once", |_: ()| {
      assert!(unregister_callback(SERVICE_SERVER, "once"));
      Ok(7u32)
    });
    let once_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).unwrap()).unwrap();
    assert_eq!(once_val, 7);
    assert!(dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).is_err());

    register_callback(SERVICE_SERVER, "swap", |_: ()| {
      register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
      Ok(1u32)
    });
    let first: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
    let second: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
    assert_eq!((first, second), (1, 2));

    assert!(unregister_callback(SERVICE_SERVER, "raw"));
    assert!(!unregister_callback(SERVICE_SERVER, "raw"));
    assert!(dispatch_call(SERVICE_SERVER, "raw", b"abc").is_err());

    let order = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);
    on_dispose(move || o1.lock().unwrap().push(1));
    on_dispose(move || o2.lock().unwrap().push(2));

    run_disposers();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
    assert!(dispatch_call(SERVICE_SERVER, "echo", &encode(&1u32).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SSR, "echo", &encode(&1u32).unwrap()).is_err());

    run_disposers();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  }

  #[test]
  fn typed_server_and_ssr_callback_helpers_round_trip_wire_format() {
    run_disposers();

    rpc::server::on_route("route.hello", |req| Ok(HttpResponseEnvelope::text(format!("{}:{}", req.method, req.path))));
    let req = HttpRequestEnvelope {
      method: String::from("GET"),
      url: String::from("/hello?x=1"),
      path: String::from("/hello"),
      query: vec![(String::from("x"), String::from("1"))],
      headers: Vec::new(),
      params: BTreeMap::new(),
      body: Vec::new(),
    };
    let resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"GET:/hello");
    assert!(rpc::server::off_route("route.hello"));
    assert!(dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).is_err());

    rpc::server::on_streaming_route("route.stream", |_| {
      Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 9, initial_chunk: b"init".to_vec(), eof: false })
    });
    rpc::server::on_stream_chunk(|pull| Ok(HttpStreamChunkResponse { chunk: format!("chunk-{}", pull.stream_id).into_bytes(), eof: true }));
    rpc::server::on_stream_close(|close| Ok(HttpStreamRouteCloseResponse { closed: close.stream_id == 9 }));

    let stream_resp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, "route.stream", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(stream_resp.stream_id, 9);
    assert_eq!(stream_resp.initial_chunk, b"init");

    let chunk_resp: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: Some(128) }).unwrap()).unwrap()).unwrap();
    assert_eq!(chunk_resp.chunk, b"chunk-9");
    assert!(chunk_resp.eof);

    let close_resp: HttpStreamRouteCloseResponse = decode(&dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).unwrap()).unwrap();
    assert!(close_resp.closed);

    assert!(rpc::server::off_stream_chunk());
    assert!(rpc::server::off_stream_close());
    assert!(dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: None }).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).is_err());

    rpc::ssr::on_head_hook("head.meta", |path, title| Ok(vec![HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") }]));
    let head_payload = encode(&("/docs", "Guide")).unwrap();
    let head_els: Vec<HeadElement> = decode(&dispatch_call(SERVICE_SSR, "head.meta", &head_payload).unwrap()).unwrap();
    assert_eq!(head_els, vec![HeadElement::Meta { name: String::from("description"), content: String::from("Guide @ /docs") }]);
    assert!(rpc::ssr::off_head_hook("head.meta"));
    assert!(dispatch_call(SERVICE_SSR, "head.meta", &head_payload).is_err());

    rpc::ssr::on_slot_provider("slot.banner", |slot, props| Ok(format!("{slot}:{}", String::from_utf8_lossy(&props))));
    let slot_payload = encode(&("banner", b"hello".as_slice())).unwrap();
    let rendered: String = decode(&dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).unwrap()).unwrap();
    assert_eq!(rendered, "banner:hello");
    assert!(rpc::ssr::off_slot_provider("slot.banner"));
    assert!(dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).is_err());

    run_disposers();
  }

  struct TraitPlugin;

  impl CordisPlugin for TraitPlugin {
    type Config = PluginConfig;

    fn apply(config: Self::Config) -> Result<(), String> {
      rpc::server::on_route("greet", move |req| Ok(HttpResponseEnvelope::text(format!("{}, {}", config.greeting, req.path))));
      Ok(())
    }
  }

  export_plugin!(TraitPlugin);

  mod fn_plugin_mod {
    use super::*;

    fn init(cfg: PluginConfig) -> Result<(), String> {
      rpc::ssr::on_slot_provider("fn.slot", move |slot, _| Ok(format!("{}:{slot}", cfg.greeting)));
      Ok(())
    }

    plugin!(PluginConfig, init);

    pub fn run_contract() {
      let cfg_bytes = encode(&PluginConfig { greeting: String::from("hi") }).unwrap();
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&cfg_bytes).unwrap();

      let payload = encode(&("hero", b"".as_slice())).unwrap();
      let out: String = decode(&__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap()).unwrap();
      assert_eq!(out, "hi:hero");

      __CordisFnPlugin::on_event("unused", b"").unwrap();
      __CordisFnPlugin::dispose();
      assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).is_err());
    }
  }

  #[test]
  fn cordis_plugin_defaults_apply_helper_and_macros_work_end_to_end() {
    run_disposers();

    let err = cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&[0xFF, 0xFF, 0xFF]).unwrap_err();
    assert!(err.starts_with("config decode failed:"), "unexpected error: {err}");

    let cfg_bytes = encode(&PluginConfig { greeting: String::from("hello") }).unwrap();
    cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&cfg_bytes).unwrap();

    let req =
      HttpRequestEnvelope { method: String::from("GET"), url: String::from("/world"), path: String::from("/world"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };
    let resp: HttpResponseEnvelope = decode(&TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(resp.body, b"hello, /world");

    TraitPlugin::on_event("noop", b"").unwrap();
    TraitPlugin::dispose();
    assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).is_err());

    fn_plugin_mod::run_contract();
  }

  #[test]
  fn dispatch_event_unknown_topics_and_oversized_payloads() {
    run_disposers();

    for i in 0..1_000u32 {
      let topic = format!("unknown.topic.{i}");
      dispatch_event(&topic, b"payload").unwrap();
    }

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(emit("topic.big", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert!(matches!(call::<Vec<u8>, ()>("svc", "m", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));

    run_disposers();
  }

  #[test]
  fn service_router_dispatches_typed_raw_unknown_and_replaced_methods() {
    run_disposers();

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct AddReq {
      a: i32,
      b: i32,
    }

    let mut calls = 0u32;
    let mut router = ServiceRouter::default()
      .method("add", move |req: AddReq| {
        calls += 1;
        Ok(req.a + req.b + calls as i32)
      })
      .method_raw("echo", |bytes| Ok(bytes.iter().rev().copied().collect()))
      .method("replace_me", |x: u32| Ok(x + 1))
      .method("replace_me", |x: u32| Ok(x * 10));

    let r1: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
    let r2: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
    assert_eq!((r1, r2), (6, 7));

    assert_eq!(router.dispatch("echo", b"cordis").unwrap(), b"sidroc");

    let replaced: u32 = decode(&router.dispatch("replace_me", &encode(&4u32).unwrap()).unwrap()).unwrap();
    assert_eq!(replaced, 40);

    let err = router.dispatch("missing_op", b"").unwrap_err();
    assert!(err.contains("missing_op"), "unknown-method error should name the method: {err}");

    assert!(router.dispatch("add", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());

    let reg_err = ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err();
    assert_eq!(reg_err, GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert!(dispatch_call("math.svc", "ping", &encode(&()).unwrap()).is_err());

    run_disposers();
  }

  #[test]
  fn http_router_registers_dispatches_and_rolls_back_on_partial_failure() {
    run_disposers();

    let mut registered = Vec::new();
    let ids = HttpRouter::default()
      .get("/health", |req| Ok(HttpResponseEnvelope::text(format!("get:{}", req.path))))
      .post("/items", |req| Ok(HttpResponseEnvelope::text(format!("post:{}", String::from_utf8_lossy(&req.body)))))
      .put("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("put:{}", req.params.get("id").map(String::as_str).unwrap_or("")))))
      .patch("/items/:id", |_| Ok(HttpResponseEnvelope::text("patch")))
      .delete("/items/:id", |_| Ok(HttpResponseEnvelope::text("delete")))
      .route("OPTIONS", "/items", |_| Ok(HttpResponseEnvelope::text("options")))
      .register_routes_with(
        |_kind, method, path, key| {
          registered.push((method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("http router registration should succeed");

    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
      registered,
      vec![
        (String::from("GET"), String::from("/health"), String::from("http:0:GET:/health")),
        (String::from("POST"), String::from("/items"), String::from("http:1:POST:/items")),
        (String::from("PUT"), String::from("/items/:id"), String::from("http:2:PUT:/items/:id")),
        (String::from("PATCH"), String::from("/items/:id"), String::from("http:3:PATCH:/items/:id")),
        (String::from("DELETE"), String::from("/items/:id"), String::from("http:4:DELETE:/items/:id")),
        (String::from("OPTIONS"), String::from("/items"), String::from("http:5:OPTIONS:/items")),
      ]
    );

    let get_req = make_http_request("GET", "/health");
    let get_resp = dispatch_http("http:0:GET:/health", &get_req).unwrap();
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.body, b"get:/health");

    let mut post_req = make_http_request("POST", "/items");
    post_req.body = b"payload".to_vec();
    assert_eq!(dispatch_http("http:1:POST:/items", &post_req).unwrap().body, b"post:payload");

    let mut put_req = make_http_request("PUT", "/items/99");
    put_req.params.insert(String::from("id"), String::from("99"));
    assert_eq!(dispatch_http("http:2:PUT:/items/:id", &put_req).unwrap().body, b"put:99");

    let unknown_err = dispatch_call(SERVICE_SERVER, "http:99:GET:/nope", &encode(&get_req).unwrap()).unwrap_err();
    assert!(unknown_err.contains("http:99:GET:/nope"), "unexpected error: {unknown_err}");

    run_disposers();

    let mut next_id = 10u64;
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/a", |_| Ok(HttpResponseEnvelope::text("a")))
      .post("/b", |_| Ok(HttpResponseEnvelope::text("b")))
      .delete("/c", |_| Ok(HttpResponseEnvelope::text("c")))
      .register_routes_with(
        |_kind, _method, path, _key| {
          if path == "/c" {
            return Err(String::from("route limit exceeded"));
          }
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();

    assert_eq!(err, "route limit exceeded");
    assert_eq!(rolled_back, vec![11, 10]);
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/a", &encode(&get_req).unwrap()).is_err());

    let native_err = HttpRouter::new().get("/native", |_| Ok(HttpResponseEnvelope::text("native"))).register().unwrap_err();
    assert_eq!(native_err, UNSUPPORTED_HOST_MSG);
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/native", &encode(&get_req).unwrap()).is_err());

    run_disposers();
  }

  #[test]
  fn cordis_plugin_unit_config_error_propagation_and_custom_overrides() {
    run_disposers();

    struct UnitConfigPlugin;
    impl CordisPlugin for UnitConfigPlugin {
      type Config = ();

      fn apply((): ()) -> Result<(), String> {
        Ok(())
      }

      fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
        if topic == "fail" { Err(format!("rejected:{}", payload.len())) } else { Ok(()) }
      }

      fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        Ok(format!("{service}:{method}:{}", payload.len()).into_bytes())
      }
    }

    cordis_package_sdk::__apply_trait_plugin::<UnitConfigPlugin>(&[]).unwrap();
    UnitConfigPlugin::on_event("ok", b"abc").unwrap();
    assert_eq!(UnitConfigPlugin::on_event("fail", b"abcd").unwrap_err(), "rejected:4");
    assert_eq!(UnitConfigPlugin::on_call("svc", "op", b"xy").unwrap(), b"svc:op:2");

    mod failing_fn_plugin {
      use super::*;

      fn fail_init(cfg: PluginConfig) -> Result<(), String> {
        Err(format!("bad greeting: {}", cfg.greeting))
      }

      plugin!(PluginConfig, fail_init);

      pub fn verify() {
        let bytes = encode(&PluginConfig { greeting: String::from("nope") }).unwrap();
        let err = cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&bytes).unwrap_err();
        assert_eq!(err, "bad greeting: nope");
      }
    }

    failing_fn_plugin::verify();
    run_disposers();
  }

  #[test]
  fn dispatch_call_callback_precedence_service_reentrancy_and_disposer_cleanup() {
    run_disposers();

    let order = Arc::new(Mutex::new(Vec::new()));
    let disposer_order = Arc::clone(&order);

    register_callback(SERVICE_SERVER, "helper", |n: u32| Ok(n * 3));
    let ids = HttpRouter::new()
      .get("/reentrant", move |req| {
        let o = Arc::clone(&disposer_order);
        on_dispose(move || o.lock().unwrap().push("from_route"));
        let inner = dispatch_call(SERVICE_SERVER, "helper", &encode(&7u32).unwrap())?;
        let val: u32 = decode(&inner).map_err(|e| e.to_string())?;
        Ok(HttpResponseEnvelope::text(format!("{}:{val}", req.path)))
      })
      .register_routes_with(|_, _, _, _| Ok(1), |_| Ok(true))
      .unwrap();
    assert_eq!(ids, vec![1]);

    let req = make_http_request("GET", "/reentrant");
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

    register_callback_raw(SERVICE_SERVER, "http:0:GET:/reentrant", |_| encode(&HttpResponseEnvelope::text("override")).map_err(|e| e.to_string()));
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"override");

    assert!(unregister_callback(SERVICE_SERVER, "http:0:GET:/reentrant"));
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

    let outer_order = Arc::clone(&order);
    on_dispose(move || outer_order.lock().unwrap().push("last"));
    run_disposers();

    assert_eq!(*order.lock().unwrap(), vec!["last", "from_route", "from_route", "from_route"]);
    assert!(dispatch_call(SERVICE_SERVER, "helper", &encode(&1u32).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).is_err());
  }

  #[test]
  fn http_router_nest_normalizes_paths_across_edge_cases_and_multi_level_nesting() {
    run_disposers();

    let users = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("users"))).get("/", |_| Ok(HttpResponseEnvelope::text("api-root")));
    let root_slash = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("slash-users")));
    let both_empty = HttpRouter::new().get("", |_| Ok(HttpResponseEnvelope::text("empty-root")));
    let both_slash = HttpRouter::new().get("/", |_| Ok(HttpResponseEnvelope::text("slash-root")));

    let leaf = HttpRouter::new().get("/items/:id", |_| Ok(HttpResponseEnvelope::text("item")));
    let v1 = HttpRouter::new().nest("/v1/", leaf);

    let mut registered = Vec::new();
    let ids = HttpRouter::new()
      .nest("/api/", users)
      .nest("/", root_slash)
      .nest("", both_empty)
      .nest("/", both_slash)
      .nest("/api//", v1)
      .register_routes_with(
        |_kind, method, path, key| {
          registered.push((method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("nested router registration should succeed");

    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
      registered,
      vec![
        (String::from("GET"), String::from("/api/users"), String::from("http:0:GET:/api/users")),
        (String::from("GET"), String::from("/api"), String::from("http:1:GET:/api")),
        (String::from("GET"), String::from("/users"), String::from("http:2:GET:/users")),
        (String::from("GET"), String::from("/"), String::from("http:3:GET:/")),
        (String::from("GET"), String::from("/"), String::from("http:4:GET:/")),
        (String::from("GET"), String::from("/api/v1/items/:id"), String::from("http:5:GET:/api/v1/items/:id")),
      ]
    );

    assert_eq!(dispatch_http("http:0:GET:/api/users", &make_http_request("GET", "/api/users")).unwrap().body, b"users");
    assert_eq!(dispatch_http("http:1:GET:/api", &make_http_request("GET", "/api")).unwrap().body, b"api-root");
    assert_eq!(dispatch_http("http:2:GET:/users", &make_http_request("GET", "/users")).unwrap().body, b"slash-users");
    assert_eq!(dispatch_http("http:3:GET:/", &make_http_request("GET", "/")).unwrap().body, b"empty-root");
    assert_eq!(dispatch_http("http:4:GET:/", &make_http_request("GET", "/")).unwrap().body, b"slash-root");
    assert_eq!(dispatch_http("http:5:GET:/api/v1/items/:id", &make_http_request("GET", "/api/v1/items/7")).unwrap().body, b"item");

    run_disposers();
  }

  #[test]
  fn http_router_middleware_order_nesting_mutation_and_short_circuit() {
    run_disposers();

    let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let t_child = Arc::clone(&trace);
    let child = HttpRouter::new()
      .get("/secret", {
        let t_handler = Arc::clone(&trace);
        move |req| {
          t_handler.lock().unwrap().push(String::from("handler"));
          let hdr = req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
          Ok(HttpResponseEnvelope::text(hdr))
        }
      })
      .wrap(move |mut req, next| {
        t_child.lock().unwrap().push(String::from("child:before"));
        if req.headers.iter().any(|(k, v)| k == "x-block" && v == "child") {
          t_child.lock().unwrap().push(String::from("child:short"));
          return Ok(HttpResponseEnvelope { status: 403, ..HttpResponseEnvelope::text("child-denied") });
        }
        req.headers.push((String::from("x-child"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-child"), String::from("1")));
        t_child.lock().unwrap().push(String::from("child:after"));
        Ok(res)
      });

    let t_outer = Arc::clone(&trace);
    let t_inner = Arc::clone(&trace);
    let parent = HttpRouter::new()
      .wrap(move |mut req, next| {
        t_outer.lock().unwrap().push(String::from("outer:before"));
        if req.headers.iter().any(|(k, v)| k == "x-block" && v == "outer") {
          t_outer.lock().unwrap().push(String::from("outer:short"));
          return Ok(HttpResponseEnvelope { status: 401, ..HttpResponseEnvelope::text("outer-denied") });
        }
        req.headers.push((String::from("x-outer"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-outer"), String::from("1")));
        t_outer.lock().unwrap().push(String::from("outer:after"));
        Ok(res)
      })
      .wrap(move |mut req, next| {
        t_inner.lock().unwrap().push(String::from("inner:before"));
        req.headers.push((String::from("x-inner"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-inner"), String::from("1")));
        t_inner.lock().unwrap().push(String::from("inner:after"));
        Ok(res)
      })
      .nest("/v1", child);

    let mut keys = Vec::new();
    parent
      .register_routes_with(
        |_, _, _, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("nested middleware router should register");
    assert_eq!(keys, vec![String::from("http:0:GET:/v1/secret")]);

    let res = dispatch_http("http:0:GET:/v1/secret", &make_http_request("GET", "/v1/secret")).unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"x-outer=1,x-inner=1,x-child=1");
    assert_eq!(
      res.headers,
      vec![
        (String::from("content-type"), String::from("text/plain;charset=UTF-8")),
        (String::from("x-res-child"), String::from("1")),
        (String::from("x-res-inner"), String::from("1")),
        (String::from("x-res-outer"), String::from("1")),
      ]
    );
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "handler", "child:after", "inner:after", "outer:after"]);

    trace.lock().unwrap().clear();
    let mut child_block_req = make_http_request("GET", "/v1/secret");
    child_block_req.headers.push((String::from("x-block"), String::from("child")));
    let blocked_child = dispatch_http("http:0:GET:/v1/secret", &child_block_req).unwrap();
    assert_eq!(blocked_child.status, 403);
    assert_eq!(blocked_child.body, b"child-denied");
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "child:short", "inner:after", "outer:after"]);

    trace.lock().unwrap().clear();
    let mut outer_block_req = make_http_request("GET", "/v1/secret");
    outer_block_req.headers.push((String::from("x-block"), String::from("outer")));
    let blocked_outer = dispatch_http("http:0:GET:/v1/secret", &outer_block_req).unwrap();
    assert_eq!(blocked_outer.status, 401);
    assert_eq!(blocked_outer.body, b"outer-denied");
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "outer:short"]);

    run_disposers();
  }

  #[test]
  fn http_router_merge_preserves_per_router_middleware_isolation() {
    run_disposers();

    let router_a = HttpRouter::new().get("/a", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
      req.headers.push((String::from("x-from"), String::from("a")));
      next(req)
    });

    let router_b = HttpRouter::new().get("/b", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
      req.headers.push((String::from("x-from"), String::from("b")));
      next(req)
    });

    let merged = router_a.merge(router_b).wrap(|mut req, next| {
      req.headers.push((String::from("x-shared"), String::from("1")));
      next(req)
    });

    let mut keys = Vec::new();
    merged
      .register_routes_with(
        |_, _, _, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("merged router should register");
    assert_eq!(keys, vec![String::from("http:0:GET:/a"), String::from("http:1:GET:/b")]);

    assert_eq!(dispatch_http("http:0:GET:/a", &make_http_request("GET", "/a")).unwrap().body, b"x-shared=1,x-from=a");
    assert_eq!(dispatch_http("http:1:GET:/b", &make_http_request("GET", "/b")).unwrap().body, b"x-shared=1,x-from=b");

    run_disposers();
  }

  #[test]
  fn http_router_multiple_register_with_calls_coexist_and_rollback_isolated() {
    run_disposers();

    let mut next_id = 1u64;
    let mut keys_first = Vec::new();
    let ids_first = HttpRouter::new()
      .get("/health", |_| Ok(HttpResponseEnvelope::text("ok")))
      .get("/version", |_| Ok(HttpResponseEnvelope::text("1.0")))
      .register_routes_with(
        |_, _, _, key| {
          keys_first.push(key.to_string());
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |_| Ok(true),
      )
      .expect("first router should register");
    assert_eq!(ids_first, vec![1, 2]);
    assert_eq!(keys_first, vec![String::from("http:0:GET:/health"), String::from("http:1:GET:/version")]);

    let mut keys_second = Vec::new();
    let ids_second = HttpRouter::new()
      .post("/jobs", |_| Ok(HttpResponseEnvelope::text("created")))
      .register_routes_with(
        |_, _, _, key| {
          keys_second.push(key.to_string());
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |_| Ok(true),
      )
      .expect("second router should register additively");
    assert_eq!(ids_second, vec![3]);
    assert_eq!(keys_second, vec![String::from("http:2:POST:/jobs")]);

    assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
    assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
    assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

    let mut failed_keys = Vec::new();
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/partial-1", |_| Ok(HttpResponseEnvelope::text("p1")))
      .get("/partial-2", |_| Ok(HttpResponseEnvelope::text("p2")))
      .get("/boom", |_| Ok(HttpResponseEnvelope::text("boom")))
      .register_routes_with(
        |_, _, path, key| {
          failed_keys.push(key.to_string());
          if path == "/boom" {
            return Err(String::from("host rejected /boom"));
          }
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();

    assert_eq!(err, "host rejected /boom");
    assert_eq!(rolled_back, vec![5, 4]);
    assert_eq!(failed_keys, vec![String::from("http:3:GET:/partial-1"), String::from("http:4:GET:/partial-2"), String::from("http:5:GET:/boom")]);

    assert!(dispatch_http("http:3:GET:/partial-1", &make_http_request("GET", "/partial-1")).is_err());
    assert!(dispatch_http("http:4:GET:/partial-2", &make_http_request("GET", "/partial-2")).is_err());
    assert!(dispatch_http("http:5:GET:/boom", &make_http_request("GET", "/boom")).is_err());

    assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
    assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
    assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

    run_disposers();
  }

  #[test]
  fn http_router_unified_streaming_routes_middleware_nest_merge_rollback_and_managed_streams() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    run_disposers();

    let closed_events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let c1 = Arc::clone(&closed_events);
    let c2 = Arc::clone(&closed_events);

    let sub = HttpRouter::new()
      .get("/info", |req| Ok(HttpResponseEnvelope::text(format!("info:{}", req.header("x-outer").unwrap_or("")))))
      .stream_get("/events", move |req| {
        let seen_outer = req.header("x-outer").unwrap_or("").to_string();
        let seen_sub = req.header("x-sub").unwrap_or("").to_string();
        let c1 = Arc::clone(&c1);
        Ok(
          HttpStreamBody::sse()
            .initial_chunk(format!("init:{seen_outer}:{seen_sub}").into_bytes())
            .from_chunks(vec![b"chunk-1".to_vec(), b"chunk-2".to_vec()])
            .on_close(move || c1.lock().unwrap().push("events-closed")),
        )
      })
      .wrap(|mut req, next| {
        req.headers.push((String::from("x-sub"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-sub"), String::from("1")));
        Ok(res)
      });

    let extra = HttpRouter::new()
      .stream_post("/upload", move |_| {
        let c2 = Arc::clone(&c2);
        Ok(HttpStreamBody::ok().status(202).initial_chunk(b"start".to_vec()).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"more".to_vec(), eof: false })).on_close(move || {
          c2.lock().unwrap().push("upload-closed");
        }))
      })
      .stream_put("/p", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_patch("/pa", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_delete("/d", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_route("OPTIONS", "/o", |_| Ok(HttpStreamBody::ok().eof(true)));

    let router = HttpRouter::new().nest("/api", sub).merge(extra).wrap(|mut req, next| {
      if req.header("x-deny") == Some("1") {
        return Ok(HttpResponseEnvelope::text("blocked").status(401));
      }
      req.headers.push((String::from("x-outer"), String::from("yes")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-outer"), String::from("yes")));
      Ok(res)
    });

    let mut registered = Vec::new();
    let ids = router
      .register_routes_with(
        |kind, method, path, key| {
          registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("unified router registration should succeed");
    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(registered[0].0, HttpRouteKind::Buffered);
    assert_eq!(registered[0].2, "/api/info");
    assert_eq!(registered[1].0, HttpRouteKind::Streaming);
    assert_eq!(registered[1].2, "/api/events");
    assert_eq!(registered[2].0, HttpRouteKind::Streaming);
    assert_eq!(registered[2].2, "/upload");

    // Buffered route runs shared middleware.
    let info_resp = dispatch_http(&registered[0].3, &make_http_request("GET", "/api/info")).unwrap();
    assert_eq!(info_resp.body, b"info:yes");
    assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
    assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

    // Streaming route runs outer + sub middleware and allocates a managed stream.
    let open_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&make_http_request("GET", "/api/events")).unwrap()).unwrap();
    let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
    assert_eq!(open.status, 200);
    assert_eq!(open.initial_chunk, b"init:yes:1");
    assert!(!open.eof);
    assert!(open.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
    assert!(open.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

    let c1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
    let chunk1: HttpStreamChunkResponse = decode(&c1_bytes).unwrap();
    assert_eq!(chunk1.chunk, b"chunk-1");
    assert!(!chunk1.eof);
    assert!(closed_events.lock().unwrap().is_empty());

    let c2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
    let chunk2: HttpStreamChunkResponse = decode(&c2_bytes).unwrap();
    assert_eq!(chunk2.chunk, b"chunk-2");
    assert!(chunk2.eof);
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed"]);

    // Stream is removed immediately on EOF.
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: None }).unwrap()).is_err());

    // Middleware short-circuiting a streaming route returns eof=true without registering an active stream.
    let mut deny_req = make_http_request("GET", "/api/events");
    deny_req.headers.push((String::from("x-deny"), String::from("1")));
    let denied_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&deny_req).unwrap()).unwrap();
    let denied: HttpStreamRouteResponse = decode(&denied_bytes).unwrap();
    assert_eq!(denied.status, 401);
    assert_eq!(denied.initial_chunk, b"blocked");
    assert!(denied.eof);
    assert_ne!(denied.stream_id, open.stream_id);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: denied.stream_id, max_bytes: None }).unwrap()).is_err());

    // Disconnect via stream_close invokes on_close and is idempotent.
    let up_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
    let up: HttpStreamRouteResponse = decode(&up_bytes).unwrap();
    assert_eq!(up.status, 202);
    assert!(!up.eof);
    let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap();
    let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
    assert!(close_resp.closed);
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed"]);
    let close_again: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close_again.closed);

    // Manual on_stream_chunk callback takes precedence over managed streams.
    let up2_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
    let up2: HttpStreamRouteResponse = decode(&up2_bytes).unwrap();
    rpc::server::on_stream_chunk(|_| Ok(HttpStreamChunkResponse { chunk: b"manual".to_vec(), eof: false }));
    let manual_chunk: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert_eq!(manual_chunk.chunk, b"manual");
    assert!(rpc::server::off_stream_chunk());

    // Atomic rollback on partial failure across mixed buffered + streaming routes.
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/ok", |_| Ok(HttpResponseEnvelope::text("ok")))
      .stream_get("/ok-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_post("/fail-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
      .register_routes_with(
        |_kind, _method, path, _key| {
          if path == "/fail-stream" {
            return Err(String::from("stream limit exceeded"));
          }
          Ok(if path == "/ok" { 100 } else { 101 })
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();
    assert_eq!(err, "stream limit exceeded");
    assert_eq!(rolled_back, vec![101, 100]);

    // run_disposers clears remaining active streams and fires on_close.
    run_disposers();
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed", "upload-closed"]);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).is_err());
  }

  #[test]
  fn http_stream_on_close_runs_once_across_all_exit_paths() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};
    run_disposers();

    let eof_closes = Arc::new(AtomicUsize::new(0));
    let immediate_eof_closes = Arc::new(AtomicUsize::new(0));
    let no_producer_closes = Arc::new(AtomicUsize::new(0));
    let producer_err_closes = Arc::new(AtomicUsize::new(0));
    let mw_override_closes = Arc::new(AtomicUsize::new(0));
    let mw_err_closes = Arc::new(AtomicUsize::new(0));
    let explicit_close_closes = Arc::new(AtomicUsize::new(0));
    let dispose_closes = Arc::new(AtomicUsize::new(0));

    let c_eof = Arc::clone(&eof_closes);
    let c_imm = Arc::clone(&immediate_eof_closes);
    let c_none = Arc::clone(&no_producer_closes);
    let c_perr = Arc::clone(&producer_err_closes);
    let c_mwo = Arc::clone(&mw_override_closes);
    let c_mwe = Arc::clone(&mw_err_closes);
    let c_exp = Arc::clone(&explicit_close_closes);
    let c_disp = Arc::clone(&dispose_closes);

    let mut keys = Vec::new();
    HttpRouter::new()
      .stream_get("/eof", move |_| {
        let c = Arc::clone(&c_eof);
        Ok(HttpStreamBody::ok().from_chunks(vec![b"a".to_vec(), b"b".to_vec()]).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/immediate-eof", move |_| {
        let c = Arc::clone(&c_imm);
        Ok(HttpStreamBody::ok().initial_chunk(b"done".to_vec()).eof(true).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: true })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/no-producer", move |_| {
        let c = Arc::clone(&c_none);
        Ok(HttpStreamBody::ok().initial_chunk(b"only".to_vec()).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/producer-err", move |_| {
        let c = Arc::clone(&c_perr);
        let mut step = 0u8;
        Ok(
          HttpStreamBody::ok()
            .chunks(move |_| {
              step += 1;
              if step == 1 { Ok(HttpStreamChunkResponse { chunk: b"ok".to_vec(), eof: false }) } else { Err(String::from("cursor failed")) }
            })
            .on_close(move || {
              c.fetch_add(1, Ordering::SeqCst);
            }),
        )
      })
      .stream_get("/mw-override", move |_| {
        let c = Arc::clone(&c_mwo);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/mw-err", move |_| {
        let c = Arc::clone(&c_mwe);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/explicit-close", move |_| {
        let c = Arc::clone(&c_exp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/dispose-close", move |_| {
        let c = Arc::clone(&c_disp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .wrap(|req, next| {
        let path = req.path.clone();
        let res = next(req)?;
        if path == "/mw-override" {
          return Ok(HttpResponseEnvelope::text("overridden").status(200));
        }
        if path == "/mw-err" {
          return Err(String::from("middleware failed"));
        }
        Ok(res)
      })
      .register_routes_with(
        |_kind, _method, _path, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("streaming routes should register");

    // 1. Normal EOF: does not fire until eof=true, fires once, clears active_streams.
    let eof_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/eof")).unwrap()).unwrap()).unwrap();
    assert!(!eof_open.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
    let ch1: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert!(!ch1.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
    let ch2: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert!(ch2.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 1);
    let close_after_eof: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: eof_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close_after_eof.closed);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 1);

    // 2. Immediate EOF (`eof: true`) invokes on_close once and registers no active stream.
    let imm_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/immediate-eof")).unwrap()).unwrap()).unwrap();
    assert!(imm_open.eof);
    assert_eq!(imm_open.initial_chunk, b"done");
    assert_eq!(immediate_eof_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: imm_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 3. `producer: None` invokes on_close once and registers no active stream.
    let none_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/no-producer")).unwrap()).unwrap()).unwrap();
    assert!(none_open.eof);
    assert_eq!(none_open.initial_chunk, b"only");
    assert_eq!(no_producer_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: none_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 4. Producer returning Err invokes on_close once and clears active_streams.
    let perr_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/producer-err")).unwrap()).unwrap()).unwrap();
    let ok_ch: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert_eq!(ok_ch.chunk, b"ok");
    assert_eq!(producer_err_closes.load(Ordering::SeqCst), 0);
    let err = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap_err();
    assert_eq!(err, "cursor failed");
    assert_eq!(producer_err_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 5. Middleware body override drops stashed HttpStreamBody and invokes on_close once.
    let mwo_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[4], &encode(&make_http_request("GET", "/mw-override")).unwrap()).unwrap()).unwrap();
    assert!(mwo_open.eof);
    assert_eq!(mwo_open.initial_chunk, b"overridden");
    assert_eq!(mw_override_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: mwo_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 6. Middleware returning Err drops stashed HttpStreamBody and invokes on_close once.
    let mw_err = dispatch_call(SERVICE_SERVER, &keys[5], &encode(&make_http_request("GET", "/mw-err")).unwrap()).unwrap_err();
    assert_eq!(mw_err, "middleware failed");
    assert_eq!(mw_err_closes.load(Ordering::SeqCst), 1);

    // 7. Explicit stream_close invokes on_close once and is idempotent.
    let exp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[6], &encode(&make_http_request("GET", "/explicit-close")).unwrap()).unwrap()).unwrap();
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 0);
    let close1: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(close1.closed);
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);
    let close2: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close2.closed);
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);

    // 8. Early direct drop of HttpStreamBody invokes on_close once (and replacing on_close disarms prior callback).
    let direct_drop = Arc::new(AtomicUsize::new(0));
    let replaced_cb = Arc::new(AtomicUsize::new(0));
    {
      let d = Arc::clone(&direct_drop);
      let r = Arc::clone(&replaced_cb);
      let _body = HttpStreamBody::ok()
        .on_close(move || {
          r.fetch_add(1, Ordering::SeqCst);
        })
        .on_close(move || {
          d.fetch_add(1, Ordering::SeqCst);
        });
      assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
      assert_eq!(direct_drop.load(Ordering::SeqCst), 0);
    }
    assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
    assert_eq!(direct_drop.load(Ordering::SeqCst), 1);

    // 9. run_disposers drops remaining active streams and invokes on_close once.
    let disp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[7], &encode(&make_http_request("GET", "/dispose-close")).unwrap()).unwrap()).unwrap();
    assert_eq!(dispose_closes.load(Ordering::SeqCst), 0);
    run_disposers();
    assert_eq!(dispose_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: disp_open.stream_id, max_bytes: None }).unwrap()).is_err());
  }

  #[test]
  fn http_stream_on_close_allows_reentrant_sdk_state_access_without_borrow_panic() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    run_disposers();

    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let e_eof = Arc::clone(&events);
    let e_err = Arc::clone(&events);
    let e_close = Arc::clone(&events);
    let e_disp = Arc::clone(&events);

    let mut keys = Vec::new();
    HttpRouter::new()
      .stream_get("/reentrant-eof", move |_| {
        let e = Arc::clone(&e_eof);
        Ok(HttpStreamBody::ok().from_chunks(vec![b"end".to_vec()]).on_close(move || {
          register_callback("reentrant", "eof", |x: u32| Ok(x + 1));
          let out: u32 = decode(&dispatch_call("reentrant", "eof", &encode(&1u32).unwrap()).unwrap()).unwrap();
          assert_eq!(out, 2);
          assert!(unregister_callback("reentrant", "eof"));
          e.lock().unwrap().push("eof");
        }))
      })
      .stream_get("/reentrant-err", move |_| {
        let e = Arc::clone(&e_err);
        Ok(HttpStreamBody::ok().chunks(|_| Err(String::from("boom"))).on_close(move || {
          on_dispose(|| {});
          register_callback("reentrant", "err", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "err"));
          e.lock().unwrap().push("err");
        }))
      })
      .stream_get("/reentrant-close", move |_| {
        let e = Arc::clone(&e_close);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
          register_callback("reentrant", "close", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "close"));
          e.lock().unwrap().push("close");
        }))
      })
      .stream_get("/reentrant-dispose", move |_| {
        let e = Arc::clone(&e_disp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
          register_callback("reentrant", "dispose", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "dispose"));
          e.lock().unwrap().push("dispose");
        }))
      })
      .register_routes_with(
        |_kind, _method, _path, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("reentrant routes should register");

    let s_eof: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/reentrant-eof")).unwrap()).unwrap()).unwrap();
    let _: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_eof.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();

    let s_err: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/reentrant-err")).unwrap()).unwrap()).unwrap();
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_err.stream_id, max_bytes: None }).unwrap()).is_err());

    let s_close: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/reentrant-close")).unwrap()).unwrap()).unwrap();
    let close_resp: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: s_close.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(close_resp.closed);

    let _s_disp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/reentrant-dispose")).unwrap()).unwrap()).unwrap();
    run_disposers();

    assert_eq!(*events.lock().unwrap(), vec!["eof", "err", "close", "dispose"]);
  }

  #[test]
  fn http_router_unregister_route_drops_captured_closure_state() {
    run_disposers();

    let captured = Arc::new(String::from("heavy-route-state"));
    let weak = Arc::downgrade(&captured);
    let mut keys = Vec::new();
    let ids = HttpRouter::new()
      .get("/ephemeral", move |_| Ok(HttpResponseEnvelope::text(captured.as_str())))
      .register_routes_with(
        |_, _, _, key| {
          keys.push(key.to_string());
          Ok(42)
        },
        |_| Ok(true),
      )
      .expect("register ephemeral route");
    assert_eq!(ids, vec![42]);
    assert!(weak.upgrade().is_some(), "closure should still hold captured Arc while registered");
    assert_eq!(dispatch_http(&keys[0], &make_http_request("GET", "/ephemeral")).unwrap().body, b"heavy-route-state");

    // Returning false from host unregister leaves the local closure intact.
    assert!(!HttpRouter::unregister_route_with(42, |_| Ok(false)).unwrap());
    assert!(weak.upgrade().is_some());

    // Returning true from host unregister drops the local route closure immediately.
    assert!(HttpRouter::unregister_route_with(42, |id| Ok(id == 42)).unwrap());
    assert!(weak.upgrade().is_none(), "unregistering route must drop captured closure state");
    assert!(dispatch_http(&keys[0], &make_http_request("GET", "/ephemeral")).is_err());

    // Calling unregister_route on native without a host returns UNSUPPORTED_HOST_MSG.
    assert_eq!(HttpRouter::unregister_route(42).unwrap_err(), UNSUPPORTED_HOST_MSG);

    run_disposers();
  }

  #[test]
  fn http_streaming_request_envelope_incoming_request_and_inbound_duplex_router() {
    use cordis_package_sdk::services::server::{HttpStreamRouteResponse, HttpStreamingRequestEnvelope};
    use cordis_package_sdk::{HttpRouteKind, IncomingRequest};

    run_disposers();

    // 1. HttpStreamingRequestEnvelope round-trip and header validation.
    let mut params = BTreeMap::new();
    params.insert("id".into(), "42".into());
    let env = HttpStreamingRequestEnvelope {
      method: "POST".into(),
      url: "/upload/42?mode=fast".into(),
      path: "/upload/42".into(),
      headers: vec![("Content-Type".into(), "application/octet-stream".into()), ("X-Auth".into(), "token".into())],
      query: vec![("mode".into(), "fast".into())],
      params,
      body_stream_id: 77,
    };
    let encoded = encode(&env).expect("encode HttpStreamingRequestEnvelope");
    let decoded: HttpStreamingRequestEnvelope = decode(&encoded).expect("decode HttpStreamingRequestEnvelope");
    assert_eq!(decoded, env);
    assert_eq!(decoded.header("content-type"), Some("application/octet-stream"));
    assert_eq!(decoded.query_param("mode"), Some("fast"));
    assert_eq!(decoded.param("id"), Some("42"));

    let bad_env = HttpStreamingRequestEnvelope {
      method: "POST".into(),
      url: "/bad".into(),
      path: "/bad".into(),
      headers: vec![("X-Bad\r\n".into(), "v".into())],
      query: Vec::new(),
      params: BTreeMap::new(),
      body_stream_id: 1,
    };
    assert!(bad_env.validate_headers().is_err());

    // 2. IncomingRequest accessors and body()/into_body() handles.
    let mut incoming = IncomingRequest::from_envelope(env.clone());
    assert_eq!(incoming.method(), "POST");
    assert_eq!(incoming.url(), "/upload/42?mode=fast");
    assert_eq!(incoming.path(), "/upload/42");
    assert_eq!(incoming.header("x-auth"), Some("token"));
    assert_eq!(incoming.query_param("mode"), Some("fast"));
    assert_eq!(incoming.param("id"), Some("42"));
    assert_eq!(incoming.body().stream_id(), 77);
    let mut body_handle = incoming.into_body();
    assert_eq!(body_handle.stream_id(), 77);
    // On native without a host, read_chunk returns UNSUPPORTED_HOST_MSG cleanly.
    assert_eq!(body_handle.read_chunk(Some(1024)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    drop(body_handle);

    // 3. HttpRouter::inbound_stream_route and duplex_stream_route registration, dispatch, and unregister cleanup.
    let captured_in = Arc::new(String::from("inbound-state"));
    let weak_in = Arc::downgrade(&captured_in);
    let captured_dup = Arc::new(String::from("duplex-state"));
    let weak_dup = Arc::downgrade(&captured_dup);

    let mut registered = Vec::new();
    let ids = HttpRouter::new()
      .inbound_stream_route("POST", "/in", move |mut req| {
        let sid = req.body().stream_id();
        Ok(HttpResponseEnvelope::text(format!("{}:{}:{sid}", captured_in.as_str(), req.path())))
      })
      .duplex_stream_route("POST", "/dup", move |mut req| {
        let sid = req.body().stream_id();
        Ok(HttpStreamBody::ok().initial_chunk(format!("{}:{sid}", captured_dup.as_str()).into_bytes()).eof(true))
      })
      .register_routes_with(
        |kind, method, path, key| {
          registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("inbound and duplex routes should register");

    assert_eq!(ids, vec![1, 2]);
    assert_eq!(registered[0].0, HttpRouteKind::InboundStreaming);
    assert_eq!(registered[0].1, "POST");
    assert_eq!(registered[0].2, "/in");
    assert_eq!(registered[1].0, HttpRouteKind::DuplexStreaming);
    assert_eq!(registered[1].1, "POST");
    assert_eq!(registered[1].2, "/dup");

    // Dispatch inbound streaming route.
    let in_resp_bytes = dispatch_call(SERVICE_SERVER, &registered[0].3, &encode(&env).unwrap()).unwrap();
    let in_resp: HttpResponseEnvelope = decode(&in_resp_bytes).unwrap();
    assert_eq!(in_resp.status, 200);
    assert_eq!(in_resp.body, b"inbound-state:/upload/42:77");

    // Dispatch duplex streaming route.
    let dup_resp_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&env).unwrap()).unwrap();
    let dup_resp: HttpStreamRouteResponse = decode(&dup_resp_bytes).unwrap();
    assert_eq!(dup_resp.status, 200);
    assert!(dup_resp.eof);
    assert_eq!(dup_resp.initial_chunk, b"duplex-state:77");

    // Unregister drops captured closure state immediately.
    assert!(weak_in.upgrade().is_some());
    assert!(weak_dup.upgrade().is_some());
    assert!(HttpRouter::unregister_route_with(1, |id| Ok(id == 1)).unwrap());
    assert!(weak_in.upgrade().is_none());
    assert!(dispatch_call(SERVICE_SERVER, &registered[0].3, &encode(&env).unwrap()).is_err());

    assert!(HttpRouter::unregister_route_with(2, |id| Ok(id == 2)).unwrap());
    assert!(weak_dup.upgrade().is_none());
    assert!(dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&env).unwrap()).is_err());

    run_disposers();
  }
}
