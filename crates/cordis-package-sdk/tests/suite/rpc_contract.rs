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
fn rpc_logger_level_helpers_and_scoped_logger_handle() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let captured = Rc::new(RefCell::new(Vec::<logger::LogEntry>::new()));
  let captured_cb = Rc::clone(&captured);

  let scoped = Logger::new("auth").with_field("service", "oauth").with_fields([("region", "us-west")]);
  let root_scoped = RootLogger::new(String::from("auth")).with_field("service", "oauth").with_field("region", "us-west");
  assert_eq!(scoped, root_scoped);
  assert_eq!(scoped.clone().target(), "auth");
  assert_eq!(scoped.default_fields(), &[(String::from("service"), String::from("oauth")), (String::from("region"), String::from("us-west"))]);
  assert!(format!("{scoped:?}").contains("auth"));
  assert_eq!(scoped.entry(logger::LogLevel::Info, "boot"), logger::LogEntry::info("auth", "boot").field("service", "oauth").field("region", "us-west"));

  // Without a host handler, all logger helpers return UNSUPPORTED_HOST_MSG.
  assert_eq!(rpc::logger::error("t", "e").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::logger::warn("t", "w").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::logger::info("t", "i").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::logger::debug("t", "d").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::logger::trace("t", "tr").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(scoped.info("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(scoped.trace_with("no host", [("k", "v")]).unwrap_err(), UNSUPPORTED_HOST_MSG);

  let oversized_msg = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
  assert!(rpc::logger::info("t", &oversized_msg).unwrap_err().contains("exceeds limit"));
  assert!(scoped.error(&oversized_msg).unwrap_err().contains("exceeds limit"));

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| {
      assert_eq!(service, SERVICE_LOGGER);
      assert_eq!(method, "log");
      let entry: logger::LogEntry = decode(payload).map_err(|e| e.to_string())?;
      captured_cb.borrow_mut().push(entry);
      Ok(Vec::new())
    },
    || {
      rpc::logger::error("rpc", "e").unwrap();
      rpc::logger::warn("rpc", "w").unwrap();
      rpc::logger::info("rpc", "i").unwrap();
      rpc::logger::debug("rpc", "d").unwrap();
      rpc::logger::trace("rpc", "tr").unwrap();

      scoped.error("se").unwrap();
      scoped.warn("sw").unwrap();
      scoped.info("si").unwrap();
      scoped.debug("sd").unwrap();
      scoped.trace("str").unwrap();

      scoped.error_with("ew", [("code", "500")]).unwrap();
      scoped.warn_with("ww", [("retry", "1")]).unwrap();
      scoped.info_with("iw", [("user", "alice")]).unwrap();
      scoped.debug_with("dw", [("ms", "12")]).unwrap();
      scoped.trace_with("tw", [("span", "s1"), ("parent", "s0")]).unwrap();
    },
  );

  let entries = captured.borrow();
  assert_eq!(entries.len(), 15);
  assert_eq!(entries[0], logger::LogEntry::error("rpc", "e"));
  assert_eq!(entries[1], logger::LogEntry::warn("rpc", "w"));
  assert_eq!(entries[2], logger::LogEntry::info("rpc", "i"));
  assert_eq!(entries[3], logger::LogEntry::debug("rpc", "d"));
  assert_eq!(entries[4], logger::LogEntry::trace("rpc", "tr"));

  let base_fields = [("service", "oauth"), ("region", "us-west")];
  assert_eq!(entries[5], logger::LogEntry::error("auth", "se").fields(base_fields));
  assert_eq!(entries[6], logger::LogEntry::warn("auth", "sw").fields(base_fields));
  assert_eq!(entries[7], logger::LogEntry::info("auth", "si").fields(base_fields));
  assert_eq!(entries[8], logger::LogEntry::debug("auth", "sd").fields(base_fields));
  assert_eq!(entries[9], logger::LogEntry::trace("auth", "str").fields(base_fields));

  assert_eq!(entries[10], logger::LogEntry::error("auth", "ew").fields(base_fields).field("code", "500"));
  assert_eq!(entries[11], logger::LogEntry::warn("auth", "ww").fields(base_fields).field("retry", "1"));
  assert_eq!(entries[12], logger::LogEntry::info("auth", "iw").fields(base_fields).field("user", "alice"));
  assert_eq!(entries[13], logger::LogEntry::debug("auth", "dw").fields(base_fields).field("ms", "12"));
  assert_eq!(entries[14], logger::LogEntry::trace("auth", "tw").fields(base_fields).fields([("span", "s1"), ("parent", "s0")]));

  // Default fields on `scoped` remain untouched after per-call field logging.
  assert_eq!(scoped.default_fields().len(), 2);
}

#[test]
fn http_request_stream_write_returns_u32_and_read_all_clamps_u32_limit() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let seen_max_bytes = Rc::new(RefCell::new(Vec::<Option<u32>>::new()));
  let seen_max_bytes_cb = Rc::clone(&seen_max_bytes);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_write") => {
        let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
        assert_eq!(req.stream_id, 11);
        assert_eq!(req.chunk, b"hello");
        encode(&http::HttpStreamWriteResponse { written: 5u32 }).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        seen_max_bytes_cb.borrow_mut().push(req.max_bytes);
        encode(&http::HttpStreamReadResponse { chunk: b"ok".to_vec(), eof: true }).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_close") => encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string()),
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut req_stream = HttpRequestStream::from_stream_id(11);
      let written: u32 = req_stream.write(b"hello").expect("u32 written");
      assert_eq!(written, 5u32);
      let _ = req_stream.close();

      let mut resp_stream = HttpResponseStream::from_stream_id(12);
      assert_eq!(resp_stream.read_all(usize::MAX).expect("read_all with usize::MAX"), b"ok");
    },
  );

  assert_eq!(*seen_max_bytes.borrow(), vec![Some(u32::MAX)]);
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

#[test]
fn http_response_stream_eof_marks_closed_and_skips_stream_close_rpc_on_drop() {
  use std::cell::RefCell;
  use std::collections::VecDeque;
  use std::rc::Rc;

  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let chunks = Rc::new(RefCell::new(VecDeque::from([http::HttpStreamReadResponse { chunk: b"hello ".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"world".to_vec(), eof: true }])));

  let close_calls_cb = Rc::clone(&close_calls);
  let chunks_cb = Rc::clone(&chunks);
  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        assert_eq!(req.stream_id, 42);
        let resp = chunks_cb.borrow_mut().pop_front().ok_or_else(|| String::from("HTTP stream 42 not found or already closed"))?;
        encode(&resp).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(42);
      assert!(!stream.is_closed());

      let first = stream.read(Some(64)).expect("first chunk");
      assert_eq!(first.chunk, b"hello ");
      assert!(!first.eof);
      assert!(!stream.is_closed());

      let second = stream.read(Some(64)).expect("eof chunk");
      assert_eq!(second.chunk, b"world");
      assert!(second.eof);
      assert!(stream.is_closed());

      assert!(!stream.close().expect("close after EOF is a no-op"));
      assert!(stream.read(Some(64)).unwrap_err().contains("already closed"));
      drop(stream);
    },
  );

  assert!(close_calls.borrow().is_empty(), "expected zero http.stream_close RPCs after EOF, got {:?}", *close_calls.borrow());
}

#[test]
fn http_response_stream_read_all_eof_sends_zero_stream_close_rpcs() {
  use std::cell::RefCell;
  use std::collections::VecDeque;
  use std::rc::Rc;

  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let chunks = Rc::new(RefCell::new(VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2".to_vec(), eof: true }])));

  let close_calls_cb = Rc::clone(&close_calls);
  let chunks_cb = Rc::clone(&chunks);
  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_read") => {
        let _req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = chunks_cb.borrow_mut().pop_front().ok_or_else(|| String::from("HTTP stream 55 not found or already closed"))?;
        encode(&resp).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(55);
      let body = stream.read_all(128).expect("read_all to EOF");
      assert_eq!(body, b"part-1-part-2");
      assert!(stream.is_closed());
      drop(stream);
    },
  );

  assert!(close_calls.borrow().is_empty(), "expected zero http.stream_close RPCs after read_all EOF, got {:?}", *close_calls.borrow());
}

#[test]
fn http_response_stream_host_closed_error_marks_closed_and_skips_drop_close_while_open_drop_closes() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let close_calls_cb = Rc::clone(&close_calls);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        match req.stream_id {
          70 => Err(String::from("HTTP stream 70 not found or already closed")),
          71 => Err(String::from("HTTP stream 71 timed out after 5000ms")),
          _ => encode(&http::HttpStreamReadResponse { chunk: b"open".to_vec(), eof: false }).map_err(|e| e.to_string()),
        }
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut closed_by_host = HttpResponseStream::from_stream_id(70);
      assert!(closed_by_host.read(Some(64)).unwrap_err().contains("already closed"));
      assert!(closed_by_host.is_closed());
      drop(closed_by_host);

      let mut timed_out = HttpResponseStream::from_stream_id(71);
      assert!(timed_out.read(Some(64)).unwrap_err().contains("timed out"));
      assert!(timed_out.is_closed());
      drop(timed_out);

      // Control: an open stream dropped before EOF still sends http.stream_close once.
      let mut still_open = HttpResponseStream::from_stream_id(72);
      let chunk = still_open.read(Some(64)).expect("non-eof chunk");
      assert_eq!(chunk.chunk, b"open");
      assert!(!still_open.is_closed());
      drop(still_open);
    },
  );

  assert_eq!(*close_calls.borrow(), vec![72]);
}

#[test]
fn http_response_stream_read_all_enforces_exact_max_bytes_and_overflow_boundaries() {
  use std::cell::RefCell;
  use std::collections::{BTreeMap, VecDeque};
  use std::rc::Rc;

  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let streams = Rc::new(RefCell::new(BTreeMap::from([
    (56u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2".to_vec(), eof: true }])),
    (57u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2!".to_vec(), eof: false }])),
    (58u64, VecDeque::from([http::HttpStreamReadResponse { chunk: Vec::new(), eof: true }])),
    (59u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"x".to_vec(), eof: false }])),
  ])));

  let close_calls_cb = Rc::clone(&close_calls);
  let streams_cb = Rc::clone(&streams);
  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = streams_cb.borrow_mut().get_mut(&req.stream_id).and_then(VecDeque::pop_front).ok_or_else(|| format!("HTTP stream {} not found or already closed", req.stream_id))?;
        encode(&resp).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut exact = HttpResponseStream::from_stream_id(56);
      assert_eq!(exact.read_all(13).expect("exact max_bytes succeeds"), b"part-1-part-2");
      assert!(exact.is_closed());
      drop(exact);

      let mut overflow = HttpResponseStream::from_stream_id(57);
      assert_eq!(overflow.read_all(13).unwrap_err(), "http response stream exceeded max_bytes limit (14 > 13)");
      assert!(overflow.is_closed());
      drop(overflow);

      let mut zero_exact = HttpResponseStream::from_stream_id(58);
      assert!(zero_exact.read_all(0).expect("zero max_bytes with empty EOF succeeds").is_empty());
      assert!(zero_exact.is_closed());
      drop(zero_exact);

      let mut zero_overflow = HttpResponseStream::from_stream_id(59);
      assert_eq!(zero_overflow.read_all(0).unwrap_err(), "http response stream exceeded max_bytes limit (1 > 0)");
      assert!(zero_overflow.is_closed());
      drop(zero_overflow);
    },
  );

  assert_eq!(*close_calls.borrow(), vec![57, 59]);
}

#[test]
fn http_response_stream_non_terminal_read_error_stays_open_and_closes_on_drop() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let close_calls_cb = Rc::clone(&close_calls);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        assert_eq!(req.stream_id, 73);
        Err(String::from("upstream read temporarily interrupted"))
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      let mut stream = HttpResponseStream::from_stream_id(73);
      assert_eq!(stream.read(Some(64)).unwrap_err(), "upstream read temporarily interrupted");
      assert!(!stream.is_closed());
      assert!(close_calls.borrow().is_empty());
      drop(stream);
    },
  );

  assert_eq!(*close_calls.borrow(), vec![73]);
}

#[test]
fn http_request_stream_finish_transfers_raii_ownership_and_supports_empty_body() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let events = Rc::new(RefCell::new(Vec::<(&'static str, u64)>::new()));
  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let next_req_id = Rc::new(RefCell::new(101u64));

  let events_cb = Rc::clone(&events);
  let close_calls_cb = Rc::clone(&close_calls);
  let next_req_id_cb = Rc::clone(&next_req_id);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_request_open") => {
        let req: http::HttpStreamRequestOpenRequest = decode(payload).map_err(|e| e.to_string())?;
        assert_eq!(req.method, "POST");
        let mut id_guard = next_req_id_cb.borrow_mut();
        let stream_id = *id_guard;
        *id_guard += 1;
        events_cb.borrow_mut().push(("open", stream_id));
        encode(&http::HttpStreamRequestOpenResponse { stream_id }).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_write") => {
        let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
        events_cb.borrow_mut().push(("write", req.stream_id));
        encode(&http::HttpStreamWriteResponse { written: u32::try_from(req.chunk.len()).expect("chunk len fits u32") }).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_finish") => {
        let req: http::HttpStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
        events_cb.borrow_mut().push(("finish", req.stream_id));
        let resp = match req.stream_id {
          101 => HttpStreamOpenResponse {
            stream_id: 201,
            status: 201,
            headers: vec![(String::from("Content-Type"), String::from("application/octet-stream")), (String::from("X-Upload"), String::from("ok"))],
          },
          102 => HttpStreamOpenResponse { stream_id: 202, status: 204, headers: vec![(String::from("X-Empty"), String::from("true"))] },
          103 => HttpStreamOpenResponse { stream_id: 203, status: 200, headers: Vec::new() },
          104 => HttpStreamOpenResponse { stream_id: 104, status: 200, headers: vec![(String::from("X-Same-Id"), String::from("1"))] },
          other => return Err(format!("unexpected finish stream_id {other}")),
        };
        encode(&resp).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_read") => {
        let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
        events_cb.borrow_mut().push(("read", req.stream_id));
        let resp = match req.stream_id {
          201 => http::HttpStreamReadResponse { chunk: b"ack".to_vec(), eof: false },
          202 => http::HttpStreamReadResponse { chunk: Vec::new(), eof: true },
          104 => http::HttpStreamReadResponse { chunk: b"same-id".to_vec(), eof: false },
          other => return Err(format!("unexpected read stream_id {other}")),
        };
        encode(&resp).map_err(|e| e.to_string())
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        events_cb.borrow_mut().push(("close", req.stream_id));
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      // 1) Write chunks, finish() transfers ownership without premature stream_close, then Drop closes response once.
      let open_req = http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
      let mut req_stream = HttpRequestStream::open(&open_req).expect("open request stream");
      assert_eq!(req_stream.stream_id(), 101);
      assert_eq!(req_stream.write(b"chunk-a").expect("write chunk-a"), 7);
      assert_eq!(req_stream.write(b"chunk-b").expect("write chunk-b"), 7);

      let mut resp_stream = req_stream.finish().expect("finish transfers ownership");
      assert!(close_calls.borrow().is_empty(), "finish() must not close consumed HttpRequestStream");
      assert_eq!(resp_stream.stream_id(), 201);
      assert_eq!(resp_stream.status(), 201);
      assert!(resp_stream.is_success());
      assert_eq!(resp_stream.header("content-type"), Some("application/octet-stream"));
      assert_eq!(resp_stream.header("x-upload"), Some("ok"));
      assert_eq!(resp_stream.headers().len(), 2);
      assert!(!resp_stream.is_closed());

      let chunk = resp_stream.read(Some(64)).expect("read response chunk");
      assert_eq!(chunk.chunk, b"ack");
      assert!(!chunk.eof);
      assert!(close_calls.borrow().is_empty());
      drop(resp_stream);
      assert_eq!(*close_calls.borrow(), vec![201]);

      // 2) Finish without prior writes (empty body); read_all reaches EOF so Drop sends no stream_close.
      let empty_req = HttpRequestStream::open(&open_req).expect("open empty-body request stream");
      assert_eq!(empty_req.stream_id(), 102);
      let mut empty_resp = empty_req.finish().expect("finish empty body");
      assert_eq!(empty_resp.stream_id(), 202);
      assert_eq!(empty_resp.status(), 204);
      assert_eq!(empty_resp.header("x-empty"), Some("true"));
      assert!(empty_resp.read_all(64).expect("read_all empty EOF").is_empty());
      assert!(empty_resp.is_closed());
      drop(empty_resp);
      assert_eq!(*close_calls.borrow(), vec![201]);

      // 3) Explicit close() on transferred HttpResponseStream sends stream_close once and suppresses Drop close.
      let explicit_req = HttpRequestStream::from_stream_id(103);
      let mut explicit_resp = explicit_req.finish().expect("finish for explicit close");
      assert_eq!(explicit_resp.stream_id(), 203);
      assert!(explicit_resp.close().expect("explicit close"));
      assert!(explicit_resp.is_closed());
      assert!(!explicit_resp.close().expect("second close is no-op"));
      drop(explicit_resp);

      // 4) Same stream_id ownership transfer: consumed HttpRequestStream must not close 104 before HttpResponseStream drops.
      let same_id_req = HttpRequestStream::from_stream_id(104);
      let mut same_id_resp = same_id_req.finish().expect("finish reusing stream_id");
      assert_eq!(same_id_resp.stream_id(), 104);
      assert_eq!(same_id_resp.header("x-same-id"), Some("1"));
      assert_eq!(*close_calls.borrow(), vec![201, 203]);
      let same_chunk = same_id_resp.read(Some(64)).expect("read reused stream_id");
      assert_eq!(same_chunk.chunk, b"same-id");
      assert!(!same_chunk.eof);
      drop(same_id_resp);
    },
  );

  assert_eq!(*close_calls.borrow(), vec![201, 203, 104]);
  assert_eq!(
    *events.borrow(),
    vec![
      ("open", 101),
      ("write", 101),
      ("write", 101),
      ("finish", 101),
      ("read", 201),
      ("close", 201),
      ("open", 102),
      ("finish", 102),
      ("read", 202),
      ("finish", 103),
      ("close", 203),
      ("finish", 104),
      ("read", 104),
      ("close", 104),
    ]
  );
}

#[test]
fn http_request_stream_finish_error_and_malformed_response_skip_double_close() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let finish_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));

  let finish_calls_cb = Rc::clone(&finish_calls);
  let close_calls_cb = Rc::clone(&close_calls);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_finish") => {
        let req: http::HttpStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
        finish_calls_cb.borrow_mut().push(req.stream_id);
        match req.stream_id {
          110 => Err(String::from("upstream rejected request body")),
          111 => Ok(vec![0xFF, 0xFF]),
          other => Err(format!("unexpected finish stream_id {other}")),
        }
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      // Host error during finish(): handle was taken before RPC, so Drop must not send stream_close.
      let host_err_req = HttpRequestStream::from_stream_id(110);
      assert_eq!(host_err_req.finish().unwrap_err(), "upstream rejected request body");
      assert!(close_calls.borrow().is_empty());

      // Malformed postcard response during finish(): decode fails and Drop must not send stream_close.
      let malformed_req = HttpRequestStream::from_stream_id(111);
      let decode_err = malformed_req.finish().unwrap_err();
      assert!(!decode_err.is_empty());
      assert!(close_calls.borrow().is_empty());

      // Calling finish() after explicit close() fails locally without issuing stream_finish or double-closing.
      let mut closed_req = HttpRequestStream::from_stream_id(112);
      assert!(closed_req.close().expect("explicit close"));
      assert!(closed_req.is_closed());
      assert!(closed_req.finish().unwrap_err().contains("already closed"));
    },
  );

  assert_eq!(*finish_calls.borrow(), vec![110, 111]);
  assert_eq!(*close_calls.borrow(), vec![112]);
}

#[test]
fn http_request_stream_write_error_and_unfinished_drop_close_once() {
  use std::cell::RefCell;
  use std::rc::Rc;

  let write_calls = Rc::new(RefCell::new(Vec::<(u64, Vec<u8>)>::new()));
  let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));

  let write_calls_cb = Rc::clone(&write_calls);
  let close_calls_cb = Rc::clone(&close_calls);

  cordis_package_sdk::runtime::with_host_call_handler(
    move |service, method, payload| match (service, method) {
      (SERVICE_HTTP, "stream_write") => {
        let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
        write_calls_cb.borrow_mut().push((req.stream_id, req.chunk.clone()));
        match req.stream_id {
          120 | 121 => Err(String::from("upstream write backpressure")),
          122 => encode(&http::HttpStreamWriteResponse { written: u32::try_from(req.chunk.len()).expect("chunk len fits u32") }).map_err(|e| e.to_string()),
          other => Err(format!("unexpected write stream_id {other}")),
        }
      }
      (SERVICE_HTTP, "stream_close") => {
        let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        close_calls_cb.borrow_mut().push(req.stream_id);
        encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
      }
      _ => Err(format!("unexpected RPC {service}.{method}")),
    },
    || {
      // Host error from write() leaves stream open; Drop sends http.stream_close once.
      let mut err_drop = HttpRequestStream::from_stream_id(120);
      assert_eq!(err_drop.write(b"bad").unwrap_err(), "upstream write backpressure");
      assert!(!err_drop.is_closed());
      assert!(close_calls.borrow().is_empty());
      drop(err_drop);
      assert_eq!(*close_calls.borrow(), vec![120]);

      // Host error from write() followed by explicit close() sends http.stream_close once and Drop is a no-op.
      let mut err_close = HttpRequestStream::from_stream_id(121);
      assert_eq!(err_close.write(b"bad").unwrap_err(), "upstream write backpressure");
      assert!(!err_close.is_closed());
      assert!(err_close.close().expect("explicit close after write error"));
      assert!(err_close.is_closed());
      assert!(!err_close.close().expect("second close is no-op"));
      drop(err_close);
      assert_eq!(*close_calls.borrow(), vec![120, 121]);

      // Dropping an unfinished HttpRequestStream after writing sends http.stream_close once.
      let mut unfinished = HttpRequestStream::from_stream_id(122);
      assert_eq!(unfinished.write(b"partial").expect("write partial"), 7);
      assert!(!unfinished.is_closed());
      drop(unfinished);

      // Local wire-limit error from write() skips stream_write RPC and still closes once on Drop.
      let mut oversized_req = HttpRequestStream::from_stream_id(123);
      let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
      assert!(oversized_req.write(&oversized).unwrap_err().contains("exceeds limit"));
      assert!(!oversized_req.is_closed());
      drop(oversized_req);
    },
  );

  assert_eq!(*write_calls.borrow(), vec![(120, b"bad".to_vec()), (121, b"bad".to_vec()), (122, b"partial".to_vec())]);
  assert_eq!(*close_calls.borrow(), vec![120, 121, 122, 123]);
}
