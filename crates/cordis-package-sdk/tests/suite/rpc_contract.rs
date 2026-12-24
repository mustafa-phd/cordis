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
