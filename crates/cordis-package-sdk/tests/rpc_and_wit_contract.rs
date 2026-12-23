#![forbid(unsafe_code)]

use std::path::Path;

const POLYGLOT_EXAMPLES: &[&str] = &["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"];

const STALE_WIT_MARKERS: &[&str] = &["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"];

#[test]
fn polyglot_examples_match_canonical_wit_byte_for_byte() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
  let examples_dir = repo_root.join("examples");

  let canonical_path = repo_root.join("crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_bytes = std::fs::read(&canonical_path).expect("read canonical crates/cordis-package-wasm/wit/plugin.wit");
  let canonical_text = std::str::from_utf8(&canonical_bytes).expect("canonical WIT must be valid UTF-8");
  assert!(canonical_text.contains("package cordis:plugin@1.0.0;"));
  assert!(canonical_text.contains("world plugin {"));

  let shared_wit_path = examples_dir.join("wit/cordis-plugin.wit");
  let actual_bytes = std::fs::read(&shared_wit_path).unwrap_or_else(|e| panic!("failed to read {}: {e}", shared_wit_path.display()));
  assert_eq!(actual_bytes, canonical_bytes, "{} must be byte-identical to {}", shared_wit_path.display(), canonical_path.display());

  let actual_text = std::str::from_utf8(&actual_bytes).expect("example WIT must be valid UTF-8");
  for marker in STALE_WIT_MARKERS {
    assert!(!actual_text.contains(marker), "{} contains stale 0.2.0 symbol {marker:?}", shared_wit_path.display());
  }

  for example in POLYGLOT_EXAMPLES {
    let dup_wit_path = examples_dir.join(example).join("wit/cordis-plugin.wit");
    assert!(!dup_wit_path.exists(), "{} should use shared examples/wit/cordis-plugin.wit instead of a duplicate copy", dup_wit_path.display());
  }
}

#[test]
fn examples_have_no_stale_0_2_0_references() {
  let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
  let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
  let examples_dir = repo_root.join("examples");

  let files_to_check = [
    "wasm-plugin/Cargo.toml", "wasm-plugin/README.md", "wasmtime-plugin/README.md", "wasm-plugin-c/README.md", "wasm-plugin-c/src/plugin.c", "wasm-plugin-cpp/README.md",
    "wasm-plugin-cpp/src/plugin.cpp", "wasm-plugin-go/README.md", "wasm-plugin-go/main.go", "wasm-plugin-js/README.md", "wasm-plugin-js/src/plugin.js", "wasm-plugin-python/README.md",
    "wasm-plugin-python/app.py", "wasm-plugin-python/pyproject.toml", "wasm-plugin-ts/README.md", "wasm-plugin-ts/src/plugin.ts",
  ];

  for rel in files_to_check {
    let path = examples_dir.join(rel);
    let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    assert!(!content.contains("0.2.0"), "{} still references 0.2.0", path.display());
    assert!(!content.contains("lifecycle.on-event"), "{} still references lifecycle.on-event", path.display());
  }
}

#[test]
fn borrowed_rpc_request_structs_match_owned_wire_structs_byte_for_byte() {
  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::{env, fs, http, kv, server, ssr, timer, variables};

  fn assert_wire_parity<B: Serialize, O: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(borrowed: &B, owned: &O) {
    let borrowed_bytes = encode(borrowed).expect("encode borrowed");
    let owned_bytes = encode(owned).expect("encode owned");
    assert_eq!(borrowed_bytes, owned_bytes);
    let decoded: O = decode(&borrowed_bytes).expect("decode borrowed into owned");
    assert_eq!(decoded, *owned);
  }

  #[derive(Serialize)]
  struct PathReq<'a> {
    path: &'a str,
  }
  #[derive(Serialize)]
  struct WriteFileReq<'a> {
    path: &'a str,
    data: &'a [u8],
  }
  #[derive(Serialize)]
  struct MkdirReq<'a> {
    path: &'a str,
    recursive: bool,
  }
  #[derive(Serialize)]
  struct RemoveReq<'a> {
    path: &'a str,
    recursive: bool,
    force: bool,
  }
  #[derive(Serialize)]
  struct RenameReq<'a> {
    from: &'a str,
    to: &'a str,
  }
  #[derive(Serialize)]
  struct HttpStreamWriteReq<'a> {
    stream_id: u64,
    chunk: &'a [u8],
  }
  #[derive(Serialize)]
  struct NamedTimerReq<'a> {
    name: &'a str,
  }
  #[derive(Serialize)]
  struct EnvGetReq<'a> {
    key: &'a str,
  }
  #[derive(Serialize)]
  struct KvStoreReq<'a> {
    store: &'a str,
  }
  #[derive(Serialize)]
  struct KvStoreKeyReq<'a> {
    store: &'a str,
    key: &'a str,
  }
  #[derive(Serialize)]
  struct KvSetReq<'a> {
    store: &'a str,
    key: &'a str,
    value: &'a [u8],
  }
  #[derive(Serialize)]
  struct KvSetWithTtlReq<'a> {
    store: &'a str,
    key: &'a str,
    value: &'a [u8],
    ttl_ms: u64,
  }
  #[derive(Serialize)]
  struct KvIncrementReq<'a> {
    store: &'a str,
    key: &'a str,
    delta: i64,
    ttl_ms: Option<u64>,
  }
  #[derive(Serialize)]
  struct VariableGetReq<'a> {
    key: &'a str,
  }
  #[derive(Serialize)]
  struct RegisterRouteReq<'a> {
    method: &'a str,
    path: &'a str,
    event_name: &'a str,
  }
  #[derive(Serialize)]
  struct RegisterHeadHookReq<'a> {
    event_name: &'a str,
    priority: i32,
  }
  #[derive(Serialize)]
  enum BorrowedSlotProviderSource<'a> {
    Text(&'a str),
    Event(&'a str),
  }
  #[derive(Serialize)]
  struct RegisterSlotProviderReq<'a> {
    slot_name: &'a str,
    source: BorrowedSlotProviderSource<'a>,
    priority: i32,
  }

  assert_wire_parity(&PathReq { path: "/a/b" }, &fs::ReadFileRequest { path: String::from("/a/b") });
  assert_wire_parity(&PathReq { path: "/a/b" }, &fs::StatRequest { path: String::from("/a/b") });
  assert_wire_parity(&PathReq { path: "/a/b" }, &fs::ReadDirRequest { path: String::from("/a/b") });
  assert_wire_parity(&WriteFileReq { path: "/w", data: b"bytes" }, &fs::WriteFileRequest { path: String::from("/w"), data: b"bytes".to_vec() });
  assert_wire_parity(&MkdirReq { path: "/d", recursive: true }, &fs::MkdirRequest { path: String::from("/d"), recursive: true });
  assert_wire_parity(&RemoveReq { path: "/r", recursive: true, force: false }, &fs::RemoveRequest { path: String::from("/r"), recursive: true, force: false });
  assert_wire_parity(&RenameReq { from: "/old", to: "/new" }, &fs::RenameRequest { from: String::from("/old"), to: String::from("/new") });
  assert_wire_parity(&HttpStreamWriteReq { stream_id: 9, chunk: b"abc" }, &http::HttpStreamWriteRequest { stream_id: 9, chunk: b"abc".to_vec() });
  assert_wire_parity(&NamedTimerReq { name: "nightly" }, &timer::NamedTimerRequest { name: String::from("nightly") });
  assert_wire_parity(&EnvGetReq { key: "RUST_LOG" }, &env::EnvGetRequest { key: String::from("RUST_LOG") });
  assert_wire_parity(&KvStoreKeyReq { store: "s", key: "k" }, &kv::KvGetRequest { store: String::from("s"), key: String::from("k") });
  assert_wire_parity(&KvStoreKeyReq { store: "s", key: "k" }, &kv::KvDeleteRequest { store: String::from("s"), key: String::from("k") });
  assert_wire_parity(&KvStoreKeyReq { store: "s", key: "k" }, &kv::KvExistsRequest { store: String::from("s"), key: String::from("k") });
  assert_wire_parity(&KvStoreReq { store: "s" }, &kv::KvListKeysRequest { store: String::from("s") });
  assert_wire_parity(&KvStoreKeyReq { store: "s", key: "pre:" }, &kv::KvListKeysPrefixRequest { store: String::from("s"), prefix: String::from("pre:") });
  assert_wire_parity(&KvSetReq { store: "s", key: "k", value: b"val" }, &kv::KvSetRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec() });
  assert_wire_parity(
    &KvSetWithTtlReq { store: "s", key: "k", value: b"val", ttl_ms: 5_000 },
    &kv::KvSetWithTtlRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec(), ttl_ms: 5_000 },
  );
  assert_wire_parity(
    &KvIncrementReq { store: "s", key: "cnt", delta: -3, ttl_ms: Some(1_000) },
    &kv::KvIncrementRequest { store: String::from("s"), key: String::from("cnt"), delta: -3, ttl_ms: Some(1_000) },
  );
  assert_wire_parity(&VariableGetReq { key: "API_URL" }, &variables::VariableGetRequest { key: String::from("API_URL") });
  assert_wire_parity(
    &RegisterRouteReq { method: "GET", path: "/items", event_name: "ev.items" },
    &server::RegisterRouteRequest { method: String::from("GET"), path: String::from("/items"), event_name: String::from("ev.items") },
  );
  assert_wire_parity(&RegisterHeadHookReq { event_name: "head.seo", priority: 10 }, &ssr::RegisterHeadHookRequest { event_name: String::from("head.seo"), priority: 10 });
  assert_wire_parity(
    &RegisterSlotProviderReq { slot_name: "nav", source: BorrowedSlotProviderSource::Text("<nav/>"), priority: 1 },
    &ssr::RegisterSlotProviderRequest { slot_name: String::from("nav"), source: ssr::SlotProviderSource::Text(String::from("<nav/>")), priority: 1 },
  );
  assert_wire_parity(
    &RegisterSlotProviderReq { slot_name: "hero", source: BorrowedSlotProviderSource::Event("ev.hero"), priority: -2 },
    &ssr::RegisterSlotProviderRequest { slot_name: String::from("hero"), source: ssr::SlotProviderSource::Event(String::from("ev.hero")), priority: -2 },
  );
}

#[test]
fn rpc_clients_accept_borrowed_and_owned_inputs_and_enforce_wire_bounds() {
  use cordis_package_sdk::prelude::*;

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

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
  assert_eq!(rpc::kv::increment("s", "k", 1, None).unwrap_err(), UNSUPPORTED_HOST_MSG);

  assert_eq!(rpc::server::register_route("GET", "/x", "ev.x").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::server::register_streaming_route("GET", "/y", "ev.y").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::server::unregister_route(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::register_head_hook("head.x", 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::unregister_head_hook(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::register_slot_provider("slot", ssr::SlotProviderSource::Text(String::from("hi")), 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::unregister_slot_provider(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: String::from("f"), path: String::from("/"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: String::from("t"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);

  // Oversized borrowed payloads fail during postcard encoding before hitting the host stub.
  let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
  let err = rpc::fs::write_file("/big", &oversized).unwrap_err();
  assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
  let err = rpc::kv::set("s", "big", &oversized).unwrap_err();
  assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
}

#[test]
fn kv_store_scoped_handle_typed_helpers_and_wire_bounds() {
  use cordis_package_sdk::KvStore as RootKvStore;
  use cordis_package_sdk::prelude::*;

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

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

  // Pass-through methods delegate to rpc::kv free functions with borrowed and owned inputs.
  assert_eq!(store.get("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.get(&key).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set("user:1", b"v").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set(&key, &val_bytes).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set_with_ttl(&key, &val_bytes, 5_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.delete("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.exists("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.list_keys().unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.list_keys_prefix("user:").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.increment("counter", 1, Some(1_000)).unwrap_err(), UNSUPPORTED_HOST_MSG);

  // Typed postcard and UTF-8 string helpers.
  assert_eq!(store.get_postcard::<Profile>("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set_postcard("user:1", &profile).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set_postcard_with_ttl("user:1", &profile, 60_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.get_str("greeting").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set_str("greeting", "hello").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(store.set_str(&key, String::from("owned")).unwrap_err(), UNSUPPORTED_HOST_MSG);

  // Bounded postcard encoding rejects oversized payloads before hitting the host stub.
  let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
  let oversized_str = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
  assert!(store.set_postcard("big", &oversized).unwrap_err().contains("exceeds limit"));
  assert!(store.set_postcard_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
  assert!(store.set_str("big", &oversized_str).unwrap_err().contains("exceeds limit"));
  assert!(store.set("big", &oversized).unwrap_err().contains("exceeds limit"));
  assert!(store.set_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
}

#[test]
fn http_shortcuts_and_raii_stream_guards_enforce_close_idempotency_and_drop() {
  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream};

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

  #[derive(Serialize)]
  struct Body {
    ok: bool,
  }

  // Convenience shortcuts over HttpRequest.
  assert_eq!(rpc::http::get("https://example.test/ping").unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::http::post_bytes("https://example.test/raw", b"abc".to_vec()).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(rpc::http::post_postcard("https://example.test/rpc", &Body { ok: true }).unwrap_err(), UNSUPPORTED_HOST_MSG);

  let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
  assert!(rpc::http::post_bytes("https://example.test/big", oversized.clone()).unwrap_err().contains("exceeds limit"));
  assert!(rpc::http::post_postcard("https://example.test/big", &oversized).unwrap_err().contains("exceeds limit"));

  // HttpResponseStream constructors, accessors, read, explicit close idempotency, and Drop.
  assert_eq!(HttpResponseStream::open(&http::HttpStreamOpenRequest::get("https://example.test/stream")).unwrap_err(), UNSUPPORTED_HOST_MSG);

  let open_resp = http::HttpStreamOpenResponse { stream_id: 42, status: 200, headers: vec![(String::from("content-type"), String::from("text/plain"))] };
  let mut resp_stream: HttpResponseStream = open_resp.into();
  assert_eq!(resp_stream.stream_id(), 42);
  assert_eq!(resp_stream.status(), 200);
  assert_eq!(resp_stream.headers(), &[(String::from("content-type"), String::from("text/plain"))]);
  assert!(!resp_stream.is_closed());
  assert_eq!(resp_stream.read(Some(1024)).unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert_eq!(resp_stream.read(None).unwrap_err(), UNSUPPORTED_HOST_MSG);

  // First explicit close invokes host stream_close and marks closed; second close is an Ok(false) no-op.
  assert_eq!(resp_stream.close().unwrap_err(), UNSUPPORTED_HOST_MSG);
  assert!(resp_stream.is_closed());
  assert!(!resp_stream.close().unwrap());
  assert!(resp_stream.read(Some(64)).unwrap_err().contains("already closed"));
  drop(resp_stream);

  // Dropping an unclosed HttpResponseStream suppresses stream_close errors silently.
  let unclosed_resp = RootRespStream::from_stream_id(99);
  assert_eq!(unclosed_resp.stream_id(), 99);
  assert_eq!(unclosed_resp.status(), 0);
  assert!(unclosed_resp.headers().is_empty());
  assert!(!unclosed_resp.is_closed());
  drop(unclosed_resp);

  // HttpRequestStream constructors, write, wire bounds, explicit close/finish idempotency, and Drop.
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

  // Explicit finish marks closed before calling stream_finish so Drop skips stream_close.
  let finish_stream = HttpRequestStream::from_stream_id(8);
  assert_eq!(finish_stream.finish().unwrap_err(), UNSUPPORTED_HOST_MSG);

  // Dropping an unclosed HttpRequestStream suppresses stream_close errors silently.
  let unclosed_req = HttpRequestStream::from_stream_id(9);
  drop(unclosed_req);
}
