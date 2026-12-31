#![forbid(unsafe_code)]
//! End-to-end `cordis:plugin@1.0.0` Component Model guest fixture exercising
//! `apply`, `on-event`, `on-call`, `dispose`, and the 5 host imports
//! (`log`, `subscribe`, `emit`, `provide`, `call`) over binary `postcard`.
use cordis_package_sdk::{ConfigEncoding, CordisPlugin, HostLogLevel, call, call_raw, decode, emit, emit_raw, encode, export_plugin, log, on, on_dispose, on_raw, provide, rpc};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct E2eConfig {
  pub service_name: String,
  pub subscribe_topic: String,
  pub greeting: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoRequest {
  pub text: String,
  pub count: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EchoResponse {
  pub message: String,
  pub count: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCallRequest {
  pub service: String,
  pub method: String,
  pub payload: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmitRequest {
  pub topic: String,
  pub payload: Vec<u8>,
}
thread_local! {
  static RECEIVED_EVENTS: RefCell<Vec<(String, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
  static REAPPLY_IDS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}
pub struct E2eGuestPlugin;
impl CordisPlugin for E2eGuestPlugin {
  type Config = E2eConfig;
  const CONFIG_ENCODING: ConfigEncoding = ConfigEncoding::Raw;
  fn apply(config: Self::Config) -> Result<(), String> {
    log(HostLogLevel::Info, &format!("e2e apply: {}", config.service_name));
    if !config.subscribe_topic.is_empty() {
      let topic = config.subscribe_topic.clone();
      let topic_rec = topic.clone();
      on(&topic, move |payload: Vec<u8>| {
        RECEIVED_EVENTS.with(|slot| slot.borrow_mut().push((topic_rec.clone(), payload)));
        Ok(())
      })?;
    }
    let svc_name = if config.service_name.is_empty() { "e2e".to_owned() } else { config.service_name };
    let greeting = if config.greeting.is_empty() { "hello".to_owned() } else { config.greeting };
    if greeting == "reapply_stateful_bridges" {
      use cordis_package_sdk::ssr::SlotProviderSource;
      use cordis_package_sdk::timer::{ConflictPolicy, NamedTimerKind, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest};
      let (route_id, head_id) = (rpc::server::register_route("GET", "/reapply-probe", "ev.reapply.route")?, rpc::ssr::register_head_hook("ev.reapply.head", 10)?);
      let slot_id = rpc::ssr::register_slot_provider("reapply-slot", SlotProviderSource::Text("ok".into()), 10)?;
      let anon_id = rpc::timer::schedule(&ScheduleTimerRequest { delay_ms: 60_000, event_name: "reapply:anon".into(), payload: b"a".to_vec(), repeat: true })?;
      let cron_id = rpc::timer::schedule_cron(&ScheduleCronRequest { expression: "0 * * * *".into(), utc_offset_secs: 0, event_name: "reapply:cron".into(), payload: b"c".to_vec() })?;
      let named_id = rpc::timer::schedule_named(&ScheduleNamedTimerRequest {
        name: "reapply-named".into(),
        kind: NamedTimerKind::Interval { delay_ms: 60_000 },
        policy: ConflictPolicy::Reject,
        event_name: "reapply:named".into(),
        payload: b"n".to_vec(),
      })?;
      REAPPLY_IDS.with(|slot| *slot.borrow_mut() = vec![route_id, head_id, slot_id, anon_id, cron_id, named_id]);
    }
    provide(&svc_name, move |method, payload| match method {
      "echo" => {
        let req: EchoRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = EchoResponse { message: format!("{greeting}:{}", req.text), count: req.count.saturating_add(1) };
        encode(&resp).map_err(|e| e.to_string())
      }
      "proxy_call" => {
        let req: ProxyCallRequest = decode(payload).map_err(|e| e.to_string())?;
        call_raw(&req.service, &req.method, &req.payload)
      }
      "emit_topic" => {
        let req: EmitRequest = decode(payload).map_err(|e| e.to_string())?;
        let delivered = emit_raw(&req.topic, &req.payload).map_err(|e| e.to_string())?;
        encode(&delivered).map_err(|e| e.to_string())
      }
      "take_events" => {
        let events = RECEIVED_EVENTS.with(|slot| core::mem::take(&mut *slot.borrow_mut()));
        encode(&events).map_err(|e| e.to_string())
      }
      "typed_host_call" => {
        let req: EchoRequest = decode(payload).map_err(|e| e.to_string())?;
        let reply: EchoResponse = call("host_echo", "echo", &req)?;
        encode(&reply).map_err(|e| e.to_string())
      }
      "provide_service" => {
        let name: String = decode(payload).map_err(|e| e.to_string())?;
        let tag = greeting.clone();
        provide(&name, move |_m, p| {
          let mut out = format!("{tag}:").into_bytes();
          out.extend_from_slice(p);
          Ok(out)
        })?;
        Ok(Vec::new())
      }
      "render_fragment" => {
        use cordis_package_sdk::ssr::{FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode};
        let req: FragmentRequest = decode(payload).map_err(|e| e.to_string())?;
        let resp = FragmentResponse {
          slot_id: req.slot_id,
          head: vec![HeadElement::Meta { name: "x-plugin".to_owned(), content: req.plugin }],
          body: FragmentBody::Nodes(vec![HtmlNode::element("section").attr("class", "card").child(HtmlNode::element("p").child(format!("{greeting}:{}", req.path)))]),
        };
        encode(&resp).map_err(|e| e.to_string())
      }
      "spin_forever" => loop {
        core::hint::spin_loop();
      },
      "alloc_huge" => {
        let mut buf: Vec<u8> = Vec::new();
        buf.resize(64 * 1024 * 1024, 0xAB);
        Ok(vec![buf[0]])
      }
      "subscribe_raw" => {
        let topic: String = decode(payload).map_err(|e| e.to_string())?;
        let rec_topic = topic.clone();
        on_raw(&topic, move |raw| {
          RECEIVED_EVENTS.with(|slot| slot.borrow_mut().push((rec_topic.clone(), raw.to_vec())));
          Ok(())
        })?;
        Ok(Vec::new())
      }
      "emit_typed" => {
        let req: EmitRequest = decode(payload).map_err(|e| e.to_string())?;
        let delivered = emit(&req.topic, &req.payload).map_err(|e| e.to_string())?;
        encode(&delivered).map_err(|e| e.to_string())
      }
      "exercise_all_sdk_rpc" => {
        let count = exercise_all_sdk_rpc()?;
        encode(&count).map_err(|e| e.to_string())
      }
      "register_inbound_streaming_routes" => {
        use cordis_package_sdk::services::server::{HttpResponseEnvelope, HttpStreamChunkResponse, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicU64, Ordering};
        thread_local! {
          static DUPLEX_STREAMS: RefCell<HashMap<u64, u64>> = RefCell::new(HashMap::new());
        }
        static NEXT_DUPLEX_STREAM_ID: AtomicU64 = AtomicU64::new(1);
        let upload_id = cordis_package_sdk::rpc::server::register_inbound_streaming_route_handler("POST", "/stream-upload", "e2e_stream_upload", |req| {
          let sid = req.body_stream_id;
          if req.header("x-reject") == Some("1") {
            let _ = cordis_package_sdk::rpc::server::request_body_close(sid);
            return Ok(HttpResponseEnvelope::text("unauthorized").status(401));
          }
          if req.header("x-gate") == Some("1")
            && let Err(err) = call_raw("stream_gate", "pause", &sid.to_le_bytes())
          {
            let _ = cordis_package_sdk::rpc::server::request_body_close(sid);
            return Err(err);
          }
          let mut total: u64 = 0;
          let mut chunks: u64 = 0;
          let mut sig: u64 = 0;
          loop {
            let chunk = match cordis_package_sdk::rpc::server::request_body_read(sid, Some(64 * 1024)) {
              Ok(c) => c,
              Err(err) => {
                let _ = cordis_package_sdk::rpc::server::request_body_close(sid);
                return Err(err);
              }
            };
            if !chunk.chunk.is_empty() {
              chunks = chunks.saturating_add(1);
              let (first, last) = (u64::from(chunk.chunk[0]), u64::from(chunk.chunk[chunk.chunk.len() - 1]));
              sig = sig.wrapping_mul(31).wrapping_add(first).wrapping_mul(31).wrapping_add(last);
            }
            total = total.saturating_add(chunk.chunk.len() as u64);
            if chunk.eof {
              break;
            }
          }
          Ok(HttpResponseEnvelope::text(format!("{total}:{chunks}:{sig}")))
        })?;
        cordis_package_sdk::rpc::server::on_stream_chunk(|req| {
          let body_sid = DUPLEX_STREAMS.with(|m| m.borrow().get(&req.stream_id).copied()).ok_or_else(|| format!("unknown stream {}", req.stream_id))?;
          let limit = req.max_bytes.unwrap_or(16 * 1024).min(16 * 1024);
          let read = match cordis_package_sdk::rpc::server::request_body_read(body_sid, Some(limit)) {
            Ok(r) => r,
            Err(err) => {
              DUPLEX_STREAMS.with(|m| m.borrow_mut().remove(&req.stream_id));
              let _ = cordis_package_sdk::rpc::server::request_body_close(body_sid);
              return Err(err);
            }
          };
          if read.eof {
            DUPLEX_STREAMS.with(|m| m.borrow_mut().remove(&req.stream_id));
          }
          let upper: Vec<u8> = read.chunk.into_iter().map(|b| b.to_ascii_uppercase()).collect();
          Ok(HttpStreamChunkResponse { chunk: upper, eof: read.eof })
        });
        cordis_package_sdk::rpc::server::on_stream_close(|req| {
          let removed = DUPLEX_STREAMS.with(|m| m.borrow_mut().remove(&req.stream_id));
          if let Some(body_sid) = removed {
            let _ = cordis_package_sdk::rpc::server::request_body_close(body_sid);
          }
          Ok(HttpStreamRouteCloseResponse { closed: removed.is_some() })
        });
        let duplex_id = cordis_package_sdk::rpc::server::register_duplex_streaming_route_handler("POST", "/duplex-echo", "e2e_duplex_echo", |req| {
          let stream_id = NEXT_DUPLEX_STREAM_ID.fetch_add(1, Ordering::Relaxed);
          DUPLEX_STREAMS.with(|m| m.borrow_mut().insert(stream_id, req.body_stream_id));
          Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: cordis_package_sdk::http::HttpHeaders::new(), stream_id, initial_chunk: Vec::new(), eof: false })
        })?;
        encode(&vec![upload_id, duplex_id]).map_err(|e| e.to_string())
      }
      "reapply_ids" => {
        let ids = REAPPLY_IDS.with(|slot| slot.borrow().clone());
        encode(&ids).map_err(|e| e.to_string())
      }
      "reapply_hold_and_ids" => {
        let (_, ids) = (call_raw("reapply_gate", "hold", &[])?, REAPPLY_IDS.with(|slot| slot.borrow().clone()));
        encode(&ids).map_err(|e| e.to_string())
      }
      "trap_now" => {
        panic!("intentional guest trap for recovery test")
      }
      "schedule_named_reject" => {
        use cordis_package_sdk::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
        let id = rpc::timer::schedule_named(&ScheduleNamedTimerRequest {
          name: "reapply-named".into(),
          kind: NamedTimerKind::Interval { delay_ms: 60_000 },
          policy: ConflictPolicy::Reject,
          event_name: "reapply:named".into(),
          payload: b"n".to_vec(),
        })?;
        encode(&id).map_err(|e| e.to_string())
      }
      "tcp_roundtrip" => {
        use std::io::{Read, Write};
        let (addr, msg): (String, Vec<u8>) = decode(payload).map_err(|e| e.to_string())?;
        let mut stream = std::net::TcpStream::connect(&addr).map_err(|e| format!("tcp connect failed ({:?}): {e}", e.kind()))?;
        stream.write_all(&msg).map_err(|e| format!("tcp write failed ({:?}): {e}", e.kind()))?;
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).map_err(|e| format!("tcp read failed ({:?}): {e}", e.kind()))?;
        Ok(resp)
      }
      "udp_bind" => {
        let addr: String = decode(payload).map_err(|e| e.to_string())?;
        let sock = std::net::UdpSocket::bind(&addr).map_err(|e| format!("udp bind failed ({:?}): {e}", e.kind()))?;
        let bound = sock.local_addr().map_err(|e| format!("udp local_addr failed ({:?}): {e}", e.kind()))?.to_string();
        encode(&bound).map_err(|e| e.to_string())
      }
      "udp_roundtrip" => {
        let (remote_addr, msg): (String, Vec<u8>) = decode(payload).map_err(|e| e.to_string())?;
        let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind failed ({:?}): {e}", e.kind()))?;
        sock.connect(&remote_addr).map_err(|e| format!("udp connect failed ({:?}): {e}", e.kind()))?;
        sock.send(&msg).map_err(|e| format!("udp send failed ({:?}): {e}", e.kind()))?;
        let mut buf = vec![0u8; 4096];
        let n = sock.recv(&mut buf).map_err(|e| format!("udp recv failed ({:?}): {e}", e.kind()))?;
        buf.truncate(n);
        Ok(buf)
      }
      "tcp_leak_stream" => {
        let (addr, should_trap): (String, bool) = decode(payload).map_err(|e| e.to_string())?;
        let stream = std::net::TcpStream::connect(&addr).map_err(|e| format!("tcp connect failed ({:?}): {e}", e.kind()))?;
        std::mem::forget(stream);
        if should_trap {
          panic!("intentional trap with leaked tcp stream");
        }
        Ok(b"leaked".to_vec())
      }
      "dns_lookup" => {
        use std::net::ToSocketAddrs;
        let target: String = decode(payload).map_err(|e| e.to_string())?;
        let addrs: Vec<String> = target.as_str().to_socket_addrs().map_err(|e| format!("dns lookup failed ({:?}): {e}", e.kind()))?.map(|a| a.to_string()).collect();
        encode(&addrs).map_err(|e| e.to_string())
      }
      "tcp_connect_loop" => {
        let (addr, count): (String, u32) = decode(payload).map_err(|e| e.to_string())?;
        for _ in 0..count {
          let _ = std::net::TcpStream::connect(&addr);
        }
        Ok(Vec::new())
      }
      "emit_otel_span" => {
        use cordis_package_sdk::wasi_cloud::tracing::{KeyValue, SpanKind, SpanStatus, outer_span_context, start_child_span};
        let (span_name, span_id): (String, String) = decode(payload).map_err(|e| e.to_string())?;
        let outer = outer_span_context();
        let mut guard = start_child_span(span_name, span_id);
        guard
          .set_kind(SpanKind::Client)
          .set_attribute("db.system", "sqlite")
          .set_attribute("msg", "hello \"world\"\nline2")
          .set_attribute_kv(KeyValue::bool("cache.hit", true))
          .set_attribute_kv(KeyValue::i64("rows", 7))
          .set_attribute_kv(KeyValue::from_json("tags", "[\"a\",\"b\"]"))
          .set_status(SpanStatus::Ok);
        guard.end();
        let valid = outer.is_valid();
        encode(&(outer.trace_id, outer.span_id, valid)).map_err(|e| e.to_string())
      }
      other => Err(format!("unknown method: {other}")),
    })?;
    on_dispose(|| {
      let _ = emit("e2e:disposed", &"ok");
    });
    Ok(())
  }
}
fn ensure(cond: bool, msg: &str) -> Result<(), String> {
  if cond { Ok(()) } else { Err(msg.to_owned()) }
}
fn exercise_all_sdk_rpc() -> Result<u32, String> {
  use cordis_package_sdk::fs::EntryType;
  use cordis_package_sdk::http::{HttpRequest, HttpStreamOpenRequest, HttpStreamRequestOpenRequest};
  use cordis_package_sdk::logger::LogEntry;
  use cordis_package_sdk::ssr::{FragmentBody, HeadElement, RenderFragmentRequest, RenderTemplateRequest, SlotProviderSource};
  use cordis_package_sdk::timer::{ConflictPolicy, NamedTimerKind, ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest};
  let mut calls = 0u32;
  rpc::fs::mkdir("/data/sub", true)?;
  calls += 1;
  rpc::fs::write_file("/data/sub/a.txt", b"hello-fs")?;
  calls += 1;
  let data = rpc::fs::read_file("/data/sub/a.txt")?;
  ensure(data == b"hello-fs", "fs.read_file mismatch")?;
  calls += 1;
  let st = rpc::fs::stat("/data/sub/a.txt")?;
  ensure(st.entry_type == EntryType::File && st.size == 8, "fs.stat mismatch")?;
  calls += 1;
  let entries = rpc::fs::read_dir("/data/sub")?;
  ensure(entries.len() == 1 && entries[0].name == "a.txt", "fs.read_dir mismatch")?;
  calls += 1;
  rpc::fs::rename("/data/sub/a.txt", "/data/sub/b.txt")?;
  calls += 1;
  rpc::fs::remove("/data/sub/b.txt", false, true)?;
  calls += 1;
  let http_resp = rpc::http::request(&HttpRequest::get("https://api.example.test/ping").header("x-sdk", "1"))?;
  ensure(http_resp.status == 200 && http_resp.body == b"pong", "http.request mismatch")?;
  calls += 1;
  let get_resp = rpc::http::get("https://api.example.test/get")?;
  ensure(get_resp.status == 200 && get_resp.body == b"pong", "http.get mismatch")?;
  let post_b = rpc::http::post_bytes("https://api.example.test/bytes", b"raw")?;
  ensure(post_b.status == 200 && post_b.body == b"raw", "http.post_bytes mismatch")?;
  let post_p = rpc::http::post_postcard("https://api.example.test/pc", &42u32)?;
  ensure(post_p.status == 200 && decode::<u32>(&post_p.body).map_err(|e| e.to_string())? == 42, "http.post_postcard mismatch")?;
  let s_open = rpc::http::stream_open(&HttpStreamOpenRequest::get("https://api.example.test/stream"))?;
  ensure(s_open.stream_id == 101 && s_open.status == 200, "http.stream_open mismatch")?;
  calls += 1;
  let s_read = rpc::http::stream_read(s_open.stream_id, Some(64))?;
  ensure(s_read.chunk == b"chunk-1" && s_read.eof, "http.stream_read mismatch")?;
  calls += 1;
  ensure(rpc::http::stream_close(s_open.stream_id)?, "http.stream_close mismatch")?;
  calls += 1;
  let req_sid = rpc::http::stream_request_open(&HttpStreamRequestOpenRequest {
    method: "POST".into(),
    url: "https://api.example.test/up".into(),
    headers: cordis_package_sdk::http::HttpHeaders::new(),
    timeout_ms: Some(1_000),
  })?;
  ensure(req_sid == 202, "http.stream_request_open mismatch")?;
  calls += 1;
  let written = rpc::http::stream_write(req_sid, b"part1")?;
  ensure(written == 5, "http.stream_write mismatch")?;
  calls += 1;
  let fin = rpc::http::stream_finish(req_sid)?;
  ensure(fin.stream_id == 202 && fin.status == 201, "http.stream_finish mismatch")?;
  calls += 1;
  let tid = rpc::timer::schedule(&ScheduleTimerRequest { delay_ms: 50, event_name: "t:one".into(), payload: b"p".to_vec(), repeat: false })?;
  ensure(tid == 1, "timer.schedule mismatch")?;
  calls += 1;
  ensure(rpc::timer::cancel(tid)?, "timer.cancel mismatch")?;
  calls += 1;
  let cid = rpc::timer::schedule_cron(&ScheduleCronRequest { expression: "0 * * * *".into(), utc_offset_secs: 0, event_name: "t:cron".into(), payload: Vec::new() })?;
  ensure(cid == 2, "timer.schedule_cron mismatch")?;
  calls += 1;
  let nid = rpc::timer::schedule_named(&ScheduleNamedTimerRequest {
    name: "nightly".into(),
    kind: NamedTimerKind::Interval { delay_ms: 1_000 },
    policy: ConflictPolicy::Replace,
    event_name: "t:named".into(),
    payload: b"n".to_vec(),
  })?;
  ensure(nid == 3, "timer.schedule_named mismatch")?;
  calls += 1;
  ensure(rpc::timer::pause_named("nightly")?, "timer.pause_named mismatch")?;
  calls += 1;
  ensure(rpc::timer::resume_named("nightly")?, "timer.resume_named mismatch")?;
  calls += 1;
  let info = rpc::timer::get_named("nightly")?.ok_or_else(|| "timer.get_named missing".to_owned())?;
  ensure(info.name == "nightly" && info.timer_id == 3 && !info.paused, "timer.get_named mismatch")?;
  calls += 1;
  let list = rpc::timer::list_named()?;
  ensure(list.len() == 1 && list[0].name == "nightly", "timer.list_named mismatch")?;
  calls += 1;
  ensure(rpc::timer::cancel_named("nightly")?, "timer.cancel_named mismatch")?;
  calls += 1;
  rpc::logger::log(&LogEntry::info("e2e", "sdk-rpc").field("k", "v"))?;
  calls += 1;
  rpc::logger::log(&LogEntry::trace("e2e", "sdk-rpc-trace").field("k1", "v1").fields([("k2", "v2")]))?;
  calls += 1;
  ensure(rpc::env::get("APP_ENV")?.as_deref() == Some("test"), "env.get mismatch")?;
  calls += 1;
  ensure(rpc::env::list()? == vec!["APP_ENV".to_owned()], "env.list mismatch")?;
  calls += 1;
  rpc::kv::set("s1", "a", b"va")?;
  calls += 1;
  rpc::kv::set_with_ttl("s1", "p:b", b"vb", 5_000)?;
  calls += 1;
  ensure(rpc::kv::get("s1", "a")?.as_deref() == Some(b"va".as_slice()), "kv.get mismatch")?;
  calls += 1;
  ensure(rpc::kv::exists("s1", "a")?, "kv.exists mismatch")?;
  calls += 1;
  ensure(rpc::kv::list_keys("s1")? == vec!["a".to_owned(), "p:b".to_owned()], "kv.list_keys mismatch")?;
  calls += 1;
  ensure(rpc::kv::list_keys_prefix("s1", "p:")? == vec!["p:b".to_owned()], "kv.list_keys_prefix mismatch")?;
  calls += 1;
  ensure(rpc::kv::increment("s1", "cnt", 5, Some(1_000))? == 5, "kv.increment mismatch")?;
  calls += 1;
  ensure(rpc::kv::delete("s1", "a")?, "kv.delete mismatch")?;
  calls += 1;
  ensure(rpc::variables::get("REGION")?.as_deref() == Some("us-west"), "variables.get mismatch")?;
  calls += 1;
  ensure(rpc::variables::list()? == vec!["REGION".to_owned()], "variables.list mismatch")?;
  calls += 1;
  let r1 = rpc::server::register_route("GET", "/hello", "ev.hello")?;
  ensure(r1 == 11, "server.register_route mismatch")?;
  calls += 1;
  let r2 = rpc::server::register_streaming_route("GET", "/stream", "ev.stream")?;
  ensure(r2 == 12, "server.register_streaming_route mismatch")?;
  calls += 1;
  ensure(rpc::server::unregister_route(r1)?, "server.unregister_route mismatch")?;
  calls += 1;
  let hid = rpc::ssr::register_head_hook("head.ev", 10)?;
  ensure(hid == 21, "ssr.register_head_hook mismatch")?;
  calls += 1;
  ensure(rpc::ssr::unregister_head_hook(hid)?, "ssr.unregister_head_hook mismatch")?;
  calls += 1;
  let sid1 = rpc::ssr::register_slot_provider("nav", SlotProviderSource::Text("<nav/>".into()), 1)?;
  ensure(sid1 == 31, "ssr.register_slot_provider(Text) mismatch")?;
  let sid2 = rpc::ssr::register_slot_provider("hero", SlotProviderSource::Event("ev.hero".into()), 2)?;
  ensure(sid2 == 32, "ssr.register_slot_provider(Event) mismatch")?;
  calls += 1;
  ensure(rpc::ssr::unregister_slot_provider(sid1)?, "ssr.unregister_slot_provider mismatch")?;
  calls += 1;
  let frag = rpc::ssr::render_fragment(&RenderFragmentRequest { fragment: "card".into(), path: "/p".into(), props: b"pr".to_vec() })?;
  ensure(frag.head == vec![HeadElement::Style("body{}".into())] && frag.body == FragmentBody::Text("card:/p".into()), "ssr.render_fragment mismatch")?;
  calls += 1;
  let tpl = rpc::ssr::render_template(&RenderTemplateRequest { template_id: "welcome".into(), props: b"tp".to_vec() })?;
  ensure(tpl.html == "<h1>welcome</h1>", "ssr.render_template mismatch")?;
  calls += 1;
  Ok(calls)
}
export_plugin!(E2eGuestPlugin);
