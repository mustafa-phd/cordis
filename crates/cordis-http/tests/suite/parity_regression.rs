use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

use cordis_core::Context;
use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport, HttpVersion, HttpVersionPolicy, InformationalHook, InformationalResponse, RequestConfig};
use url::Url;

type SeqHandler = Arc<dyn Fn(usize, &FetchInit) -> HttpResponse + Send + Sync>;

struct SequenceTransport {
  calls: Arc<AtomicUsize>,
  handler: SeqHandler,
}

impl HttpTransport for SequenceTransport {
  fn fetch(&self, _url: Url, init: FetchInit) -> FetchFuture {
    let n = self.calls.fetch_add(1, Ordering::SeqCst);
    let resp = (self.handler)(n, &init);
    Box::pin(std::future::ready(Ok(resp)))
  }
}

#[tokio::test]
async fn fast_overlay_validates_http2_options() {
  let ctx = Context::new();
  let calls = Arc::new(AtomicUsize::new(0));
  let transport = Arc::new(SequenceTransport { calls: Arc::clone(&calls), handler: Arc::new(|_, _| HttpResponse::new(200, "OK", "ok")) });
  let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

  // Invalid http2_max_frame_size (< 16384) on custom transport overlay.
  let err = http.request("https://example.test/x", RequestConfig::default().http2_max_frame_size(1024)).await.unwrap_err();
  assert!(err.to_string().contains("http2_max_frame_size"), "unexpected error: {err}");
  assert_eq!(calls.load(Ordering::SeqCst), 0);

  // Invalid http2_max_frame_size on data: URL overlay.
  let err_data = http.request("data:text/plain,hello", RequestConfig::default().http2_max_frame_size(1024)).await.unwrap_err();
  assert!(err_data.to_string().contains("http2_max_frame_size"), "unexpected error: {err_data}");

  // Invalid http2_initial_stream_window_size (> 0x7fff_ffff).
  let err_win = http.request("https://example.test/y", RequestConfig::default().http2_initial_stream_window_size(u32::MAX)).await.unwrap_err();
  assert!(err_win.to_string().contains("http2_initial_stream_window_size"), "unexpected error: {err_win}");
  assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn response_text_decodes_charsets_and_boms() {
  // Windows-1252 (Euro sign 0x80, smart quotes 0x93/0x94, é 0xE9)
  let r_1252 = HttpResponse::new(200, "OK", vec![0x80, b' ', 0x93, b'c', b'a', b'f', 0xE9, 0x94]).with_header("content-type", "text/plain; charset=windows-1252");
  assert_eq!(r_1252.text().await.unwrap(), "€ \u{201C}café\u{201D}");

  // Quoted ISO-8859-1 (WHATWG maps to Windows-1252)
  let r_latin1 = HttpResponse::new(200, "OK", vec![b'c', b'a', b'f', 0xE9]).with_header("content-type", "text/html; version=1; Charset=\"ISO-8859-1\"");
  assert_eq!(r_latin1.text().await.unwrap(), "café");

  // ISO-8859-15 (0xA4 = €, 0xBC = Œ)
  let r_15 = HttpResponse::new(200, "OK", vec![0xA4, b' ', 0xBC]).with_header("content-type", "text/plain; charset=iso-8859-15");
  assert_eq!(r_15.text().await.unwrap(), "€ Œ");

  // ISO-8859-2 (0xB1 = ą, 0xE6 = ć)
  let r_2 = HttpResponse::new(200, "OK", vec![0xB1, 0xE6]).with_header("content-type", "text/plain; charset=iso-8859-2");
  assert_eq!(r_2.text().await.unwrap(), "ąć");

  // Windows-1251 ("Привет")
  let r_1251 = HttpResponse::new(200, "OK", vec![0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2]).with_header("content-type", "text/plain; charset=windows-1251");
  assert_eq!(r_1251.text().await.unwrap(), "Привет");

  // UTF-16LE & UTF-16BE without BOM
  let utf16le: Vec<u8> = "hi€".encode_utf16().flat_map(u16::to_le_bytes).collect();
  let r_16le = HttpResponse::new(200, "OK", utf16le).with_header("content-type", "text/plain; charset=utf-16le");
  assert_eq!(r_16le.text().await.unwrap(), "hi€");

  let utf16be: Vec<u8> = "hi€".encode_utf16().flat_map(u16::to_be_bytes).collect();
  let r_16be = HttpResponse::new(200, "OK", utf16be).with_header("content-type", "text/plain; charset=utf-16be");
  assert_eq!(r_16be.text().await.unwrap(), "hi€");

  // UTF-8 BOM stripped, UTF-16LE BOM overrides missing charset
  let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
  utf8_bom.extend_from_slice("café".as_bytes());
  assert_eq!(HttpResponse::new(200, "OK", utf8_bom).text().await.unwrap(), "café");

  let mut utf16le_bom = vec![0xFF, 0xFE];
  utf16le_bom.extend("ok€".encode_utf16().flat_map(u16::to_le_bytes));
  assert_eq!(HttpResponse::new(200, "OK", utf16le_bom).text().await.unwrap(), "ok€");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn on_informational_delivers_h2_103_early_hints() {
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  fn write_h2_frame(dst: &mut Vec<u8>, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    dst.push(((len >> 16) & 0xFF) as u8);
    dst.push(((len >> 8) & 0xFF) as u8);
    dst.push((len & 0xFF) as u8);
    dst.push(ftype);
    dst.push(flags);
    dst.extend_from_slice(&(stream_id & 0x7FFF_FFFF).to_be_bytes());
    dst.extend_from_slice(payload);
  }

  fn encode_hpack_literal_indexed_name(dst: &mut Vec<u8>, name_idx: u8, value: &[u8], incremental: bool) {
    assert!(name_idx < 63);
    if incremental {
      dst.push(0x40 | name_idx);
    } else {
      dst.push(name_idx & 0x0F);
    }
    assert!(value.len() < 127);
    dst.push(value.len() as u8);
    dst.extend_from_slice(value);
  }

  fn encode_hpack_literal_new_name(dst: &mut Vec<u8>, name: &[u8], value: &[u8], incremental: bool) {
    dst.push(if incremental { 0x40 } else { 0x00 });
    assert!(name.len() < 127 && value.len() < 127);
    dst.push(name.len() as u8);
    dst.extend_from_slice(name);
    dst.push(value.len() as u8);
    dst.extend_from_slice(value);
  }

  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
  let port = listener.local_addr().unwrap().port();
  let seen_103 = Arc::new(Notify::new());
  let seen_103_srv = Arc::clone(&seen_103);

  let server = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    // Read H2 client connection preface (24 bytes).
    let mut preface = [0u8; 24];
    sock.read_exact(&mut preface).await.expect("read h2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

    // Send server SETTINGS (empty).
    let mut out = Vec::new();
    write_h2_frame(&mut out, 0x04, 0x00, 0, &[]);
    sock.write_all(&out).await.expect("write server settings");

    // Read frames until we receive the client's HEADERS frame for stream 1.
    let mut req_stream_id = 0u32;
    while req_stream_id == 0 {
      let mut hdr = [0u8; 9];
      sock.read_exact(&mut hdr).await.expect("read client frame hdr");
      let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
      let ftype = hdr[3];
      let flags = hdr[4];
      let sid = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
      let mut payload = vec![0u8; len];
      if len > 0 {
        sock.read_exact(&mut payload).await.expect("read client frame payload");
      }
      if ftype == 0x04 && (flags & 0x01) == 0 {
        // ACK client SETTINGS.
        let mut ack = Vec::new();
        write_h2_frame(&mut ack, 0x04, 0x01, 0, &[]);
        sock.write_all(&ack).await.expect("write settings ack");
      } else if ftype == 0x01 && sid != 0 {
        req_stream_id = sid;
      }
    }

    // Send 103 Early Hints HEADERS frame (END_HEADERS = 0x04, no END_STREAM).
    // Uses incremental indexing (dynamic table) + static index 45 (`link`) + custom header `x-hint`.
    let mut h103 = Vec::new();
    encode_hpack_literal_indexed_name(&mut h103, 8, b"103", false); // :status (static 8)
    encode_hpack_literal_indexed_name(&mut h103, 45, b"</app.css>; rel=preload; as=style", true); // link (static 45)
    encode_hpack_literal_new_name(&mut h103, b"x-hint", b"h2-ok", true);
    let mut f103 = Vec::new();
    write_h2_frame(&mut f103, 0x01, 0x04, req_stream_id, &h103);
    sock.write_all(&f103).await.expect("write 103");
    sock.flush().await.expect("flush 103");

    // Prove on_informational fires BEFORE the final 200 response is sent!
    seen_103_srv.notified().await;

    // Send final 200 OK HEADERS (indexed static 8 = `:status: 200`) + DATA with END_STREAM.
    let mut f200 = Vec::new();
    write_h2_frame(&mut f200, 0x01, 0x04, req_stream_id, &[0x88]);
    write_h2_frame(&mut f200, 0x00, 0x01, req_stream_id, b"h2-final");
    sock.write_all(&f200).await.expect("write 200");
    sock.flush().await.expect("flush 200");
  });

  let (_ctx, http) = crate::common::single_worker_http(HttpConfig { http_version: Some(HttpVersionPolicy::Http2PriorKnowledge), ..HttpConfig::default() });
  let frames: Arc<Mutex<Vec<InformationalResponse>>> = Arc::new(Mutex::new(Vec::new()));
  let frames_cb = Arc::clone(&frames);
  let seen_103_cb = Arc::clone(&seen_103);
  let hook: InformationalHook = Arc::new(move |info: &InformationalResponse| {
    frames_cb.lock().unwrap().push(info.clone());
    if info.status == 103 {
      seen_103_cb.notify_one();
    }
  });

  let resp = http.get(format!("http://127.0.0.1:{port}/h2-hints")).on_informational(hook).send().await.expect("h2 request ok");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.text().await.expect("h2 body"), "h2-final");
  server.await.expect("h2 server");

  let got = frames.lock().unwrap().clone();
  assert_eq!(got.len(), 1);
  assert_eq!(got[0].status, 103);
  assert_eq!(got[0].status_text.as_ref(), "Early Hints");
  assert_eq!(got[0].version, HttpVersion::Http2);
  assert_eq!(got[0].headers.get("link"), Some("</app.css>; rel=preload; as=style"));
  assert_eq!(got[0].headers.get("x-hint"), Some("h2-ok"));
}
