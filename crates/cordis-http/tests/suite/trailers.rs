use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_http::{HttpConfig, HttpError, HttpHeaders, RequestBody, RequestConfig, ready_trailers};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::common::single_worker_http;

async fn read_h1_request_with_trailers(sock: &mut TcpStream) -> (String, Vec<u8>, Vec<(String, String)>) {
  let mut raw = Vec::new();
  let mut buf = [0u8; 4096];
  let head_end = loop {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos + 4;
    }
    let n = sock.read(&mut buf).await.expect("read h1 headers");
    assert!(n > 0, "eof before headers");
    raw.extend_from_slice(&buf[..n]);
  };
  let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
  let mut rest = raw[head_end..].to_vec();
  let mut body = Vec::new();
  let mut trailers = Vec::new();
  if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
    loop {
      let line_end = loop {
        if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
          break pos;
        }
        let n = sock.read(&mut buf).await.expect("read chunk size");
        assert!(n > 0, "eof before chunk size");
        rest.extend_from_slice(&buf[..n]);
      };
      let sz_str = std::str::from_utf8(&rest[..line_end]).expect("utf8 chunk size").split(';').next().unwrap().trim();
      let sz = usize::from_str_radix(sz_str, 16).expect("hex chunk size");
      rest.drain(..line_end + 2);
      if sz == 0 {
        break;
      }
      while rest.len() < sz + 2 {
        let n = sock.read(&mut buf).await.expect("read chunk data");
        assert!(n > 0, "eof in chunk data");
        rest.extend_from_slice(&buf[..n]);
      }
      body.extend_from_slice(&rest[..sz]);
      assert_eq!(&rest[sz..sz + 2], b"\r\n");
      rest.drain(..sz + 2);
    }
    loop {
      let line_end = loop {
        if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
          break pos;
        }
        let n = sock.read(&mut buf).await.expect("read trailer line");
        assert!(n > 0, "eof before trailer terminator");
        rest.extend_from_slice(&buf[..n]);
      };
      if line_end == 0 {
        rest.drain(..2);
        break;
      }
      let line = std::str::from_utf8(&rest[..line_end]).expect("utf8 trailer line").to_owned();
      rest.drain(..line_end + 2);
      if let Some((k, v)) = line.split_once(':') {
        trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
      }
    }
  }
  (head, body, trailers)
}

#[tokio::test]
async fn http1_chunked_request_and_response_trailers_roundtrip() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 trailer server");
  let port = listener.local_addr().unwrap().port();
  let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, Vec<(String, String)>)>();
  let server_task = tokio::spawn(async move {
    for idx in 0..3usize {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let (head, body, trailers) = read_h1_request_with_trailers(&mut sock).await;
      assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "expected chunked request: {head}");
      req_tx.send((body, trailers)).unwrap();
      let payload = format!("reply-{idx}");
      let resp =
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\nX-Resp-Idx: {idx}\r\nX-Multi: first\r\nX-Multi: second\r\n\r\n", payload.len());
      sock.write_all(resp.as_bytes()).await.expect("write h1 chunked response");
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{port}/trailers");

  // 1. Streaming body + async trailers resolved after chunks complete.
  let (tr_tx, tr_rx) = oneshot::channel::<Result<Option<HttpHeaders>, HttpError>>();
  let body_stream = stream::unfold((0u8, Some(tr_tx)), |(step, mut tx)| async move {
    match step {
      0 => Some((Ok(Bytes::from_static(b"chunk-one-")), (1, tx))),
      1 => {
        if let Some(sender) = tx.take() {
          let mut h = HttpHeaders::new();
          h.append("x-req-stream", "stream-val");
          h.append("x-digest", "sha256=abc123");
          let _ = sender.send(Ok(Some(h)));
        }
        Some((Ok(Bytes::from_static(b"chunk-two")), (2, None)))
      }
      _ => None,
    }
  });
  let cfg = RequestConfig::new().method("POST").body(RequestBody::stream_with_trailers(Box::pin(body_stream), None, Box::pin(async move { tr_rx.await.unwrap() })));
  let resp = http.request(&url, cfg).await.expect("streaming trailer request");
  assert_eq!(resp.status, 200);
  assert!(resp.headers.get("x-cordis-internal-trailer-id").is_none(), "internal correlation header must not leak");
  let resp_tr_fut = resp.take_trailers_receiver().expect("h1 chunked response should expose trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-0");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("0"));
  assert_eq!(resp_tr.get_all("x-multi"), vec!["first", "second"]);

  // 2. Buffered body + ready trailers.
  let mut buf_tr = HttpHeaders::new();
  buf_tr.append("x-req-buf", "buffered-ok");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::bytes(b"buffered-payload".to_vec()).with_trailers(ready_trailers(Some(buf_tr))));
  let resp = http.request(&url, cfg).await.expect("buffered trailer request");
  let resp_tr_fut = resp.take_trailers_receiver().expect("trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-1");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("1"));

  // 3. Empty body + ready trailers.
  let mut empty_tr = HttpHeaders::new();
  empty_tr.append("x-empty-req", "only-trailer");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::Empty.with_trailers(ready_trailers(Some(empty_tr))));
  let resp = http.request(&url, cfg).await.expect("empty body trailer request");
  let resp_tr_fut = resp.take_trailers_receiver().expect("trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-2");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("2"));

  server_task.await.expect("server task");
  let mut rx = req_rx;
  let (b0, mut t0) = rx.recv().await.unwrap();
  t0.sort();
  assert_eq!((b0, t0), (b"chunk-one-chunk-two".to_vec(), vec![("x-digest".into(), "sha256=abc123".into()), ("x-req-stream".into(), "stream-val".into())]));
  assert_eq!(rx.recv().await.unwrap(), (b"buffered-payload".to_vec(), vec![("x-req-buf".into(), "buffered-ok".into())]));
  assert_eq!(rx.recv().await.unwrap(), (Vec::new(), vec![("x-empty-req".into(), "only-trailer".into())]));
}

#[tokio::test]
async fn http1_keepalive_chunked_response_trailers_no_cross_request_leak() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind keepalive server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);
  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    accepts_srv.fetch_add(1, Ordering::Relaxed);
    for idx in 0..2usize {
      let _ = read_h1_request_with_trailers(&mut sock).await;
      let body = format!("ka-{idx}");
      let resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\nX-Seq: {idx}\r\n\r\n", body.len());
      sock.write_all(resp.as_bytes()).await.expect("write ka resp");
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{port}/ka");
  for idx in 0..2usize {
    let resp = http.get(&url).send().await.expect("ka get");
    let tr_fut = resp.take_trailers_receiver().expect("ka trailers receiver");
    assert_eq!(resp.text().await.expect("ka body"), format!("ka-{idx}"));
    let tr = tr_fut.await.expect("ka tr ok").expect("ka tr some");
    assert_eq!(tr.get("x-seq"), Some(idx.to_string().as_str()));
  }
  assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected pooled keep-alive reuse");
  server_task.await.expect("server task");
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn http1_gzip_chunked_response_preserves_trailers_across_decompression() {
  use flate2::Compression;
  use flate2::write::GzEncoder;
  use std::io::Write;

  let mut enc = GzEncoder::new(Vec::new(), Compression::default());
  enc.write_all(b"compressed-payload-with-trailers").unwrap();
  let gz = enc.finish().unwrap();

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gz server");
  let port = listener.local_addr().unwrap().port();
  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n", gz.len()).into_bytes();
    wire.extend_from_slice(&gz);
    wire.extend_from_slice(b"\r\n0\r\nX-Compressed-Trailer: intact\r\n\r\n");
    sock.write_all(&wire).await.expect("write gz resp");
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http.get(format!("http://127.0.0.1:{port}/gz")).send().await.expect("gz get");
  let tr_fut = resp.take_trailers_receiver().expect("gz trailers receiver");
  assert_eq!(resp.text().await.expect("decompressed body"), "compressed-payload-with-trailers");
  let tr = tr_fut.await.expect("gz tr ok").expect("gz tr some");
  assert_eq!(tr.get("x-compressed-trailer"), Some("intact"));
  server_task.await.expect("server task");
}

fn h2_encode_int(dst: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, value: usize) {
  let max_prefix = (1usize << prefix_bits) - 1;
  if value < max_prefix {
    dst.push(prefix_mask | (value as u8));
  } else {
    dst.push(prefix_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      dst.push(((rem & 0x7F) as u8) | 0x80);
      rem >>= 7;
    }
    dst.push(rem as u8);
  }
}

fn h2_encode_literal_headers(headers: &[(&str, &str)]) -> Vec<u8> {
  let mut out = Vec::new();
  for (k, v) in headers {
    out.push(0x00);
    h2_encode_int(&mut out, 7, 0x00, k.len());
    out.extend_from_slice(k.as_bytes());
    h2_encode_int(&mut out, 7, 0x00, v.len());
    out.extend_from_slice(v.as_bytes());
  }
  out
}

fn h2_decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> usize {
  let max_prefix = (1usize << prefix_bits) - 1;
  let first = (buf[*pos] as usize) & max_prefix;
  *pos += 1;
  if first < max_prefix {
    return first;
  }
  let mut m = 0u32;
  let mut val = first;
  loop {
    let b = buf[*pos] as usize;
    *pos += 1;
    val += (b & 0x7F) << m;
    if (b & 0x80) == 0 {
      break;
    }
    m += 7;
  }
  val
}

fn h2_decode_literal_block(block: &[u8]) -> Vec<(String, String)> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  while pos < block.len() {
    assert_eq!(block[pos], 0x00, "expected literal without indexing new name");
    pos += 1;
    assert_eq!(block[pos] & 0x80, 0, "expected non-huffman name");
    let nlen = h2_decode_int(block, &mut pos, 7);
    let name = std::str::from_utf8(&block[pos..pos + nlen]).unwrap().to_owned();
    pos += nlen;
    assert_eq!(block[pos] & 0x80, 0, "expected non-huffman value");
    let vlen = h2_decode_int(block, &mut pos, 7);
    let val = std::str::from_utf8(&block[pos..pos + vlen]).unwrap().to_owned();
    pos += vlen;
    out.push((name, val));
  }
  out
}

async fn write_h2_frame(sock: &mut TcpStream, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
  let len = payload.len();
  let hdr = [
    ((len >> 16) & 0xFF) as u8,
    ((len >> 8) & 0xFF) as u8,
    (len & 0xFF) as u8,
    ftype,
    flags,
    ((stream_id >> 24) & 0x7F) as u8,
    ((stream_id >> 16) & 0xFF) as u8,
    ((stream_id >> 8) & 0xFF) as u8,
    (stream_id & 0xFF) as u8,
  ];
  sock.write_all(&hdr).await.unwrap();
  if !payload.is_empty() {
    sock.write_all(payload).await.unwrap();
  }
}

async fn read_h2_frame(sock: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
  let mut hdr = [0u8; 9];
  sock.read_exact(&mut hdr).await.unwrap();
  let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
  let ftype = hdr[3];
  let flags = hdr[4];
  let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
  let mut payload = vec![0u8; len];
  if len > 0 {
    sock.read_exact(&mut payload).await.unwrap();
  }
  (ftype, flags, stream_id, payload)
}

#[tokio::test]
async fn http2_prior_knowledge_request_and_response_trailers_roundtrip() {
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2c server");
  let port = listener.local_addr().unwrap().port();
  let (captured_tx, captured_rx) = oneshot::channel::<(Vec<u8>, Vec<(String, String)>)>();

  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept h2c");
    let mut preface = [0u8; 24];
    sock.read_exact(&mut preface).await.expect("read h2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // Send server empty SETTINGS frame.
    write_h2_frame(&mut sock, 0x04, 0x00, 0, &[]).await;

    let mut req_stream_id = 0u32;
    let mut seen_req_headers = false;
    let mut req_body = Vec::new();
    let mut req_trailer_block = Vec::new();
    loop {
      let (ftype, flags, sid, payload) = read_h2_frame(&mut sock).await;
      match ftype {
        0x04 => {
          // SETTINGS: ACK if not already ACK.
          if (flags & 0x01) == 0 {
            write_h2_frame(&mut sock, 0x04, 0x01, 0, &[]).await;
          }
        }
        0x01 => {
          // HEADERS
          req_stream_id = sid;
          if !seen_req_headers {
            seen_req_headers = true;
          } else {
            req_trailer_block.extend_from_slice(&payload);
            if (flags & 0x01) != 0 {
              break;
            }
          }
        }
        0x09 => {
          // CONTINUATION
          req_trailer_block.extend_from_slice(&payload);
          if (flags & 0x04) != 0 {
            break;
          }
        }
        0x00 => {
          // DATA
          req_body.extend_from_slice(&payload);
          assert_eq!(flags & 0x01, 0, "DATA frame must not carry END_STREAM when trailers follow");
        }
        _ => {}
      }
    }

    let req_trailers = h2_decode_literal_block(&req_trailer_block);
    let _ = captured_tx.send((req_body, req_trailers));

    // Send HTTP/2 response: HEADERS (:status 200), DATA ("h2-reply"), trailer HEADERS (END_STREAM|END_HEADERS).
    write_h2_frame(&mut sock, 0x01, 0x04, req_stream_id, &[0x88]).await;
    write_h2_frame(&mut sock, 0x00, 0x00, req_stream_id, b"h2-reply").await;
    let resp_tr_block = h2_encode_literal_headers(&[("x-h2-resp-trailer", "beta"), ("x-h2-verify", "ok")]);
    write_h2_frame(&mut sock, 0x01, 0x05, req_stream_id, &resp_tr_block).await;
    // Wait until client closes cleanly.
    let mut drain = [0u8; 64];
    let _ = sock.read(&mut drain).await;
  });

  let (_ctx, http) = single_worker_http(HttpConfig::new().http2_prior_knowledge());
  let mut req_tr = HttpHeaders::new();
  req_tr.append("x-h2-req-trailer", "alpha");
  req_tr.append("x-h2-digest", "sha256=deadbeef");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::bytes(b"hello-h2-body".to_vec()).with_trailers(ready_trailers(Some(req_tr))));
  let resp = http.request(&format!("http://127.0.0.1:{port}/h2-trailers"), cfg).await.expect("h2c trailer request");
  assert_eq!(resp.status, 200);
  let resp_tr_fut = resp.take_trailers_receiver().expect("h2 response trailers receiver");
  assert_eq!(resp.text().await.expect("h2 resp body"), "h2-reply");
  let resp_tr = resp_tr_fut.await.expect("h2 resp trailers ok").expect("h2 resp trailers some");
  assert_eq!(resp_tr.get("x-h2-resp-trailer"), Some("beta"));
  assert_eq!(resp_tr.get("x-h2-verify"), Some("ok"));

  let (captured_body, mut captured_trailers) = captured_rx.await.expect("captured h2 request");
  captured_trailers.sort();
  assert_eq!(captured_body, b"hello-h2-body");
  assert_eq!(captured_trailers, vec![("x-h2-digest".into(), "sha256=deadbeef".into()), ("x-h2-req-trailer".into(), "alpha".into())]);
  server_task.abort();
}
