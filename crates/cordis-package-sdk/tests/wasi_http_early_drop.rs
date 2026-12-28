//! Native stub tests for `IncomingBodyStream` early-drop handle ordering.
//!
//! This test exercises the non-`wasm32` in-memory `IncomingBodyStream` stub
//! (and its `with_drop_trace` hook) to verify child-stream-before-parent-body
//! drop ordering on host builds. Real `wasm32-wasip2` component drop-order
//! testing against Wasmtime lives in `crates/cordis-package-wasm/tests/`.
#![forbid(unsafe_code)]
#![cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]

use cordis_package_sdk::wasi_http::{HttpError, HttpHeaders, IncomingBodyStream, Request, Response, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};
use std::{cell::RefCell, rc::Rc};

struct EarlyDropIncomingHandler;

impl StreamingHttpHandler for EarlyDropIncomingHandler {
  fn handle(mut request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
    let first = request.body.next_chunk(4)?;
    assert_eq!(first.as_deref(), Some(b"hell".as_slice()));
    assert!(matches!(request.body.trailers(), Err(HttpError::Transport(ref m)) if m.contains("EOF")));
    drop(request.body);
    response.send(Response::text("dropped-before-eof"))
  }
}

#[test]
fn incoming_body_stream_early_drop_drops_child_stream_before_parent_body() {
  let req = Request::post("/early-drop").body_text("hello-world-remaining");
  let resp = dispatch_streaming_handler::<EarlyDropIncomingHandler>(req).expect("early-drop handler should succeed");
  assert_eq!((resp.status_code(), resp.body_text().expect("utf8")), (200, "dropped-before-eof"));

  // Early drop before EOF must drop the child stream before finishing/dropping the parent body.
  let early_trace = Rc::new(RefCell::new(Vec::new()));
  let mut trailers = HttpHeaders::new();
  trailers.append("x-checksum", "sha256:abc");
  let mut resp_stream = IncomingBodyStream::from_response_bytes(b"0123456789").with_trailers(trailers.clone()).with_drop_trace(Rc::clone(&early_trace));
  assert_eq!(resp_stream.next_chunk(3).expect("partial chunk"), Some(b"012".to_vec()));
  assert!(early_trace.borrow().is_empty(), "handles must remain open while stream is active");
  assert!(matches!(resp_stream.trailers(), Err(HttpError::Transport(ref m)) if m.contains("EOF")));
  drop(resp_stream);
  assert_eq!(&*early_trace.borrow(), &["stream", "body"]);

  // Full read to EOF closes child stream before parent body once, with no double-drop on Drop.
  let eof_trace = Rc::new(RefCell::new(Vec::new()));
  let mut req_stream = IncomingBodyStream::from_request_bytes(b"abc").with_trailers(trailers).with_drop_trace(Rc::clone(&eof_trace));
  assert_eq!(req_stream.next_chunk(16).expect("full chunk"), Some(b"abc".to_vec()));
  assert_eq!(req_stream.next_chunk(16).expect("eof"), None);
  assert_eq!(&*eof_trace.borrow(), &["stream", "body"]);
  assert_eq!(req_stream.trailers().expect("trailers").and_then(|t| t.get("x-checksum").map(String::from)).as_deref(), Some("sha256:abc"));
  drop(req_stream);
  assert_eq!(&*eof_trace.borrow(), &["stream", "body"]);
}
