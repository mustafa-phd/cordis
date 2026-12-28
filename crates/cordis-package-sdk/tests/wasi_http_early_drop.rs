#![forbid(unsafe_code)]

#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod wasm32_wasip2_early_drop {
  use cordis_package_sdk::wasi_http::{HttpError, IncomingBodyStream, Request, Response, ResponseWriter, StreamingHttpHandler, StreamingRequest, send_streaming};

  struct EarlyDropIncomingHandler;

  impl StreamingHttpHandler for EarlyDropIncomingHandler {
    fn handle(mut request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      // Read at most one partial chunk and explicitly drop IncomingBodyStream before EOF
      // to exercise `IncomingBodyStream::drop` (child InputStream dropped before IncomingBody::finish).
      let first = request.body.next_chunk(4)?;
      assert!(first.as_ref().is_none_or(|c| c.len() <= 4));
      drop(request.body);
      response.send(Response::text("dropped-before-eof"))
    }
  }

  fn drop_outbound_stream_before_eof(req: &Request) -> Result<(), HttpError> {
    let mut resp = send_streaming(req)?;
    let _ = resp.next_chunk(4)?;
    drop(resp.body);
    Ok(())
  }

  #[test]
  fn incoming_body_stream_early_drop_compiles_and_needs_drop_on_wasm32_wasip2() {
    assert!(core::mem::needs_drop::<IncomingBodyStream>());
    let _handler_type = core::any::type_name::<EarlyDropIncomingHandler>();
    let _outbound_fn: fn(&Request) -> Result<(), HttpError> = drop_outbound_stream_before_eof;
  }
}

#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod native_early_drop {
  use cordis_package_sdk::wasi_http::{HttpError, HttpHeaders, IncomingBodyStream, Response, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};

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
  fn incoming_body_stream_early_drop_before_eof_succeeds() {
    let req = cordis_package_sdk::wasi_http::Request::post("/early-drop").body_text("hello-world-remaining");
    let resp = dispatch_streaming_handler::<EarlyDropIncomingHandler>(req).expect("early-drop handler should succeed");
    assert_eq!((resp.status_code(), resp.body_text().expect("utf8")), (200, "dropped-before-eof"));

    let mut trailers = HttpHeaders::new();
    trailers.append("x-checksum", "sha256:abc");
    let mut resp_stream = IncomingBodyStream::from_response_bytes(b"0123456789").with_trailers(trailers);
    assert_eq!(resp_stream.next_chunk(3).expect("partial chunk"), Some(b"012".to_vec()));
    assert!(matches!(resp_stream.trailers(), Err(HttpError::Transport(ref m)) if m.contains("EOF")));
    drop(resp_stream);
  }
}
