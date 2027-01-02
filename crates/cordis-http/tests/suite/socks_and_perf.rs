use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use cordis_http::{HttpError, HttpErrorCode, SseConfig, SseEvent, SseStream};
use futures_util::stream;

#[tokio::test]
async fn sse_cow_default_event_shared_arc_id_and_comment_limits() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let payload = b"\xEF\xBB\xBFid: shared-42\n: this is a comment\ndata: first\n\ndata: second\n\nevent: custom\ndata: third\n\n";
  // Split 1 byte at a time to verify partial BOM, CRLF/LF, and cursor framing.
  let chunks: Vec<Result<Bytes, HttpError>> = payload.iter().map(|&b| Ok(Bytes::copy_from_slice(&[b]))).collect();
  let mut sse = SseStream::new(Box::pin(stream::iter(chunks)));

  let ev1 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev1.event, Cow::Borrowed("message")));
  assert_eq!(ev1.data, "first");
  let id1 = ev1.id.as_ref().expect("id1").clone();
  assert_eq!(id1.as_ref(), "shared-42");

  let ev2 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev2.event, Cow::Borrowed("message")));
  assert_eq!(ev2.data, "second");
  let id2 = ev2.id.as_ref().expect("id2");
  assert!(Arc::ptr_eq(&id1, id2), "persistent SSE id should share Arc<str> without reallocating");

  let ev3 = sse.next_event().await.unwrap().unwrap();
  assert!(matches!(ev3.event, Cow::Owned(ref s) if s == "custom"));
  assert_eq!(ev3.data, "third");
  assert!(Arc::ptr_eq(&id1, ev3.id.as_ref().expect("id3")));
  assert!(sse.next_event().await.is_none());

  // Comment line exceeding max_line_bytes must still fail even with raw-byte comment short-circuiting.
  let long_comment = format!(":{}\ndata: ok\n\n", "x".repeat(200));
  let mut sse_lim = SseStream::with_config(Box::pin(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(long_comment))])), SseConfig::new().with_max_line_bytes(64));
  let err = sse_lim.next_event().await.unwrap().unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
  let _ = SseEvent { event: Cow::Borrowed("message"), data: String::new(), id: None, retry: None };
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn multi_chunk_and_multi_layer_decompression_inline_and_offload() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{CompressionEncoding, codec};
  use futures_util::StreamExt;

  // 1. Small 2-layer and 3-layer payloads run inline via decompress_bytes_layers and decompress_stream.
  let small = b"cordis-http multi-layer inline payload ".repeat(16);
  let gz_small = codec::compress_bytes(CompressionEncoding::Gzip, &small).unwrap();
  let gz_zstd_small = codec::compress_bytes(CompressionEncoding::Zstd, &gz_small).unwrap();
  let layers2 = vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd];
  let out2 = codec::decompress_bytes_layers(Bytes::from(gz_zstd_small.clone()), layers2.clone(), None, None).await.unwrap();
  assert_eq!(out2.as_ref(), small.as_slice());

  let mut s2 = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(gz_zstd_small))]), &layers2, None, None, std::convert::identity).unwrap();
  let mut collected = Vec::new();
  while let Some(chunk) = s2.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(collected, small);

  // 3-layer: gzip -> deflate -> br
  let d_small = codec::compress_bytes(CompressionEncoding::Deflate, &gz_small).unwrap();
  let br_small = codec::compress_bytes(CompressionEncoding::Br, &d_small).unwrap();
  let layers3 = vec![CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br];
  let out3 = codec::decompress_bytes_layers(Bytes::from(br_small), layers3, None, None).await.unwrap();
  assert_eq!(out3.as_ref(), small.as_slice());

  // 2. 256 KiB multi-chunk streams across all 4 encodings (4 KiB chunks).
  let big: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31 + (i >> 7)) & 0xff) as u8).collect();
  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Zstd] {
    let comp = codec::compress_bytes(enc, &big).unwrap();
    let chunks: Vec<Result<Bytes, HttpError>> = comp.chunks(4096).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
    let mut ds = codec::decompress_stream(stream::iter(chunks), &[enc], None, None, std::convert::identity).unwrap();
    let mut out = Vec::with_capacity(big.len());
    while let Some(item) = ds.next().await {
      out.extend_from_slice(&item.unwrap());
    }
    assert_eq!(out, big, "roundtrip mismatch for {enc:?}");

    // Truncated stream fails with DecodeError
    if comp.len() > 8 {
      let trunc = comp[..comp.len() / 2].to_vec();
      let mut ts = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(trunc))]), &[enc], None, None, std::convert::identity).unwrap();
      let mut saw_err = false;
      while let Some(item) = ts.next().await {
        if item.is_err() {
          saw_err = true;
          break;
        }
      }
      assert!(saw_err, "truncated {enc:?} should error");
    }

    // Over max_body fails with ResponseBodyTooLarge
    let mut lim = codec::decompress_stream(stream::iter(vec![Ok::<_, HttpError>(Bytes::from(comp))]), &[enc], Some(16 * 1024), None, std::convert::identity).unwrap();
    let mut err_code = None;
    while let Some(item) = lim.next().await {
      if let Err(e) = item {
        err_code = e.code();
        break;
      }
    }
    assert_eq!(err_code, Some(HttpErrorCode::ResponseBodyTooLarge), "max_body for {enc:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_socks_and_replay {
  use std::sync::{Arc, Mutex};

  use cordis_http::{HttpConfig, RedirectMode, RequestBody};

  use crate::common::{ok_text, redirect_resp, single_worker_http, spawn_http_sync};

  #[tokio::test]
  async fn lazy_header_replay_redirects_and_cross_origin_stripping() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let observed = Arc::new(Mutex::new(Vec::<(String, Option<String>, Option<String>, Option<String>)>::new()));
    let obs_target = Arc::clone(&observed);
    let target = spawn_http_sync(move |req| {
      obs_target.lock().unwrap().push((req.method.clone(), req.header("x-custom").map(str::to_owned), req.header("authorization").map(str::to_owned), req.header("content-type").map(str::to_owned)));
      ok_text("landed")
    })
    .await;
    let target_url_303 = target.url_for("/after-303");
    let target_url_307 = target.url_for("/after-307");
    let redir = spawn_http_sync(move |req| match req.path.as_str() {
      "/r303" => redirect_resp(303, &target_url_303),
      "/r307" => redirect_resp(307, &target_url_307),
      _ => ok_text("other"),
    })
    .await;

    let (ctx, http) = single_worker_http(HttpConfig::new().block_private_ips(false).header("x-base", "1"));
    // 303 cross-origin (different port): strips authorization and content-type, preserves x-custom
    let res1 = http
      .post(redir.url_for("/r303"))
      .header("x-custom", "overlay-val")
      .header("authorization", "Bearer secret")
      .body(RequestBody::text("payload"))
      .redirect(RedirectMode::Follow)
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(res1, "landed");

    // 307 cross-origin: strips authorization, preserves POST + content-type + x-custom
    let res2 = http
      .post(redir.url_for("/r307"))
      .header("x-custom", "overlay-val")
      .header("authorization", "Bearer secret")
      .body(RequestBody::text("payload"))
      .redirect(RedirectMode::Follow)
      .send()
      .await
      .unwrap()
      .text()
      .await
      .unwrap();
    assert_eq!(res2, "landed");

    {
      let recs = observed.lock().unwrap();
      assert_eq!(recs.len(), 2);
      assert_eq!(recs[0], ("GET".into(), Some("overlay-val".into()), None, None));
      assert_eq!(recs[1], ("POST".into(), Some("overlay-val".into()), None, Some("text/plain; charset=utf-8".into())));
    }
    ctx.fiber().dispose().await.unwrap();
  }
}
