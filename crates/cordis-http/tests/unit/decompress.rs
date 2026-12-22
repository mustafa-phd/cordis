use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
use futures_util::{StreamExt, stream};
use tokio::sync::Notify;

use cordis_http::body::BoxByteStream;
use cordis_http::config::HttpHeaders;
use cordis_http::decompress::*;
use cordis_http::error::{HttpError, HttpErrorCode};

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn raw_deflate_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
        enc.write_all(data).unwrap();
    }
    out
}

fn one_byte_chunks(data: Vec<u8>) -> BoxByteStream {
    Box::pin(stream::iter(
        data.into_iter().map(|b| Ok(Bytes::copy_from_slice(&[b]))),
    ))
}

#[test]
fn parse_content_encodings_handles_reverse_order_identity_and_limits() {
    let mut h = HttpHeaders::new();
    assert_eq!(parse_content_encodings(&h), ParsedEncodings::None);

    h.set("content-encoding", "identity");
    assert_eq!(parse_content_encodings(&h), ParsedEncodings::None);

    h.set("content-encoding", "GZIP, br");
    assert_eq!(
        parse_content_encodings(&h),
        ParsedEncodings::Layers(vec![ContentEncoding::Brotli, ContentEncoding::Gzip])
    );

    h.set("content-encoding", "x-gzip");
    h.append("content-encoding", "deflate");
    assert_eq!(
        parse_content_encodings(&h),
        ParsedEncodings::Layers(vec![ContentEncoding::Deflate, ContentEncoding::Gzip])
    );

    h.set("content-encoding", "gzip, deflate, br, gzip");
    assert!(matches!(
        parse_content_encodings(&h),
        ParsedEncodings::Layers(ref l) if l.len() == 4
    ));

    h.set("content-encoding", "gzip, deflate, br, gzip, br");
    assert_eq!(
        parse_content_encodings(&h),
        ParsedEncodings::TooManyLayers(5)
    );

    h.set("content-encoding", "zstd");
    assert_eq!(parse_content_encodings(&h), ParsedEncodings::Unsupported);
}

#[tokio::test]
async fn streaming_decompress_all_codecs_and_stacked_one_byte_at_a_time() {
    let payload = b"hello cordis-http streaming decompression across 1-byte chunks! ".repeat(8);

    // gzip
    let gz = gzip_bytes(&payload);
    let mut s = DecompressStream::new(
        one_byte_chunks(gz),
        &[ContentEncoding::Gzip],
        Some(1024 * 1024),
        Some(100),
    );
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, payload);

    // zlib deflate (RFC 1950)
    let zl = zlib_bytes(&payload);
    let mut s = DecompressStream::new(
        one_byte_chunks(zl),
        &[ContentEncoding::Deflate],
        Some(1024 * 1024),
        Some(100),
    );
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, payload);

    // raw deflate (RFC 1951 fallback)
    let raw = raw_deflate_bytes(&payload);
    let mut s = DecompressStream::new(
        one_byte_chunks(raw),
        &[ContentEncoding::Deflate],
        Some(1024 * 1024),
        Some(100),
    );
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, payload);

    // brotli
    let br = brotli_bytes(&payload);
    let mut s = DecompressStream::new(
        one_byte_chunks(br),
        &[ContentEncoding::Brotli],
        Some(1024 * 1024),
        Some(100),
    );
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, payload);

    // stacked: Content-Encoding: gzip, br -> decode br first, then gzip
    let stacked = brotli_bytes(&gzip_bytes(&payload));
    let mut s = DecompressStream::new(
        one_byte_chunks(stacked),
        &[ContentEncoding::Brotli, ContentEncoding::Gzip],
        Some(1024 * 1024),
        Some(100),
    );
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, payload);
}

#[tokio::test]
async fn zip_bomb_aborts_on_max_body_bytes_and_ratio_cap() {
    // 256 KiB of zeros compresses to ~300 bytes in gzip (~850x ratio).
    let bomb = gzip_bytes(&vec![0u8; 256 * 1024]);

    // 1. Fails fast on max_body_bytes (both inline and offloaded).
    for threshold in [usize::MAX, 0] {
        let bomb_for_size = bomb.clone();
        let mut s = DecompressStream::with_offload_threshold(
            Box::pin(stream::once(async move { Ok(Bytes::from(bomb_for_size)) })),
            &[ContentEncoding::Gzip],
            Some(32 * 1024),
            None,
            threshold,
            None,
        );
        let mut err = None;
        while let Some(item) = s.next().await {
            if let Err(e) = item {
                err = Some(e);
                break;
            }
        }
        let err = err.expect("expected max_body_bytes decode error");
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }

    // 2. Fails fast on max_decompression_ratio (both inline and offloaded).
    for threshold in [usize::MAX, 0] {
        let bomb_for_ratio = bomb.clone();
        let mut s = DecompressStream::with_offload_threshold(
            Box::pin(stream::once(async move { Ok(Bytes::from(bomb_for_ratio)) })),
            &[ContentEncoding::Gzip],
            Some(10 * 1024 * 1024),
            Some(50),
            threshold,
            None,
        );
        let mut err = None;
        while let Some(item) = s.next().await {
            if let Err(e) = item {
                err = Some(e);
                break;
            }
        }
        let err = err.expect("expected ratio cap decode error");
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }
}

#[tokio::test]
async fn offload_threshold_keeps_small_payloads_inline_and_promotes_large_streams() {
    // Small payload stays inline.
    let small = b"small inline payload".to_vec();
    let gz_small = gzip_bytes(&small);
    let mut s = DecompressStream::with_offload_threshold(
        Box::pin(stream::once(async move { Ok(Bytes::from(gz_small)) })),
        &[ContentEncoding::Gzip],
        Some(1024 * 1024),
        Some(100),
        DEFAULT_OFFLOAD_THRESHOLD_BYTES,
        None,
    );
    let first = s.next().await.unwrap().unwrap();
    assert_eq!(first.as_ref(), small.as_slice());
    assert!(!s.is_offloaded());
    assert!(s.next().await.is_none());

    // Stacked large payload with realistic compressibility promotes mid-stream and decodes identically.
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let large: Vec<u8> = (0..(96 * 1024))
        .map(|i| {
            if i % 8 == 0 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 56) as u8
            } else {
                b'a' + ((i ^ (state as usize)) % 26) as u8
            }
        })
        .collect();
    let stacked = brotli_bytes(&gzip_bytes(&large));
    let chunks: Vec<Result<Bytes, HttpError>> = stacked
        .chunks(4096)
        .map(|c| Ok(Bytes::copy_from_slice(c)))
        .collect();
    let mut s = DecompressStream::with_offload_threshold(
        Box::pin(stream::iter(chunks)),
        &[ContentEncoding::Brotli, ContentEncoding::Gzip],
        Some(1024 * 1024),
        Some(100),
        8 * 1024,
        None,
    );
    let mut out = Vec::new();
    let mut saw_offloaded = false;
    while let Some(item) = s.next().await {
        if s.is_offloaded() {
            saw_offloaded = true;
        }
        out.extend_from_slice(&item.unwrap());
    }
    assert!(saw_offloaded);
    assert_eq!(out, large);
}

#[tokio::test]
async fn dropping_offloaded_decompress_stream_promptly_cancels_upstream() {
    struct DropFlagStream {
        chunks: Vec<Bytes>,
        dropped: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }

    impl Drop for DropFlagStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
            self.notify.notify_waiters();
        }
    }

    impl futures_util::Stream for DropFlagStream {
        type Item = Result<Bytes, HttpError>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            if let Some(chunk) = self.chunks.pop() {
                std::task::Poll::Ready(Some(Ok(chunk)))
            } else {
                // Pend forever until cancelled/dropped.
                std::task::Poll::Pending
            }
        }
    }

    let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 199) as u8).collect();
    let compressed = gzip_bytes(&payload);
    let mut chunks: Vec<Bytes> = compressed
        .chunks(4096)
        .map(Bytes::copy_from_slice)
        .collect();
    chunks.reverse();

    let dropped = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let upstream: BoxByteStream = Box::pin(DropFlagStream {
        chunks,
        dropped: Arc::clone(&dropped),
        notify: Arc::clone(&notify),
    });

    let mut s = DecompressStream::with_offload_threshold(
        upstream,
        &[ContentEncoding::Gzip],
        Some(10 * 1024 * 1024),
        Some(100),
        0,
        None,
    );

    // Read only the first chunk, then drop the stream immediately.
    let first = s.next().await.unwrap().unwrap();
    assert!(!first.is_empty());
    assert!(s.is_offloaded());
    drop(s);

    tokio::time::timeout(Duration::from_secs(2), async {
        while !dropped.load(Ordering::Acquire) {
            notify.notified().await;
        }
    })
    .await
    .expect("dropping DecompressStream should promptly drop upstream");
}

#[test]
fn concurrent_large_gzip_downloads_keep_tokio_timer_jitter_low() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();

    rt.block_on(async {
        // 4 MiB realistic compressible payload (~3x-5x gzip ratio, not a zip bomb).
        let mut raw = Vec::with_capacity(4 * 1024 * 1024);
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut idx = 0u64;
        while raw.len() < 4 * 1024 * 1024 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let token = state >> 32;
            raw.extend_from_slice(
                format!("{{\"id\":{idx},\"nonce\":{token:08x},\"event\":\"msg\"}}\n").as_bytes(),
            );
            idx += 1;
        }
        raw.truncate(4 * 1024 * 1024);
        let compressed = Bytes::from(gzip_bytes(&raw));
        let expected_len = raw.len();

        let done = Arc::new(AtomicBool::new(false));
        let done_for_timer = Arc::clone(&done);
        let timer_task = tokio::spawn(async move {
            let mut max_jitter = Duration::ZERO;
            let tick = Duration::from_millis(1);
            while !done_for_timer.load(Ordering::Acquire) {
                let start = Instant::now();
                tokio::time::sleep(tick).await;
                let elapsed = start.elapsed();
                let jitter = elapsed.saturating_sub(tick);
                if jitter > max_jitter {
                    max_jitter = jitter;
                }
            }
            max_jitter
        });

        let mut tasks = Vec::with_capacity(16);
        for _ in 0..16 {
            let gz = compressed.clone();
            tasks.push(tokio::spawn(async move {
                let mut offset = 0usize;
                let mut chunks = Vec::new();
                while offset < gz.len() {
                    let end = (offset + 16 * 1024).min(gz.len());
                    chunks.push(Ok(gz.slice(offset..end)));
                    offset = end;
                }
                let mut s = DecompressStream::with_offload_threshold(
                    Box::pin(stream::iter(chunks)),
                    &[ContentEncoding::Gzip],
                    Some(8 * 1024 * 1024),
                    Some(200),
                    DEFAULT_OFFLOAD_THRESHOLD_BYTES,
                    Some(gz.len() as u64),
                );
                let mut total = 0usize;
                while let Some(item) = s.next().await {
                    total += item.unwrap().len();
                }
                assert_eq!(total, expected_len);
            }));
        }

        for task in tasks {
            task.await.unwrap();
        }
        done.store(true, Ordering::Release);
        let max_jitter = timer_task.await.unwrap();
        // Guard against severe Tokio worker stalls while staying resilient under debug CI load.
        assert!(
            max_jitter < Duration::from_millis(50),
            "expected low Tokio timer jitter with offloaded decompression, got {max_jitter:?}"
        );
    });
}
