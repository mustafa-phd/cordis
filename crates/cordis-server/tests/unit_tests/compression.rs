use std::io::Write;

use bytes::Bytes;
use cordis_server::body::BoxByteStream;
use cordis_server::compression::*;
use cordis_server::protocol::CompressionEncoding;
use futures_util::{StreamExt, stream};

#[test]
fn compressible_content_type_matches_case_insensitively() {
    assert!(is_compressible_content_type(
        Some("TEXT/HTML; charset=UTF-8"),
        None
    ));
    assert!(is_compressible_content_type(
        Some("  Application/Vnd.Api+JSON ; version=1 "),
        None
    ));
    assert!(is_compressible_content_type(Some("image/SVG+XML"), None));
    assert!(!is_compressible_content_type(
        Some("TEXT/EVENT-STREAM"),
        None
    ));
    assert!(!is_compressible_content_type(Some("IMAGE/PNG"), None));

    let custom = vec![
        "TEXT/*".to_owned(),
        "+XML".to_owned(),
        "application/Custom".to_owned(),
    ];
    assert!(is_compressible_content_type(
        Some("text/plain"),
        Some(&custom)
    ));
    assert!(is_compressible_content_type(
        Some("application/atom+xml"),
        Some(&custom)
    ));
    assert!(is_compressible_content_type(
        Some("APPLICATION/CUSTOM; charset=utf-8"),
        Some(&custom)
    ));
    assert!(!is_compressible_content_type(
        Some("application/json"),
        Some(&custom)
    ));
    assert!(!is_compressible_content_type(
        Some("text/event-stream"),
        Some(&custom)
    ));
}

#[test]
fn drain_output_buffer_transfers_vec_ownership_without_copying() {
    let mut writer = BytesMutWriter::new();
    let initial_cap = writer.buf.capacity();
    assert!(initial_cap >= OUTPUT_SLAB_CAPACITY);
    assert!(writer.drain().is_empty());
    assert_eq!(writer.buf.capacity(), initial_cap);

    writer.write_all(b"compressed-payload-bytes").unwrap();
    let original_ptr = writer.buf.as_ptr();

    let drained = writer.drain();
    assert_eq!(drained.as_ref(), b"compressed-payload-bytes");
    assert_eq!(
        drained.as_ptr(),
        original_ptr,
        "BytesMutWriter::drain must freeze the slab slice without copying"
    );
    assert!(writer.buf.is_empty());
    assert!(
        writer.buf.capacity() > 0,
        "BytesMutWriter::drain must retain remaining slab capacity"
    );

    // Drain enough bytes to drop remaining capacity below OUTPUT_SLAB_REFILL_THRESHOLD
    // and verify the slab refills back to at least OUTPUT_SLAB_CAPACITY.
    let fill_len = writer
        .buf
        .capacity()
        .saturating_sub(OUTPUT_SLAB_REFILL_THRESHOLD - 1);
    writer.write_all(&vec![b'x'; fill_len]).unwrap();
    let drained_fill = writer.drain();
    assert_eq!(drained_fill.len(), fill_len);
    assert!(writer.buf.is_empty());
    assert!(
        writer.buf.capacity() >= OUTPUT_SLAB_CAPACITY,
        "expected slab refill to >= {OUTPUT_SLAB_CAPACITY}, got {}",
        writer.buf.capacity()
    );
}

#[tokio::test]
async fn compress_stream_brotli_lgwin_18_roundtrips_multi_chunk_above_256kib() {
    use std::io::Read;

    let chunk_size = 32 * 1024;
    let num_chunks = 10; // 320 KiB > 256 KiB Brotli window
    let mut expected = Vec::with_capacity(chunk_size * num_chunks);
    let mut chunks = Vec::with_capacity(num_chunks);
    for i in 0..num_chunks {
        let mut chunk = Vec::with_capacity(chunk_size);
        for j in 0..chunk_size {
            chunk.push(((i * 31 + j * 17) & 0xff) as u8);
        }
        expected.extend_from_slice(&chunk);
        chunks.push(Ok(Bytes::from(chunk)));
    }

    let input: BoxByteStream = Box::pin(stream::iter(chunks));
    let mut compressed_stream = compress_stream(CompressionEncoding::Br, input);
    let mut compressed = Vec::new();
    let mut yielded_chunks = 0usize;
    while let Some(chunk) = compressed_stream.next().await {
        let bytes = chunk.expect("brotli stream chunk ok");
        if !bytes.is_empty() {
            yielded_chunks += 1;
            compressed.extend_from_slice(&bytes);
        }
    }
    assert!(yielded_chunks >= 2);

    let mut decoded = Vec::new();
    brotli::Decompressor::new(&compressed[..], 4096)
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, expected);
}

#[tokio::test]
async fn compress_stream_bypasses_coalescing_for_large_chunks_and_roundtrips_all_encodings() {
    use std::io::Read;

    let large_a = Bytes::from(vec![b'A'; STREAM_COALESCE_TARGET]);
    let small = Bytes::from_static(b"-middle-small-chunk-");
    let large_b = Bytes::from(vec![b'B'; STREAM_COALESCE_TARGET + 4096]);
    let mut expected = Vec::new();
    expected.extend_from_slice(&large_a);
    expected.extend_from_slice(&small);
    expected.extend_from_slice(&large_b);

    for encoding in [
        CompressionEncoding::Gzip,
        CompressionEncoding::Deflate,
        CompressionEncoding::Br,
    ] {
        let input: BoxByteStream = Box::pin(stream::iter(vec![
            Ok(large_a.clone()),
            Ok(small.clone()),
            Ok(large_b.clone()),
        ]));
        let mut compressed_stream = compress_stream(encoding, input);
        let mut compressed = Vec::new();
        let mut yielded_chunks = 0usize;
        while let Some(chunk) = compressed_stream.next().await {
            let bytes = chunk.expect("compression stream chunk ok");
            if !bytes.is_empty() {
                yielded_chunks += 1;
                compressed.extend_from_slice(&bytes);
            }
        }
        assert!(
            yielded_chunks >= 2,
            "expected >= 16 KiB chunks to flush incrementally without waiting for full stream"
        );

        let mut decoded = Vec::new();
        match encoding {
            CompressionEncoding::Gzip => {
                flate2::read::GzDecoder::new(&compressed[..])
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Deflate => {
                flate2::read::ZlibDecoder::new(&compressed[..])
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            CompressionEncoding::Br => {
                brotli::Decompressor::new(&compressed[..], 4096)
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
        }
        assert_eq!(decoded, expected, "round-trip mismatch for {encoding:?}");
    }
}
