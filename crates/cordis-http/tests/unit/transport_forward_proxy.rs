use std::io::{self, IoSlice};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use cordis_http::body::RequestBody;
use cordis_http::config::{HttpHeaders, RedirectMode};
use cordis_http::error::HttpErrorCode;
use cordis_http::events::FetchInit;
use cordis_http::ssrf::SsrfDnsCache;
use cordis_http::transport::{
    HttpForwardProxyConn, execute_http_forward_proxy, format_chunk_header,
    serialize_forward_proxy_request_head, write_all_vectored,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

struct MockVectoredWriter {
    written: Vec<u8>,
    max_per_call: usize,
    vectored_calls: usize,
    flush_calls: usize,
    return_zero: bool,
}

impl MockVectoredWriter {
    fn new(max_per_call: usize) -> Self {
        Self {
            written: Vec::new(),
            max_per_call,
            vectored_calls: 0,
            flush_calls: 0,
            return_zero: false,
        }
    }
}

impl AsyncWrite for MockVectoredWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.return_zero {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(self.max_per_call);
        self.written.extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.vectored_calls += 1;
        if self.return_zero {
            return Poll::Ready(Ok(0));
        }
        let mut remaining = self.max_per_call;
        let mut total = 0usize;
        for slice in bufs {
            if remaining == 0 {
                break;
            }
            let take = slice.len().min(remaining);
            self.written.extend_from_slice(&slice[..take]);
            remaining -= take;
            total += take;
        }
        Poll::Ready(Ok(total))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_calls += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn format_chunk_header_encodes_lowercase_hex_on_stack() {
    let mut buf = [0u8; 18];
    assert_eq!(format_chunk_header(1, &mut buf), b"1\r\n");
    assert_eq!(format_chunk_header(15, &mut buf), b"f\r\n");
    assert_eq!(format_chunk_header(16, &mut buf), b"10\r\n");
    assert_eq!(format_chunk_header(4096, &mut buf), b"1000\r\n");
    assert_eq!(format_chunk_header(0xdead_beef, &mut buf), b"deadbeef\r\n");
}

#[test]
fn serialize_forward_proxy_request_head_matches_wire_format() {
    let mut headers = HttpHeaders::new();
    headers.set("X-Custom", "value");
    headers.set("Content-Length", "999");

    // Streaming request strips user Content-Length and adds Transfer-Encoding: chunked.
    let streamed = serialize_forward_proxy_request_head(
        "POST",
        "http://example.com/upload",
        "example.com",
        Some("Basic dXNlcjpwYXNz"),
        &headers,
        false,
        None,
    );
    let streamed_str = String::from_utf8(streamed).unwrap();
    assert_eq!(
        streamed_str,
        "POST http://example.com/upload HTTP/1.1\r\n\
         Host: example.com\r\n\
         Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
         Connection: keep-alive\r\n\
         X-Custom: value\r\n\
         Transfer-Encoding: chunked\r\n\r\n"
    );

    // Buffered request adds Content-Length when absent.
    let mut buffered_headers = HttpHeaders::new();
    buffered_headers.set("X-Trace", "123");
    let buffered = serialize_forward_proxy_request_head(
        "PUT",
        "http://example.com/item",
        "example.com",
        None,
        &buffered_headers,
        true,
        Some(42),
    );
    let buffered_str = String::from_utf8(buffered).unwrap();
    assert_eq!(
        buffered_str,
        "PUT http://example.com/item HTTP/1.1\r\n\
         Host: example.com\r\n\
         Connection: close\r\n\
         X-Trace: 123\r\n\
         Content-Length: 42\r\n\r\n"
    );
}

#[test]
fn serialize_forward_proxy_request_head_strips_spoofed_framing_and_connection_headers() {
    // 1. Buffered POST with spoofed/duplicate Content-Length and Transfer-Encoding headers.
    let mut spoofed_buffered = HttpHeaders::new();
    spoofed_buffered.append("Content-Length", "0");
    spoofed_buffered.append("content-length", "12");
    spoofed_buffered.append("Transfer-Encoding", "chunked");
    spoofed_buffered.append("TRANSFER-ENCODING", "gzip");
    spoofed_buffered.set("X-Custom", "kept");
    let head = serialize_forward_proxy_request_head(
        "POST",
        "http://allowed.example/first",
        "allowed.example",
        Some("Basic dXNlcjpwYXNz"),
        &spoofed_buffered,
        false,
        Some(64),
    );
    let head_str = String::from_utf8(head).unwrap();
    assert_eq!(
        head_str,
        "POST http://allowed.example/first HTTP/1.1\r\n\
         Host: allowed.example\r\n\
         Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
         Connection: keep-alive\r\n\
         X-Custom: kept\r\n\
         Content-Length: 64\r\n\r\n"
    );

    // 2. Streaming POST with spoofed Transfer-Encoding: identity and duplicate framing headers.
    let mut spoofed_stream = HttpHeaders::new();
    spoofed_stream.append("Transfer-Encoding", "identity");
    spoofed_stream.append("transfer-encoding", "gzip");
    spoofed_stream.append("Content-Length", "999");
    spoofed_stream.set("X-Stream", "yes");
    let stream_head = serialize_forward_proxy_request_head(
        "POST",
        "http://allowed.example/upload",
        "allowed.example",
        Some("Basic dXNlcjpwYXNz"),
        &spoofed_stream,
        false,
        None,
    );
    let stream_str = String::from_utf8(stream_head).unwrap();
    assert_eq!(
        stream_str,
        "POST http://allowed.example/upload HTTP/1.1\r\n\
         Host: allowed.example\r\n\
         Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
         Connection: keep-alive\r\n\
         X-Stream: yes\r\n\
         Transfer-Encoding: chunked\r\n\r\n"
    );

    // 3. req_conn_close == true strips caller Connection: keep-alive (including duplicates).
    let mut conn_override = HttpHeaders::new();
    conn_override.append("Connection", "keep-alive");
    conn_override.append("connection", "keep-alive, x-extra");
    conn_override.set("X-Pinned", "1");
    let close_head = serialize_forward_proxy_request_head(
        "GET",
        "http://allowed.example/ping",
        "allowed.example",
        None,
        &conn_override,
        true,
        Some(0),
    );
    let close_str = String::from_utf8(close_head).unwrap();
    assert_eq!(
        close_str,
        "GET http://allowed.example/ping HTTP/1.1\r\n\
         Host: allowed.example\r\n\
         Connection: close\r\n\
         X-Pinned: 1\r\n\r\n"
    );

    // 4. Empty body-bearing methods emit Content-Length: 0; empty GET omits Content-Length.
    for method in ["POST", "PUT", "PATCH"] {
        let mut h = HttpHeaders::new();
        h.set("Content-Length", "999");
        let out = String::from_utf8(serialize_forward_proxy_request_head(
            method,
            "http://allowed.example/empty",
            "allowed.example",
            None,
            &h,
            false,
            Some(0),
        ))
        .unwrap();
        assert!(
            out.ends_with("Content-Length: 0\r\n\r\n"),
            "{method} empty body should emit Content-Length: 0, got: {out:?}"
        );
    }

    let mut get_h = HttpHeaders::new();
    get_h.set("Content-Length", "999");
    let get_out = String::from_utf8(serialize_forward_proxy_request_head(
        "GET",
        "http://allowed.example/empty",
        "allowed.example",
        None,
        &get_h,
        false,
        Some(0),
    ))
    .unwrap();
    assert!(!get_out.to_ascii_lowercase().contains("content-length"));
}

#[tokio::test]
async fn write_all_vectored_issues_one_call_per_chunk_and_handles_partial_writes() {
    // Full write in one vectored call per chunk, flushed once after terminator.
    let mut writer = MockVectoredWriter::new(usize::MAX);
    let mut hdr_buf = [0u8; 18];
    let payload = vec![b'a'; 4096];
    for _ in 0..8 {
        let hdr = format_chunk_header(payload.len(), &mut hdr_buf);
        write_all_vectored(&mut writer, [hdr, payload.as_slice(), b"\r\n"])
            .await
            .unwrap();
    }
    writer.write_all(b"0\r\n\r\n").await.unwrap();
    writer.flush().await.unwrap();

    assert_eq!(writer.vectored_calls, 8);
    assert_eq!(writer.flush_calls, 1);
    assert!(writer.written.ends_with(b"0\r\n\r\n"));

    // Partial writes across slice boundaries (3 bytes at a time).
    let mut partial = MockVectoredWriter::new(3);
    let hdr = format_chunk_header(5, &mut hdr_buf);
    write_all_vectored(&mut partial, [hdr, b"hello", b"\r\n"])
        .await
        .unwrap();
    assert_eq!(partial.written, b"5\r\nhello\r\n");

    // WriteZero surfaces io::ErrorKind::WriteZero.
    let mut zero_writer = MockVectoredWriter::new(16);
    zero_writer.return_zero = true;
    let err = write_all_vectored(&mut zero_writer, [b"5\r\n", b"hello", b"\r\n"])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WriteZero);
}

#[test]
fn forward_proxy_pool_isolates_framing_errors_close_delimited_and_skips_1xx() {
    let sys = ntex::rt::System::new("test-fwd-proxy-rfc9112", ntex::rt::DefaultRuntime);
    sys.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let server = ntex::rt::spawn(async move {
            // Conn 1: 100 Continue + 103 Early Hints + 200 OK (keep-alive),
            // then reused for a second 200 OK, then receives a third request and
            // replies with invalid TE+CL (must drop socket, not pool).
            let (mut s1, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];

            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 100 Continue\r\n\r\n\
                  HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
            )
            .await
            .unwrap();

            // Second request must reuse Conn 1.
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecond\r\n0\r\n\r\n",
            )
            .await
            .unwrap();

            // Third request reuses Conn 1, receives TE + CL smuggling ambiguity.
            let _ = s1.read(&mut buf).await.unwrap();
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
            drop(s1);

            // Conn 2: fresh socket after framing error; sends whitespace before colon.
            let (mut s2, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s2.read(&mut buf).await.unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok")
                .await
                .unwrap();
            drop(s2);

            // Conn 3: fresh socket; sends Transfer-Encoding: xchunked (CloseDelimited).
            let (mut s3, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s3.read(&mut buf).await.unwrap();
            s3.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\nclose-body")
                .await
                .unwrap();
            let _ = s3.shutdown().await;
            drop(s3);

            // Conn 4: fresh socket; sends Content-Length: 2 with smuggled leftover bytes.
            let (mut s4, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s4.read(&mut buf).await.unwrap();
            s4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokSMUGGLED")
                .await
                .unwrap();
            // Keep socket open briefly so leftover bytes remain buffered.
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(s4);

            // Conn 5: fresh socket after leftover-bytes drop; clean response.
            let (mut s5, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s5.read(&mut buf).await.unwrap();
            s5.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean")
                .await
                .unwrap();
            let _ = s5.shutdown().await;
        });

        let fwd = Rc::new(HttpForwardProxyConn::new(&format!("http://{proxy_addr}")).unwrap());
        let dns = SsrfDnsCache::default();
        let target = Url::parse("http://example.invalid/test").unwrap();
        let make_init = || FetchInit {
            method: "GET".to_owned(),
            headers: HttpHeaders::new(),
            body: RequestBody::Empty,
            keep_alive: None,
            redirect: RedirectMode::Follow,
            max_redirects: None,
            connect_timeout: None,
            headers_timeout: None,
            body_timeout: None,
            signal: None,
            proxy: None,
            pinned_addrs: None,
            block_private_ips: false,
            allow_loopback: false,
            tls: None,
        };

        // 1. 100 + 103 + 200 OK -> succeeds and returns socket to idle pool.
        let resp1 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap();
        assert_eq!(resp1.status, 200);
        assert_eq!(resp1.text().await.unwrap(), "first");
        assert_eq!(fwd.idle_len(), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // 2. Chunked 200 OK reuses Conn 1 and returns it to idle pool.
        let resp2 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap();
        assert_eq!(resp2.status, 200);
        assert_eq!(resp2.text().await.unwrap(), "second");
        assert_eq!(fwd.idle_len(), 1);
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        // 3. Conflicting TE + CL fails closed and leaves idle pool empty.
        let err3 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap_err();
        assert_eq!(err3.code(), Some(HttpErrorCode::NetworkError));
        assert_eq!(fwd.idle_len(), 0);

        // 4. Whitespace before colon fails closed on a fresh socket and leaves pool empty.
        let err4 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap_err();
        assert_eq!(err4.code(), Some(HttpErrorCode::NetworkError));
        assert_eq!(fwd.idle_len(), 0);
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        // 5. Transfer-Encoding: xchunked reads CloseDelimited body and does NOT pool socket.
        let resp5 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap();
        assert_eq!(resp5.status, 200);
        assert_eq!(resp5.text().await.unwrap(), "close-body");
        assert_eq!(fwd.idle_len(), 0);
        assert_eq!(accepts.load(Ordering::SeqCst), 3);

        // 6. Leftover buffered bytes prevent socket from re-entering idle pool.
        let resp6 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap();
        assert_eq!(resp6.status, 200);
        assert_eq!(resp6.text().await.unwrap(), "ok");
        assert_eq!(fwd.idle_len(), 0);
        assert_eq!(accepts.load(Ordering::SeqCst), 4);

        // 7. Subsequent request opens a fresh connection (Conn 5) cleanly.
        let resp7 = execute_http_forward_proxy(&fwd, &dns, &target, &make_init(), true)
            .await
            .unwrap();
        assert_eq!(resp7.status, 200);
        assert_eq!(resp7.text().await.unwrap(), "clean");
        assert_eq!(accepts.load(Ordering::SeqCst), 5);

        let _ = server.await;
    });
}
