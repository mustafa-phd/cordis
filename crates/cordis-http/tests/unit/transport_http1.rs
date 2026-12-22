use std::io::{self, Cursor};

use cordis_http::transport::{
    HTTP1_READ_CHUNK_BYTES, Http1BodyFraming, Http1ResponseHead, MAX_HTTP1_INTERIM_RESPONSES,
    read_http1_response_head, stream_http1_body,
};
use cordis_http::wire::MAX_HTTP1_HEADERS;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

#[tokio::test]
async fn stream_http1_body_zero_copy_reads_chunked_content_length_and_close_delimited() {
    // 1. Chunked with multi-chunk payload, chunk extension, and trailer.
    let part1 = vec![b'x'; HTTP1_READ_CHUNK_BYTES + 123];
    let part2 = b"tail-bytes".to_vec();
    let mut wire = Vec::new();
    wire.extend_from_slice(format!("{:x};ext=1\r\n", part1.len()).as_bytes());
    wire.extend_from_slice(&part1);
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
    wire.extend_from_slice(&part2);
    wire.extend_from_slice(b"\r\n0\r\nX-Trailer: ok\r\n\r\n");

    let mut reader = BufReader::new(Cursor::new(wire));
    let (tx, mut rx) = mpsc::channel(16);
    let done = stream_http1_body(
        &mut reader,
        Http1BodyFraming::Chunked,
        None,
        None,
        "GET",
        "http://example.com/chunked",
        &tx,
    )
    .await;
    drop(tx);
    assert!(done);
    let mut out = Vec::new();
    while let Some(item) = rx.recv().await {
        out.extend_from_slice(&item.unwrap());
    }
    let mut expected = part1;
    expected.extend_from_slice(&part2);
    assert_eq!(out, expected);

    // 2. Content-Length across multiple 16 KiB reads without over-reading trailing bytes.
    let body = vec![b'y'; HTTP1_READ_CHUNK_BYTES * 2 + 77];
    let mut cl_wire = body.clone();
    cl_wire.extend_from_slice(b"NEXT_RESPONSE");
    let mut reader = BufReader::new(Cursor::new(cl_wire));
    let (tx, mut rx) = mpsc::channel(16);
    let done = stream_http1_body(
        &mut reader,
        Http1BodyFraming::ContentLength(body.len()),
        None,
        None,
        "GET",
        "http://example.com/cl",
        &tx,
    )
    .await;
    drop(tx);
    assert!(done);
    let mut out = Vec::new();
    while let Some(item) = rx.recv().await {
        out.extend_from_slice(&item.unwrap());
    }
    assert_eq!(out, body);
    let mut trailing = Vec::new();
    reader.read_to_end(&mut trailing).await.unwrap();
    assert_eq!(trailing, b"NEXT_RESPONSE");

    // 3. Close-delimited reads until EOF and marks socket non-reusable.
    let close_body = vec![b'z'; HTTP1_READ_CHUNK_BYTES + 55];
    let mut reader = BufReader::new(Cursor::new(close_body.clone()));
    let (tx, mut rx) = mpsc::channel(16);
    let done = stream_http1_body(
        &mut reader,
        Http1BodyFraming::CloseDelimited,
        None,
        None,
        "GET",
        "http://example.com/close",
        &tx,
    )
    .await;
    drop(tx);
    assert!(!done);
    let mut out = Vec::new();
    while let Some(item) = rx.recv().await {
        out.extend_from_slice(&item.unwrap());
    }
    assert_eq!(out, close_body);
}

async fn parse_head(
    wire: &[u8],
    method: &str,
    req_conn_close: bool,
) -> io::Result<Http1ResponseHead> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let payload = wire.to_vec();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _ = sock.write_all(&payload).await;
        let _ = sock.shutdown().await;
    });

    let client = TcpStream::connect(addr).await?;
    let res = read_http1_response_head(client, method, req_conn_close).await;
    let _ = server.await;
    res
}

#[tokio::test]
async fn response_head_validates_transfer_encoding_tokens_and_precedence() {
    // Substring "xchunked" is a valid non-chunked token -> CloseDelimited, never Chunked.
    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\nbody",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::CloseDelimited);
    assert!(!head.keep_alive);

    // Non-final "chunked" -> CloseDelimited, never Chunked.
    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\nbody",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::CloseDelimited);
    assert!(!head.keep_alive);

    // Final "chunked" across comma-separated list or multiple headers -> Chunked + keep-alive.
    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, CHUNKED\r\n\r\n0\r\n\r\n",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::Chunked);
    assert!(head.keep_alive);

    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::Chunked);
    assert!(head.keep_alive);

    // Duplicate "chunked" (single or split headers) -> InvalidData.
    for wire in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: CHUNKED\r\n\r\n"[..],
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // Empty or non-token Transfer-Encoding entries -> InvalidData.
    for wire in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, , chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked,\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip;q=1, chunked\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: bad/coding\r\n\r\n"[..],
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    // Both Transfer-Encoding and Content-Length -> InvalidData (chunked or non-chunked TE).
    for wire in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nContent-Length: 5\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: xchunked\r\n\r\n"[..],
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn response_head_rejects_invalid_header_names_and_whitespace_before_colon() {
    for wire in [
        &b"HTTP/1.1 200 OK\r\nContent-Length : 0\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length\t: 0\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\n X-Leading-Space: 1\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\n\tX-Obs-Fold: 1\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\n: empty-name\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nBad/Header: 1\r\n\r\n"[..],
        &b"HTTP/1.1 103 Early Hints\r\nLink : </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn response_head_skips_1xx_interim_responses_and_enforces_bounds() {
    // 100 Continue + 103 Early Hints followed by 200 OK with Content-Length.
    let wire = b"HTTP/1.1 100 Continue\r\n\r\n\
                 HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Final: yes\r\n\r\nhello";
    let head = parse_head(wire, "GET", false).await.unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.status_text, "OK");
    assert_eq!(head.framing, Http1BodyFraming::ContentLength(5));
    assert!(head.keep_alive);
    assert_eq!(head.headers.get("x-final"), Some("yes"));
    assert_eq!(head.headers.get("link"), None);

    // Exactly MAX_HTTP1_INTERIM_RESPONSES (8) interim heads are accepted.
    let mut eight_interims = Vec::new();
    for _ in 0..MAX_HTTP1_INTERIM_RESPONSES {
        eight_interims.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    eight_interims
        .extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    let head = parse_head(&eight_interims, "GET", false).await.unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.framing, Http1BodyFraming::Chunked);
    assert!(head.keep_alive);

    // 9th interim head is rejected with InvalidData.
    let mut nine_interims = Vec::new();
    for _ in 0..=MAX_HTTP1_INTERIM_RESPONSES {
        nine_interims.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    nine_interims.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let err = parse_head(&nine_interims, "GET", false)
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // 101 Switching Protocols is rejected with InvalidData.
    let err = parse_head(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
        "GET",
        false,
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);

    // Combined header count budget applies across interim and final blocks.
    let mut over_budget = Vec::new();
    over_budget.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
    for i in 0..MAX_HTTP1_HEADERS {
        over_budget.extend_from_slice(format!("X-H-{i}: 1\r\n").as_bytes());
    }
    over_budget.extend_from_slice(b"\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let err = parse_head(&over_budget, "GET", false).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn response_head_validates_status_line_and_keep_alive_rules() {
    // HTTP/1.0 is accepted but sets keep_alive = false.
    let head = parse_head(
        b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.status, 200);
    assert_eq!(head.framing, Http1BodyFraming::ContentLength(2));
    assert!(!head.keep_alive);

    // Connection: close sets keep_alive = false.
    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::ContentLength(2));
    assert!(!head.keep_alive);

    // Invalid versions and non-3-digit / out-of-range status codes -> InvalidData.
    for wire in [
        &b"HTTP/2 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.2 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/0.9 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 99 Low\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 600 High\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 0200 Padded\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 +200 Signed\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 abc Bad\r\nContent-Length: 0\r\n\r\n"[..],
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn response_head_enforces_rfc9110_ows_and_rejects_control_bytes() {
    // Valid SP/HTAB OWS in framing, Connection, custom, and empty headers is preserved.
    let head = parse_head(
        b"HTTP/1.1 200 OK\r\n\
          Content-Length: \t 5 \t\r\n\
          X-Empty:\r\n\
          X-Ows: \t hello \t\r\n\
          Connection: \t keep-alive , \t close \t\r\n\r\nhello",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::ContentLength(5));
    assert!(!head.keep_alive);
    assert_eq!(head.headers.get("x-empty"), Some(""));
    assert_eq!(head.headers.get("x-ows"), Some("hello"));

    let head = parse_head(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \t gzip \t, \t chunked \t\r\n\r\n0\r\n\r\n",
        "GET",
        false,
    )
    .await
    .unwrap();
    assert_eq!(head.framing, Http1BodyFraming::Chunked);
    assert!(head.keep_alive);

    // Control bytes (\x0b, \x0c, bare \r, trailing \r\r\n, \0, \x1f, \x7f) and Unicode
    // whitespace in framing headers must be rejected with InvalidData.
    let nbsp_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: \u{00a0}chunked\r\n\r\n".as_bytes();
    let emsp_cl = "HTTP/1.1 200 OK\r\nContent-Length: \u{2003}5\u{2003}\r\n\r\n".as_bytes();
    let nbsp_cl_list = "HTTP/1.1 200 OK\r\nContent-Length: 5, \u{00a0}5\r\n\r\n".as_bytes();

    for wire in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: \x0bchunked\x0c\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: \x0b5\x0c\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x0bb\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Ctrl: a\x0cb\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Bare-Cr: a\rb\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Double-Cr: ok\r\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Nul: a\0b\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nX-Del: a\x7fb\r\n\r\n"[..],
        &b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\0bad\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        &b"HTTP/1.1 103 Early Hints\r\nLink: \x0b</a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"[..],
        nbsp_te,
        emsp_cl,
        nbsp_cl_list,
    ] {
        let err = parse_head(wire, "GET", false).await.err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
