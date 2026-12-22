//! Consolidated HTTP utilities, content negotiation, cookies, SSE, and dynamic compression.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::body::Headers;

pub type JsonValue = serde_json::Value;

pub const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn sanitize_header_value(value: &str) -> Cow<'_, str> {
    if !value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Cow::Borrowed(value);
    }
    Cow::Owned(
        value
            .chars()
            .filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F'))
            .collect(),
    )
}

pub fn collect_blocked_headers<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(
    headers: I,
    reserved: &[&str],
) -> BTreeSet<String> {
    let mut blocked: BTreeSet<String> = reserved.iter().map(|s| (*s).to_owned()).collect();
    for (k, v) in headers {
        if k.trim().eq_ignore_ascii_case("connection") {
            blocked.extend(
                v.split(',')
                    .map(|f| f.replace(['\r', '\n'], "").trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty()),
            );
        }
    }
    blocked
}

pub fn decode_percent_lenient(input: &str) -> String {
    if !input.as_bytes().contains(&b'%') {
        return input.to_owned();
    }
    let (b, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (
                cordis_core::hex_nibble(b[i + 1]),
                cordis_core::hex_nibble(b[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

pub fn format_http_date(unix_secs: u64) -> Option<String> {
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MO: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (days, rem) = (
        i64::try_from(unix_secs / 86_400).ok()?,
        (unix_secs % 86_400) as u32,
    );
    let z = days.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (
        (doy - (153 * mp + 2) / 5 + 1) as u8,
        if mp < 10 { mp + 3 } else { mp - 9 } as usize,
    );
    let year = (yoe as i64) + era * 400 + i64::from(month <= 2);
    (0..=9999).contains(&year).then(|| {
        format!(
            "{}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
            WD[(days + 4).rem_euclid(7) as usize],
            MO[month - 1],
            rem / 3_600,
            (rem % 3_600) / 60,
            rem % 60
        )
    })
}

pub fn is_fresh(req_headers: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    if let Some(inm) = req_headers.get("if-none-match") {
        let t = inm.trim();
        fn strip(s: &str) -> &str {
            s.trim().strip_prefix("W/").unwrap_or(s.trim())
        }
        return t == "*"
            || etag.is_some_and(|e| {
                let target = strip(e);
                t.split(',').any(|x| strip(x) == target)
            });
    }
    matches!(
        (req_headers.get("if-modified-since"), mtime_ms.filter(|&m| m >= 0).and_then(|m| format_http_date((m / 1000) as u64))),
        (Some(ims), Some(cur)) if ims.trim() == cur
    )
}

pub fn to_json_vec<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}
pub fn from_json_slice<T: serde::de::DeserializeOwned>(b: &[u8]) -> Result<T, String> {
    serde_json::from_slice(b).map_err(|e| e.to_string())
}

pub mod accept {
    fn parse_q(params: &str) -> Option<f32> {
        for (k, v) in params.split(';').filter_map(|p| p.trim().split_once('=')) {
            if k.trim().eq_ignore_ascii_case("q") {
                let q: f32 = v.trim().parse().ok()?;
                return (q.is_finite() && (0.0..=1.0).contains(&q)).then_some(q);
            }
        }
        Some(1.0)
    }

    pub fn negotiate_accept<'a>(header: Option<&str>, types: &'a [&'a str]) -> Option<&'a str> {
        let first = *types.first()?;
        let Some(h) = header.map(str::trim).filter(|s| !s.is_empty()) else {
            return Some(first);
        };
        let specs: Vec<_> = h
            .split(',')
            .filter_map(|i| {
                let (m, r) = i.split_once(';').unwrap_or((i, ""));
                let (t, s) = m.trim().split_once('/')?;
                Some((t.trim(), s.trim(), parse_q(r)?))
            })
            .collect();
        types
            .iter()
            .filter_map(|&c| {
                let (ct, cs) = c.split_once('/')?;
                let (q, s) = specs
                    .iter()
                    .filter(|&&(t, s, _)| {
                        (t == "*" || t.eq_ignore_ascii_case(ct))
                            && (s == "*" || s.eq_ignore_ascii_case(cs))
                    })
                    .map(|&(t, s, q)| (q, (u8::from(t != "*") << 1) | u8::from(s != "*")))
                    .max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.total_cmp(&b.0)))?;
                (q > 0.0).then_some((q, s, c))
            })
            .max_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)))
            .map(|x| x.2)
    }

    pub fn negotiate_encodings<'a>(
        header: Option<&str>,
        encodings: &'a [&'a str],
    ) -> Option<&'a str> {
        fn norm(s: &str) -> &str {
            if s.eq_ignore_ascii_case("x-gzip") {
                "gzip"
            } else {
                s
            }
        }
        let specs: Vec<_> = header?
            .split(',')
            .filter_map(|i| {
                let (c, r) = i.split_once(';').unwrap_or((i, ""));
                let c = c.trim();
                (!c.is_empty())
                    .then(|| parse_q(r).map(|q| (norm(c), q)))
                    .flatten()
            })
            .collect();
        let wc = specs
            .iter()
            .filter_map(|&(c, q)| (c == "*").then_some(q))
            .reduce(f32::max)
            .unwrap_or(0.0);
        encodings
            .iter()
            .filter_map(|&c| {
                let q = specs
                    .iter()
                    .filter_map(|&(k, q)| k.eq_ignore_ascii_case(norm(c)).then_some(q))
                    .reduce(f32::max)
                    .unwrap_or(wc);
                (q > 0.0).then_some((c, q))
            })
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .map(|(e, _)| e)
    }
}

pub mod cookie {
    use crate::protocol::ServerError;
    use cordis_core::integrity::{Blake3Hash, blake3_derive_key, blake3_keyed_hash};
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SameSite {
        Strict,
        Lax,
        None,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CookieOptions {
        pub path: Option<String>,
        pub domain: Option<String>,
        pub max_age: Option<i64>,
        pub http_only: bool,
        pub secure: bool,
        pub same_site: Option<SameSite>,
    }
    impl Default for CookieOptions {
        fn default() -> Self {
            Self {
                path: Some("/".into()),
                domain: None,
                max_age: None,
                http_only: true,
                secure: false,
                same_site: Some(SameSite::Lax),
            }
        }
    }
    impl CookieOptions {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn with_path(mut self, path: impl Into<String>) -> Self {
            self.path = Some(path.into());
            self
        }
        pub fn with_same_site(mut self, same_site: SameSite) -> Self {
            self.same_site = Some(same_site);
            self
        }
    }

    pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
        for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
            let name = k.trim();
            if !name.is_empty() && !out.contains_key(name) {
                out.insert(name.to_owned(), v.trim().trim_matches('"').to_owned());
            }
        }
    }

    pub fn format_set_cookie(
        name: &str,
        value: &str,
        opt: &CookieOptions,
    ) -> Result<String, ServerError> {
        let inner = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(value);
        let ok_n = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        let ok_v = inner
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E));
        if !ok_n || !ok_v || (opt.same_site == Some(SameSite::None) && !opt.secure) {
            return Err(ServerError::internal("invalid cookie"));
        }
        let mut out = format!("{name}={value}");
        if let Some(ma) = opt.max_age {
            out.push_str(&format!("; Max-Age={ma}"));
        }
        for (l, val) in [("Domain", &opt.domain), ("Path", &opt.path)] {
            if let Some(v) = val {
                if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
                    return Err(ServerError::internal("invalid cookie attribute"));
                }
                out.push_str(&format!("; {l}={v}"));
            }
        }
        if opt.http_only {
            out.push_str("; HttpOnly");
        }
        if opt.secure {
            out.push_str("; Secure");
        }
        if let Some(ss) = opt.same_site {
            out.push_str(&format!("; SameSite={ss:?}"));
        }
        Ok(out)
    }

    #[derive(Clone)]
    pub struct CookieSigner {
        keys: Vec<Blake3Hash>,
    }
    impl CookieSigner {
        pub fn new(secrets: &[&[u8]]) -> Result<Self, ServerError> {
            let keys: Vec<_> = secrets
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| blake3_derive_key("cordis-server cookie-signer v1", s))
                .collect();
            if keys.is_empty() {
                return Err(ServerError::internal("empty cookie secret"));
            }
            Ok(Self { keys })
        }
        pub fn sign(&self, value: &str) -> String {
            format!(
                "{value}.{}",
                cordis_core::encode_hex_lower(
                    blake3_keyed_hash(self.keys[0].as_bytes(), value.as_bytes()).as_bytes()
                )
            )
        }
        pub fn unsign<'a>(&self, signed: &'a str) -> Option<&'a str> {
            let (value, hex) = signed.rsplit_once('.')?;
            if hex.len() != 64 {
                return None;
            }
            let mut raw = [0u8; 32];
            for (i, p) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
                raw[i] = (cordis_core::hex_nibble(p[0])? << 4) | cordis_core::hex_nibble(p[1])?;
            }
            let expected = Blake3Hash::from_bytes(raw);
            self.keys
                .iter()
                .any(|k| blake3_keyed_hash(k.as_bytes(), value.as_bytes()) == expected)
                .then_some(value)
        }
    }
}

pub mod sse {
    use crate::protocol::ServerError;
    use bytes::{BufMut, Bytes, BytesMut};

    pub const SSE_CONTENT_TYPE: &str = "text/event-stream";

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SseEvent {
        buf: BytesMut,
    }

    impl SseEvent {
        pub fn new() -> Self {
            Self::default()
        }
        fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Result<Self, ServerError> {
            let b = val.as_bytes();
            let bad = if nul {
                memchr::memchr3(b'\r', b'\n', b'\0', b)
            } else {
                memchr::memchr2(b'\r', b'\n', b)
            };
            if bad.is_some() {
                return Err(ServerError::internal("invalid SSE field"));
            }
            self.buf.put_slice(pfx);
            self.buf.put_slice(b);
            self.buf.put_u8(b'\n');
            Ok(self)
        }
        pub fn event(self, name: impl AsRef<str>) -> Result<Self, ServerError> {
            self.field(b"event: ", name.as_ref(), false)
        }
        pub fn id(self, id: impl AsRef<str>) -> Result<Self, ServerError> {
            self.field(b"id: ", id.as_ref(), true)
        }
        pub fn data(mut self, data: impl AsRef<str>) -> Self {
            for l in data.as_ref().split('\n') {
                self.buf.put_slice(b"data: ");
                self.buf
                    .put_slice(l.strip_suffix('\r').unwrap_or(l).as_bytes());
                self.buf.put_u8(b'\n');
            }
            self
        }
        pub fn into_bytes(mut self) -> Bytes {
            self.buf.put_u8(b'\n');
            self.buf.freeze()
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod compression {
    use crate::body::{BoxByteStream, Headers};
    use crate::protocol::{CompressionConfig, CompressionEncoding, ServerError};
    use bytes::Bytes;
    use futures_util::{Stream, StreamExt};
    use std::io::Write;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll};
    use tokio::runtime::Handle;
    use tokio::sync::{Notify, mpsc};
    use tokio::task::JoinHandle;

    use flate2::write::{GzEncoder, ZlibEncoder};

    const STREAM_OFFLOAD_THRESHOLD_BYTES: usize = 32 * 1024;
    const WORKER_INPUT_CHANNEL_CAPACITY: usize = 4;
    const WORKER_OUTPUT_CHANNEL_CAPACITY: usize = 8;

    enum Enc {
        Gzip(GzEncoder<Vec<u8>>),
        Deflate(ZlibEncoder<Vec<u8>>),
        Br(Box<brotli::CompressorWriter<Vec<u8>>>),
    }
    impl Enc {
        fn new(e: CompressionEncoding) -> Self {
            match e {
                CompressionEncoding::Gzip => Self::Gzip(GzEncoder::new(vec![], Default::default())),
                CompressionEncoding::Deflate => {
                    Self::Deflate(ZlibEncoder::new(vec![], Default::default()))
                }
                CompressionEncoding::Br => {
                    Self::Br(Box::new(brotli::CompressorWriter::new(vec![], 4096, 4, 18)))
                }
            }
        }
        fn push(&mut self, data: &[u8]) -> std::io::Result<Vec<u8>> {
            macro_rules! go {
                ($w:expr) => {{
                    $w.write_all(data)?;
                    Ok(std::mem::take($w.get_mut()))
                }};
            }
            match self {
                Self::Gzip(w) => go!(w),
                Self::Deflate(w) => go!(w),
                Self::Br(w) => go!(w),
            }
        }
        fn finish(self) -> std::io::Result<Vec<u8>> {
            match self {
                Self::Gzip(w) => w.finish(),
                Self::Deflate(w) => w.finish(),
                Self::Br(w) => Ok(w.into_inner()),
            }
        }
    }

    pub fn select_compression(
        cfg: &CompressionConfig,
        status: u16,
        ae: Option<&str>,
        headers: &Headers,
        known_len: Option<u64>,
    ) -> Option<CompressionEncoding> {
        if !cfg.enabled
            || cfg.encodings.is_empty()
            || status < 200
            || matches!(status, 204 | 206 | 304)
            || headers
                .get("content-encoding")
                .is_some_and(|v| !v.trim().is_empty())
            || headers
                .get("cache-control")
                .is_some_and(|cc| cc.to_ascii_lowercase().contains("no-transform"))
            || known_len.is_some_and(|l| l < cfg.threshold as u64)
        {
            return None;
        }
        let ct = headers.get("content-type")?;
        let m = ct.split(';').next()?.trim().to_ascii_lowercase();
        let ok = !m.is_empty()
            && m != "text/event-stream"
            && match cfg.mime_types.as_ref() {
                Some(r) => r
                    .iter()
                    .any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x)),
                None => {
                    m.starts_with("text/")
                        || m.ends_with("+json")
                        || m.ends_with("+xml")
                        || matches!(
                            m.as_str(),
                            "application/json"
                                | "application/javascript"
                                | "application/xml"
                                | "application/wasm"
                        )
                }
            };
        if !ok {
            return None;
        }
        let names: Vec<&str> = cfg.encodings.iter().map(|e| e.as_str()).collect();
        super::accept::negotiate_encodings(ae, &names).and_then(CompressionEncoding::parse)
    }

    pub fn apply_compression_headers(headers: &mut Headers, enc: CompressionEncoding) {
        headers.delete("content-length");
        headers.set("content-encoding", enc.as_str());
        if let Some(e) = headers.get("etag").filter(|e| e.trim().starts_with('"')) {
            headers.set("etag", format!("W/{}", e.trim()));
        }
        let v = headers.get("vary").unwrap_or_default();
        if !v
            .split(',')
            .any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding"))
        {
            let next = if v.trim().is_empty() {
                "Accept-Encoding".into()
            } else {
                format!("{v}, Accept-Encoding")
            };
            headers.set("vary", next);
        }
    }

    pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut e = Enc::new(enc);
        let mut out = e.push(input)?;
        out.extend_from_slice(&e.finish()?);
        Ok(out)
    }

    enum WorkerMsg {
        Chunk(Bytes),
        Err(ServerError),
        Eof,
    }

    struct OffloadedCompressor {
        out_rx: mpsc::Receiver<Result<Bytes, ServerError>>,
        cancel: Arc<AtomicBool>,
        cancel_notify: Arc<Notify>,
        feeder_handle: Option<JoinHandle<()>>,
        _worker_handle: JoinHandle<()>,
    }

    impl OffloadedCompressor {
        fn spawn(
            handle: &Handle,
            mut enc: Enc,
            mut input: BoxByteStream,
            first_chunk: Bytes,
        ) -> Self {
            let (in_tx, mut in_rx) = mpsc::channel(WORKER_INPUT_CHANNEL_CAPACITY);
            let (out_tx, out_rx) = mpsc::channel(WORKER_OUTPUT_CHANNEL_CAPACITY);
            let cancel = Arc::new(AtomicBool::new(false));
            let cancel_notify = Arc::new(Notify::new());

            let (fc, fn_) = (Arc::clone(&cancel), Arc::clone(&cancel_notify));
            let feeder_handle = handle.spawn(async move {
                while !fc.load(Ordering::Acquire) {
                    let permit = tokio::select! {
                        biased;
                        _ = fn_.notified() => break,
                        res = in_tx.reserve() => match res { Ok(p) => p, Err(_) => break },
                    };
                    let item = tokio::select! {
                        biased;
                        _ = fn_.notified() => break,
                        next = input.next() => next,
                    };
                    match item {
                        Some(Ok(chunk)) if !chunk.is_empty() => {
                            permit.send(WorkerMsg::Chunk(chunk));
                        }
                        Some(Ok(_)) => {}
                        Some(Err(err)) => {
                            permit.send(WorkerMsg::Err(err));
                            break;
                        }
                        None => {
                            permit.send(WorkerMsg::Eof);
                            break;
                        }
                    }
                }
            });

            let (wc, wn) = (Arc::clone(&cancel), Arc::clone(&cancel_notify));
            let worker_handle = handle.spawn_blocking(move || {
                let signal_cancel = || {
                    wc.store(true, Ordering::Release);
                    wn.notify_waiters();
                };
                match enc.push(&first_chunk) {
                    Ok(out) if !out.is_empty() => {
                        if out_tx.blocking_send(Ok(Bytes::from(out))).is_err() {
                            signal_cancel();
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        let _ = out_tx.blocking_send(Err(ServerError::internal(err.to_string())));
                        signal_cancel();
                        return;
                    }
                }
                while !wc.load(Ordering::Acquire) {
                    match in_rx.blocking_recv() {
                        Some(WorkerMsg::Chunk(chunk)) => match enc.push(&chunk) {
                            Ok(out) if !out.is_empty() => {
                                if out_tx.blocking_send(Ok(Bytes::from(out))).is_err() {
                                    signal_cancel();
                                    return;
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                let _ = out_tx
                                    .blocking_send(Err(ServerError::internal(err.to_string())));
                                signal_cancel();
                                return;
                            }
                        },
                        Some(WorkerMsg::Err(err)) => {
                            let _ = out_tx.blocking_send(Err(err));
                            signal_cancel();
                            return;
                        }
                        Some(WorkerMsg::Eof) | None => {
                            if wc.load(Ordering::Acquire) {
                                return;
                            }
                            match enc.finish() {
                                Ok(out) if !out.is_empty() => {
                                    let _ = out_tx.blocking_send(Ok(Bytes::from(out)));
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    let _ = out_tx
                                        .blocking_send(Err(ServerError::internal(err.to_string())));
                                }
                            }
                            signal_cancel();
                            return;
                        }
                    }
                }
            });

            Self {
                out_rx,
                cancel,
                cancel_notify,
                feeder_handle: Some(feeder_handle),
                _worker_handle: worker_handle,
            }
        }
    }

    impl Drop for OffloadedCompressor {
        fn drop(&mut self) {
            self.cancel.store(true, Ordering::Release);
            self.cancel_notify.notify_waiters();
            self.out_rx.close();
            if let Some(h) = self.feeder_handle.take() {
                h.abort();
            }
        }
    }

    enum CompressStreamState {
        Inline {
            input: BoxByteStream,
            enc: Enc,
            seen_in: usize,
        },
        Offloaded(OffloadedCompressor),
        Done,
    }

    struct CompressStream {
        state: CompressStreamState,
    }

    impl Stream for CompressStream {
        type Item = Result<Bytes, ServerError>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            loop {
                match &mut this.state {
                    CompressStreamState::Done => return Poll::Ready(None),
                    CompressStreamState::Offloaded(worker) => {
                        return match worker.out_rx.poll_recv(cx) {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
                            Poll::Ready(None) => {
                                this.state = CompressStreamState::Done;
                                Poll::Ready(None)
                            }
                        };
                    }
                    CompressStreamState::Inline {
                        input,
                        enc,
                        seen_in,
                    } => match input.as_mut().poll_next(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
                        Poll::Ready(Some(Ok(chunk))) => {
                            *seen_in = seen_in.saturating_add(chunk.len());
                            if *seen_in >= STREAM_OFFLOAD_THRESHOLD_BYTES
                                && let Ok(handle) = Handle::try_current()
                            {
                                let prev =
                                    std::mem::replace(&mut this.state, CompressStreamState::Done);
                                if let CompressStreamState::Inline { input, enc, .. } = prev {
                                    this.state = CompressStreamState::Offloaded(
                                        OffloadedCompressor::spawn(&handle, enc, input, chunk),
                                    );
                                }
                                continue;
                            } else {
                                match enc.push(&chunk) {
                                    Ok(out) if !out.is_empty() => {
                                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                                    }
                                    Ok(_) => continue,
                                    Err(err) => {
                                        this.state = CompressStreamState::Done;
                                        return Poll::Ready(Some(Err(ServerError::internal(
                                            err.to_string(),
                                        ))));
                                    }
                                }
                            }
                        }
                        Poll::Ready(Some(Err(err))) => {
                            this.state = CompressStreamState::Done;
                            return Poll::Ready(Some(Err(err)));
                        }
                        Poll::Ready(None) => {
                            let prev =
                                std::mem::replace(&mut this.state, CompressStreamState::Done);
                            if let CompressStreamState::Inline { enc, .. } = prev {
                                return match enc.finish() {
                                    Ok(out) if !out.is_empty() => {
                                        Poll::Ready(Some(Ok(Bytes::from(out))))
                                    }
                                    Ok(_) => Poll::Ready(None),
                                    Err(err) => Poll::Ready(Some(Err(ServerError::internal(
                                        err.to_string(),
                                    )))),
                                };
                            }
                            return Poll::Ready(None);
                        }
                    },
                }
            }
        }
    }

    pub fn compress_stream(enc: CompressionEncoding, input: BoxByteStream) -> BoxByteStream {
        Box::pin(CompressStream {
            state: CompressStreamState::Inline {
                input,
                enc: Enc::new(enc),
                seen_in: 0,
            },
        })
    }
}
