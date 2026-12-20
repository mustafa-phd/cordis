//! Extension-based MIME lookup and single-open magic-byte stream sniffing.

use std::collections::VecDeque;

use cordis_fs::{ByteStream, FsError};
use futures_util::stream::{self, StreamExt};

/// Maximum bytes buffered while probing MIME type from the first open stream (1 MiB).
pub const MAX_PROBE_BYTES: usize = 1024 * 1024;

/// Maps a filename or extension to its HTTP `Content-Type` header value (including
/// `; charset=utf-8` for textual types), matching `mime-types`'s `contentType()`.
pub fn content_type(filename: &str) -> Option<&'static str> {
    let base = filename.rsplit('/').next().unwrap_or(filename);
    let dot = base.rfind('.')?;
    if dot == 0 || dot + 1 >= base.len() {
        return None;
    }
    let ext = &base[dot + 1..];
    mime_for_extension(ext)
}

fn mime_for_extension(ext: &str) -> Option<&'static str> {
    let lower = ext.to_ascii_lowercase();
    match lower.as_str() {
        // Text & Web
        "html" | "htm" | "shtml" => Some("text/html; charset=utf-8"),
        "css" => Some("text/css; charset=utf-8"),
        "js" | "mjs" | "cjs" => Some("text/javascript; charset=utf-8"),
        "json" | "map" => Some("application/json; charset=utf-8"),
        "txt" | "text" | "conf" | "def" | "list" | "log" | "in" | "ini" => {
            Some("text/plain; charset=utf-8")
        }
        "xml" | "xsl" => Some("application/xml; charset=utf-8"),
        "svg" | "svgz" => Some("image/svg+xml"),
        "md" | "markdown" => Some("text/markdown; charset=utf-8"),
        "csv" => Some("text/csv; charset=utf-8"),
        "yaml" | "yml" => Some("text/yaml; charset=utf-8"),
        "toml" => Some("application/toml; charset=utf-8"),
        "ts" | "mts" | "cts" => Some("video/mp2t"),
        "jsx" => Some("text/jsx; charset=utf-8"),
        "tsx" => Some("text/tsx; charset=utf-8"),
        "webmanifest" => Some("application/manifest+json; charset=utf-8"),
        // Images
        "png" => Some("image/png"),
        "jpg" | "jpeg" | "jpe" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "ico" => Some("image/vnd.microsoft.icon"),
        "bmp" => Some("image/bmp"),
        "tif" | "tiff" => Some("image/tiff"),
        // Fonts
        "woff" => Some("font/woff"),
        "woff2" => Some("font/woff2"),
        "ttf" => Some("font/ttf"),
        "otf" => Some("font/otf"),
        "eot" => Some("application/vnd.ms-fontobject"),
        // Archives & Binaries
        "zip" => Some("application/zip"),
        "gz" => Some("application/gzip"),
        "tar" => Some("application/x-tar"),
        "bz2" => Some("application/x-bzip2"),
        "xz" => Some("application/x-xz"),
        "7z" => Some("application/x-7z-compressed"),
        "pdf" => Some("application/pdf"),
        "wasm" => Some("application/wasm"),
        "bin" | "dms" | "lrf" | "mar" | "so" | "dist" | "distz" | "pkg" | "bpk" | "dump"
        | "elc" | "deploy" | "exe" | "dll" | "deb" | "dmg" | "iso" | "img" | "msi" | "msp"
        | "msm" | "buffer" => Some("application/octet-stream"),
        // Media
        "mp4" | "mp4v" | "mpg4" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "ogg" | "oga" | "spx" | "opus" => Some("audio/ogg"),
        "ogv" => Some("video/ogg"),
        "mp3" | "mpga" | "mp2" | "mp2a" | "m2a" | "m3a" => Some("audio/mpeg"),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "m4a" => Some("audio/mp4"),
        _ => None,
    }
}

/// Decision returned by the incremental magic-byte sniffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniffDecision {
    /// Confidently identified a MIME type.
    Found(&'static str),
    /// Need more bytes from the stream before concluding.
    NeedMore,
    /// Not a recognized binary signature.
    Unknown,
}

/// Inspects `data` for common binary file signatures without regexes.
///
/// For ZIP archives (`PK\x03\x04`), walks the stored local file header(s) to confirm the
/// central directory (`PK\x01\x02`) or end-of-central-directory (`PK\x05\x06`) record,
/// matching `file-type`'s streaming ZIP detection and respecting `MAX_PROBE_BYTES`.
pub fn sniff_magic_bytes(data: &[u8]) -> SniffDecision {
    if data.is_empty() {
        return SniffDecision::NeedMore;
    }

    // PNG: 89 50 4E 47 0D 0A 1A 0A
    if data.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return SniffDecision::Found("image/png");
    }
    if data.len() < 8 && [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A].starts_with(data) {
        return SniffDecision::NeedMore;
    }

    // JPEG: FF D8 FF
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return SniffDecision::Found("image/jpeg");
    }
    if data.len() < 3 && [0xFF, 0xD8, 0xFF].starts_with(data) {
        return SniffDecision::NeedMore;
    }

    // GIF: GIF87a / GIF89a
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return SniffDecision::Found("image/gif");
    }
    if data.len() < 6 && (b"GIF87a".starts_with(data) || b"GIF89a".starts_with(data)) {
        return SniffDecision::NeedMore;
    }

    // WebP: RIFF....WEBP
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return SniffDecision::Found("image/webp");
    }
    if data.len() < 12 && (b"RIFF".starts_with(data) || data.starts_with(b"RIFF")) {
        return SniffDecision::NeedMore;
    }

    // PDF: %PDF-
    if data.starts_with(b"%PDF-") {
        return SniffDecision::Found("application/pdf");
    }
    if data.len() < 5 && b"%PDF-".starts_with(data) {
        return SniffDecision::NeedMore;
    }

    // GZIP: 1F 8B 08
    if data.starts_with(&[0x1F, 0x8B, 0x08]) {
        return SniffDecision::Found("application/gzip");
    }
    if data.len() < 3 && [0x1F, 0x8B, 0x08].starts_with(data) {
        return SniffDecision::NeedMore;
    }

    // WASM: 00 61 73 6D 01 00 00 00
    if data.starts_with(&[0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]) {
        return SniffDecision::Found("application/wasm");
    }
    if data.len() < 8 && [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00].starts_with(data) {
        return SniffDecision::NeedMore;
    }

    // ZIP: PK\x03\x04 (local header) or PK\x05\x06 (empty archive EOCD)
    if data.starts_with(b"PK\x05\x06") {
        return SniffDecision::Found("application/zip");
    }
    if data.starts_with(b"PK\x03\x04") {
        return sniff_zip(data);
    }
    if data.len() < 4 && (b"PK\x03\x04".starts_with(data) || b"PK\x05\x06".starts_with(data)) {
        return SniffDecision::NeedMore;
    }

    // MP4 / ISO BMFF: ....ftyp
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return SniffDecision::Found("video/mp4");
    }
    if data.len() < 12 && data[0] == 0x00 {
        return SniffDecision::NeedMore;
    }

    SniffDecision::Unknown
}

fn sniff_zip(data: &[u8]) -> SniffDecision {
    let mut offset = 0usize;
    loop {
        if offset + 4 > data.len() {
            return SniffDecision::NeedMore;
        }
        let sig = &data[offset..offset + 4];
        if sig == b"PK\x01\x02" || sig == b"PK\x05\x06" {
            return SniffDecision::Found("application/zip");
        }
        if sig != b"PK\x03\x04" {
            return SniffDecision::Unknown;
        }
        if offset + 30 > data.len() {
            return SniffDecision::NeedMore;
        }
        let compressed_size = u32::from_le_bytes([
            data[offset + 18],
            data[offset + 19],
            data[offset + 20],
            data[offset + 21],
        ]) as usize;
        let filename_len = u16::from_le_bytes([data[offset + 26], data[offset + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[offset + 28], data[offset + 29]]) as usize;
        let Some(next) = offset
            .checked_add(30)
            .and_then(|v| v.checked_add(filename_len))
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(compressed_size))
        else {
            return SniffDecision::Unknown;
        };
        if next > data.len() {
            return SniffDecision::NeedMore;
        }
        offset = next;
    }
}

/// Outcome of probing an already-opened [`ByteStream`] for its MIME type.
pub struct StreamProbeResult {
    /// Detected MIME type, if any.
    pub mime: Option<&'static str>,
    /// Buffered chunks pulled during probing, to be replayed in order.
    pub buffered: VecDeque<Vec<u8>>,
    /// Whether the underlying stream reached EOF during probing.
    pub eof: bool,
    /// First mid-stream error encountered during probing, if any.
    pub error: Option<FsError>,
}

/// Sniffs the MIME type from an already-opened stream without opening a second file stream.
/// Pulled chunks are buffered up to `max_probe_bytes` for replay into the HTTP response body.
pub async fn probe_stream_mime(
    stream: &mut ByteStream,
    first_chunk: Vec<u8>,
    max_probe_bytes: usize,
) -> StreamProbeResult {
    let mut buffered = VecDeque::new();
    let mut probe_buf = Vec::new();
    let mut buffered_bytes = first_chunk.len();
    probe_buf.extend_from_slice(&first_chunk);
    buffered.push_back(first_chunk);

    let mut eof = false;
    let mut error = None;
    let mut mime = None;

    loop {
        match sniff_magic_bytes(&probe_buf) {
            SniffDecision::Found(found) => {
                mime = Some(found);
                break;
            }
            SniffDecision::Unknown => {
                break;
            }
            SniffDecision::NeedMore => {
                if buffered_bytes >= max_probe_bytes {
                    break;
                }
                match stream.next().await {
                    None => {
                        eof = true;
                        break;
                    }
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        buffered_bytes += chunk.len();
                        probe_buf.extend_from_slice(&chunk);
                        buffered.push_back(chunk);
                    }
                    Some(Err(err)) => {
                        error = Some(err);
                        break;
                    }
                }
            }
        }
    }

    StreamProbeResult {
        mime,
        buffered,
        eof,
        error,
    }
}

/// Builds a response body stream that replays buffered probe chunks in order before surfacing
/// any recorded probe error, EOF, or live chunks from `stream`.
pub fn create_replay_stream(
    stream: ByteStream,
    probe: StreamProbeResult,
) -> cordis_server::BoxByteStream {
    struct ReplayState {
        buffered: VecDeque<Vec<u8>>,
        eof: bool,
        error: Option<FsError>,
        stream: Option<ByteStream>,
    }

    let state = ReplayState {
        buffered: probe.buffered,
        eof: probe.eof,
        error: probe.error,
        stream: if probe.eof { None } else { Some(stream) },
    };

    Box::pin(stream::unfold(state, |mut state| async move {
        if let Some(chunk) = state.buffered.pop_front() {
            return Some((Ok(cordis_server::Bytes::from(chunk)), state));
        }
        if let Some(err) = state.error.take() {
            state.eof = true;
            state.stream = None;
            return Some((
                Err(cordis_server::ServerError::internal(err.to_string())),
                state,
            ));
        }
        if state.eof {
            return None;
        }
        let s = state.stream.as_mut()?;
        match s.next().await {
            Some(Ok(chunk)) => Some((Ok(cordis_server::Bytes::from(chunk)), state)),
            Some(Err(err)) => {
                state.eof = true;
                state.stream = None;
                Some((
                    Err(cordis_server::ServerError::internal(err.to_string())),
                    state,
                ))
            }
            None => None,
        }
    }))
}
