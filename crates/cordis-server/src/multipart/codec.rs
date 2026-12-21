use memchr::memmem::Finder;

use crate::error::{HttpError, ServerError};

use super::types::{FormData, FormEntry, sanitize_content_type};

#[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
fn generate_boundary() -> String {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).expect("OS CSPRNG failed while generating multipart boundary");
    let value = u128::from_be_bytes(random);
    format!("----formdata-cordis-{value:032x}")
}

#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
fn generate_boundary() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};

    static WASM_BOUNDARY_COUNTER: AtomicU64 = AtomicU64::new(1);

    let seq = WASM_BOUNDARY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h1 = RandomState::new().build_hasher();
    h1.write_u64(seq);
    let a = h1.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let b = h2.finish();

    let mut seed = [0u8; 24];
    seed[..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..16].copy_from_slice(&a.to_le_bytes());
    seed[16..24].copy_from_slice(&b.to_le_bytes());

    let digest = cordis_core::integrity::blake3_hash(&seed);
    let mut random = [0u8; 16];
    random.copy_from_slice(&digest.as_bytes()[..16]);
    let value = u128::from_be_bytes(random);
    format!("----formdata-cordis-{value:032x}")
}

fn escape_form_data(value: &str) -> String {
    value
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('"', "%22")
}

pub(super) fn normalize_linefeeds(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push_str("\r\n");
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else if bytes[i] == b'\n' {
            out.push_str("\r\n");
            i += 1;
        } else {
            let ch = value[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

enum PreparedEntry<'a> {
    Text(String),
    File {
        filename: &'a str,
        content_type: &'a str,
        bytes: &'a [u8],
    },
}

impl PreparedEntry<'_> {
    fn payload_bytes(&self) -> &[u8] {
        match self {
            Self::Text(normalized) => normalized.as_bytes(),
            Self::File { bytes, .. } => bytes,
        }
    }
}

/// Encodes [`FormData`] as `multipart/form-data`, returning `(content_type, body_bytes)`.
pub fn encode_form_data(data: &FormData) -> (String, Vec<u8>) {
    encode_form_data_with_boundary(data, generate_boundary)
}

pub(super) fn encode_form_data_with_boundary(
    data: &FormData,
    mut next_boundary: impl FnMut() -> String,
) -> (String, Vec<u8>) {
    let prepared: Vec<(&str, PreparedEntry<'_>)> = data
        .entries()
        .iter()
        .map(|(name, entry)| {
            let prepared_entry = match entry {
                FormEntry::Text(value) => PreparedEntry::Text(normalize_linefeeds(value)),
                FormEntry::File {
                    filename,
                    content_type,
                    bytes,
                } => PreparedEntry::File {
                    filename,
                    content_type,
                    bytes,
                },
            };
            (name.as_str(), prepared_entry)
        })
        .collect();

    let boundary = loop {
        let candidate = next_boundary();
        let finder = Finder::new(candidate.as_bytes());
        let collides = prepared
            .iter()
            .any(|(_, entry)| finder.find(entry.payload_bytes()).is_some());
        if !collides {
            break candidate;
        }
    };

    let mut body = Vec::new();
    for (name, entry) in &prepared {
        let escaped_name = escape_form_data(&normalize_linefeeds(name));
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{escaped_name}\"")
                .as_bytes(),
        );
        match entry {
            PreparedEntry::Text(normalized) => {
                body.extend_from_slice(format!("\r\n\r\n{normalized}\r\n").as_bytes());
            }
            PreparedEntry::File {
                filename,
                content_type,
                bytes,
            } => {
                let escaped_filename = escape_form_data(filename);
                let ct = sanitize_content_type(content_type);
                body.extend_from_slice(
                    format!("; filename=\"{escaped_filename}\"\r\nContent-Type: {ct}\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Parses a `multipart/form-data` body given its `Content-Type` header.
pub fn parse_form_data(content_type: &str, body: &[u8]) -> Result<FormData, ServerError> {
    let boundary = extract_boundary(content_type)
        .ok_or_else(|| HttpError::new(400, Some("Missing multipart boundary")))?;
    let delimiter = format!("--{boundary}").into_bytes();
    let delim_finder = Finder::new(&delimiter);
    let mut form = FormData::new();

    let mut pos = match delim_finder.find(body) {
        Some(idx) => idx + delimiter.len(),
        None => return Ok(form),
    };

    while pos < body.len() {
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }

        let Some((header_end_rel, sep_len)) = find_header_end(&body[pos..]) else {
            break;
        };
        let header_end = pos + header_end_rel;
        let header_str = String::from_utf8_lossy(&body[pos..header_end]);
        let content_start = header_end + sep_len;

        let next_delim_rel = match delim_finder.find(&body[content_start..]) {
            Some(off) => off,
            None => break,
        };
        let mut content_end = content_start + next_delim_rel;
        if content_end >= 2 && &body[content_end - 2..content_end] == b"\r\n" {
            content_end -= 2;
        } else if content_end >= 1 && body[content_end - 1] == b'\n' {
            content_end -= 1;
        }

        let part_bytes = &body[content_start..content_end];
        let mut name = None;
        let mut filename = None;
        let mut part_ct = "application/octet-stream".to_owned();

        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("content-disposition") {
                    let cd = parse_content_disposition(v);
                    name = cd.name;
                    filename = cd.file_name;
                } else if key.eq_ignore_ascii_case("content-type") {
                    part_ct = v.trim().to_owned();
                }
            }
        }

        if let Some(field_name) = name {
            if let Some(fname) = filename {
                form.append_file(field_name, fname, part_ct, part_bytes.to_vec());
            } else {
                form.append_text(field_name, String::from_utf8_lossy(part_bytes).into_owned());
            }
        }

        pos = content_start + next_delim_rel + delimiter.len();
    }

    Ok(form)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ContentDisposition {
    pub(super) name: Option<String>,
    pub(super) file_name: Option<String>,
}

/// Parses `Content-Disposition` header parameters without regular expressions:
/// - Case-insensitive ASCII parameter names (`name`, `filename`, `filename*`)
/// - Quoted strings with backslash unescaping (`\"`, `\\`) and embedded semicolons
/// - RFC 5987 / RFC 8187 `filename*` UTF-8 (and ISO-8859-1) percent-decoding,
///   taking precedence over `filename` per RFC 6266 Section 4.3.
pub(super) fn parse_content_disposition(header_val: &str) -> ContentDisposition {
    let mut name = None;
    let mut filename = None;
    let mut filename_star = None;

    for_each_header_param(header_val, |key, val| {
        if key.eq_ignore_ascii_case("name") {
            name = Some(val);
        } else if key.eq_ignore_ascii_case("filename*") {
            if let Some(decoded) = decode_rfc5987(&val) {
                filename_star = Some(decoded);
            }
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(val);
        }
    });

    ContentDisposition {
        name,
        file_name: filename_star.or(filename),
    }
}

/// Extracts the `boundary` parameter from a `Content-Type` header value
/// using case-insensitive ASCII key matching and quoted-string unescaping.
pub(crate) fn extract_boundary(content_type: &str) -> Option<String> {
    let mut boundary = None;
    for_each_header_param(content_type, |key, val| {
        if key.eq_ignore_ascii_case("boundary") && !val.is_empty() && boundary.is_none() {
            boundary = Some(val);
        }
    });
    boundary
}

/// Validates that `content_type` has a `multipart/*` media type and extracts its boundary.
pub(crate) fn extract_multipart_boundary(content_type: &str) -> Result<String, ServerError> {
    let media_type = content_type
        .split(';')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if media_type.len() < "multipart/".len()
        || !media_type[.."multipart/".len()].eq_ignore_ascii_case("multipart/")
    {
        return Err(HttpError::new(400, Some("Invalid multipart Content-Type"))
            .with_code("INVALID_MULTIPART")
            .into());
    }
    extract_boundary(content_type).ok_or_else(|| {
        HttpError::new(400, Some("Missing multipart boundary"))
            .with_code("INVALID_MULTIPART")
            .into()
    })
}

/// Iterates over `;`-separated `key=value` parameters after the leading header value token,
/// handling quoted strings with backslash escapes and semicolons inside quotes.
fn for_each_header_param(header_val: &str, mut f: impl FnMut(&str, String)) {
    let bytes = header_val.as_bytes();
    let len = bytes.len();

    // Skip the leading media/disposition token up to the first ';'.
    let mut pos = match memchr::memchr(b';', bytes) {
        Some(idx) => idx + 1,
        None => return,
    };

    while pos < len {
        // Skip leading whitespace and stray semicolons.
        while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t' || bytes[pos] == b';') {
            pos += 1;
        }
        if pos >= len {
            break;
        }

        // Scan parameter key up to '=' or ';'.
        let key_start = pos;
        while pos < len && bytes[pos] != b'=' && bytes[pos] != b';' {
            pos += 1;
        }
        if pos >= len || bytes[pos] == b';' {
            pos = pos.saturating_add(1);
            continue;
        }
        let key = header_val[key_start..pos].trim();
        pos += 1; // skip '='

        // Skip whitespace before value.
        while pos < len && (bytes[pos] == b' ' || bytes[pos] == b'\t') {
            pos += 1;
        }

        let val = if pos < len && bytes[pos] == b'"' {
            pos += 1; // skip opening '"'
            let mut unescaped = String::new();
            let mut seg_start = pos;
            while pos < len {
                match bytes[pos] {
                    b'\\' if pos + 1 < len => {
                        unescaped.push_str(&header_val[seg_start..pos]);
                        pos += 1; // skip '\'
                        let ch = header_val[pos..].chars().next().unwrap();
                        unescaped.push(ch);
                        pos += ch.len_utf8();
                        seg_start = pos;
                    }
                    b'"' => {
                        unescaped.push_str(&header_val[seg_start..pos]);
                        pos += 1; // skip closing '"'
                        seg_start = pos;
                        break;
                    }
                    _ => {
                        pos += 1;
                    }
                }
            }
            if seg_start < pos {
                unescaped.push_str(&header_val[seg_start..pos]);
            }
            // Skip any trailing characters up to the next ';'.
            if let Some(semi) = memchr::memchr(b';', &bytes[pos..]) {
                pos += semi + 1;
            } else {
                pos = len;
            }
            unescaped
        } else {
            let val_start = pos;
            if let Some(semi) = memchr::memchr(b';', &bytes[pos..]) {
                let raw = header_val[val_start..pos + semi].trim();
                pos += semi + 1;
                raw.to_owned()
            } else {
                let raw = header_val[val_start..len].trim();
                pos = len;
                raw.to_owned()
            }
        };

        if !key.is_empty() {
            f(key, val);
        }
    }
}

/// Decodes an RFC 5987 / RFC 8187 `ext-value` (`charset'language'value-chars`).
fn decode_rfc5987(raw: &str) -> Option<String> {
    let (charset, rest) = raw.split_once('\'')?;
    let (_lang, encoded) = rest.split_once('\'')?;

    if charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("utf8") {
        let decoded_bytes = percent_decode_bytes(encoded.as_bytes());
        String::from_utf8(decoded_bytes).ok()
    } else if charset.eq_ignore_ascii_case("iso-8859-1") {
        let decoded_bytes = percent_decode_bytes(encoded.as_bytes());
        Some(decoded_bytes.into_iter().map(char::from).collect())
    } else {
        None
    }
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(hi), Some(lo)) = (
                decode_hex_nibble(input[i + 1]),
                decode_hex_nibble(input[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// Finds the end of a part header block (`\r\n\r\n`, `\n\n`, or leading `\r\n`/`\n` for empty headers).
/// Returns `(header_len, separator_len)`.
pub(super) fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.starts_with(b"\r\n") {
        return Some((0, 2));
    }
    if buf.starts_with(b"\n") {
        return Some((0, 1));
    }
    let crlf = memchr::memmem::find(buf, b"\r\n\r\n");
    let lf = memchr::memmem::find(buf, b"\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a <= b {
                Some((a, 4))
            } else {
                Some((b, 2))
            }
        }
        (Some(a), None) => Some((a, 4)),
        (None, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}
