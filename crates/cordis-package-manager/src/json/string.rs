use std::fmt::Write as _;

/// Write `s` as an RFC 8259 JSON double-quoted string into `out`, using chunked byte scanning.
pub(crate) fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => "\\\"",
            b'\\' => "\\\\",
            0x08 => "\\b",
            0x0c => "\\f",
            b'\n' => "\\n",
            b'\r' => "\\r",
            b'\t' => "\\t",
            0x00..=0x1f => {
                if start < i {
                    out.push_str(&s[start..i]);
                }
                let _ = write!(out, "\\u{b:04x}");
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        out.push_str(esc);
        start = i + 1;
    }
    if start < bytes.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

#[inline]
pub(super) fn parse_hex4(bytes: &[u8], pos: usize) -> Option<u16> {
    let slice = bytes.get(pos..pos + 4)?;
    let a = cordis_core::hex_nibble(slice[0])? as u16;
    let b = cordis_core::hex_nibble(slice[1])? as u16;
    let c = cordis_core::hex_nibble(slice[2])? as u16;
    let d = cordis_core::hex_nibble(slice[3])? as u16;
    Some((a << 12) | (b << 8) | (c << 4) | d)
}

/// Unescape the interior of an RFC 8259 JSON string (without the surrounding `"`).
///
/// Rejects unescaped `"`, unescaped control bytes `< 0x20`, invalid escape sequences,
/// truncated `\uXXXX`, and unpaired UTF-16 surrogates by returning `None`.
pub(crate) fn unescape_json_str_inner(inner: &str) -> Option<String> {
    let bytes = inner.as_bytes();
    let mut out = String::with_capacity(inner.len());
    let mut chunk_start = 0;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b < 0x20 {
            return None;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }

        if chunk_start < i {
            out.push_str(&inner[chunk_start..i]);
        }
        i += 1;
        let esc = *bytes.get(i)?;
        match esc {
            b'"' => {
                out.push('"');
                i += 1;
            }
            b'\\' => {
                out.push('\\');
                i += 1;
            }
            b'/' => {
                out.push('/');
                i += 1;
            }
            b'b' => {
                out.push('\x08');
                i += 1;
            }
            b'f' => {
                out.push('\x0c');
                i += 1;
            }
            b'n' => {
                out.push('\n');
                i += 1;
            }
            b'r' => {
                out.push('\r');
                i += 1;
            }
            b't' => {
                out.push('\t');
                i += 1;
            }
            b'u' => {
                i += 1;
                let u1 = parse_hex4(bytes, i)?;
                i += 4;
                if (0xD800..=0xDBFF).contains(&u1) {
                    if bytes.get(i) != Some(&b'\\') || bytes.get(i + 1) != Some(&b'u') {
                        return None;
                    }
                    i += 2;
                    let u2 = parse_hex4(bytes, i)?;
                    i += 4;
                    if !(0xDC00..=0xDFFF).contains(&u2) {
                        return None;
                    }
                    let code = 0x10000 + (((u1 as u32 - 0xD800) << 10) | (u2 as u32 - 0xDC00));
                    out.push(char::from_u32(code)?);
                } else if (0xDC00..=0xDFFF).contains(&u1) {
                    return None;
                } else {
                    out.push(char::from_u32(u1 as u32)?);
                }
            }
            _ => return None,
        }
        chunk_start = i;
    }

    if chunk_start < bytes.len() {
        out.push_str(&inner[chunk_start..]);
    }
    Some(out)
}
