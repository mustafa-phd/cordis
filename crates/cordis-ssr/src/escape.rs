//! SIMD-accelerated zero-allocation HTML escaping, URL sanitization, and fragment sanitization.

use std::borrow::Cow;

use memchr::{memchr, memchr2, memchr3};

/// All 13 HTML5 void elements that must never emit a closing tag.
pub const VOID_TAGS: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];

#[inline]
fn any_ci(s: &str, list: &[&str]) -> bool {
    list.iter().any(|c| s.eq_ignore_ascii_case(c))
}

#[inline]
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')
}

/// Returns `true` if `tag` is one of the 13 HTML5 void elements (ASCII case-insensitive).
#[inline]
pub fn is_void_tag(tag: &str) -> bool {
    match tag.len() {
        2 => any_ci(tag, &["br", "hr"]),
        3 => any_ci(tag, &["col", "img", "wbr"]),
        4 => any_ci(tag, &["area", "base", "link", "meta"]),
        5 => any_ci(tag, &["embed", "input", "track"]),
        6 => tag.eq_ignore_ascii_case("source"),
        _ => false,
    }
}

/// Defense-in-depth check that a tag or attribute name contains only `[A-Za-z0-9_:-]`.
#[inline]
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(is_name_byte)
}

/// Classifies URL-bearing HTML/SVG attributes in O(1) time (ASCII case-insensitive).
#[inline]
pub fn is_url_attr(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("src"),
        4 => any_ci(name, &["href", "cite", "data"]),
        6 => any_ci(name, &["action", "poster"]),
        10 => any_ci(name, &["formaction", "xlink:href"]),
        _ => false,
    }
}

/// Classifies inline HTML/SVG event handler attributes (`on*` in any ASCII case) in O(1) time.
#[inline]
pub fn is_event_handler_attr(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() > 2 && b[0].eq_ignore_ascii_case(&b'o') && b[1].eq_ignore_ascii_case(&b'n')
}

/// Classifies the `iframe` `srcdoc` attribute (ASCII case-insensitive) in O(1) time.
#[inline]
pub fn is_srcdoc_attr(name: &str) -> bool {
    name.len() == 6 && name.eq_ignore_ascii_case("srcdoc")
}

/// Classifies the `srcset` attribute (ASCII case-insensitive) in O(1) time.
#[inline]
pub fn is_srcset_attr(name: &str) -> bool {
    name.len() == 6 && name.eq_ignore_ascii_case("srcset")
}

#[inline]
fn find_text_special(bytes: &[u8]) -> Option<usize> {
    memchr3(b'&', b'<', b'>', bytes)
}

#[inline]
fn find_attr_special(bytes: &[u8]) -> Option<usize> {
    let a = memchr3(b'&', b'<', b'>', bytes);
    memchr2(b'"', b'\'', &bytes[..a.unwrap_or(bytes.len())]).or(a)
}

#[inline]
fn escape_bytes_from(
    s: &str,
    first: usize,
    out: &mut String,
    find: fn(&[u8]) -> Option<usize>,
    map: fn(u8) -> &'static str,
) {
    let bytes = s.as_bytes();
    let mut pos = first;
    let mut last = 0;
    loop {
        if last < pos {
            out.push_str(&s[last..pos]);
        }
        out.push_str(map(bytes[pos]));
        last = pos + 1;
        match find(&bytes[last..]) {
            Some(rel) => pos = last + rel,
            None => break,
        }
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
}

#[inline]
fn text_esc(b: u8) -> &'static str {
    match b {
        b'&' => "&amp;",
        b'<' => "&lt;",
        _ => "&gt;",
    }
}

#[inline]
fn attr_esc(b: u8) -> &'static str {
    match b {
        b'&' => "&amp;",
        b'<' => "&lt;",
        b'>' => "&gt;",
        b'"' => "&quot;",
        _ => "&#39;",
    }
}

#[inline]
fn cow_escape(
    s: &str,
    first: Option<usize>,
    extra: usize,
    write: impl FnOnce(usize, &mut String),
) -> Cow<'_, str> {
    let Some(first) = first else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + extra);
    write(first, &mut out);
    Cow::Owned(out)
}

/// Escapes HTML text content (`&`, `<`, `>`) using SIMD `memchr3` scanning.
#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
    cow_escape(s, find_text_special(s.as_bytes()), 8, |f, o| {
        escape_bytes_from(s, f, o, find_text_special, text_esc);
    })
}

/// Appends HTML-escaped text directly into `out` using SIMD `memchr3` scanning.
#[inline]
pub fn write_escaped_text(s: &str, out: &mut String) {
    match find_text_special(s.as_bytes()) {
        None => out.push_str(s),
        Some(first) => escape_bytes_from(s, first, out, find_text_special, text_esc),
    }
}

/// Escapes HTML attribute values (`&`, `<`, `>`, `"`, `'`) using SIMD `memchr` scanning.
#[inline]
pub fn escape_attr(s: &str) -> Cow<'_, str> {
    cow_escape(s, find_attr_special(s.as_bytes()), 8, |f, o| {
        escape_bytes_from(s, f, o, find_attr_special, attr_esc);
    })
}

/// Appends HTML-escaped attribute text directly into `out` using SIMD `memchr` scanning.
#[inline]
pub fn write_escaped_attr(s: &str, out: &mut String) {
    match find_attr_special(s.as_bytes()) {
        None => out.push_str(s),
        Some(first) => escape_bytes_from(s, first, out, find_attr_special, attr_esc),
    }
}

#[inline]
fn find_close_seq(bytes: &[u8], mut start: usize) -> Option<usize> {
    while let Some(rel) = memchr(b'<', &bytes[start..]) {
        let i = start + rel;
        if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return Some(i);
        }
        start = i + 1;
    }
    None
}

#[inline]
fn find_template_close(bytes: &[u8], mut start: usize) -> Option<usize> {
    const NEEDLE: &[u8; 10] = b"</template";
    while start + NEEDLE.len() <= bytes.len() {
        let Some(rel) = memchr(b'<', &bytes[start..=bytes.len() - NEEDLE.len()]) else {
            break;
        };
        let i = start + rel;
        if bytes[i + 1] == b'/' && bytes[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE) {
            return Some(i);
        }
        start = i + 1;
    }
    None
}

#[inline]
fn write_seq_replaced(
    s: &str,
    first: usize,
    skip: usize,
    replacement: &str,
    find: fn(&[u8], usize) -> Option<usize>,
    out: &mut String,
) {
    let bytes = s.as_bytes();
    let mut last = 0;
    let mut pos = first;
    loop {
        if last < pos {
            out.push_str(&s[last..pos]);
        }
        out.push_str(replacement);
        last = pos + skip;
        match find(bytes, last) {
            Some(next) => pos = next,
            None => break,
        }
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
}

/// Escapes inline `<style>` content by replacing every `</` sequence with `<\/`.
#[inline]
pub fn escape_style(css: &str) -> Cow<'_, str> {
    cow_escape(css, find_close_seq(css.as_bytes(), 0), 8, |f, o| {
        write_seq_replaced(css, f, 2, "<\\/", find_close_seq, o);
    })
}

/// Appends `<style>`-escaped CSS directly into `out`.
#[inline]
pub fn write_escaped_style(css: &str, out: &mut String) {
    match find_close_seq(css.as_bytes(), 0) {
        None => out.push_str(css),
        Some(first) => write_seq_replaced(css, first, 2, "<\\/", find_close_seq, out),
    }
}

/// Escapes case-insensitive `</template` sequences by replacing `<` with `&lt;`.
#[inline]
pub fn escape_template(s: &str) -> Cow<'_, str> {
    cow_escape(s, find_template_close(s.as_bytes(), 0), 8, |f, o| {
        write_seq_replaced(s, f, 1, "&lt;", find_template_close, o);
    })
}

/// Appends markup into `out` while escaping any case-insensitive `</template` sequences.
#[inline]
pub fn write_escaped_template(s: &str, out: &mut String) {
    match find_template_close(s.as_bytes(), 0) {
        None => out.push_str(s),
        Some(first) => write_seq_replaced(s, first, 1, "&lt;", find_template_close, out),
    }
}

#[inline]
fn find_script_json_special(json: &str) -> Option<usize> {
    json.char_indices()
        .find(|&(_, ch)| matches!(ch, '<' | '>' | '&' | '\u{2028}' | '\u{2029}'))
        .map(|(i, _)| i)
}

fn write_escaped_script_json_from(json: &str, first: usize, out: &mut String) {
    out.push_str(&json[..first]);
    let mut last = first;
    for (offset, ch) in json[first..].char_indices() {
        let esc = match ch {
            '<' => r"\u003c",
            '>' => r"\u003e",
            '&' => r"\u0026",
            '\u{2028}' => r"\u2028",
            '\u{2029}' => r"\u2029",
            _ => continue,
        };
        let idx = first + offset;
        if last < idx {
            out.push_str(&json[last..idx]);
        }
        out.push_str(esc);
        last = idx + ch.len_utf8();
    }
    if last < json.len() {
        out.push_str(&json[last..]);
    }
}

/// Escapes serialized JSON for safe embedding inside an HTML `<script>` element.
#[inline]
pub fn escape_script_json(json: &str) -> Cow<'_, str> {
    cow_escape(json, find_script_json_special(json), 16, |f, o| {
        write_escaped_script_json_from(json, f, o);
    })
}

/// Appends `<script>`-safe JSON directly into `out`.
#[inline]
pub fn write_escaped_script_json(json: &str, out: &mut String) {
    match find_script_json_special(json) {
        None => out.push_str(json),
        Some(first) => write_escaped_script_json_from(json, first, out),
    }
}

/// Sanitizes a URL attribute value against dangerous URI schemes without regex or allocation.
#[inline]
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
    let trimmed = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
    for (i, &b) in trimmed.as_bytes().iter().enumerate() {
        match b {
            b'/' | b'?' | b'#' => return Cow::Borrowed(trimmed),
            b':' => {
                let s = &trimmed[..i];
                let allowed = match s.len() {
                    3 => s.eq_ignore_ascii_case("tel"),
                    4 => s.eq_ignore_ascii_case("http"),
                    5 => s.eq_ignore_ascii_case("https"),
                    6 => s.eq_ignore_ascii_case("mailto"),
                    _ => false,
                };
                return Cow::Borrowed(if allowed { trimmed } else { "about:blank" });
            }
            _ => {}
        }
    }
    Cow::Borrowed(trimmed)
}

/// Sanitizes an HTML `srcset` attribute value, validating each candidate URL via [`sanitize_url_attr`].
#[inline]
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
    let bytes = srcset.as_bytes();
    let len = bytes.len();
    let (mut i, mut last_copied) = (0usize, 0usize);
    let mut out: Option<String> = None;

    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let url_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut url_end = i;
        while url_end > url_start && bytes[url_end - 1] == b',' {
            url_end -= 1;
        }
        let had_comma = url_end < i;
        if url_end > url_start {
            let url = &srcset[url_start..url_end];
            let sanitized = sanitize_url_attr(url);
            if sanitized.as_ref() != url {
                let buf = out.get_or_insert_with(|| String::with_capacity(len + 16));
                if last_copied < url_start {
                    buf.push_str(&srcset[last_copied..url_start]);
                }
                buf.push_str(sanitized.as_ref());
                last_copied = url_end;
            }
        }
        if !had_comma {
            let mut in_parens = false;
            while i < len {
                match bytes[i] {
                    b'(' => in_parens = true,
                    b')' => in_parens = false,
                    b',' if !in_parens => {
                        i += 1;
                        break;
                    }
                    _ => {}
                }
                i += 1;
            }
        }
    }

    match out {
        None => Cow::Borrowed(srcset),
        Some(mut buf) => {
            if last_copied < len {
                buf.push_str(&srcset[last_copied..]);
            }
            Cow::Owned(buf)
        }
    }
}

#[inline]
fn is_allowed_tag(tag: &str) -> bool {
    match tag.len() {
        1 => any_ci(tag, &["a", "b", "i", "p", "q", "s", "u"]),
        2 => any_ci(
            tag,
            &[
                "br", "dd", "dl", "dt", "em", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "li", "ol",
                "rp", "rt", "td", "th", "tr", "ul",
            ],
        ),
        3 => any_ci(
            tag,
            &[
                "bdi", "bdo", "col", "del", "dfn", "div", "img", "ins", "kbd", "nav", "pre", "sub",
                "sup", "var", "wbr",
            ],
        ),
        4 => any_ci(
            tag,
            &[
                "abbr", "cite", "code", "data", "main", "mark", "ruby", "samp", "span", "time",
            ],
        ),
        5 => any_ci(tag, &["aside", "small", "table", "tbody", "tfoot", "thead"]),
        6 => any_ci(
            tag,
            &["figure", "footer", "header", "hgroup", "search", "strong"],
        ),
        7 => any_ci(
            tag,
            &[
                "address", "article", "caption", "details", "picture", "section", "summary",
            ],
        ),
        8 => tag.eq_ignore_ascii_case("colgroup"),
        10 => any_ci(tag, &["blockquote", "figcaption"]),
        _ => false,
    }
}

#[inline]
fn is_allowed_attr(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() > 5
        && (b[..5].eq_ignore_ascii_case(b"aria-") || b[..5].eq_ignore_ascii_case(b"data-"))
    {
        return true;
    }
    match name.len() {
        2 => name.eq_ignore_ascii_case("id"),
        3 => any_ci(name, &["alt", "rel", "src"]),
        4 => any_ci(name, &["href", "role"]),
        5 => any_ci(name, &["class", "title"]),
        6 => any_ci(name, &["srcset", "target"]),
        _ => false,
    }
}

#[inline]
fn is_raw_text_drop_tag(tag: &str) -> bool {
    match tag.len() {
        3 => tag.eq_ignore_ascii_case("xmp"),
        5 => any_ci(tag, &["style", "title"]),
        6 => any_ci(tag, &["script", "iframe"]),
        7 => tag.eq_ignore_ascii_case("noembed"),
        8 => any_ci(tag, &["textarea", "noframes", "noscript"]),
        9 => tag.eq_ignore_ascii_case("plaintext"),
        _ => false,
    }
}

#[inline]
fn is_nested_drop_tag(tag: &str) -> bool {
    match tag.len() {
        3 => tag.eq_ignore_ascii_case("svg"),
        4 => tag.eq_ignore_ascii_case("math"),
        6 => any_ci(tag, &["object", "applet"]),
        8 => tag.eq_ignore_ascii_case("template"),
        _ => false,
    }
}

fn decode_html_entities(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first_amp) = memchr(b'&', bytes) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first_amp]);
    let (mut i, len) = (first_amp, bytes.len());

    while i < len {
        if bytes[i] != b'&' {
            let next = memchr(b'&', &bytes[i..]).map_or(len, |r| i + r);
            out.push_str(&s[i..next]);
            i = next;
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'#' {
            let mut pos = i + 2;
            let is_hex = pos < len && matches!(bytes[pos], b'x' | b'X');
            pos += usize::from(is_hex);
            let digits_start = pos;
            let (mut val, mut overflow) = (0u32, false);
            while pos < len {
                let d = match bytes[pos] {
                    b @ b'0'..=b'9' => (b - b'0') as u32,
                    b @ b'a'..=b'f' if is_hex => (b - b'a' + 10) as u32,
                    b @ b'A'..=b'F' if is_hex => (b - b'A' + 10) as u32,
                    _ => break,
                };
                match val
                    .checked_mul(if is_hex { 16 } else { 10 })
                    .and_then(|v| v.checked_add(d))
                {
                    Some(next) if next <= 0x10_FFFF => val = next,
                    _ => overflow = true,
                }
                pos += 1;
            }
            if pos > digits_start {
                if pos < len && bytes[pos] == b';' {
                    pos += 1;
                }
                out.push(if !overflow && val != 0 {
                    char::from_u32(val).unwrap_or('\u{FFFD}')
                } else {
                    '\u{FFFD}'
                });
                i = pos;
                continue;
            }
        } else if let Some(semi_rel) = memchr(b';', &bytes[i + 1..(i + 7).min(len)]) {
            let ent = &s[i + 1..i + 1 + semi_rel];
            let decoded = match ent.len() {
                2 if ent.eq_ignore_ascii_case("lt") => Some('<'),
                2 if ent.eq_ignore_ascii_case("gt") => Some('>'),
                3 if ent.eq_ignore_ascii_case("amp") => Some('&'),
                4 if ent.eq_ignore_ascii_case("quot") => Some('"'),
                4 if ent.eq_ignore_ascii_case("apos") => Some('\''),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi_rel + 2;
                continue;
            }
        }
        out.push('&');
        i += 1;
    }
    Cow::Owned(out)
}

#[inline]
fn push_ascii_lowercase(s: &str, out: &mut String) {
    if !s.bytes().any(|b| b.is_ascii_uppercase()) {
        out.push_str(s);
    } else {
        out.extend(s.bytes().map(|b| b.to_ascii_lowercase() as char));
    }
}

#[inline]
fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

#[inline]
fn scan_name(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && is_name_byte(bytes[pos]) {
        pos += 1;
    }
    pos
}

#[inline]
fn skip_to_gt(bytes: &[u8], start: usize) -> usize {
    memchr(b'>', &bytes[start..]).map_or(bytes.len(), |r| start + r + 1)
}

#[inline]
fn skip_html_comment(bytes: &[u8], start: usize) -> usize {
    let body = start + 4;
    if body >= bytes.len() {
        return bytes.len();
    }
    if bytes[body] == b'>' {
        return body + 1;
    }
    if body + 1 < bytes.len() && bytes[body] == b'-' && bytes[body + 1] == b'>' {
        return body + 2;
    }
    let mut i = body;
    while i + 2 < bytes.len() {
        let Some(rel) = memchr(b'-', &bytes[i..bytes.len() - 2]) else {
            break;
        };
        i += rel;
        if bytes[i + 1] == b'-' {
            if bytes[i + 2] == b'>' {
                return i + 3;
            }
            if i + 3 < bytes.len() && bytes[i + 2] == b'!' && bytes[i + 3] == b'>' {
                return i + 4;
            }
        }
        i += 1;
    }
    bytes.len()
}

#[inline]
fn skip_raw_text_element(bytes: &[u8], start: usize, tag_name: &str) -> usize {
    if tag_name.eq_ignore_ascii_case("plaintext") {
        return bytes.len();
    }
    let tb = tag_name.as_bytes();
    let mut i = start;
    while i + 2 + tb.len() <= bytes.len() {
        let Some(rel) = memchr(b'<', &bytes[i..=bytes.len() - 2 - tb.len()]) else {
            break;
        };
        i += rel;
        let after = i + 2 + tb.len();
        if bytes[i + 1] == b'/' && bytes[i + 2..after].eq_ignore_ascii_case(tb) {
            if after >= bytes.len() {
                return bytes.len();
            }
            if bytes[after].is_ascii_whitespace() || matches!(bytes[after], b'/' | b'>') {
                return skip_to_gt(bytes, after);
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_nested_drop_element(html: &str, mut i: usize, tag_name: &str) -> usize {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut depth = 1usize;

    while i < len && depth > 0 {
        let Some(rel) = memchr(b'<', &bytes[i..]) else {
            return len;
        };
        i += rel;
        if bytes[i..].starts_with(b"<!--") {
            i = skip_html_comment(bytes, i);
            continue;
        }
        if i + 1 >= len {
            return len;
        }
        if bytes[i + 1] == b'/' {
            let end = scan_name(bytes, i + 2);
            let close_name = &html[i + 2..end];
            let Some(gt_rel) = memchr(b'>', &bytes[end..]) else {
                return len;
            };
            if close_name.eq_ignore_ascii_case(tag_name) {
                depth -= 1;
            }
            i = end + gt_rel + 1;
        } else if bytes[i + 1].is_ascii_alphabetic() {
            let mut pos = scan_name(bytes, i + 1);
            let open_name = &html[i + 1..pos];
            let (mut self_closing, mut closed) = (false, false);
            while pos < len {
                match bytes[pos] {
                    b'"' | b'\'' => {
                        let q = bytes[pos];
                        let Some(q_rel) = memchr(q, &bytes[pos + 1..]) else {
                            return len;
                        };
                        pos += q_rel + 2;
                    }
                    b'/' if pos + 1 < len && bytes[pos + 1] == b'>' => {
                        self_closing = true;
                        pos += 2;
                        closed = true;
                        break;
                    }
                    b'>' => {
                        pos += 1;
                        closed = true;
                        break;
                    }
                    _ => pos += 1,
                }
            }
            if !closed {
                return len;
            }
            i = pos;
            if open_name.eq_ignore_ascii_case(tag_name) {
                if !self_closing {
                    depth = depth.saturating_add(1);
                }
            } else if is_raw_text_drop_tag(open_name) {
                i = skip_raw_text_element(bytes, i, open_name);
            }
        } else {
            i += 1;
        }
    }
    i
}

/// Sanitizes an untrusted HTML fragment using a zero-regex, single-pass allowlist parser.
pub fn sanitize_html_fragment(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut attrs: Vec<(&str, Option<&str>)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'<' {
            let next = memchr(b'<', &bytes[i..]).map_or(len, |r| i + r);
            write_escaped_text(&decode_html_entities(&html[i..next]), &mut out);
            i = next;
            continue;
        }
        if bytes[i..].starts_with(b"<!--") {
            i = skip_html_comment(bytes, i);
            continue;
        }
        if i + 1 < len && matches!(bytes[i + 1], b'!' | b'?') {
            if i + 9 <= len && bytes[i..i + 9].eq_ignore_ascii_case(b"<![cdata[") {
                let mut pos = i + 9;
                i = len;
                while pos + 2 < len {
                    let Some(rel) = memchr(b']', &bytes[pos..len - 2]) else {
                        break;
                    };
                    pos += rel;
                    if bytes[pos + 1] == b']' && bytes[pos + 2] == b'>' {
                        i = pos + 3;
                        break;
                    }
                    pos += 1;
                }
            } else {
                i = skip_to_gt(bytes, i + 2);
            }
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'/' {
            if i + 2 >= len || !bytes[i + 2].is_ascii_alphabetic() {
                i = skip_to_gt(bytes, (i + 2).min(len));
                continue;
            }
            let end = scan_name(bytes, i + 2);
            let tag_name = &html[i + 2..end];
            let Some(gt_rel) = memchr(b'>', &bytes[end..]) else {
                break;
            };
            i = end + gt_rel + 1;
            if is_allowed_tag(tag_name) && !is_void_tag(tag_name) {
                out.push_str("</");
                push_ascii_lowercase(tag_name, &mut out);
                out.push('>');
            }
            continue;
        }
        if i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            let mut pos = scan_name(bytes, i + 1);
            let tag_name = &html[i + 1..pos];
            let allowed = is_allowed_tag(tag_name);
            attrs.clear();
            let (mut self_closing, mut closed) = (false, false);

            while pos < len {
                pos = skip_ws(bytes, pos);
                if pos >= len {
                    break;
                }
                if bytes[pos] == b'>' {
                    pos += 1;
                    closed = true;
                    break;
                }
                if bytes[pos] == b'/' {
                    if pos + 1 < len && bytes[pos + 1] == b'>' {
                        self_closing = true;
                        pos += 2;
                        closed = true;
                        break;
                    }
                    pos += 1;
                    continue;
                }
                let attr_start = pos;
                while pos < len
                    && !bytes[pos].is_ascii_whitespace()
                    && !matches!(bytes[pos], b'=' | b'>' | b'/')
                {
                    pos += 1;
                }
                if pos == attr_start {
                    pos += 1;
                    continue;
                }
                let attr_name = &html[attr_start..pos];
                pos = skip_ws(bytes, pos);
                let attr_val = if pos < len && bytes[pos] == b'=' {
                    pos = skip_ws(bytes, pos + 1);
                    if pos < len && matches!(bytes[pos], b'"' | b'\'') {
                        let q = bytes[pos];
                        pos += 1;
                        let Some(q_rel) = memchr(q, &bytes[pos..]) else {
                            break;
                        };
                        let val = &html[pos..pos + q_rel];
                        pos += q_rel + 1;
                        Some(val)
                    } else {
                        let val_start = pos;
                        while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' {
                            pos += 1;
                        }
                        Some(&html[val_start..pos])
                    }
                } else {
                    None
                };
                if allowed {
                    attrs.push((attr_name, attr_val));
                }
            }
            if !closed {
                break;
            }
            i = pos;
            if is_raw_text_drop_tag(tag_name) {
                i = skip_raw_text_element(bytes, i, tag_name);
            } else if is_nested_drop_tag(tag_name) {
                if !self_closing {
                    i = skip_nested_drop_element(html, i, tag_name);
                }
            } else if allowed {
                out.push('<');
                push_ascii_lowercase(tag_name, &mut out);
                for &(attr_name, attr_val) in &attrs {
                    if !valid_name(attr_name)
                        || is_event_handler_attr(attr_name)
                        || is_srcdoc_attr(attr_name)
                        || !is_allowed_attr(attr_name)
                    {
                        continue;
                    }
                    out.push(' ');
                    push_ascii_lowercase(attr_name, &mut out);
                    if let Some(raw_val) = attr_val {
                        let decoded = decode_html_entities(raw_val);
                        out.push_str("=\"");
                        if is_url_attr(attr_name) {
                            write_escaped_attr(&sanitize_url_attr(&decoded), &mut out);
                        } else if is_srcset_attr(attr_name) {
                            write_escaped_attr(&sanitize_srcset_attr(&decoded), &mut out);
                        } else {
                            write_escaped_attr(&decoded, &mut out);
                        }
                        out.push('"');
                    }
                }
                out.push('>');
            }
            continue;
        }
        out.push_str("&lt;");
        i += 1;
    }
    out
}
