//! Zero-allocation HTML text, attribute, and inline `<style>` escaping helpers.

use std::borrow::Cow;

/// All 13 HTML5 void elements that must never emit a closing tag.
pub const VOID_TAGS: [&str; 13] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track",
    "wbr",
];

/// Returns `true` if `tag` is one of the 13 HTML5 void elements (ASCII case-insensitive).
#[inline]
pub fn is_void_tag(tag: &str) -> bool {
    match tag.len() {
        2 => tag.eq_ignore_ascii_case("br") || tag.eq_ignore_ascii_case("hr"),
        3 => {
            tag.eq_ignore_ascii_case("col")
                || tag.eq_ignore_ascii_case("img")
                || tag.eq_ignore_ascii_case("wbr")
        }
        4 => {
            tag.eq_ignore_ascii_case("area")
                || tag.eq_ignore_ascii_case("base")
                || tag.eq_ignore_ascii_case("link")
                || tag.eq_ignore_ascii_case("meta")
        }
        5 => {
            tag.eq_ignore_ascii_case("embed")
                || tag.eq_ignore_ascii_case("input")
                || tag.eq_ignore_ascii_case("track")
        }
        6 => tag.eq_ignore_ascii_case("source"),
        _ => false,
    }
}

/// Defense-in-depth check that a tag or attribute name contains only `[A-Za-z0-9_:-]`.
#[inline]
pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
}

/// Classifies URL-bearing HTML/SVG attributes in O(1) time using a length-switched
/// ASCII case-insensitive matcher (`href`, `src`, `action`, `formaction`, `poster`,
/// `cite`, `data`, `xlink:href`).
#[inline]
pub fn is_url_attr(name: &str) -> bool {
    match name.len() {
        3 => name.eq_ignore_ascii_case("src"),
        4 => {
            name.eq_ignore_ascii_case("href")
                || name.eq_ignore_ascii_case("cite")
                || name.eq_ignore_ascii_case("data")
        }
        6 => name.eq_ignore_ascii_case("action") || name.eq_ignore_ascii_case("poster"),
        10 => name.eq_ignore_ascii_case("formaction") || name.eq_ignore_ascii_case("xlink:href"),
        _ => false,
    }
}

/// Classifies inline HTML/SVG event handler attributes (`on*` in any ASCII case)
/// in O(1) time without regular expressions.
#[inline]
pub fn is_event_handler_attr(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() > 2 && bytes[0].eq_ignore_ascii_case(&b'o') && bytes[1].eq_ignore_ascii_case(&b'n')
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

/// Escapes HTML text content (`&`, `<`, `>`).
///
/// Returns `Cow::Borrowed(s)` with zero heap allocation when `s` contains no
/// special characters.
#[inline]
pub fn escape_text(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first) = bytes.iter().position(|&b| matches!(b, b'&' | b'<' | b'>')) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str(&s[..first]);
    write_escaped_text_from(s, first, &mut out);
    Cow::Owned(out)
}

/// Appends HTML-escaped text directly into `out` without intermediate allocations.
#[inline]
pub fn write_escaped_text(s: &str, out: &mut String) {
    let bytes = s.as_bytes();
    let Some(first) = bytes.iter().position(|&b| matches!(b, b'&' | b'<' | b'>')) else {
        out.push_str(s);
        return;
    };
    out.push_str(&s[..first]);
    write_escaped_text_from(s, first, out);
}

fn write_escaped_text_from(s: &str, start: usize, out: &mut String) {
    let bytes = s.as_bytes();
    let mut last = start;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        let esc = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            _ => continue,
        };
        let idx = start + offset;
        if last < idx {
            out.push_str(&s[last..idx]);
        }
        out.push_str(esc);
        last = idx + 1;
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
}

/// Escapes HTML attribute values (`&`, `<`, `>`, `"`, `'`).
///
/// Returns `Cow::Borrowed(s)` with zero heap allocation when `s` contains no
/// special characters.
#[inline]
pub fn escape_attr(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str(&s[..first]);
    write_escaped_attr_from(s, first, &mut out);
    Cow::Owned(out)
}

/// Appends HTML-escaped attribute text directly into `out` without intermediate allocations.
#[inline]
pub fn write_escaped_attr(s: &str, out: &mut String) {
    let bytes = s.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    else {
        out.push_str(s);
        return;
    };
    out.push_str(&s[..first]);
    write_escaped_attr_from(s, first, out);
}

fn write_escaped_attr_from(s: &str, start: usize, out: &mut String) {
    let bytes = s.as_bytes();
    let mut last = start;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        let esc = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        let idx = start + offset;
        if last < idx {
            out.push_str(&s[last..idx]);
        }
        out.push_str(esc);
        last = idx + 1;
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
}

/// Escapes inline `<style>` content by replacing every `</` sequence with `<\/`
/// so closing tags (regardless of case, e.g. `</style>` or `</STYLE>`) cannot
/// break out of the `<style>` element.
///
/// Returns `Cow::Borrowed(css)` with zero heap allocation when `css` contains no `</`.
#[inline]
pub fn escape_style(css: &str) -> Cow<'_, str> {
    let bytes = css.as_bytes();
    let Some(first) = find_close_seq(bytes, 0) else {
        return Cow::Borrowed(css);
    };
    let mut out = String::with_capacity(css.len() + 8);
    write_escaped_style_from(css, first, &mut out);
    Cow::Owned(out)
}

/// Appends `<style>`-escaped CSS directly into `out` without intermediate allocations.
#[inline]
pub fn write_escaped_style(css: &str, out: &mut String) {
    let bytes = css.as_bytes();
    let Some(first) = find_close_seq(bytes, 0) else {
        out.push_str(css);
        return;
    };
    write_escaped_style_from(css, first, out);
}

fn write_escaped_style_from(css: &str, first: usize, out: &mut String) {
    let bytes = css.as_bytes();
    let mut last = 0;
    let mut pos = first;
    loop {
        if last < pos {
            out.push_str(&css[last..pos]);
        }
        out.push_str("<\\/");
        last = pos + 2;
        match find_close_seq(bytes, last) {
            Some(next) => pos = next,
            None => break,
        }
    }
    if last < css.len() {
        out.push_str(&css[last..]);
    }
}

#[inline]
fn find_close_seq(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i + 1 < bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Escapes case-insensitive `</template` sequences by replacing the leading `<`
/// with `&lt;` so guest or deferred markup cannot prematurely close a `<template>`
/// wrapper.
///
/// Returns `Cow::Borrowed(s)` with zero heap allocation when `s` contains no
/// `</template` sequence.
#[inline]
pub fn escape_template(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first) = find_template_close(bytes, 0) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 8);
    let mut last = 0;
    let mut pos = first;
    loop {
        if last < pos {
            out.push_str(&s[last..pos]);
        }
        out.push_str("&lt;");
        last = pos + 1;
        match find_template_close(bytes, last) {
            Some(next) => pos = next,
            None => break,
        }
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
    Cow::Owned(out)
}

/// Appends markup into `out` while escaping any case-insensitive `</template`
/// sequences without intermediate allocations when none are present.
#[inline]
pub fn write_escaped_template(s: &str, out: &mut String) {
    let bytes = s.as_bytes();
    let Some(first) = find_template_close(bytes, 0) else {
        out.push_str(s);
        return;
    };
    let mut last = 0;
    let mut pos = first;
    loop {
        if last < pos {
            out.push_str(&s[last..pos]);
        }
        out.push_str("&lt;");
        last = pos + 1;
        match find_template_close(bytes, last) {
            Some(next) => pos = next,
            None => break,
        }
    }
    if last < s.len() {
        out.push_str(&s[last..]);
    }
}

#[inline]
fn find_template_close(bytes: &[u8], start: usize) -> Option<usize> {
    const NEEDLE: &[u8; 10] = b"</template";
    if bytes.len() < start + NEEDLE.len() {
        return None;
    }
    let end = bytes.len() - NEEDLE.len();
    let mut i = start;
    while i <= end {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i..i + NEEDLE.len()].eq_ignore_ascii_case(NEEDLE)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Escapes serialized JSON for safe embedding inside an HTML `<script>` element.
///
/// Replaces `<` with `\u003c`, `>` with `\u003e`, `&` with `\u0026`, U+2028
/// (Line Separator) with `\u2028`, and U+2029 (Paragraph Separator) with
/// `\u2029` while preserving UTF-8 character boundaries.
///
/// Returns `Cow::Borrowed(json)` with zero heap allocation when no unsafe
/// character is present.
#[inline]
pub fn escape_script_json(json: &str) -> Cow<'_, str> {
    let Some((first, _)) = json
        .char_indices()
        .find(|&(_, ch)| matches!(ch, '<' | '>' | '&' | '\u{2028}' | '\u{2029}'))
    else {
        return Cow::Borrowed(json);
    };
    let mut out = String::with_capacity(json.len() + 16);
    out.push_str(&json[..first]);
    write_escaped_script_json_from(json, first, &mut out);
    Cow::Owned(out)
}

/// Appends `<script>`-safe JSON directly into `out` without intermediate allocations.
#[inline]
pub fn write_escaped_script_json(json: &str, out: &mut String) {
    let Some((first, _)) = json
        .char_indices()
        .find(|&(_, ch)| matches!(ch, '<' | '>' | '&' | '\u{2028}' | '\u{2029}'))
    else {
        out.push_str(json);
        return;
    };
    out.push_str(&json[..first]);
    write_escaped_script_json_from(json, first, out);
}

fn write_escaped_script_json_from(json: &str, first: usize, out: &mut String) {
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

/// Sanitizes a URL attribute value (such as `href`, `src`, `action`, `formaction`,
/// `poster`, `cite`, `data`, or `xlink:href`) against dangerous URI schemes without
/// regular expressions or heap allocation.
///
/// - Strips leading ASCII whitespace and control characters (`<= 0x20`).
/// - Permits relative URLs (no `:` before `/`, `?`, `#`, or no `:` at all).
/// - Permits allowlisted schemes (`http:`, `https:`, `mailto:`, `tel:`) matched
///   ASCII case-insensitively.
/// - Replaces any disallowed scheme (e.g. `javascript:`, `vbscript:`, `data:`)
///   with `"about:blank"`.
#[inline]
pub fn sanitize_url_attr(url: &str) -> Cow<'_, str> {
    let trimmed = url.trim_start_matches(|c: char| (c as u32) <= 0x20);
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'/' | b'?' | b'#' => return Cow::Borrowed(trimmed),
            b':' => {
                let scheme = &trimmed[..i];
                let allowed = match scheme.len() {
                    3 => scheme.eq_ignore_ascii_case("tel"),
                    4 => scheme.eq_ignore_ascii_case("http"),
                    5 => scheme.eq_ignore_ascii_case("https"),
                    6 => scheme.eq_ignore_ascii_case("mailto"),
                    _ => false,
                };
                return if allowed {
                    Cow::Borrowed(trimmed)
                } else {
                    Cow::Borrowed("about:blank")
                };
            }
            _ => {}
        }
    }
    Cow::Borrowed(trimmed)
}

/// Sanitizes an HTML `srcset` attribute value by parsing comma-separated image
/// candidate strings without regular expressions and validating each candidate URL
/// with [`sanitize_url_attr`].
///
/// - Follows HTML5 `srcset` candidate tokenization so URLs containing embedded commas
///   (e.g. CDN transformation paths) and width/density descriptors (`480w`, `2x`) are
///   preserved.
/// - Allows relative URLs and safe schemes (`http:`, `https:`, `mailto:`, `tel:`)
///   while replacing disallowed schemes (`javascript:`, `vbscript:`, `data:`, etc.)
///   with `"about:blank"`.
/// - Returns `Cow::Borrowed(srcset)` with zero heap allocation when all candidate URLs
///   are already safe.
#[inline]
pub fn sanitize_srcset_attr(srcset: &str) -> Cow<'_, str> {
    let bytes = srcset.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out: Option<String> = None;
    let mut last_copied = 0usize;

    while i < len {
        // Skip leading ASCII whitespace and commas between candidates.
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= len {
            break;
        }

        // Collect candidate URL token (non-ASCII-whitespace sequence).
        let url_start = i;
        while i < len && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let token_end = i;

        // Per HTML5 srcset parsing: trailing commas terminate the candidate with no descriptor.
        let mut url_end = token_end;
        while url_end > url_start && bytes[url_end - 1] == b',' {
            url_end -= 1;
        }
        let had_trailing_comma = url_end < token_end;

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

        if !had_trailing_comma {
            // Advance past optional width/density descriptor up to the next comma outside parentheses.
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
