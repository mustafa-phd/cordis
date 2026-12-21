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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_url_attr_allows_relative_and_safe_schemes_zero_alloc() {
        for safe in [
            "",
            "/relative/path",
            "/path/with:colon",
            "./this:that",
            "?query=http://example.com",
            "#section:1",
            "page.html",
            "http://example.com",
            "HTTP://example.com/a?b=1",
            "https://example.com/path",
            "HtTpS://example.com",
            "mailto:user@example.com",
            "MAILTO:USER@EXAMPLE.COM",
            "tel:+15551234567",
            "TeL:911",
        ] {
            let res = sanitize_url_attr(safe);
            assert!(
                matches!(res, Cow::Borrowed(_)),
                "must not allocate for {safe}"
            );
            assert_eq!(res.as_ref(), safe);
        }

        // Strips leading ASCII whitespace and control characters <= 0x20
        let padded = " \t\n\r\x00\x1fhttps://example.com/ok";
        let res = sanitize_url_attr(padded);
        assert!(matches!(res, Cow::Borrowed(_)));
        assert_eq!(res.as_ref(), "https://example.com/ok");

        let padded_rel = "  \x01/dashboard";
        let res_rel = sanitize_url_attr(padded_rel);
        assert!(matches!(res_rel, Cow::Borrowed(_)));
        assert_eq!(res_rel.as_ref(), "/dashboard");
    }

    #[test]
    fn sanitize_url_attr_blocks_disallowed_and_obfuscated_schemes() {
        for unsafe_url in [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "JaVaScRiPt:alert(1)",
            "  \t\n\x00javascript:alert(1)",
            "java\tscript:alert(1)",
            "java\nscript:alert(1)",
            "java\rscript:alert(1)",
            "vbscript:msgbox(1)",
            "VBSCRIPT:msgbox(1)",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/html;base64,PHNjcmlwdD4=",
            "file:///etc/passwd",
            "blob:https://example.com/123",
            ":alert(1)",
        ] {
            let res = sanitize_url_attr(unsafe_url);
            assert!(matches!(res, Cow::Borrowed(_)));
            assert_eq!(
                res.as_ref(),
                "about:blank",
                "expected about:blank for {unsafe_url:?}"
            );
        }
    }

    #[test]
    fn write_escaped_helpers_match_cow_escapers_across_all_contexts() {
        let samples = [
            "",
            "plain text 12345",
            "café 🚀 日本語",
            "a & b < c > d \"e\" 'f'",
            "<script>alert('xss')</script>",
            "body { color: red; } </style></STYLE><script>",
            "<div></template><span></TeMpLaTe ></span></template",
            "{\"html\":\"</script>&<>\",\"sep\":\"\u{2028}\u{2029}\",\"utf8\":\"é<\u{2028}>\"}",
        ];

        for s in samples {
            let mut buf = String::from("prefix:");
            write_escaped_text(s, &mut buf);
            assert_eq!(buf, format!("prefix:{}", escape_text(s)));

            buf.clear();
            buf.push_str("prefix:");
            write_escaped_attr(s, &mut buf);
            assert_eq!(buf, format!("prefix:{}", escape_attr(s)));

            buf.clear();
            buf.push_str("prefix:");
            write_escaped_style(s, &mut buf);
            assert_eq!(buf, format!("prefix:{}", escape_style(s)));

            buf.clear();
            buf.push_str("prefix:");
            write_escaped_template(s, &mut buf);
            assert_eq!(buf, format!("prefix:{}", escape_template(s)));

            buf.clear();
            buf.push_str("prefix:");
            write_escaped_script_json(s, &mut buf);
            assert_eq!(buf, format!("prefix:{}", escape_script_json(s)));
        }
    }
}
