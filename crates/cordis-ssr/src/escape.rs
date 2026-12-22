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

/// Classifies allowlisted structural and formatting HTML elements in O(1) time
/// using a length-switched ASCII case-insensitive matcher.
#[inline]
fn is_allowed_tag(tag: &str) -> bool {
    match tag.len() {
        1 => {
            tag.eq_ignore_ascii_case("a")
                || tag.eq_ignore_ascii_case("b")
                || tag.eq_ignore_ascii_case("i")
                || tag.eq_ignore_ascii_case("p")
                || tag.eq_ignore_ascii_case("q")
                || tag.eq_ignore_ascii_case("s")
                || tag.eq_ignore_ascii_case("u")
        }
        2 => {
            tag.eq_ignore_ascii_case("br")
                || tag.eq_ignore_ascii_case("dd")
                || tag.eq_ignore_ascii_case("dl")
                || tag.eq_ignore_ascii_case("dt")
                || tag.eq_ignore_ascii_case("em")
                || tag.eq_ignore_ascii_case("h1")
                || tag.eq_ignore_ascii_case("h2")
                || tag.eq_ignore_ascii_case("h3")
                || tag.eq_ignore_ascii_case("h4")
                || tag.eq_ignore_ascii_case("h5")
                || tag.eq_ignore_ascii_case("h6")
                || tag.eq_ignore_ascii_case("hr")
                || tag.eq_ignore_ascii_case("li")
                || tag.eq_ignore_ascii_case("ol")
                || tag.eq_ignore_ascii_case("rp")
                || tag.eq_ignore_ascii_case("rt")
                || tag.eq_ignore_ascii_case("td")
                || tag.eq_ignore_ascii_case("th")
                || tag.eq_ignore_ascii_case("tr")
                || tag.eq_ignore_ascii_case("ul")
        }
        3 => {
            tag.eq_ignore_ascii_case("bdi")
                || tag.eq_ignore_ascii_case("bdo")
                || tag.eq_ignore_ascii_case("col")
                || tag.eq_ignore_ascii_case("del")
                || tag.eq_ignore_ascii_case("dfn")
                || tag.eq_ignore_ascii_case("div")
                || tag.eq_ignore_ascii_case("img")
                || tag.eq_ignore_ascii_case("ins")
                || tag.eq_ignore_ascii_case("kbd")
                || tag.eq_ignore_ascii_case("nav")
                || tag.eq_ignore_ascii_case("pre")
                || tag.eq_ignore_ascii_case("sub")
                || tag.eq_ignore_ascii_case("sup")
                || tag.eq_ignore_ascii_case("var")
                || tag.eq_ignore_ascii_case("wbr")
        }
        4 => {
            tag.eq_ignore_ascii_case("abbr")
                || tag.eq_ignore_ascii_case("cite")
                || tag.eq_ignore_ascii_case("code")
                || tag.eq_ignore_ascii_case("data")
                || tag.eq_ignore_ascii_case("main")
                || tag.eq_ignore_ascii_case("mark")
                || tag.eq_ignore_ascii_case("ruby")
                || tag.eq_ignore_ascii_case("samp")
                || tag.eq_ignore_ascii_case("span")
                || tag.eq_ignore_ascii_case("time")
        }
        5 => {
            tag.eq_ignore_ascii_case("aside")
                || tag.eq_ignore_ascii_case("small")
                || tag.eq_ignore_ascii_case("table")
                || tag.eq_ignore_ascii_case("tbody")
                || tag.eq_ignore_ascii_case("tfoot")
                || tag.eq_ignore_ascii_case("thead")
        }
        6 => {
            tag.eq_ignore_ascii_case("figure")
                || tag.eq_ignore_ascii_case("footer")
                || tag.eq_ignore_ascii_case("header")
                || tag.eq_ignore_ascii_case("hgroup")
                || tag.eq_ignore_ascii_case("search")
                || tag.eq_ignore_ascii_case("strong")
        }
        7 => {
            tag.eq_ignore_ascii_case("address")
                || tag.eq_ignore_ascii_case("article")
                || tag.eq_ignore_ascii_case("caption")
                || tag.eq_ignore_ascii_case("details")
                || tag.eq_ignore_ascii_case("picture")
                || tag.eq_ignore_ascii_case("section")
                || tag.eq_ignore_ascii_case("summary")
        }
        8 => tag.eq_ignore_ascii_case("colgroup"),
        10 => tag.eq_ignore_ascii_case("blockquote") || tag.eq_ignore_ascii_case("figcaption"),
        _ => false,
    }
}

/// Classifies allowlisted safe HTML attributes in O(1) time using a length-switched
/// ASCII case-insensitive matcher plus `aria-*` and `data-*` prefix checks.
#[inline]
fn is_allowed_attr(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.len() > 5
        && (bytes[..5].eq_ignore_ascii_case(b"aria-") || bytes[..5].eq_ignore_ascii_case(b"data-"))
    {
        return true;
    }
    match name.len() {
        2 => name.eq_ignore_ascii_case("id"),
        3 => {
            name.eq_ignore_ascii_case("alt")
                || name.eq_ignore_ascii_case("rel")
                || name.eq_ignore_ascii_case("src")
        }
        4 => name.eq_ignore_ascii_case("href") || name.eq_ignore_ascii_case("role"),
        5 => name.eq_ignore_ascii_case("class") || name.eq_ignore_ascii_case("title"),
        6 => name.eq_ignore_ascii_case("srcset") || name.eq_ignore_ascii_case("target"),
        _ => false,
    }
}

/// Classifies raw-text / RCDATA elements whose contents must be completely stripped
/// up to their matching closing tag (or EOF) in O(1) time.
#[inline]
fn is_raw_text_drop_tag(tag: &str) -> bool {
    match tag.len() {
        3 => tag.eq_ignore_ascii_case("xmp"),
        5 => tag.eq_ignore_ascii_case("style") || tag.eq_ignore_ascii_case("title"),
        6 => tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("iframe"),
        7 => tag.eq_ignore_ascii_case("noembed"),
        8 => {
            tag.eq_ignore_ascii_case("textarea")
                || tag.eq_ignore_ascii_case("noframes")
                || tag.eq_ignore_ascii_case("noscript")
        }
        9 => tag.eq_ignore_ascii_case("plaintext"),
        _ => false,
    }
}

/// Classifies nestable foreign / executable container elements whose entire subtree
/// must be stripped in O(1) time.
#[inline]
fn is_nested_drop_tag(tag: &str) -> bool {
    match tag.len() {
        3 => tag.eq_ignore_ascii_case("svg"),
        4 => tag.eq_ignore_ascii_case("math"),
        6 => tag.eq_ignore_ascii_case("object") || tag.eq_ignore_ascii_case("applet"),
        8 => tag.eq_ignore_ascii_case("template"),
        _ => false,
    }
}

/// Decodes XML named entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and
/// HTML5 numeric character references (`&#...;`, `&#x...;`, with optional trailing `;`)
/// without regular expressions. Returns `Cow::Borrowed(s)` when `s` contains no `&`.
fn decode_html_entities(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first_amp) = bytes.iter().position(|&b| b == b'&') else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len());
    out.push_str(&s[..first_amp]);
    let mut i = first_amp;
    let len = bytes.len();

    while i < len {
        if bytes[i] != b'&' {
            let start = i;
            while i < len && bytes[i] != b'&' {
                i += 1;
            }
            out.push_str(&s[start..i]);
            continue;
        }

        if i + 1 < len && bytes[i + 1] == b'#' {
            let mut pos = i + 2;
            let is_hex = pos < len && matches!(bytes[pos], b'x' | b'X');
            if is_hex {
                pos += 1;
            }
            let digits_start = pos;
            let mut val: u32 = 0;
            let mut overflow = false;
            while pos < len {
                let b = bytes[pos];
                let digit = if is_hex {
                    match b {
                        b'0'..=b'9' => Some((b - b'0') as u32),
                        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
                        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
                        _ => None,
                    }
                } else if b.is_ascii_digit() {
                    Some((b - b'0') as u32)
                } else {
                    None
                };
                let Some(d) = digit else { break };
                let radix = if is_hex { 16 } else { 10 };
                match val.checked_mul(radix).and_then(|v| v.checked_add(d)) {
                    Some(next) if next <= 0x10_FFFF => val = next,
                    _ => overflow = true,
                }
                pos += 1;
            }
            if pos > digits_start {
                if pos < len && bytes[pos] == b';' {
                    pos += 1;
                }
                if !overflow && val != 0 {
                    if let Some(ch) = char::from_u32(val) {
                        out.push(ch);
                    } else {
                        out.push('\u{FFFD}');
                    }
                } else {
                    out.push('\u{FFFD}');
                }
                i = pos;
                continue;
            }
        } else if let Some(semi_rel) = bytes[i + 1..].iter().take(6).position(|&b| b == b';') {
            let entity = &s[i + 1..i + 1 + semi_rel];
            let decoded = match entity.len() {
                2 => {
                    if entity.eq_ignore_ascii_case("lt") {
                        Some('<')
                    } else if entity.eq_ignore_ascii_case("gt") {
                        Some('>')
                    } else {
                        None
                    }
                }
                3 => {
                    if entity.eq_ignore_ascii_case("amp") {
                        Some('&')
                    } else {
                        None
                    }
                }
                4 => {
                    if entity.eq_ignore_ascii_case("quot") {
                        Some('"')
                    } else if entity.eq_ignore_ascii_case("apos") {
                        Some('\'')
                    } else {
                        None
                    }
                }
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
        return;
    }
    for b in s.bytes() {
        out.push(b.to_ascii_lowercase() as char);
    }
}

#[inline]
fn skip_html_comment(bytes: &[u8], start: usize) -> usize {
    // Caller verified `bytes[start..]` starts with `b"<!--"`.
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
        if bytes[i] == b'-' && bytes[i + 1] == b'-' {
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
    let tag_bytes = tag_name.as_bytes();
    let tlen = tag_bytes.len();
    let mut i = start;
    while i + 2 + tlen <= bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + tlen].eq_ignore_ascii_case(tag_bytes)
        {
            let after = i + 2 + tlen;
            if after >= bytes.len() {
                return bytes.len();
            }
            if bytes[after].is_ascii_whitespace() || bytes[after] == b'/' || bytes[after] == b'>' {
                let mut pos = after;
                while pos < bytes.len() && bytes[pos] != b'>' {
                    pos += 1;
                }
                return if pos < bytes.len() {
                    pos + 1
                } else {
                    bytes.len()
                };
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_nested_drop_element(html: &str, start: usize, tag_name: &str) -> usize {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut depth = 1usize;

    while i < len && depth > 0 {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            return len;
        };
        i += rel_lt;

        if bytes[i..].starts_with(b"<!--") {
            i = skip_html_comment(bytes, i);
            continue;
        }
        if i + 1 >= len {
            return len;
        }
        if bytes[i + 1] == b'/' {
            let name_start = i + 2;
            let mut pos = name_start;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_' | b':'))
            {
                pos += 1;
            }
            let close_name = &html[name_start..pos];
            while pos < len && bytes[pos] != b'>' {
                pos += 1;
            }
            if pos >= len {
                return len;
            }
            if close_name.eq_ignore_ascii_case(tag_name) {
                depth -= 1;
            }
            i = pos + 1;
        } else if bytes[i + 1].is_ascii_alphabetic() {
            let name_start = i + 1;
            let mut pos = name_start;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_' | b':'))
            {
                pos += 1;
            }
            let open_name = &html[name_start..pos];
            let mut self_closing = false;
            let mut closed = false;
            while pos < len {
                match bytes[pos] {
                    b'"' | b'\'' => {
                        let q = bytes[pos];
                        pos += 1;
                        while pos < len && bytes[pos] != q {
                            pos += 1;
                        }
                        if pos >= len {
                            return len;
                        }
                        pos += 1;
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

/// Sanitizes an untrusted HTML fragment (such as WASM guest `FragmentBody::Markup`)
/// using a zero-regex, single-pass allowlist parser with O(1) tag and attribute
/// lookups.
///
/// - Preserves allowlisted structural and formatting HTML elements and safe
///   attributes (`class`, `id`, `title`, `alt`, `href`, `src`, `srcset`, `rel`,
///   `target`, `role`, `aria-*`, `data-*`).
/// - Strips HTML comments, DOCTYPE/CDATA/processing instructions, and executable
///   or form elements (`script`, `style`, `iframe`, `object`, `embed`, `svg`,
///   `math`, `template`, `form`, `input`, `button`, `textarea`, `select`, `base`,
///   `meta`, `link`) together with raw-text and foreign/template element contents.
/// - Drops inline `on*` event handlers and `srcdoc` attributes via
///   [`is_event_handler_attr`] and [`is_srcdoc_attr`], and neutralizes unsafe URLs
///   via [`sanitize_url_attr`] and [`sanitize_srcset_attr`].
/// - Handles malformed/unclosed tags, quoted/unquoted attributes, and entity-encoded
///   URL schemes safely, guaranteeing no `</template` breakout can survive.
pub fn sanitize_html_fragment(html: &str) -> String {
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut attrs_buf: Vec<(&str, Option<&str>)> = Vec::new();
    let mut i = 0usize;

    while i < len {
        // Copy and escape plain text up to the next `<`.
        if bytes[i] != b'<' {
            let text_start = i;
            while i < len && bytes[i] != b'<' {
                i += 1;
            }
            let decoded = decode_html_entities(&html[text_start..i]);
            write_escaped_text(&decoded, &mut out);
            continue;
        }

        // HTML comment: `<!-- ... -->`
        if bytes[i..].starts_with(b"<!--") {
            i = skip_html_comment(bytes, i);
            continue;
        }

        // Processing instruction, DOCTYPE, CDATA, or bogus comment: `<!...` / `<?...`
        if i + 1 < len && matches!(bytes[i + 1], b'!' | b'?') {
            if i + 9 <= len && bytes[i..i + 9].eq_ignore_ascii_case(b"<![cdata[") {
                let mut pos = i + 9;
                while pos + 2 < len {
                    if bytes[pos] == b']' && bytes[pos + 1] == b']' && bytes[pos + 2] == b'>' {
                        pos += 3;
                        break;
                    }
                    pos += 1;
                }
                i = if pos + 2 < len || (pos >= 3 && bytes[pos - 3..pos] == *b"]]>") {
                    pos
                } else {
                    len
                };
            } else {
                let mut pos = i + 2;
                while pos < len && bytes[pos] != b'>' {
                    pos += 1;
                }
                i = if pos < len { pos + 1 } else { len };
            }
            continue;
        }

        // Closing tag: `</tagname ...>`
        if i + 1 < len && bytes[i + 1] == b'/' {
            if i + 2 >= len || !bytes[i + 2].is_ascii_alphabetic() {
                // Bogus comment (`</>` or `</123>`): strip up to `>` or EOF.
                let mut pos = i + 2;
                while pos < len && bytes[pos] != b'>' {
                    pos += 1;
                }
                i = if pos < len { pos + 1 } else { len };
                continue;
            }
            let name_start = i + 2;
            let mut pos = name_start;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_' | b':'))
            {
                pos += 1;
            }
            let tag_name = &html[name_start..pos];
            while pos < len && bytes[pos] != b'>' {
                pos += 1;
            }
            if pos >= len {
                // Malformed unclosed closing tag at EOF (e.g. `</template`): drop safely.
                break;
            }
            i = pos + 1;
            if is_allowed_tag(tag_name) && !is_void_tag(tag_name) {
                out.push_str("</");
                push_ascii_lowercase(tag_name, &mut out);
                out.push('>');
            }
            continue;
        }

        // Opening tag: `<tagname ...>`
        if i + 1 < len && bytes[i + 1].is_ascii_alphabetic() {
            let name_start = i + 1;
            let mut pos = name_start;
            while pos < len
                && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_' | b':'))
            {
                pos += 1;
            }
            let tag_name = &html[name_start..pos];
            let allowed = is_allowed_tag(tag_name);
            attrs_buf.clear();

            let mut self_closing = false;
            let mut tag_closed = false;

            while pos < len {
                while pos < len && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos >= len {
                    break;
                }
                if bytes[pos] == b'>' {
                    pos += 1;
                    tag_closed = true;
                    break;
                }
                if bytes[pos] == b'/' {
                    if pos + 1 < len && bytes[pos + 1] == b'>' {
                        self_closing = true;
                        pos += 2;
                        tag_closed = true;
                        break;
                    }
                    pos += 1;
                    continue;
                }

                // Parse attribute name.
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

                while pos < len && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }

                let attr_val = if pos < len && bytes[pos] == b'=' {
                    pos += 1;
                    while pos < len && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                    if pos < len && matches!(bytes[pos], b'"' | b'\'') {
                        let quote = bytes[pos];
                        pos += 1;
                        let val_start = pos;
                        while pos < len && bytes[pos] != quote {
                            pos += 1;
                        }
                        if pos >= len {
                            // Unclosed quoted attribute at EOF: drop entire malformed tag.
                            break;
                        }
                        let val = &html[val_start..pos];
                        pos += 1;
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
                    attrs_buf.push((attr_name, attr_val));
                }
            }

            if !tag_closed {
                // Malformed unclosed opening tag at EOF: drop safely.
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
                for &(attr_name, attr_val) in &attrs_buf {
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
                            let sanitized = sanitize_url_attr(&decoded);
                            write_escaped_attr(&sanitized, &mut out);
                        } else if is_srcset_attr(attr_name) {
                            let sanitized = sanitize_srcset_attr(&decoded);
                            write_escaped_attr(&sanitized, &mut out);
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

        // Stray `<` (e.g. `1 < 2` or trailing `<`): escape as `&lt;`.
        out.push_str("&lt;");
        i += 1;
    }

    out
}
