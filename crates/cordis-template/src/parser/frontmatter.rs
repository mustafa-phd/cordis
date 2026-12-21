use crate::error::{SourceSpan, TemplateError};

use super::scan::ScriptScanState;

/// Result of splitting an Astro-style template into optional `--- ... ---` frontmatter
/// and the HTML/component body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontmatterSplit<'a> {
    /// Frontmatter script slice between opening and closing `---` fences, if present.
    pub frontmatter: Option<&'a str>,
    /// Start span of the frontmatter content (or start of file if none).
    pub frontmatter_span: SourceSpan,
    /// Remaining HTML/component template body.
    pub body: &'a str,
    /// Byte offset of `body` within the original source.
    pub body_offset: usize,
}

/// Validates a tag or attribute name using `[A-Za-z0-9_:-]` rules (zero regex).
#[inline]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
}

/// Validates an HTML or component tag name (must start with ASCII alphabetic and satisfy [`valid_name`]).
#[inline]
pub fn valid_tag_name(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && valid_name(name)
}

/// Returns `true` if `tag` is a PascalCase component tag (starts with `A..=Z`).
#[inline]
pub fn is_component_tag(tag: &str) -> bool {
    tag.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
}

/// Splits optional Astro-style `--- ... ---` frontmatter from the HTML template body.
///
/// Rejects an unclosed opening `---` delimiter with a structured [`SourceSpan`].
pub fn split_frontmatter(source: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
    let bytes = source.as_bytes();
    let mut pos = 0usize;

    // Skip optional UTF-8 BOM.
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }

    // Skip leading whitespace-only lines before checking for opening `---`.
    let mut probe = pos;
    while probe < bytes.len() && matches!(bytes[probe], b' ' | b'\t' | b'\r' | b'\n') {
        probe += 1;
    }

    if !is_fence_line(bytes, probe) {
        return Ok(FrontmatterSplit {
            frontmatter: None,
            frontmatter_span: SourceSpan::from_offset(source, pos),
            body: &source[pos..],
            body_offset: pos,
        });
    }

    let open_span = SourceSpan::from_offset(source, probe);
    let fm_start = advance_past_line(bytes, probe);
    let fm_span = SourceSpan::from_offset(source, fm_start);

    // Scan line by line for closing `---` outside block comments and multiline strings.
    let mut state = ScriptScanState::Code;
    let mut cursor = fm_start;
    while cursor < bytes.len() {
        if state.is_code() && is_fence_line(bytes, cursor) {
            let fm_end = cursor;
            let body_start = advance_past_line(bytes, cursor);
            return Ok(FrontmatterSplit {
                frontmatter: Some(&source[fm_start..fm_end]),
                frontmatter_span: fm_span,
                body: &source[body_start..],
                body_offset: body_start,
            });
        }
        cursor = state.advance_line(bytes, cursor);
    }

    Err(TemplateError::parse(
        "unclosed frontmatter delimiter `---`",
        open_span,
    ))
}

fn is_fence_line(bytes: &[u8], line_start: usize) -> bool {
    let mut i = line_start;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    if i + 3 > bytes.len() || &bytes[i..i + 3] != b"---" {
        return false;
    }
    i += 3;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i == bytes.len() || bytes[i] == b'\n' || (bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n'))
}

fn advance_past_line(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    i
}
