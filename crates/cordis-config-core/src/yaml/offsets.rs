use std::fmt::Write as _;

use saphyr_parser::Span;

use super::ast::{LineCounter, Utf16Range};

/// Helper to convert char index -> UTF-16 code unit offset and UTF-8 byte offset.
#[derive(Debug, Clone)]
pub(crate) enum OffsetIndex {
    Ascii {
        len: usize,
    },
    Utf8 {
        char_to_utf16: Vec<usize>,
        char_to_byte: Vec<usize>,
    },
}

impl OffsetIndex {
    pub(super) fn new(content: &str) -> Self {
        if content.is_ascii() {
            return Self::Ascii { len: content.len() };
        }
        let mut char_to_utf16 = Vec::with_capacity(content.len() + 1);
        let mut char_to_byte = Vec::with_capacity(content.len() + 1);
        let mut utf16 = 0usize;
        for (byte_idx, ch) in content.char_indices() {
            char_to_utf16.push(utf16);
            char_to_byte.push(byte_idx);
            utf16 += ch.len_utf16();
        }
        char_to_utf16.push(utf16);
        char_to_byte.push(content.len());
        Self::Utf8 {
            char_to_utf16,
            char_to_byte,
        }
    }

    pub(super) fn utf16_len(&self) -> usize {
        match self {
            Self::Ascii { len } => *len,
            Self::Utf8 { char_to_utf16, .. } => *char_to_utf16.last().unwrap_or(&0),
        }
    }

    pub(super) fn utf16_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_utf16, .. } => char_to_utf16
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| self.utf16_len()),
        }
    }

    pub(super) fn byte_of_char(&self, char_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => char_idx.min(*len),
            Self::Utf8 { char_to_byte, .. } => char_to_byte
                .get(char_idx)
                .copied()
                .unwrap_or_else(|| *char_to_byte.last().unwrap_or(&0)),
        }
    }

    pub(super) fn utf16_of_byte(&self, byte_idx: usize) -> usize {
        match self {
            Self::Ascii { len } => byte_idx.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => match char_to_byte.binary_search(&byte_idx) {
                Ok(char_idx) => char_to_utf16[char_idx],
                Err(insert_idx) => {
                    if insert_idx >= char_to_utf16.len() {
                        self.utf16_len()
                    } else {
                        char_to_utf16[insert_idx.saturating_sub(1)]
                    }
                }
            },
        }
    }

    pub(super) fn byte_of_utf16(&self, utf16_offset: usize) -> usize {
        match self {
            Self::Ascii { len } => utf16_offset.min(*len),
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let clamped = utf16_offset.min(self.utf16_len());
                let char_idx = match char_to_utf16.binary_search(&clamped) {
                    Ok(i) => i,
                    Err(i) => i.saturating_sub(1),
                };
                char_to_byte[char_idx]
            }
        }
    }

    pub(super) fn byte_range_of_utf16(&self, range: Utf16Range) -> (usize, usize) {
        match self {
            Self::Ascii { len } => {
                let start = range.start.min(*len);
                let end = range.end.min(*len);
                if start >= end {
                    (start, start)
                } else {
                    (start, end)
                }
            }
            Self::Utf8 {
                char_to_utf16,
                char_to_byte,
            } => {
                let total = self.utf16_len();
                let start_u = range.start.min(total);
                let end_u = range.end.min(total);
                let start_char = match char_to_utf16.binary_search(&start_u) {
                    Ok(i) => i,
                    Err(i) => i.saturating_sub(1),
                };
                let byte_start = char_to_byte[start_char];
                if start_u >= end_u {
                    return (byte_start, byte_start);
                }
                let end_char = match char_to_utf16.binary_search(&end_u) {
                    Ok(i) => i,
                    Err(i) => i.min(char_to_byte.len() - 1),
                };
                (byte_start, char_to_byte[end_char])
            }
        }
    }

    pub(super) fn utf16_range(&self, span: Span) -> Utf16Range {
        Utf16Range {
            start: self.utf16_of_char(span.start.index()),
            end: self.utf16_of_char(span.end.index()),
        }
    }

    pub(super) fn slice_span<'a>(&self, content: &'a str, span: Span) -> &'a str {
        let start = self.byte_of_char(span.start.index());
        let end = self.byte_of_char(span.end.index()).max(start);
        &content[start..end]
    }
}

fn decimal_digits(mut n: usize) -> usize {
    let mut digits = 1usize;
    while n >= 10 {
        n /= 10;
        digits += 1;
    }
    digits
}

/// Resolve 1-based `(line, column)` and render a 3-line code frame with a caret (`^`)
/// aligned to the UTF-16 column using O(log N) offset lookups.
pub(crate) fn locate_and_format_code_frame(
    content: &str,
    lines: &LineCounter,
    offsets: &OffsetIndex,
    utf16_offset: usize,
) -> (usize, usize, String) {
    let total_lines = lines.line_starts.len();
    if total_lines == 0 {
        return (1, 1, "1 |\n  | ^".to_string());
    }

    let total_utf16 = offsets.utf16_len();
    let has_trailing_newline = total_lines > 1 && lines.line_starts[total_lines - 1] >= total_utf16;
    let last_content_line_idx = if has_trailing_newline {
        total_lines - 2
    } else {
        total_lines - 1
    };

    let clamped_offset = utf16_offset.min(total_utf16);
    let (raw_line, _) = lines.line_pos(clamped_offset);
    let line_idx = raw_line.saturating_sub(1).min(last_content_line_idx);

    let line_slice = |idx: usize| -> &str {
        let start_u = lines.line_starts[idx].min(total_utf16);
        let end_u = lines
            .line_starts
            .get(idx + 1)
            .copied()
            .unwrap_or(total_utf16)
            .min(total_utf16);
        let start_b = offsets.byte_of_utf16(start_u);
        let end_b = offsets.byte_of_utf16(end_u).max(start_b);
        let raw = &content[start_b..end_b];
        let raw = raw.strip_suffix('\n').unwrap_or(raw);
        raw.strip_suffix('\r').unwrap_or(raw)
    };

    let err_line_text = line_slice(line_idx);
    let err_line_utf16_len: usize = err_line_text.chars().map(char::len_utf16).sum();
    let col_zero = clamped_offset
        .saturating_sub(lines.line_starts[line_idx])
        .min(err_line_utf16_len);

    let start_idx = line_idx.saturating_sub(1);
    let end_idx = (line_idx + 1).min(last_content_line_idx);
    let width = decimal_digits(end_idx + 1);

    let mut frame = String::new();
    for idx in start_idx..=end_idx {
        if idx > start_idx {
            frame.push('\n');
        }
        let text = if idx == line_idx {
            err_line_text
        } else {
            line_slice(idx)
        };
        if text.is_empty() {
            let _ = write!(frame, "{:>width$} |", idx + 1);
        } else {
            let _ = write!(frame, "{:>width$} | {text}", idx + 1);
        }
        if idx == line_idx {
            frame.push('\n');
            let _ = write!(frame, "{:>width$} | ", "");
            let mut consumed = 0usize;
            for ch in err_line_text.chars() {
                if consumed >= col_zero {
                    break;
                }
                if ch == '\t' {
                    frame.push('\t');
                    consumed += 1;
                } else {
                    let step = ch.len_utf16().min(col_zero - consumed);
                    for _ in 0..step {
                        frame.push(' ');
                    }
                    consumed += step;
                }
            }
            frame.push('^');
        }
    }

    (line_idx + 1, col_zero + 1, frame)
}
