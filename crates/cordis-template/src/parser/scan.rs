//! Allocation-free, zero-regex byte scanner for script comments and string literals.
//!
//! Shared by `scan_braced_expr`, `split_each_header`, and `split_frontmatter` so
//! `//` line comments, `/* ... */` block comments, and escaped single/double-quoted
//! strings (including multiline strings) cannot prematurely terminate expressions,
//! `{#each}` headers, or frontmatter fences.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScriptScanState {
    Code,
    LineComment,
    BlockComment,
    String(u8),
}

impl ScriptScanState {
    #[inline]
    pub(super) const fn is_code(self) -> bool {
        matches!(self, Self::Code)
    }

    /// If `self` is already inside a comment or string literal, or if `bytes[pos]`
    /// begins one from `Code`, updates `self` and returns `Some(next_pos)`.
    ///
    /// Returns `None` when `self` is `Code` and `bytes[pos]` is ordinary code.
    #[inline]
    pub(super) fn try_advance_non_code(&mut self, bytes: &[u8], pos: usize) -> Option<usize> {
        let b = bytes[pos];
        match *self {
            Self::Code => match b {
                b'"' | b'\'' => {
                    *self = Self::String(b);
                    Some(pos + 1)
                }
                b'/' if bytes.get(pos + 1) == Some(&b'/') => {
                    *self = Self::LineComment;
                    Some(pos + 2)
                }
                b'/' if bytes.get(pos + 1) == Some(&b'*') => {
                    *self = Self::BlockComment;
                    Some(pos + 2)
                }
                _ => None,
            },
            Self::LineComment => {
                if b == b'\n' {
                    *self = Self::Code;
                }
                Some(pos + 1)
            }
            Self::BlockComment => {
                if b == b'*' && bytes.get(pos + 1) == Some(&b'/') {
                    *self = Self::Code;
                    Some(pos + 2)
                } else {
                    Some(pos + 1)
                }
            }
            Self::String(quote) => {
                if b == b'\\' && pos + 1 < bytes.len() {
                    return Some(pos + 2);
                }
                if b == quote {
                    *self = Self::Code;
                }
                Some(pos + 1)
            }
        }
    }

    /// Advances from `pos` to the byte immediately after the next `\n` (or `bytes.len()`),
    /// updating `self` across comments and escaped strings on the line.
    pub(super) fn advance_line(&mut self, bytes: &[u8], mut pos: usize) -> usize {
        while pos < bytes.len() {
            let b = bytes[pos];
            if let Some(next) = self.try_advance_non_code(bytes, pos) {
                if b == b'\n' || (next == pos + 2 && bytes[pos + 1] == b'\n') {
                    return next;
                }
                pos = next;
                continue;
            }
            pos += 1;
            if b == b'\n' {
                return pos;
            }
        }
        pos
    }
}
