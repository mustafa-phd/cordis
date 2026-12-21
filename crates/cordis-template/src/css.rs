//! Zero-regex O(n) byte-level CSS selector scoper for compile-time component style isolation.
//!
//! Derives a deterministic 8-hex-character `data-cordis-cid-<hex>` attribute from a template's
//! [`Blake3Hash`] and rewrites scoped stylesheet selectors to append
//! `:where([data-cordis-cid-<hex>])` before pseudo-elements while preserving comments, strings,
//! declaration bodies, `@keyframes`, `@font-face`, and `:global(...)` selectors.

use cordis_core::integrity::Blake3Hash;

/// Derives the deterministic `data-cordis-cid-<8hex>` scope attribute from the first 4 bytes
/// of a template's [`Blake3Hash`].
#[inline]
pub fn derive_scope_attr(hash: &Blake3Hash) -> String {
    let b = hash.as_ref();
    format!(
        "data-cordis-cid-{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3]
    )
}

/// Rewrites all scoped CSS selectors in `css` to append `:where([<scope_attr>])` in O(n) time.
pub fn scope_css(css: &str, scope_attr: &str) -> String {
    let mut scoper = CssScoper::new(scope_attr);
    let mut out = String::with_capacity(css.len() + 64);
    scoper.push_static(css, &mut out);
    scoper.finish(&mut out);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    /// Conditional group at-rule (`@media`, `@supports`, `@layer`, `@container`) whose body
    /// contains nested CSS rules to scope.
    ConditionalGroup,
    /// Declaration block or unscoped at-rule (`@keyframes`, `@font-face`, etc.) copied verbatim.
    Verbatim,
}

/// Stateful single-pass O(n) CSS scoper that supports streaming across mixed static/expression
/// `<style>` chunks while preserving brace and at-rule nesting state.
pub(crate) struct CssScoper<'a> {
    scope_attr: &'a str,
    /// Stack of open `{ ... }` blocks.
    blocks: Vec<BlockKind>,
    /// Accumulated prelude (selector list or at-rule header) before `{` or `;`.
    prelude: String,
    /// Active string quote byte (`b'"'` or `b'\''`), if inside a quoted string across chunks.
    in_quote: Option<u8>,
    /// Whether the previous byte inside a quoted string was an unescaped `\`.
    escape_next: bool,
    /// Whether currently inside a `/* ... */` comment across chunks.
    in_comment: bool,
    /// Parenthesis depth inside a rule prelude (e.g. `@media (...)` or `:global(...)`).
    prelude_paren_depth: usize,
    /// Bracket depth inside a rule prelude (e.g. `[data-x="..."]`).
    prelude_bracket_depth: usize,
}

impl<'a> CssScoper<'a> {
    pub(crate) fn new(scope_attr: &'a str) -> Self {
        Self {
            scope_attr,
            blocks: Vec::new(),
            prelude: String::new(),
            in_quote: None,
            escape_next: false,
            in_comment: false,
            prelude_paren_depth: 0,
            prelude_bracket_depth: 0,
        }
    }

    #[inline]
    fn in_verbatim_block(&self) -> bool {
        self.blocks.last() == Some(&BlockKind::Verbatim)
    }

    /// Processes a static CSS chunk and appends rewritten CSS into `out`.
    pub(crate) fn push_static(&mut self, css: &str, out: &mut String) {
        let bytes = css.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            let verbatim = self.in_verbatim_block();

            // Continue an open `/* ... */` comment.
            if self.in_comment {
                let start = i;
                while i < bytes.len() {
                    if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        i += 2;
                        self.in_comment = false;
                        break;
                    }
                    i += 1;
                }
                let slice = &css[start..i];
                if verbatim {
                    out.push_str(slice);
                } else {
                    self.prelude.push_str(slice);
                }
                continue;
            }

            // Continue an open quoted string.
            if let Some(q) = self.in_quote {
                let start = i;
                while i < bytes.len() {
                    let b = bytes[i];
                    if self.escape_next {
                        self.escape_next = false;
                        i += css[i..].chars().next().map_or(1, char::len_utf8);
                        continue;
                    }
                    if b == b'\\' {
                        self.escape_next = true;
                        i += 1;
                        continue;
                    }
                    i += 1;
                    if b == q {
                        self.in_quote = None;
                        break;
                    }
                }
                let slice = &css[start..i];
                if verbatim {
                    out.push_str(slice);
                } else {
                    self.prelude.push_str(slice);
                }
                continue;
            }

            // Consume a backslash-escaped character outside comments and quotes.
            if self.escape_next {
                self.escape_next = false;
                let ch_len = css[i..].chars().next().map_or(1, char::len_utf8);
                let slice = &css[i..i + ch_len];
                if verbatim {
                    out.push_str(slice);
                } else {
                    self.prelude.push_str(slice);
                }
                i += ch_len;
                continue;
            }

            let b = bytes[i];

            // Backslash escape outside quotes (e.g. `.md\:w-1\/2`, `.a\"b`, `\{`).
            if b == b'\\' {
                self.escape_next = true;
                if verbatim {
                    out.push('\\');
                } else {
                    self.prelude.push('\\');
                }
                i += 1;
                continue;
            }

            // Start of CSS comment `/*`.
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                self.in_comment = true;
                if verbatim {
                    out.push_str("/*");
                } else {
                    self.prelude.push_str("/*");
                }
                i += 2;
                continue;
            }

            // Start of quoted string.
            if b == b'"' || b == b'\'' {
                self.in_quote = Some(b);
                if verbatim {
                    out.push(b as char);
                } else {
                    self.prelude.push(b as char);
                }
                i += 1;
                continue;
            }

            if verbatim {
                match b {
                    b'{' => {
                        self.blocks.push(BlockKind::Verbatim);
                        out.push('{');
                        i += 1;
                    }
                    b'}' => {
                        self.blocks.pop();
                        out.push('}');
                        i += 1;
                    }
                    _ => {
                        let start = i;
                        i += 1;
                        while i < bytes.len() {
                            let c = bytes[i];
                            if matches!(c, b'{' | b'}' | b'"' | b'\'' | b'\\')
                                || (c == b'/' && bytes.get(i + 1) == Some(&b'*'))
                            {
                                break;
                            }
                            i += 1;
                        }
                        out.push_str(&css[start..i]);
                    }
                }
                continue;
            }

            // Rule-level scanning (top-level or inside a conditional group at-rule).
            match b {
                b'(' => {
                    self.prelude_paren_depth += 1;
                    self.prelude.push('(');
                    i += 1;
                }
                b')' => {
                    self.prelude_paren_depth = self.prelude_paren_depth.saturating_sub(1);
                    self.prelude.push(')');
                    i += 1;
                }
                b'[' => {
                    self.prelude_bracket_depth += 1;
                    self.prelude.push('[');
                    i += 1;
                }
                b']' => {
                    self.prelude_bracket_depth = self.prelude_bracket_depth.saturating_sub(1);
                    self.prelude.push(']');
                    i += 1;
                }
                b';' if self.prelude_paren_depth == 0 && self.prelude_bracket_depth == 0 => {
                    // Statement at-rule (e.g. `@import ...;`, `@charset ...;`, `@layer a, b;`).
                    out.push_str(&self.prelude);
                    out.push(';');
                    self.prelude.clear();
                    i += 1;
                }
                b'{' if self.prelude_paren_depth == 0 && self.prelude_bracket_depth == 0 => {
                    let prelude = std::mem::take(&mut self.prelude);
                    match classify_at_rule(&prelude) {
                        AtRuleKind::ConditionalGroup => {
                            out.push_str(&prelude);
                            out.push('{');
                            self.blocks.push(BlockKind::ConditionalGroup);
                        }
                        AtRuleKind::UnscopedBlock => {
                            out.push_str(&prelude);
                            out.push('{');
                            self.blocks.push(BlockKind::Verbatim);
                        }
                        AtRuleKind::NotAtRule => {
                            rewrite_selector_list(&prelude, self.scope_attr, out);
                            out.push('{');
                            self.blocks.push(BlockKind::Verbatim);
                        }
                    }
                    i += 1;
                }
                b'}' if self.prelude_paren_depth == 0 && self.prelude_bracket_depth == 0 => {
                    // Closing brace of an enclosing conditional group at-rule.
                    if !self.prelude.is_empty() {
                        out.push_str(&self.prelude);
                        self.prelude.clear();
                    }
                    self.blocks.pop();
                    out.push('}');
                    i += 1;
                }
                _ => {
                    let start = i;
                    i += 1;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if matches!(
                            c,
                            b'{' | b'}' | b';' | b'(' | b')' | b'[' | b']' | b'"' | b'\'' | b'\\'
                        ) || (c == b'/' && bytes.get(i + 1) == Some(&b'*'))
                        {
                            break;
                        }
                        i += 1;
                    }
                    self.prelude.push_str(&css[start..i]);
                }
            }
        }
    }

    /// Flushes any remaining buffered prelude bytes (e.g. trailing whitespace or comments).
    pub(crate) fn finish(&mut self, out: &mut String) {
        if !self.prelude.is_empty() {
            out.push_str(&self.prelude);
            self.prelude.clear();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtRuleKind {
    NotAtRule,
    ConditionalGroup,
    UnscopedBlock,
}

fn classify_at_rule(prelude: &str) -> AtRuleKind {
    let bytes = prelude.as_bytes();
    let i = skip_ws_and_comments(bytes, 0);
    if bytes.get(i) != Some(&b'@') {
        return AtRuleKind::NotAtRule;
    }
    let name_start = i + 1;
    let mut name_end = name_start;
    while name_end < bytes.len()
        && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-')
    {
        name_end += 1;
    }
    let name = &prelude[name_start..name_end];
    if name.eq_ignore_ascii_case("media")
        || name.eq_ignore_ascii_case("supports")
        || name.eq_ignore_ascii_case("layer")
        || name.eq_ignore_ascii_case("container")
    {
        AtRuleKind::ConditionalGroup
    } else {
        // `@keyframes`, `@-webkit-keyframes`, `@font-face`, `@page`, `@property`, etc.
        AtRuleKind::UnscopedBlock
    }
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

#[inline]
fn next_escape_end(s: &str, backslash_idx: usize) -> usize {
    let after = backslash_idx + 1;
    if after < s.len() {
        after + s[after..].chars().next().map_or(1, char::len_utf8)
    } else {
        s.len()
    }
}

#[inline]
fn next_escape_end_bytes(bytes: &[u8], backslash_idx: usize) -> usize {
    let after = backslash_idx + 1;
    if after < bytes.len() {
        after + 1
    } else {
        bytes.len()
    }
}

/// Rewrites a comma-separated CSS selector list in place into `out`.
fn rewrite_selector_list(selector_list: &str, scope_attr: &str, out: &mut String) {
    let bytes = selector_list.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = next_escape_end(selector_list, i);
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            i = next_escape_end(selector_list, i);
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b',' if paren_depth == 0 && bracket_depth == 0 => {
                rewrite_single_selector(&selector_list[start..i], scope_attr, out);
                out.push(',');
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    rewrite_single_selector(&selector_list[start..], scope_attr, out);
}

#[derive(Debug)]
struct SelectorToken<'a> {
    text: &'a str,
    is_combinator: bool,
    is_global: bool,
}

/// Rewrites a single selector (without top-level commas), unwrapping `:global(...)` verbatim
/// and appending `:where([<scope_attr>])` to the rightmost local compound selector before any
/// pseudo-element.
fn rewrite_single_selector(raw: &str, scope_attr: &str, out: &mut String) {
    let bytes = raw.as_bytes();
    // Preserve leading whitespace/comments verbatim.
    let lead_end = skip_ws_and_comments(bytes, 0);
    if lead_end >= bytes.len() {
        out.push_str(raw);
        return;
    }

    // Preserve trailing whitespace verbatim.
    let mut trail_start = bytes.len();
    while trail_start > lead_end && bytes[trail_start - 1].is_ascii_whitespace() {
        trail_start -= 1;
    }

    out.push_str(&raw[..lead_end]);
    let core = &raw[lead_end..trail_start];

    // Tokenize `core` into alternating compound selectors and combinators (whitespace, `>`, `+`, `~`).
    let tokens = split_selector_compounds(core);

    // Find the last non-combinator, non-global compound selector to receive `:where([scope_attr])`.
    let target_idx = tokens
        .iter()
        .rposition(|tok| !tok.is_combinator && !tok.is_global);

    for (idx, tok) in tokens.iter().enumerate() {
        if tok.is_combinator {
            out.push_str(tok.text);
        } else if tok.is_global {
            unwrap_global_compound(tok.text, out);
        } else if Some(idx) == target_idx {
            append_scope_to_compound(tok.text, scope_attr, out);
        } else {
            // Unwrap any embedded `:global(...)` if present, otherwise emit verbatim.
            unwrap_global_compound(tok.text, out);
        }
    }

    out.push_str(&raw[trail_start..]);
}

/// Splits a trimmed single selector into compound segments and combinator segments.
fn split_selector_compounds(core: &str) -> Vec<SelectorToken<'_>> {
    let bytes = core.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if is_combinator_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_combinator_byte(bytes[i]) {
                i += 1;
            }
            tokens.push(SelectorToken {
                text: &core[start..i],
                is_combinator: true,
                is_global: false,
            });
            continue;
        }

        let start = i;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut in_quote: Option<u8> = None;

        while i < bytes.len() {
            let b = bytes[i];
            if let Some(q) = in_quote {
                if b == b'\\' {
                    i = next_escape_end(core, i);
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            if b == b'\\' {
                i = next_escape_end(core, i);
                continue;
            }
            match b {
                b'"' | b'\'' => {
                    in_quote = Some(b);
                    i += 1;
                }
                b'(' => {
                    paren_depth += 1;
                    i += 1;
                }
                b')' => {
                    paren_depth = paren_depth.saturating_sub(1);
                    i += 1;
                }
                b'[' => {
                    bracket_depth += 1;
                    i += 1;
                }
                b']' => {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    i += 1;
                }
                c if paren_depth == 0 && bracket_depth == 0 && is_combinator_byte(c) => {
                    break;
                }
                _ => i += 1,
            }
        }

        let seg = &core[start..i];
        if skip_ws_and_comments(seg.as_bytes(), 0) == seg.len() {
            tokens.push(SelectorToken {
                text: seg,
                is_combinator: true,
                is_global: false,
            });
        } else {
            let is_global = is_pure_global_compound(seg);
            tokens.push(SelectorToken {
                text: seg,
                is_combinator: false,
                is_global,
            });
        }
    }

    tokens
}

#[inline]
fn is_combinator_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'>' | b'+' | b'~')
}

/// Returns `true` if `seg` is exactly `:global(...)` (case-insensitive) with balanced parens
/// spanning the entire segment.
fn is_pure_global_compound(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    if bytes.len() < 9 || !bytes[..8].eq_ignore_ascii_case(b":global(") {
        return false;
    }
    find_matching_paren(bytes, 7) == Some(bytes.len() - 1)
}

/// Emits `seg` with any `:global(...)` occurrences unwrapped verbatim, while ignoring
/// `:global(...)` inside quoted strings, CSS comments, or backslash escapes.
fn unwrap_global_compound(seg: &str, out: &mut String) {
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    let mut last = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = next_escape_end(seg, i);
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            i = next_escape_end(seg, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b':'
            && i + 8 <= bytes.len()
            && bytes[i..i + 8].eq_ignore_ascii_case(b":global(")
            && let Some(close) = find_matching_paren(bytes, i + 7)
        {
            if last < i {
                out.push_str(&seg[last..i]);
            }
            out.push_str(&seg[i + 8..close]);
            i = close + 1;
            last = i;
            continue;
        }
        i += 1;
    }
    if last < seg.len() {
        out.push_str(&seg[last..]);
    }
}

/// Appends `:where([<scope_attr>])` to `compound` immediately before any pseudo-element
/// (`::before`, `::after`, etc., or legacy single-colon `:before`, `:after`, `:first-line`,
/// `:first-letter`).
fn append_scope_to_compound(compound: &str, scope_attr: &str, out: &mut String) {
    let split_pos = find_pseudo_element_offset(compound);
    unwrap_global_compound(&compound[..split_pos], out);
    out.push_str(":where([");
    out.push_str(scope_attr);
    out.push_str("])");
    out.push_str(&compound[split_pos..]);
}

/// Finds the byte offset of the first top-level pseudo-element in `compound`, or `compound.len()`.
fn find_pseudo_element_offset(compound: &str) -> usize {
    let bytes = compound.as_bytes();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i = next_escape_end(compound, i);
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            i = next_escape_end(compound, i);
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if paren_depth == 0 && bracket_depth == 0 => {
                // Double-colon pseudo-element (`::before`, `::after`, `::placeholder`, etc.).
                if bytes.get(i + 1) == Some(&b':') {
                    return i;
                }
                // Legacy single-colon CSS2 pseudo-elements.
                let rest = &compound[i + 1..];
                if starts_with_legacy_pseudo_element(rest) {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }

    compound.len()
}

fn starts_with_legacy_pseudo_element(rest: &str) -> bool {
    for kw in ["before", "after", "first-line", "first-letter"] {
        if rest.len() >= kw.len() && rest.as_bytes()[..kw.len()].eq_ignore_ascii_case(kw.as_bytes())
        {
            let next = rest.as_bytes().get(kw.len());
            if next.is_none() || !next.unwrap().is_ascii_alphanumeric() && next != Some(&b'-') {
                return true;
            }
        }
    }
    false
}

/// Finds the matching `)` for an opening `(` at `open_idx`, skipping quotes and comments.
fn find_matching_paren(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            i = next_escape_end_bytes(bytes, i);
            continue;
        }
        match b {
            b'"' | b'\'' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use cordis_core::integrity::blake3_hash;

    use super::*;

    #[test]
    fn derive_scope_attr_is_deterministic_8_hex_chars() {
        let h = blake3_hash(b"<p>hi</p><style>p { color: red; }</style>");
        let attr = derive_scope_attr(&h);
        assert!(attr.starts_with("data-cordis-cid-"));
        let hex = &attr["data-cordis-cid-".len()..];
        assert_eq!(hex.len(), 8);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(attr, derive_scope_attr(&h));
    }

    #[test]
    fn scopes_basic_and_comma_selectors_and_pseudo_elements() {
        let scope = "data-cordis-cid-1234abcd";
        assert_eq!(
            scope_css("p { color: red; }", scope),
            "p:where([data-cordis-cid-1234abcd]) { color: red; }"
        );
        assert_eq!(
            scope_css("h1, h2::before, a:hover::after { color: blue; }", scope),
            "h1:where([data-cordis-cid-1234abcd]), h2:where([data-cordis-cid-1234abcd])::before, a:hover:where([data-cordis-cid-1234abcd])::after { color: blue; }"
        );
        assert_eq!(
            scope_css("p:before { content: \"}\"; }", scope),
            "p:where([data-cordis-cid-1234abcd]):before { content: \"}\"; }"
        );
    }

    #[test]
    fn unwraps_global_selectors_and_mixed_combinators() {
        let scope = "data-cordis-cid-deadbeef";
        assert_eq!(
            scope_css(":global(.ext) { font-weight: bold; }", scope),
            ".ext { font-weight: bold; }"
        );
        assert_eq!(
            scope_css(".card :global(.badge) { color: green; }", scope),
            ".card:where([data-cordis-cid-deadbeef]) .badge { color: green; }"
        );
        assert_eq!(
            scope_css(":global(.dark) p { color: white; }", scope),
            ".dark p:where([data-cordis-cid-deadbeef]) { color: white; }"
        );
    }

    #[test]
    fn handles_conditional_at_rules_and_preserves_keyframes_and_font_face() {
        let scope = "data-cordis-cid-cafebabe";
        let input = "@media (min-width: 600px) { p { color: red; } }\
                     @supports (display: grid) { .box { display: grid; } }\
                     @layer base { a { color: blue; } }\
                     @container (min-width: 300px) { span { font-size: 1rem; } }\
                     @keyframes fade { from { opacity: 0; } to { opacity: 1; } }\
                     @font-face { font-family: 'Inter'; src: url('/inter.woff2'); }";
        let out = scope_css(input, scope);
        assert!(out.contains(
            "@media (min-width: 600px) { p:where([data-cordis-cid-cafebabe]) { color: red; } }"
        ));
        assert!(out.contains("@supports (display: grid) { .box:where([data-cordis-cid-cafebabe]) { display: grid; } }"));
        assert!(
            out.contains("@layer base { a:where([data-cordis-cid-cafebabe]) { color: blue; } }")
        );
        assert!(out.contains("@container (min-width: 300px) { span:where([data-cordis-cid-cafebabe]) { font-size: 1rem; } }"));
        assert!(out.contains("@keyframes fade { from { opacity: 0; } to { opacity: 1; } }"));
        assert!(out.contains("@font-face { font-family: 'Inter'; src: url('/inter.woff2'); }"));
    }

    #[test]
    fn skips_comments_and_quoted_strings() {
        let scope = "data-cordis-cid-00112233";
        let input = "/* comment { not a rule } */ .btn[data-label=\"a, b { c }\"] { content: \"/* not comment */ }\"; }";
        let out = scope_css(input, scope);
        assert_eq!(
            out,
            "/* comment { not a rule } */ .btn[data-label=\"a, b { c }\"]:where([data-cordis-cid-00112233]) { content: \"/* not comment */ }\"; }"
        );
    }

    #[test]
    fn handles_backslash_escapes_outside_quotes() {
        let scope = "data-cordis-cid-44556677";
        assert_eq!(
            scope_css(r".md\:w-1\/2 { width: 50%; }", scope),
            r".md\:w-1\/2:where([data-cordis-cid-44556677]) { width: 50%; }"
        );
        assert_eq!(
            scope_css(r#".foo\:before { content: "x"; }"#, scope),
            r#".foo\:before:where([data-cordis-cid-44556677]) { content: "x"; }"#
        );
        assert_eq!(
            scope_css(r#".foo\:hover::before { content: "x"; }"#, scope),
            r#".foo\:hover:where([data-cordis-cid-44556677])::before { content: "x"; }"#
        );
        assert_eq!(
            scope_css(r#".a\"b, .c\,d { color: red; }"#, scope),
            r#".a\"b:where([data-cordis-cid-44556677]), .c\,d:where([data-cordis-cid-44556677]) { color: red; }"#
        );
        assert_eq!(
            scope_css(r".foo\>bar { color: blue; }", scope),
            r".foo\>bar:where([data-cordis-cid-44556677]) { color: blue; }"
        );
        assert_eq!(
            scope_css(r":global(.foo\)bar) { color: green; }", scope),
            r".foo\)bar { color: green; }"
        );
        assert_eq!(
            scope_css(r#".a\{b { content: "\}"; }"#, scope),
            r#".a\{b:where([data-cordis-cid-44556677]) { content: "\}"; }"#
        );
    }

    #[test]
    fn preserves_quoted_global_and_comments_in_selectors() {
        let scope = "data-cordis-cid-8899aabb";
        assert_eq!(
            scope_css(r#".btn[data-x=":global(a)"] { color: red; }"#, scope),
            r#".btn[data-x=":global(a)"]:where([data-cordis-cid-8899aabb]) { color: red; }"#
        );
        assert_eq!(
            scope_css(r#"p/*::before*/::after { content: "x"; }"#, scope),
            r#"p/*::before*/:where([data-cordis-cid-8899aabb])::after { content: "x"; }"#
        );
        assert_eq!(
            scope_css("p /* trailing comment */ { color: red; }", scope),
            "p:where([data-cordis-cid-8899aabb]) /* trailing comment */ { color: red; }"
        );
        assert_eq!(
            scope_css("p/*:global(a)*/ { color: red; }", scope),
            "p/*:global(a)*/:where([data-cordis-cid-8899aabb]) { color: red; }"
        );
        assert_eq!(
            scope_css(r".\:global\(a\) { color: red; }", scope),
            r".\:global\(a\):where([data-cordis-cid-8899aabb]) { color: red; }"
        );
    }
}
