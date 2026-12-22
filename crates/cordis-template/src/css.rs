//! Zero-regex O(n) byte-level CSS selector scoper for compile-time component style isolation.

use cordis_core::integrity::Blake3Hash;

/// Derives `data-cordis-cid-<8hex>` from the first 4 bytes of a template's [`Blake3Hash`].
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
    ConditionalGroup,
    Verbatim,
}

/// Stateful single-pass O(n) CSS scoper supporting streaming across mixed static/expression chunks.
pub(crate) struct CssScoper<'a> {
    scope_attr: &'a str,
    blocks: Vec<BlockKind>,
    prelude: String,
    in_quote: Option<u8>,
    escape_next: bool,
    in_comment: bool,
    prelude_paren_depth: usize,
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

    pub(crate) fn push_static(&mut self, css: &str, out: &mut String) {
        let bytes = css.as_bytes();
        let mut i = 0usize;

        while i < bytes.len() {
            let verbatim = self.in_verbatim_block();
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
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push_str(&css[start..i]);
                continue;
            }
            if let Some(q) = self.in_quote {
                let start = i;
                while i < bytes.len() {
                    let b = bytes[i];
                    if self.escape_next {
                        self.escape_next = false;
                        i += css[i..].chars().next().map_or(1, char::len_utf8);
                    } else if b == b'\\' {
                        self.escape_next = true;
                        i += 1;
                    } else {
                        i += 1;
                        if b == q {
                            self.in_quote = None;
                            break;
                        }
                    }
                }
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push_str(&css[start..i]);
                continue;
            }
            if self.escape_next {
                self.escape_next = false;
                let n = css[i..].chars().next().map_or(1, char::len_utf8);
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push_str(&css[i..i + n]);
                i += n;
                continue;
            }

            let b = bytes[i];
            if b == b'\\' {
                self.escape_next = true;
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push('\\');
                i += 1;
                continue;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                self.in_comment = true;
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push_str("/*");
                i += 2;
                continue;
            }
            if b == b'"' || b == b'\'' {
                self.in_quote = Some(b);
                (if verbatim {
                    &mut *out
                } else {
                    &mut self.prelude
                })
                .push(b as char);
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

    pub(crate) fn finish(&mut self, out: &mut String) {
        if !self.prelude.is_empty() {
            out.push_str(&self.prelude);
            self.prelude.clear();
        }
    }
}

#[derive(Clone, Copy)]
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
    let start = i + 1;
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
        end += 1;
    }
    let name = &prelude[start..end];
    if ["media", "supports", "layer", "container"]
        .iter()
        .any(|kw| name.eq_ignore_ascii_case(kw))
    {
        AtRuleKind::ConditionalGroup
    } else {
        AtRuleKind::UnscopedBlock
    }
}

fn skip_block_comment(bytes: &[u8], mut i: usize) -> usize {
    i += 2;
    while i < bytes.len() {
        if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            return i + 2;
        }
        i += 1;
    }
    i
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i);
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

/// Advances past quoted string contents, `/* ... */` comments, backslash escapes, or quote opens.
/// Returns `Some(next_i)` if consumed, `None` for normal selector bytes.
#[inline]
fn skip_css_trivia(s: &str, i: usize, in_quote: &mut Option<u8>) -> Option<usize> {
    let bytes = s.as_bytes();
    let b = bytes[i];
    if let Some(q) = *in_quote {
        if b == b'\\' {
            return Some(next_escape_end(s, i));
        }
        if b == q {
            *in_quote = None;
        }
        return Some(i + 1);
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i));
    }
    if b == b'\\' {
        return Some(next_escape_end(s, i));
    }
    if b == b'"' || b == b'\'' {
        *in_quote = Some(b);
        return Some(i + 1);
    }
    None
}

fn rewrite_selector_list(selector_list: &str, scope_attr: &str, out: &mut String) {
    let bytes = selector_list.as_bytes();
    let (mut start, mut i, mut paren, mut bracket) = (0, 0, 0usize, 0usize);
    let mut in_quote = None;
    while i < bytes.len() {
        if let Some(next) = skip_css_trivia(selector_list, i, &mut in_quote) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b',' if paren == 0 && bracket == 0 => {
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

struct SelectorToken<'a> {
    text: &'a str,
    is_combinator: bool,
    is_global: bool,
}

fn rewrite_single_selector(raw: &str, scope_attr: &str, out: &mut String) {
    let bytes = raw.as_bytes();
    let lead_end = skip_ws_and_comments(bytes, 0);
    if lead_end >= bytes.len() {
        out.push_str(raw);
        return;
    }
    let mut trail_start = bytes.len();
    while trail_start > lead_end && bytes[trail_start - 1].is_ascii_whitespace() {
        trail_start -= 1;
    }
    out.push_str(&raw[..lead_end]);
    let tokens = split_selector_compounds(&raw[lead_end..trail_start]);
    let target_idx = tokens
        .iter()
        .rposition(|t| !t.is_combinator && !t.is_global);
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.is_combinator {
            out.push_str(tok.text);
        } else if Some(idx) == target_idx {
            let split_pos = find_pseudo_element_offset(tok.text);
            unwrap_global_compound(&tok.text[..split_pos], out);
            out.push_str(":where([");
            out.push_str(scope_attr);
            out.push_str("])");
            out.push_str(&tok.text[split_pos..]);
        } else {
            unwrap_global_compound(tok.text, out);
        }
    }
    out.push_str(&raw[trail_start..]);
}

#[inline]
fn is_combinator_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'>' | b'+' | b'~')
}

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
        let (mut paren, mut bracket) = (0usize, 0usize);
        let mut in_quote = None;
        while i < bytes.len() {
            if let Some(next) = skip_css_trivia(core, i, &mut in_quote) {
                i = next;
                continue;
            }
            match bytes[i] {
                b'(' => paren += 1,
                b')' => paren = paren.saturating_sub(1),
                b'[' => bracket += 1,
                b']' => bracket = bracket.saturating_sub(1),
                c if paren == 0 && bracket == 0 && is_combinator_byte(c) => break,
                _ => {}
            }
            i += 1;
        }
        let seg = &core[start..i];
        let is_combinator = skip_ws_and_comments(seg.as_bytes(), 0) == seg.len();
        let is_global = !is_combinator && is_pure_global_compound(seg);
        tokens.push(SelectorToken {
            text: seg,
            is_combinator,
            is_global,
        });
    }
    tokens
}

fn is_pure_global_compound(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    bytes.len() >= 9
        && bytes[..8].eq_ignore_ascii_case(b":global(")
        && find_matching_paren(seg, 7) == Some(bytes.len() - 1)
}

fn unwrap_global_compound(seg: &str, out: &mut String) {
    let bytes = seg.as_bytes();
    let (mut i, mut last) = (0usize, 0usize);
    let mut in_quote = None;
    while i < bytes.len() {
        if let Some(next) = skip_css_trivia(seg, i, &mut in_quote) {
            i = next;
            continue;
        }
        if bytes[i] == b':'
            && i + 8 <= bytes.len()
            && bytes[i..i + 8].eq_ignore_ascii_case(b":global(")
            && let Some(close) = find_matching_paren(seg, i + 7)
        {
            out.push_str(&seg[last..i]);
            out.push_str(&seg[i + 8..close]);
            i = close + 1;
            last = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&seg[last..]);
}

fn find_pseudo_element_offset(compound: &str) -> usize {
    let bytes = compound.as_bytes();
    let (mut i, mut paren, mut bracket) = (0usize, 0usize, 0usize);
    let mut in_quote = None;
    while i < bytes.len() {
        if let Some(next) = skip_css_trivia(compound, i, &mut in_quote) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b':' if paren == 0
                && bracket == 0
                && (bytes.get(i + 1) == Some(&b':')
                    || starts_with_legacy_pseudo_element(&compound[i + 1..])) =>
            {
                return i;
            }
            _ => {}
        }
        i += 1;
    }
    compound.len()
}

fn starts_with_legacy_pseudo_element(rest: &str) -> bool {
    ["before", "after", "first-line", "first-letter"]
        .iter()
        .any(|kw| {
            rest.len() >= kw.len()
                && rest.as_bytes()[..kw.len()].eq_ignore_ascii_case(kw.as_bytes())
                && rest
                    .as_bytes()
                    .get(kw.len())
                    .is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'-')
        })
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let (mut i, mut depth) = (open_idx + 1, 1usize);
    let mut in_quote = None;
    while i < bytes.len() {
        if let Some(next) = skip_css_trivia(s, i, &mut in_quote) {
            i = next;
            continue;
        }
        match bytes[i] {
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
