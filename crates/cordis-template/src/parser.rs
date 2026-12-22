//! Astro-style `---` frontmatter splitter and zero-regex CSS scoper.

use cordis_core::integrity::Blake3Hash;

use crate::error::{SourceSpan, TemplateError};

pub const DEFAULT_MAX_PARSE_DEPTH: usize = 64;
pub const DEFAULT_MAX_HTML_DEPTH: usize = DEFAULT_MAX_PARSE_DEPTH;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrontmatterSplit<'a> {
    pub frontmatter: Option<&'a str>,
    pub frontmatter_span: SourceSpan,
    pub body: &'a str,
    pub body_offset: usize,
}

crate::m! {
    pub fn valid_name(s: &str) -> bool { !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')) }
    pub fn valid_tag_name(s: &str) -> bool { s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && valid_name(s) }
    pub fn is_component_tag(t: &str) -> bool { t.as_bytes().first().is_some_and(u8::is_ascii_uppercase) }
    pub(crate) fn is_raw_html_tag(t: &str) -> bool { (t.eq_ignore_ascii_case("style") || t.eq_ignore_ascii_case("script")) && (!is_component_tag(t) || t.bytes().all(|b| b.is_ascii_uppercase())) }
    pub fn parse_template_body(full: &str, body_offset: usize) -> Result<(), TemplateError> { parse_template_body_with_limit(full, body_offset, DEFAULT_MAX_PARSE_DEPTH) }
    pub fn parse_template_body_with_limit(full: &str, body_offset: usize, max_depth: usize) -> Result<(), TemplateError> { crate::ir::parse_check_only(full, body_offset, max_depth) }
    pub fn derive_scope_attr(hash: &Blake3Hash) -> String { let b = hash.as_ref(); format!("data-cordis-cid-{:02x}{:02x}{:02x}{:02x}", b[0], b[1], b[2], b[3]) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanState {
    Code,
    Line,
    Block,
    Str(u8),
}
impl ScanState {
    pub(crate) fn step(&mut self, b: &[u8], i: usize) -> Option<usize> {
        let c = b[i];
        match *self {
            Self::Code if matches!(c, b'"' | b'\'') => {
                *self = Self::Str(c);
                Some(i + 1)
            }
            Self::Code if c == b'/' && b.get(i + 1) == Some(&b'/') => {
                *self = Self::Line;
                Some(i + 2)
            }
            Self::Code if c == b'/' && b.get(i + 1) == Some(&b'*') => {
                *self = Self::Block;
                Some(i + 2)
            }
            Self::Code => None,
            Self::Line => {
                if c == b'\n' {
                    *self = Self::Code;
                }
                Some(i + 1)
            }
            Self::Block if c == b'*' && b.get(i + 1) == Some(&b'/') => {
                *self = Self::Code;
                Some(i + 2)
            }
            Self::Block => Some(i + 1),
            Self::Str(q) => {
                if c == b'\\' && i + 1 < b.len() {
                    return Some(i + 2);
                }
                if c == q {
                    *self = Self::Code;
                }
                Some(i + 1)
            }
        }
    }
}

pub fn split_frontmatter(src: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
    let b = src.as_bytes();
    let is_fence = |i: usize| {
        src[i..]
            .trim_start_matches([' ', '\t'])
            .strip_prefix("---")
            .is_some_and(|r| {
                let r = r.trim_start_matches([' ', '\t']);
                r.is_empty() || r.starts_with('\n') || r.starts_with("\r\n")
            })
    };
    let past_line = |i: usize| src[i..].find('\n').map_or(src.len(), |n| i + n + 1);
    let pos = if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let p = pos + src[pos..].len() - src[pos..].trim_start().len();
    if !is_fence(p) {
        return Ok(FrontmatterSplit {
            frontmatter: None,
            frontmatter_span: SourceSpan::from_offset(src, pos),
            body: &src[pos..],
            body_offset: pos,
        });
    }
    let (open, start, mut st, mut cur) = (
        SourceSpan::from_offset(src, p),
        past_line(p),
        ScanState::Code,
        past_line(p),
    );
    while cur < b.len() {
        if st == ScanState::Code && is_fence(cur) {
            let off = past_line(cur);
            return Ok(FrontmatterSplit {
                frontmatter: Some(&src[start..cur]),
                frontmatter_span: SourceSpan::from_offset(src, start),
                body: &src[off..],
                body_offset: off,
            });
        }
        while cur < b.len() {
            let c = b[cur];
            let next = st.step(b, cur).unwrap_or(cur + 1);
            let nl = c == b'\n' || (next >= 2 && b[next - 1] == b'\n');
            cur = next;
            if nl {
                break;
            }
        }
    }
    Err(TemplateError::parse(
        "unclosed frontmatter delimiter `---`",
        open,
    ))
}

struct CssScan<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    p: usize,
    br: usize,
    q: Option<u8>,
}
impl<'a> CssScan<'a> {
    crate::m! {
        fn new(s: &'a str, i: usize) -> Self { Self { s, b: s.as_bytes(), i, p: 0, br: 0, q: None } }
        fn top(&self) -> bool { self.p == 0 && self.br == 0 }
        fn esc(&self, bs: usize) -> usize { if bs + 1 < self.s.len() { bs + 1 + self.s[bs + 1..].chars().next().map_or(1, char::len_utf8) } else { self.s.len() } }
        fn bump(&mut self) -> u8 { let c = self.b[self.i]; match c { b'(' => self.p += 1, b')' => self.p = self.p.saturating_sub(1), b'[' => self.br += 1, b']' => self.br = self.br.saturating_sub(1), _ => {} } self.i += 1; c }
    }
    fn trivia(&mut self) -> bool {
        let (i, c) = (self.i, self.b[self.i]);
        self.i = if let Some(qt) = self.q {
            if c == b'\\' {
                self.esc(i)
            } else {
                if c == qt {
                    self.q = None;
                }
                i + 1
            }
        } else if c == b'/' && self.b.get(i + 1) == Some(&b'*') {
            self.s[i + 2..]
                .find("*/")
                .map_or(self.s.len(), |n| i + 4 + n)
        } else if c == b'\\' {
            self.esc(i)
        } else if matches!(c, b'"' | b'\'') {
            self.q = Some(c);
            i + 1
        } else {
            return false;
        };
        true
    }
    fn close_paren(s: &'a str, open: usize) -> Option<usize> {
        let mut sc = Self::new(s, open + 1);
        sc.p = 1;
        while sc.i < sc.b.len() {
            if !sc.trivia() {
                let pos = sc.i;
                if sc.bump() == b')' && sc.p == 0 {
                    return Some(pos);
                }
            }
        }
        None
    }
}

fn skip_ws_c(s: &str) -> usize {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i = s[i + 2..].find("*/").map_or(s.len(), |n| i + 4 + n);
        } else {
            break;
        }
    }
    i
}

pub fn scope_css(css: &str, scope: &str) -> String {
    let (mut sc, mut out, mut blk, mut pre) = (
        CssScan::new(css, 0),
        String::with_capacity(css.len() + 64),
        Vec::<bool>::new(),
        0,
    );
    while sc.i < sc.b.len() {
        let (verb, s) = (blk.last().copied().unwrap_or(false), sc.i);
        if sc.trivia() {
            if verb {
                out.push_str(&css[s..sc.i]);
            }
            continue;
        }
        if verb {
            match sc.b[s] {
                b'{' => blk.push(true),
                b'}' => {
                    blk.pop();
                }
                _ => {}
            }
            let n = css[s..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&css[s..s + n]);
            sc.i = s + n;
            if blk.last().copied().unwrap_or(false) != verb {
                pre = sc.i;
            }
            continue;
        }
        let top = sc.top();
        match sc.bump() {
            b';' | b'}' if top => {
                out.push_str(&css[pre..sc.i]);
                if sc.b[s] == b'}' {
                    blk.pop();
                }
                pre = sc.i;
            }
            b'{' if top => {
                let (h, i) = (&css[pre..s], skip_ws_c(&css[pre..s]));
                if h.as_bytes().get(i) != Some(&b'@') {
                    let (mut lsc, mut ls) = (CssScan::new(h, 0), 0);
                    while lsc.i < lsc.b.len() {
                        if !lsc.trivia() {
                            let (pos, ltop) = (lsc.i, lsc.top());
                            if lsc.bump() == b',' && ltop {
                                rewrite_sel(&h[ls..pos], scope, &mut out);
                                out.push(',');
                                ls = lsc.i;
                            }
                        }
                    }
                    rewrite_sel(&h[ls..], scope, &mut out);
                    blk.push(true);
                } else {
                    let at = h[i + 1..]
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                        .next()
                        .unwrap_or("");
                    let nested = [
                        "media",
                        "supports",
                        "layer",
                        "container",
                        "scope",
                        "document",
                    ]
                    .iter()
                    .any(|k| at.eq_ignore_ascii_case(k));
                    out.push_str(h);
                    blk.push(!nested);
                }
                out.push('{');
                pre = sc.i;
            }
            _ => {}
        }
    }
    if !blk.last().copied().unwrap_or(false) && pre < css.len() {
        out.push_str(&css[pre..]);
    }
    out
}

fn rewrite_sel(raw: &str, scope: &str, out: &mut String) {
    let lead = skip_ws_c(raw);
    if lead >= raw.len() {
        out.push_str(raw);
        return;
    }
    let trail = lead + raw[lead..].trim_end().len();
    out.push_str(&raw[..lead]);
    let (core, mut toks, mut sc) = (
        &raw[lead..trail],
        Vec::new(),
        CssScan::new(&raw[lead..trail], 0),
    );
    let is_comb = |c: u8| c.is_ascii_whitespace() || matches!(c, b'>' | b'+' | b'~');
    while sc.i < sc.b.len() {
        let s = sc.i;
        if is_comb(sc.b[sc.i]) {
            while sc.i < sc.b.len() && is_comb(sc.b[sc.i]) {
                sc.i += 1;
            }
            toks.push((&core[s..sc.i], true, false));
            continue;
        }
        (sc.p, sc.br, sc.q) = (0, 0, None);
        while sc.i < sc.b.len() {
            if sc.trivia() {
                continue;
            }
            if sc.top() && is_comb(sc.b[sc.i]) {
                break;
            }
            sc.bump();
        }
        let seg = &core[s..sc.i];
        let comb = skip_ws_c(seg) == seg.len();
        let glob = !comb
            && seg.len() >= 9
            && seg.as_bytes()[..8].eq_ignore_ascii_case(b":global(")
            && CssScan::close_paren(seg, 7) == Some(seg.len() - 1);
        toks.push((seg, comb, glob));
    }
    let tgt = toks.iter().rposition(|&(_, c, g)| !c && !g);
    for (idx, &(t, comb, _)) in toks.iter().enumerate() {
        if comb {
            out.push_str(t);
        } else if Some(idx) == tgt {
            let sp = pseudo_el(t);
            unwrap_global(&t[..sp], out);
            out.push_str(":where([");
            out.push_str(scope);
            out.push_str("])");
            out.push_str(&t[sp..]);
        } else {
            unwrap_global(t, out);
        }
    }
    out.push_str(&raw[trail..]);
}

crate::m! {
    fn unwrap_global(seg: &str, out: &mut String) {
        let (mut sc, mut last) = (CssScan::new(seg, 0), 0);
        while sc.i < sc.b.len() {
            if sc.trivia() { continue; }
            let i = sc.i;
            if sc.b[i] == b':' && i + 8 <= sc.b.len() && sc.b[i..i + 8].eq_ignore_ascii_case(b":global(") && let Some(c) = CssScan::close_paren(seg, i + 7) {
                out.push_str(&seg[last..i]); out.push_str(&seg[i + 8..c]); sc.i = c + 1; last = sc.i; continue;
            }
            sc.i += 1;
        }
        out.push_str(&seg[last..]);
    }
    fn pseudo_el(s: &str) -> usize {
        let mut sc = CssScan::new(s, 0);
        while sc.i < sc.b.len() {
            if sc.trivia() { continue; }
            let (i, top) = (sc.i, sc.top());
            if sc.bump() == b':' && top && (sc.b.get(i + 1) == Some(&b':') || ["before", "after", "first-line", "first-letter"].iter().any(|k| { let r = &s[i + 1..]; r.len() >= k.len() && r.as_bytes()[..k.len()].eq_ignore_ascii_case(k.as_bytes()) && r.as_bytes().get(k.len()).is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'-') })) { return i; }
        }
        s.len()
    }
}
