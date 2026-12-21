use super::matcher::{GlobError, MAX_BRACE_DEPTH, static_literal};

#[derive(Debug, Clone)]
pub(super) enum BraceNode {
    Raw(String),
    Alt(Vec<Vec<BraceNode>>),
}

struct BraceFrame {
    before: Vec<BraceNode>,
    alts: Vec<Vec<BraceNode>>,
}

fn flush_raw(buf: &mut String, cur: &mut Vec<BraceNode>) {
    if !buf.is_empty() {
        cur.push(BraceNode::Raw(std::mem::take(buf)));
    }
}

fn coalesce_raw(nodes: Vec<BraceNode>) -> Vec<BraceNode> {
    let mut out: Vec<BraceNode> = Vec::with_capacity(nodes.len());
    for node in nodes {
        match node {
            BraceNode::Raw(s) => {
                if let Some(BraceNode::Raw(prev)) = out.last_mut() {
                    prev.push_str(&s);
                } else if !s.is_empty() {
                    out.push(BraceNode::Raw(s));
                }
            }
            BraceNode::Alt(alts) => {
                let coalesced_alts = alts.into_iter().map(coalesce_raw).collect();
                out.push(BraceNode::Alt(coalesced_alts));
            }
        }
    }
    out
}

pub(super) fn parse_braces(pattern: &str) -> Result<Vec<BraceNode>, GlobError> {
    let mut stack: Vec<BraceFrame> = Vec::new();
    let mut current: Vec<BraceNode> = Vec::new();
    let mut raw_buf = String::new();
    let mut chars = pattern.chars();

    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                raw_buf.push('\\');
                if let Some(next) = chars.next() {
                    raw_buf.push(next);
                }
            }
            '{' => {
                if stack.len() >= MAX_BRACE_DEPTH {
                    return Err(GlobError::MaxBraceDepthExceeded {
                        depth: stack.len() + 1,
                        max: MAX_BRACE_DEPTH,
                    });
                }
                flush_raw(&mut raw_buf, &mut current);
                stack.push(BraceFrame {
                    before: std::mem::take(&mut current),
                    alts: Vec::new(),
                });
            }
            ',' if !stack.is_empty() => {
                flush_raw(&mut raw_buf, &mut current);
                if let Some(frame) = stack.last_mut() {
                    frame.alts.push(std::mem::take(&mut current));
                }
            }
            '}' if !stack.is_empty() => {
                flush_raw(&mut raw_buf, &mut current);
                if let Some(mut frame) = stack.pop() {
                    frame.alts.push(std::mem::take(&mut current));
                    current = frame.before;
                    current.push(BraceNode::Alt(frame.alts));
                }
            }
            _ => raw_buf.push(c),
        }
    }

    flush_raw(&mut raw_buf, &mut current);

    // Unwind any unclosed `{` frames back into literal `{` and `,` text.
    while let Some(frame) = stack.pop() {
        let mut rebuilt = frame.before;
        rebuilt.push(BraceNode::Raw("{".to_owned()));
        for alt in frame.alts {
            rebuilt.extend(alt);
            rebuilt.push(BraceNode::Raw(",".to_owned()));
        }
        rebuilt.extend(current);
        current = rebuilt;
    }

    Ok(coalesce_raw(current))
}

pub(super) fn trim_leading_slashes(nodes: &mut Vec<BraceNode>) {
    while !nodes.is_empty() {
        match &mut nodes[0] {
            BraceNode::Raw(s) => {
                let trimmed = s.trim_start_matches('/');
                if trimmed.is_empty() {
                    nodes.remove(0);
                } else {
                    if trimmed.len() != s.len() {
                        *s = trimmed.to_owned();
                    }
                    break;
                }
            }
            BraceNode::Alt(alts) => {
                for alt in alts.iter_mut() {
                    trim_leading_slashes(alt);
                }
                break;
            }
        }
    }
}

pub(super) fn try_extract_literal(nodes: &[BraceNode]) -> Option<String> {
    if nodes.is_empty() {
        return Some(String::new());
    }
    if nodes.len() == 1
        && let BraceNode::Raw(ref s) = nodes[0]
    {
        return static_literal(s);
    }
    None
}

#[derive(Debug, Clone)]
pub(super) struct CharClass {
    negated: bool,
    ranges: Vec<(char, char)>,
}

impl CharClass {
    #[inline]
    pub(super) fn matches(&self, ch: char) -> bool {
        let mut found = false;
        for &(lo, hi) in &self.ranges {
            if lo <= ch && ch <= hi {
                found = true;
                break;
            }
        }
        if self.negated { !found } else { found }
    }
}

fn parse_bracket(p: &str) -> Option<(CharClass, usize)> {
    let mut chars = p.char_indices().peekable();
    let (_, first) = *chars.peek()?;
    let negated = matches!(first, '!' | '^');
    if negated {
        chars.next();
    }
    let mut ranges = Vec::new();
    let mut has_item = false;
    while let Some((idx, c)) = chars.next() {
        if c == ']' && has_item {
            return Some((CharClass { negated, ranges }, idx + 1));
        }
        has_item = true;
        let mut lookahead = chars.clone();
        if let (Some((_, '-')), Some((_, end))) = (lookahead.next(), lookahead.next())
            && end != ']'
        {
            ranges.push((c, end));
            chars.next();
            chars.next();
            continue;
        }
        ranges.push((c, c));
    }
    None
}

#[derive(Debug, Clone)]
pub(super) enum Token {
    Slash,
    Globstar,
    Star,
    AnyNonSlash,
    Char(char),
    Class(CharClass),
    Dead,
}

pub(super) fn tokenize_raw(s: &str, at_seg_start: bool, at_end: bool) -> Vec<Token> {
    let parts: Vec<&str> = s.split('/').collect();
    let num_parts = parts.len();
    let mut tokens = Vec::new();

    for (idx, seg) in parts.into_iter().enumerate() {
        if idx > 0 {
            tokens.push(Token::Slash);
        }
        let seg_start = idx > 0 || at_seg_start;
        let seg_end = idx + 1 < num_parts || at_end;
        if seg == "**" && seg_start && seg_end {
            // Collapse consecutive `/**/**` into a single `Globstar`.
            if tokens.len() >= 2
                && matches!(tokens[tokens.len() - 1], Token::Slash)
                && matches!(tokens[tokens.len() - 2], Token::Globstar)
            {
                tokens.pop();
            } else {
                tokens.push(Token::Globstar);
            }
            continue;
        }

        let mut pos = 0;
        while pos < seg.len() {
            let c = seg[pos..].chars().next().expect("valid utf-8 boundary");
            match c {
                '*' => {
                    while pos < seg.len() && seg.as_bytes()[pos] == b'*' {
                        pos += 1;
                    }
                    tokens.push(Token::Star);
                }
                '?' => {
                    pos += 1;
                    tokens.push(Token::AnyNonSlash);
                }
                '\\' => {
                    pos += 1;
                    if let Some(esc) = seg[pos..].chars().next() {
                        pos += esc.len_utf8();
                        tokens.push(Token::Char(esc));
                    } else {
                        tokens.push(Token::Dead);
                    }
                }
                '[' => match parse_bracket(&seg[pos + 1..]) {
                    Some((class, consumed)) => {
                        pos = pos + 1 + consumed;
                        tokens.push(Token::Class(class));
                    }
                    None => {
                        pos += 1;
                        tokens.push(Token::Char('['));
                    }
                },
                _ => {
                    pos += c.len_utf8();
                    tokens.push(Token::Char(c));
                }
            }
        }
    }

    tokens
}
