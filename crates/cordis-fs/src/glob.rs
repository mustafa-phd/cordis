//! Zero-allocation, zero-regex iterative glob matcher compatible with POSIX globs
//! and `picomatch(..., { dot: true })`.
//!
//! [`GlobPattern`] uses an O(1)-space iterative two-pointer segment matcher for all path
//! depths with an ASCII byte-slice fast path and UTF-8 fallback. [`GlobMatcher`] compiles
//! `{a,b}` brace alternations directly into a bounded flat Thompson NFA automaton with an
//! O(1) `HashSet` fast path for pure literal patterns, preventing exponential brace
//! expansion while supporting `*` (single segment), `?` (single non-`/` char), `**` (zero
//! or more segments), `[...]` character classes (with `!`/`^` negation and ranges),
//! `{a,b}` brace alternations, and `\` character escapes.

use std::collections::HashSet;
use std::fmt;

/// Maximum byte length allowed for a single glob pattern in [`GlobMatcher`].
pub const MAX_PATTERN_BYTES: usize = 4096;
/// Maximum `{...}` brace nesting depth allowed in [`GlobMatcher`].
pub const MAX_BRACE_DEPTH: usize = 16;
/// Maximum number of compiled NFA states allowed in a [`GlobMatcher`] automaton.
pub const MAX_AUTOMATON_STATES: usize = 4096;
/// Threshold for stack-allocated zero-heap-allocation bitset simulation in `is_match`.
const STACK_STATE_LIMIT: usize = 512;
const STACK_WORDS: usize = STACK_STATE_LIMIT / 64;

/// Error returned by [`GlobMatcher::try_new`] when a glob pattern exceeds compile-time bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlobError {
    /// A single pattern exceeded [`MAX_PATTERN_BYTES`].
    PatternTooLong { len: usize, max: usize },
    /// Brace nesting `{...}` exceeded [`MAX_BRACE_DEPTH`].
    MaxBraceDepthExceeded { depth: usize, max: usize },
    /// The compiled glob automaton exceeded [`MAX_AUTOMATON_STATES`].
    MaxStatesExceeded { states: usize, max: usize },
}

impl fmt::Display for GlobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PatternTooLong { len, max } => {
                write!(f, "glob pattern length {len} exceeds maximum {max} bytes")
            }
            Self::MaxBraceDepthExceeded { depth, max } => {
                write!(f, "glob brace nesting depth {depth} exceeds maximum {max}")
            }
            Self::MaxStatesExceeded { states, max } => {
                write!(
                    f,
                    "compiled glob automaton size {states} exceeds maximum {max} states"
                )
            }
        }
    }
}

impl std::error::Error for GlobError {}

/// Compiled single-pattern glob using O(1)-space iterative two-pointer matching.
#[derive(Debug, Clone)]
pub struct GlobPattern {
    segments: Vec<GlobSegment>,
}

#[derive(Debug, Clone)]
enum GlobSegment {
    Globstar,
    Literal(String),
    Pattern(String),
}

impl GlobPattern {
    /// Compiles a single slash-separated glob pattern.
    ///
    /// Literal `"."` compiles as a literal `"."` segment.
    pub fn compile(pattern: &str) -> Self {
        let mut segments = Vec::new();
        for seg in pattern.split('/') {
            if seg == "**" {
                if !matches!(segments.last(), Some(GlobSegment::Globstar)) {
                    segments.push(GlobSegment::Globstar);
                }
            } else if let Some(lit) = static_literal(seg) {
                segments.push(GlobSegment::Literal(lit));
            } else {
                segments.push(GlobSegment::Pattern(seg.to_owned()));
            }
        }
        Self { segments }
    }

    /// Returns `true` if `path` (using `/` separators) matches this compiled pattern.
    ///
    /// Performs zero heap allocations per call.
    pub fn matches(&self, path: &str) -> bool {
        match_segments(&self.segments, path)
    }
}

/// Compiled set of glob patterns with bounded `{a,b}` brace automaton and `picomatch` `{ dot: true }` semantics.
///
/// Pure literal patterns are stored in a [`HashSet`] for O(1) exact lookups; wildcard and
/// brace patterns are compiled into a single flat Thompson NFA without Cartesian expansion.
#[derive(Debug, Clone, Default)]
pub struct GlobMatcher {
    literals: HashSet<String>,
    nfa: Option<GlobNfa>,
}

impl GlobMatcher {
    /// Compiles a list of glob patterns with strict compile-time bounds on pattern length,
    /// brace nesting depth, and automaton state count.
    pub fn try_new(raw_patterns: &[String]) -> Result<Self, GlobError> {
        let mut literals = HashSet::new();
        let mut builder = NfaBuilder::new();
        let mut root: Option<usize> = None;

        for raw in raw_patterns {
            if let Some(entry) = compile_pattern_into(raw, &mut literals, &mut builder)? {
                root = Some(match root {
                    None => entry,
                    Some(prev) => builder.add_state(State::Split(prev, entry))?,
                });
            }
        }

        let nfa = builder.finish(root);
        Ok(Self { literals, nfa })
    }

    /// Compiles a list of glob patterns, supporting `{a,b}` brace alternations and trimming leading `/`.
    ///
    /// Enforces the same compile-time bounds as [`GlobMatcher::try_new`]; patterns exceeding
    /// limits are safely skipped without panicking or allocating unbounded memory.
    pub fn new(raw_patterns: &[String]) -> Self {
        let mut literals = HashSet::new();
        let mut builder = NfaBuilder::new();
        let mut root: Option<usize> = None;

        for raw in raw_patterns {
            let saved_states = builder.states.len();
            let saved_classes = builder.classes.len();
            let res = compile_pattern_into(raw, &mut literals, &mut builder).and_then(|entry| {
                if let Some(entry) = entry {
                    let next_root = match root {
                        None => entry,
                        Some(prev) => builder.add_state(State::Split(prev, entry))?,
                    };
                    Ok(Some(next_root))
                } else {
                    Ok(root)
                }
            });
            match res {
                Ok(next_root) => root = next_root,
                Err(_) => {
                    builder.states.truncate(saved_states);
                    builder.classes.truncate(saved_classes);
                }
            }
        }

        let nfa = builder.finish(root);
        Self { literals, nfa }
    }

    /// Returns `true` if `path` (relative to root, using `/` separators) matches any pattern.
    ///
    /// Leading `/` characters are trimmed; empty paths never match.
    /// Performs zero heap allocations per call for normal automaton sizes (`<= 512` states).
    pub fn is_match(&self, path: &str) -> bool {
        if self.literals.is_empty() && self.nfa.is_none() {
            return false;
        }
        let normalized = path.trim_start_matches('/');
        if normalized.is_empty() {
            return false;
        }
        if self.literals.contains(normalized) {
            return true;
        }
        match &self.nfa {
            Some(nfa) => nfa.is_match(normalized),
            None => false,
        }
    }
}

fn static_literal(segment: &str) -> Option<String> {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next()?;
                out.push(next);
            }
            '*' | '?' | '[' => return None,
            _ => out.push(c),
        }
    }
    Some(out)
}

#[derive(Debug, Clone)]
enum BraceNode {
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

fn parse_braces(pattern: &str) -> Result<Vec<BraceNode>, GlobError> {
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

fn trim_leading_slashes(nodes: &mut Vec<BraceNode>) {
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

fn try_extract_literal(nodes: &[BraceNode]) -> Option<String> {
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
struct CharClass {
    negated: bool,
    ranges: Vec<(char, char)>,
}

impl CharClass {
    #[inline]
    fn matches(&self, ch: char) -> bool {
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
enum Token {
    Slash,
    Globstar,
    Star,
    AnyNonSlash,
    Char(char),
    Class(CharClass),
    Dead,
}

fn tokenize_raw(s: &str, at_seg_start: bool, at_end: bool) -> Vec<Token> {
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

#[derive(Debug, Clone, Copy)]
enum State {
    Match,
    Dead,
    Split(usize, usize),
    Char { ch: char, next: usize },
    AnyNonSlash { next: usize },
    Any { next: usize },
    Class { class_idx: usize, next: usize },
}

struct NfaBuilder {
    states: Vec<State>,
    classes: Vec<CharClass>,
    match_state: usize,
}

impl NfaBuilder {
    fn new() -> Self {
        Self {
            states: vec![State::Match],
            classes: Vec::new(),
            match_state: 0,
        }
    }

    fn add_state(&mut self, state: State) -> Result<usize, GlobError> {
        if self.states.len() >= MAX_AUTOMATON_STATES {
            return Err(GlobError::MaxStatesExceeded {
                states: self.states.len() + 1,
                max: MAX_AUTOMATON_STATES,
            });
        }
        let id = self.states.len();
        self.states.push(state);
        Ok(id)
    }

    fn add_class(&mut self, class: CharClass) -> usize {
        let idx = self.classes.len();
        self.classes.push(class);
        idx
    }

    fn compile_tokens(
        &mut self,
        tokens: &[Token],
        mut next: usize,
        at_end: bool,
    ) -> Result<usize, GlobError> {
        let mut i = tokens.len();
        while i > 0 {
            i -= 1;
            // Handle trailing `/**` when at the end of the entire pattern.
            if at_end
                && i == tokens.len() - 1
                && matches!(tokens[i], Token::Globstar)
                && i > 0
                && matches!(tokens[i - 1], Token::Slash)
            {
                let s_any = self.add_state(State::Any { next: 0 })?;
                let s_loop = self.add_state(State::Split(next, s_any))?;
                self.states[s_any] = State::Any { next: s_loop };
                let s_slash = self.add_state(State::Char {
                    ch: '/',
                    next: s_loop,
                })?;
                next = self.add_state(State::Split(next, s_slash))?;
                i -= 1;
                continue;
            }

            // Handle `/**/` (zero or more intermediate segments).
            if matches!(tokens[i], Token::Slash)
                && i >= 2
                && matches!(tokens[i - 1], Token::Globstar)
                && matches!(tokens[i - 2], Token::Slash)
            {
                let s_any = self.add_state(State::Any { next: 0 })?;
                let s_slash_out = self.add_state(State::Char { ch: '/', next })?;
                let s_branch = self.add_state(State::Split(s_any, s_slash_out))?;
                self.states[s_any] = State::Any { next: s_branch };
                let s_after_slash = self.add_state(State::Split(next, s_branch))?;
                next = self.add_state(State::Char {
                    ch: '/',
                    next: s_after_slash,
                })?;
                i -= 2;
                continue;
            }

            // Handle leading `**/` (zero or more leading segments).
            if matches!(tokens[i], Token::Slash)
                && i >= 1
                && matches!(tokens[i - 1], Token::Globstar)
            {
                let s_any = self.add_state(State::Any { next: 0 })?;
                let s_slash = self.add_state(State::Char { ch: '/', next })?;
                let s_loop = self.add_state(State::Split(s_any, s_slash))?;
                self.states[s_any] = State::Any { next: s_loop };
                next = self.add_state(State::Split(next, s_loop))?;
                i -= 1;
                continue;
            }

            next = match &tokens[i] {
                Token::Slash => self.add_state(State::Char { ch: '/', next })?,
                Token::Char(ch) => self.add_state(State::Char { ch: *ch, next })?,
                Token::AnyNonSlash => self.add_state(State::AnyNonSlash { next })?,
                Token::Class(class) => {
                    let class_idx = self.add_class(class.clone());
                    self.add_state(State::Class { class_idx, next })?
                }
                Token::Star => {
                    let s_step = self.add_state(State::AnyNonSlash { next: 0 })?;
                    let s_loop = self.add_state(State::Split(next, s_step))?;
                    self.states[s_step] = State::AnyNonSlash { next: s_loop };
                    s_loop
                }
                Token::Globstar => {
                    let s_any = self.add_state(State::Any { next: 0 })?;
                    let s_loop = self.add_state(State::Split(next, s_any))?;
                    self.states[s_any] = State::Any { next: s_loop };
                    s_loop
                }
                Token::Dead => self.add_state(State::Dead)?,
            };
        }
        Ok(next)
    }

    fn compile_seq(
        &mut self,
        nodes: &[BraceNode],
        mut next: usize,
        at_seg_start: bool,
        at_end: bool,
    ) -> Result<usize, GlobError> {
        if nodes.is_empty() {
            return Ok(next);
        }
        let mut seg_starts = Vec::with_capacity(nodes.len());
        let mut cur_seg_start = at_seg_start;
        for node in nodes {
            seg_starts.push(cur_seg_start);
            cur_seg_start = node_ends_at_seg_start(node, cur_seg_start);
        }

        for i in (0..nodes.len()).rev() {
            let node_at_end = at_end && i == nodes.len() - 1;
            let node_seg_start = seg_starts[i];
            next = match &nodes[i] {
                BraceNode::Raw(s) => {
                    let tokens = tokenize_raw(s, node_seg_start, node_at_end);
                    self.compile_tokens(&tokens, next, node_at_end)?
                }
                BraceNode::Alt(alts) => {
                    if alts.is_empty() {
                        next
                    } else {
                        let mut branch_entries = Vec::with_capacity(alts.len());
                        for alt in alts {
                            branch_entries.push(self.compile_seq(
                                alt,
                                next,
                                node_seg_start,
                                node_at_end,
                            )?);
                        }
                        let mut combined = branch_entries.pop().expect("non-empty alts");
                        while let Some(entry) = branch_entries.pop() {
                            combined = self.add_state(State::Split(entry, combined))?;
                        }
                        combined
                    }
                }
            };
        }
        Ok(next)
    }

    fn finish(self, root: Option<usize>) -> Option<GlobNfa> {
        let start = root?;
        Some(GlobNfa {
            states: self.states,
            classes: self.classes,
            start,
            match_state: self.match_state,
        })
    }
}

fn node_ends_at_seg_start(node: &BraceNode, incoming: bool) -> bool {
    match node {
        BraceNode::Raw(s) => {
            if s.is_empty() {
                incoming
            } else {
                s.ends_with('/')
            }
        }
        BraceNode::Alt(alts) => {
            !alts.is_empty()
                && alts.iter().all(|alt| {
                    let mut flag = incoming;
                    for n in alt {
                        flag = node_ends_at_seg_start(n, flag);
                    }
                    flag
                })
        }
    }
}

fn compile_pattern_into(
    raw: &str,
    literals: &mut HashSet<String>,
    builder: &mut NfaBuilder,
) -> Result<Option<usize>, GlobError> {
    if raw.len() > MAX_PATTERN_BYTES {
        return Err(GlobError::PatternTooLong {
            len: raw.len(),
            max: MAX_PATTERN_BYTES,
        });
    }
    let mut nodes = parse_braces(raw)?;
    trim_leading_slashes(&mut nodes);
    if nodes.is_empty() {
        return Ok(None);
    }
    if let Some(lit) = try_extract_literal(&nodes) {
        if !lit.is_empty() {
            literals.insert(lit);
        }
        return Ok(None);
    }
    let entry = builder.compile_seq(&nodes, builder.match_state, true, true)?;
    Ok(Some(entry))
}

#[derive(Debug, Clone)]
struct GlobNfa {
    states: Vec<State>,
    classes: Vec<CharClass>,
    start: usize,
    match_state: usize,
}

impl GlobNfa {
    fn is_match(&self, text: &str) -> bool {
        if self.states.len() <= STACK_STATE_LIMIT {
            self.is_match_stack(text)
        } else {
            self.is_match_heap(text)
        }
    }

    fn is_match_stack(&self, text: &str) -> bool {
        let word_count = self.states.len().div_ceil(64);
        let mut curr = [0u64; STACK_WORDS];
        let mut next = [0u64; STACK_WORDS];
        let mut eps_stack = [0u16; STACK_STATE_LIMIT];

        self.add_epsilon_stack(self.start, &mut curr, &mut eps_stack);

        for ch in text.chars() {
            for word in &mut next[..word_count] {
                *word = 0;
            }
            let mut any_next = false;
            for (wi, &word) in curr[..word_count].iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let sid = wi * 64 + tz;
                    if let Some(target) = self.step_state(sid, ch) {
                        self.add_epsilon_stack(target, &mut next, &mut eps_stack);
                        any_next = true;
                    }
                }
            }
            if !any_next {
                return false;
            }
            std::mem::swap(&mut curr, &mut next);
        }

        let mw = self.match_state / 64;
        let mb = self.match_state % 64;
        (curr[mw] & (1u64 << mb)) != 0
    }

    fn is_match_heap(&self, text: &str) -> bool {
        let word_count = self.states.len().div_ceil(64);
        let mut curr = vec![0u64; word_count];
        let mut next = vec![0u64; word_count];
        let mut eps_stack: Vec<usize> = Vec::with_capacity(64);

        self.add_epsilon_heap(self.start, &mut curr, &mut eps_stack);

        for ch in text.chars() {
            next.fill(0);
            let mut any_next = false;
            for (wi, &word) in curr.iter().enumerate() {
                let mut bits = word;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let sid = wi * 64 + tz;
                    if let Some(target) = self.step_state(sid, ch) {
                        self.add_epsilon_heap(target, &mut next, &mut eps_stack);
                        any_next = true;
                    }
                }
            }
            if !any_next {
                return false;
            }
            std::mem::swap(&mut curr, &mut next);
        }

        let mw = self.match_state / 64;
        let mb = self.match_state % 64;
        (curr[mw] & (1u64 << mb)) != 0
    }

    #[inline]
    fn step_state(&self, sid: usize, ch: char) -> Option<usize> {
        match self.states[sid] {
            State::Char { ch: expected, next } if ch == expected => Some(next),
            State::AnyNonSlash { next } if ch != '/' => Some(next),
            State::Any { next } => Some(next),
            State::Class { class_idx, next }
                if ch != '/' && self.classes[class_idx].matches(ch) =>
            {
                Some(next)
            }
            _ => None,
        }
    }

    #[inline]
    fn add_epsilon_stack(
        &self,
        start: usize,
        set: &mut [u64; STACK_WORDS],
        stack: &mut [u16; STACK_STATE_LIMIT],
    ) {
        let w0 = start / 64;
        let m0 = 1u64 << (start % 64);
        if (set[w0] & m0) != 0 {
            return;
        }
        set[w0] |= m0;
        let mut top = 0usize;
        stack[top] = start as u16;
        top += 1;
        while top > 0 {
            top -= 1;
            let sid = stack[top] as usize;
            if let State::Split(a, b) = self.states[sid] {
                let wb = b / 64;
                let mb = 1u64 << (b % 64);
                if (set[wb] & mb) == 0 {
                    set[wb] |= mb;
                    stack[top] = b as u16;
                    top += 1;
                }
                let wa = a / 64;
                let ma = 1u64 << (a % 64);
                if (set[wa] & ma) == 0 {
                    set[wa] |= ma;
                    stack[top] = a as u16;
                    top += 1;
                }
            }
        }
    }

    #[inline]
    fn add_epsilon_heap(&self, start: usize, set: &mut [u64], stack: &mut Vec<usize>) {
        let w0 = start / 64;
        let m0 = 1u64 << (start % 64);
        if (set[w0] & m0) != 0 {
            return;
        }
        set[w0] |= m0;
        stack.clear();
        stack.push(start);
        while let Some(sid) = stack.pop() {
            if let State::Split(a, b) = self.states[sid] {
                let wb = b / 64;
                let mb = 1u64 << (b % 64);
                if (set[wb] & mb) == 0 {
                    set[wb] |= mb;
                    stack.push(b);
                }
                let wa = a / 64;
                let ma = 1u64 << (a % 64);
                if (set[wa] & ma) == 0 {
                    set[wa] |= ma;
                    stack.push(a);
                }
            }
        }
    }
}

#[inline]
fn next_segment(path: &str, pos: usize) -> (&str, Option<usize>) {
    match path[pos..].find('/') {
        Some(rel_slash) => (&path[pos..pos + rel_slash], Some(pos + rel_slash + 1)),
        None => (&path[pos..], None),
    }
}

fn match_segments(pat: &[GlobSegment], path: &str) -> bool {
    let mut pi = 0;
    let mut pos: Option<usize> = Some(0);
    let mut star_pi: Option<usize> = None;
    let mut star_pos: Option<usize> = None;

    while let Some(cur_pos) = pos {
        if pi < pat.len() {
            match &pat[pi] {
                GlobSegment::Globstar => {
                    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
                        pi += 1;
                    }
                    if pi == pat.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_pos = Some(cur_pos);
                    continue;
                }
                GlobSegment::Literal(lit) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if lit == seg {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
                GlobSegment::Pattern(seg_pat) => {
                    let (seg, next_pos) = next_segment(path, cur_pos);
                    if match_segment(seg_pat, seg) {
                        pi += 1;
                        pos = next_pos;
                        continue;
                    }
                }
            }
        }

        if let (Some(sp), Some(spos)) = (star_pi, star_pos) {
            let (_, next_star_pos) = next_segment(path, spos);
            star_pos = next_star_pos;
            pos = next_star_pos;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pat.len() && matches!(pat[pi], GlobSegment::Globstar) {
        pi += 1;
    }
    pi == pat.len()
}

#[inline]
fn match_segment(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        match_segment_ascii(pattern.as_bytes(), text.as_bytes())
    } else {
        match_segment_utf8(pattern, text)
    }
}

fn match_segment_ascii(p: &[u8], t: &[u8]) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    while pi < p.len() && p[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == p.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' => {
                    if pi + 1 < p.len() && p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => match match_bracket_ascii(&p[pi + 1..], t[ti]) {
                    Some((true, consumed)) => {
                        pi = pi + 1 + consumed;
                        ti += 1;
                        continue;
                    }
                    Some((false, _)) => {}
                    None => {
                        if t[ti] == b'[' {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                    }
                },
                pc => {
                    if pc == t[ti] {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_bracket_ascii(p: &[u8], ch: u8) -> Option<(bool, usize)> {
    let first = *p.first()?;
    let negated = matches!(first, b'!' | b'^');
    let mut i = usize::from(negated);
    let mut matched = false;
    let mut has_item = false;
    while i < p.len() {
        let c = p[i];
        if c == b']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, i + 1));
        }
        has_item = true;
        if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
            if c <= ch && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
            continue;
        }
        if c == ch {
            matched = true;
        }
        i += 1;
    }
    None
}

fn match_segment_utf8(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let mut pi = 0;
    let mut ti = 0;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0;

    while ti < text.len() {
        if pi < pattern.len() {
            let pc = pattern[pi..].chars().next().expect("valid utf-8 boundary");
            match pc {
                '*' => {
                    while pi < pattern.len() && p_bytes[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == pattern.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    pi += 1;
                    ti += tc.len_utf8();
                    continue;
                }
                '\\' => {
                    let next_pi = pi + 1;
                    if let Some(esc) = pattern[next_pi..].chars().next() {
                        let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                        if esc == tc {
                            pi = next_pi + esc.len_utf8();
                            ti += tc.len_utf8();
                            continue;
                        }
                    }
                }
                '[' => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    match match_bracket(&pattern[pi + 1..], tc) {
                        Some((true, consumed)) => {
                            pi = pi + 1 + consumed;
                            ti += tc.len_utf8();
                            continue;
                        }
                        Some((false, _)) => {}
                        None => {
                            if tc == '[' {
                                pi += 1;
                                ti += 1;
                                continue;
                            }
                        }
                    }
                }
                _ => {
                    let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
                    if pc == tc {
                        pi += pc.len_utf8();
                        ti += tc.len_utf8();
                        continue;
                    }
                }
            }
        }

        if let Some(sp) = star_pi {
            let tc = text[star_ti..]
                .chars()
                .next()
                .expect("valid utf-8 boundary");
            star_ti += tc.len_utf8();
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_bracket(p: &str, ch: char) -> Option<(bool, usize)> {
    let mut chars = p.char_indices().peekable();
    let (_, first) = *chars.peek()?;
    let negated = matches!(first, '!' | '^');
    if negated {
        chars.next();
    }
    let mut matched = false;
    let mut has_item = false;
    while let Some((idx, c)) = chars.next() {
        if c == ']' && has_item {
            let result = if negated { !matched } else { matched };
            return Some((result, idx + 1));
        }
        has_item = true;
        let mut lookahead = chars.clone();
        if let (Some((_, '-')), Some((_, end))) = (lookahead.next(), lookahead.next())
            && end != ']'
        {
            if c <= ch && ch <= end {
                matched = true;
            }
            chars.next();
            chars.next();
            continue;
        }
        if c == ch {
            matched = true;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn glob_pattern_dot_matches_literal_dot_only() {
        let dot = GlobPattern::compile(".");
        assert!(dot.matches("."));
        assert!(!dot.matches("a"));
        assert!(!dot.matches("any/nested/path.txt"));
    }

    #[test]
    fn glob_matcher_supports_picomatch_dot_true_patterns_and_braces() {
        let m = GlobMatcher::new(&[
            "**/.*".to_owned(),
            "sub/**".to_owned(),
            "*.html".to_owned(),
            "private/*".to_owned(),
            "blocked-root.txt".to_owned(),
            "{a,b}.txt".to_owned(),
            "/leading/{x,{y,z}}.md".to_owned(),
        ]);

        assert!(m.is_match(".secret"));
        assert!(m.is_match("nested/.env"));
        assert!(m.is_match("/nested/.env"));
        assert!(m.is_match("sub/index.html"));
        assert!(m.is_match("sub/deep/file.txt"));
        assert!(m.is_match("hello.html"));
        assert!(!m.is_match("dir/hello.html"));
        assert!(m.is_match("private/hidden.txt"));
        assert!(!m.is_match("private/nested/hidden.txt"));
        assert!(m.is_match("blocked-root.txt"));
        assert!(m.is_match("a.txt"));
        assert!(m.is_match("b.txt"));
        assert!(m.is_match("leading/x.md"));
        assert!(m.is_match("leading/y.md"));
        assert!(m.is_match("leading/z.md"));
        assert!(!m.is_match("public.txt"));
        assert!(!m.is_match(""));
        assert!(!m.is_match("/"));
        assert!(!GlobMatcher::default().is_match("a.txt"));
    }

    #[test]
    fn glob_matcher_handles_deep_paths_over_stack_threshold() {
        let deep_segments: Vec<String> = (0..40).map(|i| format!("seg{i}")).collect();
        let deep_path = deep_segments.join("/");
        let matcher = GlobMatcher::new(&["**/*39".to_owned()]);
        assert!(matcher.is_match(&deep_path));

        let exact_deep = GlobMatcher::new(std::slice::from_ref(&deep_path));
        assert!(exact_deep.is_match(&deep_path));
        assert!(!exact_deep.is_match(&format!("{deep_path}/extra")));

        let mid_wildcard = GlobMatcher::new(&["seg0/**/seg20/**/seg39".to_owned()]);
        assert!(mid_wildcard.is_match(&deep_path));
    }

    #[test]
    fn glob_matcher_handles_utf8_and_dotfiles() {
        let utf8_glob = GlobMatcher::new(&["文档/**/报告-?.txt".to_owned()]);
        assert!(utf8_glob.is_match("文档/2026/报告-甲.txt"));
        assert!(!utf8_glob.is_match("文档/2026/报告-甲乙.txt"));

        let bracket_utf8 = GlobMatcher::new(&["caf[éè]/file.txt".to_owned()]);
        assert!(bracket_utf8.is_match("café/file.txt"));
        assert!(bracket_utf8.is_match("cafè/file.txt"));
        assert!(!bracket_utf8.is_match("cafe/file.txt"));

        // Matches picomatch `{ dot: true }` semantics.
        let dot_glob = GlobMatcher::new(&["**/*.env".to_owned()]);
        assert!(dot_glob.is_match(".hidden/app.env"));
        assert!(dot_glob.is_match(".env"));
    }

    #[test]
    fn adversarial_wildcard_and_globstar_patterns_are_fast() {
        let char_pat = GlobPattern::compile("*a*a*a*a*a*a*b");
        let long_a = "a".repeat(32);
        let long_ab = format!("{}b", "a".repeat(31));

        let t0 = Instant::now();
        assert!(!char_pat.matches(&long_a));
        let char_elapsed = t0.elapsed();
        assert!(char_pat.matches(&long_ab));

        let seg_pat = GlobPattern::compile("**/a/**/a/**/a/**/a/**/b");
        let deep_a = vec!["a"; 24].join("/");
        let deep_ab = format!("{deep_a}/b");

        let t1 = Instant::now();
        assert!(!seg_pat.matches(&deep_a));
        let seg_elapsed = t1.elapsed();
        assert!(seg_pat.matches(&deep_ab));

        #[cfg(not(debug_assertions))]
        {
            assert!(
                char_elapsed.as_micros() < 1_000,
                "expected *a*a*a*a*a*a*b on 32-char input < 1ms, took {char_elapsed:?}"
            );
            assert!(
                seg_elapsed.as_micros() < 1_000,
                "expected **/a/**/a/**/a/**/a/**/b at depth 24 < 1ms, took {seg_elapsed:?}"
            );
        }
        #[cfg(debug_assertions)]
        {
            let _ = (char_elapsed, seg_elapsed);
        }
    }

    #[test]
    fn adversarial_repeated_brace_groups_compile_linearly_and_match_fast() {
        let pat25 = "{a,b}".repeat(25);
        let t0 = Instant::now();
        let matcher25 = GlobMatcher::try_new(std::slice::from_ref(&pat25)).unwrap();
        let compile_elapsed = t0.elapsed();

        let all_a = "a".repeat(25);
        let all_b = "b".repeat(25);
        let mixed = format!("{}a", "ab".repeat(12));
        let wrong_char = format!("{}c", "a".repeat(24));

        let t1 = Instant::now();
        assert!(matcher25.is_match(&all_a));
        assert!(matcher25.is_match(&all_b));
        assert!(matcher25.is_match(&mixed));
        assert!(!matcher25.is_match(&wrong_char));
        assert!(!matcher25.is_match(&"a".repeat(24)));
        assert!(!matcher25.is_match(&"a".repeat(26)));
        let match_elapsed = t1.elapsed();

        // Also verify `k = 18` via `GlobMatcher::new` (previously expanded 262,144 branches).
        let pat18 = "{a,b}".repeat(18);
        let matcher18 = GlobMatcher::new(&[pat18]);
        assert!(matcher18.is_match(&"a".repeat(18)));
        assert!(matcher18.is_match(&"b".repeat(18)));
        assert!(!matcher18.is_match(&"c".repeat(18)));

        // Empty-alternative brace chains must not overflow epsilon-closure stack.
        let empty_chain = format!("{}x", "{,}".repeat(25));
        let empty_matcher = GlobMatcher::try_new(&[empty_chain]).unwrap();
        assert!(empty_matcher.is_match("x"));
        assert!(!empty_matcher.is_match("y"));

        #[cfg(not(debug_assertions))]
        {
            assert!(
                compile_elapsed.as_micros() < 1_000,
                "expected 25-group brace compile < 1ms, took {compile_elapsed:?}"
            );
            assert!(
                match_elapsed.as_micros() < 1_000,
                "expected 25-group brace match < 1ms, took {match_elapsed:?}"
            );
        }
        #[cfg(debug_assertions)]
        {
            let _ = (compile_elapsed, match_elapsed);
        }
    }

    #[test]
    fn glob_matcher_enforces_depth_length_and_state_limits() {
        // Nesting depth > MAX_BRACE_DEPTH returns MaxBraceDepthExceeded.
        let deep = format!(
            "{}a{}",
            "{".repeat(MAX_BRACE_DEPTH + 1),
            "}".repeat(MAX_BRACE_DEPTH + 1)
        );
        assert!(matches!(
            GlobMatcher::try_new(std::slice::from_ref(&deep)),
            Err(GlobError::MaxBraceDepthExceeded { .. })
        ));
        // GlobMatcher::new skips over-limit patterns safely while preserving valid ones.
        let safe = GlobMatcher::new(&[deep, "*.rs".to_owned()]);
        assert!(safe.is_match("lib.rs"));
        assert!(!safe.is_match("a"));

        // Pattern length > MAX_PATTERN_BYTES returns PatternTooLong.
        let too_long = "a".repeat(MAX_PATTERN_BYTES + 1);
        assert!(matches!(
            GlobMatcher::try_new(&[too_long]),
            Err(GlobError::PatternTooLong { .. })
        ));

        // Automaton state budget > MAX_AUTOMATON_STATES returns MaxStatesExceeded.
        let many_patterns: Vec<String> = (0..100)
            .map(|i| format!("prefix_{i}_{}*suffix", "x".repeat(50)))
            .collect();
        assert!(matches!(
            GlobMatcher::try_new(&many_patterns),
            Err(GlobError::MaxStatesExceeded { .. })
        ));
        let safe_many = GlobMatcher::new(&many_patterns);
        assert!(safe_many.is_match(&format!("prefix_0_{}mid_suffix", "x".repeat(50))));
    }

    #[test]
    fn glob_matcher_literal_fast_path_and_brace_edge_cases() {
        // Pure literal patterns stay in the O(1) HashSet with no NFA allocated.
        let lit_only = GlobMatcher::try_new(&[
            "exact/path.txt".to_owned(),
            "/leading/literal.md".to_owned(),
            r"escaped\*star.txt".to_owned(),
            r"\{literal,brace\}.txt".to_owned(),
        ])
        .unwrap();
        assert!(lit_only.nfa.is_none());
        assert_eq!(lit_only.literals.len(), 4);
        assert!(lit_only.is_match("exact/path.txt"));
        assert!(lit_only.is_match("leading/literal.md"));
        assert!(lit_only.is_match("escaped*star.txt"));
        assert!(!lit_only.is_match("escapedXXstar.txt"));
        assert!(lit_only.is_match("{literal,brace}.txt"));
        assert!(!lit_only.is_match("literal.txt"));

        // Malformed unclosed braces are treated as literals (while closed inner braces still work).
        let unclosed = GlobMatcher::try_new(&[
            "foo{bar".to_owned(),
            "foo{a,b".to_owned(),
            "outer{a,{b,c}".to_owned(),
        ])
        .unwrap();
        assert!(unclosed.is_match("foo{bar"));
        assert!(unclosed.is_match("foo{a,b"));
        assert!(unclosed.is_match("outer{a,b"));
        assert!(unclosed.is_match("outer{a,c"));
        assert!(!unclosed.is_match("outer{a,d"));

        // Empty alternatives, leading slash inside braces, globstar + braces, and bracket edge cases.
        let edges = GlobMatcher::try_new(&[
            "{a,}.txt".to_owned(),
            "{/x,/y}.md".to_owned(),
            "{src,lib}/**/*.ts".to_owned(),
            "[!a-z].bin".to_owned(),
            "[^0-9].bin".to_owned(),
            "[]a].bin".to_owned(),
            "[a-].bin".to_owned(),
            "[unclosed".to_owned(),
            r"dangling\".to_owned(),
        ])
        .unwrap();
        assert!(edges.is_match("a.txt"));
        assert!(edges.is_match(".txt"));
        assert!(edges.is_match("x.md"));
        assert!(edges.is_match("y.md"));
        assert!(edges.is_match("src/index.ts"));
        assert!(edges.is_match("src/a/b/index.ts"));
        assert!(edges.is_match("lib/deep/mod.ts"));
        assert!(!edges.is_match("dist/index.ts"));
        assert!(edges.is_match("Z.bin"));
        assert!(edges.is_match("].bin"));
        assert!(edges.is_match("-.bin"));
        assert!(edges.is_match("[unclosed"));
        assert!(!edges.is_match("dangling"));
    }
}
