use std::collections::HashSet;

use super::matcher::{GlobError, MAX_AUTOMATON_STATES, MAX_PATTERN_BYTES};
use super::parser::{
    BraceNode, CharClass, Token, parse_braces, tokenize_raw, trim_leading_slashes,
    try_extract_literal,
};

/// Threshold for stack-allocated zero-heap-allocation bitset simulation in `is_match`.
const STACK_STATE_LIMIT: usize = 512;
const STACK_WORDS: usize = STACK_STATE_LIMIT / 64;

#[derive(Debug, Clone, Copy)]
pub(super) enum State {
    Match,
    Dead,
    Split(usize, usize),
    Char { ch: char, next: usize },
    AnyNonSlash { next: usize },
    Any { next: usize },
    Class { class_idx: usize, next: usize },
}

pub(super) struct NfaBuilder {
    pub(super) states: Vec<State>,
    pub(super) classes: Vec<CharClass>,
    match_state: usize,
}

impl NfaBuilder {
    pub(super) fn new() -> Self {
        Self {
            states: vec![State::Match],
            classes: Vec::new(),
            match_state: 0,
        }
    }

    pub(super) fn add_state(&mut self, state: State) -> Result<usize, GlobError> {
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

    pub(super) fn finish(self, root: Option<usize>) -> Option<GlobNfa> {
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

pub(super) fn compile_pattern_into(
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
pub(super) struct GlobNfa {
    states: Vec<State>,
    classes: Vec<CharClass>,
    start: usize,
    match_state: usize,
}

impl GlobNfa {
    pub(super) fn is_match(&self, text: &str) -> bool {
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
