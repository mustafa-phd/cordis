pub(crate) fn unescape_glob(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    let mut chars = segment.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub mod glob {
    use std::collections::HashSet;
    use std::fmt;

    pub const MAX_PATTERN_BYTES: usize = 4096;
    pub const MAX_BRACE_DEPTH: usize = 16;
    pub const MAX_AUTOMATON_STATES: usize = 4096;
    const STACK_STATE_LIMIT: usize = 512;
    const STACK_WORDS: usize = STACK_STATE_LIMIT / 64;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum GlobError {
        PatternTooLong { len: usize, max: usize },
        MaxBraceDepthExceeded { depth: usize, max: usize },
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

    #[derive(Debug, Clone)]
    enum GlobSegment {
        Globstar,
        Literal(String),
        Pattern(String),
    }

    #[derive(Debug, Clone)]
    pub struct GlobPattern {
        segments: Vec<GlobSegment>,
    }

    impl GlobPattern {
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

        pub fn matches(&self, path: &str) -> bool {
            match_segments(&self.segments, path)
        }
    }

    #[derive(Debug, Clone, Default)]
    pub struct GlobMatcher {
        literals: HashSet<String>,
        nfa: Option<GlobNfa>,
    }

    impl GlobMatcher {
        pub fn try_new(raw_patterns: &[String]) -> Result<Self, GlobError> {
            let mut literals = HashSet::new();
            let mut builder = NfaBuilder::new();
            let mut root = None;
            for raw in raw_patterns {
                if let Some(entry) = compile_pattern_into(raw, &mut literals, &mut builder)? {
                    root = Some(match root {
                        None => entry,
                        Some(prev) => builder.add_state(State::Split(prev, entry))?,
                    });
                }
            }
            Ok(Self {
                literals,
                nfa: builder.finish(root),
            })
        }

        pub fn new(raw_patterns: &[String]) -> Self {
            let mut literals = HashSet::new();
            let mut builder = NfaBuilder::new();
            let mut root = None;
            for raw in raw_patterns {
                let (saved_states, saved_classes) = (builder.states.len(), builder.classes.len());
                let res =
                    compile_pattern_into(raw, &mut literals, &mut builder).and_then(|e| {
                        match (root, e) {
                            (None, Some(entry)) => Ok(Some(entry)),
                            (Some(prev), Some(entry)) => {
                                Ok(Some(builder.add_state(State::Split(prev, entry))?))
                            }
                            (_, None) => Ok(root),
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
            Self {
                literals,
                nfa: builder.finish(root),
            }
        }

        pub fn is_match(&self, path: &str) -> bool {
            if self.literals.is_empty() && self.nfa.is_none() {
                return false;
            }
            let normalized = path.trim_start_matches('/');
            if normalized.is_empty() {
                return false;
            }
            self.literals.contains(normalized)
                || self
                    .nfa
                    .as_ref()
                    .is_some_and(|nfa| nfa.is_match(normalized))
        }

        #[doc(hidden)]
        pub fn debug_has_nfa(&self) -> bool {
            self.nfa.is_some()
        }

        #[doc(hidden)]
        pub fn debug_literal_count(&self) -> usize {
            self.literals.len()
        }
    }

    fn static_literal(segment: &str) -> Option<String> {
        let mut out = String::with_capacity(segment.len());
        let mut chars = segment.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(chars.next()?),
                '*' | '?' | '[' => return None,
                _ => out.push(c),
            }
        }
        Some(out)
    }

    #[inline]
    fn next_segment(path: &str, pos: usize) -> (&str, Option<usize>) {
        match path[pos..].find('/') {
            Some(rel) => (&path[pos..pos + rel], Some(pos + rel + 1)),
            None => (&path[pos..], None),
        }
    }

    fn match_segments(pat: &[GlobSegment], path: &str) -> bool {
        let (mut pi, mut pos, mut star_pi, mut star_pos) = (0, Some(0), None, None);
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
        let (mut pi, mut ti, mut star_pi, mut star_ti) = (0, 0, None, 0);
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
                    b'\\' if pi + 1 < p.len() && p[pi + 1] == t[ti] => {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                    b'[' => match match_bracket_ascii(&p[pi + 1..], t[ti]) {
                        Some((true, consumed)) => {
                            pi = pi + 1 + consumed;
                            ti += 1;
                            continue;
                        }
                        Some((false, _)) => {}
                        None if t[ti] == b'[' => {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                        None => {}
                    },
                    pc if pc == t[ti] => {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                    _ => {}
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
        let negated = matches!(*p.first()?, b'!' | b'^');
        let (mut i, mut matched, mut has_item) = (usize::from(negated), false, false);
        while i < p.len() {
            let c = p[i];
            if c == b']' && has_item {
                return Some((if negated { !matched } else { matched }, i + 1));
            }
            has_item = true;
            if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
                if c <= ch && ch <= p[i + 2] {
                    matched = true;
                }
                i += 3;
            } else {
                if c == ch {
                    matched = true;
                }
                i += 1;
            }
        }
        None
    }

    fn match_segment_utf8(pattern: &str, text: &str) -> bool {
        let p_bytes = pattern.as_bytes();
        let (mut pi, mut ti, mut star_pi, mut star_ti) = (0, 0, None, 0);
        while ti < text.len() {
            if pi < pattern.len() {
                let pc = pattern[pi..].chars().next().expect("valid utf-8 boundary");
                let tc = text[ti..].chars().next().expect("valid utf-8 boundary");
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
                        pi += 1;
                        ti += tc.len_utf8();
                        continue;
                    }
                    '\\' => {
                        if let Some(esc) = pattern[pi + 1..].chars().next()
                            && esc == tc
                        {
                            pi = pi + 1 + esc.len_utf8();
                            ti += tc.len_utf8();
                            continue;
                        }
                    }
                    '[' => match parse_bracket(&pattern[pi + 1..]) {
                        Some((class, consumed)) if class.matches(tc) => {
                            pi = pi + 1 + consumed;
                            ti += tc.len_utf8();
                            continue;
                        }
                        Some(_) => {}
                        None if tc == '[' => {
                            pi += 1;
                            ti += 1;
                            continue;
                        }
                        None => {}
                    },
                    _ if pc == tc => {
                        pi += pc.len_utf8();
                        ti += tc.len_utf8();
                        continue;
                    }
                    _ => {}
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
                    out.push(BraceNode::Alt(alts.into_iter().map(coalesce_raw).collect()));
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
        while let Some(frame) = stack.pop() {
            let mut rebuilt = frame.before;
            rebuilt.push(BraceNode::Raw("{".into()));
            for alt in frame.alts {
                rebuilt.extend(alt);
                rebuilt.push(BraceNode::Raw(",".into()));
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
        match nodes {
            [] => Some(String::new()),
            [BraceNode::Raw(s)] => static_literal(s),
            _ => None,
        }
    }

    #[derive(Debug, Clone)]
    struct CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    }

    impl CharClass {
        #[inline]
        fn matches(&self, ch: char) -> bool {
            let found = self.ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi);
            if self.negated { !found } else { found }
        }
    }

    fn parse_bracket(p: &str) -> Option<(CharClass, usize)> {
        let mut chars = p.char_indices().peekable();
        let negated = matches!(chars.peek()?.1, '!' | '^');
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
            let mut look = chars.clone();
            if let (Some((_, '-')), Some((_, end))) = (look.next(), look.next())
                && end != ']'
            {
                ranges.push((c, end));
                chars.next();
                chars.next();
            } else {
                ranges.push((c, c));
            }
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
            if seg == "**" && (idx > 0 || at_seg_start) && (idx + 1 < num_parts || at_end) {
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

        fn compile_tokens(
            &mut self,
            tokens: &[Token],
            mut next: usize,
            at_end: bool,
        ) -> Result<usize, GlobError> {
            let mut i = tokens.len();
            while i > 0 {
                i -= 1;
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
                if matches!(tokens[i], Token::Slash)
                    && i >= 2
                    && matches!(tokens[i - 1], Token::Globstar)
                    && matches!(tokens[i - 2], Token::Slash)
                {
                    let s_any = self.add_state(State::Any { next: 0 })?;
                    let s_slash_out = self.add_state(State::Char { ch: '/', next })?;
                    let s_branch = self.add_state(State::Split(s_any, s_slash_out))?;
                    self.states[s_any] = State::Any { next: s_branch };
                    let s_after = self.add_state(State::Split(next, s_branch))?;
                    next = self.add_state(State::Char {
                        ch: '/',
                        next: s_after,
                    })?;
                    i -= 2;
                    continue;
                }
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
                        let class_idx = self.classes.len();
                        self.classes.push(class.clone());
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
            let mut cur = at_seg_start;
            for node in nodes {
                seg_starts.push(cur);
                cur = node_ends_at_seg_start(node, cur);
            }
            for i in (0..nodes.len()).rev() {
                let node_at_end = at_end && i == nodes.len() - 1;
                next = match &nodes[i] {
                    BraceNode::Raw(s) => {
                        let tokens = tokenize_raw(s, seg_starts[i], node_at_end);
                        self.compile_tokens(&tokens, next, node_at_end)?
                    }
                    BraceNode::Alt(alts) if alts.is_empty() => next,
                    BraceNode::Alt(alts) => {
                        let mut entries = Vec::with_capacity(alts.len());
                        for alt in alts {
                            entries.push(self.compile_seq(
                                alt,
                                next,
                                seg_starts[i],
                                node_at_end,
                            )?);
                        }
                        let mut combined = entries.pop().expect("non-empty alts");
                        while let Some(entry) = entries.pop() {
                            combined = self.add_state(State::Split(entry, combined))?;
                        }
                        combined
                    }
                };
            }
            Ok(next)
        }

        fn finish(self, root: Option<usize>) -> Option<GlobNfa> {
            Some(GlobNfa {
                states: self.states,
                classes: self.classes,
                start: root?,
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
                        alt.iter()
                            .fold(incoming, |f, n| node_ends_at_seg_start(n, f))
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
        Ok(Some(builder.compile_seq(
            &nodes,
            builder.match_state,
            true,
            true,
        )?))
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
            let wc = self.states.len().div_ceil(64);
            if self.states.len() <= STACK_STATE_LIMIT {
                let (mut curr, mut next) = ([0u64; STACK_WORDS], [0u64; STACK_WORDS]);
                let mut eps = [0u16; STACK_STATE_LIMIT];
                self.run_with_bufs(text, &mut curr[..wc], &mut next[..wc], |s, set| {
                    self.add_epsilon_fixed(s, set, &mut eps)
                })
            } else {
                let (mut curr, mut next) = (vec![0u64; wc], vec![0u64; wc]);
                let mut eps = Vec::with_capacity(64);
                self.run_with_bufs(text, &mut curr, &mut next, |s, set| {
                    self.add_epsilon_vec(s, set, &mut eps)
                })
            }
        }

        fn run_with_bufs(
            &self,
            text: &str,
            curr: &mut [u64],
            next: &mut [u64],
            mut add_eps: impl FnMut(usize, &mut [u64]),
        ) -> bool {
            add_eps(self.start, curr);
            for ch in text.chars() {
                next.fill(0);
                let mut any = false;
                for (wi, &word) in curr.iter().enumerate() {
                    let mut bits = word;
                    while bits != 0 {
                        let sid = wi * 64 + bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        if let Some(target) = self.step_state(sid, ch) {
                            add_eps(target, next);
                            any = true;
                        }
                    }
                }
                if !any {
                    return false;
                }
                curr.swap_with_slice(next);
            }
            (curr[self.match_state / 64] & (1u64 << (self.match_state % 64))) != 0
        }

        #[inline]
        fn step_state(&self, sid: usize, ch: char) -> Option<usize> {
            match self.states[sid] {
                State::Char { ch: e, next } if ch == e => Some(next),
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
        fn add_epsilon_fixed(
            &self,
            start: usize,
            set: &mut [u64],
            stack: &mut [u16; STACK_STATE_LIMIT],
        ) {
            let (w0, m0) = (start / 64, 1u64 << (start % 64));
            if (set[w0] & m0) != 0 {
                return;
            }
            set[w0] |= m0;
            stack[0] = start as u16;
            let mut top = 1usize;
            while top > 0 {
                top -= 1;
                if let State::Split(a, b) = self.states[stack[top] as usize] {
                    for s in [b, a] {
                        let (w, m) = (s / 64, 1u64 << (s % 64));
                        if (set[w] & m) == 0 {
                            set[w] |= m;
                            stack[top] = s as u16;
                            top += 1;
                        }
                    }
                }
            }
        }

        #[inline]
        fn add_epsilon_vec(&self, start: usize, set: &mut [u64], stack: &mut Vec<usize>) {
            let (w0, m0) = (start / 64, 1u64 << (start % 64));
            if (set[w0] & m0) != 0 {
                return;
            }
            set[w0] |= m0;
            stack.clear();
            stack.push(start);
            while let Some(sid) = stack.pop() {
                if let State::Split(a, b) = self.states[sid] {
                    for s in [b, a] {
                        let (w, m) = (s / 64, 1u64 << (s % 64));
                        if (set[w] & m) == 0 {
                            set[w] |= m;
                            stack.push(s);
                        }
                    }
                }
            }
        }
    }
}

pub mod filter {
    use std::collections::HashMap;
    use std::sync::Arc;

    use crate::error::{FsError, FsResult};
    use crate::glob::GlobPattern;

    use super::unescape_glob;

    pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;

    #[derive(Clone)]
    pub enum WatchFilter {
        Patterns(Vec<String>),
        Predicate(FilterPredicate),
    }

    impl std::fmt::Debug for WatchFilter {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(),
                Self::Predicate(_) => f.debug_tuple("Predicate").field(&"<fn>").finish(),
            }
        }
    }

    pub enum CompiledWatchFilter {
        Patterns(FilterPredicate),
        Predicate(FilterPredicate),
    }

    impl CompiledWatchFilter {
        pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
            let pred = create_filter(filter)?;
            Ok(match filter {
                WatchFilter::Patterns(_) => Self::Patterns(pred),
                WatchFilter::Predicate(_) => Self::Predicate(pred),
            })
        }

        pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
            match self {
                Self::Patterns(pred) => pred(rel, is_dir),
                Self::Predicate(pred) => {
                    rel.match_indices('/')
                        .all(|(pos, _)| pred(&rel[..pos], true))
                        && pred(rel, is_dir)
                }
            }
        }
    }

    fn matches_upward(pattern: &GlobPattern, path: &str, min_len: usize) -> bool {
        let mut end = path.len();
        if end < min_len {
            return false;
        }
        loop {
            if pattern.matches(&path[..end]) {
                return true;
            }
            match path[..end].rfind('/') {
                Some(pos) if pos > 0 && pos >= min_len => end = pos,
                _ => return false,
            }
        }
    }

    #[doc(hidden)]
    pub fn normalize(pattern: &str) -> Option<String> {
        if pattern.starts_with('/') {
            return None;
        }
        let mut segments: Vec<&str> = Vec::new();
        for segment in pattern.split('/') {
            if segment.is_empty() || segment == "." {
                continue;
            }
            if segment != ".." {
                segments.push(segment);
            } else {
                segments.pop()?;
            }
        }
        Some(if segments.is_empty() {
            ".".into()
        } else {
            segments.join("/")
        })
    }

    #[doc(hidden)]
    pub fn scan_base_and_literal(pattern: &str) -> (String, bool) {
        if pattern == "." {
            return (String::new(), true);
        }
        let mut base = Vec::new();
        let mut is_literal = true;
        for seg in pattern.split('/') {
            let mut chars = seg.chars();
            let (mut has_meta, mut dangling) = (false, false);
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if chars.next().is_none() {
                        dangling = true;
                    }
                } else if matches!(c, '*' | '?' | '[') {
                    has_meta = true;
                }
            }
            if dangling {
                is_literal = false;
            }
            if has_meta {
                is_literal = false;
                break;
            }
            base.push(unescape_glob(seg));
        }
        (base.join("/"), is_literal)
    }

    struct Rule {
        negated: bool,
        pattern: Option<GlobPattern>,
        base_len: usize,
    }

    #[derive(Default)]
    struct RuleTrieNode {
        rules: Vec<usize>,
        max_positive_index: Option<usize>,
        subtree_max_positive_index: Option<usize>,
        children: HashMap<String, RuleTrieNode>,
    }

    impl RuleTrieNode {
        fn finalize(&mut self) -> Option<usize> {
            self.rules.reverse();
            let mut max = self.max_positive_index;
            for child in self.children.values_mut() {
                if let Some(cm) = child.finalize() {
                    max = Some(max.map_or(cm, |cur| cur.max(cm)));
                }
            }
            self.subtree_max_positive_index = max;
            max
        }
    }

    struct PatternTrie {
        rules: Vec<Rule>,
        root: RuleTrieNode,
    }

    impl PatternTrie {
        fn compile(entries: &[String]) -> FsResult<Self> {
            let mut rules = Vec::with_capacity(entries.len());
            let mut root = RuleTrieNode::default();
            for (idx, entry) in entries.iter().enumerate() {
                let (negated, raw) = entry
                    .strip_prefix('!')
                    .map_or((false, entry.as_str()), |r| (true, r));
                let pattern = normalize(raw).ok_or_else(|| {
                    FsError::invalid_path(
                        None,
                        format!("filter entry {entry:?} leads outside the watched directory"),
                    )
                })?;
                let (base, is_literal) = scan_base_and_literal(&pattern);
                let base_len = base.len();
                let compiled =
                    (pattern != "." && !is_literal).then(|| GlobPattern::compile(&pattern));
                rules.push(Rule {
                    negated,
                    pattern: compiled,
                    base_len,
                });
                let mut node = &mut root;
                if !base.is_empty() {
                    for seg in base.split('/') {
                        node = node.children.entry(seg.to_owned()).or_default();
                    }
                }
                node.rules.push(idx);
                if !negated {
                    node.max_positive_index = Some(idx);
                }
            }
            root.finalize();
            Ok(Self { rules, root })
        }

        #[inline]
        fn visit_node(
            &self,
            node: &RuleTrieNode,
            path: &str,
            best_match: &mut Option<usize>,
            ancestor_max: &mut Option<usize>,
        ) {
            if let Some(pos) = node.max_positive_index {
                *ancestor_max = Some(ancestor_max.map_or(pos, |cur| cur.max(pos)));
            }
            for &rule_idx in &node.rules {
                if best_match.is_some_and(|best| rule_idx <= best) {
                    break;
                }
                let rule = &self.rules[rule_idx];
                if rule
                    .pattern
                    .as_ref()
                    .is_none_or(|g| matches_upward(g, path, rule.base_len))
                {
                    *best_match = Some(rule_idx);
                    break;
                }
            }
        }

        fn matches(&self, path: &str, is_directory: bool) -> bool {
            let (mut best_match, mut ancestor_max) = (None, None);
            let (mut node, mut reached_exact) = (&self.root, true);
            self.visit_node(node, path, &mut best_match, &mut ancestor_max);
            if !path.is_empty() {
                for seg in path.split('/') {
                    let Some(child) = node.children.get(seg) else {
                        reached_exact = false;
                        break;
                    };
                    node = child;
                    self.visit_node(node, path, &mut best_match, &mut ancestor_max);
                }
            }
            if best_match.is_some_and(|idx| !self.rules[idx].negated) {
                return true;
            }
            if !is_directory {
                return false;
            }
            let after = best_match.map_or(0, |i| i + 1);
            let desc_max = reached_exact
                .then_some(node.subtree_max_positive_index)
                .flatten();
            let max_pos = match (ancestor_max, desc_max) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            max_pos.is_some_and(|idx| idx >= after)
        }
    }

    pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
        match filter {
            WatchFilter::Predicate(pred) => Ok(Arc::clone(pred)),
            WatchFilter::Patterns(entries) => {
                let trie = PatternTrie::compile(entries)?;
                Ok(Arc::new(move |path: &str, is_dir: bool| {
                    trie.matches(path, is_dir)
                }))
            }
        }
    }
}

pub mod walk {
    use std::collections::HashSet;
    use std::pin::Pin;

    use futures_util::{Stream, StreamExt, stream};
    use serde::{Deserialize, Serialize};
    use url::Url;

    use crate::entry::{EntryRefData, EntryType};
    use crate::error::{FsError, FsErrorCode, FsResult};
    use crate::fs::{Fs, FsOp, Mount, canonicalize_for_policy};
    use crate::glob::GlobMatcher;
    use crate::intercept::FsPermissionSet;
    use crate::path::{is_hierarchical, resolve_path};
    use crate::provider::DirEntryStream;

    use super::unescape_glob;

    pub const DEFAULT_MAX_DEPTH: usize = 64;
    pub const DEFAULT_MAX_ENTRIES: usize = 100_000;

    fn default_max_depth() -> Option<usize> {
        Some(DEFAULT_MAX_DEPTH)
    }
    fn default_max_entries() -> Option<usize> {
        Some(DEFAULT_MAX_ENTRIES)
    }
    fn default_true() -> bool {
        true
    }

    pub type WalkStream = Pin<Box<dyn Stream<Item = FsResult<WalkEntry>> + Send>>;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WalkEntry {
        pub url: Url,
        pub relative_path: String,
        pub name: String,
        pub entry_type: EntryType,
        pub depth: usize,
    }

    impl WalkEntry {
        pub fn is_file(&self) -> bool {
            self.entry_type == EntryType::File
        }
        pub fn is_dir(&self) -> bool {
            self.entry_type == EntryType::Directory
        }
        pub fn is_symlink(&self) -> bool {
            self.entry_type == EntryType::Symlink
        }
        pub fn to_data(&self) -> EntryRefData {
            EntryRefData {
                url: self.url.clone(),
                name: self.name.clone(),
                entry_type: Some(self.entry_type),
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WalkOptions {
        #[serde(default = "default_max_depth")]
        pub max_depth: Option<usize>,
        #[serde(default = "default_max_entries")]
        pub max_entries: Option<usize>,
        #[serde(default)]
        pub follow_symlinks: bool,
        #[serde(default = "default_true")]
        pub include_dirs: bool,
        #[serde(default = "default_true")]
        pub dot: bool,
    }

    impl Default for WalkOptions {
        fn default() -> Self {
            Self {
                max_depth: Some(DEFAULT_MAX_DEPTH),
                max_entries: Some(DEFAULT_MAX_ENTRIES),
                follow_symlinks: false,
                include_dirs: true,
                dot: true,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct GlobOptions {
        #[serde(default)]
        pub include: Vec<String>,
        #[serde(default)]
        pub exclude: Vec<String>,
        #[serde(default = "default_max_depth")]
        pub max_depth: Option<usize>,
        #[serde(default = "default_max_entries")]
        pub max_entries: Option<usize>,
        #[serde(default)]
        pub follow_symlinks: bool,
        #[serde(default)]
        pub include_dirs: bool,
        #[serde(default)]
        pub dot: bool,
    }

    impl Default for GlobOptions {
        fn default() -> Self {
            Self {
                include: Vec::new(),
                exclude: Vec::new(),
                max_depth: Some(DEFAULT_MAX_DEPTH),
                max_entries: Some(DEFAULT_MAX_ENTRIES),
                follow_symlinks: false,
                include_dirs: false,
                dot: false,
            }
        }
    }

    impl GlobOptions {
        pub fn pattern(pattern: impl Into<String>) -> Self {
            Self {
                include: vec![pattern.into()],
                ..Self::default()
            }
        }
        pub fn new(include: impl IntoIterator<Item = impl Into<String>>) -> Self {
            Self {
                include: include.into_iter().map(Into::into).collect(),
                ..Self::default()
            }
        }
        pub fn with_exclude(
            mut self,
            exclude: impl IntoIterator<Item = impl Into<String>>,
        ) -> Self {
            self.exclude = exclude.into_iter().map(Into::into).collect();
            self
        }
        pub fn with_dot(mut self, dot: bool) -> Self {
            self.dot = dot;
            self
        }
        pub fn with_include_dirs(mut self, include_dirs: bool) -> Self {
            self.include_dirs = include_dirs;
            self
        }
        pub fn with_max_depth(mut self, max_depth: Option<usize>) -> Self {
            self.max_depth = max_depth;
            self
        }
        pub fn with_max_entries(mut self, max_entries: Option<usize>) -> Self {
            self.max_entries = max_entries;
            self
        }
        pub fn with_follow_symlinks(mut self, follow_symlinks: bool) -> Self {
            self.follow_symlinks = follow_symlinks;
            self
        }
    }

    fn ensure_dir_url(mut url: Url) -> Url {
        if is_hierarchical(&url) && !url.path().ends_with('/') {
            let path = format!("{}/", url.path());
            url.set_path(&path);
        }
        url
    }

    fn normalize_glob_pattern(raw: &str, root: &Url) -> FsResult<String> {
        if raw.is_empty() || raw.starts_with('/') {
            return Err(FsError::invalid_path(
                Some(root.clone()),
                format!("invalid glob pattern {raw:?}"),
            ));
        }
        let mut segments = Vec::new();
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if segments.pop().is_none() {
                    return Err(FsError::invalid_path(
                        Some(root.clone()),
                        format!("glob pattern {raw:?} escapes root directory"),
                    ));
                }
            } else {
                segments.push(seg);
            }
        }
        if segments.is_empty() {
            return Err(FsError::invalid_path(
                Some(root.clone()),
                format!("invalid glob pattern {raw:?}"),
            ));
        }
        Ok(segments.join("/"))
    }

    fn has_glob_meta(segment: &str) -> bool {
        let mut chars = segment.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                let _ = chars.next();
            } else if matches!(c, '*' | '?' | '[' | '{' | '}') {
                return true;
            }
        }
        false
    }

    fn static_dir_prefix(pattern: &str) -> Vec<String> {
        let mut prefix = Vec::new();
        let mut hit_meta = false;
        for seg in pattern.split('/') {
            if has_glob_meta(seg) {
                hit_meta = true;
                break;
            }
            prefix.push(unescape_glob(seg));
        }
        if !hit_meta {
            prefix.pop();
        }
        prefix
    }

    fn common_prefix(prefixes: &[Vec<String>]) -> Vec<String> {
        let Some(first) = prefixes.first() else {
            return Vec::new();
        };
        let mut len = first.len();
        for p in &prefixes[1..] {
            len = len.min(p.len());
            if let Some(i) = (0..len).find(|&i| first[i] != p[i]) {
                len = i;
            }
            if len == 0 {
                break;
            }
        }
        first[..len].to_vec()
    }

    fn dir_matches_any_prefix(dir_rel: &str, prefixes: &[Vec<String>]) -> bool {
        prefixes.is_empty()
            || prefixes
                .iter()
                .any(|p| p.is_empty() || dir_rel.split('/').zip(p.iter()).all(|(d, s)| d == s))
    }

    struct PrefixJump {
        root_url: Url,
        segments: Vec<String>,
    }

    struct PendingDir {
        url: Url,
        rel_prefix: String,
        child_depth: usize,
        prefix_jump: Option<PrefixJump>,
    }

    struct ActiveDir {
        url: Url,
        rel_prefix: String,
        child_depth: usize,
        stream: DirEntryStream,
    }

    struct WalkState {
        fs: Fs,
        mount: Mount,
        op_name: &'static str,
        pending: Vec<PendingDir>,
        active: Option<ActiveDir>,
        include: Option<GlobMatcher>,
        exclude: Option<GlobMatcher>,
        static_prefixes: Vec<Vec<String>>,
        max_depth: Option<usize>,
        max_entries: Option<usize>,
        follow_symlinks: bool,
        include_dirs: bool,
        dot: bool,
        emitted: usize,
        visited_inodes: HashSet<(u64, u64)>,
        visited_urls: HashSet<Url>,
        root_recorded: bool,
        done: bool,
    }

    impl WalkState {
        fn check_mount_boundary(&self, candidate: &Url, source_url: &Url) -> FsResult<()> {
            if self
                .fs
                .match_mount(candidate)
                .is_some_and(|m| m.id == self.mount.id)
            {
                return Ok(());
            }
            Err(FsError::invalid_path(
                Some(source_url.clone()),
                format!(
                    "path {candidate} escapes mount boundary {}",
                    self.mount.prefix
                ),
            ))
        }

        async fn record_visited_dir(&mut self, canonical: &Url) -> FsResult<bool> {
            if self.mount.provider.supported_ops().stat {
                let stats = self.mount.provider.stat(canonical.clone(), true).await?;
                if let (Some(dev), Some(ino)) = (stats.dev, stats.ino) {
                    return Ok(self.visited_inodes.insert((dev, ino)));
                }
            }
            Ok(self.visited_urls.insert(ensure_dir_url(canonical.clone())))
        }

        async fn open_next_dir(&mut self) -> FsResult<Option<ActiveDir>> {
            while let Some(next) = self.pending.pop() {
                if self.max_depth.is_some_and(|max| next.child_depth > max) {
                    continue;
                }
                self.fs
                    .check_policy(&next.url, FsPermissionSet::READ, self.op_name)?;
                self.check_mount_boundary(&next.url, &next.url)?;

                let provider = self.mount.provider.as_ref();
                let ops = provider.supported_ops();

                let mut skip_prefix = false;
                if let Some(ref jump) = next.prefix_jump
                    && !self.follow_symlinks
                    && ops.stat
                {
                    let mut cur = jump.root_url.clone();
                    for seg in &jump.segments {
                        let seg_url = resolve_path(vec![seg.clone()], Some(&cur))?;
                        match provider.stat(seg_url.clone(), false).await {
                            Ok(s) if s.entry_type == EntryType::Symlink => {
                                skip_prefix = true;
                                break;
                            }
                            Ok(_) => cur = ensure_dir_url(seg_url),
                            Err(e)
                                if matches!(
                                    e.code,
                                    FsErrorCode::NotFound | FsErrorCode::NotADirectory
                                ) =>
                            {
                                skip_prefix = true;
                                break;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                if skip_prefix {
                    continue;
                }

                let canonical = if next.prefix_jump.is_some() && ops.realpath {
                    let resolved = canonicalize_for_policy(provider, &next.url).await?;
                    self.fs
                        .check_policy(&resolved, FsPermissionSet::READ, self.op_name)?;
                    resolved
                } else {
                    self.fs
                        .resolve_policy_url(
                            &self.mount,
                            &next.url,
                            FsPermissionSet::READ,
                            self.op_name,
                            true,
                        )
                        .await?
                };
                self.check_mount_boundary(&canonical, &next.url)?;

                match self.mount.provider.readdir(canonical.clone()).await {
                    Ok(stream) => {
                        if self.follow_symlinks && !self.root_recorded {
                            self.root_recorded = true;
                            let _ = self.record_visited_dir(&canonical).await?;
                        }
                        return Ok(Some(ActiveDir {
                            url: next.url,
                            rel_prefix: next.rel_prefix,
                            child_depth: next.child_depth,
                            stream,
                        }));
                    }
                    Err(e)
                        if next.prefix_jump.is_some()
                            && matches!(
                                e.code,
                                FsErrorCode::NotFound | FsErrorCode::NotADirectory
                            ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(None)
        }

        async fn resolve_followed_symlink(
            &mut self,
            child_url: &Url,
        ) -> FsResult<(EntryType, bool)> {
            self.fs
                .check_policy(child_url, FsPermissionSet::READ, self.op_name)?;
            let provider = self.mount.provider.as_ref();
            let ops = provider.supported_ops();
            let canonical = if ops.realpath {
                let resolved = canonicalize_for_policy(provider, child_url).await?;
                self.fs
                    .check_policy(&resolved, FsPermissionSet::READ, self.op_name)?;
                self.check_mount_boundary(&resolved, child_url)?;
                resolved
            } else {
                self.check_mount_boundary(child_url, child_url)?;
                child_url.clone()
            };
            if !ops.stat {
                return Ok((EntryType::Symlink, false));
            }
            let stats = provider.stat(canonical.clone(), true).await?;
            if stats.entry_type == EntryType::Directory {
                let inserted = if let (Some(dev), Some(ino)) = (stats.dev, stats.ino) {
                    self.visited_inodes.insert((dev, ino))
                } else {
                    self.visited_urls.insert(ensure_dir_url(canonical.clone()))
                };
                if !inserted {
                    return Err(FsError::invalid_path(
                        Some(child_url.clone()),
                        format!("symbolic link loop detected at {canonical}"),
                    ));
                }
                return Ok((EntryType::Directory, true));
            }
            Ok((stats.entry_type, false))
        }

        async fn step(&mut self) -> Option<FsResult<WalkEntry>> {
            if self.done || self.max_entries.is_some_and(|max| self.emitted >= max) {
                self.done = true;
                return None;
            }
            match self.step_inner().await {
                Ok(Some(entry)) => Some(Ok(entry)),
                Ok(None) => {
                    self.done = true;
                    None
                }
                Err(err) => {
                    self.done = true;
                    Some(Err(err))
                }
            }
        }

        async fn step_inner(&mut self) -> FsResult<Option<WalkEntry>> {
            loop {
                if self.active.is_none() {
                    let Some(active) = self.open_next_dir().await? else {
                        return Ok(None);
                    };
                    self.active = Some(active);
                }
                let next_item = self
                    .active
                    .as_mut()
                    .expect("active dir")
                    .stream
                    .next()
                    .await;
                let dir_entry = match next_item {
                    None => {
                        self.active = None;
                        continue;
                    }
                    Some(res) => res?,
                };
                let active = self.active.as_ref().expect("active dir");
                let (parent_url, rel_prefix, child_depth) = (
                    active.url.clone(),
                    active.rel_prefix.clone(),
                    active.child_depth,
                );

                if !self.dot && dir_entry.name.starts_with('.') {
                    continue;
                }
                let rel_path = if rel_prefix.is_empty() {
                    dir_entry.name.clone()
                } else {
                    format!("{rel_prefix}/{}", dir_entry.name)
                };
                if self
                    .exclude
                    .as_ref()
                    .is_some_and(|ex| ex.is_match(&rel_path))
                {
                    continue;
                }
                let mut child_url = resolve_path(vec![dir_entry.name.clone()], Some(&parent_url))?;
                let (effective_type, already_recorded) =
                    if dir_entry.entry_type == EntryType::Symlink && self.follow_symlinks {
                        self.resolve_followed_symlink(&child_url).await?
                    } else {
                        (dir_entry.entry_type, false)
                    };

                if effective_type == EntryType::Directory {
                    child_url = ensure_dir_url(child_url);
                    let can_descend = self.max_depth.is_none_or(|max| child_depth < max)
                        && dir_matches_any_prefix(&rel_path, &self.static_prefixes);
                    if can_descend {
                        if self.follow_symlinks && !already_recorded {
                            let canonical = self
                                .fs
                                .resolve_policy_url(
                                    &self.mount,
                                    &child_url,
                                    FsPermissionSet::READ,
                                    self.op_name,
                                    true,
                                )
                                .await?;
                            self.check_mount_boundary(&canonical, &child_url)?;
                            if !self.record_visited_dir(&canonical).await? {
                                return Err(FsError::invalid_path(
                                    Some(child_url),
                                    format!("symbolic link loop detected at {canonical}"),
                                ));
                            }
                        }
                        self.pending.push(PendingDir {
                            url: child_url.clone(),
                            rel_prefix: rel_path.clone(),
                            child_depth: child_depth + 1,
                            prefix_jump: None,
                        });
                    }
                    if !self.include_dirs {
                        continue;
                    }
                }
                if self
                    .include
                    .as_ref()
                    .is_some_and(|inc| !inc.is_match(&rel_path))
                {
                    continue;
                }
                self.emitted += 1;
                return Ok(Some(WalkEntry {
                    url: child_url,
                    relative_path: rel_path,
                    name: dir_entry.name,
                    entry_type: effective_type,
                    depth: child_depth,
                }));
            }
        }
    }

    fn unfold_walk(state: WalkState) -> WalkStream {
        Box::pin(stream::unfold(state, |mut state| async move {
            let item = state.step().await?;
            Some((item, state))
        }))
    }

    pub(crate) fn start_walk(fs: &Fs, root_url: Url, options: WalkOptions) -> FsResult<WalkStream> {
        let root_url = ensure_dir_url(root_url);
        fs.check_policy(&root_url, FsPermissionSet::READ, "walk")?;
        let mount = fs.route(&root_url)?;
        mount.require_op(FsOp::Readdir, &root_url)?;
        if options.max_depth == Some(0) || options.max_entries == Some(0) {
            return Ok(Box::pin(stream::empty()));
        }
        Ok(unfold_walk(WalkState {
            fs: fs.clone(),
            mount,
            op_name: "walk",
            pending: vec![PendingDir {
                url: root_url,
                rel_prefix: String::new(),
                child_depth: 1,
                prefix_jump: None,
            }],
            active: None,
            include: None,
            exclude: None,
            static_prefixes: Vec::new(),
            max_depth: options.max_depth,
            max_entries: options.max_entries,
            follow_symlinks: options.follow_symlinks,
            include_dirs: options.include_dirs,
            dot: options.dot,
            emitted: 0,
            visited_inodes: HashSet::new(),
            visited_urls: HashSet::new(),
            root_recorded: false,
            done: false,
        }))
    }

    pub(crate) fn start_glob(fs: &Fs, root_url: Url, options: GlobOptions) -> FsResult<WalkStream> {
        let root_url = ensure_dir_url(root_url);
        fs.check_policy(&root_url, FsPermissionSet::READ, "glob")?;
        let mount = fs.route(&root_url)?;
        mount.require_op(FsOp::Readdir, &root_url)?;

        let (mut include_patterns, mut exclude_patterns) = (Vec::new(), Vec::new());
        for raw in &options.include {
            if let Some(neg) = raw.strip_prefix('!') {
                exclude_patterns.push(normalize_glob_pattern(neg, &root_url)?);
            } else {
                include_patterns.push(normalize_glob_pattern(raw, &root_url)?);
            }
        }
        for raw in &options.exclude {
            exclude_patterns.push(normalize_glob_pattern(
                raw.strip_prefix('!').unwrap_or(raw.as_str()),
                &root_url,
            )?);
        }

        let include_matcher = GlobMatcher::try_new(&include_patterns).map_err(|err| {
            FsError::invalid_path(
                Some(root_url.clone()),
                format!("invalid glob pattern: {err}"),
            )
        })?;
        let exclude_matcher = (!exclude_patterns.is_empty())
            .then(|| {
                GlobMatcher::try_new(&exclude_patterns).map_err(|err| {
                    FsError::invalid_path(
                        Some(root_url.clone()),
                        format!("invalid exclude glob pattern: {err}"),
                    )
                })
            })
            .transpose()?;

        if include_patterns.is_empty()
            || options.max_depth == Some(0)
            || options.max_entries == Some(0)
        {
            return Ok(Box::pin(stream::empty()));
        }

        let static_prefixes: Vec<Vec<String>> = include_patterns
            .iter()
            .map(|p| static_dir_prefix(p))
            .collect();
        let jump_prefix = common_prefix(&static_prefixes);
        let (start_url, rel_prefix, child_depth, prefix_jump) = if jump_prefix.is_empty() {
            (root_url, String::new(), 1, None)
        } else {
            let jumped = ensure_dir_url(resolve_path(jump_prefix.clone(), Some(&root_url))?);
            let rel = jump_prefix.join("/");
            let depth = jump_prefix.len() + 1;
            (
                jumped,
                rel,
                depth,
                Some(PrefixJump {
                    root_url,
                    segments: jump_prefix,
                }),
            )
        };

        if exclude_matcher
            .as_ref()
            .is_some_and(|ex| !rel_prefix.is_empty() && ex.is_match(&rel_prefix))
        {
            return Ok(Box::pin(stream::empty()));
        }

        Ok(unfold_walk(WalkState {
            fs: fs.clone(),
            mount,
            op_name: "glob",
            pending: vec![PendingDir {
                url: start_url,
                rel_prefix,
                child_depth,
                prefix_jump,
            }],
            active: None,
            include: Some(include_matcher),
            exclude: exclude_matcher,
            static_prefixes,
            max_depth: options.max_depth,
            max_entries: options.max_entries,
            follow_symlinks: options.follow_symlinks,
            include_dirs: options.include_dirs,
            dot: options.dot,
            emitted: 0,
            visited_inodes: HashSet::new(),
            visited_urls: HashSet::new(),
            root_recorded: false,
            done: false,
        }))
    }
}
