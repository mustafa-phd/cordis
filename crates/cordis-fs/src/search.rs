macro_rules! items {
    ($($i:item)*) => { $($i)* };
}

items! {
    pub(crate) fn unescape_glob(s: &str) -> String {
        let (mut out, mut cs) = (String::with_capacity(s.len()), s.chars());
        while let Some(c) = cs.next() { out.push(if c == '\\' { cs.next().unwrap_or('\\') } else { c }); }
        out
    }
    pub(crate) fn norm_rel(raw: &str) -> Option<Vec<&str>> {
        if raw.starts_with('/') { return None; }
        let mut segs = Vec::new();
        for s in raw.split('/') {
            if s == ".." { segs.pop()?; } else if !s.is_empty() && s != "." { segs.push(s); }
        }
        Some(segs)
    }
}

pub mod glob {
    use std::collections::HashSet;
    use std::fmt;

    const MAX_BRACE_DEPTH: usize = 16;
    const MAX_EXPANDED: usize = 4096;

    items! {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum GlobError {
            UnclosedBracket { pattern: String },
            UnclosedBrace { pattern: String },
            NestedBraceTooDeep { pattern: String, max_depth: usize },
            PatternTooComplex { pattern: String, max_states: usize },
        }
        impl fmt::Display for GlobError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::UnclosedBracket { pattern } => write!(f, "unclosed '[' in {pattern:?}"),
                    Self::UnclosedBrace { pattern } => write!(f, "unclosed '{{' in {pattern:?}"),
                    Self::NestedBraceTooDeep { pattern, max_depth } => write!(f, "brace depth > {max_depth} in {pattern:?}"),
                    Self::PatternTooComplex { pattern, max_states } => write!(f, "glob {pattern:?} exceeds cap {max_states}"),
                }
            }
        }
        impl std::error::Error for GlobError {}

        #[derive(Debug, Clone)]
        enum Inst { Match, Fail, Jump(usize), Split(usize, usize), AnyNonSlash(usize), AnyChar(usize), Lit(char, usize), Bracket(String, usize) }
        #[derive(Debug, Clone)]
        struct Nfa { code: Vec<Inst>, start: usize }
        #[derive(Debug, Clone)]
        enum PatRepr { Lit(String), Nfa(Nfa) }
        #[derive(Debug, Clone)]
        pub struct GlobPattern(PatRepr);
        impl GlobPattern {
            pub fn compile(pat: &str) -> Self {
                let p = pat.trim_end_matches('/');
                Self(match as_literal(p, false) {
                    Some(lit) => PatRepr::Lit(lit),
                    None => PatRepr::Nfa(Nfa::compile(p, false, usize::MAX).unwrap()),
                })
            }
            pub fn matches(&self, path: &str) -> bool {
                let p = path.trim_start_matches('/');
                match &self.0 { PatRepr::Lit(l) => l == p, PatRepr::Nfa(n) => n.is_match(p) }
            }
        }
        #[derive(Debug, Clone, Default)]
        pub struct GlobMatcher { literals: HashSet<String>, nfas: Vec<Nfa>, states: usize }
        impl GlobMatcher {
            pub fn try_new(raw: &[String]) -> Result<Self, GlobError> { let mut m = Self::default(); for r in raw { m.push_raw(r)?; } Ok(m) }
            pub fn new(raw: &[String]) -> Self { let mut m = Self::default(); for r in raw { let _ = m.push_raw(r); } m }
            pub fn is_match(&self, path: &str) -> bool {
                let n = path.trim_start_matches('/');
                !n.is_empty() && (self.literals.contains(n) || self.nfas.iter().any(|p| p.is_match(n)))
            }
            fn push_raw(&mut self, raw: &str) -> Result<(), GlobError> {
                let t = raw.trim_start_matches('/');
                if t.is_empty() { return Ok(()); }
                if let Some(lit) = as_literal(t, true) { self.literals.insert(lit); return Ok(()); }
                let nfa = Nfa::compile(t, true, MAX_EXPANDED)?;
                if self.states + nfa.code.len() > MAX_EXPANDED {
                    return Err(GlobError::PatternTooComplex { pattern: raw.into(), max_states: MAX_EXPANDED });
                }
                self.states += nfa.code.len();
                self.nfas.push(nfa);
                Ok(())
            }
        }

        fn as_literal(s: &str, braces: bool) -> Option<String> {
            let mut cs = s.chars();
            while let Some(c) = cs.next() {
                if c == '\\' { cs.next()?; }
                else if matches!(c, '*' | '?' | '[') || (braces && c == '{') { return None; }
            }
            Some(super::unescape_glob(s))
        }

        fn parse_bracket(s: &str, ch: char) -> Option<(bool, usize)> {
            let mut it = s[1..].char_indices().peekable();
            let neg = it.peek().is_some_and(|&(_, c)| c == '!' || c == '^');
            if neg { it.next(); }
            let (mut ok, mut first) = (false, true);
            while let Some((idx, c)) = it.next() {
                if c == ']' && !first { return Some((ch != '/' && (ok != neg), 2 + idx)); }
                first = false;
                let a = if c == '\\' { it.next()?.1 } else { c };
                if it.peek().is_some_and(|&(_, n)| n == '-') {
                    let saved = it.clone();
                    it.next();
                    if let Some(&(_, ec)) = it.peek() && ec != ']' {
                        it.next();
                        let b = if ec == '\\' { it.next()?.1 } else { ec };
                        ok |= ch >= a.min(b) && ch <= a.max(b);
                        continue;
                    }
                    it = saved;
                }
                ok |= ch == a;
            }
            None
        }

        impl Nfa {
            fn compile(pat: &str, braces: bool, cap: usize) -> Result<Self, GlobError> {
                let mut c = Compiler { code: Vec::new(), pat, braces, cap };
                let (start, tails) = c.seq(pat.trim_start_matches('/'), 0, true)?;
                let m = c.emit(Inst::Match)?;
                c.patch(tails, m);
                Ok(Self { code: c.code, start })
            }
            fn is_match(&self, text: &str) -> bool {
                let (mut cur, mut nxt, mut seen, mut epoch) = (Vec::new(), Vec::new(), vec![0u32; self.code.len()], 1u32);
                let add = |st: usize, list: &mut Vec<usize>, seen: &mut [u32], g: u32| {
                    let mut stack = vec![st];
                    while let Some(s) = stack.pop() {
                        if seen[s] == g { continue; }
                        seen[s] = g;
                        match self.code[s] {
                            Inst::Jump(a) => stack.push(a),
                            Inst::Split(a, b) => { stack.push(b); stack.push(a); }
                            Inst::Fail => {}
                            _ => list.push(s),
                        }
                    }
                };
                add(self.start, &mut cur, &mut seen, epoch);
                for ch in text.chars() {
                    epoch += 1;
                    nxt.clear();
                    for &s in &cur {
                        match &self.code[s] {
                            Inst::AnyNonSlash(t) if ch != '/' => add(*t, &mut nxt, &mut seen, epoch),
                            Inst::AnyChar(t) => add(*t, &mut nxt, &mut seen, epoch),
                            Inst::Lit(c, t) if *c == ch => add(*t, &mut nxt, &mut seen, epoch),
                            Inst::Bracket(b, t) if parse_bracket(b, ch).is_some_and(|(ok, _)| ok) => add(*t, &mut nxt, &mut seen, epoch),
                            _ => {}
                        }
                    }
                    std::mem::swap(&mut cur, &mut nxt);
                    if cur.is_empty() { return false; }
                }
                cur.iter().any(|&s| matches!(self.code[s], Inst::Match))
            }
        }

        struct Compiler<'a> { code: Vec<Inst>, pat: &'a str, braces: bool, cap: usize }
        impl<'a> Compiler<'a> {
            fn emit(&mut self, i: Inst) -> Result<usize, GlobError> {
                if self.code.len() >= self.cap {
                    return Err(GlobError::PatternTooComplex { pattern: self.pat.into(), max_states: self.cap });
                }
                self.code.push(i);
                Ok(self.code.len() - 1)
            }
            fn one(&mut self, i: Inst) -> Result<(usize, Vec<usize>), GlobError> { let id = self.emit(i)?; Ok((id, vec![id])) }
            fn star(&mut self, any: fn(usize) -> Inst) -> Result<(usize, Vec<usize>), GlobError> {
                let sp = self.emit(Inst::Split(0, 0))?;
                let a = self.emit(any(sp))?;
                self.code[sp] = Inst::Split(a, 0);
                Ok((sp, vec![sp]))
            }
            fn patch(&mut self, list: Vec<usize>, target: usize) {
                for i in list {
                    match &mut self.code[i] {
                        Inst::Jump(a) | Inst::AnyNonSlash(a) | Inst::AnyChar(a) | Inst::Lit(_, a) | Inst::Bracket(_, a) | Inst::Split(_, a) => *a = target,
                        Inst::Match | Inst::Fail => {}
                    }
                }
            }
            fn find_brace(s: &str) -> Option<(Vec<&str>, usize)> {
                let (b, mut i, mut nest, mut start, mut alts) = (s.as_bytes(), 1, 0usize, 1, Vec::new());
                while i < b.len() {
                    match b[i] {
                        b'\\' => i = (i + 2).min(b.len()),
                        b'[' => i += parse_bracket(&s[i..], 'a').map_or(1, |(_, l)| l),
                        b'{' => { nest += 1; i += 1; }
                        b',' if nest == 0 => { alts.push(&s[start..i]); start = i + 1; i += 1; }
                        b'}' if nest == 0 => { alts.push(&s[start..i]); return Some((alts, i + 1)); }
                        b'}' => { nest -= 1; i += 1; }
                        _ => i += 1,
                    }
                }
                None
            }
            fn seq(&mut self, s: &str, depth: usize, at_start: bool) -> Result<(usize, Vec<usize>), GlobError> {
                let s = if at_start { s.trim_start_matches('/') } else { s };
                let (b, mut i, mut head, mut tails) = (s.as_bytes(), 0, None, Vec::new());
                while i < b.len() {
                    let (st, nt) = match b[i] {
                        b'\\' => {
                            let ch = s[i + 1..].chars().next();
                            i += 1 + ch.map_or(0, char::len_utf8);
                            match ch { Some(c) => self.one(Inst::Lit(c, 0))?, None => (self.emit(Inst::Fail)?, Vec::new()) }
                        }
                        b'{' if self.braces => {
                            if let Some((alts, len)) = Self::find_brace(&s[i..]) {
                                if depth >= MAX_BRACE_DEPTH {
                                    return Err(GlobError::NestedBraceTooDeep { pattern: self.pat.into(), max_depth: MAX_BRACE_DEPTH });
                                }
                                i += len;
                                let mut comp = Vec::with_capacity(alts.len());
                                for a in alts { comp.push(self.seq(a, depth + 1, at_start && head.is_none())?); }
                                let (mut cur, mut all_t) = comp.pop().unwrap();
                                while let Some((as_, at_)) = comp.pop() { cur = self.emit(Inst::Split(as_, cur))?; all_t.extend(at_); }
                                (cur, all_t)
                            } else { i += 1; self.one(Inst::Lit('{', 0))? }
                        }
                        b'/' if s[i..].starts_with("/**") && i + 3 == b.len() => {
                            i += 3;
                            let (sp, _) = self.star(Inst::AnyChar)?;
                            let sl = self.emit(Inst::Lit('/', sp))?;
                            let opt = self.emit(Inst::Split(sl, 0))?;
                            (opt, vec![sp, opt])
                        }
                        b'*' => {
                            let prev_slash = i == 0 || b[i - 1] == b'/';
                            let mut j = i;
                            while j < b.len() && b[j] == b'*' { j += 1; }
                            if j - i == 2 && prev_slash && (j == b.len() || b[j] == b'/') {
                                let has_slash = j < b.len() && b[j] == b'/';
                                i = if has_slash { j + 1 } else { j };
                                if has_slash {
                                    let sp = self.emit(Inst::Split(0, 0))?;
                                    let any = self.emit(Inst::AnyChar(sp))?;
                                    let sl = self.emit(Inst::Lit('/', 0))?;
                                    let sp2 = self.emit(Inst::Split(any, sl))?;
                                    self.code[sp] = Inst::Split(any, sl);
                                    let skip = self.emit(Inst::Split(sp2, 0))?;
                                    (skip, vec![sl, skip])
                                } else { self.star(Inst::AnyChar)? }
                            } else { i = j; self.star(Inst::AnyNonSlash)? }
                        }
                        b'?' => { i += 1; self.one(Inst::AnyNonSlash(0))? }
                        b'[' => {
                            if let Some((_, len)) = parse_bracket(&s[i..], 'a') {
                                let br = s[i..i + len].to_owned();
                                i += len;
                                self.one(Inst::Bracket(br, 0))?
                            } else { i += 1; self.one(Inst::Lit('[', 0))? }
                        }
                        _ => { let ch = s[i..].chars().next().unwrap(); i += ch.len_utf8(); self.one(Inst::Lit(ch, 0))? }
                    };
                    if head.is_none() { head = Some(st); } else { self.patch(std::mem::take(&mut tails), st); }
                    tails = nt;
                }
                if let Some(h) = head { Ok((h, tails)) } else { self.one(Inst::Jump(0)) }
            }
        }
    }
}

pub mod filter {
    use std::sync::Arc;

    use super::{norm_rel, unescape_glob};
    use crate::error::{FsError, FsResult};
    use crate::glob::GlobPattern;

    pub type FilterPredicate = Arc<dyn Fn(&str, bool) -> bool + Send + Sync>;

    items! {
        #[derive(Clone)]
        pub enum WatchFilter { Patterns(Vec<String>), Predicate(FilterPredicate) }
        impl std::fmt::Debug for WatchFilter {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self { Self::Patterns(p) => f.debug_tuple("Patterns").field(p).finish(), Self::Predicate(_) => f.write_str("Predicate(<fn>)") }
            }
        }
        pub enum CompiledWatchFilter { Patterns(FilterPredicate), Predicate(FilterPredicate) }
        impl CompiledWatchFilter {
            pub fn compile(filter: &WatchFilter) -> FsResult<Self> {
                let p = create_filter(filter)?;
                Ok(match filter { WatchFilter::Patterns(_) => Self::Patterns(p), WatchFilter::Predicate(_) => Self::Predicate(p) })
            }
            pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
                match self {
                    Self::Patterns(p) => p(rel, is_dir),
                    Self::Predicate(p) => rel.match_indices('/').all(|(i, _)| p(&rel[..i], true)) && p(rel, is_dir),
                }
            }
        }
        fn path_prefix(pre: &str, path: &str) -> bool {
            pre.is_empty() || path == pre || (path.len() > pre.len() && path.starts_with(pre) && path.as_bytes()[pre.len()] == b'/')
        }
        fn matches_upward(pat: &GlobPattern, path: &str, min_len: usize) -> bool {
            let mut end = path.len();
            while end >= min_len {
                if pat.matches(&path[..end]) { return true; }
                match path[..end].rfind('/') { Some(pos) if pos > 0 && pos >= min_len => end = pos, _ => break }
            }
            false
        }
        pub fn create_filter(filter: &WatchFilter) -> FsResult<FilterPredicate> {
            let entries = match filter { WatchFilter::Predicate(p) => return Ok(Arc::clone(p)), WatchFilter::Patterns(e) => e };
            let mut rules = Vec::with_capacity(entries.len());
            for entry in entries {
                let (neg, raw) = entry.strip_prefix('!').map_or((false, entry.as_str()), |r| (true, r));
                let segs = norm_rel(raw).ok_or_else(|| FsError::invalid_path(None, format!("filter entry {entry:?} leads outside the watched directory")))?;
                let (mut base, mut lit) = (Vec::new(), true);
                for seg in &segs {
                    let (mut cs, mut meta) = (seg.chars(), false);
                    while let Some(c) = cs.next() {
                        if (c == '\\' && cs.next().is_none()) || matches!(c, '*' | '?' | '[') { meta = true; break; }
                    }
                    if meta { lit = false; break; }
                    base.push(unescape_glob(seg));
                }
                let pat = (!segs.is_empty() && !lit).then(|| GlobPattern::compile(&segs.join("/")));
                rules.push((neg, base.join("/"), pat));
            }
            Ok(Arc::new(move |path: &str, is_dir: bool| {
                let best = rules.iter().enumerate().rev().find_map(|(i, (_, base, pat))| {
                    (path_prefix(base, path) && pat.as_ref().is_none_or(|g| matches_upward(g, path, base.len()))).then_some(i)
                });
                if best.is_some_and(|i| !rules[i].0) { return true; }
                is_dir && rules[best.map_or(0, |i| i + 1)..].iter().any(|(neg, base, _)| !neg && (path_prefix(base, path) || path_prefix(path, base)))
            }))
        }
    }
}
