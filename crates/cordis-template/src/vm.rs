//! Bounded, zero-dependency frontmatter and expression VM for Astro-style templates.

use std::cmp::Ordering as CmpOrd;
use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher};
use serde::{Deserialize, Serialize};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::value::TemplateValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
    pub max_fuel: u64,
    pub max_depth: usize,
    pub max_loop_iterations: usize,
    pub max_allocations: usize,
}
impl Default for VmLimits {
    fn default() -> Self {
        Self {
            max_fuel: 100_000,
            max_depth: 64,
            max_loop_iterations: 10_000,
            max_allocations: 65_536,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
    pub name: String,
    pub path: String,
    pub span: SourceSpan,
}

pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;

#[derive(Clone, Default)]
pub struct HostRegistry {
    functions: HashMap<String, HostFn>,
}
impl HostRegistry {
    crate::m! {
        pub fn new() -> Self { Self::default() }
        pub fn get(&self, name: &str) -> Option<&HostFn> { self.functions.get(name) }
        pub fn len(&self) -> usize { self.functions.len() }
        pub fn is_empty(&self) -> bool { self.functions.is_empty() }
    }
    pub fn register<F>(&mut self, name: impl Into<String>, f: F) -> &mut Self
    where
        F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
    {
        self.functions.insert(name.into(), Arc::new(f));
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
    limits: VmLimits,
    fuel_remaining: u64,
    loop_iterations: usize,
    allocations: usize,
}
impl VmBudget {
    pub const fn new(limits: VmLimits) -> Self {
        Self {
            limits,
            fuel_remaining: limits.max_fuel,
            loop_iterations: 0,
            allocations: 0,
        }
    }
    pub const fn limits(&self) -> VmLimits {
        self.limits
    }
    pub const fn fuel_remaining(&self) -> u64 {
        self.fuel_remaining
    }
    pub const fn fuel_used(&self) -> u64 {
        self.limits.max_fuel.saturating_sub(self.fuel_remaining)
    }
    pub const fn remaining_allocations(&self) -> usize {
        self.limits.max_allocations.saturating_sub(self.allocations)
    }
    crate::m! {
        pub fn consume_fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> { if self.fuel_remaining == 0 { return Err(TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp)); } self.fuel_remaining -= 1; Ok(()) }
        pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> { self.loop_iterations = self.loop_iterations.saturating_add(1); if self.loop_iterations > self.limits.max_loop_iterations { return Err(TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp)); } Ok(()) }
        pub fn charge_alloc(&mut self, u: usize, sp: SourceSpan) -> Result<(), TemplateError> { self.allocations = self.allocations.saturating_add(u); if self.allocations > self.limits.max_allocations { return Err(TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp)); } Ok(()) }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum Tok {
    Id(String),
    Int(i64),
    Float(f64),
    Str(String),
    Ch(u8),
    EqEq,
    BangEq,
    LtEq,
    GtEq,
    AndAnd,
    OrOr,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledScript {
    pub(crate) toks: Vec<(Tok, SourceSpan)>,
    pub imports: Vec<TemplateImport>,
}

crate::m! {
    pub fn normalize_frontmatter(source: &str) -> String { let t = source.trim(); if t.contains('\r') { t.replace("\r\n", "\n").replace('\r', "\n") } else { t.to_owned() } }
    pub fn hash_frontmatter(source: &str) -> Blake3Hash { let mut h = Blake3Hasher::new(); h.update(b"cordis-template-frontmatter-v1\0").update_len_prefixed(normalize_frontmatter(source).as_bytes()); h.finalize() }
    fn pe(m: impl Into<String>, sp: SourceSpan) -> TemplateError { TemplateError::parse(m, sp) }
    fn tm(m: impl Into<String>, sp: SourceSpan) -> TemplateError { TemplateError::vm(VmErrorKind::TypeMismatch(m.into()), sp) }
    fn lex(src: &str, base: SourceSpan) -> Result<Vec<(Tok, SourceSpan)>, TemplateError> { Lex { s: src, b: src.as_bytes(), i: 0, l: base.line, c: base.column, off: base.offset }.run() }
    pub fn compile_frontmatter(src: &str, lim: &VmLimits) -> Result<CompiledScript, TemplateError> { let (toks, mut b, h, mut sc, mut imports) = (lex(src, SourceSpan::new(1, 1, 0))?, VmBudget::new(*lim), HostRegistry::new(), vec![HashMap::new()], Vec::new()); let mut r = Runner::new(&toks, &mut sc, &h, &mut b, false, Some(&mut imports)); while *r.pk() != Tok::Eof { r.stmt()?; } Ok(CompiledScript { toks, imports }) }
    pub fn compile_expression(src: &str, base: SourceSpan, lim: &VmLimits) -> Result<CompiledScript, TemplateError> { let toks = lex(src, base)?; if matches!(toks.first().map(|t| &t.0), None | Some(Tok::Eof)) { return Err(pe("empty expression", base)); } let (mut b, h, mut sc) = (VmBudget::new(*lim), HostRegistry::new(), vec![HashMap::new()]); let mut r = Runner::new(&toks, &mut sc, &h, &mut b, false, None); r.expr()?; if *r.pk() != Tok::Eof { return Err(pe("unexpected trailing token in expression", r.sp())); } Ok(CompiledScript { toks, imports: Vec::new() }) }
    pub(crate) fn run_frontmatter(s: &CompiledScript, sc: &mut Scopes, h: &HostRegistry, b: &mut VmBudget) -> Result<(), TemplateError> { let mut r = Runner::new(&s.toks, sc, h, b, true, None); while *r.pk() != Tok::Eof { r.stmt()?; } Ok(()) }
    pub(crate) fn eval_script_expr(s: &CompiledScript, sc: &mut Scopes, h: &HostRegistry, b: &mut VmBudget) -> Result<TemplateValue, TemplateError> { Runner::new(&s.toks, sc, h, b, true, None).expr() }
    pub(crate) fn eval_script_truthy(s: &CompiledScript, sc: &mut Scopes, h: &HostRegistry, b: &mut VmBudget) -> Result<bool, TemplateError> { if let Some((name, root_sp, steps)) = try_path_steps(&s.toks, sc, h, b)? { return Ok(walk_path_ref(sc, &name, root_sp, &steps)?.is_none_or(|r| match r { Ok(v) => v.is_truthy(), Err(v) => v.is_truthy() })); } Ok(eval_script_expr(s, sc, h, b)?.is_truthy()) }
    pub(crate) fn eval_script_iterable(s: &CompiledScript, sc: &mut Scopes, h: &HostRegistry, b: &mut VmBudget, span: SourceSpan) -> Result<Vec<TemplateValue>, TemplateError> { if let Some((name, root_sp, steps)) = try_path_steps(&s.toks, sc, h, b)? { return match walk_path_ref(sc, &name, root_sp, &steps)? { Some(Ok(TemplateValue::List(xs))) => Ok(xs.clone()), Some(Ok(TemplateValue::Map(m))) => { b.charge_alloc(m.len(), span)?; let mut ks: Vec<_> = m.keys().cloned().collect(); ks.sort_unstable(); Ok(ks.into_iter().map(TemplateValue::String).collect()) } Some(Ok(o)) => Err(tm(format!("cannot iterate over {}", o.type_name()), span)), Some(Err(o)) => Err(tm(format!("cannot iterate over {}", o.type_name()), span)), None => Err(tm("cannot iterate over null", span)) }; } match eval_script_expr(s, sc, h, b)? { TemplateValue::List(xs) => Ok(xs), TemplateValue::Map(m) => { b.charge_alloc(m.len(), span)?; let mut ks: Vec<_> = m.into_keys().collect(); ks.sort_unstable(); Ok(ks.into_iter().map(TemplateValue::String).collect()) } o => Err(tm(format!("cannot iterate over {}", o.type_name()), span)) } }
    pub fn eval_expression(src: &str, env: &HashMap<String, TemplateValue>, h: &HostRegistry, lim: &VmLimits) -> Result<TemplateValue, TemplateError> { let script = compile_expression(src, SourceSpan::new(1, 1, 0), lim)?; let mut sc = vec![env.iter().map(|(k, v)| (k.clone(), (v.clone(), true))).collect()]; eval_script_expr(&script, &mut sc, h, &mut VmBudget::new(*lim)) }
}

struct Lex<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
    l: usize,
    c: usize,
    off: usize,
}
impl<'a> Lex<'a> {
    crate::m! {
        fn sp(&self) -> SourceSpan { SourceSpan::new(self.l, self.c, self.off + self.i) }
        fn bump(&mut self) -> u8 { let ch = self.b[self.i]; self.i += 1; if ch == b'\n' { (self.l, self.c) = (self.l + 1, 1); } else { self.c += 1; } ch }
        fn take(&mut self, p: fn(u8) -> bool) -> &'a str { let st = self.i; while self.i < self.b.len() && p(self.b[self.i]) { self.bump(); } &self.s[st..self.i] }
    }
    fn run(mut self) -> Result<Vec<(Tok, SourceSpan)>, TemplateError> {
        let mut out = Vec::new();
        while self.i < self.b.len() {
            let (cur_sp, ch) = (self.sp(), self.b[self.i]);
            if ch.is_ascii_whitespace() {
                self.bump();
                continue;
            }
            if ch == b'/' && self.b.get(self.i + 1) == Some(&b'/') {
                self.take(|x| x != b'\n');
                continue;
            }
            if ch == b'/' && self.b.get(self.i + 1) == Some(&b'*') {
                self.bump();
                self.bump();
                let mut ok = false;
                while self.i + 1 < self.b.len() {
                    if self.b[self.i] == b'*' && self.b[self.i + 1] == b'/' {
                        self.bump();
                        self.bump();
                        ok = true;
                        break;
                    }
                    self.bump();
                }
                if !ok {
                    return Err(pe("unterminated block comment", cur_sp));
                }
                continue;
            }
            let k = match ch {
                b'"' | b'\'' => {
                    let (q, mut s, mut ok) = (self.bump(), String::new(), false);
                    while self.i < self.b.len() {
                        let x = self.bump();
                        if x == q {
                            ok = true;
                            break;
                        }
                        if x == b'\\' {
                            if self.i >= self.b.len() {
                                return Err(pe("unterminated string escape", cur_sp));
                            }
                            s.push(match self.bump() {
                                b'n' => '\n',
                                b'r' => '\r',
                                b't' => '\t',
                                b'\\' => '\\',
                                b'"' => '"',
                                b'\'' => '\'',
                                b'0' => '\0',
                                o => o as char,
                            });
                        } else if x < 0x80 {
                            s.push(x as char);
                        } else {
                            let u = self.s[self.i - 1..]
                                .chars()
                                .next()
                                .ok_or_else(|| pe("invalid utf-8", cur_sp))?;
                            for _ in 1..u.len_utf8() {
                                self.bump();
                            }
                            s.push(u);
                        }
                    }
                    if !ok {
                        return Err(pe("unterminated string literal", cur_sp));
                    }
                    Tok::Str(s)
                }
                b'0'..=b'9' => {
                    let st = self.i;
                    self.take(|x| x.is_ascii_digit());
                    let fl = self.b.get(self.i) == Some(&b'.')
                        && self.b.get(self.i + 1).is_some_and(u8::is_ascii_digit);
                    if fl {
                        self.bump();
                        self.take(|x| x.is_ascii_digit());
                    }
                    let raw = &self.s[st..self.i];
                    if fl {
                        Tok::Float(
                            raw.parse()
                                .map_err(|_| pe(format!("invalid float `{raw}`"), cur_sp))?,
                        )
                    } else {
                        Tok::Int(
                            raw.parse()
                                .map_err(|_| pe(format!("invalid int `{raw}`"), cur_sp))?,
                        )
                    }
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => Tok::Id(
                    self.take(|x| x.is_ascii_alphanumeric() || x == b'_')
                        .to_owned(),
                ),
                _ => {
                    self.bump();
                    match (ch, self.b.get(self.i).copied()) {
                        (b'=', Some(b'=')) => {
                            self.bump();
                            if self.b.get(self.i) == Some(&b'=') {
                                self.bump();
                            }
                            Tok::EqEq
                        }
                        (b'!', Some(b'=')) => {
                            self.bump();
                            if self.b.get(self.i) == Some(&b'=') {
                                self.bump();
                            }
                            Tok::BangEq
                        }
                        (b'<', Some(b'=')) => {
                            self.bump();
                            Tok::LtEq
                        }
                        (b'>', Some(b'=')) => {
                            self.bump();
                            Tok::GtEq
                        }
                        (b'&', Some(b'&')) => {
                            self.bump();
                            Tok::AndAnd
                        }
                        (b'|', Some(b'|')) => {
                            self.bump();
                            Tok::OrOr
                        }
                        (
                            b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b':' | b'?' | b';'
                            | b'.' | b'=' | b'+' | b'-' | b'*' | b'/' | b'%' | b'!' | b'<' | b'>',
                            _,
                        ) => Tok::Ch(ch),
                        _ => {
                            return Err(pe(
                                format!("unexpected character `{}`", ch as char),
                                cur_sp,
                            ));
                        }
                    }
                }
            };
            out.push((k, cur_sp));
        }
        out.push((Tok::Eof, self.sp()));
        Ok(out)
    }
}

type Scopes = Vec<HashMap<String, (TemplateValue, bool)>>;

struct Runner<'a> {
    toks: &'a [(Tok, SourceSpan)],
    pos: usize,
    scopes: &'a mut Scopes,
    hosts: &'a HostRegistry,
    budget: &'a mut VmBudget,
    depth: usize,
    exec: bool,
    imports: Option<&'a mut Vec<TemplateImport>>,
}

impl<'a> Runner<'a> {
    crate::m! {
        fn new(toks: &'a [(Tok, SourceSpan)], scopes: &'a mut Scopes, hosts: &'a HostRegistry, budget: &'a mut VmBudget, exec: bool, imports: Option<&'a mut Vec<TemplateImport>>) -> Self { Self { toks, pos: 0, scopes, hosts, budget, depth: 0, exec, imports } }
        fn pk(&self) -> &Tok { &self.toks[self.pos.min(self.toks.len() - 1)].0 }
        fn sp(&self) -> SourceSpan { self.toks[self.pos.min(self.toks.len() - 1)].1 }
        fn next(&mut self) -> (&Tok, SourceSpan) { let idx = self.pos.min(self.toks.len() - 1); if self.pos < self.toks.len() - 1 { self.pos += 1; } (&self.toks[idx].0, self.toks[idx].1) }
        fn eat_ch(&mut self, c: u8) -> bool { if *self.pk() == Tok::Ch(c) { self.next(); true } else { false } }
        fn eat_kw(&mut self, kw: &str) -> bool { if matches!(self.pk(), Tok::Id(s) if s == kw) { self.next(); true } else { false } }
        fn expect_ch(&mut self, c: u8, m: &str) -> Result<SourceSpan, TemplateError> { if *self.pk() == Tok::Ch(c) { Ok(self.next().1) } else { Err(pe(m, self.sp())) } }
        fn expect_id(&mut self, m: &str) -> Result<(String, SourceSpan), TemplateError> { let sp = self.sp(); match self.next().0 { Tok::Id(s) => Ok((s.clone(), sp)), _ => Err(pe(m, sp)) } }
        fn fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> { if self.exec { self.budget.consume_fuel(sp)?; } Ok(()) }
        fn charge_val(&mut self, v: &TemplateValue, sp: SourceSpan) -> Result<(), TemplateError> { self.budget.charge_alloc(v.alloc_weight_capped(self.budget.remaining_allocations()), sp) }
        fn with_exec<T>(&mut self, cond: bool, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> { let prev = self.exec; self.exec = prev && cond; let r = f(self); self.exec = prev; r }
        fn dive<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> { let max = self.budget.limits().max_depth; if self.depth >= max { return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max }, sp)); } self.depth += 1; let r = f(self); self.depth -= 1; r }
        fn decl(&mut self, name: String, val: TemplateValue, is_const: bool, sp: SourceSpan) -> Result<(), TemplateError> { if self.scopes.last().and_then(|s| s.get(&name)).is_some_and(|v| v.1) { return Err(TemplateError::vm(VmErrorKind::ConstReassignment(name), sp)); } else if let Some(sc) = self.scopes.last_mut() { sc.insert(name, (val, is_const)); } Ok(()) }
    }

    fn stmt(&mut self) -> Result<(), TemplateError> {
        let sp = self.sp();
        self.fuel(sp)?;
        if self.eat_ch(b';') {
            return Ok(());
        }
        if *self.pk() == Tok::Ch(b'{') {
            return self.block();
        }
        if self.eat_kw("import") {
            let (name, _) = self.expect_id("expected import identifier")?;
            if !self.eat_kw("from") {
                return Err(pe("expected `from` in import", self.sp()));
            }
            let (Tok::Str(path), _) = self.next() else {
                return Err(pe("expected string path in import", self.sp()));
            };
            let path = path.clone();
            self.eat_ch(b';');
            if let Some(imps) = &mut self.imports {
                imps.push(TemplateImport {
                    name,
                    path,
                    span: sp,
                });
            }
            return Ok(());
        }
        if let Some(is_const) = if self.eat_kw("const") {
            Some(true)
        } else if self.eat_kw("let") {
            Some(false)
        } else {
            None
        } {
            let (name, nsp) = self.expect_id("expected variable name")?;
            self.expect_ch(b'=', "expected `=` in declaration")?;
            let val = self.dive(nsp, Self::expr)?;
            self.eat_ch(b';');
            return self.decl(name, val, is_const, nsp);
        }
        if self.eat_kw("if") {
            return self.dive(sp, |r| {
                let p = r.eat_ch(b'(');
                let cond = r.expr()?.is_truthy();
                if p {
                    r.expect_ch(b')', "expected `)`")?;
                }
                r.with_exec(cond, Self::block)?;
                if r.eat_kw("else") {
                    r.with_exec(!cond, |r| {
                        if matches!(r.pk(), Tok::Id(s) if s == "if") {
                            r.stmt()
                        } else {
                            r.block()
                        }
                    })?;
                }
                Ok(())
            });
        }
        if self.eat_kw("for") {
            return self.dive(sp, |r| {
                let p = r.eat_ch(b'(');
                let is_const = if r.eat_kw("const") {
                    true
                } else {
                    r.eat_kw("let");
                    false
                };
                let (item, isp) = r.expect_id("expected loop variable")?;
                if !r.eat_kw("in") {
                    return Err(pe("expected `in` in for loop", r.sp()));
                }
                let items = r.eval_for_iterable(p, sp)?;
                if p {
                    r.expect_ch(b')', "expected `)`")?;
                }
                let body_pos = r.pos;
                if items.is_empty() {
                    return r.with_exec(false, |r| {
                        r.scopes.push(HashMap::new());
                        let _ = r.decl(item, TemplateValue::Null, is_const, isp);
                        let res = r.block();
                        r.scopes.pop();
                        res
                    });
                }
                for val in items {
                    r.budget.charge_loop_iteration(sp)?;
                    r.charge_val(&val, sp)?;
                    r.pos = body_pos;
                    r.scopes.push(HashMap::new());
                    r.decl(item.clone(), val, is_const, isp)?;
                    let res = r.block();
                    r.scopes.pop();
                    res?;
                }
                Ok(())
            });
        }
        if let Tok::Id(name) = self.pk().clone()
            && self
                .toks
                .get(self.pos + 1)
                .is_some_and(|t| t.0 == Tok::Ch(b'='))
        {
            self.next();
            self.next();
            let val = self.dive(sp, Self::expr)?;
            self.eat_ch(b';');
            for sc in self.scopes.iter_mut().rev() {
                if let Some((slot, is_const)) = sc.get_mut(&name) {
                    if *is_const {
                        return Err(TemplateError::vm(VmErrorKind::ConstReassignment(name), sp));
                    }
                    if self.exec {
                        *slot = val;
                    }
                    return Ok(());
                }
            }
            return if self.exec {
                Err(TemplateError::vm(VmErrorKind::UndefinedVariable(name), sp))
            } else {
                Ok(())
            };
        }
        self.dive(sp, Self::expr)?;
        self.eat_ch(b';');
        Ok(())
    }

    crate::m! {
        fn block(&mut self) -> Result<(), TemplateError> { let sp = self.expect_ch(b'{', "expected `{`")?; self.dive(sp, |r| { r.scopes.push(HashMap::new()); let res = (|| { while !matches!(r.pk(), Tok::Ch(b'}') | Tok::Eof) { r.stmt()?; } r.expect_ch(b'}', "unclosed `{`")?; Ok(()) })(); r.scopes.pop(); res }) }
        fn expr(&mut self) -> Result<TemplateValue, TemplateError> { let mut lhs = self.binop(0)?; if self.eat_ch(b'?') { let sp = self.sp(); lhs = self.dive(sp, |r| { let cond = lhs.is_truthy(); let t = r.with_exec(cond, Self::expr)?; r.expect_ch(b':', "expected `:` in ternary expression")?; let e = r.with_exec(!cond, Self::expr)?; Ok(if cond { t } else { e }) })?; } Ok(lhs) }
        fn unary(&mut self) -> Result<TemplateValue, TemplateError> { if let Tok::Ch(op @ (b'!' | b'-')) = *self.pk() { let sp = self.next().1; self.fuel(sp)?; let v = self.dive(sp, Self::unary)?; if !self.exec { return Ok(TemplateValue::Null); } return match op { b'!' => Ok(TemplateValue::Bool(!v.is_truthy())), _ => match v { TemplateValue::Int(n) => Ok(TemplateValue::Int(n.wrapping_neg())), TemplateValue::Float(f) => Ok(TemplateValue::Float(-f)), o => Err(tm(format!("cannot negate {}", o.type_name()), sp)) } }; } self.postfix() }
        fn expr_list(&mut self, end: u8, err: &str) -> Result<Vec<TemplateValue>, TemplateError> { let mut xs = Vec::new(); while !matches!(self.pk(), Tok::Ch(c) if *c == end) && *self.pk() != Tok::Eof { xs.push(self.expr()?); if !self.eat_ch(b',') { break; } } self.expect_ch(end, err)?; Ok(xs) }
    }

    fn binop(&mut self, prec: u8) -> Result<TemplateValue, TemplateError> {
        if prec == 6 {
            return self.unary();
        }
        let mut lhs = self.binop(prec + 1)?;
        while matches!(
            (prec, self.pk()),
            (0, Tok::OrOr)
                | (1, Tok::AndAnd)
                | (2, Tok::EqEq | Tok::BangEq)
                | (3, Tok::Ch(b'<' | b'>') | Tok::LtEq | Tok::GtEq)
                | (4, Tok::Ch(b'+' | b'-'))
                | (5, Tok::Ch(b'*' | b'/' | b'%'))
        ) {
            let op = self.pk().clone();
            let sp = self.next().1;
            self.fuel(sp)?;
            if matches!(op, Tok::OrOr | Tok::AndAnd) {
                let short = (op == Tok::OrOr) == lhs.is_truthy();
                let rhs = self.with_exec(!short, |r| r.binop(prec + 1))?;
                if !short {
                    lhs = rhs;
                }
                continue;
            }
            let rhs = self.binop(prec + 1)?;
            if !self.exec {
                continue;
            }
            lhs = match op {
                Tok::EqEq | Tok::BangEq => {
                    let eq = match (&lhs, &rhs) {
                        (TemplateValue::Int(x), TemplateValue::Float(y))
                        | (TemplateValue::Float(y), TemplateValue::Int(x)) => (*x as f64) == *y,
                        (a, b) => a == b,
                    };
                    TemplateValue::Bool(eq == (op == Tok::EqEq))
                }
                Tok::Ch(b'<' | b'>') | Tok::LtEq | Tok::GtEq => {
                    let ord = val_cmp(&lhs, &rhs, sp)?;
                    TemplateValue::Bool(match op {
                        Tok::Ch(b'<') => ord.is_lt(),
                        Tok::LtEq => ord.is_le(),
                        Tok::Ch(b'>') => ord.is_gt(),
                        _ => ord.is_ge(),
                    })
                }
                _ => eval_arith(&op, &lhs, &rhs, self.budget, sp)?,
            };
        }
        Ok(lhs)
    }

    crate::m! {
        fn postfix(&mut self) -> Result<TemplateValue, TemplateError> {
            if self.exec && let Tok::Id(name) = self.pk().clone() && !matches!(name.as_str(), "null" | "true" | "false") && self.toks.get(self.pos + 1).is_some_and(|t| matches!(t.0, Tok::Ch(b'.' | b'['))) {
                let root_sp = self.next().1; self.fuel(root_sp)?;
                let steps = self.read_path_steps()?;
                let v = match walk_path_ref(self.scopes, &name, root_sp, &steps)? { Some(Ok(r)) => r.clone(), Some(Err(o)) => o, None => TemplateValue::Null };
                self.charge_val(&v, root_sp)?; return Ok(v);
            }
            let mut val = self.primary()?;
            loop {
                if self.eat_ch(b'.') {
                    let (field, sp) = self.expect_id("expected property name after `.`")?; self.fuel(sp)?;
                    if !self.exec { continue; }
                    val = match (val, field.as_str()) {
                        (TemplateValue::Map(mut m), f) => m.remove(f).unwrap_or(TemplateValue::Null),
                        (TemplateValue::Null, _) => TemplateValue::Null,
                        (TemplateValue::List(xs), "length") => TemplateValue::Int(xs.len() as i64),
                        (TemplateValue::String(s), "length") => TemplateValue::Int(s.len() as i64),
                        (o, f) => return Err(tm(format!("cannot access property `{f}` on {}", o.type_name()), sp)),
                    };
                } else if self.eat_ch(b'[') {
                    let sp = self.sp(); let idx = self.dive(sp, Self::expr)?; self.expect_ch(b']', "expected `]`")?; self.fuel(sp)?;
                    if !self.exec { continue; }
                    val = match (val, idx) {
                        (TemplateValue::List(mut xs), TemplateValue::Int(i)) => if i >= 0 && (i as usize) < xs.len() { xs.swap_remove(i as usize) } else { TemplateValue::Null },
                        (TemplateValue::Map(mut m), TemplateValue::String(k)) => m.remove(&k).unwrap_or(TemplateValue::Null),
                        (TemplateValue::Null, _) => TemplateValue::Null,
                        (b, k) => return Err(tm(format!("cannot index {} with {}", b.type_name(), k.type_name()), sp)),
                    };
                } else { break; }
            }
            Ok(val)
        }
        fn eval_for_iterable(&mut self, paren: bool, sp: SourceSpan) -> Result<Vec<TemplateValue>, TemplateError> {
            let stop = if paren { Tok::Ch(b')') } else { Tok::Ch(b'{') };
            if self.exec && is_pure_path(self.toks, self.pos, |t| *t == stop) {
                let (Tok::Id(name), root_sp) = (self.pk().clone(), self.next().1) else { unreachable!() };
                self.fuel(root_sp)?;
                let steps = self.read_path_steps()?;
                let cap = self.budget.limits().max_loop_iterations.saturating_add(1);
                return match walk_path_ref(self.scopes, &name, root_sp, &steps)? {
                    Some(Ok(TemplateValue::List(xs))) => Ok(xs.iter().take(cap).cloned().collect()),
                    Some(Err(TemplateValue::List(xs))) => Ok(xs.into_iter().take(cap).collect()),
                    Some(Ok(TemplateValue::Map(m))) => {
                        let mut ks: Vec<_> = m.keys().cloned().collect();
                        ks.sort_unstable();
                        self.budget.charge_alloc(ks.len().max(1), sp)?;
                        Ok(ks.into_iter().map(TemplateValue::String).collect())
                    }
                    Some(Err(TemplateValue::Map(m))) => {
                        let mut ks: Vec<_> = m.into_keys().collect();
                        ks.sort_unstable();
                        self.budget.charge_alloc(ks.len().max(1), sp)?;
                        Ok(ks.into_iter().map(TemplateValue::String).collect())
                    }
                    Some(Ok(o)) => Err(tm(format!("cannot iterate over {}", o.type_name()), sp)),
                    Some(Err(o)) => Err(tm(format!("cannot iterate over {}", o.type_name()), sp)),
                    None => Err(tm("cannot iterate over null", sp)),
                };
            }
            let iter_val = self.expr()?;
            if !self.exec {
                return Ok(Vec::new());
            }
            match iter_val {
                TemplateValue::List(xs) => Ok(xs),
                TemplateValue::Map(m) => {
                    let mut ks: Vec<_> = m.into_keys().collect();
                    ks.sort_unstable();
                    self.budget.charge_alloc(ks.len().max(1), sp)?;
                    Ok(ks.into_iter().map(TemplateValue::String).collect())
                }
                o => Err(tm(format!("cannot iterate over {}", o.type_name()), sp)),
            }
        }
        fn read_path_steps(&mut self) -> Result<Vec<PathStep>, TemplateError> {
            let mut steps = Vec::new();
            loop {
                if self.eat_ch(b'.') { let (field, sp) = self.expect_id("expected property name after `.`")?; self.fuel(sp)?; steps.push(PathStep::Field(field, sp)); }
                else if self.eat_ch(b'[') { let sp = self.sp(); let idx = self.dive(sp, Self::expr)?; self.expect_ch(b']', "expected `]`")?; self.fuel(sp)?; steps.push(PathStep::Index(idx, sp)); }
                else { break; }
            }
            Ok(steps)
        }
    }

    fn primary(&mut self) -> Result<TemplateValue, TemplateError> {
        let (tok, sp) = (self.pk().clone(), self.sp());
        self.next();
        self.fuel(sp)?;
        match tok {
            Tok::Int(n) => Ok(TemplateValue::Int(n)),
            Tok::Float(f) => Ok(TemplateValue::Float(f)),
            Tok::Str(s) => {
                if self.exec {
                    self.budget.charge_alloc(s.len().max(1), sp)?;
                }
                Ok(TemplateValue::String(s))
            }
            Tok::Id(name) => match name.as_str() {
                "null" => Ok(TemplateValue::Null),
                "true" => Ok(TemplateValue::Bool(true)),
                "false" => Ok(TemplateValue::Bool(false)),
                _ if self.eat_ch(b'(') => {
                    let args = self.dive(sp, |r| r.expr_list(b')', "expected `)`"))?;
                    if !self.exec {
                        return Ok(TemplateValue::Null);
                    }
                    let f = self.hosts.get(&name).ok_or_else(|| {
                        TemplateError::vm(VmErrorKind::UnknownHostFunction(name), sp)
                    })?;
                    let res = f(&args)
                        .map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
                    self.charge_val(&res, sp)?;
                    Ok(res)
                }
                _ => {
                    if !self.exec {
                        return Ok(TemplateValue::Null);
                    }
                    for sc in self.scopes.iter().rev() {
                        if let Some((v, _)) = sc.get(&name) {
                            let v = v.clone();
                            self.charge_val(&v, sp)?;
                            return Ok(v);
                        }
                    }
                    Err(TemplateError::vm(VmErrorKind::UndefinedVariable(name), sp))
                }
            },
            Tok::Ch(b'(') => {
                let v = self.dive(sp, Self::expr)?;
                self.expect_ch(b')', "expected `)`")?;
                Ok(v)
            }
            Tok::Ch(b'[') => self.dive(sp, |r| {
                let xs = r.expr_list(b']', "expected `]`")?;
                if r.exec {
                    r.budget.charge_alloc(xs.len().max(1), sp)?;
                }
                Ok(TemplateValue::List(xs))
            }),
            Tok::Ch(b'{') => self.dive(sp, |r| {
                let mut m = HashMap::new();
                while !matches!(r.pk(), Tok::Ch(b'}') | Tok::Eof) {
                    let (kt, ksp) = (r.pk().clone(), r.sp());
                    r.next();
                    let (Tok::Id(k) | Tok::Str(k)) = kt else {
                        return Err(pe("expected map key", ksp));
                    };
                    r.expect_ch(b':', "expected `:` in map literal")?;
                    let v = r.expr()?;
                    if r.exec {
                        m.insert(k, v);
                    }
                    if !r.eat_ch(b',') {
                        break;
                    }
                }
                r.expect_ch(b'}', "expected `}`")?;
                if r.exec {
                    r.budget.charge_alloc(m.len().max(1), sp)?;
                }
                Ok(TemplateValue::Map(m))
            }),
            _ => Err(pe("unexpected token in expression", sp)),
        }
    }
}

enum PathStep {
    Field(String, SourceSpan),
    Index(TemplateValue, SourceSpan),
}

crate::m! {
    fn is_pure_path(toks: &[(Tok, SourceSpan)], start: usize, is_stop: impl Fn(&Tok) -> bool) -> bool {
        let Some((Tok::Id(name), _)) = toks.get(start) else { return false; };
        if matches!(name.as_str(), "null" | "true" | "false") { return false; }
        let mut i = start + 1;
        while let Some((t, _)) = toks.get(i) {
            if *t == Tok::Ch(b'.') {
                if matches!(toks.get(i + 1).map(|x| &x.0), Some(Tok::Id(_))) { i += 2; } else { return false; }
            } else if *t == Tok::Ch(b'[') {
                let mut depth = 1usize;
                i += 1;
                while let Some((tk, _)) = toks.get(i) {
                    if *tk == Tok::Ch(b'[') { depth += 1; }
                    else if *tk == Tok::Ch(b']') { depth -= 1; if depth == 0 { i += 1; break; } }
                    else if *tk == Tok::Eof { return false; }
                    i += 1;
                }
                if depth != 0 { return false; }
            } else {
                break;
            }
        }
        toks.get(i).is_some_and(|(t, _)| is_stop(t))
    }
    fn try_path_steps(toks: &[(Tok, SourceSpan)], sc: &mut Scopes, h: &HostRegistry, b: &mut VmBudget) -> Result<Option<(String, SourceSpan, Vec<PathStep>)>, TemplateError> {
        if !is_pure_path(toks, 0, |t| *t == Tok::Eof) { return Ok(None); }
        let Some((Tok::Id(name), root_sp)) = toks.first() else { return Ok(None); };
        let mut r = Runner::new(toks, sc, h, b, true, None);
        if toks.get(1).is_some_and(|t| t.0 == Tok::Eof) { r.fuel(*root_sp)?; return Ok(Some((name.clone(), *root_sp, Vec::new()))); }
        r.pos = 1;
        let steps = r.read_path_steps()?;
        r.fuel(*root_sp)?;
        Ok(Some((name.clone(), *root_sp, steps)))
    }
    fn walk_path_ref<'a>(sc: &'a Scopes, name: &str, root_sp: SourceSpan, steps: &[PathStep]) -> Result<Option<Result<&'a TemplateValue, TemplateValue>>, TemplateError> {
        let mut cur: Result<&'a TemplateValue, TemplateValue> = Ok(sc.iter().rev().find_map(|f| f.get(name).map(|(v, _)| v)).ok_or_else(|| TemplateError::vm(VmErrorKind::UndefinedVariable(name.to_owned()), root_sp))?);
        for step in steps {
            cur = match (cur, step) {
                (Ok(TemplateValue::Map(m)), PathStep::Field(f, _)) => m.get(f.as_str()).map(Ok).unwrap_or(Err(TemplateValue::Null)),
                (Err(TemplateValue::Map(mut m)), PathStep::Field(f, _)) => Err(m.remove(f.as_str()).unwrap_or(TemplateValue::Null)),
                (Ok(TemplateValue::Null) | Err(TemplateValue::Null), PathStep::Field(_, _)) => Err(TemplateValue::Null),
                (Ok(TemplateValue::List(xs)), PathStep::Field(f, _)) if f == "length" => Err(TemplateValue::Int(xs.len() as i64)),
                (Err(TemplateValue::List(xs)), PathStep::Field(f, _)) if f == "length" => Err(TemplateValue::Int(xs.len() as i64)),
                (Ok(TemplateValue::String(s)), PathStep::Field(f, _)) if f == "length" => Err(TemplateValue::Int(s.len() as i64)),
                (Err(TemplateValue::String(s)), PathStep::Field(f, _)) if f == "length" => Err(TemplateValue::Int(s.len() as i64)),
                (Ok(o), PathStep::Field(f, sp)) => return Err(tm(format!("cannot access property `{f}` on {}", o.type_name()), *sp)),
                (Err(o), PathStep::Field(f, sp)) => return Err(tm(format!("cannot access property `{f}` on {}", o.type_name()), *sp)),
                (Ok(TemplateValue::List(xs)), PathStep::Index(TemplateValue::Int(i), _)) => if *i >= 0 && (*i as usize) < xs.len() { Ok(&xs[*i as usize]) } else { Err(TemplateValue::Null) },
                (Err(TemplateValue::List(mut xs)), PathStep::Index(TemplateValue::Int(i), _)) => Err(if *i >= 0 && (*i as usize) < xs.len() { xs.swap_remove(*i as usize) } else { TemplateValue::Null }),
                (Ok(TemplateValue::Map(m)), PathStep::Index(TemplateValue::String(k), _)) => m.get(k).map(Ok).unwrap_or(Err(TemplateValue::Null)),
                (Err(TemplateValue::Map(mut m)), PathStep::Index(TemplateValue::String(k), _)) => Err(m.remove(k).unwrap_or(TemplateValue::Null)),
                (Ok(TemplateValue::Null) | Err(TemplateValue::Null), PathStep::Index(_, _)) => Err(TemplateValue::Null),
                (Ok(b), PathStep::Index(k, sp)) => return Err(tm(format!("cannot index {} with {}", b.type_name(), k.type_name()), *sp)),
                (Err(b), PathStep::Index(k, sp)) => return Err(tm(format!("cannot index {} with {}", b.type_name(), k.type_name()), *sp)),
            };
        }
        Ok(Some(cur))
    }
    fn as_f64(v: &TemplateValue, sp: SourceSpan) -> Result<f64, TemplateError> { match v { TemplateValue::Int(n) => Ok(*n as f64), TemplateValue::Float(f) => Ok(*f), o => Err(tm(format!("expected number, got {}", o.type_name()), sp)) } }
    fn eval_arith(op: &Tok, l: &TemplateValue, r: &TemplateValue, b: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> { if *op == Tok::Ch(b'+') && (matches!(l, TemplateValue::String(_)) || matches!(r, TemplateValue::String(_))) { let s = format!("{}{}", l.to_display_string(), r.to_display_string()); b.charge_alloc(s.len().max(1), sp)?; return Ok(TemplateValue::String(s)); } else if let (TemplateValue::Int(x), TemplateValue::Int(y)) = (l, r) { return Ok(TemplateValue::Int(match op { Tok::Ch(b'+') => x.wrapping_add(*y), Tok::Ch(b'-') => x.wrapping_sub(*y), Tok::Ch(b'*') => x.wrapping_mul(*y), Tok::Ch(b'/') if *y != 0 => x.wrapping_div(*y), Tok::Ch(b'%') if *y != 0 => x.wrapping_rem(*y), _ => return Err(TemplateError::vm(VmErrorKind::DivisionByZero, sp)) })); } let (af, bf) = (as_f64(l, sp)?, as_f64(r, sp)?); if matches!(op, Tok::Ch(b'/' | b'%')) && bf == 0.0 { return Err(TemplateError::vm(VmErrorKind::DivisionByZero, sp)); } Ok(TemplateValue::Float(match op { Tok::Ch(b'+') => af + bf, Tok::Ch(b'-') => af - bf, Tok::Ch(b'*') => af * bf, Tok::Ch(b'/') => af / bf, _ => af % bf })) }
    fn val_cmp(a: &TemplateValue, b: &TemplateValue, sp: SourceSpan) -> Result<CmpOrd, TemplateError> { match (a, b) { (TemplateValue::Int(x), TemplateValue::Int(y)) => Ok(x.cmp(y)), (TemplateValue::String(x), TemplateValue::String(y)) => Ok(x.cmp(y)), (TemplateValue::Int(_) | TemplateValue::Float(_), TemplateValue::Int(_) | TemplateValue::Float(_)) => as_f64(a, sp)?.partial_cmp(&as_f64(b, sp)?).ok_or_else(|| tm("cannot compare NaN", sp)), _ => Err(tm(format!("cannot compare {} and {}", a.type_name(), b.type_name()), sp)) } }
}
