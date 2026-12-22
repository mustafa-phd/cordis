//! Single-pass HTML-to-IR compiler, component library, and prop schema.

use std::collections::HashMap;
use std::sync::Arc;

use cordis_core::integrity::{Blake3Hash, Blake3Hasher, blake3_hash};
use cordis_ssr::{
    ClientDirective, escape_attr, escape_style, is_event_handler_attr, is_srcdoc_attr,
    is_srcset_attr, is_url_attr, is_void_tag, sanitize_srcset_attr, sanitize_url_attr,
};
use serde::{Deserialize, Serialize};

use crate::codec::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_with_limits,
};
use crate::error::{SourceSpan, TemplateError};
use crate::parser::{
    DEFAULT_MAX_HTML_DEPTH, ScanState, derive_scope_attr, is_component_tag, is_raw_html_tag,
    scope_css, split_frontmatter, valid_name, valid_tag_name,
};
use crate::value::TemplateValue;
use crate::vm::{
    CompiledScript, TemplateImport, VmLimits, compile_expression, compile_frontmatter,
};

pub const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrSanitizer {
    Plain,
    Url,
    Srcset,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PropSchema {
    pub names: Vec<String>,
    pub defaults: Vec<Option<TemplateValue>>,
}
impl PropSchema {
    crate::m! {
        pub fn new() -> Self { Self::default() }
        pub fn with_prop(mut self, name: impl Into<String>) -> Self { self.define(name); self }
        pub fn with_default(mut self, name: impl Into<String>, d: TemplateValue) -> Self { self.define_with_default(name, Some(d)); self }
        pub fn define(&mut self, name: impl Into<String>) { self.define_with_default(name, None); }
        pub fn define_with_default(&mut self, name: impl Into<String>, d: Option<TemplateValue>) { let n = name.into(); if let Some(i) = self.names.iter().position(|x| x == &n) { self.defaults[i] = d; } else { self.names.push(n); self.defaults.push(d); } }
        pub fn len(&self) -> usize { self.names.len() }
        pub fn is_empty(&self) -> bool { self.names.is_empty() }
        pub(crate) fn bind_into(&self, props: &HashMap<String, TemplateValue>, sc: &mut HashMap<String, (TemplateValue, bool)>) { for (n, d) in self.names.iter().zip(&self.defaults) { sc.insert(n.clone(), (props.get(n).cloned().or_else(|| d.clone()).unwrap_or(TemplateValue::Null), true)); } }
    }
}

crate::m! {
    pub fn attr_sanitizer(name: &str) -> AttrSanitizer { if is_srcset_attr(name) { AttrSanitizer::Srcset } else if is_url_attr(name) { AttrSanitizer::Url } else { AttrSanitizer::Plain } }
    pub fn compute_template_hash(source: &str, prop_schema: &PropSchema) -> Blake3Hash { if prop_schema.is_empty() { return blake3_hash(source.as_bytes()); } let mut h = Blake3Hasher::new(); h.update(TEMPLATE_HASH_DOMAIN).update(&[0]).update_len_prefixed(source.as_bytes()).update(&(prop_schema.names.len() as u64).to_le_bytes()); for (n, d) in prop_schema.names.iter().zip(&prop_schema.defaults) { h.update_len_prefixed(n.as_bytes()); match d { None => { h.update(&[0]); } Some(v) => { h.update(&[1]); hash_val_iter(&mut h, v); } } } h.finalize() }
    fn hash_val_iter(h: &mut Blake3Hasher, root: &TemplateValue) { enum F<'a> { V(&'a TemplateValue), K(&'a str), E } let mut st = vec![F::V(root)]; while let Some(f) = st.pop() { match f { F::E => { h.update(&[0xFF]); } F::K(k) => { h.update_len_prefixed(k.as_bytes()); } F::V(v) => match v { TemplateValue::Null => { h.update(&[0]); } TemplateValue::Bool(b) => { h.update(&[1, u8::from(*b)]); } TemplateValue::Int(n) => { h.update(&[2]).update(&n.to_le_bytes()); } TemplateValue::Float(fl) => { h.update(&[3]).update(&fl.to_bits().to_le_bytes()); } TemplateValue::String(s) => { h.update(&[4]).update_len_prefixed(s.as_bytes()); } TemplateValue::List(xs) => { h.update(&[5]).update(&(xs.len() as u64).to_le_bytes()); st.push(F::E); for x in xs.iter().rev() { st.push(F::V(x)); } } TemplateValue::Map(m) => { h.update(&[6]).update(&(m.len() as u64).to_le_bytes()); let mut ks: Vec<_> = m.keys().collect(); ks.sort_unstable(); st.push(F::E); for k in ks.into_iter().rev() { st.push(F::V(&m[k])); st.push(F::K(k)); } } } } } }
    fn is_meta_tag(t: &str) -> bool { ["html", "head", "title", "meta", "link", "base", "style", "script", "noscript", "template"].iter().any(|k| t.eq_ignore_ascii_case(k)) }
    fn is_json_mime(s: &str) -> bool { let base = s.split(';').next().unwrap_or("").trim(); base.eq_ignore_ascii_case("application/json") || base.eq_ignore_ascii_case("application/ld+json") || base.eq_ignore_ascii_case("importmap") }
    pub(crate) fn parse_check_only(full: &str, body_offset: usize, max_depth: usize) -> Result<(), TemplateError> { let lim = VmLimits::default(); Parser::new(full, body_offset, max_depth, None, &lim, true).nodes(None, &[], None).map(|_| ()) }
    fn pe(m: impl Into<String>, sp: SourceSpan) -> TemplateError { TemplateError::parse(m, sp) }
    fn ce(m: impl Into<String>, sp: SourceSpan) -> TemplateError { TemplateError::compile(m, sp) }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropBinding {
    pub name: String,
    pub value: PropArg,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
    Static(TemplateValue),
    Expr(CompiledScript),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConditionalBranch {
    pub condition: CompiledScript,
    pub ops: Vec<IrOp>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
    StaticHtml(String),
    TextExpr(CompiledScript),
    AttrExpr {
        name: String,
        expr: CompiledScript,
        standalone: bool,
        sanitizer: AttrSanitizer,
    },
    StyleExpr(CompiledScript),
    StyleBlock {
        dedup_id: Option<Blake3Hash>,
        ops: Vec<IrOp>,
    },
    ScriptJsonExpr(CompiledScript),
    RawExpr {
        expr: CompiledScript,
        in_template: bool,
    },
    Conditional {
        branches: Vec<ConditionalBranch>,
        else_ops: Vec<IrOp>,
    },
    Loop {
        iterable: CompiledScript,
        item: String,
        index: Option<String>,
        span: SourceSpan,
        body: Vec<IrOp>,
        else_ops: Vec<IrOp>,
    },
    SlotOutlet {
        name: Option<String>,
        fallback: Vec<IrOp>,
    },
    ComponentCall {
        name: String,
        props: Vec<PropBinding>,
        slots: HashMap<String, Vec<IrOp>>,
        client: Option<ClientDirective>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
    pub hash: Blake3Hash,
    pub scope_attr: Option<String>,
    pub frontmatter: Option<CompiledScript>,
    pub prop_schema: PropSchema,
    pub imports: Vec<TemplateImport>,
    pub ops: Vec<IrOp>,
    pub estimated_size: usize,
}
impl CompiledTemplate {
    crate::m! {
        pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> { Ok(postcard::to_allocvec(self)?) }
        pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> { Self::from_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) }
        pub fn from_postcard_with_limits(b: &[u8], max_b: usize, max_d: usize) -> Result<Self, TemplateError> {
            let tpl: Self = from_postcard_with_limits(b, max_b, max_d)?;
            fn chk(ops: &[IrOp], d: usize) -> Result<(), TemplateError> {
                if d > DEFAULT_MAX_HTML_DEPTH { return Err(TemplateError::Codec("template IR depth exceeded".into())); }
                for op in ops { match op {
                    IrOp::AttrExpr { name, sanitizer, .. } if is_event_handler_attr(name) || is_srcdoc_attr(name) || *sanitizer != attr_sanitizer(name) => return Err(TemplateError::Codec(format!("invalid attribute IR `{name}`"))),
                    IrOp::StyleBlock { ops, .. } | IrOp::SlotOutlet { fallback: ops, .. } => chk(ops, d + 1)?,
                    IrOp::Conditional { branches, else_ops } => { for br in branches { chk(&br.ops, d + 1)?; } chk(else_ops, d + 1)?; }
                    IrOp::Loop { body, else_ops, .. } => { chk(body, d + 1)?; chk(else_ops, d + 1)?; }
                    IrOp::ComponentCall { slots, .. } => { for s in slots.values() { chk(s, d + 1)?; } }
                    _ => {}
                } }
                Ok(())
            }
            chk(&tpl.ops, 0)?; Ok(tpl)
        }
    }
}

#[derive(Clone, Default)]
pub struct ComponentLibrary {
    components: HashMap<String, Arc<CompiledTemplate>>,
}
impl ComponentLibrary {
    crate::m! {
        pub fn new() -> Self { Self::default() }
        pub fn register(&mut self, name: impl Into<String>, tpl: Arc<CompiledTemplate>) -> &mut Self { self.components.insert(name.into(), tpl); self }
        pub fn remove(&mut self, name: &str) -> Option<Arc<CompiledTemplate>> { self.components.remove(name) }
        pub fn get(&self, name: &str) -> Option<&Arc<CompiledTemplate>> { self.components.get(name) }
        pub fn len(&self) -> usize { self.components.len() }
        pub fn is_empty(&self) -> bool { self.components.is_empty() }
    }
}

#[derive(Clone, Default)]
pub struct TemplateCompiler {
    limits: VmLimits,
}
impl TemplateCompiler {
    crate::m! {
        pub fn new() -> Self { Self::default() }
        pub fn with_limits(mut self, limits: VmLimits) -> Self { self.limits = limits; self }
        pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> { self.compile_with_props(source, PropSchema::new()) }
        pub fn compile_with_props(&self, source: &str, prop_schema: PropSchema) -> Result<CompiledTemplate, TemplateError> {
            let (hash, split) = (compute_template_hash(source, &prop_schema), split_frontmatter(source)?);
            let (frontmatter, imports) = match split.frontmatter { Some(fm) if !fm.trim().is_empty() => { let s = compile_frontmatter(fm, &self.limits)?; let imps = s.imports.clone(); (Some(s), imps) } _ => (None, Vec::new()) };
            let scope_attr = has_scoped_style(split.body).then(|| derive_scope_attr(&hash));
            let ops = Parser::new(source, split.body_offset, self.limits.max_depth, scope_attr.as_deref(), &self.limits, false).nodes(None, &[], None)?;
            let estimated_size = ops.iter().map(|o| if let IrOp::StaticHtml(s) = o { s.len() } else { 32 }).sum::<usize>().max(64);
            Ok(CompiledTemplate { hash, scope_attr, frontmatter, prop_schema, imports, ops, estimated_size })
        }
    }
}

crate::m! {
    fn has_scoped_style(body: &str) -> bool { let (b, mut i) = (body.as_bytes(), 0); while i + 6 < b.len() { if b[i] == b'<' && body[i + 1..i + 6].eq_ignore_ascii_case("style") && is_raw_html_tag(&body[i + 1..i + 6]) && b.get(i + 6).is_some_and(|c| c.is_ascii_whitespace() || matches!(c, b'>' | b'/')) { let end = body[i + 6..].find('>').map_or(b.len(), |n| i + 6 + n); let hdr = &body[i + 6..end]; if !hdr.contains("is:global") && !hdr.contains("is:inline") { return true; } i = end; } i += 1; } false }
}

type InterpPart = (Option<String>, Option<(String, SourceSpan)>);
type ParsedAttrs = (Vec<(String, AttrVal, SourceSpan)>, bool);

enum AttrVal {
    Bool,
    Static(String),
    Expr(String, SourceSpan),
    Interp(Vec<InterpPart>),
}

struct Parser<'a> {
    src: &'a str,
    b: &'a [u8],
    i: usize,
    depth: usize,
    max_depth: usize,
    in_tpl: bool,
    foreign: usize,
    scope: Option<&'a str>,
    limits: &'a VmLimits,
    check_only: bool,
}

impl<'a> Parser<'a> {
    crate::m! {
        fn new(src: &'a str, i: usize, max_depth: usize, scope: Option<&'a str>, limits: &'a VmLimits, check_only: bool) -> Self { Self { src, b: src.as_bytes(), i, depth: 0, max_depth, in_tpl: false, foreign: 0, scope, limits, check_only } }
        fn sp(&self, off: usize) -> SourceSpan { SourceSpan::from_offset(self.src, off) }
        fn ws(&mut self) { while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() { self.i += 1; } }
        fn at(&self, s: &[u8]) -> bool { self.b[self.i..].starts_with(s) }
        fn take(&mut self, mut pred: impl FnMut(u8) -> bool) -> &'a str { let st = self.i; while self.i < self.b.len() && pred(self.b[self.i]) { self.i += 1; } &self.src[st..self.i] }
        fn push(ops: &mut Vec<IrOp>, s: &str) { if !s.is_empty() { if let Some(IrOp::StaticHtml(p)) = ops.last_mut() { p.push_str(s); } else { ops.push(IrOp::StaticHtml(s.to_owned())); } } }
        fn expr(&self, raw: &str, sp: SourceSpan) -> Result<CompiledScript, TemplateError> { if self.check_only { Ok(CompiledScript { toks: Vec::new(), imports: Vec::new() }) } else { compile_expression(raw, sp, self.limits) } }
        fn peek_kw(&self) -> Option<&'static str> { let r = self.src[self.i + 1..].trim_start(); ["#if", "#each", ":else if", ":else", "/if", "/each", "@html"].into_iter().find(|&kw| r.strip_prefix(kw).is_some_and(|rest| rest.bytes().next().is_none_or(|c| c.is_ascii_whitespace() || c == b'}'))) }
        fn dive<T>(&mut self, off: usize, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> { if self.depth >= self.max_depth { return Err(pe(format!("maximum template nesting depth ({}) exceeded", self.max_depth), self.sp(off))); } self.depth += 1; let r = f(self); self.depth -= 1; r }
        fn eat_close(&mut self, tag: &str) -> bool { let save = self.i; if !self.at(b"</") { return false; } self.i += 2; self.ws(); let name = self.take(|c| !c.is_ascii_whitespace() && c != b'>'); self.ws(); if self.b.get(self.i) == Some(&b'>') && name.eq_ignore_ascii_case(tag) { self.i += 1; true } else { self.i = save; false } }
        fn read_braced(&mut self) -> Result<(String, SourceSpan), TemplateError> { let open = self.i; self.i += 1; let (mut d, mut st, start) = (1usize, ScanState::Code, self.i); while self.i < self.b.len() { if let Some(n) = st.step(self.b, self.i) { self.i = n; continue; } match self.b[self.i] { b'{' => d += 1, b'}' => { d -= 1; if d == 0 { let raw = self.src[start..self.i].to_owned(); self.i += 1; return Ok((raw, self.sp(start))); } } _ => {} } self.i += 1; } Err(pe("unclosed `{` expression", self.sp(open))) }
        fn read_else_end(&mut self, end_kw: &str, open: usize) -> Result<Vec<IrOp>, TemplateError> { let else_ops = self.nodes(None, &[end_kw], None)?; if self.i >= self.b.len() || self.read_braced()?.0.trim() != end_kw { return Err(pe(format!("expected `{{{end_kw}}}`"), self.sp(open))); } Ok(else_ops) }
    }
    crate::m! {
        fn strip_kw<'b>(t: &'b str, kw: &str) -> Option<&'b str> { t.strip_prefix(kw).filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)) }
        fn interp_expr(&self, parts: Vec<InterpPart>, sp: SourceSpan) -> Result<CompiledScript, TemplateError> {
            let mut s = String::from("\"\"");
            for (lit, ex) in parts {
                if let Some(l) = lit { s.push_str(" + "); TemplateValue::String(l).write_json(&mut s); }
                if let Some((e, _)) = ex { s.push_str(" + ("); s.push_str(e.trim()); s.push_str("\n)"); }
            }
            self.expr(&s, sp)
        }
        fn emit_attrs(&self, attrs: Vec<(String, AttrVal, SourceSpan)>, ops: &mut Vec<IrOp>) -> Result<(), TemplateError> {
            for (n, v, sp) in attrs {
                let (unsafe_attr, san) = (is_event_handler_attr(&n) || is_srcdoc_attr(&n), attr_sanitizer(&n));
                match v {
                    AttrVal::Bool => Self::push(ops, &format!(" {n}")),
                    AttrVal::Static(s) => { let c = match san { AttrSanitizer::Plain => escape_attr(&s).into_owned(), AttrSanitizer::Url => escape_attr(sanitize_url_attr(&s).as_ref()).into_owned(), AttrSanitizer::Srcset => escape_attr(sanitize_srcset_attr(&s).as_ref()).into_owned() }; Self::push(ops, &format!(" {n}=\"{c}\"")); }
                    AttrVal::Expr(e, esp) => { if unsafe_attr { return Err(ce(format!("disallowed unsafe HTML attribute `{n}`"), esp)); } ops.push(IrOp::AttrExpr { name: n, expr: self.expr(e.trim(), esp)?, standalone: true, sanitizer: san }); }
                    AttrVal::Interp(parts) => {
                        if unsafe_attr { return Err(ce(format!("disallowed unsafe HTML attribute `{n}`"), sp)); }
                        Self::push(ops, &format!(" {n}=\""));
                        if san == AttrSanitizer::Url { ops.push(IrOp::AttrExpr { name: n, expr: self.interp_expr(parts, sp)?, standalone: false, sanitizer: san }); }
                        else { for (lit, ex) in parts { if let Some(l) = lit { Self::push(ops, &escape_attr(&l)); } else if let Some((e, esp)) = ex { ops.push(IrOp::AttrExpr { name: n.clone(), expr: self.expr(e.trim(), esp)?, standalone: false, sanitizer: san }); } } }
                        Self::push(ops, "\"");
                    }
                }
            }
            Ok(())
        }
    }

    fn nodes(
        &mut self,
        close_tag: Option<&str>,
        stop_kw: &[&str],
        mut slot_sink: Option<&mut HashMap<String, Vec<IrOp>>>,
    ) -> Result<Vec<IrOp>, TemplateError> {
        let mut ops = Vec::new();
        while self.i < self.b.len() {
            if self.at(b"</") {
                return if close_tag.is_some_and(|ct| self.eat_close(ct)) {
                    Ok(ops)
                } else {
                    Err(pe("unexpected closing tag", self.sp(self.i)))
                };
            }
            if self.b[self.i] == b'{' {
                if let Some(kw) = self.peek_kw() {
                    if stop_kw.contains(&kw) {
                        return Ok(ops);
                    }
                    if matches!(kw, ":else" | ":else if" | "/if" | "/each") {
                        return Err(pe(format!("unexpected `{{{kw}}}`"), self.sp(self.i)));
                    }
                }
                let tgt = slot_sink
                    .as_deref_mut()
                    .map_or(&mut ops, |m| m.entry(DEFAULT_SLOT.into()).or_default());
                self.braced(tgt)?;
            } else if self.at(b"<!--") {
                let st = self.i;
                let end = self.src[st + 4..]
                    .find("-->")
                    .ok_or_else(|| pe("unclosed HTML comment", self.sp(st)))?;
                self.i = st + end + 7;
            } else if self.at(b"<!") {
                let st = self.i;
                let end = self.src[st..]
                    .find('>')
                    .ok_or_else(|| pe("unclosed declaration", self.sp(st)))?;
                let tgt = slot_sink
                    .as_deref_mut()
                    .map_or(&mut ops, |m| m.entry(DEFAULT_SLOT.into()).or_default());
                Self::push(tgt, &self.src[st..=st + end]);
                self.i = st + end + 1;
            } else if self.b[self.i] == b'<'
                && self.b.get(self.i + 1).is_some_and(u8::is_ascii_alphabetic)
            {
                self.element(&mut ops, slot_sink.as_deref_mut())?;
            } else {
                let st = self.i;
                self.i += 1;
                let _ = self.take(|c| !matches!(c, b'<' | b'{'));
                let tgt = slot_sink
                    .as_deref_mut()
                    .map_or(&mut ops, |m| m.entry(DEFAULT_SLOT.into()).or_default());
                Self::push(tgt, &self.src[st..self.i]);
            }
        }
        if let Some(ct) = close_tag {
            return Err(pe(format!("unclosed `<{ct}>` element"), self.sp(self.i)));
        }
        Ok(ops)
    }

    fn braced(&mut self, ops: &mut Vec<IrOp>) -> Result<(), TemplateError> {
        let open = self.i;
        let (raw, sp) = self.read_braced()?;
        let t = raw.trim();
        if let Some(rest) = Self::strip_kw(t, "@html") {
            ops.push(IrOp::RawExpr {
                expr: self.expr(rest.trim(), sp)?,
                in_template: self.in_tpl,
            });
        } else if let Some(cond) = Self::strip_kw(t, "#if") {
            let (mut branches, mut cur, mut else_ops) =
                (Vec::new(), self.expr(cond.trim(), sp)?, Vec::new());
            self.dive(open, |p| {
                loop {
                    branches.push(ConditionalBranch {
                        condition: cur,
                        ops: p.nodes(None, &[":else if", ":else", "/if"], None)?,
                    });
                    if p.i >= p.b.len() {
                        return Err(pe("unclosed `{#if}` block", p.sp(open)));
                    }
                    let (tag, tsp) = p.read_braced()?;
                    match tag.trim() {
                        "/if" => return Ok(()),
                        ":else" => {
                            else_ops = p.read_else_end("/if", open)?;
                            return Ok(());
                        }
                        tt => {
                            cur = p.expr(
                                tt.strip_prefix(":else if")
                                    .ok_or_else(|| pe("expected `{:else}` or `{/if}`", tsp))?
                                    .trim(),
                                tsp,
                            )?
                        }
                    }
                }
            })?;
            ops.push(IrOp::Conditional { branches, else_ops });
        } else if let Some(rest) = Self::strip_kw(t, "#each") {
            let (iter_raw, bind) = rest
                .rsplit_once(" as ")
                .ok_or_else(|| pe("expected `as` in `{#each}`", sp))?;
            let mut parts = bind.split(',');
            let (item, index) = (
                parts.next().unwrap_or("").trim().to_owned(),
                parts.next().map(|s| s.trim().to_owned()),
            );
            if !valid_name(&item)
                || index
                    .as_deref()
                    .is_some_and(|i| !valid_name(i) || i == item.as_str())
                || parts.next().is_some()
            {
                return Err(pe("invalid `{#each}` binding", sp));
            }
            let iterable = self.expr(iter_raw.trim(), sp)?;
            let (mut body, mut else_ops) = (Vec::new(), Vec::new());
            self.dive(open, |p| {
                body = p.nodes(None, &[":else", "/each"], None)?;
                if p.i >= p.b.len() {
                    return Err(pe("unclosed `{#each}` block", p.sp(open)));
                }
                match p.read_braced()?.0.trim() {
                    "/each" => Ok(()),
                    ":else" => {
                        else_ops = p.read_else_end("/each", open)?;
                        Ok(())
                    }
                    _ => Err(pe("expected `{/each}`", p.sp(open))),
                }
            })?;
            ops.push(IrOp::Loop {
                iterable,
                item,
                index,
                span: sp,
                body,
                else_ops,
            });
        } else {
            ops.push(IrOp::TextExpr(self.expr(t, sp)?));
        }
        Ok(())
    }

    fn read_attrs(&mut self) -> Result<ParsedAttrs, TemplateError> {
        let mut out = Vec::new();
        loop {
            self.ws();
            if self.i >= self.b.len() {
                return Err(pe("unclosed start tag", self.sp(self.i)));
            }
            if self.at(b"/>") {
                self.i += 2;
                return Ok((out, true));
            }
            if self.b[self.i] == b'>' {
                self.i += 1;
                return Ok((out, false));
            }
            let asp = self.sp(self.i);
            let name = self
                .take(|c| !c.is_ascii_whitespace() && !matches!(c, b'=' | b'>' | b'/'))
                .to_owned();
            if !valid_name(&name) {
                return Err(pe(format!("invalid attribute `{name}`"), asp));
            }
            self.ws();
            let val = if self.b.get(self.i) == Some(&b'=') {
                self.i += 1;
                self.ws();
                match self.b.get(self.i).copied() {
                    Some(b'{') => {
                        let (e, esp) = self.read_braced()?;
                        AttrVal::Expr(e, esp)
                    }
                    Some(q @ (b'"' | b'\'')) => {
                        self.i += 1;
                        let (mut parts, mut cur, mut ok) = (Vec::new(), String::new(), false);
                        while self.i < self.b.len() {
                            if self.b[self.i] == q {
                                self.i += 1;
                                ok = true;
                                break;
                            }
                            if self.b[self.i] == b'{' {
                                if !cur.is_empty() {
                                    parts.push((Some(std::mem::take(&mut cur)), None));
                                }
                                parts.push((None, Some(self.read_braced()?)));
                            } else {
                                let ch = self.src[self.i..].chars().next().unwrap();
                                cur.push(ch);
                                self.i += ch.len_utf8();
                            }
                        }
                        if !ok {
                            return Err(pe("unclosed quoted attribute", asp));
                        }
                        if !cur.is_empty() {
                            parts.push((Some(cur), None));
                        }
                        if parts.is_empty() {
                            AttrVal::Static(String::new())
                        } else if parts.len() == 1 && parts[0].0.is_some() {
                            AttrVal::Static(parts.pop().unwrap().0.unwrap())
                        } else {
                            AttrVal::Interp(parts)
                        }
                    }
                    _ => AttrVal::Static(
                        self.take(|c| !c.is_ascii_whitespace() && !matches!(c, b'>' | b'/'))
                            .to_owned(),
                    ),
                }
            } else {
                AttrVal::Bool
            };
            out.push((name, val, asp));
        }
    }

    fn element(
        &mut self,
        ops: &mut Vec<IrOp>,
        slot_sink: Option<&mut HashMap<String, Vec<IrOp>>>,
    ) -> Result<(), TemplateError> {
        let open = self.i;
        self.i += 1;
        let tag = self
            .take(|c| !c.is_ascii_whitespace() && !matches!(c, b'>' | b'/'))
            .to_owned();
        if !valid_tag_name(&tag) {
            return Err(pe(format!("invalid tag `<{tag}>`"), self.sp(open)));
        }
        let (mut attrs, self_close) = self.read_attrs()?;

        if is_raw_html_tag(&tag) {
            let tgt = slot_sink.map_or(ops, |m| m.entry(DEFAULT_SLOT.into()).or_default());
            return self.raw_tag(&tag, attrs, self_close, open, tgt);
        }
        if tag.eq_ignore_ascii_case("slot") {
            let name = attrs
                .into_iter()
                .find_map(|(n, v, _)| {
                    (n == "name").then(|| match v {
                        AttrVal::Static(s) => s,
                        _ => String::new(),
                    })
                })
                .filter(|s| !s.is_empty());
            let fallback = if self_close {
                Vec::new()
            } else {
                self.dive(open, |p| p.nodes(Some(&tag), &[], None))?
            };
            slot_sink
                .map_or(ops, |m| m.entry(DEFAULT_SLOT.into()).or_default())
                .push(IrOp::SlotOutlet { name, fallback });
            return Ok(());
        }
        if is_component_tag(&tag) {
            let (mut props, mut client) = (Vec::new(), None);
            for (n, v, sp) in attrs {
                if let Some(dir) = parse_client_dir(&n, &v, sp)? {
                    if client.is_some() {
                        return Err(ce("duplicate `client:*` directive", sp));
                    }
                    client = Some(dir);
                    continue;
                }
                let value = match v {
                    AttrVal::Bool => PropArg::Static(TemplateValue::Bool(true)),
                    AttrVal::Static(s) => PropArg::Static(TemplateValue::String(s)),
                    AttrVal::Expr(e, esp) => PropArg::Expr(self.expr(e.trim(), esp)?),
                    AttrVal::Interp(parts) => PropArg::Expr(self.interp_expr(parts, sp)?),
                };
                props.push(PropBinding { name: n, value });
            }
            let mut slots = HashMap::new();
            if !self_close {
                self.dive(open, |p| p.nodes(Some(&tag), &[], Some(&mut slots)))?;
            }
            slot_sink
                .map_or(ops, |m| m.entry(DEFAULT_SLOT.into()).or_default())
                .push(IrOp::ComponentCall {
                    name: tag,
                    props,
                    slots,
                    client,
                });
            return Ok(());
        }

        let tgt = if let Some(sink) = slot_sink {
            let sname = attrs
                .iter()
                .position(|(n, _, _)| n == "slot")
                .map(|pos| match attrs.remove(pos).1 {
                    AttrVal::Static(s) if !s.is_empty() => s,
                    _ => DEFAULT_SLOT.to_owned(),
                })
                .unwrap_or_else(|| DEFAULT_SLOT.to_owned());
            sink.entry(sname).or_default()
        } else {
            ops
        };

        Self::push(tgt, &format!("<{tag}"));
        self.emit_attrs(attrs, tgt)?;
        if !is_meta_tag(&tag)
            && let Some(sc) = self.scope
        {
            Self::push(tgt, &format!(" {sc}"));
        }
        if self_close {
            if self.foreign > 0 {
                Self::push(tgt, " />");
            } else if is_void_tag(&tag) {
                Self::push(tgt, ">");
            } else {
                Self::push(tgt, &format!("></{tag}>"));
            }
            return Ok(());
        }
        Self::push(tgt, ">");
        if is_void_tag(&tag) {
            return Ok(());
        }
        let (prev_tpl, is_for) = (
            self.in_tpl,
            tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math"),
        );
        if tag.eq_ignore_ascii_case("template") {
            self.in_tpl = true;
        }
        if is_for {
            self.foreign += 1;
        }
        let res = self.dive(open, |p| p.nodes(Some(&tag), &[], None));
        self.in_tpl = prev_tpl;
        if is_for {
            self.foreign -= 1;
        }
        tgt.extend(res?);
        Self::push(tgt, &format!("</{tag}>"));
        Ok(())
    }

    fn raw_tag(
        &mut self,
        tag: &str,
        attrs: Vec<(String, AttrVal, SourceSpan)>,
        self_close: bool,
        open: usize,
        ops: &mut Vec<IrOp>,
    ) -> Result<(), TemplateError> {
        let is_style = tag.eq_ignore_ascii_case("style");
        let (mut is_global, mut is_inline, mut is_json, mut dir_expr, mut kept) =
            (false, false, false, None, Vec::new());
        for (n, v, sp) in attrs {
            if is_style && n == "is:global" {
                is_global = true;
            } else if is_style && n == "is:inline" {
                is_inline = true;
            } else if n == "set:text" || n == "set:json" {
                if is_style && n == "set:json" {
                    return Err(ce("`set:json` is not valid on `<style>`", sp));
                }
                if !is_style && n == "set:text" {
                    return Err(ce(
                        "dynamic `<script>` requires `type=\"application/json\"` with `set:json={...}`",
                        sp,
                    ));
                }
                match v {
                    AttrVal::Expr(e, esp) => dir_expr = Some((e, esp, sp)),
                    _ => {
                        return Err(ce(
                            format!("`{n}` requires a dynamic `{{...}}` expression"),
                            sp,
                        ));
                    }
                }
            } else {
                if !is_style
                    && n.eq_ignore_ascii_case("type")
                    && let AttrVal::Static(ref s) = v
                {
                    is_json = is_json_mime(s);
                }
                kept.push((n, v, sp));
            }
        }
        if !is_style
            && !is_json
            && let Some((_, _, sp)) = dir_expr
        {
            return Err(ce(
                "dynamic `<script>` expressions require `type=\"application/json\"`",
                sp,
            ));
        }
        let body = if self_close {
            String::new()
        } else {
            let (bst, close, mut j) = (self.i, format!("</{tag}"), self.i);
            let mut found = None;
            while j + close.len() < self.b.len() {
                if self.src[j..j + close.len()].eq_ignore_ascii_case(&close) {
                    let k = j + close.len() + self.src[j + close.len()..].len()
                        - self.src[j + close.len()..].trim_start().len();
                    if self.b.get(k) == Some(&b'>') {
                        found = Some((j, k + 1));
                        break;
                    }
                }
                j += 1;
            }
            let (end, after) =
                found.ok_or_else(|| pe(format!("unclosed `<{tag}>`"), self.sp(open)))?;
            self.i = after;
            self.src[bst..end].to_owned()
        };
        if let Some((_, _, sp)) = dir_expr
            && !body.trim().is_empty()
        {
            return Err(ce(
                format!("`<{tag}>` with `set:*` directive must have an empty body"),
                sp,
            ));
        }
        let mut buf = Vec::new();
        let tgt = if is_style { &mut buf } else { &mut *ops };
        Self::push(tgt, &format!("<{tag}"));
        self.emit_attrs(kept, tgt)?;
        Self::push(tgt, ">");
        let dedup = if let Some((e, esp, _)) = dir_expr {
            let sc = self.expr(e.trim(), esp)?;
            tgt.push(if is_style {
                IrOp::StyleExpr(sc)
            } else {
                IrOp::ScriptJsonExpr(sc)
            });
            None
        } else {
            let final_body = if is_style
                && !is_global
                && !is_inline
                && let Some(sc) = self.scope
            {
                scope_css(&body, sc)
            } else {
                body
            };
            if is_style {
                Self::push(tgt, &escape_style(&final_body));
            } else {
                Self::push(tgt, &final_body);
            }
            (!is_inline).then(|| blake3_hash(final_body.as_bytes()))
        };
        Self::push(tgt, &format!("</{tag}>"));
        if is_style {
            ops.push(IrOp::StyleBlock {
                dedup_id: dedup,
                ops: buf,
            });
        }
        Ok(())
    }
}

crate::m! {
    fn parse_client_dir(name: &str, val: &AttrVal, sp: SourceSpan) -> Result<Option<ClientDirective>, TemplateError> {
        let Some(kind) = name.strip_prefix("client:") else { return Ok(None); };
        Ok(Some(match kind {
            "load" => ClientDirective::Load,
            "idle" => ClientDirective::Idle,
            "visible" => ClientDirective::Visible,
            "media" => match val { AttrVal::Static(s) if !s.trim().is_empty() => ClientDirective::Media(s.clone().into()), _ => return Err(ce("`client:media` requires a non-empty string", sp)) },
            "only" => match val { AttrVal::Static(s) if !s.trim().is_empty() => ClientDirective::Only(Some(s.clone().into())), AttrVal::Bool => ClientDirective::Only(None), _ => return Err(ce("`client:only` requires a framework string", sp)) },
            _ => return Err(ce(format!("unknown client directive `{name}`"), sp)),
        }))
    }
}
