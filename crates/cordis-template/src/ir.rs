use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use cordis_integrity::{
  Blake3Hash, Blake3Hasher,
  codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, encode_postcard},
};
use cordis_ssr::TemplateValue;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashMap, HashSet},
  sync::Arc,
};
pub(crate) const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v5\0";
pub(crate) const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub const DEFAULT_MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub const MAX_EXEC_BUILD_DEPTH: usize = 64;
pub const MAX_EXPR_ARITY: usize = 1024;
pub const MAX_EXPR_STACK: usize = 2048;
pub const MAX_EXPR_NODES: usize = 65_536;
const MAX_EXPR_INSTRS: usize = MAX_EXPR_NODES * 4;
type StrSpan = (u32, u32);
type OpRange = (u32, u32);
type WriteCtx = Option<EscapeContext>;
type InlineSummary = (bool, bool, bool, usize);
#[inline(always)]
fn check_max(cond: bool, msg: impl FnOnce() -> String) -> Result<(), TemplateError> {
  if cond { Ok(()) } else { Err(TemplateError::Codec(msg())) }
}
#[inline]
fn checked_u32(val: usize, what: &'static str) -> Result<u32, TemplateError> {
  u32::try_from(val).map_err(|_| TemplateError::Codec(format!("{what} count {val} exceeds u32::MAX")))
}
#[inline]
fn push_table<T>(v: &mut Vec<T>, item: T, what: &'static str) -> Result<u32, TemplateError> {
  let idx = checked_u32(v.len(), what)?;
  (v.push(item), Ok(idx)).1
}
#[cold]
#[inline(never)]
fn depth_err(limit: usize) -> TemplateError {
  TemplateError::vm(VmErrorKind::DepthExceeded { limit }, SourceSpan::default())
}
pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;
pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;
pub(crate) type HostSliceFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub(crate) type HostRefFn = Arc<dyn Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub type HostPostcardFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;
#[derive(Clone)]
pub enum HostEntry {
  Slice(HostSliceFn),
  Ref(HostRefFn),
  Postcard { func: HostPostcardFn, max_payload_bytes: usize },
}
pub type HostRegistry = HashMap<String, HostEntry>;
pub(crate) type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
  pub max_fuel: u64,
  pub max_depth: usize,
  pub max_loop_iterations: usize,
  pub max_allocations: usize,
}
impl Default for VmLimits {
  fn default() -> Self {
    Self { max_fuel: 100_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 65_536 }
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
  pub name: String,
  pub path: String,
  pub span: SourceSpan,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinOp {
  Or,
  And,
  Eq,
  Ne,
  Lt,
  Le,
  Gt,
  Ge,
  Add,
  Sub,
  Mul,
  Div,
  Mod,
}
pub type Expr = ExprNode;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ExprId(pub u32);
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ExprNode {
  Literal(TemplateValue),
  Local(u32),
  Var(String),
  PropsMap,
  PropField(String),
  PropIndex(ExprId),
  Field(ExprId, String),
  Index(ExprId, ExprId),
  Not(ExprId),
  Neg(ExprId),
  Binary { op: BinOp, left: ExprId, right: ExprId },
  Ternary { cond: ExprId, then_expr: ExprId, else_expr: ExprId },
  Call { name: String, args: Vec<ExprId> },
  List(Vec<ExprId>),
  CspNonce,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Frontmatter {
  pub imports: Vec<TemplateImport>,
  pub bindings: Vec<(u32, ExprId, SourceSpan)>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EscapeContext {
  Text,
  AttrQuoted,
  AttrUnquoted,
  UrlAttr,
  SrcsetAttr,
  StyleAttr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SanitizedAttrKind {
  Url,
  Srcset,
  Style,
}
impl SanitizedAttrKind {
  #[inline]
  pub(crate) const fn from_attr_kind(kind: cordis_ssr::AttrKind) -> Option<(Self, EscapeContext)> {
    match kind {
      cordis_ssr::AttrKind::Url => Some((Self::Url, EscapeContext::UrlAttr)),
      cordis_ssr::AttrKind::Srcset => Some((Self::Srcset, EscapeContext::SrcsetAttr)),
      cordis_ssr::AttrKind::Style => Some((Self::Style, EscapeContext::StyleAttr)),
      _ => None,
    }
  }
  #[inline]
  pub(crate) const fn from_escape_context(ctx: EscapeContext) -> Option<Self> {
    match ctx {
      EscapeContext::UrlAttr => Some(Self::Url),
      EscapeContext::SrcsetAttr => Some(Self::Srcset),
      EscapeContext::StyleAttr => Some(Self::Style),
      _ => None,
    }
  }
  #[inline]
  pub(crate) fn visit<E>(self, val: &str, emit: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    match self {
      Self::Url => cordis_ssr::visit_sanitized_url_attr(val, emit),
      Self::Srcset => cordis_ssr::visit_sanitized_srcset_attr(val, emit),
      Self::Style => cordis_ssr::visit_sanitized_style_attr(val, emit),
    }
  }
  #[inline]
  pub(crate) fn write_escaped(self, val: &str, out: &mut String) {
    let _ = self.visit(val, &mut |seg| (cordis_ssr::write_escaped_attr(seg, out), Ok::<(), std::convert::Infallible>(())).1);
  }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
  Static(TemplateValue),
  Expr { expr: ExprId, span: SourceSpan },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
  StaticHtml(String),
  TextExpr { expr: ExprId, span: SourceSpan, context: EscapeContext },
  RawExpr { expr: ExprId, span: SourceSpan },
  SanitizedAttr { kind: SanitizedAttrKind, parts: Vec<IrOp>, span: SourceSpan },
  GuardedAttr { prefix: String, quote: char, parts: Vec<IrOp>, span: SourceSpan },
  Conditional { branches: Vec<(ExprId, SourceSpan, Vec<IrOp>)>, else_ops: Vec<IrOp> },
  Loop { iterable: ExprId, item_slot: u32, index_slot: Option<u32>, span: SourceSpan, body: Vec<IrOp>, else_ops: Vec<IrOp> },
  SlotOutlet { name: Option<String>, fallback: Vec<IrOp> },
  ComponentCall { name: String, props: Vec<(String, PropArg)>, slots: BTreeMap<String, Vec<IrOp>> },
  CspNonceAttr,
}
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub(crate) enum ExprInstr {
  PushInt(i64),
  PushFloat(f64),
  PushBool(bool),
  PushNull,
  PushStr(StrSpan),
  PushConst(u32),
  LoadLocal(u32),
  LoadLocalField(u32, StrSpan),
  LoadPropField(u32, bool),
  LoadPropsMap,
  Field(StrSpan),
  Index,
  PropIndex,
  Not,
  Neg,
  Bin(BinOp),
  BinIntImm(BinOp, i32),
  CheckHost(StrSpan),
  Call(StrSpan, u32),
  MakeList(u32),
  JumpIfFalse(u32),
  ShortCircuit(bool, u32),
  Jump(u32),
  BranchGuard(u32, u16),
  OobErr(u32),
  StackOverflowErr,
  LoadCspNonce,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BlockBatch {
  pub static_fuel: u32,
  pub static_bytes: u32,
  pub max_depth: u16,
  pub straight_line: bool,
}
impl BlockBatch {
  fn add(&mut self, fuel: u32, bytes: u32, depth: u16) {
    (self.static_fuel, self.static_bytes, self.max_depth) = (self.static_fuel.saturating_add(fuel), self.static_bytes.saturating_add(bytes), self.max_depth.max(depth));
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum SimpleRef {
  Local(u32),
  LocalField(u32, StrSpan),
  PropField(u32, bool),
}
impl SimpleRef {
  fn fuel_and_depth(self) -> (u32, u16) {
    if matches!(self, Self::Local(_) | Self::PropField(_, false)) { (2, 1) } else { (3, 2) }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ExecOp {
  StaticHtml(StrSpan),
  WriteLocalField { slot: u32, field: StrSpan, ctx: WriteCtx, span: u32 },
  WriteRef { target: SimpleRef, ctx: WriteCtx, span: u32 },
  WriteLocalAddInt { slot: u32, imm: i32, fallback_prog: u32, ctx: WriteCtx, span: u32 },
  WriteLocalFieldTernary(u32),
  WriteExpr { prog_idx: u32, ctx: WriteCtx, span: u32 },
  BatchRun(u32),
  Cond(u32),
  Loop(u32),
  SanitizedAttr(u32),
  GuardedAttr(u32),
  SlotOutlet(u32),
  ComponentCall(u32),
  CspNonceAttr,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum GuardedTarget {
  Ref(SimpleRef),
  Parts(OpRange),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) enum FastPropArg {
  Static(TemplateValue),
  Ref { target: SimpleRef, span: u32 },
  Expr { prog_idx: u32, span: u32 },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ComponentExec {
  pub name: StrSpan,
  pub props: Vec<(StrSpan, FastPropArg)>,
  pub prop_order: Option<Box<[u32]>>,
  pub slots: Vec<(StrSpan, OpRange, BlockBatch)>,
  pub has_dup_props: bool,
  pub has_props_key: bool,
}
type ExprProg = (OpRange, u32, u16, u16);
type TernaryFieldExec = (u32, StrSpan, u32, u32, StrSpan, StrSpan, bool, WriteCtx, u32);
type CondExec = (Vec<(u32, u32, OpRange)>, OpRange, u32);
type LoopExec = (u32, u32, Option<u32>, u32, OpRange, OpRange, u32, BlockBatch);
type SanitizedExec = (SanitizedAttrKind, OpRange, u32);
type GuardedExec = (StrSpan, char, GuardedTarget, u32);
type SlotExec = (Option<StrSpan>, OpRange);
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ExecProgram {
  pool: String,
  pub prop_names: Vec<StrSpan>,
  consts: Vec<TemplateValue>,
  spans: Vec<SourceSpan>,
  ops: Vec<ExecOp>,
  expr_instrs: Vec<ExprInstr>,
  expr_progs: Vec<ExprProg>,
  pub fm_bindings: Vec<(u32, u32, u32)>,
  pub root_range: OpRange,
  pub root_batch: BlockBatch,
  pub max_slots: u32,
  pub single_use_slots: bool,
  pub ternaries: Vec<TernaryFieldExec>,
  pub batches: Vec<(OpRange, BlockBatch)>,
  pub conds: Vec<CondExec>,
  pub loops: Vec<LoopExec>,
  pub sanitized: Vec<SanitizedExec>,
  pub guarded: Vec<GuardedExec>,
  pub slots: Vec<SlotExec>,
  pub components: Vec<ComponentExec>,
}
impl ExecProgram {
  #[inline(always)]
  pub(crate) fn pool_str(&self, (off, len): StrSpan) -> &str {
    &self.pool[off as usize..off as usize + len as usize]
  }
  #[inline]
  pub(crate) fn prop_name(&self, prop_id: u32) -> &str {
    self.pool_str(self.prop_names[prop_id as usize])
  }
  #[inline]
  pub(crate) fn const_val(&self, idx: u32) -> &TemplateValue {
    &self.consts[idx as usize]
  }
  #[inline]
  pub(crate) fn span(&self, idx: u32) -> SourceSpan {
    if idx == 0 { SourceSpan::default() } else { self.spans.get(idx as usize - 1).copied().unwrap_or_default() }
  }
  #[inline(always)]
  pub(crate) fn ops_slice(&self, (start, end): OpRange) -> &[ExecOp] {
    &self.ops[start as usize..end as usize]
  }
  #[inline]
  pub(crate) fn expr_prog(&self, idx: u32) -> (&[ExprInstr], u32, u16, u16) {
    let (r, f, d, s) = self.expr_progs[idx as usize];
    (&self.expr_instrs[r.0 as usize..r.1 as usize], f, d, s)
  }
  pub(crate) fn fill_call_maps(&self, comp: &ComponentExec, callee: &Self, pbuf: &mut [u8], sbuf: &mut [u8]) -> (u8, u8) {
    fn fill_map<'a, S, T>(src: &'a [S], dst: &'a [T], out: &mut [u8], src_key: impl Fn(&'a S) -> &'a str, dst_key: impl Fn(&'a T) -> &'a str) -> u8 {
      if src.len() > 8 {
        let map: HashMap<&str, u8> = src.iter().enumerate().map(|(i, s)| (src_key(s), i as u8)).collect();
        for (d, t) in out.iter_mut().zip(dst) {
          if let Some(&i) = map.get(dst_key(t)) {
            *d = i;
          }
        }
      } else {
        for (d, t) in out.iter_mut().zip(dst) {
          let k = dst_key(t);
          if let Some(i) = src.iter().position(|s| {
            let sk = src_key(s);
            sk.len() == k.len() && sk == k
          }) {
            *d = i as u8;
          }
        }
      }
      dst.len() as u8
    }
    let plen = if !comp.has_dup_props && !comp.has_props_key && comp.props.len() > 1 && comp.props.len() < u8::MAX as usize && !callee.prop_names.is_empty() && callee.prop_names.len() <= pbuf.len() {
      fill_map(&comp.props, &callee.prop_names, pbuf, |&(k, _)| self.pool_str(k), |&n| callee.pool_str(n))
    } else {
      0
    };
    let slen = if !comp.slots.is_empty() && comp.slots.len() < u8::MAX as usize && !callee.slots.is_empty() && callee.slots.len() <= sbuf.len() {
      fill_map(&comp.slots, &callee.slots, sbuf, |cs| self.pool_str(cs.0), |&(n, _)| n.map_or(DEFAULT_SLOT, |s| callee.pool_str(s)))
    } else {
      0
    };
    (plen, slen)
  }
  fn build(frontmatter: Option<&Frontmatter>, exprs: &[ExprNode], root_ops: &[IrOp], fm_slots: u32, est_pool: usize) -> Result<Self, TemplateError> {
    let mut prog = Self { pool: String::with_capacity(est_pool), max_slots: fm_slots, ..Self::default() };
    let mut prop_idx: Option<HashMap<String, u32>> = None;
    if let Some(fm) = frontmatter {
      prog.fm_bindings = fm.bindings.iter().map(|&(slot, expr, sp)| Ok((slot, prog.compile_expr(exprs, expr, &mut prop_idx)?, prog.push_span(sp)?))).collect::<Result<_, TemplateError>>()?;
    }
    let (range, _, batch) = prog.emit_block(exprs, root_ops, 0, &mut prop_idx)?;
    (prog.root_range, prog.root_batch) = (range, batch);
    prog.single_use_slots = if !prog.loops.is_empty() {
      false
    } else if prog.slots.len() <= 1 {
      true
    } else {
      let mut seen = HashSet::with_capacity(prog.slots.len());
      prog.slots.iter().all(|s| seen.insert(s.0.map_or(DEFAULT_SLOT, |n| prog.pool_str(n))))
    };
    Ok(prog)
  }
  fn intern_prop(&mut self, name: &str, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<u32, TemplateError> {
    if let Some(&idx) = prop_idx.as_ref().and_then(|m| m.get(name)) {
      return Ok(idx);
    }
    if prop_idx.is_none()
      && let Some(idx) = self.prop_names.iter().position(|&s| s.1 as usize == name.len() && self.pool_str(s) == name)
    {
      return Ok(idx as u32);
    }
    let entry = self.push_pool(name)?;
    let idx = push_table(&mut self.prop_names, entry, "prop name")?;
    if let Some(map) = prop_idx.as_mut() {
      map.insert(name.to_owned(), idx);
    } else if self.prop_names.len() > 8 {
      *prop_idx = Some(self.prop_names.iter().enumerate().map(|(i, &s)| (self.pool_str(s).to_owned(), i as u32)).collect());
    }
    Ok(idx)
  }
  fn push_pool(&mut self, s: &str) -> Result<StrSpan, TemplateError> {
    let (off, len) = (checked_u32(self.pool.len(), "string pool offset")?, checked_u32(s.len(), "string pool entry")?);
    let _ = off.checked_add(len).ok_or_else(|| TemplateError::Codec("string pool length exceeds u32::MAX".into()))?;
    (self.pool.push_str(s), Ok((off, len))).1
  }
  fn push_span(&mut self, sp: SourceSpan) -> Result<u32, TemplateError> {
    if sp == SourceSpan::default() { Ok(0) } else { push_table(&mut self.spans, sp, "span table").map(|i| i + 1) }
  }
  fn try_lower_simple_ref(&mut self, exprs: &[ExprNode], expr: ExprId, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<Option<SimpleRef>, TemplateError> {
    Ok(match exprs.get(expr.0 as usize) {
      Some(ExprNode::Local(slot)) => Some(SimpleRef::Local(*slot)),
      Some(ExprNode::Var(name)) => Some(SimpleRef::PropField(self.intern_prop(name, prop_idx)?, false)),
      Some(ExprNode::PropField(field)) => Some(SimpleRef::PropField(self.intern_prop(field, prop_idx)?, true)),
      Some(ExprNode::Field(base, field)) if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) => Some(SimpleRef::LocalField(*slot, self.push_pool(field)?)),
      _ => None,
    })
  }
  fn pre_render_literal(&mut self, val: &TemplateValue, ctx: WriteCtx) -> Result<Option<StrSpan>, TemplateError> {
    let quote = ctx == Some(EscapeContext::AttrUnquoted);
    if matches!(val, TemplateValue::Null) && !quote {
      return Ok(Some((0, 0)));
    }
    let mut tmp = if quote { "\"".to_owned() } else { String::new() };
    match (val, ctx) {
      (TemplateValue::Null, _) => {}
      (TemplateValue::Bool(b), _) => tmp.push_str(if *b { "true" } else { "false" }),
      (TemplateValue::Int(n), _) => crate::eval::push_i64_str(&mut tmp, *n),
      (TemplateValue::String(s), None) => tmp.push_str(s),
      (TemplateValue::String(s), Some(EscapeContext::Text)) => cordis_ssr::write_escaped_text(s, &mut tmp),
      (TemplateValue::String(s), Some(EscapeContext::AttrQuoted | EscapeContext::AttrUnquoted)) => cordis_ssr::write_escaped_attr(s, &mut tmp),
      _ => return Ok(None),
    }
    quote.then(|| tmp.push('"'));
    self.push_pool(&tmp).map(Some)
  }
  fn compile_expr(&mut self, exprs: &[ExprNode], root: ExprId, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<u32, TemplateError> {
    struct B<'a> {
      exprs: &'a [ExprNode],
      prog: &'a mut ExecProgram,
      prop_idx: &'a mut Option<HashMap<String, u32>>,
      instrs: Vec<ExprInstr>,
      cur: usize,
      max: usize,
      over: bool,
    }
    impl B<'_> {
      fn pc(&self) -> Result<u32, TemplateError> {
        checked_u32(self.instrs.len(), "expression instruction")
      }
      fn adj(&mut self, add: isize) {
        match self.cur.checked_add_signed(add) {
          Some(n) if n <= MAX_EXPR_STACK => (self.cur, self.max) = (n, self.max.max(n)),
          _ => self.over = true,
        }
      }
      fn leaf(&mut self, i: ExprInstr, d: u16) -> Result<(u32, u16), TemplateError> {
        ((self.adj(1), self.instrs.push(i)), Ok((1, d))).1
      }
      fn seq(&mut self, items: &[ExprId], d: u16) -> Result<(u32, u16), TemplateError> {
        items.iter().try_fold((0u32, d), |(fuel, md), &item| if self.over { Ok((1, d)) } else { self.emit(item, d).map(|(f, id_d)| (fuel.saturating_add(f), md.max(id_d))) })
      }
      fn guarded(&mut self, f: impl FnOnce(&mut Self) -> Result<(u32, u16), TemplateError>) -> Result<(), TemplateError> {
        let p = self.instrs.len();
        self.instrs.push(ExprInstr::BranchGuard(0, 0));
        let (fuel, md) = f(self)?;
        (self.instrs[p] = ExprInstr::BranchGuard(fuel, md), Ok(())).1
      }
      fn emit(&mut self, id: ExprId, depth: u16) -> Result<(u32, u16), TemplateError> {
        let d = depth.saturating_add(1);
        (usize::from(d) <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
        if self.over {
          return Ok((1, d));
        }
        check_max(self.prog.expr_instrs.len().saturating_add(self.instrs.len()) < MAX_EXPR_INSTRS, || format!("compiled expression bytecode exceeds maximum of {MAX_EXPR_INSTRS} instructions"))?;
        let Some(node) = self.exprs.get(id.0 as usize) else { return self.leaf(ExprInstr::OobErr(id.0), d) };
        match node {
          ExprNode::Literal(v) => {
            let instr = match v {
              TemplateValue::Null => ExprInstr::PushNull,
              TemplateValue::Bool(b) => ExprInstr::PushBool(*b),
              TemplateValue::Int(n) => ExprInstr::PushInt(*n),
              TemplateValue::Float(f) => ExprInstr::PushFloat(*f),
              TemplateValue::String(s) => ExprInstr::PushStr(self.prog.push_pool(s)?),
              other => ExprInstr::PushConst(push_table(&mut self.prog.consts, other.clone(), "constant pool")?),
            };
            self.leaf(instr, d)
          }
          ExprNode::Local(slot) => self.leaf(ExprInstr::LoadLocal(*slot), d),
          ExprNode::Var(name) | ExprNode::PropField(name) => {
            let pid = self.prog.intern_prop(name, self.prop_idx)?;
            self.leaf(ExprInstr::LoadPropField(pid, matches!(node, ExprNode::PropField(_))), d)
          }
          ExprNode::PropsMap => self.leaf(ExprInstr::LoadPropsMap, d),
          ExprNode::CspNonce => self.leaf(ExprInstr::LoadCspNonce, d),
          ExprNode::PropIndex(a) | ExprNode::Not(a) | ExprNode::Neg(a) => {
            let (f, md) = self.emit(*a, d)?;
            self.instrs.push(match node {
              ExprNode::PropIndex(_) => ExprInstr::PropIndex,
              ExprNode::Not(_) => ExprInstr::Not,
              _ => ExprInstr::Neg,
            });
            Ok((f.saturating_add(1), md.max(d)))
          }
          ExprNode::Field(base, field) => {
            let fspan = self.prog.push_pool(field)?;
            if let Some(ExprNode::Local(slot)) = self.exprs.get(base.0 as usize) {
              self.leaf(ExprInstr::LoadLocalField(*slot, fspan), d).map(|_| (2, d.saturating_add(1)))
            } else {
              let (bf, bd) = self.emit(*base, d)?;
              (self.instrs.push(ExprInstr::Field(fspan)), Ok((bf.saturating_add(1), bd.max(d)))).1
            }
          }
          ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
            let ((lf, ld), sc_pos) = (self.emit(*left, d)?, self.instrs.len());
            self.instrs.push(ExprInstr::ShortCircuit(*op == BinOp::Or, 0));
            self.adj(-1);
            self.guarded(|b| b.emit(*right, d))?;
            self.instrs[sc_pos] = ExprInstr::ShortCircuit(*op == BinOp::Or, self.pc()?);
            Ok((lf.saturating_add(1), ld.max(d)))
          }
          ExprNode::Binary { op, left, right }
            if let Some(ExprNode::Literal(TemplateValue::Int(rhs))) = self.exprs.get(right.0 as usize)
              && let Ok(imm) = i32::try_from(*rhs) =>
          {
            let rd = d.saturating_add(1);
            (usize::from(rd) <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
            let (lf, ld) = self.emit(*left, d)?;
            (self.instrs.push(ExprInstr::BinIntImm(*op, imm)), Ok((lf.saturating_add(2), ld.max(rd)))).1
          }
          ExprNode::Index(left, right) | ExprNode::Binary { left, right, .. } => {
            let ((lf, ld), (rf, rd)) = (self.emit(*left, d)?, self.emit(*right, d)?);
            self.adj(-1);
            self.instrs.push(if let ExprNode::Binary { op, .. } = node { ExprInstr::Bin(*op) } else { ExprInstr::Index });
            Ok((lf.saturating_add(rf).saturating_add(1), ld.max(rd).max(d)))
          }
          ExprNode::Ternary { cond, then_expr, else_expr } => {
            let ((cf, cd), jif_pos) = (self.emit(*cond, d)?, self.instrs.len());
            self.adj(-1);
            self.instrs.push(ExprInstr::JumpIfFalse(0));
            let saved = self.cur;
            self.guarded(|b| b.emit(*then_expr, d))?;
            let jmp_pos = self.instrs.len();
            self.instrs.push(ExprInstr::Jump(0));
            self.instrs[jif_pos] = ExprInstr::JumpIfFalse(self.pc()?);
            self.cur = saved;
            self.guarded(|b| b.emit(*else_expr, d))?;
            self.instrs[jmp_pos] = ExprInstr::Jump(self.pc()?);
            Ok((cf.saturating_add(1), cd.max(d)))
          }
          ExprNode::Call { name, args } => {
            let nspan = self.prog.push_pool(name)?;
            self.instrs.push(ExprInstr::CheckHost(nspan));
            if args.is_empty() {
              return self.leaf(ExprInstr::Call(nspan, 0), d);
            }
            ((self.guarded(|b| b.seq(args, d))?, self.adj(-(args.len() as isize - 1)), self.instrs.push(ExprInstr::Call(nspan, checked_u32(args.len(), "call argument")?))), Ok((1, d))).1
          }
          ExprNode::List(items) => {
            let (f, md) = self.seq(items, d)?;
            self.adj(if items.is_empty() { 1 } else { -(items.len() as isize - 1) });
            self.instrs.push(ExprInstr::MakeList(checked_u32(items.len(), "list item")?));
            Ok((f.saturating_add(1), md))
          }
        }
      }
    }
    let mut b = B { exprs, prog: self, prop_idx, instrs: Vec::with_capacity(8), cur: 0, max: 0, over: false };
    let (static_fuel, max_depth) = b.emit(root, 0)?;
    let (instrs, static_fuel, max_depth, max_stack) =
      if b.over || b.max > MAX_EXPR_STACK { (vec![ExprInstr::StackOverflowErr], 1, 1, 1) } else { (b.instrs, static_fuel, max_depth, b.max.max(1) as u16) };
    let start = checked_u32(self.expr_instrs.len(), "expression instruction")?;
    self.expr_instrs.extend(instrs);
    push_table(&mut self.expr_progs, ((start, checked_u32(self.expr_instrs.len(), "expression instruction")?), static_fuel, max_depth, max_stack), "expression program")
  }
  fn lower_write(&mut self, exprs: &[ExprNode], expr: ExprId, ctx: WriteCtx, span: u32, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<ExecOp, TemplateError> {
    if let Some(target) = self.try_lower_simple_ref(exprs, expr, prop_idx)? {
      return Ok(match target {
        SimpleRef::LocalField(slot, field) => ExecOp::WriteLocalField { slot, field, ctx, span },
        other => ExecOp::WriteRef { target: other, ctx, span },
      });
    }
    match exprs.get(expr.0 as usize) {
      Some(ExprNode::Binary { op: BinOp::Add, left, right })
        if let (Some(ExprNode::Local(slot)), Some(ExprNode::Literal(TemplateValue::Int(n)))) = (exprs.get(left.0 as usize), exprs.get(right.0 as usize))
          && let Ok(imm) = i32::try_from(*n) =>
      {
        Ok(ExecOp::WriteLocalAddInt { slot: *slot, imm, fallback_prog: self.compile_expr(exprs, expr, prop_idx)?, ctx, span })
      }
      Some(ExprNode::Ternary { cond, then_expr, else_expr })
        if let Some(ExprNode::Field(base, field)) = exprs.get(cond.0 as usize)
          && let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize)
          && let (Some(ExprNode::Literal(tv)), Some(ExprNode::Literal(ev))) = (exprs.get(then_expr.0 as usize), exprs.get(else_expr.0 as usize)) =>
      {
        let field = self.push_pool(field)?;
        let pre = self.pre_render_literal(tv, ctx)?.and_then(|ts| self.pre_render_literal(ev, ctx).transpose().map(|r| r.map(|es| (ts, es)))).transpose()?;
        let (then_str, else_str, has_pre) = pre.map_or(((0, 0), (0, 0), false), |(ts, es)| (ts, es, true));
        let (then_prog, else_prog) = (self.compile_expr(exprs, *then_expr, prop_idx)?, self.compile_expr(exprs, *else_expr, prop_idx)?);
        Ok(ExecOp::WriteLocalFieldTernary(push_table(&mut self.ternaries, (*slot, field, then_prog, else_prog, then_str, else_str, has_pre, ctx, span), "ternary op")?))
      }
      _ => Ok(ExecOp::WriteExpr { prog_idx: self.compile_expr(exprs, expr, prop_idx)?, ctx, span }),
    }
  }
  fn straight_line_op_cost(&self, op: &ExecOp) -> Option<(u32, u32, u16)> {
    match *op {
      ExecOp::StaticHtml(span) => Some((1, span.1, 0)),
      ExecOp::CspNonceAttr => Some((1, 0, 0)),
      ExecOp::WriteLocalField { .. } => Some((3, 0, 2)),
      ExecOp::WriteRef { target, .. } => Some((target.fuel_and_depth().0, 0, target.fuel_and_depth().1)),
      ExecOp::WriteLocalAddInt { .. } => Some((4, 0, 2)),
      ExecOp::WriteLocalFieldTernary(_) => Some((5, 0, 2)),
      ExecOp::WriteExpr { prog_idx, .. } => Some((self.expr_progs[prog_idx as usize].1.saturating_add(1), 0, self.expr_progs[prog_idx as usize].2)),
      ExecOp::GuardedAttr(idx) if let GuardedTarget::Ref(r) = self.guarded[idx as usize].2 => Some((r.fuel_and_depth().0, 0, r.fuel_and_depth().1)),
      _ => None,
    }
  }
  fn batch_segments(&mut self, ops: Vec<ExecOp>) -> Result<Vec<ExecOp>, TemplateError> {
    let (mut out, mut i) = (Vec::with_capacity(ops.len()), 0usize);
    while i < ops.len() {
      let (mut seg, start) = (BlockBatch { straight_line: true, ..Default::default() }, i);
      while let Some((f, b, d)) = ops.get(i).and_then(|op| self.straight_line_op_cost(op)) {
        seg.add(f, b, d);
        i += 1;
      }
      if i - start >= 2 {
        let s = checked_u32(self.ops.len(), "exec op")?;
        self.ops.extend_from_slice(&ops[start..i]);
        out.push(ExecOp::BatchRun(push_table(&mut self.batches, ((s, checked_u32(self.ops.len(), "exec op")?), seg), "batch segment")?));
      } else if i > start {
        out.push(ops[start]);
      }
      ops.get(i).into_iter().for_each(|&op| (out.push(op), i += 1).1);
    }
    Ok(out)
  }
  fn emit_block(&mut self, exprs: &[ExprNode], ir_ops: &[IrOp], depth: usize, prop_idx: &mut Option<HashMap<String, u32>>) -> Result<(OpRange, u32, BlockBatch), TemplateError> {
    (depth <= MAX_EXEC_BUILD_DEPTH).then_some(()).ok_or_else(|| depth_err(MAX_EXEC_BUILD_DEPTH))?;
    let (mut local_ops, mut est_bytes, mut batch) = (Vec::with_capacity(ir_ops.len()), 0u32, BlockBatch { straight_line: true, ..Default::default() });
    for op in ir_ops {
      let eop = match op {
        IrOp::StaticHtml(h) => {
          let span = self.push_pool(h)?;
          (est_bytes = est_bytes.saturating_add(span.1), batch.add(1, span.1, 0), ExecOp::StaticHtml(span)).2
        }
        IrOp::CspNonceAttr => (est_bytes = est_bytes.saturating_add(40), batch.add(1, 0, 0), ExecOp::CspNonceAttr).2,
        IrOp::TextExpr { expr, span, .. } | IrOp::RawExpr { expr, span } => {
          let (ctx, sp) = (if let IrOp::TextExpr { context, .. } = op { Some(*context) } else { None }, self.push_span(*span)?);
          let e = self.lower_write(exprs, *expr, ctx, sp, prop_idx)?;
          est_bytes = est_bytes.saturating_add(match e {
            ExecOp::WriteLocalAddInt { .. } => 6,
            ExecOp::WriteLocalFieldTernary(idx) if self.ternaries[idx as usize].6 => self.ternaries[idx as usize].4.1.max(self.ternaries[idx as usize].5.1),
            _ if ctx == Some(EscapeContext::SrcsetAttr) => 84,
            _ if ctx == Some(EscapeContext::UrlAttr) => 36,
            _ => 18,
          });
          let (f, b, d) = self.straight_line_op_cost(&e).unwrap_or((1, 0, 0));
          (batch.add(f, b, d), e).1
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          (batch.straight_line, est_bytes) = (false, est_bytes.saturating_add(32));
          let (sp, (parts, _, _)) = (self.push_span(*span)?, self.emit_block(exprs, parts, depth + 1, prop_idx)?);
          ExecOp::SanitizedAttr(push_table(&mut self.sanitized, (*kind, parts, sp), "sanitized attr")?)
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          est_bytes = est_bytes.saturating_add(u32::try_from(prefix.len()).unwrap_or(u32::MAX)).saturating_add(14);
          let pq = self.push_pool(&format!("{prefix}{quote}"))?;
          let (target, sp) = if let [IrOp::TextExpr { expr, span: esp, .. }] = parts.as_slice()
            && let Some(r) = self.try_lower_simple_ref(exprs, *expr, prop_idx)?
          {
            let (f, md) = r.fuel_and_depth();
            (batch.add(f, 0, md), (GuardedTarget::Ref(r), self.push_span(*esp)?)).1
          } else {
            (batch.straight_line = false, (GuardedTarget::Parts(self.emit_block(exprs, parts, depth + 1, prop_idx)?.0), self.push_span(*span)?)).1
          };
          ExecOp::GuardedAttr(push_table(&mut self.guarded, (pq, *quote, target, sp), "guarded attr")?)
        }
        IrOp::Conditional { branches, else_ops } => {
          batch.straight_line = false;
          let default_span = branches.first().map_or(Ok(0), |&(_, sp, _)| self.push_span(sp))?;
          let b_exec = branches
            .iter()
            .map(|&(c, sp, ref b)| Ok((self.compile_expr(exprs, c, prop_idx)?, self.push_span(sp)?, self.emit_block(exprs, b, depth + 1, prop_idx)?.0)))
            .collect::<Result<Vec<_>, TemplateError>>()?;
          let else_range = self.emit_block(exprs, else_ops, depth + 1, prop_idx)?.0;
          ExecOp::Cond(push_table(&mut self.conds, (b_exec, else_range, default_span), "conditional op")?)
        }
        IrOp::Loop { iterable, item_slot, index_slot, span, body, else_ops } => {
          (batch.straight_line, self.max_slots) = (false, self.max_slots.max(item_slot.saturating_add(1)).max(index_slot.map_or(0, |s| s.saturating_add(1))));
          let (iterable_prog, sp) = (self.compile_expr(exprs, *iterable, prop_idx)?, self.push_span(*span)?);
          let ((body, est_body_bytes, batch), else_range) = (self.emit_block(exprs, body, depth + 1, prop_idx)?, self.emit_block(exprs, else_ops, depth + 1, prop_idx)?.0);
          ExecOp::Loop(push_table(&mut self.loops, (iterable_prog, *item_slot, *index_slot, sp, body, else_range, est_body_bytes, batch), "loop op")?)
        }
        IrOp::SlotOutlet { name, fallback } => {
          batch.straight_line = false;
          let (name, fallback) = (name.as_deref().map(|n| self.push_pool(n)).transpose()?, self.emit_block(exprs, fallback, depth + 1, prop_idx)?.0);
          ExecOp::SlotOutlet(push_table(&mut self.slots, (name, fallback), "slot outlet")?)
        }
        IrOp::ComponentCall { name, props, slots } => {
          batch.straight_line = false;
          let (name, mut has_dup_props, mut has_props_key, mut slot_est) = (self.push_pool(name)?, false, false, 0u32);
          let mut seen_props: Option<HashSet<&str>> = (props.len() > 8).then(|| HashSet::with_capacity(props.len()));
          let fast_props = props
            .iter()
            .enumerate()
            .map(|(i, (k, arg))| {
              has_props_key |= k == "props";
              has_dup_props |= seen_props.as_mut().map_or_else(|| props[..i].iter().any(|(prev, _)| prev == k), |set| !set.insert(k.as_str()));
              let farg = match arg {
                PropArg::Static(v) => FastPropArg::Static(v.clone()),
                PropArg::Expr { expr, span } => {
                  let sp = self.push_span(*span)?;
                  match self.try_lower_simple_ref(exprs, *expr, prop_idx)? {
                    Some(target) => FastPropArg::Ref { target, span: sp },
                    None => FastPropArg::Expr { prog_idx: self.compile_expr(exprs, *expr, prop_idx)?, span: sp },
                  }
                }
              };
              Ok((self.push_pool(k)?, farg))
            })
            .collect::<Result<Vec<_>, TemplateError>>()?;
          let prop_order = (!has_dup_props && fast_props.len() > 8).then(|| {
            let mut order: Vec<u32> = (0..fast_props.len() as u32).collect();
            order.sort_unstable_by(|&a, &b| self.pool_str(fast_props[a as usize].0).cmp(self.pool_str(fast_props[b as usize].0)));
            order.into_boxed_slice()
          });
          let slot_ranges = slots
            .iter()
            .map(|(sname, sops)| {
              let (sspan, (range, s_est, s_batch)) = (self.push_pool(sname)?, self.emit_block(exprs, sops, depth + 1, prop_idx)?);
              (slot_est = slot_est.saturating_add(s_est), Ok((sspan, range, s_batch))).1
            })
            .collect::<Result<Vec<_>, TemplateError>>()?;
          est_bytes = est_bytes.saturating_add(slot_est.saturating_add(64));
          ExecOp::ComponentCall(push_table(&mut self.components, ComponentExec { name, props: fast_props, prop_order, slots: slot_ranges, has_dup_props, has_props_key }, "component call")?)
        }
      };
      local_ops.push(eop);
    }
    if !batch.straight_line && local_ops.len() >= 2 {
      local_ops = self.batch_segments(local_ops)?;
    }
    let start_u32 = checked_u32(self.ops.len(), "exec op")?;
    if self.ops.is_empty() {
      self.ops = local_ops
    } else {
      self.ops.extend(local_ops)
    }
    Ok(((start_u32, checked_u32(self.ops.len(), "exec op")?), est_bytes, batch))
  }
  fn check_str_span(&self, (off, len): StrSpan) -> Result<(), TemplateError> {
    let start = off as usize;
    let end = start.checked_add(len as usize).ok_or_else(|| TemplateError::Codec("string pool span overflow".into()))?;
    check_max(end <= self.pool.len() && self.pool.is_char_boundary(start) && self.pool.is_char_boundary(end), || format!("string pool span ({off}, {len}) out of bounds (len {})", self.pool.len()))
  }
  fn check_op_range(table_len: usize, (start, end): OpRange, label: &'static str) -> Result<std::ops::Range<usize>, TemplateError> {
    let (s, e) = (start as usize, end as usize);
    check_max(s <= e && e <= table_len, || format!("{label} range ({start}, {end}) out of bounds (len {table_len})"))?;
    Ok(s..e)
  }
  fn verify_batch(&self, range: OpRange, batch: BlockBatch) -> Result<(), TemplateError> {
    if !batch.straight_line {
      return Ok(());
    }
    let r = Self::check_op_range(self.ops.len(), range, "op")?;
    let mut expected = BlockBatch { straight_line: true, ..Default::default() };
    for op in &self.ops[r] {
      let Some((f, b, d)) = self.straight_line_op_cost(op) else {
        return Err(TemplateError::Codec("non-straight-line op inside straight-line batch".into()));
      };
      expected.add(f, b, d);
    }
    check_max(batch.static_fuel >= expected.static_fuel && batch.static_bytes >= expected.static_bytes && batch.max_depth >= expected.max_depth, || {
      "straight-line batch metadata under-reported".into()
    })
  }
  fn compute_summary(&self) -> (InlineSummary, usize) {
    let (mut has_host_call, mut expr_lit_bytes) = (false, 0usize);
    for &instr in &self.expr_instrs {
      match instr {
        ExprInstr::PushStr(sp) => expr_lit_bytes = expr_lit_bytes.saturating_add(sp.1 as usize),
        ExprInstr::CheckHost(_) | ExprInstr::Call(_, _) => has_host_call = true,
        _ => {}
      }
    }
    let mut op_count = self.fm_bindings.len().saturating_add(self.expr_progs.len());
    let mut est = expr_lit_bytes;
    for &op in &self.ops {
      if !matches!(op, ExecOp::BatchRun(_)) {
        op_count = op_count.saturating_add(1);
      }
      match op {
        ExecOp::StaticHtml(sp) => est = est.saturating_add(sp.1 as usize),
        ExecOp::CspNonceAttr => est = est.saturating_add(40),
        ExecOp::WriteLocalField { .. } | ExecOp::WriteRef { .. } | ExecOp::WriteLocalAddInt { .. } | ExecOp::WriteLocalFieldTernary(_) | ExecOp::WriteExpr { .. } | ExecOp::SanitizedAttr(_) => {
          est = est.saturating_add(32);
        }
        ExecOp::GuardedAttr(idx) => est = est.saturating_add((self.guarded[idx as usize].0.1 as usize).saturating_add(1)),
        ExecOp::ComponentCall(idx) => {
          let comp = &self.components[idx as usize];
          op_count = op_count.saturating_add(comp.props.len());
          for (_, arg) in &comp.props {
            if let FastPropArg::Static(TemplateValue::String(st)) = arg {
              est = est.saturating_add(st.len());
            }
          }
        }
        _ => {}
      }
    }
    ((has_host_call, !self.loops.is_empty(), !self.components.is_empty(), op_count), est.max(64))
  }
  fn validate_decoded(&self, fm_slots: u32, max_depth: usize) -> Result<(InlineSummary, usize), TemplateError> {
    check_max(self.expr_instrs.len() <= MAX_EXPR_INSTRS, || format!("compiled expression bytecode length {} exceeds maximum of {MAX_EXPR_INSTRS}", self.expr_instrs.len()))?;
    check_max(self.expr_progs.len() <= MAX_EXPR_NODES, || format!("expression program count {} exceeds maximum of {MAX_EXPR_NODES}", self.expr_progs.len()))?;
    check_max(fm_slots as usize <= self.fm_bindings.len(), || format!("frontmatter slot count {fm_slots} exceeds binding count {}", self.fm_bindings.len()))?;
    check_max(fm_slots <= self.max_slots, || format!("frontmatter slot count {fm_slots} exceeds max_slots {}", self.max_slots))?;
    let max_allowed_slots = (fm_slots as u64).saturating_add((max_depth as u64).saturating_add(1).saturating_mul(2)).min(u32::MAX as u64) as u32;
    check_max(self.max_slots <= max_allowed_slots, || format!("max_slots {} exceeds maximum {max_allowed_slots}", self.max_slots))?;
    for &sp in &self.prop_names {
      self.check_str_span(sp)?;
    }
    for comp in &self.components {
      self.check_str_span(comp.name)?;
    }
    let check_span = |idx: u32| check_max((idx as usize) <= self.spans.len(), || format!("span index {idx} out of bounds (len {})", self.spans.len()));
    let check_prop = |pid: u32| check_max((pid as usize) < self.prop_names.len(), || format!("prop index {pid} out of bounds (len {})", self.prop_names.len()));
    let check_expr = |idx: u32| check_max((idx as usize) < self.expr_progs.len(), || format!("expr_prog index {idx} out of bounds (len {})", self.expr_progs.len()));
    let check_sref = |r: SimpleRef| -> Result<(), TemplateError> {
      match r {
        SimpleRef::Local(slot) => check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots)),
        SimpleRef::LocalField(slot, f) => {
          check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?;
          self.check_str_span(f)
        }
        SimpleRef::PropField(pid, _) => check_prop(pid),
      }
    };
    let (mut has_host_call, mut expr_lit_bytes) = (false, 0usize);
    for &((start, end), _static_fuel, prog_depth, prog_stack) in &self.expr_progs {
      let r = Self::check_op_range(self.expr_instrs.len(), (start, end), "expr_instrs")?;
      if !r.is_empty() && max_depth == 0 {
        return Err(depth_err(0));
      }
      if usize::from(prog_depth) > max_depth {
        return Err(depth_err(max_depth));
      }
      check_max(usize::from(prog_stack) <= MAX_EXPR_STACK, || format!("expression stack depth {prog_stack} exceeds maximum of {MAX_EXPR_STACK}"))?;
      let slice = &self.expr_instrs[r];
      for (pc, &instr) in slice.iter().enumerate() {
        match instr {
          ExprInstr::PushStr(sp) => {
            self.check_str_span(sp)?;
            expr_lit_bytes = expr_lit_bytes.saturating_add(sp.1 as usize);
          }
          ExprInstr::PushConst(idx) => check_max((idx as usize) < self.consts.len(), || format!("const index {idx} out of bounds (len {})", self.consts.len()))?,
          ExprInstr::LoadLocal(slot) => check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?,
          ExprInstr::LoadLocalField(slot, f) => {
            check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))?;
            self.check_str_span(f)?;
          }
          ExprInstr::LoadPropField(pid, _) => check_prop(pid)?,
          ExprInstr::Field(f) => self.check_str_span(f)?,
          ExprInstr::CheckHost(n) => {
            self.check_str_span(n)?;
            has_host_call = true;
          }
          ExprInstr::Call(n, argc) => {
            self.check_str_span(n)?;
            check_max((argc as usize) <= MAX_EXPR_ARITY, || format!("expression arity {argc} exceeds maximum of {MAX_EXPR_ARITY}"))?;
            has_host_call = true;
          }
          ExprInstr::MakeList(count) => check_max((count as usize) <= MAX_EXPR_ARITY, || format!("expression arity {count} exceeds maximum of {MAX_EXPR_ARITY}"))?,
          ExprInstr::JumpIfFalse(target) | ExprInstr::ShortCircuit(_, target) | ExprInstr::Jump(target) => {
            let t = target as usize;
            check_max(t > pc && t <= slice.len(), || format!("expression jump target {target} out of bounds for pc {pc} (len {})", slice.len()))?;
          }
          ExprInstr::BranchGuard(_, bd) => {
            if usize::from(bd) > max_depth {
              return Err(depth_err(max_depth));
            }
          }
          ExprInstr::OobErr(id) => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
          ExprInstr::StackOverflowErr => return Err(TemplateError::Codec(format!("expression stack depth exceeds maximum of {MAX_EXPR_STACK}"))),
          _ => {}
        }
      }
    }
    for &(slot, prog_idx, sp_idx) in &self.fm_bindings {
      check_max(slot < fm_slots, || format!("frontmatter slot {slot} out of bounds ({fm_slots})"))?;
      check_expr(prog_idx)?;
      check_span(sp_idx)?;
    }
    struct WalkState<'a> {
      prog: &'a ExecProgram,
      fm_slots: u32,
      max_depth: usize,
      visited_ops: usize,
      summary: InlineSummary,
      est: usize,
    }
    impl WalkState<'_> {
      fn check_span(&self, idx: u32) -> Result<(), TemplateError> {
        check_max((idx as usize) <= self.prog.spans.len(), || format!("span index {idx} out of bounds (len {})", self.prog.spans.len()))
      }
      fn check_expr(&self, idx: u32) -> Result<(), TemplateError> {
        check_max((idx as usize) < self.prog.expr_progs.len(), || format!("expr_prog index {idx} out of bounds (len {})", self.prog.expr_progs.len()))
      }
      fn check_sref(&self, r: SimpleRef) -> Result<(), TemplateError> {
        match r {
          SimpleRef::Local(slot) => check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots)),
          SimpleRef::LocalField(slot, f) => {
            check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
            self.prog.check_str_span(f)
          }
          SimpleRef::PropField(pid, _) => check_max((pid as usize) < self.prog.prop_names.len(), || format!("prop index {pid} out of bounds (len {})", self.prog.prop_names.len())),
        }
      }
      fn walk_range(&mut self, range: OpRange, depth: usize, in_batch: bool) -> Result<(), TemplateError> {
        if depth > self.max_depth {
          return Err(depth_err(self.max_depth));
        }
        let r = ExecProgram::check_op_range(self.prog.ops.len(), range, "op")?;
        self.visited_ops = self.visited_ops.saturating_add(r.len());
        check_max(self.visited_ops <= self.prog.ops.len(), || format!("op graph visits {} ops exceeding table length {}", self.visited_ops, self.prog.ops.len()))?;
        for &op in &self.prog.ops[r] {
          if !matches!(op, ExecOp::BatchRun(_)) {
            self.summary.3 = self.summary.3.saturating_add(1);
          }
          match op {
            ExecOp::StaticHtml(sp) => {
              self.prog.check_str_span(sp)?;
              self.est = self.est.saturating_add(sp.1 as usize);
            }
            ExecOp::CspNonceAttr => self.est = self.est.saturating_add(40),
            ExecOp::WriteLocalField { slot, field, span, .. } => {
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
              self.prog.check_str_span(field)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
            }
            ExecOp::WriteRef { target, span, .. } => {
              self.check_sref(target)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
            }
            ExecOp::WriteLocalAddInt { slot, fallback_prog, span, .. } => {
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
              self.check_expr(fallback_prog)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
            }
            ExecOp::WriteLocalFieldTernary(idx) => {
              check_max((idx as usize) < self.prog.ternaries.len(), || format!("ternary index {idx} out of bounds (len {})", self.prog.ternaries.len()))?;
              let (slot, field, then_prog, else_prog, then_str, else_str, _, _, span) = self.prog.ternaries[idx as usize];
              check_max(slot < self.prog.max_slots, || format!("local slot {slot} out of bounds ({})", self.prog.max_slots))?;
              self.prog.check_str_span(field)?;
              self.check_expr(then_prog)?;
              self.check_expr(else_prog)?;
              self.prog.check_str_span(then_str)?;
              self.prog.check_str_span(else_str)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
            }
            ExecOp::WriteExpr { prog_idx, span, .. } => {
              self.check_expr(prog_idx)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
            }
            ExecOp::BatchRun(idx) => {
              check_max(!in_batch, || "nested BatchRun op is not allowed".into())?;
              check_max((idx as usize) < self.prog.batches.len(), || format!("batch index {idx} out of bounds (len {})", self.prog.batches.len()))?;
              let (br, batch) = self.prog.batches[idx as usize];
              check_max(batch.straight_line, || "BatchRun must be marked straight-line".into())?;
              self.walk_range(br, depth, true)?;
              self.prog.verify_batch(br, batch)?;
            }
            ExecOp::Cond(idx) => {
              check_max((idx as usize) < self.prog.conds.len(), || format!("cond index {idx} out of bounds (len {})", self.prog.conds.len()))?;
              let (branches, else_range, default_span) = &self.prog.conds[idx as usize];
              self.check_span(*default_span)?;
              for &(cprog, sp, brange) in branches {
                self.check_expr(cprog)?;
                self.check_span(sp)?;
                self.walk_range(brange, depth + 1, false)?;
              }
              self.walk_range(*else_range, depth + 1, false)?;
            }
            ExecOp::Loop(idx) => {
              self.summary.1 = true;
              check_max((idx as usize) < self.prog.loops.len(), || format!("loop index {idx} out of bounds (len {})", self.prog.loops.len()))?;
              let (iter_prog, item_slot, index_slot, span, body, else_range, _, batch) = self.prog.loops[idx as usize];
              self.check_expr(iter_prog)?;
              self.check_span(span)?;
              let max_slot = (self.fm_slots as u64).saturating_add((depth as u64 + 1) * 2).min(u32::MAX as u64 - 1) as u32;
              check_max(item_slot < max_slot && item_slot < self.prog.max_slots, || format!("loop item_slot {item_slot} out of bounds (max {max_slot})"))?;
              if let Some(is) = index_slot {
                check_max(is < max_slot && is < self.prog.max_slots, || format!("loop index_slot {is} out of bounds (max {max_slot})"))?;
              }
              self.walk_range(body, depth + 1, false)?;
              self.prog.verify_batch(body, batch)?;
              self.walk_range(else_range, depth + 1, false)?;
            }
            ExecOp::SanitizedAttr(idx) => {
              check_max((idx as usize) < self.prog.sanitized.len(), || format!("sanitized index {idx} out of bounds (len {})", self.prog.sanitized.len()))?;
              let (_, parts, span) = self.prog.sanitized[idx as usize];
              self.check_span(span)?;
              self.est = self.est.saturating_add(32);
              self.walk_range(parts, depth + 1, false)?;
            }
            ExecOp::GuardedAttr(idx) => {
              check_max((idx as usize) < self.prog.guarded.len(), || format!("guarded index {idx} out of bounds (len {})", self.prog.guarded.len()))?;
              let (pq, _, target, span) = self.prog.guarded[idx as usize];
              self.prog.check_str_span(pq)?;
              self.check_span(span)?;
              self.est = self.est.saturating_add((pq.1 as usize).saturating_add(1));
              match target {
                GuardedTarget::Ref(r) => self.check_sref(r)?,
                GuardedTarget::Parts(parts) => self.walk_range(parts, depth + 1, false)?,
              }
            }
            ExecOp::SlotOutlet(idx) => {
              check_max((idx as usize) < self.prog.slots.len(), || format!("slot index {idx} out of bounds (len {})", self.prog.slots.len()))?;
              let (name, fallback) = self.prog.slots[idx as usize];
              if let Some(n) = name {
                self.prog.check_str_span(n)?;
              }
              self.walk_range(fallback, depth + 1, false)?;
            }
            ExecOp::ComponentCall(idx) => {
              self.summary.2 = true;
              check_max((idx as usize) < self.prog.components.len(), || format!("component index {idx} out of bounds (len {})", self.prog.components.len()))?;
              let comp = &self.prog.components[idx as usize];
              self.summary.3 = self.summary.3.saturating_add(comp.props.len());
              for &(k, ref arg) in &comp.props {
                self.prog.check_str_span(k)?;
                match arg {
                  FastPropArg::Static(TemplateValue::String(st)) => self.est = self.est.saturating_add(st.len()),
                  FastPropArg::Static(_) => {}
                  FastPropArg::Ref { target, span } => {
                    self.check_sref(*target)?;
                    self.check_span(*span)?;
                  }
                  FastPropArg::Expr { prog_idx, span } => {
                    self.check_expr(*prog_idx)?;
                    self.check_span(*span)?;
                  }
                }
              }
              if let Some(order) = &comp.prop_order {
                check_max(order.len() == comp.props.len(), || format!("component prop_order len {} does not match props len {}", order.len(), comp.props.len()))?;
                for &i in order {
                  check_max((i as usize) < comp.props.len(), || format!("component prop_order index {i} out of bounds (len {})", comp.props.len()))?;
                }
              }
              for &(sname, srange, sbatch) in &comp.slots {
                self.prog.check_str_span(sname)?;
                self.walk_range(srange, depth + 1, false)?;
                self.prog.verify_batch(srange, sbatch)?;
              }
            }
          }
        }
        Ok(())
      }
    }
    let _ = check_sref;
    let mut ws =
      WalkState { prog: self, fm_slots, max_depth, visited_ops: 0, summary: (has_host_call, false, false, self.fm_bindings.len().saturating_add(self.expr_progs.len())), est: expr_lit_bytes };
    ws.walk_range(self.root_range, 0, false)?;
    self.verify_batch(self.root_range, self.root_batch)?;
    if self.single_use_slots {
      check_max(self.loops.is_empty(), || "single_use_slots cannot be true when loops are present".into())?;
      if self.slots.len() > 1 {
        let mut seen = HashSet::with_capacity(self.slots.len());
        for s in &self.slots {
          if let Some(n) = s.0 {
            self.check_str_span(n)?;
          }
          check_max(seen.insert(s.0.map_or(DEFAULT_SLOT, |n| self.pool_str(n))), || "single_use_slots cannot be true with duplicate slot names".into())?;
        }
      }
    }
    Ok((ws.summary, ws.est.max(64)))
  }
}
mod arc_exec_serde {
  use super::ExecProgram;
  use serde::{Deserialize, Deserializer, Serialize, Serializer};
  use std::sync::Arc;
  pub(super) fn serialize<S: Serializer>(val: &Arc<ExecProgram>, s: S) -> Result<S::Ok, S::Error> {
    val.as_ref().serialize(s)
  }
  pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Arc<ExecProgram>, D::Error> {
    ExecProgram::deserialize(d).map(Arc::new)
  }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
  pub hash: Blake3Hash,
  pub prop_schema: PropSchema,
  pub imports: Vec<TemplateImport>,
  pub fm_slots: u32,
  pub estimated_size: usize,
  #[serde(with = "arc_exec_serde")]
  exec: Arc<ExecProgram>,
  #[serde(skip)]
  inline_summary: InlineSummary,
}
impl CompiledTemplate {
  pub(crate) fn from_compiled(
    hash: Blake3Hash, frontmatter: Option<&Frontmatter>, prop_schema: PropSchema, imports: Vec<TemplateImport>, exprs: &[ExprNode], fm_slots: u32, ops: &[IrOp],
  ) -> Result<Self, TemplateError> {
    let est_pool = ops.iter().fold(64usize, |acc, op| if let IrOp::StaticHtml(s) = op { acc.saturating_add(s.len()) } else { acc.saturating_add(32) });
    let prog = ExecProgram::build(frontmatter, exprs, ops, fm_slots, est_pool)?;
    let (inline_summary, estimated_size) = prog.compute_summary();
    Ok(Self { hash, prop_schema, imports, fm_slots, estimated_size, exec: Arc::new(prog), inline_summary })
  }
  #[inline]
  pub fn op_count(&self) -> usize {
    self.exec.ops.len()
  }
  #[inline]
  pub fn shares_exec_program(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.exec, &other.exec)
  }
  #[inline]
  pub fn single_static_html(&self) -> Option<&str> {
    if let [ExecOp::StaticHtml(sp)] = self.exec.ops_slice(self.exec.root_range) { Some(self.exec.pool_str(*sp)) } else { None }
  }
  #[inline]
  pub(crate) fn summary_flags(&self) -> InlineSummary {
    self.inline_summary
  }
  #[inline]
  pub(crate) fn exec_program(&self) -> &ExecProgram {
    self.exec.as_ref()
  }
  #[inline]
  pub(crate) fn exec_program_arc(&self) -> Arc<ExecProgram> {
    Arc::clone(&self.exec)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    encode_postcard(self).map_err(|e| TemplateError::Codec(e.to_string()))
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    Self::from_postcard_with_limits(b, &VmLimits::default())
  }
  pub fn from_postcard_with_limits(b: &[u8], limits: &VmLimits) -> Result<Self, TemplateError> {
    let mut tpl: Self = decode_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, limits.max_depth.saturating_add(8).min(DEFAULT_MAX_POSTCARD_DEPTH))
      .map_err(|e| if matches!(e, PostcardDecodeError::DepthExceeded { .. }) { depth_err(limits.max_depth) } else { TemplateError::from(e) })?;
    let (summary, estimated_size) = tpl.exec.validate_decoded(tpl.fm_slots, limits.max_depth)?;
    (tpl.estimated_size, tpl.inline_summary) = (estimated_size, summary);
    Ok(tpl)
  }
}
pub(crate) fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(TEMPLATE_HASH_DOMAIN).update_len_prefixed(source.as_bytes());
  (!props.is_empty()).then(|| encode_postcard(props).ok()).flatten().into_iter().for_each(|e| _ = h.update_len_prefixed(&e));
  h.finalize()
}
