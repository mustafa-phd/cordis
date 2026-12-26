use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, encode_postcard};
use cordis_integrity::{Blake3Hash, Blake3Hasher};
use cordis_ssr::TemplateValue;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};

pub(crate) const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v4\0";
pub(crate) const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub const DEFAULT_MAX_SOURCE_BYTES: usize = 1024 * 1024;
pub const MAX_EXEC_BUILD_DEPTH: usize = 64;
pub const MAX_EXPR_ARITY: usize = 1024;
pub const MAX_EXPR_STACK: usize = 2048;
pub const MAX_EXPR_NODES: usize = 65_536;
const MAX_EXPR_INSTRS: usize = MAX_EXPR_NODES * 4;

pub(crate) type StrSpan = (u32, u32);
pub(crate) type OpRange = (u32, u32);

#[inline]
fn checked_u32(val: usize, what: &'static str) -> Result<u32, TemplateError> {
  u32::try_from(val).map_err(|_| TemplateError::Codec(format!("{what} count {val} exceeds u32::MAX")))
}
#[inline]
fn push_table<T>(v: &mut Vec<T>, item: T, what: &'static str) -> Result<u32, TemplateError> {
  let idx = checked_u32(v.len(), what)?;
  v.push(item);
  Ok(idx)
}

pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;
pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;
pub type HostSliceFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub type HostRefFn = Arc<dyn Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;

#[derive(Clone)]
pub enum HostEntry {
  Slice(HostSliceFn),
  Ref(HostRefFn),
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
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct InlineSummary {
  has_host_call: bool,
  has_loop: bool,
  has_component_call: bool,
  op_count: usize,
}

fn walk_ops_summary(
  frontmatter: Option<&Frontmatter>, exprs_len: usize, expr_lit_bytes: usize, ops: &[IrOp], max_depth: Option<usize>, fm_slots: Option<u32>,
  check_expr: impl FnMut(ExprId) -> Result<(), TemplateError>,
) -> Result<(InlineSummary, usize), TemplateError> {
  struct OpsWalker<F> {
    max_depth: Option<usize>,
    fm_slots: Option<u32>,
    check: F,
    s: InlineSummary,
    est: usize,
  }
  impl<F: FnMut(ExprId) -> Result<(), TemplateError>> OpsWalker<F> {
    fn walk(&mut self, ops: &[IrOp], depth: usize) -> Result<(), TemplateError> {
      if let Some(limit) = self.max_depth
        && depth > limit
      {
        return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit }, SourceSpan::default()));
      }
      for op in ops {
        self.s.op_count = self.s.op_count.saturating_add(1);
        match op {
          IrOp::StaticHtml(h) => self.est = self.est.saturating_add(h.len()),
          IrOp::TextExpr { expr, .. } | IrOp::RawExpr { expr, .. } => {
            self.est = self.est.saturating_add(32);
            (self.check)(*expr)?;
          }
          IrOp::SanitizedAttr { parts, .. } => {
            self.est = self.est.saturating_add(32);
            self.walk(parts, depth + 1)?;
          }
          IrOp::GuardedAttr { prefix, parts, .. } => {
            self.est = self.est.saturating_add(prefix.len()).saturating_add(2);
            self.walk(parts, depth + 1)?;
          }
          IrOp::Conditional { branches, else_ops } => {
            for (cond, _, bops) in branches {
              (self.check)(*cond)?;
              self.walk(bops, depth + 1)?;
            }
            self.walk(else_ops, depth + 1)?;
          }
          IrOp::Loop { iterable, item_slot, index_slot, body, else_ops, .. } => {
            self.s.has_loop = true;
            if let Some(fms) = self.fm_slots {
              let max_slot = (fms as u64).saturating_add((depth as u64).saturating_add(1).saturating_mul(2)).min(u32::MAX as u64 - 1) as u32;
              for (label, slot) in [("item_slot", Some(*item_slot)), ("index_slot", *index_slot)] {
                if let Some(sl) = slot
                  && sl >= max_slot
                {
                  return Err(TemplateError::Codec(format!("loop {label} {sl} out of bounds (max {max_slot})")));
                }
              }
            }
            (self.check)(*iterable)?;
            self.walk(body, depth + 1)?;
            self.walk(else_ops, depth + 1)?;
          }
          IrOp::SlotOutlet { fallback, .. } => self.walk(fallback, depth + 1)?,
          IrOp::ComponentCall { props, slots, .. } => {
            self.s.has_component_call = true;
            self.s.op_count = self.s.op_count.saturating_add(props.len());
            for (_, arg) in props {
              match arg {
                PropArg::Static(TemplateValue::String(st)) => self.est = self.est.saturating_add(st.len()),
                PropArg::Static(_) => {}
                PropArg::Expr { expr, .. } => (self.check)(*expr)?,
              }
            }
            for sops in slots.values() {
              self.walk(sops, depth + 1)?;
            }
          }
        }
      }
      Ok(())
    }
  }
  let mut w = OpsWalker {
    max_depth,
    fm_slots,
    check: check_expr,
    s: InlineSummary { op_count: frontmatter.map_or(0, |fm| fm.bindings.len()).saturating_add(exprs_len), ..InlineSummary::default() },
    est: expr_lit_bytes,
  };
  w.walk(ops, 0)?;
  Ok((w.s, w.est.max(64)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteCtx {
  Raw,
  Text,
  AttrQuoted,
  AttrUnquoted,
  UrlAttr,
  SrcsetAttr,
  StyleAttr,
}
impl From<EscapeContext> for WriteCtx {
  #[inline]
  fn from(ctx: EscapeContext) -> Self {
    match ctx {
      EscapeContext::Text => Self::Text,
      EscapeContext::AttrQuoted => Self::AttrQuoted,
      EscapeContext::AttrUnquoted => Self::AttrUnquoted,
      EscapeContext::UrlAttr => Self::UrlAttr,
      EscapeContext::SrcsetAttr => Self::SrcsetAttr,
      EscapeContext::StyleAttr => Self::StyleAttr,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq)]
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
  CheckHost(StrSpan),
  Call(StrSpan, u32),
  MakeList(u32),
  JumpIfFalse(u32),
  ShortCircuit(bool, u32),
  Jump(u32),
  BranchGuard(u32, u16),
  OobErr(u32),
  StackOverflowErr,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct BlockBatch {
  static_fuel: u32,
  static_bytes: u32,
  max_depth: u16,
  straight_line: bool,
}
impl BlockBatch {
  #[inline]
  pub fn parts(self) -> (u32, u32, u16, bool) {
    (self.static_fuel, self.static_bytes, self.max_depth, self.straight_line)
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BatchSeg {
  range: OpRange,
  batch: BlockBatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExprProg {
  range: OpRange,
  static_fuel: u32,
  max_depth: u16,
  max_stack: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SimpleRef {
  Local(u32),
  LocalField(u32, StrSpan),
  PropField(u32, bool),
}
impl SimpleRef {
  #[inline]
  fn fuel_and_depth(self) -> (u32, u16) {
    match self {
      Self::Local(_) | Self::PropField(_, false) => (2, 1),
      Self::LocalField(..) | Self::PropField(_, true) => (3, 2),
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
  GuardedAttrExpr(u32),
  SlotOutlet(u32),
  ComponentCall(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TernaryFieldExec {
  slot: u32,
  field: StrSpan,
  then_prog: u32,
  else_prog: u32,
  then_str: StrSpan,
  else_str: StrSpan,
  has_pre_rendered: bool,
  ctx: WriteCtx,
  span: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CondExec {
  branches: Vec<(u32, u32, OpRange)>,
  else_range: OpRange,
  default_span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoopExec {
  iterable_prog: u32,
  item_slot: u32,
  index_slot: u32,
  has_index: bool,
  span: u32,
  body: OpRange,
  else_range: OpRange,
  est_body_bytes: u32,
  batch: BlockBatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SanitizedExec {
  kind: SanitizedAttrKind,
  parts: OpRange,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardedExec {
  prefix: StrSpan,
  quote: char,
  parts: OpRange,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardedTarget {
  Ref(SimpleRef),
  Expr(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardedExprExec {
  prefix_quote: StrSpan,
  quote: char,
  target: GuardedTarget,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotExec {
  name: StrSpan,
  has_name: bool,
  fallback: OpRange,
}
impl SlotExec {
  #[inline]
  fn parts(self) -> (Option<StrSpan>, OpRange) {
    (self.has_name.then_some(self.name), self.fallback)
  }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FastPropArg {
  Static(TemplateValue),
  Ref { target: SimpleRef, span: u32 },
  Expr { prog_idx: u32, span: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ComponentSlot {
  name: StrSpan,
  range: OpRange,
  batch: BlockBatch,
}
impl ComponentSlot {
  #[inline]
  pub fn parts(self) -> (StrSpan, OpRange, BlockBatch) {
    (self.name, self.range, self.batch)
  }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ComponentExec {
  name: StrSpan,
  props: Vec<(StrSpan, FastPropArg)>,
  slots: Vec<ComponentSlot>,
  has_dup_props: bool,
  has_props_key: bool,
}
impl ComponentExec {
  #[inline]
  #[allow(clippy::type_complexity)]
  pub fn parts(&self) -> (StrSpan, &[(StrSpan, FastPropArg)], &[ComponentSlot], bool, bool) {
    (self.name, &self.props, &self.slots, self.has_dup_props, self.has_props_key)
  }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct ExecProgram {
  pool: String,
  prop_names: Vec<StrSpan>,
  prop_index: Option<HashMap<String, u32>>,
  consts: Vec<TemplateValue>,
  spans: Vec<SourceSpan>,
  ops: Vec<ExecOp>,
  expr_instrs: Vec<ExprInstr>,
  expr_progs: Vec<ExprProg>,
  fm_bindings: Vec<(u32, u32, u32)>,
  root_range: OpRange,
  root_batch: BlockBatch,
  max_slots: u32,
  single_use_slots: bool,
  batches: Vec<BatchSeg>,
  ternaries: Vec<TernaryFieldExec>,
  conds: Vec<CondExec>,
  loops: Vec<LoopExec>,
  sanitized: Vec<SanitizedExec>,
  guarded: Vec<GuardedExec>,
  guarded_exprs: Vec<GuardedExprExec>,
  slots: Vec<SlotExec>,
  components: Vec<ComponentExec>,
}

impl ExecProgram {
  #[inline]
  pub fn pool_str(&self, (off, len): StrSpan) -> &str {
    &self.pool[off as usize..off as usize + len as usize]
  }
  #[inline]
  pub fn prop_name(&self, prop_id: u32) -> &str {
    self.pool_str(self.prop_names[prop_id as usize])
  }
  #[inline]
  pub fn prop_names(&self) -> &[StrSpan] {
    &self.prop_names
  }
  #[inline]
  pub fn const_val(&self, idx: u32) -> &TemplateValue {
    &self.consts[idx as usize]
  }
  #[inline]
  pub fn fm_bindings(&self) -> &[(u32, u32, u32)] {
    &self.fm_bindings
  }
  #[inline]
  pub fn root(&self) -> (OpRange, BlockBatch, u32, bool) {
    (self.root_range, self.root_batch, self.max_slots, self.single_use_slots)
  }
  #[inline]
  pub fn span(&self, idx: u32) -> SourceSpan {
    self.spans.get(idx as usize).copied().unwrap_or_default()
  }
  #[inline]
  pub fn ops_slice(&self, (start, end): OpRange) -> &[ExecOp] {
    &self.ops[start as usize..end as usize]
  }
  #[inline]
  pub fn expr_prog(&self, idx: u32) -> (&[ExprInstr], u32, u16, u16) {
    let ep = self.expr_progs[idx as usize];
    (&self.expr_instrs[ep.range.0 as usize..ep.range.1 as usize], ep.static_fuel, ep.max_depth, ep.max_stack)
  }
  #[inline]
  pub fn batch(&self, idx: u32) -> (OpRange, BlockBatch) {
    let s = self.batches[idx as usize];
    (s.range, s.batch)
  }
  #[inline]
  pub fn ternary(&self, idx: u32) -> (u32, StrSpan, u32, u32, StrSpan, StrSpan, bool, WriteCtx, u32) {
    let t = self.ternaries[idx as usize];
    (t.slot, t.field, t.then_prog, t.else_prog, t.then_str, t.else_str, t.has_pre_rendered, t.ctx, t.span)
  }
  #[inline]
  pub fn cond(&self, idx: u32) -> (&[(u32, u32, OpRange)], OpRange, u32) {
    let c = &self.conds[idx as usize];
    (&c.branches, c.else_range, c.default_span)
  }
  #[inline]
  pub fn loop_exec(&self, idx: u32) -> (u32, u32, Option<u32>, u32, OpRange, OpRange, u32, BlockBatch) {
    let lp = self.loops[idx as usize];
    (lp.iterable_prog, lp.item_slot, lp.has_index.then_some(lp.index_slot), lp.span, lp.body, lp.else_range, lp.est_body_bytes, lp.batch)
  }
  #[inline]
  pub fn sanitized(&self, idx: u32) -> (SanitizedAttrKind, OpRange, u32) {
    let s = self.sanitized[idx as usize];
    (s.kind, s.parts, s.span)
  }
  #[inline]
  pub fn guarded(&self, idx: u32) -> (StrSpan, char, OpRange, u32) {
    let g = self.guarded[idx as usize];
    (g.prefix, g.quote, g.parts, g.span)
  }
  #[inline]
  pub fn guarded_expr(&self, idx: u32) -> (StrSpan, char, GuardedTarget, u32) {
    let g = self.guarded_exprs[idx as usize];
    (g.prefix_quote, g.quote, g.target, g.span)
  }
  #[inline]
  pub fn slot(&self, idx: u32) -> (Option<StrSpan>, OpRange) {
    self.slots[idx as usize].parts()
  }
  #[inline]
  pub fn slot_count(&self) -> usize {
    self.slots.len()
  }
  #[inline]
  pub fn components(&self) -> &[ComponentExec] {
    &self.components
  }
  fn build(frontmatter: Option<&Frontmatter>, exprs: &[ExprNode], root_ops: &[IrOp], fm_slots: u32, est_pool: usize, est_ops: usize) -> Result<Self, TemplateError> {
    let mut prog = Self { pool: String::with_capacity(est_pool), spans: vec![SourceSpan::default()], ops: Vec::with_capacity(est_ops), max_slots: fm_slots, ..Self::default() };
    if let Some(fm) = frontmatter {
      prog.fm_bindings.reserve(fm.bindings.len());
      for &(slot, expr, sp) in &fm.bindings {
        let (prog_idx, sp_idx) = (prog.compile_expr(exprs, expr)?, prog.push_span(sp)?);
        prog.fm_bindings.push((slot, prog_idx, sp_idx));
      }
    }
    let (range, _, batch) = prog.emit_block(exprs, root_ops, 0)?;
    prog.prop_index = None;
    (prog.root_range, prog.root_batch) = (range, batch);
    prog.single_use_slots = prog.loops.is_empty()
      && prog.slots.iter().enumerate().all(|(i, s)| {
        let name = if s.has_name { prog.pool_str(s.name) } else { DEFAULT_SLOT };
        prog.slots[..i].iter().all(|prev| (if prev.has_name { prog.pool_str(prev.name) } else { DEFAULT_SLOT }) != name)
      });
    Ok(prog)
  }
  fn intern_prop(&mut self, name: &str) -> Result<u32, TemplateError> {
    if let Some(map) = self.prop_index.as_ref() {
      if let Some(&idx) = map.get(name) {
        return Ok(idx);
      }
      let entry = self.push_pool(name)?;
      let idx = push_table(&mut self.prop_names, entry, "prop name")?;
      if let Some(map) = self.prop_index.as_mut() {
        map.insert(name.to_owned(), idx);
      }
      return Ok(idx);
    }
    if let Some(idx) = self.prop_names.iter().position(|&s| s.1 as usize == name.len() && self.pool_str(s) == name) {
      return Ok(idx as u32);
    }
    let entry = self.push_pool(name)?;
    let idx = push_table(&mut self.prop_names, entry, "prop name")?;
    if self.prop_names.len() > 8 {
      let mut map = HashMap::with_capacity(self.prop_names.len() * 2);
      for (i, &span) in self.prop_names.iter().enumerate() {
        map.insert(self.pool_str(span).to_owned(), i as u32);
      }
      self.prop_index = Some(map);
    }
    Ok(idx)
  }
  fn push_pool_parts(&mut self, s: &str, ch: Option<char>) -> Result<StrSpan, TemplateError> {
    let off = checked_u32(self.pool.len(), "string pool offset")?;
    let len = checked_u32(s.len().saturating_add(ch.map_or(0, char::len_utf8)), "string pool entry")?;
    let _ = off.checked_add(len).ok_or_else(|| TemplateError::Codec("string pool length exceeds u32::MAX".into()))?;
    self.pool.push_str(s);
    if let Some(c) = ch {
      self.pool.push(c);
    }
    Ok((off, len))
  }
  fn push_pool(&mut self, s: &str) -> Result<StrSpan, TemplateError> {
    self.push_pool_parts(s, None)
  }
  fn push_span(&mut self, sp: SourceSpan) -> Result<u32, TemplateError> {
    if sp == SourceSpan::default() { Ok(0) } else { push_table(&mut self.spans, sp, "span table") }
  }
  fn try_lower_simple_ref(&mut self, exprs: &[ExprNode], expr: ExprId) -> Result<Option<SimpleRef>, TemplateError> {
    Ok(match exprs.get(expr.0 as usize) {
      Some(ExprNode::Local(slot)) => Some(SimpleRef::Local(*slot)),
      Some(ExprNode::Var(name)) => Some(SimpleRef::PropField(self.intern_prop(name)?, false)),
      Some(ExprNode::PropField(field)) => Some(SimpleRef::PropField(self.intern_prop(field)?, true)),
      Some(ExprNode::Field(base, field)) if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) => Some(SimpleRef::LocalField(*slot, self.push_pool(field)?)),
      _ => None,
    })
  }
  fn pre_render_literal(&mut self, val: &TemplateValue, ctx: WriteCtx) -> Result<Option<StrSpan>, TemplateError> {
    let (mut tmp, quote) = (String::new(), ctx == WriteCtx::AttrUnquoted);
    if quote {
      tmp.push('"');
    }
    match (val, ctx) {
      (TemplateValue::Null, WriteCtx::AttrUnquoted) => {}
      (TemplateValue::Null, _) => return Ok(Some((0, 0))),
      (TemplateValue::Bool(b), _) => tmp.push_str(if *b { "true" } else { "false" }),
      (TemplateValue::Int(n), _) => {
        let mut buf = [0u8; 21];
        let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(*n, &mut buf)) else { return Ok(None) };
        tmp.push_str(s);
      }
      (TemplateValue::String(s), WriteCtx::Raw) => tmp.push_str(s),
      (TemplateValue::String(s), WriteCtx::Text) => cordis_ssr::write_escaped_text(s, &mut tmp),
      (TemplateValue::String(s), WriteCtx::AttrQuoted | WriteCtx::AttrUnquoted) => cordis_ssr::write_escaped_attr(s, &mut tmp),
      _ => return Ok(None),
    }
    if quote {
      tmp.push('"');
    }
    self.push_pool(&tmp).map(Some)
  }
  fn compile_expr(&mut self, exprs: &[ExprNode], root: ExprId) -> Result<u32, TemplateError> {
    struct ExprBuilder<'a> {
      exprs: &'a [ExprNode],
      prog: &'a mut ExecProgram,
      instrs: Vec<ExprInstr>,
      cur_stack: usize,
      max_stack: usize,
      overflowed: bool,
    }
    impl ExprBuilder<'_> {
      fn push_stack(&mut self, n: usize) {
        match self.cur_stack.checked_add(n) {
          Some(next) if next <= MAX_EXPR_STACK => (self.cur_stack, self.max_stack) = (next, self.max_stack.max(next)),
          _ => self.overflowed = true,
        }
      }
      fn pop_stack(&mut self, n: usize) {
        match self.cur_stack.checked_sub(n) {
          Some(next) => self.cur_stack = next,
          None => self.overflowed = true,
        }
      }
      fn push_leaf(&mut self, instr: ExprInstr, d: u16) -> Result<(u32, u16), TemplateError> {
        self.push_stack(1);
        self.instrs.push(instr);
        Ok((1, d))
      }
      fn emit(&mut self, id: ExprId, depth: u16) -> Result<(u32, u16), TemplateError> {
        let d = depth.saturating_add(1);
        if usize::from(d) > MAX_EXEC_BUILD_DEPTH {
          return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: MAX_EXEC_BUILD_DEPTH }, SourceSpan::default()));
        }
        if self.overflowed {
          return Ok((1, d));
        }
        if self.prog.expr_instrs.len().saturating_add(self.instrs.len()) >= MAX_EXPR_INSTRS {
          return Err(TemplateError::Codec(format!("compiled expression bytecode exceeds maximum of {MAX_EXPR_INSTRS} instructions")));
        }
        let Some(node) = self.exprs.get(id.0 as usize) else { return self.push_leaf(ExprInstr::OobErr(id.0), d) };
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
            self.push_leaf(instr, d)
          }
          ExprNode::Local(slot) => self.push_leaf(ExprInstr::LoadLocal(*slot), d),
          ExprNode::Var(name) => {
            let pid = self.prog.intern_prop(name)?;
            self.push_leaf(ExprInstr::LoadPropField(pid, false), d)
          }
          ExprNode::PropsMap => self.push_leaf(ExprInstr::LoadPropsMap, d),
          ExprNode::PropField(field) => {
            let pid = self.prog.intern_prop(field)?;
            self.push_leaf(ExprInstr::LoadPropField(pid, true), d)
          }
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
              self.push_stack(1);
              self.instrs.push(ExprInstr::LoadLocalField(*slot, fspan));
              Ok((2, d.saturating_add(1)))
            } else {
              let (bf, bd) = self.emit(*base, d)?;
              self.instrs.push(ExprInstr::Field(fspan));
              Ok((bf.saturating_add(1), bd.max(d)))
            }
          }
          ExprNode::Index(base, idx_expr) => {
            let ((bf, bd), (ifuel, idepth)) = (self.emit(*base, d)?, self.emit(*idx_expr, d)?);
            self.pop_stack(1);
            self.instrs.push(ExprInstr::Index);
            Ok((bf.saturating_add(ifuel).saturating_add(1), bd.max(idepth).max(d)))
          }
          ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
            let (lf, ld) = self.emit(*left, d)?;
            let sc_pos = self.instrs.len();
            self.instrs.extend([ExprInstr::ShortCircuit(*op == BinOp::Or, 0), ExprInstr::BranchGuard(0, 0)]);
            self.pop_stack(1);
            let (rf, rd) = self.emit(*right, d)?;
            self.instrs[sc_pos + 1] = ExprInstr::BranchGuard(rf, rd);
            self.instrs[sc_pos] = ExprInstr::ShortCircuit(*op == BinOp::Or, checked_u32(self.instrs.len(), "expression instruction")?);
            Ok((lf.saturating_add(1), ld.max(d)))
          }
          ExprNode::Binary { op, left, right } => {
            let ((lf, ld), (rf, rd)) = (self.emit(*left, d)?, self.emit(*right, d)?);
            self.pop_stack(1);
            self.instrs.push(ExprInstr::Bin(*op));
            Ok((lf.saturating_add(rf).saturating_add(1), ld.max(rd).max(d)))
          }
          ExprNode::Ternary { cond, then_expr, else_expr } => {
            let (cf, cd) = self.emit(*cond, d)?;
            self.pop_stack(1);
            let jif_pos = self.instrs.len();
            self.instrs.extend([ExprInstr::JumpIfFalse(0), ExprInstr::BranchGuard(0, 0)]);
            let saved_stack = self.cur_stack;
            let (tf, td) = self.emit(*then_expr, d)?;
            self.instrs[jif_pos + 1] = ExprInstr::BranchGuard(tf, td);
            let jmp_pos = self.instrs.len();
            self.instrs.push(ExprInstr::Jump(0));
            let else_target = checked_u32(self.instrs.len(), "expression instruction")?;
            self.cur_stack = saved_stack;
            let else_guard = self.instrs.len();
            self.instrs.push(ExprInstr::BranchGuard(0, 0));
            let (ef, ed) = self.emit(*else_expr, d)?;
            self.instrs[else_guard] = ExprInstr::BranchGuard(ef, ed);
            self.instrs[jif_pos] = ExprInstr::JumpIfFalse(else_target);
            self.instrs[jmp_pos] = ExprInstr::Jump(checked_u32(self.instrs.len(), "expression instruction")?);
            Ok((cf.saturating_add(1), cd.max(d)))
          }
          ExprNode::Call { name, args } => {
            let nspan = self.prog.push_pool(name)?;
            self.instrs.push(ExprInstr::CheckHost(nspan));
            if args.is_empty() {
              return self.push_leaf(ExprInstr::Call(nspan, 0), d);
            }
            let guard_pos = self.instrs.len();
            self.instrs.push(ExprInstr::BranchGuard(0, 0));
            let (mut arg_fuel, mut arg_depth) = (0u32, d);
            for &arg in args {
              let (af, ad) = self.emit(arg, d)?;
              if self.overflowed {
                return Ok((1, d));
              }
              (arg_fuel, arg_depth) = (arg_fuel.saturating_add(af), arg_depth.max(ad));
            }
            self.instrs[guard_pos] = ExprInstr::BranchGuard(arg_fuel, arg_depth);
            self.pop_stack(args.len() - 1);
            self.instrs.push(ExprInstr::Call(nspan, checked_u32(args.len(), "call argument")?));
            Ok((1, d))
          }
          ExprNode::List(items) => {
            let (mut fuel, mut md) = (1u32, d);
            for &item in items {
              let (f, id_d) = self.emit(item, d)?;
              if self.overflowed {
                return Ok((1, d));
              }
              (fuel, md) = (fuel.saturating_add(f), md.max(id_d));
            }
            if items.is_empty() {
              self.push_stack(1)
            } else {
              self.pop_stack(items.len() - 1)
            }
            self.instrs.push(ExprInstr::MakeList(checked_u32(items.len(), "list item")?));
            Ok((fuel, md))
          }
        }
      }
    }
    let mut b = ExprBuilder { exprs, prog: self, instrs: Vec::with_capacity(16), cur_stack: 0, max_stack: 0, overflowed: false };
    let (static_fuel, max_depth) = b.emit(root, 0)?;
    let (instrs, static_fuel, max_depth, max_stack) =
      if b.overflowed || b.max_stack > MAX_EXPR_STACK { (vec![ExprInstr::StackOverflowErr], 1, 1, 1) } else { (b.instrs, static_fuel, max_depth, b.max_stack.max(1) as u16) };
    let start = checked_u32(self.expr_instrs.len(), "expression instruction")?;
    let end = checked_u32(self.expr_instrs.len().checked_add(instrs.len()).ok_or_else(|| TemplateError::Codec("expression instruction count exceeds u32::MAX".into()))?, "expression instruction")?;
    self.expr_instrs.extend(instrs);
    push_table(&mut self.expr_progs, ExprProg { range: (start, end), static_fuel, max_depth, max_stack }, "expression program")
  }
  fn lower_write(&mut self, exprs: &[ExprNode], expr: ExprId, ctx: WriteCtx, span: u32) -> Result<ExecOp, TemplateError> {
    if let Some(target) = self.try_lower_simple_ref(exprs, expr)? {
      return Ok(match target {
        SimpleRef::LocalField(slot, field) => ExecOp::WriteLocalField { slot, field, ctx, span },
        target => ExecOp::WriteRef { target, ctx, span },
      });
    }
    match exprs.get(expr.0 as usize) {
      Some(ExprNode::Binary { op: BinOp::Add, left, right })
        if let (Some(ExprNode::Local(slot)), Some(ExprNode::Literal(TemplateValue::Int(n)))) = (exprs.get(left.0 as usize), exprs.get(right.0 as usize))
          && let Ok(imm) = i32::try_from(*n) =>
      {
        Ok(ExecOp::WriteLocalAddInt { slot: *slot, imm, fallback_prog: self.compile_expr(exprs, expr)?, ctx, span })
      }
      Some(ExprNode::Ternary { cond, then_expr, else_expr })
        if let Some(ExprNode::Field(base, field)) = exprs.get(cond.0 as usize)
          && let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize)
          && let (Some(ExprNode::Literal(tv)), Some(ExprNode::Literal(ev))) = (exprs.get(then_expr.0 as usize), exprs.get(else_expr.0 as usize)) =>
      {
        let field = self.push_pool(field)?;
        let pre = self.pre_render_literal(tv, ctx)?.and_then(|ts| self.pre_render_literal(ev, ctx).transpose().map(|r| r.map(|es| (ts, es)))).transpose()?;
        let (then_str, else_str, has_pre_rendered) = pre.map_or(((0, 0), (0, 0), false), |(ts, es)| (ts, es, true));
        let (then_prog, else_prog) = (self.compile_expr(exprs, *then_expr)?, self.compile_expr(exprs, *else_expr)?);
        let idx = push_table(&mut self.ternaries, TernaryFieldExec { slot: *slot, field, then_prog, else_prog, then_str, else_str, has_pre_rendered, ctx, span }, "ternary op")?;
        Ok(ExecOp::WriteLocalFieldTernary(idx))
      }
      _ => Ok(ExecOp::WriteExpr { prog_idx: self.compile_expr(exprs, expr)?, ctx, span }),
    }
  }
  fn emit_block(&mut self, exprs: &[ExprNode], ir_ops: &[IrOp], depth: usize) -> Result<(OpRange, u32, BlockBatch), TemplateError> {
    if depth > MAX_EXEC_BUILD_DEPTH {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: MAX_EXEC_BUILD_DEPTH }, SourceSpan::default()));
    }
    let mut local_ops = Vec::with_capacity(ir_ops.len());
    let (mut est_bytes, mut batch) = (0u32, BlockBatch { static_fuel: 0, static_bytes: 0, max_depth: 0, straight_line: true });
    for op in ir_ops {
      let eop = match op {
        IrOp::StaticHtml(h) => {
          let span = self.push_pool(h)?;
          est_bytes = est_bytes.saturating_add(span.1);
          batch.static_bytes = batch.static_bytes.saturating_add(span.1);
          batch.static_fuel = batch.static_fuel.saturating_add(1);
          ExecOp::StaticHtml(span)
        }
        IrOp::TextExpr { expr, span, .. } | IrOp::RawExpr { expr, span } => {
          let ctx = match op {
            IrOp::TextExpr { context, .. } => (*context).into(),
            _ => WriteCtx::Raw,
          };
          est_bytes = est_bytes.saturating_add(match ctx {
            WriteCtx::SrcsetAttr => 80,
            WriteCtx::UrlAttr => 40,
            _ => 16,
          });
          let sp = self.push_span(*span)?;
          let e = self.lower_write(exprs, *expr, ctx, sp)?;
          self.account_straight_line_op(&e, &mut batch);
          e
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          batch.straight_line = false;
          est_bytes = est_bytes.saturating_add(32);
          let (sp, (parts, _, _)) = (self.push_span(*span)?, self.emit_block(exprs, parts, depth + 1)?);
          ExecOp::SanitizedAttr(push_table(&mut self.sanitized, SanitizedExec { kind: *kind, parts, span: sp }, "sanitized attr")?)
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          est_bytes = est_bytes.saturating_add(u32::try_from(prefix.len()).unwrap_or(u32::MAX)).saturating_add(12);
          if let [IrOp::TextExpr { expr, span: expr_span, .. }] = parts.as_slice() {
            let (prefix_quote, sp) = (self.push_pool_parts(prefix, Some(*quote))?, self.push_span(*expr_span)?);
            let target = if let Some(r) = self.try_lower_simple_ref(exprs, *expr)? {
              let (f, md) = r.fuel_and_depth();
              (batch.static_fuel, batch.max_depth) = (batch.static_fuel.saturating_add(f), batch.max_depth.max(md));
              GuardedTarget::Ref(r)
            } else {
              batch.straight_line = false;
              GuardedTarget::Expr(self.compile_expr(exprs, *expr)?)
            };
            ExecOp::GuardedAttrExpr(push_table(&mut self.guarded_exprs, GuardedExprExec { prefix_quote, quote: *quote, target, span: sp }, "guarded attr expr")?)
          } else {
            batch.straight_line = false;
            let (prefix, sp, (parts, _, _)) = (self.push_pool(prefix)?, self.push_span(*span)?, self.emit_block(exprs, parts, depth + 1)?);
            ExecOp::GuardedAttr(push_table(&mut self.guarded, GuardedExec { prefix, quote: *quote, parts, span: sp }, "guarded attr")?)
          }
        }
        IrOp::Conditional { branches, else_ops } => {
          batch.straight_line = false;
          let default_span = branches.first().map_or(Ok(0), |&(_, sp, _)| self.push_span(sp))?;
          let mut b_exec = Vec::with_capacity(branches.len());
          for &(cond, sp, ref bops) in branches {
            b_exec.push((self.compile_expr(exprs, cond)?, self.push_span(sp)?, self.emit_block(exprs, bops, depth + 1)?.0));
          }
          let else_range = self.emit_block(exprs, else_ops, depth + 1)?.0;
          ExecOp::Cond(push_table(&mut self.conds, CondExec { branches: b_exec, else_range, default_span }, "conditional op")?)
        }
        IrOp::Loop { iterable, item_slot, index_slot, span, body, else_ops } => {
          batch.straight_line = false;
          for s in [Some(*item_slot), *index_slot].into_iter().flatten() {
            self.max_slots = self.max_slots.max(s.saturating_add(1));
          }
          let (iterable_prog, sp) = (self.compile_expr(exprs, *iterable)?, self.push_span(*span)?);
          let ((body, est_body_bytes, batch), else_range) = (self.emit_block(exprs, body, depth + 1)?, self.emit_block(exprs, else_ops, depth + 1)?.0);
          let le = LoopExec { iterable_prog, item_slot: *item_slot, index_slot: index_slot.unwrap_or(0), has_index: index_slot.is_some(), span: sp, body, else_range, est_body_bytes, batch };
          ExecOp::Loop(push_table(&mut self.loops, le, "loop op")?)
        }
        IrOp::SlotOutlet { name, fallback } => {
          batch.straight_line = false;
          let (has_name, name) = match name {
            Some(n) => (true, self.push_pool(n)?),
            None => (false, (0, 0)),
          };
          let fallback = self.emit_block(exprs, fallback, depth + 1)?.0;
          ExecOp::SlotOutlet(push_table(&mut self.slots, SlotExec { name, has_name, fallback }, "slot outlet")?)
        }
        IrOp::ComponentCall { name, props, slots } => {
          batch.straight_line = false;
          let name = self.push_pool(name)?;
          let (mut fast_props, mut has_dup_props, mut has_props_key) = (Vec::with_capacity(props.len()), false, false);
          let mut seen_props = (props.len() > 8).then(|| HashSet::<&str>::with_capacity(props.len()));
          for (i, (k, arg)) in props.iter().enumerate() {
            has_props_key |= k == "props";
            if !has_dup_props {
              has_dup_props = match seen_props.as_mut() {
                Some(set) => !set.insert(k.as_str()),
                None => props[..i].iter().any(|(prev, _)| prev == k),
              };
            }
            let kspan = self.push_pool(k)?;
            let farg = match arg {
              PropArg::Static(v) => FastPropArg::Static(v.clone()),
              PropArg::Expr { expr, span } => {
                let sp = self.push_span(*span)?;
                match self.try_lower_simple_ref(exprs, *expr)? {
                  Some(target) => FastPropArg::Ref { target, span: sp },
                  None => FastPropArg::Expr { prog_idx: self.compile_expr(exprs, *expr)?, span: sp },
                }
              }
            };
            fast_props.push((kspan, farg));
          }
          let (mut slot_ranges, mut slot_est) = (Vec::with_capacity(slots.len()), 0u32);
          for (sname, sops) in slots {
            let sspan = self.push_pool(sname)?;
            let (range, s_est, s_batch) = self.emit_block(exprs, sops, depth + 1)?;
            slot_est = slot_est.saturating_add(s_est);
            slot_ranges.push(ComponentSlot { name: sspan, range, batch: s_batch });
          }
          est_bytes = est_bytes.saturating_add(slot_est.saturating_add(64));
          ExecOp::ComponentCall(push_table(&mut self.components, ComponentExec { name, props: fast_props, slots: slot_ranges, has_dup_props, has_props_key }, "component call")?)
        }
      };
      local_ops.push(eop);
    }
    let final_ops = if !batch.straight_line && local_ops.len() >= 2 { self.batch_segments(local_ops)? } else { local_ops };
    let start_u32 = checked_u32(self.ops.len(), "exec op")?;
    let end_u32 = checked_u32(self.ops.len().checked_add(final_ops.len()).ok_or_else(|| TemplateError::Codec("exec op count exceeds u32::MAX".into()))?, "exec op")?;
    self.ops.extend(final_ops);
    Ok(((start_u32, end_u32), est_bytes, batch))
  }
  fn straight_line_op_cost(&self, op: &ExecOp) -> Option<(u32, u32, u16)> {
    match *op {
      ExecOp::StaticHtml(span) => Some((1, span.1, 0)),
      ExecOp::WriteLocalField { .. } => Some((3, 0, 2)),
      ExecOp::WriteRef { target, .. } => {
        let (f, d) = target.fuel_and_depth();
        Some((f, 0, d))
      }
      ExecOp::WriteLocalAddInt { .. } => Some((4, 0, 2)),
      ExecOp::WriteLocalFieldTernary(_) => Some((5, 0, 2)),
      ExecOp::WriteExpr { prog_idx, .. } => {
        let ep = self.expr_progs[prog_idx as usize];
        Some((1u32.saturating_add(ep.static_fuel), 0, ep.max_depth))
      }
      ExecOp::GuardedAttrExpr(idx) => match self.guarded_exprs[idx as usize].target {
        GuardedTarget::Ref(r) => {
          let (f, d) = r.fuel_and_depth();
          Some((f, 0, d))
        }
        GuardedTarget::Expr(_) => None,
      },
      _ => None,
    }
  }
  fn batch_segments(&mut self, ops: Vec<ExecOp>) -> Result<Vec<ExecOp>, TemplateError> {
    let mut out = Vec::with_capacity(ops.len());
    let mut i = 0usize;
    while i < ops.len() {
      let mut seg_batch = BlockBatch { static_fuel: 0, static_bytes: 0, max_depth: 0, straight_line: true };
      let run_start = i;
      while i < ops.len()
        && let Some((f, b, d)) = self.straight_line_op_cost(&ops[i])
      {
        seg_batch.static_fuel = seg_batch.static_fuel.saturating_add(f);
        seg_batch.static_bytes = seg_batch.static_bytes.saturating_add(b);
        seg_batch.max_depth = seg_batch.max_depth.max(d);
        i += 1;
      }
      if i - run_start >= 2 {
        let s = checked_u32(self.ops.len(), "exec op")?;
        let e = checked_u32(self.ops.len().checked_add(i - run_start).ok_or_else(|| TemplateError::Codec("exec op count exceeds u32::MAX".into()))?, "exec op")?;
        self.ops.extend_from_slice(&ops[run_start..i]);
        let idx = push_table(&mut self.batches, BatchSeg { range: (s, e), batch: seg_batch }, "batch segment")?;
        out.push(ExecOp::BatchRun(idx));
      } else if i > run_start {
        out.push(ops[run_start]);
      }
      if i < ops.len() {
        out.push(ops[i]);
        i += 1;
      }
    }
    Ok(out)
  }
  fn account_straight_line_op(&self, op: &ExecOp, batch: &mut BlockBatch) {
    if let Some((fuel, bytes, depth)) = self.straight_line_op_cost(op) {
      batch.static_fuel = batch.static_fuel.saturating_add(fuel);
      batch.static_bytes = batch.static_bytes.saturating_add(bytes);
      batch.max_depth = batch.max_depth.max(depth);
    } else {
      batch.straight_line = false;
    }
  }
}

#[derive(Debug, Default)]
struct ExecSlot(OnceLock<Result<Arc<ExecProgram>, TemplateError>>);
impl Clone for ExecSlot {
  fn clone(&self) -> Self {
    Self(OnceLock::new())
  }
}
impl PartialEq for ExecSlot {
  fn eq(&self, _: &Self) -> bool {
    true
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
  pub hash: Blake3Hash,
  pub frontmatter: Option<Frontmatter>,
  pub prop_schema: PropSchema,
  pub imports: Vec<TemplateImport>,
  pub exprs: Vec<ExprNode>,
  pub fm_slots: u32,
  pub ops: Vec<IrOp>,
  pub estimated_size: usize,
  #[serde(skip)]
  inline_summary: InlineSummary,
  #[serde(skip)]
  exec: ExecSlot,
}
impl CompiledTemplate {
  pub(crate) fn from_compiled(hash: Blake3Hash, frontmatter: Option<Frontmatter>, prop_schema: PropSchema, imports: Vec<TemplateImport>, exprs: Vec<ExprNode>, fm_slots: u32, ops: Vec<IrOp>) -> Self {
    let (mut has_host_call, mut expr_lit_bytes) = (false, 0usize);
    for node in &exprs {
      match node {
        ExprNode::Call { .. } => has_host_call = true,
        ExprNode::Literal(TemplateValue::String(s)) => expr_lit_bytes = expr_lit_bytes.saturating_add(s.len()),
        _ => {}
      }
    }
    let (mut inline_summary, estimated_size) = walk_ops_summary(frontmatter.as_ref(), exprs.len(), expr_lit_bytes, &ops, None, None, |_| Ok(())).unwrap_or((InlineSummary::default(), 64));
    inline_summary.has_host_call = has_host_call;
    Self { hash, frontmatter, prop_schema, imports, exprs, fm_slots, ops, estimated_size, inline_summary, exec: ExecSlot::default() }
  }
  #[inline]
  pub(crate) fn summary_flags(&self) -> (bool, bool, bool, usize) {
    (self.inline_summary.has_host_call, self.inline_summary.has_loop, self.inline_summary.has_component_call, self.inline_summary.op_count)
  }
  #[inline]
  pub(crate) fn exec_program(&self) -> Result<&ExecProgram, TemplateError> {
    self
      .exec
      .0
      .get_or_init(|| ExecProgram::build(self.frontmatter.as_ref(), &self.exprs, &self.ops, self.fm_slots, self.estimated_size, self.inline_summary.op_count).map(Arc::new))
      .as_ref()
      .map(Arc::as_ref)
      .map_err(Clone::clone)
  }
  #[inline]
  pub(crate) fn exec_program_arc(&self) -> Result<Arc<ExecProgram>, TemplateError> {
    self
      .exec
      .0
      .get_or_init(|| ExecProgram::build(self.frontmatter.as_ref(), &self.exprs, &self.ops, self.fm_slots, self.estimated_size, self.inline_summary.op_count).map(Arc::new))
      .as_ref()
      .map(Arc::clone)
      .map_err(Clone::clone)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    encode_postcard(self).map_err(|e| TemplateError::Codec(e.to_string()))
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    Self::from_postcard_with_limits(b, &VmLimits::default())
  }
  pub fn from_postcard_with_limits(b: &[u8], limits: &VmLimits) -> Result<Self, TemplateError> {
    let max_depth = limits.max_depth.saturating_add(4).min(DEFAULT_MAX_POSTCARD_DEPTH);
    let mut tpl: Self = decode_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, max_depth).map_err(|e| match e {
      PostcardDecodeError::DepthExceeded { .. } => TemplateError::vm(VmErrorKind::DepthExceeded { limit: limits.max_depth }, SourceSpan::default()),
      other => TemplateError::from(other),
    })?;
    tpl.validate_decoded(limits.max_depth)?;
    Ok(tpl)
  }
  fn validate_decoded(&mut self, max_depth: usize) -> Result<(), TemplateError> {
    let len = self.exprs.len();
    if len > MAX_EXPR_NODES {
      return Err(TemplateError::Codec(format!("expression arena length {len} exceeds maximum of {MAX_EXPR_NODES}")));
    }
    let check_id = |id: ExprId| ((id.0 as usize) < len).then_some(id.0 as usize).ok_or_else(|| TemplateError::Codec(format!("expression index {} out of bounds (len {len})", id.0)));
    let max_fm_slots = self.frontmatter.as_ref().map_or(0, |fm| fm.bindings.len());
    if self.fm_slots as usize > max_fm_slots {
      return Err(TemplateError::Codec(format!("frontmatter slot count {} exceeds binding count {max_fm_slots}", self.fm_slots)));
    }
    if let Some(fm) = &self.frontmatter {
      for &(slot, expr_id, _) in &fm.bindings {
        if slot >= self.fm_slots {
          return Err(TemplateError::Codec(format!("frontmatter slot {slot} out of bounds ({})", self.fm_slots)));
        }
        check_id(expr_id)?;
      }
    }
    let (mut has_host_call, mut expr_lit_bytes, mut topo_ok) = (false, 0usize, true);
    let (mut s_m, mut h_m) = ([(0u32, 0u16, 0u32); 64], Vec::new());
    let metrics: &mut [(u32, u16, u32)] = if len <= s_m.len() {
      &mut s_m[..len]
    } else {
      h_m.resize(len, (0, 0, 0));
      &mut h_m
    };
    for (idx, node) in self.exprs.iter().enumerate() {
      match node {
        ExprNode::Call { args, .. } | ExprNode::List(args) if args.len() > MAX_EXPR_ARITY => {
          return Err(TemplateError::Codec(format!("expression arity {} exceeds maximum of {MAX_EXPR_ARITY}", args.len())));
        }
        ExprNode::Call { .. } => has_host_call = true,
        ExprNode::Literal(TemplateValue::String(s)) => expr_lit_bytes = expr_lit_bytes.saturating_add(s.len()),
        _ => {}
      }
      if topo_ok {
        let (mut max_child, mut weight, mut child_err) = (0u32, 1u32, None);
        for_each_expr_child(node, |cid| {
          if child_err.is_some() || !topo_ok {
            return;
          }
          match cid.0 as usize {
            cidx if cidx < idx => (max_child, weight) = (max_child.max(metrics[cidx].0), weight.saturating_add(metrics[cidx].2)),
            cidx if cidx >= len => child_err = Some(TemplateError::Codec(format!("expression index {} out of bounds (len {len})", cid.0))),
            _ => topo_ok = false,
          }
        });
        if let Some(e) = child_err {
          return Err(e);
        }
        if topo_ok {
          metrics[idx] = validate_node_metrics(node, max_child, weight, max_depth, |cid| usize::from(metrics[cid.0 as usize].1))?;
        }
      }
    }
    if !topo_ok {
      let (mut state, mut stack) = (vec![0u8; len], Vec::new());
      metrics.fill((0, 0, 0));
      for root in 0..len {
        if state[root] != 0 {
          continue;
        }
        stack.push((root, false));
        while let Some((idx, expanded)) = stack.pop() {
          if expanded {
            let (mut max_child, mut weight) = (0u32, 1u32);
            for_each_expr_child(&self.exprs[idx], |cid| {
              let c = metrics[cid.0 as usize];
              (max_child, weight) = (max_child.max(c.0), weight.saturating_add(c.2));
            });
            (metrics[idx], state[idx]) = (validate_node_metrics(&self.exprs[idx], max_child, weight, max_depth, |cid| usize::from(metrics[cid.0 as usize].1))?, 2);
            continue;
          }
          if state[idx] == 2 {
            continue;
          }
          if state[idx] == 1 {
            return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
          }
          state[idx] = 1;
          stack.push((idx, true));
          let mut child_err = None;
          for_each_expr_child(&self.exprs[idx], |cid| {
            if child_err.is_none() {
              match check_id(cid) {
                Ok(cidx) if state[cidx] == 1 => child_err = Some(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default())),
                Ok(cidx) if state[cidx] == 0 => stack.push((cidx, false)),
                Ok(_) => {}
                Err(e) => child_err = Some(e),
              }
            }
          });
          if let Some(e) = child_err {
            return Err(e);
          }
        }
      }
    }
    let mut total_expanded = 0usize;
    let mut add_root_weight = |id: ExprId| -> Result<(), TemplateError> {
      total_expanded = total_expanded.saturating_add(metrics[check_id(id)?].2 as usize);
      (total_expanded <= MAX_EXPR_NODES).then_some(()).ok_or_else(|| TemplateError::Codec(format!("total expanded expression size {total_expanded} exceeds maximum of {MAX_EXPR_NODES}")))
    };
    if let Some(fm) = &self.frontmatter {
      for &(_, expr_id, _) in &fm.bindings {
        add_root_weight(expr_id)?;
      }
    }
    let (mut summary, estimated_size) = walk_ops_summary(self.frontmatter.as_ref(), len, expr_lit_bytes, &self.ops, Some(max_depth), Some(self.fm_slots), add_root_weight)?;
    summary.has_host_call = has_host_call;
    (self.estimated_size, self.inline_summary, self.exec) = (estimated_size, summary, ExecSlot::default());
    Ok(())
  }
}

fn validate_node_metrics(node: &ExprNode, max_child: u32, weight: u32, max_depth: usize, child_peak: impl Fn(ExprId) -> usize) -> Result<(u32, u16, u32), TemplateError> {
  let d = max_child.saturating_add(1);
  if d as usize > max_depth {
    return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
  }
  if weight as usize > MAX_EXPR_NODES {
    return Err(TemplateError::Codec(format!("expanded expression size {weight} exceeds maximum of {MAX_EXPR_NODES}")));
  }
  let peak = match node {
    ExprNode::Literal(_) | ExprNode::Local(_) | ExprNode::Var(_) | ExprNode::PropsMap | ExprNode::PropField(_) => 1,
    ExprNode::PropIndex(a) | ExprNode::Field(a, _) | ExprNode::Not(a) | ExprNode::Neg(a) => child_peak(*a).max(1),
    ExprNode::Binary { op: BinOp::Or | BinOp::And, left, right } => child_peak(*left).max(child_peak(*right)).max(1),
    ExprNode::Index(a, b) | ExprNode::Binary { left: a, right: b, .. } => child_peak(*a).max(child_peak(*b).saturating_add(1)).max(1),
    ExprNode::Ternary { cond, then_expr, else_expr } => child_peak(*cond).max(child_peak(*then_expr)).max(child_peak(*else_expr)).max(1),
    ExprNode::Call { args, .. } | ExprNode::List(args) => args.iter().enumerate().fold(1usize, |p, (i, &arg)| p.max(i.saturating_add(child_peak(arg)))),
  };
  (peak <= MAX_EXPR_STACK).then_some((d, peak as u16, weight)).ok_or_else(|| TemplateError::Codec(format!("expression stack depth {peak} exceeds maximum of {MAX_EXPR_STACK}")))
}

fn for_each_expr_child(node: &ExprNode, mut f: impl FnMut(ExprId)) {
  match node {
    ExprNode::Literal(_) | ExprNode::Local(_) | ExprNode::Var(_) | ExprNode::PropsMap | ExprNode::PropField(_) => {}
    ExprNode::PropIndex(a) | ExprNode::Field(a, _) | ExprNode::Not(a) | ExprNode::Neg(a) => f(*a),
    ExprNode::Index(a, b) | ExprNode::Binary { left: a, right: b, .. } => {
      f(*a);
      f(*b);
    }
    ExprNode::Ternary { cond, then_expr, else_expr } => {
      f(*cond);
      f(*then_expr);
      f(*else_expr);
    }
    ExprNode::Call { args, .. } | ExprNode::List(args) => args.iter().copied().for_each(f),
  }
}

pub(crate) fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(TEMPLATE_HASH_DOMAIN).update_len_prefixed(source.as_bytes());
  if !props.is_empty()
    && let Ok(encoded) = encode_postcard(props)
  {
    h.update_len_prefixed(&encoded);
  }
  h.finalize()
}
