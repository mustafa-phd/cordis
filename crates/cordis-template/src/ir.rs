use std::collections::{BTreeMap, HashMap};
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

#[inline]
fn checked_u32(val: usize, what: &'static str) -> Result<u32, TemplateError> {
  u32::try_from(val).map_err(|_| TemplateError::Codec(format!("{what} count {val} exceeds u32::MAX")))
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

struct OpsWalker<F> {
  max_depth: Option<usize>,
  validate_fm_slots: Option<u32>,
  check_expr: F,
  summary: InlineSummary,
  est_bytes: usize,
}

impl<F: FnMut(ExprId) -> Result<(), TemplateError>> OpsWalker<F> {
  fn walk(&mut self, ops: &[IrOp], depth: usize) -> Result<(), TemplateError> {
    if let Some(limit) = self.max_depth
      && depth > limit
    {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit }, SourceSpan::default()));
    }
    for op in ops {
      self.summary.op_count = self.summary.op_count.saturating_add(1);
      match op {
        IrOp::StaticHtml(s) => self.est_bytes = self.est_bytes.saturating_add(s.len()),
        IrOp::TextExpr { expr, .. } | IrOp::RawExpr { expr, .. } => {
          self.est_bytes = self.est_bytes.saturating_add(32);
          (self.check_expr)(*expr)?;
        }
        IrOp::SanitizedAttr { parts, .. } => {
          self.est_bytes = self.est_bytes.saturating_add(32);
          self.walk(parts, depth + 1)?;
        }
        IrOp::GuardedAttr { prefix, parts, .. } => {
          self.est_bytes = self.est_bytes.saturating_add(prefix.len()).saturating_add(2);
          self.walk(parts, depth + 1)?;
        }
        IrOp::Conditional { branches, else_ops } => {
          for (cond, _, bops) in branches {
            (self.check_expr)(*cond)?;
            self.walk(bops, depth + 1)?;
          }
          self.walk(else_ops, depth + 1)?;
        }
        IrOp::Loop { iterable, item_slot, index_slot, body, else_ops, .. } => {
          self.summary.has_loop = true;
          if let Some(fm_slots) = self.validate_fm_slots {
            let max_slot = (fm_slots as u64).saturating_add((depth as u64).saturating_add(1).saturating_mul(2)).min(u32::MAX as u64 - 1) as u32;
            if *item_slot >= max_slot {
              return Err(TemplateError::Codec(format!("loop item_slot {item_slot} out of bounds (max {max_slot})")));
            }
            if let Some(idx_slot) = *index_slot
              && idx_slot >= max_slot
            {
              return Err(TemplateError::Codec(format!("loop index_slot {idx_slot} out of bounds (max {max_slot})")));
            }
          }
          (self.check_expr)(*iterable)?;
          self.walk(body, depth + 1)?;
          self.walk(else_ops, depth + 1)?;
        }
        IrOp::SlotOutlet { fallback, .. } => {
          self.walk(fallback, depth + 1)?;
        }
        IrOp::ComponentCall { props, slots, .. } => {
          self.summary.has_component_call = true;
          self.summary.op_count = self.summary.op_count.saturating_add(props.len());
          for (_, arg) in props {
            match arg {
              PropArg::Static(TemplateValue::String(s)) => self.est_bytes = self.est_bytes.saturating_add(s.len()),
              PropArg::Static(_) => {}
              PropArg::Expr { expr, .. } => (self.check_expr)(*expr)?,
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

fn walk_ops_summary(
  frontmatter: Option<&Frontmatter>, exprs_len: usize, expr_lit_bytes: usize, ops: &[IrOp], max_depth: Option<usize>, validate_fm_slots: Option<u32>,
  check_expr: impl FnMut(ExprId) -> Result<(), TemplateError>,
) -> Result<(InlineSummary, usize), TemplateError> {
  let op_count = frontmatter.map_or(0, |fm| fm.bindings.len()).saturating_add(exprs_len);
  let mut walker = OpsWalker { max_depth, validate_fm_slots, check_expr, summary: InlineSummary { op_count, ..InlineSummary::default() }, est_bytes: expr_lit_bytes };
  walker.walk(ops, 0)?;
  Ok((walker.summary, walker.est_bytes.max(64)))
}

fn compute_template_summary(frontmatter: Option<&Frontmatter>, exprs: &[ExprNode], ops: &[IrOp]) -> (InlineSummary, usize) {
  let mut has_host_call = false;
  let mut expr_lit_bytes = 0usize;
  for node in exprs {
    match node {
      ExprNode::Call { .. } => has_host_call = true,
      ExprNode::Literal(TemplateValue::String(s)) => expr_lit_bytes = expr_lit_bytes.saturating_add(s.len()),
      _ => {}
    }
  }
  let (mut summary, estimated_size) = walk_ops_summary(frontmatter, exprs.len(), expr_lit_bytes, ops, None, None, |_| Ok(())).unwrap_or_else(|_| (InlineSummary::default(), 64));
  summary.has_host_call = has_host_call;
  (summary, estimated_size)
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
  PushStr { off: u32, len: u32 },
  PushConst(u32),
  LoadLocal(u32),
  LoadLocalField { slot: u32, field_off: u32, field_len: u32 },
  LoadPropField { prop_id: u32, check_props_key: bool },
  LoadPropsMap,
  Field { field_off: u32, field_len: u32 },
  Index,
  PropIndex,
  Not,
  Neg,
  Bin(BinOp),
  CheckHost { name_off: u32, name_len: u32 },
  Call { name_off: u32, name_len: u32, argc: u32 },
  MakeList(u32),
  JumpIfFalse { target: u32 },
  ShortCircuit { is_or: bool, target: u32 },
  Jump { target: u32 },
  BranchGuard { fuel: u32, max_depth: u16 },
  OobErr(u32),
  StackOverflowErr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExprProg {
  start: u32,
  end: u32,
  static_fuel: u32,
  max_depth: u16,
  max_stack: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecOp {
  StaticHtml { off: u32, len: u32 },
  WriteLocal { slot: u32, ctx: WriteCtx, span: u32 },
  WriteLocalField { slot: u32, field_off: u32, field_len: u32, ctx: WriteCtx, span: u32 },
  WritePropField { prop_id: u32, ctx: WriteCtx, span: u32, check_props_key: bool },
  WriteLocalAddInt { slot: u32, imm: i32, fallback_prog: u32, ctx: WriteCtx, span: u32 },
  WriteLocalFieldTernary(u32),
  WriteExpr { prog_idx: u32, ctx: WriteCtx, span: u32 },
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
  field_off: u32,
  field_len: u32,
  then_prog: u32,
  else_prog: u32,
  then_off: u32,
  then_len: u32,
  else_off: u32,
  else_len: u32,
  has_pre_rendered: bool,
  ctx: WriteCtx,
  span: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CondExec {
  branches: Vec<(u32, u32, u32, u32)>,
  else_start: u32,
  else_end: u32,
  default_span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoopExec {
  iterable_prog: u32,
  item_slot: u32,
  index_slot: u32,
  has_index: bool,
  span: u32,
  body_start: u32,
  body_end: u32,
  else_start: u32,
  else_end: u32,
  est_body_bytes: u32,
  body_static_fuel: u32,
  body_static_bytes: u32,
  body_max_depth: u16,
  body_straight_line: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SanitizedExec {
  kind: SanitizedAttrKind,
  parts_start: u32,
  parts_end: u32,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardedExec {
  prefix_off: u32,
  prefix_len: u32,
  quote: char,
  parts_start: u32,
  parts_end: u32,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardedTarget {
  Local(u32),
  LocalField { slot: u32, field_off: u32, field_len: u32 },
  PropField { prop_id: u32, check_props_key: bool },
  Expr(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GuardedExprExec {
  prefix_quote_off: u32,
  prefix_quote_len: u32,
  quote: char,
  target: GuardedTarget,
  span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotExec {
  name_off: u32,
  name_len: u32,
  has_name: bool,
  fb_start: u32,
  fb_end: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum FastPropArg {
  Static(TemplateValue),
  Local { slot: u32, span: u32 },
  LocalField { slot: u32, field_off: u32, field_len: u32, span: u32 },
  PropField { prop_id: u32, check_props_key: bool, span: u32 },
  Expr { prog_idx: u32, span: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ComponentSlot {
  pub(crate) name_off: u32,
  pub(crate) name_len: u32,
  pub(crate) start: u32,
  pub(crate) end: u32,
  pub(crate) static_fuel: u32,
  pub(crate) static_bytes: u32,
  pub(crate) max_depth: u16,
  pub(crate) straight_line: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct ComponentExec {
  name_off: u32,
  name_len: u32,
  props: Vec<(u32, u32, FastPropArg)>,
  slots: Vec<ComponentSlot>,
  has_dup_props: bool,
  has_props_key: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct ExecProgram {
  pool: String,
  prop_names: Vec<(u32, u32)>,
  consts: Vec<TemplateValue>,
  spans: Vec<SourceSpan>,
  ops: Vec<ExecOp>,
  expr_instrs: Vec<ExprInstr>,
  expr_progs: Vec<ExprProg>,
  fm_bindings: Vec<(u32, u32, u32)>,
  root_start: u32,
  root_end: u32,
  root_static_fuel: u32,
  root_static_bytes: u32,
  root_max_depth: u16,
  root_straight_line: bool,
  max_slots: u32,
  ternaries: Vec<TernaryFieldExec>,
  conds: Vec<CondExec>,
  loops: Vec<LoopExec>,
  sanitized: Vec<SanitizedExec>,
  guarded: Vec<GuardedExec>,
  guarded_exprs: Vec<GuardedExprExec>,
  slots: Vec<SlotExec>,
  components: Vec<ComponentExec>,
}

#[allow(clippy::type_complexity)]
impl ExecProgram {
  #[inline]
  pub(crate) fn pool_str(&self, off: u32, len: u32) -> &str {
    let start = off as usize;
    &self.pool[start..start + len as usize]
  }
  #[inline]
  pub(crate) fn prop_name(&self, prop_id: u32) -> &str {
    let (off, len) = self.prop_names[prop_id as usize];
    self.pool_str(off, len)
  }
  #[inline]
  pub(crate) fn prop_names(&self) -> &[(u32, u32)] {
    &self.prop_names
  }
  #[inline]
  pub(crate) fn const_val(&self, idx: u32) -> &TemplateValue {
    &self.consts[idx as usize]
  }
  #[inline]
  pub(crate) fn span(&self, idx: u32) -> SourceSpan {
    self.spans.get(idx as usize).copied().unwrap_or_default()
  }
  #[inline]
  pub(crate) fn root_range(&self) -> (u32, u32) {
    (self.root_start, self.root_end)
  }
  #[inline]
  pub(crate) fn root_batch_info(&self) -> (u32, u32, u16, bool) {
    (self.root_static_fuel, self.root_static_bytes, self.root_max_depth, self.root_straight_line)
  }
  #[inline]
  pub(crate) fn max_slots(&self) -> u32 {
    self.max_slots
  }
  #[inline]
  pub(crate) fn fm_bindings(&self) -> &[(u32, u32, u32)] {
    &self.fm_bindings
  }
  #[inline]
  pub(crate) fn ops_slice(&self, start: u32, end: u32) -> &[ExecOp] {
    &self.ops[start as usize..end as usize]
  }
  #[inline]
  pub(crate) fn expr_prog(&self, idx: u32) -> (&[ExprInstr], u32, u16, u16) {
    let ep = self.expr_progs[idx as usize];
    (&self.expr_instrs[ep.start as usize..ep.end as usize], ep.static_fuel, ep.max_depth, ep.max_stack)
  }
  #[inline]
  pub(crate) fn ternary(&self, idx: u32) -> (u32, &str, u32, u32, Option<(&str, &str)>, WriteCtx, SourceSpan) {
    let t = self.ternaries[idx as usize];
    let pre = t.has_pre_rendered.then(|| (self.pool_str(t.then_off, t.then_len), self.pool_str(t.else_off, t.else_len)));
    (t.slot, self.pool_str(t.field_off, t.field_len), t.then_prog, t.else_prog, pre, t.ctx, self.span(t.span))
  }
  #[inline]
  pub(crate) fn cond(&self, idx: u32) -> (&[(u32, u32, u32, u32)], u32, u32, SourceSpan) {
    let c = &self.conds[idx as usize];
    (&c.branches, c.else_start, c.else_end, self.span(c.default_span))
  }
  #[inline]
  pub(crate) fn loop_info(&self, idx: u32) -> (u32, u32, Option<u32>, SourceSpan, u32, u32, u32, u32, u32, u32, u32, u16, bool) {
    let l = self.loops[idx as usize];
    (
      l.iterable_prog,
      l.item_slot,
      l.has_index.then_some(l.index_slot),
      self.span(l.span),
      l.body_start,
      l.body_end,
      l.else_start,
      l.else_end,
      l.est_body_bytes,
      l.body_static_fuel,
      l.body_static_bytes,
      l.body_max_depth,
      l.body_straight_line,
    )
  }
  #[inline]
  pub(crate) fn sanitized(&self, idx: u32) -> (SanitizedAttrKind, u32, u32, SourceSpan) {
    let s = self.sanitized[idx as usize];
    (s.kind, s.parts_start, s.parts_end, self.span(s.span))
  }
  #[inline]
  pub(crate) fn guarded(&self, idx: u32) -> (&str, char, u32, u32, SourceSpan) {
    let g = self.guarded[idx as usize];
    (self.pool_str(g.prefix_off, g.prefix_len), g.quote, g.parts_start, g.parts_end, self.span(g.span))
  }
  #[inline]
  pub(crate) fn guarded_expr(&self, idx: u32) -> (&str, char, GuardedTarget, SourceSpan) {
    let g = self.guarded_exprs[idx as usize];
    (self.pool_str(g.prefix_quote_off, g.prefix_quote_len), g.quote, g.target, self.span(g.span))
  }
  #[inline]
  pub(crate) fn slot(&self, idx: u32) -> (&str, u32, u32) {
    let s = self.slots[idx as usize];
    let key = if s.has_name { self.pool_str(s.name_off, s.name_len) } else { DEFAULT_SLOT };
    (key, s.fb_start, s.fb_end)
  }
  #[inline]
  pub(crate) fn component_count(&self) -> usize {
    self.components.len()
  }
  #[inline]
  pub(crate) fn component(&self, idx: u32) -> (&str, &[(u32, u32, FastPropArg)], &[ComponentSlot], bool, bool) {
    let c = &self.components[idx as usize];
    (self.pool_str(c.name_off, c.name_len), &c.props, &c.slots, c.has_dup_props, c.has_props_key)
  }
}

type BlockStats = (u32, u32, u32, u16, bool);

impl ExecProgram {
  fn build(frontmatter: Option<&Frontmatter>, exprs: &[ExprNode], root_ops: &[IrOp], fm_slots: u32, est_pool: usize, est_ops: usize) -> Result<Self, TemplateError> {
    let mut prog = Self { pool: String::with_capacity(est_pool), spans: vec![SourceSpan::default()], ops: Vec::with_capacity(est_ops), max_slots: fm_slots, ..Self::default() };
    if let Some(fm) = frontmatter {
      prog.fm_bindings.reserve(fm.bindings.len());
      for &(slot, expr, sp) in &fm.bindings {
        let prog_idx = prog.compile_expr(exprs, expr)?;
        let sp_idx = prog.push_span(sp)?;
        prog.fm_bindings.push((slot, prog_idx, sp_idx));
      }
    }
    let (root_start, root_end, (_, root_static_fuel, root_static_bytes, root_max_depth, root_straight_line)) = prog.emit_block(exprs, root_ops, 0)?;
    prog.root_start = root_start;
    prog.root_end = root_end;
    prog.root_static_fuel = root_static_fuel;
    prog.root_static_bytes = root_static_bytes;
    prog.root_max_depth = root_max_depth;
    prog.root_straight_line = root_straight_line;
    Ok(prog)
  }
  fn intern_prop(&mut self, name: &str) -> Result<u32, TemplateError> {
    if let Some(idx) = self.prop_names.iter().position(|&(off, len)| len as usize == name.len() && self.pool_str(off, len) == name) {
      return Ok(idx as u32);
    }
    let idx = checked_u32(self.prop_names.len(), "prop name")?;
    let (off, len) = self.push_pool(name)?;
    self.prop_names.push((off, len));
    Ok(idx)
  }
  fn push_pool(&mut self, s: &str) -> Result<(u32, u32), TemplateError> {
    let off = checked_u32(self.pool.len(), "string pool offset")?;
    let len = checked_u32(s.len(), "string pool entry")?;
    let _ = off.checked_add(len).ok_or_else(|| TemplateError::Codec("string pool length exceeds u32::MAX".into()))?;
    self.pool.push_str(s);
    Ok((off, len))
  }
  fn push_const(&mut self, val: TemplateValue) -> Result<u32, TemplateError> {
    let idx = checked_u32(self.consts.len(), "constant pool")?;
    self.consts.push(val);
    Ok(idx)
  }
  fn push_pool_with_char(&mut self, s: &str, ch: char) -> Result<(u32, u32), TemplateError> {
    let off = checked_u32(self.pool.len(), "string pool offset")?;
    let len = checked_u32(s.len().saturating_add(ch.len_utf8()), "string pool entry")?;
    let _ = off.checked_add(len).ok_or_else(|| TemplateError::Codec("string pool length exceeds u32::MAX".into()))?;
    self.pool.push_str(s);
    self.pool.push(ch);
    Ok((off, len))
  }
  fn push_span(&mut self, sp: SourceSpan) -> Result<u32, TemplateError> {
    if sp == SourceSpan::default() {
      return Ok(0);
    }
    let idx = checked_u32(self.spans.len(), "span table")?;
    self.spans.push(sp);
    Ok(idx)
  }
  fn pre_render_literal(&mut self, val: &TemplateValue, ctx: WriteCtx) -> Result<Option<(u32, u32)>, TemplateError> {
    let mut tmp = String::new();
    let quote = ctx == WriteCtx::AttrUnquoted;
    if quote {
      tmp.push('"');
    }
    match (val, ctx) {
      (TemplateValue::Null, WriteCtx::AttrUnquoted) => {}
      (TemplateValue::Null, _) => return Ok(Some((0, 0))),
      (TemplateValue::Bool(b), _) => tmp.push_str(if *b { "true" } else { "false" }),
      (TemplateValue::Int(n), _) => {
        let mut buf = [0u8; 21];
        let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_i64(*n, &mut buf)) else {
          return Ok(None);
        };
        tmp.push_str(s);
      }
      (TemplateValue::String(s), WriteCtx::Raw) => tmp.push_str(s),
      (TemplateValue::String(s), WriteCtx::Text) => cordis_ssr::write_escaped_text(s, &mut tmp),
      (TemplateValue::String(s), WriteCtx::AttrQuoted | WriteCtx::AttrUnquoted) => cordis_ssr::write_escaped_attr(s, &mut tmp),
      (TemplateValue::String(_), WriteCtx::UrlAttr | WriteCtx::SrcsetAttr | WriteCtx::StyleAttr) => return Ok(None),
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
          Some(next) if next <= MAX_EXPR_STACK => {
            self.cur_stack = next;
            if next > self.max_stack {
              self.max_stack = next;
            }
          }
          _ => self.overflowed = true,
        }
      }
      fn pop_stack(&mut self, n: usize) {
        match self.cur_stack.checked_sub(n) {
          Some(next) => self.cur_stack = next,
          None => self.overflowed = true,
        }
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
        let Some(node) = self.exprs.get(id.0 as usize) else {
          self.push_stack(1);
          self.instrs.push(ExprInstr::OobErr(id.0));
          return Ok((1, d));
        };
        match node {
          ExprNode::Literal(v) => {
            self.push_stack(1);
            let instr = match v {
              TemplateValue::Null => ExprInstr::PushNull,
              TemplateValue::Bool(b) => ExprInstr::PushBool(*b),
              TemplateValue::Int(n) => ExprInstr::PushInt(*n),
              TemplateValue::Float(f) => ExprInstr::PushFloat(*f),
              TemplateValue::String(s) => {
                let (off, len) = self.prog.push_pool(s)?;
                ExprInstr::PushStr { off, len }
              }
              other => ExprInstr::PushConst(self.prog.push_const(other.clone())?),
            };
            self.instrs.push(instr);
            Ok((1, d))
          }
          ExprNode::Local(slot) => {
            self.push_stack(1);
            self.instrs.push(ExprInstr::LoadLocal(*slot));
            Ok((1, d))
          }
          ExprNode::Var(name) => {
            self.push_stack(1);
            let prop_id = self.prog.intern_prop(name)?;
            self.instrs.push(ExprInstr::LoadPropField { prop_id, check_props_key: false });
            Ok((1, d))
          }
          ExprNode::PropsMap => {
            self.push_stack(1);
            self.instrs.push(ExprInstr::LoadPropsMap);
            Ok((1, d))
          }
          ExprNode::PropField(field) => {
            self.push_stack(1);
            let prop_id = self.prog.intern_prop(field)?;
            self.instrs.push(ExprInstr::LoadPropField { prop_id, check_props_key: true });
            Ok((1, d))
          }
          ExprNode::PropIndex(idx_expr) => {
            let (ifuel, idepth) = self.emit(*idx_expr, d)?;
            self.instrs.push(ExprInstr::PropIndex);
            Ok((ifuel.saturating_add(1), idepth.max(d)))
          }
          ExprNode::Field(base, field) => {
            if let Some(ExprNode::Local(slot)) = self.exprs.get(base.0 as usize) {
              self.push_stack(1);
              let (field_off, field_len) = self.prog.push_pool(field)?;
              self.instrs.push(ExprInstr::LoadLocalField { slot: *slot, field_off, field_len });
              Ok((2, d.saturating_add(1)))
            } else {
              let (bf, bd) = self.emit(*base, d)?;
              let (field_off, field_len) = self.prog.push_pool(field)?;
              self.instrs.push(ExprInstr::Field { field_off, field_len });
              Ok((bf.saturating_add(1), bd.max(d)))
            }
          }
          ExprNode::Index(base, idx_expr) => {
            let (bf, bd) = self.emit(*base, d)?;
            let (ifuel, idepth) = self.emit(*idx_expr, d)?;
            self.pop_stack(1);
            self.instrs.push(ExprInstr::Index);
            Ok((bf.saturating_add(ifuel).saturating_add(1), bd.max(idepth).max(d)))
          }
          ExprNode::Not(inner) => {
            let (f, md) = self.emit(*inner, d)?;
            self.instrs.push(ExprInstr::Not);
            Ok((f.saturating_add(1), md.max(d)))
          }
          ExprNode::Neg(inner) => {
            let (f, md) = self.emit(*inner, d)?;
            self.instrs.push(ExprInstr::Neg);
            Ok((f.saturating_add(1), md.max(d)))
          }
          ExprNode::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
            let (lf, ld) = self.emit(*left, d)?;
            let sc_pos = self.instrs.len();
            self.instrs.push(ExprInstr::ShortCircuit { is_or: *op == BinOp::Or, target: 0 });
            let guard_pos = self.instrs.len();
            self.instrs.push(ExprInstr::BranchGuard { fuel: 0, max_depth: 0 });
            self.pop_stack(1);
            let (rf, rd) = self.emit(*right, d)?;
            self.instrs[guard_pos] = ExprInstr::BranchGuard { fuel: rf, max_depth: rd };
            let target = checked_u32(self.instrs.len(), "expression instruction")?;
            self.instrs[sc_pos] = ExprInstr::ShortCircuit { is_or: *op == BinOp::Or, target };
            Ok((lf.saturating_add(1), ld.max(d)))
          }
          ExprNode::Binary { op, left, right } => {
            let (lf, ld) = self.emit(*left, d)?;
            let (rf, rd) = self.emit(*right, d)?;
            self.pop_stack(1);
            self.instrs.push(ExprInstr::Bin(*op));
            Ok((lf.saturating_add(rf).saturating_add(1), ld.max(rd).max(d)))
          }
          ExprNode::Ternary { cond, then_expr, else_expr } => {
            let (cf, cd) = self.emit(*cond, d)?;
            self.pop_stack(1);
            let jif_pos = self.instrs.len();
            self.instrs.push(ExprInstr::JumpIfFalse { target: 0 });
            let then_guard = self.instrs.len();
            self.instrs.push(ExprInstr::BranchGuard { fuel: 0, max_depth: 0 });
            let saved_stack = self.cur_stack;
            let (tf, td) = self.emit(*then_expr, d)?;
            self.instrs[then_guard] = ExprInstr::BranchGuard { fuel: tf, max_depth: td };
            let jmp_pos = self.instrs.len();
            self.instrs.push(ExprInstr::Jump { target: 0 });
            let else_target = checked_u32(self.instrs.len(), "expression instruction")?;
            self.cur_stack = saved_stack;
            let else_guard = self.instrs.len();
            self.instrs.push(ExprInstr::BranchGuard { fuel: 0, max_depth: 0 });
            let (ef, ed) = self.emit(*else_expr, d)?;
            self.instrs[else_guard] = ExprInstr::BranchGuard { fuel: ef, max_depth: ed };
            let end_target = checked_u32(self.instrs.len(), "expression instruction")?;
            self.instrs[jif_pos] = ExprInstr::JumpIfFalse { target: else_target };
            self.instrs[jmp_pos] = ExprInstr::Jump { target: end_target };
            Ok((cf.saturating_add(1), cd.max(d)))
          }
          ExprNode::Call { name, args } => {
            let (name_off, name_len) = self.prog.push_pool(name)?;
            self.instrs.push(ExprInstr::CheckHost { name_off, name_len });
            if args.is_empty() {
              self.push_stack(1);
              self.instrs.push(ExprInstr::Call { name_off, name_len, argc: 0 });
              Ok((1, d))
            } else {
              let guard_pos = self.instrs.len();
              self.instrs.push(ExprInstr::BranchGuard { fuel: 0, max_depth: 0 });
              let mut arg_fuel = 0u32;
              let mut arg_depth = d;
              for &arg in args {
                let (af, ad) = self.emit(arg, d)?;
                if self.overflowed {
                  return Ok((1, d));
                }
                arg_fuel = arg_fuel.saturating_add(af);
                arg_depth = arg_depth.max(ad);
              }
              self.instrs[guard_pos] = ExprInstr::BranchGuard { fuel: arg_fuel, max_depth: arg_depth };
              self.pop_stack(args.len() - 1);
              let argc = checked_u32(args.len(), "call argument")?;
              self.instrs.push(ExprInstr::Call { name_off, name_len, argc });
              Ok((1, d))
            }
          }
          ExprNode::List(items) => {
            let mut fuel = 1u32;
            let mut md = d;
            for &item in items {
              let (f, id_d) = self.emit(item, d)?;
              if self.overflowed {
                return Ok((1, d));
              }
              fuel = fuel.saturating_add(f);
              md = md.max(id_d);
            }
            if items.is_empty() {
              self.push_stack(1);
            } else {
              self.pop_stack(items.len() - 1);
            }
            let count = checked_u32(items.len(), "list item")?;
            self.instrs.push(ExprInstr::MakeList(count));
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
    let end_usize = self.expr_instrs.len().checked_add(instrs.len()).ok_or_else(|| TemplateError::Codec("expression instruction count exceeds u32::MAX".into()))?;
    let end = checked_u32(end_usize, "expression instruction")?;
    self.expr_instrs.extend(instrs);
    let idx = checked_u32(self.expr_progs.len(), "expression program")?;
    self.expr_progs.push(ExprProg { start, end, static_fuel, max_depth, max_stack });
    Ok(idx)
  }
  fn lower_write(&mut self, exprs: &[ExprNode], expr: ExprId, ctx: WriteCtx, span: u32) -> Result<ExecOp, TemplateError> {
    match exprs.get(expr.0 as usize) {
      Some(ExprNode::Local(slot)) => Ok(ExecOp::WriteLocal { slot: *slot, ctx, span }),
      Some(ExprNode::Var(name)) => {
        let prop_id = self.intern_prop(name)?;
        Ok(ExecOp::WritePropField { prop_id, ctx, span, check_props_key: false })
      }
      Some(ExprNode::PropField(field)) => {
        let prop_id = self.intern_prop(field)?;
        Ok(ExecOp::WritePropField { prop_id, ctx, span, check_props_key: true })
      }
      Some(ExprNode::Field(base, field)) => {
        if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) {
          let (field_off, field_len) = self.push_pool(field)?;
          Ok(ExecOp::WriteLocalField { slot: *slot, field_off, field_len, ctx, span })
        } else {
          let prog_idx = self.compile_expr(exprs, expr)?;
          Ok(ExecOp::WriteExpr { prog_idx, ctx, span })
        }
      }
      Some(ExprNode::Binary { op: BinOp::Add, left, right }) => {
        if let (Some(ExprNode::Local(slot)), Some(ExprNode::Literal(TemplateValue::Int(n)))) = (exprs.get(left.0 as usize), exprs.get(right.0 as usize))
          && let Ok(imm) = i32::try_from(*n)
        {
          let fallback_prog = self.compile_expr(exprs, expr)?;
          Ok(ExecOp::WriteLocalAddInt { slot: *slot, imm, fallback_prog, ctx, span })
        } else {
          let prog_idx = self.compile_expr(exprs, expr)?;
          Ok(ExecOp::WriteExpr { prog_idx, ctx, span })
        }
      }
      Some(ExprNode::Ternary { cond, then_expr, else_expr }) => {
        if let Some(ExprNode::Field(base, field)) = exprs.get(cond.0 as usize)
          && let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize)
          && let Some(ExprNode::Literal(tv)) = exprs.get(then_expr.0 as usize)
          && let Some(ExprNode::Literal(ev)) = exprs.get(else_expr.0 as usize)
        {
          let (field_off, field_len) = self.push_pool(field)?;
          let pre = match self.pre_render_literal(tv, ctx)? {
            Some((to, tl)) => self.pre_render_literal(ev, ctx)?.map(|(eo, el)| (to, tl, eo, el)),
            None => None,
          };
          let (then_off, then_len, else_off, else_len, has_pre_rendered) = match pre {
            Some((to, tl, eo, el)) => (to, tl, eo, el, true),
            None => (0, 0, 0, 0, false),
          };
          let then_prog = self.compile_expr(exprs, *then_expr)?;
          let else_prog = self.compile_expr(exprs, *else_expr)?;
          let idx = checked_u32(self.ternaries.len(), "ternary op")?;
          self.ternaries.push(TernaryFieldExec { slot: *slot, field_off, field_len, then_prog, else_prog, then_off, then_len, else_off, else_len, has_pre_rendered, ctx, span });
          Ok(ExecOp::WriteLocalFieldTernary(idx))
        } else {
          let prog_idx = self.compile_expr(exprs, expr)?;
          Ok(ExecOp::WriteExpr { prog_idx, ctx, span })
        }
      }
      _ => {
        let prog_idx = self.compile_expr(exprs, expr)?;
        Ok(ExecOp::WriteExpr { prog_idx, ctx, span })
      }
    }
  }
  fn emit_block(&mut self, exprs: &[ExprNode], ir_ops: &[IrOp], depth: usize) -> Result<(u32, u32, BlockStats), TemplateError> {
    if depth > MAX_EXEC_BUILD_DEPTH {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: MAX_EXEC_BUILD_DEPTH }, SourceSpan::default()));
    }
    let start = self.ops.len();
    let start_u32 = checked_u32(start, "exec op")?;
    let end_usize = start.checked_add(ir_ops.len()).ok_or_else(|| TemplateError::Codec("exec op count exceeds u32::MAX".into()))?;
    let end_u32 = checked_u32(end_usize, "exec op")?;
    self.ops.resize(end_usize, ExecOp::StaticHtml { off: 0, len: 0 });
    let mut est_bytes = 0u32;
    let mut static_bytes = 0u32;
    let mut static_fuel = 0u32;
    let mut max_depth = 0u16;
    let mut straight_line = true;
    for (i, op) in ir_ops.iter().enumerate() {
      let eop = match op {
        IrOp::StaticHtml(h) => {
          let (off, len) = self.push_pool(h)?;
          est_bytes = est_bytes.saturating_add(len);
          static_bytes = static_bytes.saturating_add(len);
          static_fuel = static_fuel.saturating_add(1);
          ExecOp::StaticHtml { off, len }
        }
        IrOp::TextExpr { expr, span, context } => {
          est_bytes = est_bytes.saturating_add(match context {
            EscapeContext::UrlAttr | EscapeContext::SrcsetAttr => 32,
            _ => 16,
          });
          let sp = self.push_span(*span)?;
          let e = self.lower_write(exprs, *expr, (*context).into(), sp)?;
          self.account_straight_line_op(&e, &mut static_fuel, &mut max_depth, &mut straight_line);
          e
        }
        IrOp::RawExpr { expr, span } => {
          est_bytes = est_bytes.saturating_add(16);
          let sp = self.push_span(*span)?;
          let e = self.lower_write(exprs, *expr, WriteCtx::Raw, sp)?;
          self.account_straight_line_op(&e, &mut static_fuel, &mut max_depth, &mut straight_line);
          e
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          straight_line = false;
          est_bytes = est_bytes.saturating_add(32);
          let sp = self.push_span(*span)?;
          let (parts_start, parts_end, _) = self.emit_block(exprs, parts, depth + 1)?;
          let idx = checked_u32(self.sanitized.len(), "sanitized attr")?;
          self.sanitized.push(SanitizedExec { kind: *kind, parts_start, parts_end, span: sp });
          ExecOp::SanitizedAttr(idx)
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          est_bytes = est_bytes.saturating_add(u32::try_from(prefix.len()).unwrap_or(u32::MAX)).saturating_add(12);
          if let [IrOp::TextExpr { expr, span: expr_span, .. }] = parts.as_slice() {
            let (prefix_quote_off, prefix_quote_len) = self.push_pool_with_char(prefix, *quote)?;
            let sp = self.push_span(*expr_span)?;
            let target = match exprs.get(expr.0 as usize) {
              Some(ExprNode::Local(slot)) => {
                static_fuel = static_fuel.saturating_add(2);
                max_depth = max_depth.max(1);
                GuardedTarget::Local(*slot)
              }
              Some(ExprNode::Var(name)) => {
                static_fuel = static_fuel.saturating_add(2);
                max_depth = max_depth.max(1);
                GuardedTarget::PropField { prop_id: self.intern_prop(name)?, check_props_key: false }
              }
              Some(ExprNode::PropField(field)) => {
                static_fuel = static_fuel.saturating_add(3);
                max_depth = max_depth.max(2);
                GuardedTarget::PropField { prop_id: self.intern_prop(field)?, check_props_key: true }
              }
              Some(ExprNode::Field(base, field)) => {
                if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) {
                  static_fuel = static_fuel.saturating_add(3);
                  max_depth = max_depth.max(2);
                  let (field_off, field_len) = self.push_pool(field)?;
                  GuardedTarget::LocalField { slot: *slot, field_off, field_len }
                } else {
                  straight_line = false;
                  GuardedTarget::Expr(self.compile_expr(exprs, *expr)?)
                }
              }
              _ => {
                straight_line = false;
                GuardedTarget::Expr(self.compile_expr(exprs, *expr)?)
              }
            };
            let idx = checked_u32(self.guarded_exprs.len(), "guarded attr expr")?;
            self.guarded_exprs.push(GuardedExprExec { prefix_quote_off, prefix_quote_len, quote: *quote, target, span: sp });
            ExecOp::GuardedAttrExpr(idx)
          } else {
            straight_line = false;
            let (prefix_off, prefix_len) = self.push_pool(prefix)?;
            let sp = self.push_span(*span)?;
            let (parts_start, parts_end, _) = self.emit_block(exprs, parts, depth + 1)?;
            let idx = checked_u32(self.guarded.len(), "guarded attr")?;
            self.guarded.push(GuardedExec { prefix_off, prefix_len, quote: *quote, parts_start, parts_end, span: sp });
            ExecOp::GuardedAttr(idx)
          }
        }
        IrOp::Conditional { branches, else_ops } => {
          straight_line = false;
          let default_span = match branches.first() {
            Some((_, sp, _)) => self.push_span(*sp)?,
            None => 0,
          };
          let mut b_exec = Vec::with_capacity(branches.len());
          for &(cond, sp, ref bops) in branches {
            let cond_prog = self.compile_expr(exprs, cond)?;
            let sp_idx = self.push_span(sp)?;
            let (bs, be, _) = self.emit_block(exprs, bops, depth + 1)?;
            b_exec.push((cond_prog, sp_idx, bs, be));
          }
          let (else_start, else_end, _) = self.emit_block(exprs, else_ops, depth + 1)?;
          let idx = checked_u32(self.conds.len(), "conditional op")?;
          self.conds.push(CondExec { branches: b_exec, else_start, else_end, default_span });
          ExecOp::Cond(idx)
        }
        IrOp::Loop { iterable, item_slot, index_slot, span, body, else_ops } => {
          straight_line = false;
          if let Some(needed) = item_slot.checked_add(1) {
            self.max_slots = self.max_slots.max(needed);
          }
          if let Some(needed) = index_slot.and_then(|is| is.checked_add(1)) {
            self.max_slots = self.max_slots.max(needed);
          }
          let iterable_prog = self.compile_expr(exprs, *iterable)?;
          let sp = self.push_span(*span)?;
          let (body_start, body_end, (est_body_bytes, body_static_fuel, body_static_bytes, body_max_depth, body_straight_line)) = self.emit_block(exprs, body, depth + 1)?;
          let (else_start, else_end, _) = self.emit_block(exprs, else_ops, depth + 1)?;
          let idx = checked_u32(self.loops.len(), "loop op")?;
          self.loops.push(LoopExec {
            iterable_prog,
            item_slot: *item_slot,
            index_slot: index_slot.unwrap_or(0),
            has_index: index_slot.is_some(),
            span: sp,
            body_start,
            body_end,
            else_start,
            else_end,
            est_body_bytes,
            body_static_fuel,
            body_static_bytes,
            body_max_depth,
            body_straight_line,
          });
          ExecOp::Loop(idx)
        }
        IrOp::SlotOutlet { name, fallback } => {
          static_fuel = static_fuel.saturating_add(1);
          let (has_name, name_off, name_len) = match name {
            Some(n) => {
              let (o, l) = self.push_pool(n)?;
              (true, o, l)
            }
            None => (false, 0, 0),
          };
          let (fb_start, fb_end, _) = self.emit_block(exprs, fallback, depth + 1)?;
          let idx = checked_u32(self.slots.len(), "slot outlet")?;
          self.slots.push(SlotExec { name_off, name_len, has_name, fb_start, fb_end });
          ExecOp::SlotOutlet(idx)
        }
        IrOp::ComponentCall { name, props, slots } => {
          static_fuel = static_fuel.saturating_add(1);
          let (name_off, name_len) = self.push_pool(name)?;
          let mut fast_props = Vec::with_capacity(props.len());
          let mut has_dup_props = false;
          let mut has_props_key = false;
          for (i, (k, arg)) in props.iter().enumerate() {
            if k == "props" {
              has_props_key = true;
            }
            if !has_dup_props && props[..i].iter().any(|(prev, _)| prev == k) {
              has_dup_props = true;
            }
            let (ko, kl) = self.push_pool(k)?;
            let farg = match arg {
              PropArg::Static(v) => FastPropArg::Static(v.clone()),
              PropArg::Expr { expr, span } => {
                let sp = self.push_span(*span)?;
                match exprs.get(expr.0 as usize) {
                  Some(ExprNode::Local(slot)) => FastPropArg::Local { slot: *slot, span: sp },
                  Some(ExprNode::Var(vn)) => FastPropArg::PropField { prop_id: self.intern_prop(vn)?, check_props_key: false, span: sp },
                  Some(ExprNode::PropField(pf)) => FastPropArg::PropField { prop_id: self.intern_prop(pf)?, check_props_key: true, span: sp },
                  Some(ExprNode::Field(base, field)) => {
                    if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) {
                      let (fo, fl) = self.push_pool(field)?;
                      FastPropArg::LocalField { slot: *slot, field_off: fo, field_len: fl, span: sp }
                    } else {
                      FastPropArg::Expr { prog_idx: self.compile_expr(exprs, *expr)?, span: sp }
                    }
                  }
                  _ => FastPropArg::Expr { prog_idx: self.compile_expr(exprs, *expr)?, span: sp },
                }
              }
            };
            fast_props.push((ko, kl, farg));
          }
          let mut slot_ranges = Vec::with_capacity(slots.len());
          let mut slot_est = 0u32;
          for (sname, sops) in slots {
            let (so, sl) = self.push_pool(sname)?;
            let (ss, se, (s_est, s_fuel, s_bytes, s_depth, s_straight)) = self.emit_block(exprs, sops, depth + 1)?;
            slot_est = slot_est.saturating_add(s_est);
            slot_ranges.push(ComponentSlot { name_off: so, name_len: sl, start: ss, end: se, static_fuel: s_fuel, static_bytes: s_bytes, max_depth: s_depth, straight_line: s_straight });
          }
          est_bytes = est_bytes.saturating_add(slot_est.saturating_add(64));
          let idx = checked_u32(self.components.len(), "component call")?;
          self.components.push(ComponentExec { name_off, name_len, props: fast_props, slots: slot_ranges, has_dup_props, has_props_key });
          ExecOp::ComponentCall(idx)
        }
      };
      self.ops[start + i] = eop;
    }
    Ok((start_u32, end_u32, (est_bytes, static_fuel, static_bytes, max_depth, straight_line)))
  }
  fn account_straight_line_op(&self, op: &ExecOp, static_fuel: &mut u32, max_depth: &mut u16, straight_line: &mut bool) {
    match *op {
      ExecOp::WriteLocal { .. } => {
        *static_fuel = static_fuel.saturating_add(2);
        *max_depth = (*max_depth).max(1);
      }
      ExecOp::WriteLocalField { .. } => {
        *static_fuel = static_fuel.saturating_add(3);
        *max_depth = (*max_depth).max(2);
      }
      ExecOp::WritePropField { check_props_key, .. } => {
        *static_fuel = static_fuel.saturating_add(if check_props_key { 3 } else { 2 });
        *max_depth = (*max_depth).max(if check_props_key { 2 } else { 1 });
      }
      ExecOp::WriteLocalAddInt { .. } => {
        *static_fuel = static_fuel.saturating_add(4);
        *max_depth = (*max_depth).max(2);
      }
      ExecOp::WriteLocalFieldTernary(_) => {
        *static_fuel = static_fuel.saturating_add(5);
        *max_depth = (*max_depth).max(2);
      }
      ExecOp::WriteExpr { prog_idx, .. } => {
        let ep = self.expr_progs[prog_idx as usize];
        *static_fuel = static_fuel.saturating_add(1).saturating_add(ep.static_fuel);
        *max_depth = (*max_depth).max(ep.max_depth);
      }
      _ => *straight_line = false,
    }
  }
}

#[derive(Debug, Default)]
struct ExecSlot(OnceLock<Result<ExecProgram, TemplateError>>);
impl Clone for ExecSlot {
  fn clone(&self) -> Self {
    Self(OnceLock::new())
  }
}
impl PartialEq for ExecSlot {
  fn eq(&self, _other: &Self) -> bool {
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
    let (inline_summary, estimated_size) = compute_template_summary(frontmatter.as_ref(), &exprs, &ops);
    Self { hash, frontmatter, prop_schema, imports, exprs, fm_slots, ops, estimated_size, inline_summary, exec: ExecSlot::default() }
  }
  #[inline]
  pub(crate) fn summary_flags(&self) -> (bool, bool, bool, usize) {
    (self.inline_summary.has_host_call, self.inline_summary.has_loop, self.inline_summary.has_component_call, self.inline_summary.op_count)
  }
  #[inline]
  pub(crate) fn exec_program(&self) -> Result<&ExecProgram, TemplateError> {
    self.exec.0.get_or_init(|| ExecProgram::build(self.frontmatter.as_ref(), &self.exprs, &self.ops, self.fm_slots, self.estimated_size, self.inline_summary.op_count)).as_ref().map_err(Clone::clone)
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
    let check_id = |id: ExprId| -> Result<usize, TemplateError> {
      let idx = id.0 as usize;
      (idx < len).then_some(idx).ok_or_else(|| TemplateError::Codec(format!("expression index {} out of bounds (len {len})", id.0)))
    };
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
    // Validate expr arena DAG acyclicity, child bounds, arity, max_depth, peak stack depth, and expanded subtree weight.
    // Fast path: compiler always emits exprs in topological order (child.0 < idx).
    let mut has_host_call = false;
    let mut expr_lit_bytes = 0usize;
    let mut stack_depths = [0u16; 64];
    let mut stack_peaks = [0u16; 64];
    let mut stack_weights = [0u32; 64];
    let use_stack = len <= stack_depths.len() && max_depth < u16::MAX as usize;
    let mut heap_depths: Vec<u32> = if use_stack { Vec::new() } else { vec![0u32; len] };
    let mut heap_peaks: Vec<u16> = if use_stack { Vec::new() } else { vec![0u16; len] };
    let mut heap_weights: Vec<u32> = if use_stack { Vec::new() } else { vec![0u32; len] };
    let mut topo_ok = true;
    for (idx, node) in self.exprs.iter().enumerate() {
      check_expr_arity(node)?;
      match node {
        ExprNode::Call { .. } => has_host_call = true,
        ExprNode::Literal(TemplateValue::String(s)) => expr_lit_bytes = expr_lit_bytes.saturating_add(s.len()),
        _ => {}
      }
      if topo_ok {
        let mut max_child = 0u32;
        let mut weight = 1u32;
        let mut child_err = None;
        for_each_expr_child(node, |cid| {
          if child_err.is_some() || !topo_ok {
            return;
          }
          let cidx = cid.0 as usize;
          if cidx < idx {
            let (cd, cw) = if use_stack { (u32::from(stack_depths[cidx]), stack_weights[cidx]) } else { (heap_depths[cidx], heap_weights[cidx]) };
            max_child = max_child.max(cd);
            weight = weight.saturating_add(cw);
          } else if cidx >= len {
            child_err = Some(TemplateError::Codec(format!("expression index {} out of bounds (len {len})", cid.0)));
          } else {
            topo_ok = false;
          }
        });
        if let Some(e) = child_err {
          return Err(e);
        }
        if topo_ok {
          let d = max_child.saturating_add(1);
          if d as usize > max_depth {
            return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
          }
          if weight as usize > MAX_EXPR_NODES {
            return Err(TemplateError::Codec(format!("expanded expression size {weight} exceeds maximum of {MAX_EXPR_NODES}")));
          }
          let peak = expr_node_peak_stack(node, |cid| usize::from(if use_stack { stack_peaks[cid.0 as usize] } else { heap_peaks[cid.0 as usize] }))?;
          if use_stack {
            stack_depths[idx] = d as u16;
            stack_peaks[idx] = peak;
            stack_weights[idx] = weight;
          } else {
            heap_depths[idx] = d;
            heap_peaks[idx] = peak;
            heap_weights[idx] = weight;
          }
        }
      }
    }
    if !topo_ok {
      // Fallback: iterative 3-color DFS for out-of-order or cyclic DAGs.
      let mut state = vec![0u8; len];
      let mut depths = vec![0u32; len];
      let mut peaks = vec![0u16; len];
      heap_weights.clear();
      heap_weights.resize(len, 0);
      let mut stack: Vec<(usize, bool)> = Vec::new();
      for root in 0..len {
        if state[root] != 0 {
          continue;
        }
        stack.push((root, false));
        while let Some((idx, expanded)) = stack.pop() {
          if expanded {
            let mut max_child = 0u32;
            let mut weight = 1u32;
            for_each_expr_child(&self.exprs[idx], |cid| {
              let cidx = cid.0 as usize;
              max_child = max_child.max(depths[cidx]);
              weight = weight.saturating_add(heap_weights[cidx]);
            });
            let d = max_child.saturating_add(1);
            if d as usize > max_depth {
              return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
            }
            if weight as usize > MAX_EXPR_NODES {
              return Err(TemplateError::Codec(format!("expanded expression size {weight} exceeds maximum of {MAX_EXPR_NODES}")));
            }
            peaks[idx] = expr_node_peak_stack(&self.exprs[idx], |cid| usize::from(peaks[cid.0 as usize]))?;
            depths[idx] = d;
            heap_weights[idx] = weight;
            state[idx] = 2;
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
            if child_err.is_some() {
              return;
            }
            match check_id(cid) {
              Ok(cidx) if state[cidx] == 1 => child_err = Some(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default())),
              Ok(cidx) if state[cidx] == 0 => stack.push((cidx, false)),
              Ok(_) => {}
              Err(e) => child_err = Some(e),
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
      let idx = check_id(id)?;
      let w = if topo_ok && use_stack { stack_weights[idx] } else { heap_weights[idx] } as usize;
      total_expanded = total_expanded.saturating_add(w);
      if total_expanded > MAX_EXPR_NODES {
        return Err(TemplateError::Codec(format!("total expanded expression size {total_expanded} exceeds maximum of {MAX_EXPR_NODES}")));
      }
      Ok(())
    };
    if let Some(fm) = &self.frontmatter {
      for &(_, expr_id, _) in &fm.bindings {
        add_root_weight(expr_id)?;
      }
    }
    let (mut summary, estimated_size) = walk_ops_summary(self.frontmatter.as_ref(), len, expr_lit_bytes, &self.ops, Some(max_depth), Some(self.fm_slots), add_root_weight)?;
    summary.has_host_call = has_host_call;
    self.estimated_size = estimated_size;
    self.inline_summary = summary;
    self.exec = ExecSlot::default();
    Ok(())
  }
}

fn check_expr_arity(node: &ExprNode) -> Result<(), TemplateError> {
  match node {
    ExprNode::Call { args, .. } | ExprNode::List(args) if args.len() > MAX_EXPR_ARITY => Err(TemplateError::Codec(format!("expression arity {} exceeds maximum of {MAX_EXPR_ARITY}", args.len()))),
    _ => Ok(()),
  }
}

fn expr_node_peak_stack(node: &ExprNode, child_peak: impl Fn(ExprId) -> usize) -> Result<u16, TemplateError> {
  let peak = match node {
    ExprNode::Literal(_) | ExprNode::Local(_) | ExprNode::Var(_) | ExprNode::PropsMap | ExprNode::PropField(_) => 1,
    ExprNode::PropIndex(a) | ExprNode::Field(a, _) | ExprNode::Not(a) | ExprNode::Neg(a) => child_peak(*a).max(1),
    ExprNode::Binary { op: BinOp::Or | BinOp::And, left, right } => child_peak(*left).max(child_peak(*right)).max(1),
    ExprNode::Index(a, b) | ExprNode::Binary { left: a, right: b, .. } => child_peak(*a).max(child_peak(*b).saturating_add(1)).max(1),
    ExprNode::Ternary { cond, then_expr, else_expr } => child_peak(*cond).max(child_peak(*then_expr)).max(child_peak(*else_expr)).max(1),
    ExprNode::Call { args, .. } | ExprNode::List(args) => {
      let mut p = 1usize;
      for (i, &arg) in args.iter().enumerate() {
        p = p.max(i.saturating_add(child_peak(arg)));
      }
      p
    }
  };
  if peak > MAX_EXPR_STACK {
    return Err(TemplateError::Codec(format!("expression stack depth {peak} exceeds maximum of {MAX_EXPR_STACK}")));
  }
  Ok(peak as u16)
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
    ExprNode::Call { args, .. } | ExprNode::List(args) => {
      for &a in args {
        f(a);
      }
    }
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
