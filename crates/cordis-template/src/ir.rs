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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
  Literal(TemplateValue),
  Var(String),
  Field(Box<Expr>, String),
  Index(Box<Expr>, Box<Expr>),
  Not(Box<Expr>),
  Neg(Box<Expr>),
  Binary { op: BinOp, left: Box<Expr>, right: Box<Expr> },
  Ternary { cond: Box<Expr>, then_expr: Box<Expr>, else_expr: Box<Expr> },
  Call { name: String, args: Vec<Expr> },
  List(Vec<Expr>),
}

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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SanitizedAttrKind {
  Url,
  Srcset,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InlineSummary {
  pub(crate) has_host_call: bool,
  pub(crate) has_loop: bool,
  pub(crate) op_count: usize,
  pub(crate) component_calls: Vec<String>,
}

pub(crate) fn compute_inline_summary(exprs: &[ExprNode], ops: &[IrOp]) -> InlineSummary {
  let has_host_call = exprs.iter().any(|n| matches!(n, ExprNode::Call { .. }));
  let mut has_loop = false;
  let mut op_count = 0usize;
  let mut component_calls = Vec::new();
  let mut stack: Vec<&[IrOp]> = vec![ops];
  while let Some(slice) = stack.pop() {
    for op in slice {
      op_count = op_count.saturating_add(1);
      match op {
        IrOp::StaticHtml(_) | IrOp::TextExpr { .. } | IrOp::RawExpr { .. } => {}
        IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => stack.push(parts),
        IrOp::Conditional { branches, else_ops } => {
          for (_, _, bops) in branches {
            stack.push(bops);
          }
          stack.push(else_ops);
        }
        IrOp::Loop { body, else_ops, .. } => {
          has_loop = true;
          stack.push(body);
          stack.push(else_ops);
        }
        IrOp::SlotOutlet { fallback, .. } => stack.push(fallback),
        IrOp::ComponentCall { name, slots, .. } => {
          component_calls.push(name.clone());
          for sops in slots.values() {
            stack.push(sops);
          }
        }
      }
    }
  }
  InlineSummary { has_host_call, has_loop, op_count, component_calls }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteCtx {
  Raw,
  Text,
  AttrQuoted,
  AttrUnquoted,
  UrlAttr,
  SrcsetAttr,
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
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecOp {
  StaticHtml { off: u32, len: u32 },
  WriteLocal { slot: u32, ctx: WriteCtx, span: u32 },
  WriteLocalField { slot: u32, field_off: u32, field_len: u32, ctx: WriteCtx, span: u32 },
  WritePropField { field_off: u32, field_len: u32, ctx: WriteCtx, span: u32, check_props_key: bool },
  WriteLocalAddInt { slot: u32, imm: i32, expr: ExprId, ctx: WriteCtx, span: u32 },
  WriteLocalFieldTernary(u32),
  WriteExpr { expr: ExprId, ctx: WriteCtx, span: u32 },
  Cond(u32),
  Loop(u32),
  SanitizedAttr(u32),
  GuardedAttr(u32),
  SlotOutlet(u32),
  ComponentCall(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TernaryFieldExec {
  pub(crate) slot: u32,
  pub(crate) field_off: u32,
  pub(crate) field_len: u32,
  pub(crate) then_expr: ExprId,
  pub(crate) else_expr: ExprId,
  pub(crate) ctx: WriteCtx,
  pub(crate) span: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CondExec {
  pub(crate) branches: Vec<(ExprId, u32, u32, u32)>,
  pub(crate) else_start: u32,
  pub(crate) else_end: u32,
  pub(crate) default_span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LoopExec {
  pub(crate) iterable: ExprId,
  pub(crate) item_slot: u32,
  pub(crate) index_slot: u32,
  pub(crate) has_index: bool,
  pub(crate) span: u32,
  pub(crate) body_start: u32,
  pub(crate) body_end: u32,
  pub(crate) else_start: u32,
  pub(crate) else_end: u32,
  pub(crate) min_body_bytes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SanitizedExec {
  pub(crate) kind: SanitizedAttrKind,
  pub(crate) parts_start: u32,
  pub(crate) parts_end: u32,
  pub(crate) span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GuardedExec {
  pub(crate) prefix_off: u32,
  pub(crate) prefix_len: u32,
  pub(crate) quote: char,
  pub(crate) parts_start: u32,
  pub(crate) parts_end: u32,
  pub(crate) span: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SlotExec {
  pub(crate) name_off: u32,
  pub(crate) name_len: u32,
  pub(crate) has_name: bool,
  pub(crate) fb_start: u32,
  pub(crate) fb_end: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ComponentExec {
  pub(crate) name_off: u32,
  pub(crate) name_len: u32,
  pub(crate) props: Vec<(String, PropArg)>,
  pub(crate) slots: Vec<(u32, u32, u32, u32)>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct ExecProgram {
  pub(crate) pool: String,
  pub(crate) spans: Vec<SourceSpan>,
  pub(crate) ops: Vec<ExecOp>,
  pub(crate) root_start: u32,
  pub(crate) root_end: u32,
  pub(crate) max_slots: u32,
  pub(crate) ternaries: Vec<TernaryFieldExec>,
  pub(crate) conds: Vec<CondExec>,
  pub(crate) loops: Vec<LoopExec>,
  pub(crate) sanitized: Vec<SanitizedExec>,
  pub(crate) guarded: Vec<GuardedExec>,
  pub(crate) slots: Vec<SlotExec>,
  pub(crate) components: Vec<ComponentExec>,
}
impl ExecProgram {
  #[inline]
  pub(crate) fn pool_str(&self, off: u32, len: u32) -> &str {
    let start = off as usize;
    &self.pool[start..start + len as usize]
  }
  #[inline]
  pub(crate) fn span(&self, idx: u32) -> SourceSpan {
    self.spans.get(idx as usize).copied().unwrap_or_default()
  }
  pub(crate) fn build(exprs: &[ExprNode], root_ops: &[IrOp], fm_slots: u32, est_pool: usize, est_ops: usize) -> Self {
    let mut prog = Self { pool: String::with_capacity(est_pool), spans: vec![SourceSpan::default()], ops: Vec::with_capacity(est_ops), max_slots: fm_slots, ..Self::default() };
    let (root_start, root_end, _) = prog.emit_block(exprs, root_ops);
    prog.root_start = root_start;
    prog.root_end = root_end;
    prog
  }
  fn push_pool(&mut self, s: &str) -> (u32, u32) {
    let off = self.pool.len() as u32;
    self.pool.push_str(s);
    (off, s.len() as u32)
  }
  fn push_span(&mut self, sp: SourceSpan) -> u32 {
    if sp == SourceSpan::default() {
      return 0;
    }
    let idx = self.spans.len() as u32;
    self.spans.push(sp);
    idx
  }
  fn lower_write(&mut self, exprs: &[ExprNode], expr: ExprId, ctx: WriteCtx, span: u32) -> ExecOp {
    match exprs.get(expr.0 as usize) {
      Some(ExprNode::Local(slot)) => ExecOp::WriteLocal { slot: *slot, ctx, span },
      Some(ExprNode::Var(name)) => {
        let (field_off, field_len) = self.push_pool(name);
        ExecOp::WritePropField { field_off, field_len, ctx, span, check_props_key: false }
      }
      Some(ExprNode::PropField(field)) => {
        let (field_off, field_len) = self.push_pool(field);
        ExecOp::WritePropField { field_off, field_len, ctx, span, check_props_key: true }
      }
      Some(ExprNode::Field(base, field)) => {
        if let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize) {
          let (field_off, field_len) = self.push_pool(field);
          ExecOp::WriteLocalField { slot: *slot, field_off, field_len, ctx, span }
        } else {
          ExecOp::WriteExpr { expr, ctx, span }
        }
      }
      Some(ExprNode::Binary { op: BinOp::Add, left, right }) => {
        if let (Some(ExprNode::Local(slot)), Some(ExprNode::Literal(TemplateValue::Int(n)))) = (exprs.get(left.0 as usize), exprs.get(right.0 as usize))
          && let Ok(imm) = i32::try_from(*n)
        {
          ExecOp::WriteLocalAddInt { slot: *slot, imm, expr, ctx, span }
        } else {
          ExecOp::WriteExpr { expr, ctx, span }
        }
      }
      Some(ExprNode::Ternary { cond, then_expr, else_expr }) => {
        if let Some(ExprNode::Field(base, field)) = exprs.get(cond.0 as usize)
          && let Some(ExprNode::Local(slot)) = exprs.get(base.0 as usize)
          && matches!(exprs.get(then_expr.0 as usize), Some(ExprNode::Literal(_)))
          && matches!(exprs.get(else_expr.0 as usize), Some(ExprNode::Literal(_)))
        {
          let (field_off, field_len) = self.push_pool(field);
          let idx = self.ternaries.len() as u32;
          self.ternaries.push(TernaryFieldExec { slot: *slot, field_off, field_len, then_expr: *then_expr, else_expr: *else_expr, ctx, span });
          ExecOp::WriteLocalFieldTernary(idx)
        } else {
          ExecOp::WriteExpr { expr, ctx, span }
        }
      }
      _ => ExecOp::WriteExpr { expr, ctx, span },
    }
  }
  fn emit_block(&mut self, exprs: &[ExprNode], ir_ops: &[IrOp]) -> (u32, u32, u32) {
    let start = self.ops.len();
    self.ops.resize(start + ir_ops.len(), ExecOp::StaticHtml { off: 0, len: 0 });
    let mut min_bytes = 0u32;
    for (i, op) in ir_ops.iter().enumerate() {
      let eop = match op {
        IrOp::StaticHtml(h) => {
          min_bytes = min_bytes.saturating_add(h.len() as u32);
          let (off, len) = self.push_pool(h);
          ExecOp::StaticHtml { off, len }
        }
        IrOp::TextExpr { expr, span, context } => {
          let sp = self.push_span(*span);
          self.lower_write(exprs, *expr, (*context).into(), sp)
        }
        IrOp::RawExpr { expr, span } => {
          let sp = self.push_span(*span);
          self.lower_write(exprs, *expr, WriteCtx::Raw, sp)
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          let sp = self.push_span(*span);
          let (parts_start, parts_end, _) = self.emit_block(exprs, parts);
          let idx = self.sanitized.len() as u32;
          self.sanitized.push(SanitizedExec { kind: *kind, parts_start, parts_end, span: sp });
          ExecOp::SanitizedAttr(idx)
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          let sp = self.push_span(*span);
          let (prefix_off, prefix_len) = self.push_pool(prefix);
          let (parts_start, parts_end, _) = self.emit_block(exprs, parts);
          let idx = self.guarded.len() as u32;
          self.guarded.push(GuardedExec { prefix_off, prefix_len, quote: *quote, parts_start, parts_end, span: sp });
          ExecOp::GuardedAttr(idx)
        }
        IrOp::Conditional { branches, else_ops } => {
          let default_span = branches.first().map_or(0, |(_, sp, _)| self.push_span(*sp));
          let mut b_exec = Vec::with_capacity(branches.len());
          for &(cond, sp, ref bops) in branches {
            let sp_idx = self.push_span(sp);
            let (bs, be, _) = self.emit_block(exprs, bops);
            b_exec.push((cond, sp_idx, bs, be));
          }
          let (else_start, else_end, _) = self.emit_block(exprs, else_ops);
          let idx = self.conds.len() as u32;
          self.conds.push(CondExec { branches: b_exec, else_start, else_end, default_span });
          ExecOp::Cond(idx)
        }
        IrOp::Loop { iterable, item_slot, index_slot, span, body, else_ops } => {
          self.max_slots = self.max_slots.max(item_slot.saturating_add(1));
          if let Some(is) = index_slot {
            self.max_slots = self.max_slots.max(is.saturating_add(1));
          }
          let sp = self.push_span(*span);
          let (body_start, body_end, body_min) = self.emit_block(exprs, body);
          let (else_start, else_end, _) = self.emit_block(exprs, else_ops);
          let idx = self.loops.len() as u32;
          self.loops.push(LoopExec {
            iterable: *iterable,
            item_slot: *item_slot,
            index_slot: index_slot.unwrap_or(0),
            has_index: index_slot.is_some(),
            span: sp,
            body_start,
            body_end,
            else_start,
            else_end,
            min_body_bytes: body_min,
          });
          ExecOp::Loop(idx)
        }
        IrOp::SlotOutlet { name, fallback } => {
          let (has_name, name_off, name_len) = match name {
            Some(n) => {
              let (o, l) = self.push_pool(n);
              (true, o, l)
            }
            None => (false, 0, 0),
          };
          let (fb_start, fb_end, _) = self.emit_block(exprs, fallback);
          let idx = self.slots.len() as u32;
          self.slots.push(SlotExec { name_off, name_len, has_name, fb_start, fb_end });
          ExecOp::SlotOutlet(idx)
        }
        IrOp::ComponentCall { name, props, slots } => {
          let (name_off, name_len) = self.push_pool(name);
          let mut slot_ranges = Vec::with_capacity(slots.len());
          for (sname, sops) in slots {
            let (so, sl) = self.push_pool(sname);
            let (ss, se, _) = self.emit_block(exprs, sops);
            slot_ranges.push((so, sl, ss, se));
          }
          let idx = self.components.len() as u32;
          self.components.push(ComponentExec { name_off, name_len, props: props.clone(), slots: slot_ranges });
          ExecOp::ComponentCall(idx)
        }
      };
      self.ops[start + i] = eop;
    }
    (start as u32, (start + ir_ops.len()) as u32, min_bytes)
  }
}

#[derive(Debug, Default)]
pub(crate) struct ExecSlot(OnceLock<ExecProgram>);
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
  pub(crate) inline_summary: InlineSummary,
  #[serde(skip)]
  pub(crate) exec: ExecSlot,
}
impl CompiledTemplate {
  #[inline]
  pub(crate) fn exec_program(&self) -> &ExecProgram {
    self.exec.0.get_or_init(|| ExecProgram::build(&self.exprs, &self.ops, self.fm_slots, self.estimated_size, self.inline_summary.op_count))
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
    tpl.estimated_size = tpl.estimated_size.min(limits.max_allocations);
    Ok(tpl)
  }
  fn validate_decoded(&mut self, max_depth: usize) -> Result<(), TemplateError> {
    let len = self.exprs.len();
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
    // Validate expr arena DAG acyclicity, child bounds, and max_depth.
    // Fast path: compiler always emits exprs in topological order (child.0 < idx).
    let mut has_host_call = false;
    let mut depths = vec![0u32; len];
    let mut topo_ok = true;
    for (idx, node) in self.exprs.iter().enumerate() {
      has_host_call |= matches!(node, ExprNode::Call { .. });
      if topo_ok {
        let mut max_child = 0u32;
        let mut child_err = None;
        for_each_expr_child(node, |cid| {
          if child_err.is_some() || !topo_ok {
            return;
          }
          let cidx = cid.0 as usize;
          if cidx < idx {
            max_child = max_child.max(depths[cidx]);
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
          depths[idx] = d;
        }
      }
    }
    if !topo_ok {
      // Fallback: iterative 3-color DFS for out-of-order or cyclic DAGs.
      let mut state = vec![0u8; len];
      depths.fill(0);
      let mut stack: Vec<(usize, bool)> = Vec::new();
      for root in 0..len {
        if state[root] != 0 {
          continue;
        }
        stack.push((root, false));
        while let Some((idx, expanded)) = stack.pop() {
          if expanded {
            let mut max_child = 0u32;
            for_each_expr_child(&self.exprs[idx], |cid| {
              max_child = max_child.max(depths[cid.0 as usize]);
            });
            let d = max_child.saturating_add(1);
            if d as usize > max_depth {
              return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
            }
            depths[idx] = d;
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
    // Validate all ExprIds referenced in ops, op nesting depth, and compute inline summary
    let mut has_loop = false;
    let mut op_count = 0usize;
    let mut component_calls = Vec::new();
    let mut op_stack: Vec<(&[IrOp], usize)> = vec![(&self.ops, 0)];
    while let Some((ops, depth)) = op_stack.pop() {
      if depth > max_depth {
        return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
      }
      for op in ops {
        op_count = op_count.saturating_add(1);
        match op {
          IrOp::StaticHtml(_) => {}
          IrOp::TextExpr { expr, .. } | IrOp::RawExpr { expr, .. } => {
            check_id(*expr)?;
          }
          IrOp::SanitizedAttr { parts, .. } | IrOp::GuardedAttr { parts, .. } => op_stack.push((parts, depth + 1)),
          IrOp::Conditional { branches, else_ops } => {
            for (cond, _, bops) in branches {
              check_id(*cond)?;
              op_stack.push((bops, depth + 1));
            }
            op_stack.push((else_ops, depth + 1));
          }
          IrOp::Loop { iterable, body, else_ops, .. } => {
            has_loop = true;
            check_id(*iterable)?;
            op_stack.push((body, depth + 1));
            op_stack.push((else_ops, depth + 1));
          }
          IrOp::SlotOutlet { fallback, .. } => op_stack.push((fallback, depth + 1)),
          IrOp::ComponentCall { name, props, slots } => {
            component_calls.push(name.clone());
            for (_, arg) in props {
              if let PropArg::Expr { expr, .. } = arg {
                check_id(*expr)?;
              }
            }
            for sops in slots.values() {
              op_stack.push((sops, depth + 1));
            }
          }
        }
      }
    }
    self.inline_summary = InlineSummary { has_host_call, has_loop, op_count, component_calls };
    self.exec = ExecSlot::default();
    Ok(())
  }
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
