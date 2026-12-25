use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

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
}
impl CompiledTemplate {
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
    // Validate expr arena DAG acyclicity, child bounds, and max_depth via iterative 3-color DFS
    let mut has_host_call = false;
    let mut state = vec![0u8; len];
    let mut depths = vec![0usize; len];
    let mut stack: Vec<(usize, bool)> = Vec::new();
    for root in 0..len {
      has_host_call |= matches!(self.exprs[root], ExprNode::Call { .. });
      if state[root] != 0 {
        continue;
      }
      stack.push((root, false));
      while let Some((idx, expanded)) = stack.pop() {
        if expanded {
          let mut max_child = 0usize;
          for_each_expr_child(&self.exprs[idx], |cid| {
            max_child = max_child.max(depths[cid.0 as usize]);
          });
          let d = max_child.saturating_add(1);
          if d > max_depth {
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
