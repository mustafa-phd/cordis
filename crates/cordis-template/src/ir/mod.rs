mod build;
mod compiler;
mod validate;
use crate::error::{SourceSpan, TemplateError, VmErrorKind};
pub use compiler::{TemplateCompiler, compile_expression};
use cordis_integrity::{
  Blake3Hash, Blake3Hasher,
  codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, encode_postcard},
};
use cordis_ssr::{TemplateChunkFlags, TemplateValue};
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashMap, HashSet},
  sync::Arc,
};
const DEFAULT_SLOT: &str = "default";
const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v6\0";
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct InlineSummary {
  has_host: bool,
  has_loop: bool,
  has_comp: bool,
  op_count: usize,
}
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
type HostSliceFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
type HostRefFn = Arc<dyn Fn(&[&TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
type HostPostcardFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;
#[derive(Clone)]
pub enum HostEntry {
  Slice(HostSliceFn),
  Ref(HostRefFn),
  Postcard { func: HostPostcardFn, max_payload_bytes: usize },
}
pub type HostRegistry = HashMap<String, HostEntry>;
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
struct Frontmatter {
  imports: Vec<TemplateImport>,
  bindings: Vec<(u32, ExprId, SourceSpan)>,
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
impl TryFrom<EscapeContext> for SanitizedAttrKind {
  type Error = ();
  #[inline]
  fn try_from(ctx: EscapeContext) -> Result<Self, ()> {
    match ctx {
      EscapeContext::UrlAttr => Ok(Self::Url),
      EscapeContext::SrcsetAttr => Ok(Self::Srcset),
      EscapeContext::StyleAttr => Ok(Self::Style),
      _ => Err(()),
    }
  }
}
impl SanitizedAttrKind {
  #[inline]
  const fn from_attr_kind(kind: cordis_ssr::AttrKind) -> Option<(Self, EscapeContext)> {
    match kind {
      cordis_ssr::AttrKind::Url => Some((Self::Url, EscapeContext::UrlAttr)),
      cordis_ssr::AttrKind::Srcset => Some((Self::Srcset, EscapeContext::SrcsetAttr)),
      cordis_ssr::AttrKind::Style => Some((Self::Style, EscapeContext::StyleAttr)),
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
  fn write_escaped(self, val: &str, out: &mut String) {
    let _ = self.visit(val, &mut |seg| (cordis_ssr::write_escaped_attr(seg, out), Ok::<(), std::convert::Infallible>(())).1);
  }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum PropArg {
  Static(TemplateValue),
  Expr { expr: ExprId, span: SourceSpan },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum IrOp {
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
  CspNonceAttrIfMissing,
  CspNonceMark(bool),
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
  CspNonceAttrIfMissing,
  CspNonceMark(bool),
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
  #[serde(skip)]
  pub prop_order: Option<Box<[u32]>>,
  pub slots: Vec<(StrSpan, OpRange, BlockBatch)>,
  #[serde(skip)]
  pub has_dup_props: bool,
  #[serde(skip)]
  pub has_props_key: bool,
}
fn compute_component_prop_meta(pool: &str, props: &[(StrSpan, FastPropArg)]) -> (bool, bool, Option<Box<[u32]>>) {
  let key_at = |i: usize| {
    let (off, len) = props[i].0;
    &pool[off as usize..off as usize + len as usize]
  };
  let (mut has_dup_props, mut has_props_key) = (false, false);
  let mut seen: Option<HashSet<&str>> = (props.len() > 8).then(|| HashSet::with_capacity(props.len()));
  for i in 0..props.len() {
    let k = key_at(i);
    has_props_key |= k == "props";
    has_dup_props |= seen.as_mut().map_or_else(|| (0..i).any(|j| key_at(j) == k), |set| !set.insert(k));
  }
  let prop_order = (!has_dup_props && props.len() > 8).then(|| {
    let mut order: Vec<u32> = (0..props.len() as u32).collect();
    order.sort_unstable_by(|&a, &b| key_at(a as usize).cmp(key_at(b as usize)));
    order.into_boxed_slice()
  });
  (has_dup_props, has_props_key, prop_order)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct ExprProg {
  range: OpRange,
  static_fuel: u32,
  max_depth: u16,
  max_stack: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TernaryFieldExec {
  pub slot: u32,
  pub field: StrSpan,
  pub then_prog: u32,
  pub else_prog: u32,
  pub then_str: StrSpan,
  pub else_str: StrSpan,
  pub has_pre: bool,
  pub ctx: WriteCtx,
  pub span: u32,
}
type CondExec = (Vec<(u32, u32, OpRange)>, OpRange, u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LoopExec {
  pub iterable_prog: u32,
  pub item_slot: u32,
  pub index_slot: Option<u32>,
  pub span: u32,
  pub body: OpRange,
  pub else_range: OpRange,
  pub est_body_bytes: u32,
  pub batch: BlockBatch,
}
type SanitizedExec = (SanitizedAttrKind, OpRange, u32);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GuardedExec {
  pub prefix_quote: StrSpan,
  pub quote: char,
  pub target: GuardedTarget,
  pub span: u32,
}
type SlotExec = (Option<StrSpan>, OpRange);
#[derive(Clone, Copy)]
pub(crate) struct ExecProgramView<'a> {
  pub prop_names: &'a [StrSpan],
  pub consts: &'a [TemplateValue],
  pub ops: &'a [ExecOp],
  pub fm_bindings: &'a [(u32, u32, u32)],
  pub root_range: OpRange,
  pub root_batch: BlockBatch,
  pub max_slots: u32,
  pub single_use_slots: bool,
  pub ternaries: &'a [TernaryFieldExec],
  pub batches: &'a [(OpRange, BlockBatch)],
  pub conds: &'a [CondExec],
  pub loops: &'a [LoopExec],
  pub sanitized: &'a [SanitizedExec],
  pub guarded: &'a [GuardedExec],
  pub slots: &'a [SlotExec],
  pub components: &'a [ComponentExec],
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ExecProgram {
  pool: String,
  prop_names: Vec<StrSpan>,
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
  ternaries: Vec<TernaryFieldExec>,
  batches: Vec<(OpRange, BlockBatch)>,
  conds: Vec<CondExec>,
  loops: Vec<LoopExec>,
  sanitized: Vec<SanitizedExec>,
  guarded: Vec<GuardedExec>,
  slots: Vec<SlotExec>,
  components: Vec<ComponentExec>,
}
#[derive(Clone, Copy)]
pub(crate) struct ExprProgView<'a> {
  pub instrs: &'a [ExprInstr],
  pub static_fuel: u32,
  pub max_depth: u16,
  pub max_stack: u16,
}

impl ExecProgram {
  #[inline(always)]
  pub(crate) fn view(&self) -> ExecProgramView<'_> {
    ExecProgramView {
      prop_names: &self.prop_names,
      consts: &self.consts,
      ops: &self.ops,
      fm_bindings: &self.fm_bindings,
      root_range: self.root_range,
      root_batch: self.root_batch,
      max_slots: self.max_slots,
      single_use_slots: self.single_use_slots,
      ternaries: &self.ternaries,
      batches: &self.batches,
      conds: &self.conds,
      loops: &self.loops,
      sanitized: &self.sanitized,
      guarded: &self.guarded,
      slots: &self.slots,
      components: &self.components,
    }
  }
  #[inline(always)]
  pub(crate) fn pool(&self) -> &str {
    &self.pool
  }
  #[inline(always)]
  pub(crate) fn pool_str(&self, (off, len): StrSpan) -> &str {
    &self.pool[off as usize..off as usize + len as usize]
  }
  #[inline]
  pub(crate) fn span(&self, idx: u32) -> SourceSpan {
    if idx == 0 { SourceSpan::default() } else { self.spans.get(idx as usize - 1).copied().unwrap_or_default() }
  }
  #[inline]
  pub(crate) fn expr_prog(&self, idx: u32) -> ExprProgView<'_> {
    let ep = self.expr_progs[idx as usize];
    ExprProgView { instrs: &self.expr_instrs[ep.range.0 as usize..ep.range.1 as usize], static_fuel: ep.static_fuel, max_depth: ep.max_depth, max_stack: ep.max_stack }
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
  #[serde(skip)]
  chunk_flags: TemplateChunkFlags,
}
impl CompiledTemplate {
  fn from_compiled(
    hash: Blake3Hash, frontmatter: Option<&Frontmatter>, prop_schema: PropSchema, imports: Vec<TemplateImport>, exprs: &[ExprNode], fm_slots: u32, ops: &[IrOp],
  ) -> Result<Self, TemplateError> {
    let est_pool = ops.iter().fold(64usize, |acc, op| if let IrOp::StaticHtml(s) = op { acc.saturating_add(s.len()) } else { acc.saturating_add(32) });
    let built = ExecProgram::build(frontmatter, exprs, ops, fm_slots, est_pool)?;
    Ok(Self { hash, prop_schema, imports, fm_slots, estimated_size: built.estimated_size, exec: Arc::new(built.prog), inline_summary: built.inline_summary, chunk_flags: built.chunk_flags })
  }
  #[inline]
  pub fn op_count(&self) -> usize {
    self.exec.ops.len()
  }
  #[inline(always)]
  pub(crate) fn exec_prog(&self) -> &Arc<ExecProgram> {
    &self.exec
  }
  #[inline(always)]
  pub(crate) fn chunk_flags(&self) -> TemplateChunkFlags {
    self.chunk_flags
  }
  #[inline(always)]
  pub(crate) fn has_host(&self) -> bool {
    self.inline_summary.has_host
  }
  #[inline(always)]
  pub(crate) fn has_comp(&self) -> bool {
    self.inline_summary.has_comp
  }
  #[inline(always)]
  pub(crate) fn has_loop(&self) -> bool {
    self.inline_summary.has_loop
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline(always)]
  pub(crate) fn inline_op_count(&self) -> usize {
    self.inline_summary.op_count
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    encode_postcard(self).map_err(|e| TemplateError::Codec(e.to_string()))
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    Self::from_postcard_with_limits(b, &VmLimits::default())
  }
  pub fn from_postcard_with_limits(b: &[u8], limits: &VmLimits) -> Result<Self, TemplateError> {
    #[derive(Deserialize)]
    struct CompiledTemplateWire {
      hash: Blake3Hash,
      prop_schema: PropSchema,
      imports: Vec<TemplateImport>,
      fm_slots: u32,
      _estimated_size: usize,
      exec: ExecProgram,
    }
    let mut wire: CompiledTemplateWire = decode_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, limits.max_depth.saturating_add(8).min(DEFAULT_MAX_POSTCARD_DEPTH))
      .map_err(|e| if matches!(e, PostcardDecodeError::DepthExceeded { .. }) { depth_err(limits.max_depth) } else { TemplateError::from(e) })?;
    let (inline_summary, estimated_size, chunk_flags) = wire.exec.validate_decoded(wire.fm_slots, limits.max_depth)?;
    Ok(Self { hash: wire.hash, prop_schema: wire.prop_schema, imports: wire.imports, fm_slots: wire.fm_slots, estimated_size, exec: Arc::new(wire.exec), inline_summary, chunk_flags })
  }
}
pub(crate) fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(TEMPLATE_HASH_DOMAIN).update_len_prefixed(source.as_bytes());
  (!props.is_empty()).then(|| encode_postcard(props).ok()).flatten().into_iter().for_each(|e| _ = h.update_len_prefixed(&e));
  h.finalize()
}
