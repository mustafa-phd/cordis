use super::{DEFAULT_MAX_SCOPED_PER_SHARD, RESOLVED_SHARDS};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
use crate::ir::DEFAULT_MAX_COMPONENT_DEPTH;
use crate::ir::{CompiledTemplate, ComponentLibrary, EscapeContext, ExecOp, ExecProgram, FastPropArg, SimpleRef};
use arc_swap::ArcSwapOption;
use cordis_core::{FastMap, FastSet, lock};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{TemplateChunkFlags, TemplateValue, write_escaped_attr, write_escaped_text};
use std::{
  collections::VecDeque,
  path::Path,
  sync::{
    Arc, LazyLock, Mutex, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering},
  },
};

pub(super) static EMPTY_COMPONENTS: LazyLock<Arc<ComponentLibrary>> = LazyLock::new(|| Arc::new(ComponentLibrary::new()));
static EMPTY_BY_PATH: LazyLock<Arc<ScopedByPath>> = LazyLock::new(|| Arc::new(FastMap::default()));
static EMPTY_HASH_PATH: LazyLock<Arc<HashPathTable>> = LazyLock::new(|| Arc::new(FastMap::default()));
static EMPTY_HASH_DELTA: LazyLock<Arc<HashDeltaMap>> = LazyLock::new(|| Arc::new(FastMap::default()));
static EMPTY_FLAT_PATHS: LazyLock<Arc<FlatPaths>> = LazyLock::new(|| Arc::new(FastMap::default()));
pub(crate) type ScopeMap = FastMap<Arc<str>, (Arc<Path>, Arc<CompiledTemplate>)>;
type ScopedByPath = FastMap<Arc<Path>, ScopeMap>;
type FlatPaths = FastMap<Arc<str>, (Blake3Hash, Arc<Path>)>;
type HashPathTable = FastMap<Blake3Hash, Option<Arc<Path>>>;
type HashDeltaMap = FastMap<Blake3Hash, Option<Option<Arc<Path>>>>;
type PlanCallEntry = (u32, Option<Box<[u8]>>, Option<Box<[u8]>>);
struct PlanNode {
  template: Arc<CompiledTemplate>,
  program: Arc<ExecProgram>,
  path: Option<Arc<Path>>,
  calls: Vec<Option<PlanCallEntry>>,
}
type PlanCallParts<'a> = ((&'a CompiledTemplate, &'a ExecProgram, Option<&'a Path>, u32), (Option<&'a [u8]>, Option<&'a [u8]>));
#[derive(Clone, Copy)]
enum FlatEscapeCtx {
  Text,
  AttrQuoted,
  AttrUnquoted,
}
enum FlatStep {
  Static(Box<str>),
  Prop(Box<str>, FlatEscapeCtx),
}
pub(crate) struct FlatPlan {
  steps: Box<[FlatStep]>,
  fuel: u64,
  static_bytes: usize,
  max_depth: usize,
  max_comp_depth: usize,
  chunk_flags: TemplateChunkFlags,
  has_check_props_key: bool,
}
#[cold]
#[inline(never)]
fn write_escaped_bounded(s: &str, buf: &mut String, max: usize, ctx: FlatEscapeCtx) -> Result<(), usize> {
  let before = buf.len();
  match ctx {
    FlatEscapeCtx::Text => write_escaped_text(s, buf),
    FlatEscapeCtx::AttrQuoted => write_escaped_attr(s, buf),
    FlatEscapeCtx::AttrUnquoted => {
      buf.push('"');
      if !s.is_empty() {
        write_escaped_attr(s, buf);
      }
      buf.push('"');
    }
  }
  if buf.len() > max {
    buf.truncate(before);
    return Err(max);
  }
  Ok(())
}
impl FlatPlan {
  #[inline]
  pub(crate) fn try_render(
    &self, props: &std::collections::HashMap<String, TemplateValue>, max_fuel: u64, max_depth: usize, max_component_depth: usize, max_allocations: usize, max_output_bytes: Option<usize>,
  ) -> Result<Option<(String, TemplateChunkFlags)>, usize> {
    if max_fuel < self.fuel
      || max_depth < self.max_depth
      || max_component_depth < self.max_comp_depth
      || max_allocations < self.static_bytes
      || (self.has_check_props_key && props.contains_key("props"))
    {
      return Ok(None);
    }
    if let Some(max) = max_output_bytes
      && self.static_bytes > max
    {
      return Err(max);
    }
    let mut alloc_rem = max_allocations - self.static_bytes;
    let cap = self.static_bytes.saturating_add(32);
    let mut buf = String::with_capacity(max_output_bytes.map_or(cap, |max| cap.min(max)));
    for step in &self.steps {
      match step {
        FlatStep::Static(s) => {
          if let Some(max) = max_output_bytes
            && buf.len().saturating_add(s.len()) > max
          {
            return Err(max);
          }
          buf.push_str(s);
        }
        FlatStep::Prop(name, ctx) => {
          let Some(TemplateValue::String(s)) = props.get(&**name) else { return Ok(None) };
          let quote = matches!(ctx, FlatEscapeCtx::AttrUnquoted);
          let q_bytes = usize::from(quote) * 2;
          if let Some(max) = max_output_bytes
            && buf.len().saturating_add(s.len()).saturating_add(q_bytes) > max
          {
            return Err(max);
          }
          let max_expand = s.len().saturating_mul(6).saturating_add(q_bytes);
          if max_expand > alloc_rem {
            return Ok(None);
          }
          if quote || !s.is_empty() {
            let before = buf.len();
            if let Some(max) = max_output_bytes
              && buf.len().saturating_add(max_expand) > max
            {
              write_escaped_bounded(s, &mut buf, max, *ctx)?;
            } else {
              match ctx {
                FlatEscapeCtx::Text => write_escaped_text(s, &mut buf),
                FlatEscapeCtx::AttrQuoted => write_escaped_attr(s, &mut buf),
                FlatEscapeCtx::AttrUnquoted => {
                  buf.push('"');
                  if !s.is_empty() {
                    write_escaped_attr(s, &mut buf);
                  }
                  buf.push('"');
                }
              }
            }
            alloc_rem -= buf.len() - before;
          }
        }
      }
    }
    Ok(Some((buf, self.chunk_flags)))
  }
  fn build(nodes: &[PlanNode]) -> Option<Self> {
    #[derive(Clone, Copy)]
    enum ChildArg<'a> {
      Root,
      Empty,
      SingleProp(&'a str, &'a str, bool),
      SingleStatic(&'a str, &'a str),
    }
    struct Builder {
      steps: Vec<FlatStep>,
      pending: String,
      fuel: u64,
      static_bytes: usize,
      max_depth: usize,
      max_comp_depth: usize,
      chunk_flags: TemplateChunkFlags,
      has_check_props_key: bool,
    }
    impl Builder {
      fn flush(&mut self) {
        if !self.pending.is_empty() {
          self.steps.push(FlatStep::Static(std::mem::take(&mut self.pending).into_boxed_str()));
        }
      }
      fn push_empty_ctx(&mut self, ctx: FlatEscapeCtx) {
        if matches!(ctx, FlatEscapeCtx::AttrUnquoted) {
          self.pending.push_str("\"\"");
          self.static_bytes = self.static_bytes.saturating_add(2);
        }
      }
      fn push_static_escaped(&mut self, val: &str, ctx: FlatEscapeCtx) {
        let before = self.pending.len();
        match ctx {
          FlatEscapeCtx::Text if !val.is_empty() => write_escaped_text(val, &mut self.pending),
          FlatEscapeCtx::AttrQuoted if !val.is_empty() => write_escaped_attr(val, &mut self.pending),
          FlatEscapeCtx::AttrUnquoted => {
            self.pending.push('"');
            if !val.is_empty() {
              write_escaped_attr(val, &mut self.pending);
            }
            self.pending.push('"');
          }
          _ => {}
        }
        self.static_bytes = self.static_bytes.saturating_add(self.pending.len() - before);
      }
      fn visit(&mut self, nodes: &[PlanNode], node_idx: usize, arg: ChildArg<'_>, depth: usize) -> Option<()> {
        if depth > 8 {
          return None;
        }
        self.max_depth = self.max_depth.max(depth);
        self.max_comp_depth = self.max_comp_depth.max(depth);
        let node = &nodes[node_idx];
        let pv = node.program.view();
        if !node.template.prop_schema.is_empty() || pv.max_slots != 0 || !pv.fm_bindings.is_empty() || node.template.has_host() {
          return None;
        }
        self.chunk_flags = self.chunk_flags.intersect(node.template.chunk_flags());
        self.fuel = self.fuel.saturating_add(1);
        self.visit_ops(nodes, node_idx, &pv.ops[pv.root_range.0 as usize..pv.root_range.1 as usize], arg, depth)
      }
      fn visit_ops(&mut self, nodes: &[PlanNode], node_idx: usize, ops: &[ExecOp], arg: ChildArg<'_>, depth: usize) -> Option<()> {
        let node = &nodes[node_idx];
        let pv = node.program.view();
        for &op in ops {
          match op {
            ExecOp::BatchRun(bidx) => {
              let (range, _) = pv.batches[bidx as usize];
              self.visit_ops(nodes, node_idx, &pv.ops[range.0 as usize..range.1 as usize], arg, depth)?;
            }
            ExecOp::StaticHtml(sp) => {
              self.fuel = self.fuel.saturating_add(1);
              if sp.1 > 0 {
                self.static_bytes = self.static_bytes.saturating_add(sp.1 as usize);
                self.pending.push_str(node.program.pool_str(sp));
              }
            }
            ExecOp::WriteRef { target: SimpleRef::PropField(pid, check_props_key), ctx: Some(esc_ctx @ (EscapeContext::Text | EscapeContext::AttrQuoted | EscapeContext::AttrUnquoted)), .. } => {
              let flat_ctx = match esc_ctx {
                EscapeContext::Text => FlatEscapeCtx::Text,
                EscapeContext::AttrQuoted => FlatEscapeCtx::AttrQuoted,
                _ => FlatEscapeCtx::AttrUnquoted,
              };
              let name = node.program.pool_str(pv.prop_names[pid as usize]);
              let ref_fuel = if check_props_key { 3 } else { 2 };
              let ref_depth = if check_props_key { 2 } else { 1 };
              self.fuel = self.fuel.saturating_add(ref_fuel);
              self.max_depth = self.max_depth.max(depth + ref_depth);
              match arg {
                ChildArg::Root => {
                  self.has_check_props_key |= check_props_key;
                  self.flush();
                  self.steps.push(FlatStep::Prop(name.into(), flat_ctx));
                }
                ChildArg::Empty => self.push_empty_ctx(flat_ctx),
                ChildArg::SingleProp(k, parent_name, parent_check) => {
                  if check_props_key && k == "props" {
                    return None;
                  }
                  if k == name {
                    self.has_check_props_key |= parent_check;
                    self.flush();
                    self.steps.push(FlatStep::Prop(parent_name.into(), flat_ctx));
                  } else {
                    self.push_empty_ctx(flat_ctx);
                  }
                }
                ChildArg::SingleStatic(k, val) => {
                  if check_props_key && k == "props" {
                    return None;
                  }
                  if k == name {
                    self.push_static_escaped(val, flat_ctx);
                  } else {
                    self.push_empty_ctx(flat_ctx);
                  }
                }
              }
            }
            ExecOp::ComponentCall(cidx) => {
              let comp = &pv.components[cidx as usize];
              if !comp.slots.is_empty() || comp.props.len() > 1 {
                return None;
              }
              let (child_idx, _, _) = node.calls.get(cidx as usize)?.as_ref()?;
              self.fuel = self.fuel.saturating_add(1);
              let child_arg = match comp.props.as_slice() {
                [] => ChildArg::Empty,
                [(kspan, FastPropArg::Static(TemplateValue::String(s)))] => ChildArg::SingleStatic(node.program.pool_str(*kspan), s),
                [(kspan, FastPropArg::Ref { target: SimpleRef::PropField(pid, pchk), .. })] => {
                  if !matches!(arg, ChildArg::Root) {
                    return None;
                  }
                  self.has_check_props_key |= *pchk;
                  self.fuel = self.fuel.saturating_add(if *pchk { 2 } else { 1 });
                  self.max_depth = self.max_depth.max(depth + if *pchk { 2 } else { 1 });
                  ChildArg::SingleProp(node.program.pool_str(*kspan), node.program.pool_str(pv.prop_names[*pid as usize]), *pchk)
                }
                _ => return None,
              };
              self.visit(nodes, *child_idx as usize, child_arg, depth + 1)?;
            }
            _ => return None,
          }
        }
        Some(())
      }
    }
    let root = nodes.first()?;
    let mut b = Builder { steps: Vec::new(), pending: String::new(), fuel: 0, static_bytes: 0, max_depth: 0, max_comp_depth: 0, chunk_flags: root.template.chunk_flags(), has_check_props_key: false };
    b.visit(nodes, 0, ChildArg::Root, 0)?;
    b.flush();
    Some(Self {
      steps: b.steps.into_boxed_slice(),
      fuel: b.fuel,
      static_bytes: b.static_bytes,
      max_depth: b.max_depth,
      max_comp_depth: b.max_comp_depth,
      chunk_flags: b.chunk_flags,
      has_check_props_key: b.has_check_props_key,
    })
  }
}
#[derive(Default)]
pub(crate) struct ResolvedPlan {
  nodes: Vec<PlanNode>,
  flat: Option<FlatPlan>,
}
impl ResolvedPlan {
  #[inline(always)]
  pub(crate) fn flat(&self) -> Option<&FlatPlan> {
    self.flat.as_ref()
  }
  #[inline]
  pub(crate) fn root_prog(&self, tpl: &CompiledTemplate) -> Option<(&ExecProgram, Option<&Path>)> {
    self.nodes.first().filter(|n| std::ptr::eq(Arc::as_ptr(&n.template), tpl)).map(|n| (n.program.as_ref(), n.path.as_deref()))
  }
  #[inline]
  pub(crate) fn call(&self, node_idx: u32, call_idx: u32) -> Option<PlanCallParts<'_>> {
    let (child_idx, pm, sm) = self.nodes[node_idx as usize].calls.get(call_idx as usize)?.as_ref()?;
    let c = &self.nodes[*child_idx as usize];
    Some(((c.template.as_ref(), c.program.as_ref(), c.path.as_deref(), *child_idx), (pm.as_deref(), sm.as_deref())))
  }
  fn build(tpl: &Arc<CompiledTemplate>, root_path: Option<&Arc<Path>>, graph: &ResolvedGraph) -> Option<Arc<Self>> {
    let mut nodes = vec![PlanNode { template: Arc::clone(tpl), program: Arc::clone(tpl.exec_prog()), path: root_path.cloned(), calls: Vec::new() }];
    if !tpl.has_comp() {
      let flat = FlatPlan::build(&nodes)?;
      return Some(Arc::new(Self { nodes, flat: Some(flat) }));
    }
    let mut node_index: FastMap<(*const CompiledTemplate, Option<Arc<Path>>), u32> = FastMap::default();
    node_index.insert((Arc::as_ptr(tpl), root_path.cloned()), 0);
    for cur in 0.. {
      let Some((cur_tpl, cur_prog, cur_path)) = nodes.get(cur).map(|n| (Arc::clone(&n.template), Arc::clone(&n.program), n.path.clone())) else { break };
      if !cur_tpl.has_comp() || cur_prog.view().components.is_empty() {
        continue;
      }
      let (prog, allow_flat) = (cur_prog.as_ref(), !(cur_path.is_some() && root_path.map(Arc::as_ref) != cur_path.as_deref()));
      let scope_map = (!cur_tpl.imports.is_empty()).then(|| cur_path.as_deref().and_then(|p| graph.scoped.scope_map(p))).flatten();
      nodes[cur].calls = prog
        .view()
        .components
        .iter()
        .map(|comp| {
          let (cp, ct) = graph.scoped.resolve_in_scope(&graph.components, scope_map, allow_flat, prog.pool_str(comp.name))?;
          let (cp, ct, cprog) = (cp.cloned(), Arc::clone(ct), Arc::clone(ct.exec_prog()));
          let cview = cprog.view();
          let (mut pm, mut sm) = (vec![u8::MAX; cview.prop_names.len()], vec![u8::MAX; cview.slots.len()]);
          let (plen, slen) = prog.fill_call_maps(comp, &cprog, &mut pm, &mut sm);
          let idx = *node_index.entry((Arc::as_ptr(&ct), cp.clone())).or_insert_with(|| {
            let i = nodes.len() as u32;
            nodes.push(PlanNode { template: ct, program: cprog, path: cp, calls: Vec::new() });
            i
          });
          Some((idx, (plen > 0).then(|| pm.into_boxed_slice()), (slen > 0).then(|| sm.into_boxed_slice())))
        })
        .collect();
    }
    let flat = FlatPlan::build(&nodes);
    Some(Arc::new(Self { nodes, flat }))
  }
}
#[derive(Clone, Default)]
pub(crate) struct ScopedComponents {
  root: Option<Arc<Path>>,
  root_hash: Option<Blake3Hash>,
  by_path: Arc<ScopedByPath>,
  hash_to_path: Arc<HashPathTable>,
  hash_delta: Arc<HashDeltaMap>,
  flat_paths: Arc<FlatPaths>,
}
fn arc_or_empty<K, V>(map: FastMap<K, V>, empty: &LazyLock<Arc<FastMap<K, V>>>) -> Arc<FastMap<K, V>> {
  if map.is_empty() { Arc::clone(empty) } else { Arc::new(map) }
}
impl From<Arc<Path>> for ScopedComponents {
  fn from(root: Arc<Path>) -> Self {
    Self::from_parts(Some(root), None, FastMap::default(), FastMap::default(), FastMap::default())
  }
}
impl ScopedComponents {
  pub(super) fn from_parts(root: Option<Arc<Path>>, root_hash: Option<Blake3Hash>, by_path: ScopedByPath, hash_to_path: HashPathTable, flat_paths: FlatPaths) -> Self {
    let (by_path, hash_to_path, flat_paths) = (arc_or_empty(by_path, &EMPTY_BY_PATH), arc_or_empty(hash_to_path, &EMPTY_HASH_PATH), arc_or_empty(flat_paths, &EMPTY_FLAT_PATHS));
    Self { root, root_hash, by_path, hash_to_path, hash_delta: Arc::clone(&EMPTY_HASH_DELTA), flat_paths }
  }
  pub(super) fn has_by_path(&self, path: &Path) -> bool {
    self.by_path.contains_key(path)
  }
  pub(super) fn patch_hashes(&self, updates: impl Iterator<Item = (Blake3Hash, Option<Option<Arc<Path>>>)>) -> Option<Self> {
    let mut delta: Option<HashDeltaMap> = None;
    for (h, v) in updates {
      let cur = if let Some(d) = delta.as_ref() {
        d.get(&h).map_or_else(|| self.hash_to_path.get(&h), Option::as_ref)
      } else if !self.hash_delta.is_empty() {
        self.hash_delta.get(&h).map_or_else(|| self.hash_to_path.get(&h), Option::as_ref)
      } else {
        self.hash_to_path.get(&h)
      };
      if cur == v.as_ref() {
        continue;
      }
      let d = delta.get_or_insert_with(|| (*self.hash_delta).clone());
      if self.hash_to_path.get(&h) == v.as_ref() {
        d.remove(&h);
      } else {
        d.insert(h, v);
        if d.len() > 64 {
          return None;
        }
      }
    }
    let hash_delta = match delta {
      Some(d) => arc_or_empty(d, &EMPTY_HASH_DELTA),
      None => Arc::clone(&self.hash_delta),
    };
    Some(Self { root: None, root_hash: None, by_path: Arc::clone(&self.by_path), hash_to_path: Arc::clone(&self.hash_to_path), hash_delta, flat_paths: Arc::clone(&self.flat_paths) })
  }
  fn hash_path(&self, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    if !self.hash_delta.is_empty()
      && let Some(v) = self.hash_delta.get(hash)
    {
      return v.as_ref().and_then(Option::as_ref);
    }
    self.hash_to_path.get(hash).and_then(Option::as_ref)
  }
  pub(crate) fn root_path_for(&self, tpl: &CompiledTemplate) -> Option<&Path> {
    self.root.as_deref().filter(|_| self.root_hash.is_none_or(|h| h == tpl.hash)).or_else(|| self.hash_path(&tpl.hash).map(Arc::as_ref))
  }
  pub(crate) fn scope_map(&self, path: &Path) -> Option<&ScopeMap> {
    (!self.by_path.is_empty()).then(|| self.by_path.get(path)).flatten()
  }
  fn resolve_fallback(&self, name: &str, hash: &Blake3Hash) -> Option<&Arc<Path>> {
    self
      .flat_paths
      .get(name)
      .filter(|(h, _)| h == hash)
      .map(|(_, p)| p)
      .or_else(|| self.root.as_ref().and_then(|r| self.by_path.get(r)).and_then(|m| m.get(name)).filter(|(_, t)| t.hash == *hash).map(|(p, _)| p))
      .or_else(|| self.hash_path(hash))
  }
  pub(crate) fn resolve_in_scope<'a>(
    &'a self, components: &'a ComponentLibrary, scope_map: Option<&'a ScopeMap>, allow_flat: bool, name: &str,
  ) -> Option<(Option<&'a Arc<Path>>, &'a Arc<CompiledTemplate>)> {
    scope_map.and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp), dt)).or_else(|| allow_flat.then(|| components.get(name).map(|dt| (self.resolve_fallback(name, &dt.hash), dt))).flatten())
  }
}
#[derive(Default)]
pub(crate) struct ResolvedGraph {
  pub components: Arc<ComponentLibrary>,
  pub scoped: Arc<ScopedComponents>,
  ctx_components: OnceLock<Arc<ComponentLibrary>>,
}
impl ResolvedGraph {
  pub(super) fn new(components: Arc<ComponentLibrary>, scoped: Arc<ScopedComponents>) -> Self {
    Self { components, scoped, ctx_components: OnceLock::new() }
  }
}
impl From<&ResolvedGraph> for Arc<ComponentLibrary> {
  fn from(graph: &ResolvedGraph) -> Self {
    if !graph.components.is_empty() {
      return Arc::clone(&graph.components);
    }
    Arc::clone(graph.ctx_components.get_or_init(|| {
      graph
        .scoped
        .root
        .as_deref()
        .and_then(|r| graph.scoped.scope_map(r))
        .map_or_else(|| Arc::clone(&EMPTY_COMPONENTS), |map| Arc::new(map.iter().map(|(k, (_, t))| (k.to_string(), Arc::clone(t))).collect()))
    }))
  }
}
pub(crate) struct ResolvedEntry {
  pub tpl: Arc<CompiledTemplate>,
  root_path: Arc<Path>,
  pub graph: ResolvedGraph,
  plan: OnceLock<Option<Arc<ResolvedPlan>>>,
  warm: AtomicBool,
  pub has_host_call: bool,
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  inline_safe: OnceLock<bool>,
}
impl ResolvedEntry {
  pub(super) fn new(tpl: Arc<CompiledTemplate>, root_path: Arc<Path>, graph: ResolvedGraph, has_host_call: bool) -> Self {
    Self {
      tpl,
      root_path,
      graph,
      plan: OnceLock::new(),
      warm: AtomicBool::new(false),
      has_host_call,
      #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
      inline_safe: OnceLock::new(),
    }
  }
  #[inline]
  pub(crate) fn resolved_plan(&self) -> Option<&Arc<ResolvedPlan>> {
    if let Some(plan) = self.plan.get() {
      plan.as_ref()
    } else {
      (self.tpl.has_loop() || self.warm.swap(true, AtomicOrdering::Relaxed)).then(|| self.plan.get_or_init(|| ResolvedPlan::build(&self.tpl, Some(&self.root_path), &self.graph)).as_ref()).flatten()
    }
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline]
  fn is_inline_safe(&self) -> bool {
    let _ = self.resolved_plan();
    *self.inline_safe.get_or_init(|| is_inline_safe(&self.tpl, &self.graph))
  }
}
pub(super) fn push_inline_unique<T: Eq + std::hash::Hash + Clone>(item: T, out: &mut Vec<T>, seen: &mut Option<FastSet<T>>) {
  if let Some(set) = seen.as_mut() {
    set.insert(item.clone()).then(|| out.push(item));
  } else if !out.contains(&item) {
    out.push(item);
    (out.len() > 8).then(|| *seen = Some(out.iter().cloned().collect()));
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
fn is_inline_safe(tpl: &CompiledTemplate, g: &ResolvedGraph) -> bool {
  if !tpl.has_comp() {
    return !tpl.has_host() && tpl.estimated_size <= 16 * 1024 && tpl.inline_op_count() <= 256;
  }
  fn visit<'a>(g: &'a ResolvedGraph, p: Option<&'a Path>, t: &'a CompiledTemplate, act: &mut Vec<*const CompiledTemplate>, st: &mut (usize, usize)) -> bool {
    let ptr = std::ptr::from_ref(t);
    *st = (st.0.saturating_add(t.inline_op_count()), st.1.saturating_add(t.estimated_size));
    if act.len() > DEFAULT_MAX_COMPONENT_DEPTH || act.contains(&ptr) || t.has_host() || st.1 > 16 * 1024 || st.0 > 256 {
      return false;
    }
    if !t.has_comp() {
      return true;
    }
    let prog = t.exec_prog();
    act.push(ptr);
    let ok = prog.view().components.iter().all(|comp| {
      let name = prog.pool_str(comp.name);
      g.scoped
        .resolve_in_scope(&g.components, p.and_then(|cp| g.scoped.scope_map(cp)), p.is_none() || g.scoped.root.as_deref() == p, name)
        .is_some_and(|(cp, ct)| visit(g, cp.map(Arc::as_ref), ct.as_ref(), act, st))
    });
    (act.pop(), ok).1
  }
  let (mut act, mut st) = (Vec::new(), (0, 0));
  visit(g, g.scoped.root.as_deref(), tpl, &mut act, &mut st)
}
#[inline]
pub(crate) fn path_shard_idx(path: &Path) -> usize {
  let h = cordis_integrity::fx_hash_bytes(path.as_os_str().as_encoded_bytes());
  ((h ^ (h >> 32)) as usize) & (RESOLVED_SHARDS - 1)
}
pub(super) fn map_remove_if_empty<K: Eq + std::hash::Hash + std::borrow::Borrow<Q>, Q: std::hash::Hash + Eq + ?Sized, V>(map: &mut FastMap<K, V>, key: &Q, mut pred: impl FnMut(&mut V) -> bool) {
  map.get_mut(key).is_some_and(&mut pred).then(|| map.remove(key));
}
pub(super) struct FifoMap<K1, K2, V> {
  pub(super) map: FastMap<K1, FastMap<K2, (u64, V)>>,
  pub(super) order: VecDeque<(u64, K1, K2)>,
  pub(super) len: usize,
  seq: u64,
}
impl<K1, K2, V> Default for FifoMap<K1, K2, V> {
  fn default() -> Self {
    Self { map: FastMap::default(), order: VecDeque::new(), len: 0, seq: 0 }
  }
}
impl<K1: Eq + std::hash::Hash + Clone, K2: Eq + std::hash::Hash + Clone, V> FifoMap<K1, K2, V> {
  pub(super) fn insert(&mut self, k1: K1, k2: K2, val: V, cap: usize, mut on_evict: impl FnMut(&K1, &K2)) -> bool {
    let seq = (self.seq, self.seq = self.seq.wrapping_add(1)).0;
    let inserted = self.map.entry(k1.clone()).or_default().insert(k2.clone(), (seq, val)).is_none();
    (self.len += usize::from(inserted), self.order.push_back((seq, k1, k2)), self.evict_to(cap, &mut on_evict), inserted).3
  }
  pub(super) fn evict_to(&mut self, cap: usize, mut on_evict: impl FnMut(&K1, &K2)) {
    use std::collections::hash_map::Entry;
    while self.len > cap
      && let Some((seq, k1, k2)) = self.order.pop_front()
    {
      if let Entry::Occupied(mut outer) = self.map.entry(k1) {
        let evicted_k2 = if let Entry::Occupied(inner) = outer.get_mut().entry(k2)
          && inner.get().0 == seq
        {
          Some(inner.remove_entry().0)
        } else {
          None
        };
        if let Some(k2) = evicted_k2 {
          self.len -= 1;
          if outer.get().is_empty() {
            let (k1, _) = outer.remove_entry();
            on_evict(&k1, &k2);
          } else {
            on_evict(outer.key(), &k2);
          }
        }
      }
    }
    if self.len == 0 {
      self.order.clear()
    } else if self.order.len() > cap.saturating_mul(4).max(32) {
      self.order.retain(|(seq, k1, k2)| self.map.get(k1).and_then(|m| m.get(k2)).is_some_and(|(s, _)| *s == *seq));
    }
  }
  pub(super) fn remove_k1<Q: std::hash::Hash + Eq + ?Sized>(&mut self, k1: &Q) -> Option<FastMap<K2, (u64, V)>>
  where
    K1: std::borrow::Borrow<Q>,
  {
    let removed = self.map.remove(k1)?;
    self.len -= removed.len();
    ((self.len == 0).then(|| self.order.clear()), Some(removed)).1
  }
}
pub(super) struct DirIndex<V> {
  #[cfg(not(target_arch = "wasm32"))]
  by_dir: FastMap<Arc<Path>, FastSet<V>>,
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) relative: FastSet<V>,
  #[cfg(target_arch = "wasm32")]
  _marker: std::marker::PhantomData<V>,
}
impl<V> Default for DirIndex<V> {
  fn default() -> Self {
    Self {
      #[cfg(not(target_arch = "wasm32"))]
      by_dir: FastMap::default(),
      #[cfg(not(target_arch = "wasm32"))]
      relative: FastSet::default(),
      #[cfg(target_arch = "wasm32")]
      _marker: std::marker::PhantomData,
    }
  }
}
impl<V: Eq + std::hash::Hash + Clone> DirIndex<V> {
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn insert(&mut self, path: &Path, val: &V) {
    if path.is_relative() {
      self.relative.insert(val.clone());
    }
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      if let Some(set) = self.by_dir.get_mut(anc) {
        set.insert(val.clone());
      } else {
        let mut set = FastSet::default();
        set.insert(val.clone());
        self.by_dir.insert(Arc::from(anc), set);
      }
    }
  }
  #[cfg(target_arch = "wasm32")]
  pub(super) fn insert(&mut self, _: &Path, _: &V) {}
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn remove(&mut self, path: &Path, val: &V) {
    if path.is_relative() {
      self.relative.remove(val);
    }
    for anc in path.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
      map_remove_if_empty(&mut self.by_dir, anc, |s| s.remove(val) && s.is_empty());
    }
  }
  #[cfg(target_arch = "wasm32")]
  pub(super) fn remove(&mut self, _: &Path, _: &V) {}
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn has_descendants(&self, dir: &Path) -> bool {
    self.by_dir.contains_key(dir)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(super) fn descendants(&self, dir: &Path) -> Option<&FastSet<V>> {
    self.by_dir.get(dir)
  }
}
#[derive(Default)]
struct ResolvedShard {
  unscoped: FastMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: FifoMap<Arc<Path>, Arc<Path>, Arc<ResolvedEntry>>,
}
#[repr(align(64))]
#[derive(Default)]
pub(super) struct ShardSlot {
  last: ArcSwapOption<ResolvedEntry>,
  data: RwLock<ResolvedShard>,
  pub(super) resolve_lock: Mutex<()>,
  pub(super) version: AtomicU64,
}
pub(crate) struct ResolvedCache {
  pub(super) shards: Box<[ShardSlot; RESOLVED_SHARDS]>,
  pub(super) all: ArcSwapOption<ResolvedGraph>,
  pub(super) all_resolve_lock: Mutex<()>,
  pub(super) all_write_lock: Mutex<()>,
  pub(super) all_version: AtomicU64,
  max_scoped: AtomicUsize,
}
impl Default for ResolvedCache {
  fn default() -> Self {
    let (all, shards) = (ArcSwapOption::empty(), Box::new(std::array::from_fn(|_| ShardSlot::default())));
    Self { shards, all, all_resolve_lock: Mutex::new(()), all_write_lock: Mutex::new(()), all_version: AtomicU64::new(0), max_scoped: AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD) }
  }
}
impl ResolvedCache {
  pub(super) fn set_max_scoped(&self, cap: usize) {
    self.max_scoped.store(cap, AtomicOrdering::Release);
    self.shards.iter().for_each(|slot| lock::write(&slot.data).scoped.evict_to(cap, |_, _| {}));
  }
  pub(super) fn max_scoped_shard_len(&self) -> usize {
    self.shards.iter().map(|s| lock::read(&s.data).scoped.len).max().unwrap_or(0)
  }
  #[inline(always)]
  pub(super) fn with_shard_last_hit<R>(&self, norm_path: &Path, shard_idx: usize, f: impl FnOnce(&Arc<ResolvedEntry>) -> R) -> Option<R> {
    self.shards[shard_idx].last.load().as_ref().filter(|e| e.root_path.as_os_str() == norm_path.as_os_str()).map(f)
  }
  #[inline]
  pub(super) fn get_shard_at(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let shard = lock::read(&self.shards[shard_idx].data);
    match namespace {
      None => shard.unscoped.get(norm_path).cloned(),
      Some(ns) => shard.scoped.map.get(norm_path)?.get(ns).map(|(_, e)| Arc::clone(e)),
    }
  }
  #[inline]
  pub(super) fn get_in_shard(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    namespace.is_none().then(|| self.with_shard_last_hit(norm_path, shard_idx, Arc::clone)).flatten().or_else(|| self.get_shard_at(norm_path, shard_idx, namespace))
  }
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  #[inline]
  pub(crate) fn get_inline_safe(&self, norm_path: &Path, shard_idx: usize, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    self.get_in_shard(norm_path, shard_idx, namespace).filter(|e| e.is_inline_safe())
  }
  pub(super) fn insert_if_version(&self, shard_idx: usize, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_ver: u64) {
    let slot = &self.shards[shard_idx];
    let mut shard = lock::write(&slot.data);
    if slot.version.load(AtomicOrdering::Acquire) != expected_ver {
      return;
    }
    if let Some(ns) = namespace {
      shard.scoped.insert(norm_path, Arc::from(ns), entry, self.max_scoped.load(AtomicOrdering::Acquire).max(1), |_, _| {});
    } else {
      slot.last.store(Some(Arc::clone(&entry)));
      shard.unscoped.insert(norm_path, entry);
    }
  }
  fn invalidate_shard(&self, shard_idx: usize, mut remove: impl FnMut(&mut ResolvedShard), clear_last_if: Option<&Path>) {
    let slot = &self.shards[shard_idx];
    let mut s = lock::write(&slot.data);
    slot.version.fetch_add(1, AtomicOrdering::AcqRel);
    if clear_last_if.is_none_or(|p| slot.last.load().as_deref().is_some_and(|e| e.root_path.as_os_str() == p.as_os_str())) {
      slot.last.store(None);
    }
    remove(&mut s);
  }
  pub(super) fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>, clear_all: bool) -> bool {
    let mut iter = paths.into_iter();
    let Some(first) = iter.next() else { return false };
    self.all_version.fetch_add(1, AtomicOrdering::AcqRel);
    let remove_one = |s: &mut ResolvedShard, p: &Path| {
      s.unscoped.remove(p);
      s.scoped.remove_k1(p);
    };
    if let Some(second) = iter.next() {
      let mut items = Vec::with_capacity(iter.size_hint().0 + 2);
      items.push((path_shard_idx(first), first));
      items.push((path_shard_idx(second), second));
      items.extend(iter.map(|p| (path_shard_idx(p), p)));
      items.sort_unstable_by_key(|&(s, _)| s);
      for group in items.chunk_by(|a, b| a.0 == b.0) {
        self.invalidate_shard(group[0].0, |s| group.iter().for_each(|&(_, p)| remove_one(s, p)), None);
      }
    } else {
      self.invalidate_shard(path_shard_idx(first), |s| remove_one(s, first), Some(first));
    }
    clear_all.then(|| {
      let _g = lock::lock(&self.all_write_lock);
      self.all.store(None);
    });
    true
  }
}
