//! Template cache, `std:template` service, and native HMR watcher.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component as PathComp, Path, PathBuf};
use std::sync::{Arc, RwLock};

use cordis_core::codec::encode_postcard;
use cordis_core::lock;
use cordis_core::{CallableService, Component, Context, CoreError, EffectOutput, Scoped, Service};
use cordis_integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_ssr::{Html, RenderOptions};
use serde::{Deserialize, Serialize};

use crate::codec::{from_postcard_bounded, from_postcard_with_limits};
use crate::error::TemplateError;
use crate::ir::{CompiledTemplate, ComponentLibrary, PropSchema, TemplateCompiler, compute_template_hash};
use crate::render::{RenderContext, TemplateStream, render_stream, render_to_ssr_html, render_to_string, render_to_string_async};
use crate::value::TemplateValue;
use crate::vm::{HostRegistry, VmLimits};

pub const TEMPLATE_SERVICE_NAME: &str = "std:template";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TemplateId(pub u64);

#[derive(Debug, Clone)]
pub enum CacheUpdateOutcome {
  Compiled { id: TemplateId, hash: Blake3Hash, template: Arc<CompiledTemplate> },
  Deduplicated { id: TemplateId, hash: Blake3Hash, template: Arc<CompiledTemplate> },
  Unchanged { id: TemplateId, hash: Blake3Hash, template: Arc<CompiledTemplate> },
}

macro_rules! postcard_api {
    ($($t:ty),*) => { $(impl $t {
        pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> { Ok(encode_postcard(self)?) }
        pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> { from_postcard_bounded(b) }
        pub fn from_postcard_with_limits(b: &[u8], mb: usize, md: usize) -> Result<Self, TemplateError> { from_postcard_with_limits(b, mb, md) }
    })* };
}

impl CacheUpdateOutcome {
  fn parts(&self) -> (TemplateId, Blake3Hash, &Arc<CompiledTemplate>) {
    match self {
      Self::Compiled { id, hash, template } | Self::Deduplicated { id, hash, template } | Self::Unchanged { id, hash, template } => (*id, *hash, template),
    }
  }
  pub fn id(&self) -> TemplateId {
    self.parts().0
  }
  pub fn hash(&self) -> Blake3Hash {
    self.parts().1
  }
  pub fn template(&self) -> &Arc<CompiledTemplate> {
    self.parts().2
  }
}

struct Entry {
  path: PathBuf,
  hash: Option<Blake3Hash>,
  props: PropSchema,
  source: Option<String>,
}

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Arc<CompiledTemplate>>,
  artifact_gen: HashMap<Blake3Hash, u64>,
  hash_to_ids: HashMap<Blake3Hash, HashSet<TemplateId>>,
  order: VecDeque<(Blake3Hash, u64)>,
  next_gen: u64,
  max_artifacts: Option<usize>,
  path_to_id: HashMap<PathBuf, TemplateId>,
  entries: HashMap<TemplateId, Entry>,
  forward_deps: HashMap<TemplateId, HashSet<TemplateId>>,
  reverse_deps: HashMap<TemplateId, HashSet<TemplateId>>,
  link: Option<Arc<ComponentRegistryLink>>,
  ledger: IntegrityLedger,
  compiler: TemplateCompiler,
  next_id: u64,
  compile_count: u64,
  skip_count: u64,
}
impl Default for TemplateCache {
  fn default() -> Self {
    Self::new()
  }
}

impl TemplateCache {
  pub fn new() -> Self {
    Self {
      artifacts: HashMap::new(),
      artifact_gen: HashMap::new(),
      hash_to_ids: HashMap::new(),
      order: VecDeque::new(),
      next_gen: 1,
      max_artifacts: None,
      path_to_id: HashMap::new(),
      entries: HashMap::new(),
      forward_deps: HashMap::new(),
      reverse_deps: HashMap::new(),
      link: None,
      ledger: IntegrityLedger::new(),
      compiler: TemplateCompiler::new(),
      next_id: 1,
      compile_count: 0,
      skip_count: 0,
    }
  }
  pub fn with_compiler(mut self, c: TemplateCompiler) -> Self {
    self.compiler = c;
    self
  }
  pub fn with_max_artifacts(mut self, n: usize) -> Self {
    self.set_max_artifacts(Some(n));
    self
  }
  pub(crate) fn with_component_link(mut self, link: Arc<ComponentRegistryLink>) -> Self {
    self.link = Some(link);
    self
  }
  pub fn set_max_artifacts(&mut self, cap: Option<usize>) {
    self.max_artifacts = cap.map(|c| c.max(1));
    if let Some(c) = self.max_artifacts {
      if self.order.is_empty() {
        let mut live: Vec<_> = self.artifact_gen.iter().map(|(&h, &g)| (h, g)).collect();
        live.sort_unstable_by_key(|&(_, g)| g);
        self.order.extend(live);
      }
      self.evict_to(c);
    } else {
      self.order.clear();
    }
  }
  pub fn max_artifacts(&self) -> Option<usize> {
    self.max_artifacts
  }
  pub fn get_by_hash(&self, h: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
    self.artifacts.get(h).cloned()
  }
  pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
    self.get_by_hash(&self.entries.get(&id)?.hash?)
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    self.get_by_id(*self.path_to_id.get(p.as_ref())?)
  }
  pub fn id_for_path(&self, p: impl AsRef<Path>) -> Option<TemplateId> {
    self.path_to_id.get(p.as_ref()).copied()
  }
  pub fn hash_for_id(&self, id: TemplateId) -> Option<Blake3Hash> {
    self.entries.get(&id)?.hash
  }
  pub fn artifact_count(&self) -> usize {
    self.artifacts.len()
  }
  pub fn artifact_ref_count(&self, h: &Blake3Hash) -> usize {
    self.hash_to_ids.get(h).map_or(0, HashSet::len)
  }
  pub fn warm_count(&self) -> usize {
    self.entries.values().filter(|e| e.hash.is_some()).count()
  }
  pub fn compile_count(&self) -> u64 {
    self.compile_count
  }
  pub fn skip_count(&self) -> u64 {
    self.skip_count
  }
  pub fn ledger(&self) -> &IntegrityLedger {
    &self.ledger
  }
  pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
    self.ledger.verify()
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_with_props(path, source, PropSchema::new())
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    self.forward_deps.entry(parent).or_default().insert(dep);
    self.reverse_deps.entry(dep).or_default().insert(parent);
  }
  pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.path_to_id.get(path.as_ref()).copied().map_or_else(Vec::new, |id| self.invalidate(id))
  }
  fn evict_to(&mut self, target: usize) {
    while self.artifacts.len() > target {
      let Some((h, g)) = self.order.pop_front() else {
        break;
      };
      if self.artifact_gen.get(&h) != Some(&g) {
        continue;
      }
      self.artifact_gen.remove(&h);
      if self.artifacts.remove(&h).is_some()
        && let Some(ids) = self.hash_to_ids.remove(&h)
      {
        for tid in ids {
          if let Some(e) = self.entries.get_mut(&tid)
            && e.hash == Some(h)
          {
            e.hash = None;
          }
        }
      }
    }
  }
  fn insert_artifact(&mut self, hash: Blake3Hash, tpl: Arc<CompiledTemplate>) {
    if self.artifacts.contains_key(&hash) {
      return;
    } else if let Some(cap) = self.max_artifacts {
      self.evict_to(cap.saturating_sub(1));
    }
    let g = self.next_gen;
    self.next_gen += 1;
    self.artifacts.insert(hash, tpl);
    self.artifact_gen.insert(hash, g);
    if self.max_artifacts.is_some() {
      self.order.push_back((hash, g));
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if let Some(ids) = self.hash_to_ids.get_mut(&hash) {
      ids.remove(&id);
      if ids.is_empty() {
        self.hash_to_ids.remove(&hash);
        self.artifacts.remove(&hash);
        self.artifact_gen.remove(&hash);
      }
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, props: Option<PropSchema>, src: Option<Option<String>>, tpl: &Arc<CompiledTemplate>) {
    let old = self.entries.get_mut(&id).and_then(|e| {
      if let Some(p) = props {
        e.props = p;
      }
      if let Some(s) = src {
        e.source = s;
      }
      if e.hash == Some(hash) { None } else { e.hash.replace(hash) }
    });
    if let Some(prev) = old {
      self.release_ref(id, prev);
    }
    self.hash_to_ids.entry(hash).or_default().insert(id);
    let deps = tpl.imports.iter().filter_map(|i| resolve_rel(path, &i.path)).map(|p| self.intern_path(p)).filter(|&d| d != id).collect();
    self.set_dependencies(id, deps);
  }
  fn reverse_dependents(&self, root: TemplateId) -> Vec<TemplateId> {
    let (mut seen, mut q, mut out) = (HashSet::from([root]), VecDeque::from([root]), Vec::new());
    while let Some(cur) = q.pop_front() {
      out.push(cur);
      for &p in self.reverse_deps.get(&cur).into_iter().flatten() {
        if seen.insert(p) {
          q.push_back(p);
        }
      }
    }
    out
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    let pb = path.as_ref().to_path_buf();
    if let Some(&id) = self.path_to_id.get(&pb) {
      return id;
    }
    let id = TemplateId(self.next_id);
    self.next_id += 1;
    self.path_to_id.insert(pb.clone(), id);
    self.entries.insert(id, Entry { path: pb, hash: None, props: PropSchema::new(), source: None });
    id
  }
  pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    if let Some(old) = self.forward_deps.remove(&parent) {
      for d in old {
        if let Some(r) = self.reverse_deps.get_mut(&d) {
          r.remove(&parent);
          if r.is_empty() {
            self.reverse_deps.remove(&d);
            if !deps.contains(&d)
              && self.entries.get(&d).is_some_and(|e| e.hash.is_none() && e.source.is_none())
              && let Some(e) = self.entries.remove(&d)
            {
              self.path_to_id.remove(&e.path);
            }
          }
        }
      }
    }
    for &d in &deps {
      self.reverse_deps.entry(d).or_default().insert(parent);
    }
    if !deps.is_empty() {
      self.forward_deps.insert(parent, deps);
    }
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    let evicted = self.reverse_dependents(root);
    for &id in &evicted {
      let prev = self.entries.get_mut(&id).and_then(|e| e.hash.take()).inspect(|&h| self.release_ref(id, h)).unwrap_or(Blake3Hash::ZERO);
      self.ledger.append("template.invalidate", prev);
    }
    if let Some(link) = &self.link {
      link.evict(&evicted, false);
    }
    evicted
  }
  pub fn invalidate_all(&mut self) -> Vec<TemplateId> {
    let mut evicted: Vec<_> = self.entries.keys().copied().collect();
    evicted.sort_unstable_by_key(|id| id.0);
    for &id in &evicted {
      let prev = self.entries.get_mut(&id).and_then(|e| e.hash.take()).inspect(|&h| self.release_ref(id, h)).unwrap_or(Blake3Hash::ZERO);
      self.ledger.append("template.invalidate", prev);
    }
    if let Some(link) = &self.link {
      link.evict(&evicted, false);
    }
    evicted
  }
  pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    let Some(&id) = self.path_to_id.get(path.as_ref()) else {
      return Vec::new();
    };
    let evicted = self.invalidate(id);
    self.set_dependencies(id, HashSet::new());
    if self.reverse_deps.get(&id).is_some_and(|r| !r.is_empty()) {
      if let Some(e) = self.entries.get_mut(&id) {
        e.hash = None;
        e.source = None;
      }
    } else {
      self.path_to_id.remove(path.as_ref());
      self.entries.remove(&id);
    }
    if let Some(link) = &self.link {
      link.evict(&[id], true);
    }
    evicted
  }
  pub fn remove_prefix(&mut self, dir: impl AsRef<Path>) -> Vec<TemplateId> {
    let dir = dir.as_ref();
    let paths: Vec<PathBuf> = self.path_to_id.keys().filter(|p| p.starts_with(dir)).cloned().collect();
    let mut evicted = Vec::new();
    let mut seen = HashSet::new();
    for p in paths {
      for id in self.remove_path(&p) {
        if seen.insert(id) {
          evicted.push(id);
        }
      }
    }
    evicted
  }
  fn try_commit_compiled(&mut self, path: &Path, source: &str, props: &PropSchema, hash: Blake3Hash, pre: Option<&Arc<CompiledTemplate>>) -> Option<CacheUpdateOutcome> {
    let id = self.intern_path(path);
    if self.hash_for_id(id) == Some(hash)
      && let Some(t) = self.artifacts.get(&hash)
    {
      let template = Arc::clone(t);
      if let Some(e) = self.entries.get_mut(&id) {
        e.props = props.clone();
        e.source = Some(source.to_owned());
      }
      self.skip_count += 1;
      return Some(CacheUpdateOutcome::Unchanged { id, hash, template });
    }
    let (template, dedup) = match self.artifacts.get(&hash) {
      Some(t) => (Arc::clone(t), true),
      None => (Arc::clone(pre?), false),
    };
    if !dedup {
      self.insert_artifact(hash, Arc::clone(&template));
      self.compile_count += 1;
    }
    self.bind(id, path, hash, Some(props.clone()), Some(Some(source.to_owned())), &template);
    if let Some(link) = &self.link {
      link.refresh(&[(id, Arc::clone(&template))]);
    }
    self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    Some(if dedup { CacheUpdateOutcome::Deduplicated { id, hash, template } } else { CacheUpdateOutcome::Compiled { id, hash, template } })
  }
  pub fn compile_and_insert_with_props(&mut self, path: impl AsRef<Path>, source: &str, props: PropSchema) -> Result<CacheUpdateOutcome, TemplateError> {
    let hash = compute_template_hash(source, &props);
    let pre = (!self.artifacts.contains_key(&hash)).then(|| self.compiler.compile_with_props(source, props.clone()).map(Arc::new)).transpose()?;
    Ok(self.try_commit_compiled(path.as_ref(), source, &props, hash, pre.as_ref()).expect("artifact present"))
  }
  fn commit_reload(
    &mut self, path: &Path, new_source: &str, existing_id: Option<TemplateId>, template: Arc<CompiledTemplate>, dedup: bool, staged: Vec<(TemplateId, PathBuf, Arc<CompiledTemplate>)>,
  ) -> (CacheUpdateOutcome, Vec<TemplateId>) {
    let (hash, id) = (template.hash, existing_id.unwrap_or_else(|| self.intern_path(path)));
    let affected = existing_id.map_or_else(|| vec![id], |cid| self.reverse_dependents(cid));
    if !dedup {
      self.insert_artifact(hash, Arc::clone(&template));
      self.compile_count += 1;
    }
    self.bind(id, path, hash, None, Some(Some(new_source.to_owned())), &template);
    let mut updates = Vec::with_capacity(1 + staged.len());
    updates.push((id, Arc::clone(&template)));
    for (dep_id, dp, dep_tpl) in staged {
      let dh = dep_tpl.hash;
      self.insert_artifact(dh, Arc::clone(&dep_tpl));
      self.bind(dep_id, &dp, dh, None, None, &dep_tpl);
      self.compile_count += 1;
      updates.push((dep_id, dep_tpl));
    }
    if let Some(link) = &self.link {
      link.refresh(&updates);
    }
    self.ledger.append("template.reload", hash);
    (if dedup { CacheUpdateOutcome::Deduplicated { id, hash, template } } else { CacheUpdateOutcome::Compiled { id, hash, template } }, affected)
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let path_ref = path.as_ref();
    let existing_id = self.path_to_id.get(path_ref).copied();
    let props = existing_id.and_then(|id| self.entries.get(&id)).map(|e| e.props.clone()).unwrap_or_default();
    let hash = compute_template_hash(new_source, &props);
    if let Some(id) = existing_id
      && self.hash_for_id(id) == Some(hash)
      && let Some(t) = self.artifacts.get(&hash)
    {
      let template = Arc::clone(t);
      if let Some(e) = self.entries.get_mut(&id) {
        e.source = Some(new_source.to_owned());
      }
      self.skip_count += 1;
      return Ok((CacheUpdateOutcome::Unchanged { id, hash, template }, Vec::new()));
    }
    let (template, dedup) = match self.artifacts.get(&hash) {
      Some(t) => (Arc::clone(t), true),
      None => (Arc::new(self.compiler.compile_with_props(new_source, props)?), false),
    };
    let mut staged = Vec::new();
    for &dep_id in existing_id.map(|id| self.reverse_dependents(id)).iter().flatten().skip(1) {
      if let Some(e) = self.entries.get(&dep_id)
        && let Some(src) = &e.source
      {
        staged.push((dep_id, e.path.clone(), Arc::new(self.compiler.compile_with_props(src, e.props.clone())?)));
      }
    }
    Ok(self.commit_reload(path_ref, new_source, existing_id, template, dedup, staged))
  }
}

fn resolve_rel(parent: &Path, spec: &str) -> Option<PathBuf> {
  if !["./", "../", ".\\", "..\\"].iter().any(|p| spec.starts_with(p)) {
    return None;
  }
  let mut out = PathBuf::new();
  for c in parent.parent().unwrap_or_else(|| Path::new("")).join(spec.replace('\\', "/")).components() {
    match c {
      PathComp::CurDir => {}
      PathComp::ParentDir => {
        if matches!(out.components().next_back(), Some(PathComp::Normal(_))) {
          out.pop();
        } else if !out.is_absolute() {
          out.push("..");
        }
      }
      other => out.push(other.as_os_str()),
    }
  }
  (!out.as_os_str().is_empty()).then_some(out)
}

#[derive(Clone, Default)]
pub struct TemplateConfig {
  pub limits: VmLimits,
  pub render_options: RenderOptions,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
  pub namespace: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
  pub path: String,
  pub props: HashMap<String, TemplateValue>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
  pub digest: Blake3Hash,
  pub html: String,
}

postcard_api!(TemplateRequest, TemplateResponse);

type RegistryState = (Arc<ComponentLibrary>, HashMap<TemplateId, Vec<String>>);

pub(crate) struct ComponentRegistryLink {
  state: RwLock<RegistryState>,
}
impl ComponentRegistryLink {
  fn new() -> Self {
    Self { state: RwLock::new((Arc::new(ComponentLibrary::new()), HashMap::new())) }
  }
  fn snapshot(&self) -> Arc<ComponentLibrary> {
    Arc::clone(&lock::read(&self.state).0)
  }
  fn register(&self, id: TemplateId, name: String, tpl: Arc<CompiledTemplate>) {
    let mut g = lock::write(&self.state);
    for (&k, ns) in &mut g.1 {
      if k != id {
        ns.retain(|n| n != &name);
      }
    }
    let ns = g.1.entry(id).or_default();
    if !ns.contains(&name) {
      ns.push(name.clone());
    }
    Arc::make_mut(&mut g.0).register(name, tpl);
  }
  fn refresh(&self, updates: &[(TemplateId, Arc<CompiledTemplate>)]) {
    let mut g = lock::write(&self.state);
    let items: Vec<_> = updates.iter().flat_map(|(id, t)| g.1.get(id).into_iter().flatten().map(move |n| (n.clone(), Arc::clone(t)))).collect();
    if !items.is_empty() {
      let lib = Arc::make_mut(&mut g.0);
      for (n, t) in items {
        lib.register(n, t);
      }
    }
  }
  fn evict(&self, ids: &[TemplateId], drop_index: bool) {
    let mut g = lock::write(&self.state);
    let mut names = Vec::new();
    for &id in ids {
      if drop_index {
        names.extend(g.1.remove(&id).into_iter().flatten());
      } else if let Some(ns) = g.1.get(&id) {
        names.extend(ns.iter().cloned());
      }
    }
    if !names.is_empty() {
      let lib = Arc::make_mut(&mut g.0);
      for n in &names {
        lib.remove(n);
      }
    }
  }
}

pub struct TemplateService {
  cache: Arc<RwLock<TemplateCache>>,
  link: Arc<ComponentRegistryLink>,
  hosts: RwLock<Arc<HostRegistry>>,
  limits: VmLimits,
  render_options: RenderOptions,
}
impl Default for TemplateService {
  fn default() -> Self {
    Self::new()
  }
}

macro_rules! fwd_cache {
    ($( $mode:ident $name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty => $target:ident );* $(;)?) => {
        $( pub fn $name(&self $(, $arg: $ty)*) -> $ret { lock::$mode(&self.cache).$target($($arg),*) } )*
    };
}

impl TemplateService {
  fwd_cache! {
      read  get_by_path(p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> => get_by_path;
      read  get_by_hash(h: &Blake3Hash) -> Option<Arc<CompiledTemplate>> => get_by_hash;
      read  verify_ledger() -> Result<(), IntegrityError> => verify_ledger;
  }

  pub fn with_config(cfg: TemplateConfig) -> Self {
    let link = Arc::new(ComponentRegistryLink::new());
    let cache = TemplateCache::new().with_compiler(TemplateCompiler::new().with_limits(cfg.limits)).with_component_link(Arc::clone(&link));
    Self { cache: Arc::new(RwLock::new(cache)), link, hosts: RwLock::new(Arc::new(HostRegistry::new())), limits: cfg.limits, render_options: cfg.render_options }
  }
  fn compile_and_insert_unlocked(&self, path: &Path, source: &str, props: PropSchema, component_name: Option<String>) -> Result<CacheUpdateOutcome, TemplateError> {
    let hash = compute_template_hash(source, &props);
    let mut pre: Option<Arc<CompiledTemplate>> = None;
    loop {
      if pre.is_none() {
        let compiler = {
          let g = lock::read(&self.cache);
          (!g.artifacts.contains_key(&hash)).then(|| g.compiler.clone())
        };
        if let Some(c) = compiler {
          pre = Some(Arc::new(c.compile_with_props(source, props.clone())?));
        }
      }
      let mut g = lock::write(&self.cache);
      if let Some(out) = g.try_commit_compiled(path, source, &props, hash, pre.as_ref()) {
        if let Some(name) = component_name {
          self.link.register(out.id(), name, Arc::clone(out.template()));
        }
        return Ok(out);
      }
    }
  }
  pub fn register_template(&self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_unlocked(path.as_ref(), source, PropSchema::new(), None)
  }
  pub fn new() -> Self {
    Self::with_config(TemplateConfig::default())
  }
  pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
    Arc::clone(&self.cache)
  }
  pub fn register_component(&self, name: impl Into<String>, path: impl AsRef<Path>, source: &str, props: PropSchema) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_unlocked(path.as_ref(), source, props, Some(name.into()))
  }
  pub fn render_context(&self) -> RenderContext {
    RenderContext::new().with_components(self.link.snapshot()).with_hosts(Arc::clone(&lock::read(&self.hosts))).with_limits(self.limits).with_options(self.render_options.clone())
  }
  fn require(&self, path: &Path) -> Result<Arc<CompiledTemplate>, TemplateError> {
    self.get_by_path(path).ok_or_else(|| TemplateError::Cache(format!("template `{}` not found in cache", path.display())))
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    let tpl = self.require(path.as_ref())?;
    Ok(TemplateResponse { digest: tpl.hash, html: render_to_string(&tpl, props, &self.render_context())? })
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    let tpl = self.require(path.as_ref())?;
    render_stream(&tpl, props, &self.render_context())
  }
  pub fn render_ssr_html(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<Html, TemplateError> {
    let tpl = self.require(path.as_ref())?;
    render_to_ssr_html(&tpl, props, &self.render_context())
  }
  pub fn register_host_fn<F>(&self, name: impl Into<String>, f: F)
  where
    F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static,
  {
    Arc::make_mut(&mut *lock::write(&self.hosts)).register(name, f);
  }
  pub async fn render_async(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
    let tpl = self.require(path.as_ref())?;
    render_to_string_async(&tpl, props, ctx).await
  }
}

impl Service for TemplateService {
  const NAME: &'static str = TEMPLATE_SERVICE_NAME;
  type Metadata = TemplateInterceptMeta;
}
impl CallableService for TemplateService {
  type Input = TemplateRequest;
  type Output = Result<TemplateResponse, TemplateError>;

  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    let path = match scope.resolve_intercept().namespace {
      Some(ref ns) if !ns.is_empty() => format!("{ns}/{}", input.path),
      _ => input.path,
    };
    self.render(path, &input.props)
  }
}

pub fn template_component() -> Component {
  template_component_with_config(TemplateConfig::default())
}
pub fn template_component_with_config(config: TemplateConfig) -> Component {
  Component::new(move |ctx: Context| -> Result<EffectOutput, CoreError> { Ok(EffectOutput::children(vec![ctx.provide(Arc::new(TemplateService::with_config(config.clone())))?])) })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}

#[cfg(not(target_arch = "wasm32"))]
mod watcher_impl {
  use super::{TemplateCache, TemplateId, TemplateService};
  use cordis_core::lock;
  use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use std::collections::HashMap;
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, Mutex, RwLock};
  use tokio::sync::Notify;

  pub const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;
  pub const DEFAULT_TEMPLATE_MAX_PENDING: usize = 256;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct TemplateWatchInvalidation {
    pub path: PathBuf,
    pub kind: WatchEventKind,
    pub invalidated: Vec<TemplateId>,
    pub error: Option<String>,
  }
  pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

  #[derive(Default)]
  struct WatchInbox {
    pending: HashMap<PathBuf, WatchEvent>,
    overflowed: bool,
    closed: bool,
  }
  enum Batch {
    Closed,
    Overflow,
    Events(Vec<WatchEvent>),
    Empty,
  }
  type SharedInbox = Arc<(Mutex<WatchInbox>, Notify, usize)>;
  struct CloseOnDrop(SharedInbox);
  impl Drop for CloseOnDrop {
    fn drop(&mut self) {
      let mut st = lock::lock(&self.0.0);
      st.closed = true;
      st.pending.clear();
      drop(st);
      self.0.1.notify_one();
    }
  }

  pub struct TemplateWatcher {
    watcher: Arc<Watcher>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
  }
  impl TemplateWatcher {
    pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
      Ok(Self::attach_inner(
        fs.watch(root, WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?,
        Some(fs.clone()),
        cache,
        on_inv,
        DEFAULT_TEMPLATE_MAX_PENDING,
      ))
    }
    pub fn attach(w: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
      Self::attach_inner(w, None, cache, on_inv, DEFAULT_TEMPLATE_MAX_PENDING)
    }
    pub fn attach_with_fs(w: Arc<Watcher>, fs: Fs, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
      Self::attach_inner(w, Some(fs), cache, on_inv, DEFAULT_TEMPLATE_MAX_PENDING)
    }
    pub fn attach_with_fs_and_capacity(w: Arc<Watcher>, fs: Fs, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, max_pending: usize) -> Self {
      Self::attach_inner(w, Some(fs), cache, on_inv, max_pending)
    }
    pub fn watch_service(fs: &Fs, root: impl Into<PathInput>, svc: &TemplateService, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
      Self::watch(fs, root, svc.cache(), debounce_ms, on_inv)
    }
    pub fn watcher(&self) -> &Arc<Watcher> {
      &self.watcher
    }
    pub fn dispose(&self) {
      if let Some(u) = lock::lock(&self.unsub).take() {
        u();
      }
      self.watcher.dispose();
    }
    pub async fn handle_watch_event(ev: WatchEvent, fs: Option<Fs>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Option<TemplateWatchInvalidation> {
      let action = classify_event(&ev, None)?;
      let inv = match (&action, &ev.kind, &fs) {
        (WatchAction::File(path), WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any, Some(f)) => {
          let read = async {
            let bytes = f.file(ev.url.clone()).map_err(|e| e.to_string())?.bytes(None).await.map_err(|e| e.to_string())?;
            String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8: {e}"))
          };
          match read.await {
            Ok(src) => apply_action(&ev, action, Some(&src), &cache),
            Err(e) => TemplateWatchInvalidation { path: path.clone(), kind: ev.kind, invalidated: Vec::new(), error: Some(e) },
          }
        }
        _ => apply_action(&ev, action, None, &cache),
      };
      if let Some(ref l) = on_inv {
        l(inv.clone());
      }
      Some(inv)
    }
    fn attach_inner(watcher: Arc<Watcher>, fs: Option<Fs>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, max_pending: usize) -> Self {
      let root_path = watcher.url().to_file_path().unwrap_or_else(|()| PathBuf::from(watcher.url().path()));
      let unsub = if let Some(fs) = fs {
        let inbox: SharedInbox = Arc::new((Mutex::new(WatchInbox::default()), Notify::new(), max_pending.max(1)));
        let consumer = Arc::clone(&inbox);
        let runner = async move {
          loop {
            let next = {
              let mut st = lock::lock(&consumer.0);
              if st.closed {
                Batch::Closed
              } else if st.overflowed {
                st.overflowed = false;
                st.pending.clear();
                Batch::Overflow
              } else if !st.pending.is_empty() {
                Batch::Events(st.pending.drain().map(|(_, ev)| ev).collect())
              } else {
                Batch::Empty
              }
            };
            match next {
              Batch::Closed => break,
              Batch::Overflow => {
                let invalidated = lock::write(&cache).invalidate_all();
                if let Some(ref l) = on_inv {
                  l(TemplateWatchInvalidation { path: PathBuf::new(), kind: WatchEventKind::Any, invalidated, error: None });
                }
              }
              Batch::Events(evs) => {
                for ev in evs {
                  Self::handle_watch_event(ev, Some(fs.clone()), Arc::clone(&cache), on_inv.clone()).await;
                }
              }
              Batch::Empty => consumer.1.notified().await,
            }
          }
        };
        if let Ok(h) = tokio::runtime::Handle::try_current() {
          h.spawn(runner);
        } else if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
          let _ = std::thread::Builder::new().name("cordis-template-watcher".into()).spawn(move || rt.block_on(runner));
        }
        let guard = CloseOnDrop(inbox);
        watcher.on_event(move |ev: WatchEvent| match classify_event(&ev, Some(&root_path)) {
          Some(WatchAction::Overflow(_)) => {
            let mut st = lock::lock(&guard.0.0);
            if st.closed {
              return;
            }
            st.overflowed = true;
            drop(st);
            guard.0.1.notify_one();
          }
          Some(WatchAction::File(path) | WatchAction::RemoveDir(path)) => {
            let mut st = lock::lock(&guard.0.0);
            if st.closed {
              return;
            }
            if st.pending.contains_key(&path) || st.pending.len() < guard.0.2 {
              st.pending.insert(path, ev);
            } else {
              st.overflowed = true;
            }
            drop(st);
            guard.0.1.notify_one();
          }
          None => {}
        })
      } else {
        watcher.on_event(move |ev: WatchEvent| {
          if let Some(action) = classify_event(&ev, Some(&root_path)) {
            let inv = apply_action(&ev, action, None, &cache);
            if let Some(ref l) = on_inv {
              l(inv);
            }
          }
        })
      };
      Self { watcher, unsub: Mutex::new(Some(unsub)) }
    }
  }
  impl Drop for TemplateWatcher {
    fn drop(&mut self) {
      self.dispose();
    }
  }

  fn reload_source_unlocked(cache: &RwLock<TemplateCache>, path: &Path, new_source: &str) -> Result<Vec<TemplateId>, super::TemplateError> {
    loop {
      let (existing_id, props, hash, unchanged, need_compile, compiler, dep_snaps) = {
        let g = lock::read(cache);
        let existing_id = g.path_to_id.get(path).copied();
        let props = existing_id.and_then(|id| g.entries.get(&id)).map(|e| e.props.clone()).unwrap_or_default();
        let hash = super::compute_template_hash(new_source, &props);
        let unchanged = existing_id.is_some_and(|id| g.hash_for_id(id) == Some(hash) && g.artifacts.contains_key(&hash));
        let mut dep_snaps: Vec<_> = if unchanged {
          Vec::new()
        } else {
          existing_id
            .into_iter()
            .flat_map(|id| g.reverse_dependents(id).into_iter().skip(1))
            .filter_map(|did| {
              let e = g.entries.get(&did)?;
              Some((did, e.path.clone(), e.props.clone(), e.source.clone()?))
            })
            .collect()
        };
        dep_snaps.sort_unstable_by_key(|(did, ..)| did.0);
        (existing_id, props, hash, unchanged, !unchanged && !g.artifacts.contains_key(&hash), g.compiler.clone(), dep_snaps)
      };
      let root_tpl = need_compile.then(|| compiler.compile_with_props(new_source, props.clone()).map(Arc::new)).transpose()?;
      let mut staged = Vec::with_capacity(dep_snaps.len());
      for (did, dp, dprops, dsrc) in &dep_snaps {
        staged.push((*did, dp.clone(), Arc::new(compiler.compile_with_props(dsrc, dprops.clone())?)));
      }
      let mut g = lock::write(cache);
      let cur_id = g.path_to_id.get(path).copied();
      let cur_props = cur_id.and_then(|id| g.entries.get(&id)).map(|e| &e.props);
      if cur_id != existing_id || cur_props.map_or(!props.is_empty(), |p| p != &props) {
        continue;
      }
      if unchanged {
        if let Some(id) = cur_id
          && g.hash_for_id(id) == Some(hash)
          && g.artifacts.contains_key(&hash)
        {
          if let Some(e) = g.entries.get_mut(&id) {
            e.source = Some(new_source.to_owned());
          }
          g.skip_count += 1;
          return Ok(Vec::new());
        }
        continue;
      }
      let mut cur_deps: Vec<_> = cur_id.into_iter().flat_map(|id| g.reverse_dependents(id).into_iter().skip(1)).filter(|did| g.entries.get(did).and_then(|e| e.source.as_ref()).is_some()).collect();
      cur_deps.sort_unstable_by_key(|did| did.0);
      if cur_deps.len() != dep_snaps.len()
        || dep_snaps
          .iter()
          .zip(&cur_deps)
          .any(|((did, dp, dprops, dsrc), &cd)| *did != cd || g.entries.get(&cd).is_none_or(|e| e.path != *dp || e.props != *dprops || e.source.as_deref() != Some(dsrc.as_str())))
      {
        continue;
      }
      let (template, dedup) = match g.artifacts.get(&hash) {
        Some(t) => (Arc::clone(t), true),
        None => match root_tpl {
          Some(t) => (t, false),
          None => continue,
        },
      };
      return Ok(g.commit_reload(path, new_source, cur_id, template, dedup, staged).1);
    }
  }
  enum WatchAction {
    File(PathBuf),
    RemoveDir(PathBuf),
    Overflow(PathBuf),
  }
  fn classify_event(ev: &WatchEvent, root: Option<&Path>) -> Option<WatchAction> {
    let path = ev.url.to_file_path().unwrap_or_else(|()| PathBuf::from(ev.url.path()));
    match ev.kind {
      WatchEventKind::RemoveDir => Some(WatchAction::RemoveDir(path)),
      WatchEventKind::Any => {
        if is_template_path(&path) {
          Some(WatchAction::File(path))
        } else if root.map_or_else(|| path.extension().is_none(), |r| r == path) {
          Some(WatchAction::Overflow(path))
        } else {
          None
        }
      }
      WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Remove => is_template_path(&path).then_some(WatchAction::File(path)),
      WatchEventKind::CreateDir => None,
    }
  }
  fn apply_action(ev: &WatchEvent, action: WatchAction, src: Option<&str>, cache: &Arc<RwLock<TemplateCache>>) -> TemplateWatchInvalidation {
    let (path, invalidated, error) = match action {
      WatchAction::RemoveDir(path) => (path.clone(), lock::write(cache).remove_prefix(&path), None),
      WatchAction::Overflow(path) => (path, lock::write(cache).invalidate_all(), None),
      WatchAction::File(path) => {
        let (invalidated, error) = match ev.kind {
          WatchEventKind::Remove => (lock::write(cache).remove_path(&path), None),
          WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any => match src {
            Some(s) => match reload_source_unlocked(cache, &path, s) {
              Ok(a) => (a, None),
              Err(e) => (Vec::new(), Some(e.to_string())),
            },
            None => (lock::write(cache).invalidate_path(&path), None),
          },
          WatchEventKind::CreateDir | WatchEventKind::RemoveDir => (Vec::new(), None),
        };
        (path, invalidated, error)
      }
    };
    TemplateWatchInvalidation { path, kind: ev.kind, invalidated, error }
  }
  pub fn is_template_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use watcher_impl::{DEFAULT_TEMPLATE_DEBOUNCE_MS, DEFAULT_TEMPLATE_MAX_PENDING, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};
