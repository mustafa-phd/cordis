//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult, OpContext,
  RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, TransferOptions, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteResult, bytes_stream, clamp_range, ensure,
  ensure_trailing_slash, fserr, now_millis, percent_decode_segment, resolve_path,
};
use cordis_core::lock::{read, write};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{
  collections::{BTreeMap, HashMap, VecDeque},
  ops::Bound,
  sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicUsize, Ordering},
  },
};
use url::Url;

const MAX_LINKS: usize = 40;
// Resolution mode flags: (follow_leaf, allow_missing_leaf, deep_missing)
const FOLLOW: (bool, bool, bool) = (true, false, false);
const NO_FOLLOW: (bool, bool, bool) = (false, false, false);
const FOLLOW_MISS: (bool, bool, bool) = (true, true, false);
const NO_FOLLOW_MISS: (bool, bool, bool) = (false, true, false);
const DEEP: (bool, bool, bool) = (true, true, true);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryTree {
  File(Vec<u8>),
  Dir(BTreeMap<String, MemoryTree>),
}
impl MemoryTree {
  pub fn text(s: impl Into<String>) -> Self {
    Self::File(s.into().into_bytes())
  }
  pub fn bytes(b: impl Into<Vec<u8>>) -> Self {
    Self::File(b.into())
  }
  pub fn dir<I: IntoIterator<Item = (K, MemoryTree)>, K: Into<String>>(e: I) -> Self {
    Self::Dir(e.into_iter().map(|(k, v)| (k.into(), v)).collect())
  }
}

fn nf(u: &Url) -> FsError {
  fserr(FsErrorCode::NotFound, u, "not found")
}
fn not_dir(u: &Url) -> FsError {
  fserr(FsErrorCode::NotADirectory, u, "not a directory")
}
fn is_dir(u: &Url) -> FsError {
  fserr(FsErrorCode::IsADirectory, u, "is a directory")
}
fn exists(u: &Url) -> FsError {
  fserr(FsErrorCode::AlreadyExists, u, "already exists")
}
fn ver_err(u: &Url) -> FsError {
  fserr(FsErrorCode::VersionMismatch, u, "version mismatch")
}
fn ev_url_for(loc: &Loc, segs: &[String]) -> Url {
  if segs == loc.segs.as_slice() { loc.url.clone() } else { segs_to_url(&loc.root, segs, false).unwrap_or_else(|_| loc.url.clone()) }
}
fn has_children(t: &BTreeMap<Vec<String>, Node>, p: &[String]) -> bool {
  t.range::<[String], _>((Bound::Excluded(p), Bound::Unbounded)).next().is_some_and(|(k, _)| k.starts_with(p))
}
fn subtree_keys(t: &BTreeMap<Vec<String>, Node>, p: &[String]) -> Vec<Vec<String>> {
  t.range::<[String], _>((Bound::Included(p), Bound::Unbounded)).take_while(|(k, _)| k.starts_with(p)).map(|(k, _)| k.clone()).collect()
}
fn check_file_loc(loc: &Loc, has_im: bool) -> FsResult<()> {
  ensure(!loc.trail && !loc.segs.is_empty(), || if has_im { ver_err(&loc.url) } else { is_dir(&loc.url) })
}
type Notes = Vec<(Arc<Watcher>, WatchEvent)>;
fn emit(notes: Notes) {
  notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
}

#[derive(Clone)]
enum NodeKind {
  Dir,
  File(Vec<u8>),
  Symlink(String),
}
#[derive(Clone)]
struct Node {
  kind: NodeKind,
  mtime: i64,
  mode: u32,
  version: String,
}
impl Node {
  fn dir(mtime: i64) -> Self {
    Self { kind: NodeKind::Dir, mtime, mode: 0o755, version: String::new() }
  }
  fn file(d: Vec<u8>, mtime: i64, mode: u32, version: String) -> Self {
    Self { kind: NodeKind::File(d), mtime, mode, version }
  }
  fn symlink(t: String, mtime: i64) -> Self {
    Self { kind: NodeKind::Symlink(t), mtime, mode: 0o777, version: String::new() }
  }
  fn is_dir(&self) -> bool {
    matches!(self.kind, NodeKind::Dir)
  }
  fn is_file(&self) -> bool {
    matches!(self.kind, NodeKind::File(_))
  }
  fn bytes(&self) -> usize {
    match &self.kind {
      NodeKind::Dir => 0,
      NodeKind::File(d) => d.len(),
      NodeKind::Symlink(t) => t.len(),
    }
  }
  fn file_bytes(&self) -> Option<&[u8]> {
    if let NodeKind::File(d) = &self.kind { Some(d) } else { None }
  }
  fn link_target(&self) -> Option<&str> {
    if let NodeKind::Symlink(t) = &self.kind { Some(t) } else { None }
  }
  fn entry_type(&self) -> EntryType {
    match &self.kind {
      NodeKind::Dir => EntryType::Directory,
      NodeKind::File(_) => EntryType::File,
      NodeKind::Symlink(_) => EntryType::Symlink,
    }
  }
  fn stats(&self) -> Stats {
    let size = self.file_bytes().map_or(0, |d| d.len() as u64);
    Stats { entry_type: self.entry_type(), size, mtime_ms: self.mtime, mode: Some(self.mode), version: self.is_file().then(|| self.version.clone()), dev: None, ino: None }
  }
}

#[derive(Clone, Copy)]
struct Quotas {
  max_file: usize,
  max_total: usize,
  max_entries: usize,
  max_seg: usize,
  max_depth: usize,
}
struct Sub {
  id: u64,
  watcher: Weak<Watcher>,
  filter: Option<CompiledWatchFilter>,
}
#[derive(Clone)]
struct Loc {
  root: String,
  segs: Vec<String>,
  trail: bool,
  url: Url,
}

#[derive(Default)]
struct State {
  roots: HashMap<String, BTreeMap<Vec<String>, Node>>,
  total_bytes: usize,
  total_entries: usize,
  next_ver: u64,
  next_sub: u64,
  subs: HashMap<String, HashMap<Vec<String>, Vec<Sub>>>,
}
impl State {
  fn next_version(&mut self) -> String {
    self.next_ver += 1;
    format!("v{}", self.next_ver)
  }
  fn root_mut(&mut self, root: &str, now: i64) -> &mut BTreeMap<Vec<String>, Node> {
    self.roots.entry(root.to_owned()).or_insert_with(|| BTreeMap::from([(Vec::new(), Node::dir(now))]))
  }
  fn get(&self, root: &str, segs: &[String]) -> Option<&Node> {
    self.roots.get(root).and_then(|t| t.get(segs))
  }
  fn resolve_segs(&self, loc: &Loc, (follow_leaf, allow_missing, deep_missing): (bool, bool, bool), q: Quotas) -> FsResult<Vec<String>> {
    let (root, segs, url) = (loc.root.as_str(), loc.segs.as_slice(), &loc.url);
    if segs.is_empty() {
      return Ok(Vec::new());
    }
    let Some(tree) = self.roots.get(root) else {
      return if deep_missing || (allow_missing && segs.len() == 1) { Ok(segs.to_vec()) } else { Err(nf(url)) };
    };
    let push_seg = |cur: &mut Vec<String>, s: String| -> FsResult<()> {
      if s == ".." {
        cur.pop();
        return Ok(());
      }
      ensure(s.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
      cur.push(s);
      ensure(cur.len() <= q.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))
    };
    let (mut queue, mut cur, mut links) = (segs.iter().cloned().collect::<VecDeque<_>>(), Vec::new(), 0usize);
    while let Some(seg) = queue.pop_front() {
      let is_parent = seg == "..";
      push_seg(&mut cur, seg)?;
      if is_parent {
        continue;
      }
      match tree.get(&cur) {
        Some(n) if n.link_target().is_some() && (!queue.is_empty() || follow_leaf) => {
          ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
          links += 1;
          let target = n.link_target().unwrap();
          cur.pop();
          if target.starts_with('/') {
            cur.clear();
          }
          target.split('/').filter(|s| !s.is_empty() && *s != ".").rev().for_each(|p| queue.push_front(p.to_owned()));
        }
        Some(n) if !queue.is_empty() && !n.is_dir() => return Err(not_dir(url)),
        Some(_) => {}
        None if queue.is_empty() && allow_missing => return Ok(cur),
        None if deep_missing => return queue.into_iter().try_for_each(|rem| push_seg(&mut cur, rem)).map(|()| cur),
        None => return Err(nf(url)),
      }
    }
    Ok(cur)
  }
}

fn segs_to_url(root: &str, segs: &[String], trail: bool) -> FsResult<Url> {
  let root_u = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
  let mut u = if segs.is_empty() { root_u } else { resolve_path(segs.to_vec(), Some(&root_u))? };
  if trail {
    ensure_trailing_slash(&mut u);
  }
  Ok(u)
}
struct BudgetGuard(Arc<AtomicUsize>, usize);
impl BudgetGuard {
  fn reserve(b: &Arc<AtomicUsize>, amount: usize, max_total: usize, url: &Url) -> FsResult<Self> {
    b.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(amount).filter(|&n| n <= max_total)).map_err(|_| fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
    Ok(Self(Arc::clone(b), amount))
  }
  fn release(&mut self) {
    if self.1 > 0 {
      self.0.fetch_sub(self.1, Ordering::AcqRel);
      self.1 = 0;
    }
  }
}
impl Drop for BudgetGuard {
  fn drop(&mut self) {
    self.release();
  }
}
fn locate(url: &Url, q: Quotas) -> FsResult<Loc> {
  let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
  let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let dec = percent_decode_segment(raw, url)?;
    ensure(dec.len() <= q.max_seg, || FsError::invalid_path(Some(url.clone()), "segment too long"))?;
    segs.push(dec);
  }
  ensure(segs.len() <= q.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))?;
  Ok(Loc { root, segs, trail, url: url.clone() })
}
fn check_quotas(st: &State, q: Quotas, bd: isize, ed: isize, flen: Option<usize>, url: &Url) -> FsResult<()> {
  ensure(!flen.is_some_and(|n| n > q.max_file), || fserr(FsErrorCode::Unknown, url, "exceeds max_file_bytes"))?;
  ensure(!(bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total), || fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
  ensure(!(ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries), || fserr(FsErrorCode::Unknown, url, "exceeds max_entries"))
}

fn apply_delta(st: &mut State, budget: &AtomicUsize, bd: isize, ed: isize) {
  (st.total_bytes, st.total_entries) = (st.total_bytes.saturating_add_signed(bd), st.total_entries.saturating_add_signed(ed));
  let _ = if bd >= 0 { budget.fetch_add(bd as usize, Ordering::AcqRel) } else { budget.fetch_sub((-bd) as usize, Ordering::AcqRel) };
}
fn touch_parent(tree: &mut BTreeMap<Vec<String>, Node>, segs: &[String], now: i64) {
  if let Some(p) = segs.split_last().and_then(|(_, par)| tree.get_mut(par)) {
    p.mtime = now;
  }
}

fn notify_subtree(st: &mut State, root: &str, items: impl IntoIterator<Item = (Vec<String>, bool)>, root_segs: &[String], root_url: &Url, fk: WatchEventKind, dk: WatchEventKind) -> Notes {
  if !st.subs.contains_key(root) {
    return Vec::new();
  }
  let (root_u, mut n) = (Url::parse(root).unwrap(), Vec::new());
  for (segs, is_dir) in items {
    if let Ok(u) = if segs == root_segs { Ok(root_url.clone()) } else { resolve_path(segs.clone(), Some(&root_u)) } {
      n.extend(notify(st, root, &segs, &u, if is_dir { dk } else { fk }));
    }
  }
  n
}

fn notify(st: &mut State, root: &str, segs: &[String], url: &Url, kind: WatchEventKind) -> Notes {
  let Some(by_prefix) = st.subs.get_mut(root) else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for depth in 0..=segs.len() {
    let Some(bucket) = by_prefix.get_mut(&segs[..depth]) else {
      continue;
    };
    let mut rel_cache: Option<String> = None;
    bucket.retain(|sub| {
      let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
        return false;
      };
      if depth == segs.len() || sub.filter.as_ref().is_none_or(|f| f.matches(rel_cache.get_or_insert_with(|| segs[depth..].join("/")), kind.is_dir())) {
        out.push((w, WatchEvent { url: url.clone(), kind }));
      }
      true
    });
    if bucket.is_empty() {
      by_prefix.remove(&segs[..depth]);
    }
  }
  if by_prefix.is_empty() {
    st.subs.remove(root);
  }
  out
}

pub struct MemoryFs {
  quotas: Quotas,
  budget: Arc<AtomicUsize>,
  state: Arc<RwLock<State>>,
}
impl Default for MemoryFs {
  fn default() -> Self {
    Self::new()
  }
}
impl MemoryFs {
  pub const DEFAULT_MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
  pub const DEFAULT_MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
  pub const DEFAULT_MAX_ENTRIES: usize = 65_536;
  pub const DEFAULT_MAX_SEGMENT_BYTES: usize = 255;
  pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;
  pub const FULL_CAPABILITIES: Capabilities = Capabilities {
    range: Some(RangeCapability::Signed),
    atomic: true,
    exclusive: true,
    conditional: ConditionalCapabilities { stat: true, read: true, write: true },
    append: true,
    local_confinement: false,
  };
  pub fn new() -> Self {
    let quotas = Quotas {
      max_file: Self::DEFAULT_MAX_FILE_BYTES,
      max_total: Self::DEFAULT_MAX_TOTAL_BYTES,
      max_entries: Self::DEFAULT_MAX_ENTRIES,
      max_seg: Self::DEFAULT_MAX_SEGMENT_BYTES,
      max_depth: Self::DEFAULT_MAX_PATH_DEPTH,
    };
    Self { quotas, budget: Arc::new(AtomicUsize::new(0)), state: Arc::new(RwLock::new(State { next_sub: 1, ..Default::default() })) }
  }
  pub fn with_max_file_bytes(mut self, n: usize) -> Self {
    self.quotas.max_file = n;
    self
  }
  pub fn with_max_total_bytes(mut self, n: usize) -> Self {
    self.quotas.max_total = n;
    self
  }
  pub fn with_max_entries(mut self, n: usize) -> Self {
    self.quotas.max_entries = n;
    self
  }

  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = if mount_prefix.is_empty() {
      Url::parse("memory:///").unwrap()
    } else if let Some(sc) = mount_prefix.strip_suffix(':') {
      Url::parse(&format!("{sc}:///")).map_err(|e| FsError::invalid_path(None, e.to_string()))?
    } else {
      let mut u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
      crate::assert_location(&u)?;
      ensure_trailing_slash(&mut u);
      u
    };
    type StageAcc = (HashMap<(String, Vec<String>), Option<usize>>, Vec<(Loc, Option<Vec<u8>>)>, isize, isize);
    fn visit(q: Quotas, st: &State, acc: &mut StageAcc, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) {
          let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
          crate::assert_location(&u)?;
          u
        } else {
          resolve_path(k.as_str(), Some(base))?
        };
        let (loc, is_file) = (locate(&url, q)?, matches!(v, MemoryTree::File(_)));
        let lookup = |pend: &HashMap<(String, Vec<String>), Option<usize>>, r: &str, s: &[String]| {
          pend.get(&(r.to_owned(), s.to_vec())).copied().or_else(|| st.get(r, s).map(|n| (!n.is_dir()).then_some(n.bytes()))).or_else(|| s.is_empty().then_some(None))
        };
        for i in 1..loc.segs.len() + usize::from(!is_file) {
          match lookup(&acc.0, &loc.root, &loc.segs[..i]) {
            Some(None) => {}
            Some(Some(_)) => return Err(not_dir(&url)),
            None => {
              acc.0.insert((loc.root.clone(), loc.segs[..i].to_vec()), None);
              acc.3 += 1;
            }
          }
        }
        match v {
          MemoryTree::File(data) => {
            check_file_loc(&loc, false)?;
            ensure(data.len() <= q.max_file, || fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"))?;
            match lookup(&acc.0, &loc.root, &loc.segs) {
              Some(None) => return Err(is_dir(&url)),
              Some(Some(prev)) => acc.2 += data.len() as isize - prev as isize,
              None => (acc.2, acc.3) = (acc.2 + data.len() as isize, acc.3 + 1),
            }
            acc.0.insert((loc.root.clone(), loc.segs.clone()), Some(data.len()));
            acc.1.push((loc, Some(data.clone())));
          }
          MemoryTree::Dir(children) => {
            acc.1.push((loc, None));
            let mut sub = url.clone();
            ensure_trailing_slash(&mut sub);
            visit(q, st, acc, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    let (now, mut st, mut acc) = (now_millis(), write(&self.state), StageAcc::default());
    visit(self.quotas, &st, &mut acc, tree, &base)?;
    let (_, ops, bd, ed) = acc;
    check_quotas(&st, self.quotas, bd, ed, None, ops.first().map_or(&base, |(l, _)| &l.url))?;
    for (loc, data) in ops {
      let ver = data.is_some().then(|| st.next_version());
      let t = st.root_mut(&loc.root, now);
      (1..loc.segs.len()).for_each(|i| _ = t.entry(loc.segs[..i].to_vec()).or_insert_with(|| Node::dir(now)));
      match data {
        Some(bytes) => _ = t.insert(loc.segs, Node::file(bytes, now, 0o644, ver.unwrap())),
        None => _ = t.entry(loc.segs).or_insert_with(|| Node::dir(now)),
      }
    }
    apply_delta(&mut st, &self.budget, bd, ed);
    Ok(())
  }
  fn with_write<T>(&self, f: impl FnOnce(&mut State) -> FsResult<(T, Notes)>) -> FsResult<T> {
    let (val, notes) = f(&mut write(&self.state))?;
    emit(notes);
    Ok(val)
  }
  fn mutate_meta(&self, url: Url, use_ev_url: bool, f: impl FnOnce(&mut Node)) -> FsResult<()> {
    let loc = locate(&url, self.quotas)?;
    self.with_write(|st| {
      let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
      let node = st.roots.get_mut(&loc.root).and_then(|t| t.get_mut(&segs)).ok_or_else(|| nf(&url))?;
      let is_d = node.is_dir();
      ensure(!(loc.trail && !is_d), || not_dir(&url))?;
      f(node);
      if node.is_file() {
        st.next_ver += 1;
        node.version = format!("v{}", st.next_ver);
      }
      let notes = if is_d { Vec::new() } else { notify(st, &loc.root, &segs, &if use_ev_url { ev_url_for(&loc, &segs) } else { url }, WatchEventKind::Modify) };
      Ok(((), notes))
    })
  }

  fn commit_file(&self, st: &mut State, root: &str, segs: &[String], data: Vec<u8>, (mode, append, prev): (u32, bool, Option<usize>), (u, ev_u): (&Url, &Url)) -> FsResult<(String, Notes)> {
    let (now, created, pb) = (now_millis(), prev.is_none(), prev.unwrap_or(0));
    let new_len = if append && !created { pb.saturating_add(data.len()) } else { data.len() };
    let (bd, ed) = (new_len as isize - pb as isize, isize::from(created));
    check_quotas(st, self.quotas, bd, ed, Some(new_len), u)?;
    let ver = st.next_version();
    let tree = st.root_mut(root, now);
    if created {
      touch_parent(tree, segs, now);
    }
    if append && !created {
      let node = tree.get_mut(segs).unwrap();
      if let NodeKind::File(ref mut buf) = node.kind {
        buf.extend_from_slice(&data);
      } else {
        node.kind = NodeKind::File(data);
      }
      (node.mtime, node.mode, node.version) = (now, mode, ver.clone());
    } else {
      tree.insert(segs.to_vec(), Node::file(data, now, mode, ver.clone()));
    }
    apply_delta(st, &self.budget, bd, ed);
    Ok((ver, notify(st, root, segs, ev_u, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
  }
}

impl FsProvider for MemoryFs {
  fn capabilities(&self) -> Capabilities {
    Self::FULL_CAPABILITIES
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps::ALL
  }
  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    Some(locate(url, self.quotas).and_then(|loc| read(&self.state).resolve_segs(&loc, DEEP, self.quotas).and_then(|s| segs_to_url(&loc.root, &s, loc.trail))))
  }
  fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      let segs = st.resolve_segs(&loc, FOLLOW_MISS, self.quotas)?;
      ensure(!(loc.trail && !segs.is_empty() && st.get(&loc.root, &segs).is_some_and(|n| !n.is_dir())), || not_dir(&url))?;
      Ok(RealpathResult { url: segs_to_url(&loc.root, &segs, loc.trail)? })
    })
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let (loc, filter) = (locate(watcher.url(), self.quotas)?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
    let (root, prefix, state) = (loc.root, loc.segs, Arc::clone(&self.state));
    let id = {
      let mut st = write(&self.state);
      let id = st.next_sub;
      st.next_sub += 1;
      st.subs.entry(root.clone()).or_default().entry(prefix.clone()).or_default().push(Sub { id, watcher: Arc::downgrade(&watcher), filter });
      id
    };
    watcher.emit_ready();
    Ok(Box::new(move || {
      let mut st = write(&state);
      if st.subs.get_mut(&root).is_some_and(|by_p| {
        if by_p.get_mut(&prefix).is_some_and(|v| {
          v.retain(|s| s.id != id);
          v.is_empty()
        }) {
          by_p.remove(&prefix);
        }
        by_p.is_empty()
      }) {
        st.subs.remove(&root);
      }
    }))
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    Box::pin(async move {
      let (loc, has_im) = (locate(&url, self.quotas)?, opts.if_match.is_some());
      check_file_loc(&loc, has_im)?;
      let st = read(&self.state);
      let segs = st.resolve_segs(&loc, FOLLOW, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&url) } else { e })?;
      let node = st.get(&loc.root, &segs).ok_or_else(|| if has_im { ver_err(&url) } else { nf(&url) })?;
      ensure(node.is_file(), || if has_im { ver_err(&url) } else { is_dir(&url) })?;
      ensure(opts.if_match.as_ref().is_none_or(|exp| node.version == *exp), || ver_err(&url))?;
      let data = node.file_bytes().unwrap_or(&[]);
      let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
      Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(node.version.clone()) })
    })
  }
  fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    Box::pin(async move {
      let (loc, has_im) = (locate(&url, self.quotas)?, opts.if_match.is_some());
      check_file_loc(&loc, has_im)?;
      let wmode = if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS };
      let mut credit = if opts.append {
        0
      } else {
        let st = read(&self.state);
        st.resolve_segs(&loc, wmode, self.quotas).ok().and_then(|s| st.get(&loc.root, &s).filter(|n| n.is_file()).map(Node::bytes)).unwrap_or(0)
      };
      let (mut incoming, mut guards) = (Vec::new(), Vec::new());
      while let Some(c) = body.next().await.transpose()? {
        if c.is_empty() {
          continue;
        }
        ensure(incoming.len().saturating_add(c.len()) <= self.quotas.max_file, || fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"))?;
        let need = c.len().saturating_sub(credit);
        credit = credit.saturating_sub(c.len());
        if need > 0 {
          guards.push(BudgetGuard::reserve(&self.budget, need, self.quotas.max_total, &url)?);
        }
        incoming.extend_from_slice(&c);
      }
      self.with_write(|st| {
        st.root_mut(&loc.root, now_millis());
        let segs = st.resolve_segs(&loc, wmode, self.quotas).map_err(|e| if e.code == FsErrorCode::NotFound && has_im { ver_err(&url) } else { e })?;
        ensure(!segs.is_empty(), || if has_im { ver_err(&url) } else { is_dir(&url) })?;
        let (prev_bytes, prev_mode) = {
          let prev = st.get(&loc.root, &segs);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(n) if n.is_file() && n.version == *exp)), || ver_err(&url))?;
          ensure(!(opts.exclusive && prev.is_some()), || exists(&url))?;
          ensure(!prev.is_some_and(Node::is_dir), || is_dir(&url))?;
          (prev.map(Node::bytes), prev.map(|p| p.mode))
        };
        guards.iter_mut().for_each(BudgetGuard::release);
        let (mode, ev_url) = (opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777, ev_url_for(&loc, &segs));
        let (ver, notes) = self.commit_file(st, &loc.root, &segs, incoming, (mode, opts.append, prev_bytes), (&url, &ev_url))?;
        Ok((WriteResult { version: Some(ver) }, notes))
      })
    })
  }
  fn copy(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    Box::pin(async move {
      let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
      check_file_loc(&sl, false)?;
      check_file_loc(&dl, false)?;
      self.with_write(|st| {
        let s_segs = st.resolve_segs(&sl, FOLLOW, self.quotas)?;
        let sn = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?;
        let (data, mode) = (sn.file_bytes().ok_or_else(|| is_dir(&src))?.to_vec(), sn.mode);
        st.root_mut(&dl.root, now_millis());
        let d_segs = st.resolve_segs(&dl, FOLLOW_MISS, self.quotas)?;
        ensure(!d_segs.is_empty(), || is_dir(&dest))?;
        let prev = st.get(&dl.root, &d_segs);
        ensure(!prev.is_some_and(Node::is_dir), || is_dir(&dest))?;
        let (prev_bytes, len) = (prev.map(Node::bytes), data.len() as u64);
        Ok((len, self.commit_file(st, &dl.root, &d_segs, data, (mode, false, prev_bytes), (&dest, &dest))?.1))
      })
    })
  }
  fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let loc = locate(&link, self.quotas)?;
      check_file_loc(&loc, false)?;
      ensure(!target.is_empty(), || FsError::invalid_path(Some(link.clone()), "empty symlink target"))?;
      self.with_write(|st| {
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?;
        ensure(!segs.is_empty(), || is_dir(&link))?;
        ensure(st.get(&loc.root, &segs).is_none(), || exists(&link))?;
        let bd = target.len() as isize;
        check_quotas(st, self.quotas, bd, 1, Some(target.len()), &link)?;
        let tree = st.root_mut(&loc.root, now);
        touch_parent(tree, &segs, now);
        tree.insert(segs.clone(), Node::symlink(target, now));
        apply_delta(st, &self.budget, bd, 1);
        Ok(((), notify(st, &loc.root, &segs, &link, WatchEventKind::Create)))
      })
    })
  }
  fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      ensure(!loc.trail, || not_dir(&url))?;
      let segs = st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?;
      st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.link_target().map(str::to_owned).ok_or_else(|| FsError::invalid_path(Some(url), "not a symlink"))
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move { self.mutate_meta(url, false, |n| n.mode = mode & 0o7777) })
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let loc = locate(&url, self.quotas)?;
      check_file_loc(&loc, false)?;
      let new_len = usize::try_from(len).ok().filter(|&n| n <= self.quotas.max_file && isize::try_from(n).is_ok()).ok_or_else(|| fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"))?;
      self.with_write(|st| {
        let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
        ensure(!segs.is_empty(), || is_dir(&url))?;
        let prev_len = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.file_bytes().ok_or_else(|| is_dir(&url))?.len();
        let bd = new_len as isize - prev_len as isize;
        check_quotas(st, self.quotas, bd, 0, Some(new_len), &url)?;
        let (now, ver) = (now_millis(), st.next_version());
        let node = st.roots.get_mut(&loc.root).unwrap().get_mut(&segs).unwrap();
        if let NodeKind::File(ref mut buf) = node.kind {
          buf.resize(new_len, 0);
        }
        (node.mtime, node.version) = (now, ver);
        apply_delta(st, &self.budget, bd, 0);
        let ev_url = ev_url_for(&loc, &segs);
        Ok(((), notify(st, &loc.root, &segs, &ev_url, WatchEventKind::Modify)))
      })
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move { self.mutate_meta(url, true, |n| times.modified_ms.into_iter().for_each(|m| n.mtime = m)) })
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &src, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"))?;
      self.with_write(|st| {
        let now = now_millis();
        let (s_segs, d_segs) = (st.resolve_segs(&sl, NO_FOLLOW, self.quotas)?, st.resolve_segs(&dl, NO_FOLLOW_MISS, self.quotas)?);
        ensure(!s_segs.is_empty() && !d_segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"))?;
        let src_dir = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?.is_dir();
        ensure(!((sl.trail || dl.trail) && !src_dir), || not_dir(if sl.trail { &src } else { &dest }))?;
        if s_segs == d_segs {
          return Ok(((), Vec::new()));
        }
        ensure(!d_segs.starts_with(&s_segs), || FsError::invalid_path(Some(dest.clone()), "cannot rename into self"))?;
        let has_dst = st.roots.get(&dl.root).and_then(|t| t.get(&d_segs).map(|dn| (t, dn))).map_or(Ok(false), |(tree, dn)| -> FsResult<bool> {
          ensure(dn.is_dir() == src_dir, || if dn.is_dir() { is_dir(&dest) } else { not_dir(&dest) })?;
          ensure(!(dn.is_dir() && has_children(tree, &d_segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &dest, "dir not empty"))?;
          Ok(true)
        })?;
        let (mut bd, mut ed, mut moved, tree) = (0isize, 0isize, Vec::new(), st.roots.get_mut(&sl.root).unwrap());
        let keys = if src_dir { subtree_keys(tree, &s_segs) } else { vec![s_segs.clone()] };
        ensure(!keys.iter().any(|k| d_segs.len() + k.len() - s_segs.len() > self.quotas.max_depth), || FsError::invalid_path(Some(dest.clone()), "depth exceeds max_path_depth"))?;
        if has_dst && let Some(old) = tree.remove(&d_segs) {
          (bd, ed) = (-(old.bytes() as isize), -1);
        }
        for k in keys {
          if let Some(node) = tree.remove(&k) {
            let nk = [d_segs.as_slice(), &k[s_segs.len()..]].concat();
            if src_dir {
              moved.push((k, nk.clone(), node.is_dir()));
            }
            tree.insert(nk, node);
          }
        }
        touch_parent(tree, &s_segs, now);
        touch_parent(tree, &d_segs, now);
        apply_delta(st, &self.budget, bd, ed);
        let mut notes = if src_dir {
          notify_subtree(st, &sl.root, moved.iter().map(|(o, _, d)| (o.clone(), *d)), &s_segs, &src, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(st, &sl.root, &s_segs, &src, WatchEventKind::Remove)
        };
        notes.extend(if src_dir {
          notify_subtree(st, &dl.root, moved.into_iter().map(|(_, n, d)| (n, d)), &d_segs, &dest, WatchEventKind::Create, WatchEventKind::CreateDir)
        } else {
          notify(st, &dl.root, &d_segs, &dest, if has_dst { WatchEventKind::Modify } else { WatchEventKind::Create })
        });
        Ok(((), notes))
      })
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let loc = locate(&url, self.quotas)?;
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"))?;
      self.with_write(|st| {
        let now = now_millis();
        let segs = st.resolve_segs(&loc, NO_FOLLOW, self.quotas)?;
        ensure(!segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"))?;
        let dir = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir();
        ensure(!(loc.trail && !dir), || not_dir(&url))?;
        let (mut bd, mut ed, mut removed, tree) = (0isize, 0isize, Vec::new(), st.roots.get_mut(&loc.root).unwrap());
        ensure(!(dir && !recursive && has_children(tree, &segs)), || fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"))?;
        for k in if dir && recursive { subtree_keys(tree, &segs) } else { vec![segs.clone()] } {
          if let Some(old) = tree.remove(&k) {
            (bd, ed) = (bd - old.bytes() as isize, ed - 1);
            if dir && recursive {
              removed.push((k, old.is_dir()));
            }
          }
        }
        touch_parent(tree, &segs, now);
        apply_delta(st, &self.budget, bd, ed);
        let notes = if dir && recursive {
          notify_subtree(st, &loc.root, removed.into_iter().rev(), &segs, &url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(st, &loc.root, &segs, &url, if dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
        };
        Ok(((), notes))
      })
    })
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Node::dir(now_millis()).stats());
      }
      let segs = st.resolve_segs(&loc, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }, self.quotas)?;
      let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?;
      ensure(!(loc.trail && !node.is_dir()), || not_dir(&url))?;
      Ok(node.stats())
    })
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Box::pin(stream::empty()) as DirEntryStream);
      }
      let segs = st.resolve_segs(&loc, FOLLOW, self.quotas)?;
      ensure(st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir(), || not_dir(&url))?;
      let (tree, depth, mut entries, mut next_bound) = (st.roots.get(&loc.root).unwrap(), segs.len(), Vec::new(), None::<Vec<String>>);
      'scan: loop {
        let start = next_bound.as_deref().map_or(Bound::Excluded(segs.as_slice()), Bound::Included);
        for (k, n) in tree.range::<[String], _>((start, Bound::Unbounded)) {
          if !k.starts_with(&segs) {
            break 'scan;
          }
          let is_child = k.len() == depth + 1;
          if is_child {
            entries.push(Ok(DirEntry { name: k[depth].clone(), entry_type: n.entry_type() }));
          }
          if !is_child || n.is_dir() {
            next_bound = Some([segs.as_slice(), &[format!("{}\0", k[depth])]].concat());
            continue 'scan;
          }
        }
        break;
      }
      Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
    })
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let (loc, now) = (locate(&url, self.quotas)?, now_millis());
      self.with_write(|st| {
        st.root_mut(&loc.root, now);
        if loc.segs.is_empty() {
          return if recursive { Ok(((), Vec::new())) } else { Err(exists(&url)) };
        }
        let (segs, to_add) = if !recursive {
          let segs = st.resolve_segs(&loc, NO_FOLLOW_MISS, self.quotas)?;
          ensure(st.get(&loc.root, &segs).is_none(), || exists(&url))?;
          (segs.clone(), vec![segs])
        } else {
          let (mut cur, mut to_add) = (Vec::new(), Vec::new());
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            cur.push(seg.clone());
            ensure(cur.len() <= self.quotas.max_depth, || FsError::invalid_path(Some(url.clone()), "path too deep"))?;
            if !to_add.is_empty() {
              to_add.push(cur.clone());
              continue;
            }
            match st.get(&loc.root, &cur) {
              Some(n) if n.link_target().is_some() => {
                let res = st
                  .resolve_segs(&Loc { root: loc.root.clone(), segs: cur, trail: false, url: url.clone() }, FOLLOW, self.quotas)
                  .map_err(|e| if e.code == FsErrorCode::NotFound { exists(&url) } else { e })?;
                match st.get(&loc.root, &res) {
                  Some(t) if t.is_dir() && is_last => return Ok(((), Vec::new())),
                  Some(t) if t.is_dir() => cur = res,
                  Some(_) => return Err(if is_last { exists(&url) } else { not_dir(&url) }),
                  None => return Err(exists(&url)),
                }
              }
              Some(n) if is_last => return if n.is_dir() { Ok(((), Vec::new())) } else { Err(exists(&url)) },
              Some(n) if n.is_dir() => {}
              Some(_) => return Err(not_dir(&url)),
              None => to_add.push(cur.clone()),
            }
          }
          (cur, to_add)
        };
        let ed = to_add.len() as isize;
        check_quotas(st, self.quotas, 0, ed, None, &url)?;
        let tree = st.root_mut(&loc.root, now);
        if let Some(first) = to_add.first() {
          touch_parent(tree, first, now);
        }
        to_add.into_iter().for_each(|p| _ = tree.insert(p, Node::dir(now)));
        apply_delta(st, &self.budget, 0, ed);
        Ok(((), notify(st, &loc.root, &segs, &url, WatchEventKind::CreateDir)))
      })
    })
  }
}
