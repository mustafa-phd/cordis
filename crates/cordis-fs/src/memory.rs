//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, DirEntry, DirEntryStream, EntryType, FsError, FsErrorCode, FsProvider, FsResult, RangeCapability, ReadOptions,
  ReadResult, RealpathResult, Stats, SupportedOps, TransferOptions, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteResult, bytes_stream,
  error::fserr,
  now_millis,
  path::{clamp_range, ensure_trailing_slash, with_trailing_slash},
  percent_decode_segment, resolve_path,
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
fn in_subtree(k: &[String], pre: &[String]) -> bool {
  k.len() >= pre.len() && k.starts_with(pre)
}
fn has_children(tree: &BTreeMap<Vec<String>, Node>, prefix: &[String]) -> bool {
  tree.range::<[String], _>((Bound::Excluded(prefix), Bound::Unbounded)).next().is_some_and(|(k, _)| k.starts_with(prefix))
}
fn subtree_keys(tree: &BTreeMap<Vec<String>, Node>, prefix: &[String]) -> Vec<Vec<String>> {
  tree.range::<[String], _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect()
}
type Notes = Vec<(Arc<Watcher>, WatchEvent)>;
#[derive(Clone, Copy)]
enum Mode {
  Follow,
  NoFollow,
  FollowMiss,
  NoFollowMiss,
  Deep,
}
impl Mode {
  fn flags(self) -> (bool, bool, bool) {
    match self {
      Self::Follow => (true, false, false),
      Self::NoFollow => (false, false, false),
      Self::FollowMiss => (true, true, false),
      Self::NoFollowMiss => (false, true, false),
      Self::Deep => (true, true, true),
    }
  }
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
  fn dir(now: i64) -> Self {
    Self { kind: NodeKind::Dir, mtime: now, mode: 0o755, version: String::new() }
  }
  fn file(data: Vec<u8>, now: i64, mode: u32, version: String) -> Self {
    Self { kind: NodeKind::File(data), mtime: now, mode, version }
  }
  fn symlink(target: String, now: i64) -> Self {
    Self { kind: NodeKind::Symlink(target), mtime: now, mode: 0o777, version: String::new() }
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
    match &self.kind {
      NodeKind::File(d) => Some(d),
      _ => None,
    }
  }
  fn link_target(&self) -> Option<&str> {
    match &self.kind {
      NodeKind::Symlink(t) => Some(t),
      _ => None,
    }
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
  root: String,
  prefix: Vec<String>,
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
  subs: Vec<Sub>,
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
  fn resolve_segs(&self, loc: &Loc, mode: Mode, q: Quotas) -> FsResult<Vec<String>> {
    let (follow_leaf, allow_missing_leaf, deep_missing) = mode.flags();
    let (root, segs, url) = (loc.root.as_str(), loc.segs.as_slice(), &loc.url);
    if segs.is_empty() {
      return Ok(Vec::new());
    }
    let Some(tree) = self.roots.get(root) else {
      return if deep_missing || (allow_missing_leaf && segs.len() == 1) { Ok(segs.to_vec()) } else { Err(nf(url)) };
    };
    let push_seg = |cur: &mut Vec<String>, s: String| -> FsResult<()> {
      if s == ".." {
        cur.pop();
        return Ok(());
      }
      if s.len() > q.max_seg {
        return Err(FsError::invalid_path(Some(url.clone()), "segment too long"));
      }
      cur.push(s);
      if cur.len() > q.max_depth { Err(FsError::invalid_path(Some(url.clone()), "path too deep")) } else { Ok(()) }
    };
    let (mut queue, mut cur, mut links) = (segs.iter().cloned().collect::<VecDeque<_>>(), Vec::<String>::new(), 0usize);
    while let Some(seg) = queue.pop_front() {
      let is_parent = seg == "..";
      push_seg(&mut cur, seg)?;
      if is_parent {
        continue;
      }
      match tree.get(&cur) {
        Some(n) if n.link_target().is_some() && (!queue.is_empty() || follow_leaf) => {
          if links >= MAX_LINKS {
            return Err(FsError::invalid_path(Some(url.clone()), "too many symlinks"));
          }
          links += 1;
          let target = n.link_target().unwrap();
          cur.pop();
          if target.starts_with('/') {
            cur.clear();
          }
          for part in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
            queue.push_front(part.to_owned());
          }
        }
        Some(n) if !queue.is_empty() && !n.is_dir() => return Err(not_dir(url)),
        Some(_) => {}
        None if queue.is_empty() && allow_missing_leaf => return Ok(cur),
        None if deep_missing => {
          for rem in queue {
            push_seg(&mut cur, rem)?;
          }
          return Ok(cur);
        }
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
struct BudgetGuard {
  budget: Arc<AtomicUsize>,
  amount: usize,
}
impl BudgetGuard {
  fn reserve(budget: &Arc<AtomicUsize>, amount: usize, max_total: usize, url: &Url) -> FsResult<Self> {
    budget.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(amount).filter(|&n| n <= max_total)).map_err(|_| fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"))?;
    Ok(Self { budget: Arc::clone(budget), amount })
  }
  fn release(&mut self) {
    if self.amount > 0 {
      self.budget.fetch_sub(self.amount, Ordering::AcqRel);
      self.amount = 0;
    }
  }
}
impl Drop for BudgetGuard {
  fn drop(&mut self) {
    self.release();
  }
}
fn emit(notes: Notes) {
  notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
}
fn locate(url: &Url, q: Quotas) -> FsResult<Loc> {
  let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
  let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let dec = percent_decode_segment(raw, url)?;
    if dec.len() > q.max_seg {
      return Err(FsError::invalid_path(Some(url.clone()), "segment too long"));
    }
    segs.push(dec);
  }
  if segs.len() > q.max_depth {
    return Err(FsError::invalid_path(Some(url.clone()), "path too deep"));
  }
  Ok(Loc { root, segs, trail, url: url.clone() })
}
fn check_quotas(st: &State, q: Quotas, bd: isize, ed: isize, flen: Option<usize>, url: &Url) -> FsResult<()> {
  if flen.is_some_and(|n| n > q.max_file) {
    return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_file_bytes"));
  }
  if bd > 0 && st.total_bytes.saturating_add(bd as usize) > q.max_total {
    return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_total_bytes"));
  }
  if ed > 0 && st.total_entries.saturating_add(ed as usize) > q.max_entries {
    return Err(fserr(FsErrorCode::Unknown, url, "exceeds max_entries"));
  }
  Ok(())
}
fn apply_delta(st: &mut State, budget: &AtomicUsize, bd: isize, ed: isize) {
  st.total_bytes = st.total_bytes.saturating_add_signed(bd);
  st.total_entries = st.total_entries.saturating_add_signed(ed);
  if bd >= 0 {
    budget.fetch_add(bd as usize, Ordering::AcqRel);
  } else {
    budget.fetch_sub((-bd) as usize, Ordering::AcqRel);
  }
}
fn touch_parent(tree: &mut BTreeMap<Vec<String>, Node>, segs: &[String], now: i64) {
  if !segs.is_empty()
    && let Some(p) = tree.get_mut(&segs[..segs.len() - 1])
  {
    p.mtime = now;
  }
}
fn notify_subtree(
  st: &mut State, root: &str, items: impl IntoIterator<Item = (Vec<String>, bool)>, root_segs: &[String], root_url: &Url, file_kind: WatchEventKind, dir_kind: WatchEventKind,
) -> Notes {
  let root_u = Url::parse(root).unwrap();
  let mut n = Vec::new();
  for (segs, is_dir) in items {
    let u = if segs == root_segs { Ok(root_url.clone()) } else { resolve_path(segs.clone(), Some(&root_u)) };
    if let Ok(u) = u {
      n.extend(notify(st, root, &segs, &u, if is_dir { dir_kind } else { file_kind }));
    }
  }
  n
}
fn notify(st: &mut State, root: &str, segs: &[String], url: &Url, kind: WatchEventKind) -> Notes {
  let mut out = Vec::new();
  st.subs.retain(|sub| {
    let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
      return false;
    };
    if sub.root != root || !in_subtree(segs, &sub.prefix) {
      return true;
    }
    if segs.len() == sub.prefix.len() || sub.filter.as_ref().is_none_or(|f| f.matches(&segs[sub.prefix.len()..].join("/"), kind.is_dir())) {
      out.push((w, WatchEvent { url: url.clone(), kind }));
    }
    true
  });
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
  pub const FULL_CAPABILITIES: Capabilities =
    Capabilities { range: Some(RangeCapability::Signed), atomic: true, exclusive: true, conditional: ConditionalCapabilities { stat: true, read: true, write: true }, append: true };
  pub fn new() -> Self {
    Self {
      quotas: Quotas {
        max_file: Self::DEFAULT_MAX_FILE_BYTES,
        max_total: Self::DEFAULT_MAX_TOTAL_BYTES,
        max_entries: Self::DEFAULT_MAX_ENTRIES,
        max_seg: Self::DEFAULT_MAX_SEGMENT_BYTES,
        max_depth: Self::DEFAULT_MAX_PATH_DEPTH,
      },
      budget: Arc::new(AtomicUsize::new(0)),
      state: Arc::new(RwLock::new(State { next_sub: 1, ..Default::default() })),
    }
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
      let u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
      crate::assert_location(&u)?;
      with_trailing_slash(&u)
    };
    let mut ops = Vec::new();
    fn collect(tree: &BTreeMap<String, MemoryTree>, base: &Url, q: Quotas, out: &mut Vec<(Loc, Option<Vec<u8>>)>) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) {
          let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
          crate::assert_location(&u)?;
          u
        } else {
          resolve_path(k.as_str(), Some(base))?
        };
        let loc = locate(&url, q)?;
        match v {
          MemoryTree::File(data) => {
            if loc.trail || loc.segs.is_empty() {
              return Err(is_dir(&url));
            }
            if data.len() > q.max_file {
              return Err(fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"));
            }
            out.push((loc, Some(data.clone())));
          }
          MemoryTree::Dir(children) => {
            out.push((loc, None));
            collect(children, &with_trailing_slash(&url), q, out)?;
          }
        }
      }
      Ok(())
    }
    collect(tree, &base, self.quotas, &mut ops)?;
    let (now, mut st) = (now_millis(), write(&self.state));
    let (mut pending, mut bd, mut ed) = (HashMap::<(&str, &[String]), Option<usize>>::new(), 0isize, 0isize);
    let lookup = |pending: &HashMap<(&str, &[String]), Option<usize>>, st: &State, root: &str, segs: &[String]| -> Option<Option<usize>> {
      pending.get(&(root, segs)).copied().or_else(|| st.get(root, segs).map(|n| (!n.is_dir()).then_some(n.bytes()))).or_else(|| segs.is_empty().then_some(None))
    };
    for (loc, data) in &ops {
      let dir_end = if data.is_some() { loc.segs.len() } else { loc.segs.len() + 1 };
      for i in 1..dir_end {
        let p = &loc.segs[..i];
        match lookup(&pending, &st, &loc.root, p) {
          Some(None) => {}
          Some(Some(_)) => return Err(not_dir(&loc.url)),
          None => {
            pending.insert((loc.root.as_str(), p), None);
            ed += 1;
          }
        }
      }
      if let Some(bytes) = data {
        match lookup(&pending, &st, &loc.root, &loc.segs) {
          Some(None) => return Err(is_dir(&loc.url)),
          Some(Some(prev_len)) => bd += bytes.len() as isize - prev_len as isize,
          None => {
            bd += bytes.len() as isize;
            ed += 1;
          }
        }
        pending.insert((loc.root.as_str(), loc.segs.as_slice()), Some(bytes.len()));
      }
    }
    drop(pending);
    let ref_u = ops.first().map(|(l, _)| l.url.clone()).unwrap_or_else(|| Url::parse("memory:///").unwrap());
    check_quotas(&st, self.quotas, bd, ed, None, &ref_u)?;
    for (loc, data) in ops {
      let ver = data.is_some().then(|| st.next_version());
      let t = st.root_mut(&loc.root, now);
      for i in 1..loc.segs.len() {
        t.entry(loc.segs[..i].to_vec()).or_insert_with(|| Node::dir(now));
      }
      match data {
        Some(bytes) => {
          t.insert(loc.segs, Node::file(bytes, now, 0o644, ver.unwrap()));
        }
        None => {
          t.entry(loc.segs).or_insert_with(|| Node::dir(now));
        }
      }
    }
    apply_delta(&mut st, &self.budget, bd, ed);
    Ok(())
  }
  fn commit_file(&self, st: &mut State, root: &str, segs: &[String], data: Vec<u8>, spec: (u32, bool, Option<usize>), urls: (&Url, &Url)) -> FsResult<(String, Notes)> {
    let (mode, append, prev) = spec;
    let (created, pb, now) = (prev.is_none(), prev.unwrap_or(0), now_millis());
    let new_len = if append && !created { pb.saturating_add(data.len()) } else { data.len() };
    let (bd, ed) = (new_len as isize - pb as isize, isize::from(created));
    check_quotas(st, self.quotas, bd, ed, Some(new_len), urls.0)?;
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
    Ok((ver, notify(st, root, segs, urls.1, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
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
    let loc = match locate(url, self.quotas) {
      Ok(v) => v,
      Err(e) => return Some(Err(e)),
    };
    let st = read(&self.state);
    Some(st.resolve_segs(&loc, Mode::Deep, self.quotas).and_then(|segs| segs_to_url(&loc.root, &segs, loc.trail)))
  }
  fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      let segs = st.resolve_segs(&loc, Mode::FollowMiss, self.quotas)?;
      if loc.trail && !segs.is_empty() && st.get(&loc.root, &segs).is_some_and(|n| !n.is_dir()) {
        return Err(not_dir(&url));
      }
      Ok(RealpathResult { url: segs_to_url(&loc.root, &segs, loc.trail)? })
    })
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let loc = locate(watcher.url(), self.quotas)?;
    let filter = watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?;
    let id = {
      let mut st = write(&self.state);
      let id = st.next_sub;
      st.next_sub += 1;
      st.subs.push(Sub { id, root: loc.root, prefix: loc.segs, watcher: Arc::downgrade(&watcher), filter });
      id
    };
    watcher.emit_ready();
    let state = Arc::clone(&self.state);
    Ok(Box::new(move || write(&state).subs.retain(|s| s.id != id)))
  }
  fn read(&self, url: Url, opts: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
    Box::pin(async move {
      let loc = locate(&url, self.quotas)?;
      if loc.trail || loc.segs.is_empty() {
        return Err(if opts.if_match.is_some() { ver_err(&url) } else { is_dir(&url) });
      }
      let st = read(&self.state);
      let resolved = match st.resolve_segs(&loc, Mode::Follow, self.quotas) {
        Ok(s) => s,
        Err(e) if e.code == FsErrorCode::NotFound && opts.if_match.is_some() => return Err(ver_err(&url)),
        Err(e) => return Err(e),
      };
      let node = match st.get(&loc.root, &resolved) {
        Some(n) => n,
        None => return Err(if opts.if_match.is_some() { ver_err(&url) } else { nf(&url) }),
      };
      if !node.is_file() {
        return Err(if opts.if_match.is_some() { ver_err(&url) } else { is_dir(&url) });
      }
      if let Some(ref exp) = opts.if_match
        && node.version != *exp
      {
        return Err(ver_err(&url));
      }
      let data = node.file_bytes().unwrap_or(&[]);
      let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
      Ok(ReadResult { stream: bytes_stream(data[from as usize..to as usize].to_vec()), version: Some(node.version.clone()) })
    })
  }
  fn write(&self, url: Url, mut body: ByteStream, opts: TransferOptions) -> BoxFuture<'_, FsResult<WriteResult>> {
    Box::pin(async move {
      let loc = locate(&url, self.quotas)?;
      if loc.trail || loc.segs.is_empty() {
        return Err(if opts.if_match.is_some() { ver_err(&url) } else { is_dir(&url) });
      }
      let wmode = if opts.exclusive { Mode::NoFollowMiss } else { Mode::FollowMiss };
      let mut credit = if opts.append {
        0
      } else {
        let st = read(&self.state);
        st.resolve_segs(&loc, wmode, self.quotas).ok().and_then(|segs| st.get(&loc.root, &segs).filter(|n| n.is_file()).map(Node::bytes)).unwrap_or(0)
      };
      let (mut incoming, mut guards) = (Vec::new(), Vec::new());
      while let Some(c) = body.next().await {
        let c = c?;
        if c.is_empty() {
          continue;
        }
        if incoming.len().saturating_add(c.len()) > self.quotas.max_file {
          return Err(fserr(FsErrorCode::Unknown, &url, "exceeds max_file_bytes"));
        }
        let need = c.len().saturating_sub(credit);
        credit = credit.saturating_sub(c.len());
        if need > 0 {
          guards.push(BudgetGuard::reserve(&self.budget, need, self.quotas.max_total, &url)?);
        }
        incoming.extend_from_slice(&c);
      }
      let now = now_millis();
      let (ver, notes) = {
        let mut st = write(&self.state);
        st.root_mut(&loc.root, now);
        let segs = match st.resolve_segs(&loc, wmode, self.quotas) {
          Ok(s) => s,
          Err(e) if e.code == FsErrorCode::NotFound && opts.if_match.is_some() => return Err(ver_err(&url)),
          Err(e) => return Err(e),
        };
        if segs.is_empty() {
          return Err(if opts.if_match.is_some() { ver_err(&url) } else { is_dir(&url) });
        }
        let (prev_bytes, prev_mode) = {
          let prev = st.get(&loc.root, &segs);
          if let Some(ref exp) = opts.if_match
            && !matches!(prev, Some(n) if n.is_file() && n.version == *exp)
          {
            return Err(ver_err(&url));
          }
          if opts.exclusive && prev.is_some() {
            return Err(exists(&url));
          }
          if prev.is_some_and(Node::is_dir) {
            return Err(is_dir(&url));
          }
          (prev.map(Node::bytes), prev.map(|p| p.mode))
        };
        guards.iter_mut().for_each(BudgetGuard::release);
        let mode = opts.mode.or(prev_mode).unwrap_or(0o644) & 0o7777;
        let ev_url = if segs == loc.segs { url.clone() } else { segs_to_url(&loc.root, &segs, false).unwrap_or_else(|_| url.clone()) };
        self.commit_file(&mut st, &loc.root, &segs, incoming, (mode, opts.append, prev_bytes), (&url, &ev_url))?
      };
      emit(notes);
      Ok(WriteResult { version: Some(ver) })
    })
  }
  fn copy(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<u64>> {
    Box::pin(async move {
      let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
      if sl.trail || sl.segs.is_empty() {
        return Err(is_dir(&src));
      }
      if dl.trail || dl.segs.is_empty() {
        return Err(is_dir(&dest));
      }
      let now = now_millis();
      let (len, notes) = {
        let mut st = write(&self.state);
        let s_segs = st.resolve_segs(&sl, Mode::Follow, self.quotas)?;
        let (data, mode) = {
          let sn = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?;
          (sn.file_bytes().ok_or_else(|| is_dir(&src))?.to_vec(), sn.mode)
        };
        st.root_mut(&dl.root, now);
        let d_segs = st.resolve_segs(&dl, Mode::FollowMiss, self.quotas)?;
        if d_segs.is_empty() {
          return Err(is_dir(&dest));
        }
        let prev_bytes = match st.get(&dl.root, &d_segs) {
          Some(n) if n.is_dir() => return Err(is_dir(&dest)),
          Some(n) => Some(n.bytes()),
          None => None,
        };
        let len = data.len() as u64;
        let (_, notes) = self.commit_file(&mut st, &dl.root, &d_segs, data, (mode, false, prev_bytes), (&dest, &dest))?;
        (len, notes)
      };
      emit(notes);
      Ok(len)
    })
  }
  fn symlink(&self, target: String, link: Url) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let loc = locate(&link, self.quotas)?;
      if loc.trail || loc.segs.is_empty() {
        return Err(is_dir(&link));
      }
      if target.is_empty() {
        return Err(FsError::invalid_path(Some(link), "empty symlink target"));
      }
      let now = now_millis();
      let notes = {
        let mut st = write(&self.state);
        st.root_mut(&loc.root, now);
        let segs = st.resolve_segs(&loc, Mode::NoFollowMiss, self.quotas)?;
        if segs.is_empty() {
          return Err(is_dir(&link));
        }
        if st.get(&loc.root, &segs).is_some() {
          return Err(exists(&link));
        }
        let bd = target.len() as isize;
        check_quotas(&st, self.quotas, bd, 1, Some(target.len()), &link)?;
        let tree = st.root_mut(&loc.root, now);
        touch_parent(tree, &segs, now);
        tree.insert(segs.clone(), Node::symlink(target, now));
        apply_delta(&mut st, &self.budget, bd, 1);
        notify(&mut st, &loc.root, &segs, &link, WatchEventKind::Create)
      };
      emit(notes);
      Ok(())
    })
  }
  fn read_link(&self, url: Url) -> BoxFuture<'_, FsResult<String>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      if loc.trail {
        return Err(not_dir(&url));
      }
      let segs = st.resolve_segs(&loc, Mode::NoFollow, self.quotas)?;
      let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?;
      node.link_target().map(str::to_owned).ok_or_else(|| FsError::invalid_path(Some(url), "not a symlink"))
    })
  }
  fn set_permissions(&self, url: Url, mode: u32) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let (loc, mut st) = (locate(&url, self.quotas)?, write(&self.state));
      let segs = st.resolve_segs(&loc, Mode::Follow, self.quotas)?;
      let mut node = st.roots.get_mut(&loc.root).and_then(|t| t.remove(&segs)).ok_or_else(|| nf(&url))?;
      let is_dir = node.is_dir();
      let res = if loc.trail && !is_dir {
        Err(not_dir(&url))
      } else {
        node.mode = mode & 0o7777;
        if node.is_file() {
          node.version = st.next_version();
        }
        Ok(())
      };
      st.roots.get_mut(&loc.root).unwrap().insert(segs.clone(), node);
      res?;
      let notes = if is_dir { Vec::new() } else { notify(&mut st, &loc.root, &segs, &url, WatchEventKind::Modify) };
      drop(st);
      emit(notes);
      Ok(())
    })
  }
  fn rename(&self, src: Url, dest: Url) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let (sl, dl) = (locate(&src, self.quotas)?, locate(&dest, self.quotas)?);
      if sl.root != dl.root {
        return Err(fserr(FsErrorCode::CrossesDevices, &src, "cross-root rename"));
      }
      if sl.segs.is_empty() || dl.segs.is_empty() {
        return Err(fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"));
      }
      let now = now_millis();
      let notes = {
        let mut st = write(&self.state);
        let s_segs = st.resolve_segs(&sl, Mode::NoFollow, self.quotas)?;
        let d_segs = st.resolve_segs(&dl, Mode::NoFollowMiss, self.quotas)?;
        if s_segs.is_empty() || d_segs.is_empty() {
          return Err(fserr(FsErrorCode::PermissionDenied, &src, "cannot rename root"));
        }
        let src_dir = st.get(&sl.root, &s_segs).ok_or_else(|| nf(&src))?.is_dir();
        if sl.trail && !src_dir {
          return Err(not_dir(&src));
        }
        if dl.trail && !src_dir {
          return Err(not_dir(&dest));
        }
        if s_segs == d_segs {
          return Ok(());
        }
        if d_segs.starts_with(&s_segs) {
          return Err(FsError::invalid_path(Some(dest), "cannot rename into self"));
        }
        let mut has_dst = false;
        if let Some(tree) = st.roots.get(&dl.root)
          && let Some(dn) = tree.get(&d_segs)
        {
          if dn.is_dir() != src_dir {
            return Err(if dn.is_dir() { is_dir(&dest) } else { not_dir(&dest) });
          }
          if dn.is_dir() && has_children(tree, &d_segs) {
            return Err(fserr(FsErrorCode::DirectoryNotEmpty, &dest, "dir not empty"));
          }
          has_dst = true;
        }
        let (mut bd, mut ed, mut moved) = (0isize, 0isize, Vec::new());
        let tree = st.roots.get_mut(&sl.root).unwrap();
        let keys = if src_dir { subtree_keys(tree, &s_segs) } else { Vec::new() };
        if keys.iter().any(|k| d_segs.len() + k.len() - s_segs.len() > self.quotas.max_depth) {
          return Err(FsError::invalid_path(Some(dest), "depth exceeds max_path_depth"));
        }
        if has_dst && let Some(old) = tree.remove(&d_segs) {
          bd -= old.bytes() as isize;
          ed -= 1;
        }
        if !src_dir {
          if let Some(node) = tree.remove(&s_segs) {
            tree.insert(d_segs.clone(), node);
          }
        } else {
          for k in keys {
            if let Some(node) = tree.remove(&k) {
              let mut nk = Vec::with_capacity(d_segs.len() + k.len() - s_segs.len());
              nk.extend_from_slice(&d_segs);
              nk.extend_from_slice(&k[s_segs.len()..]);
              moved.push((k, nk.clone(), node.is_dir()));
              tree.insert(nk, node);
            }
          }
        }
        touch_parent(tree, &s_segs, now);
        touch_parent(tree, &d_segs, now);
        apply_delta(&mut st, &self.budget, bd, ed);
        if src_dir {
          let mut n = notify_subtree(&mut st, &sl.root, moved.iter().map(|(o, _, d)| (o.clone(), *d)), &s_segs, &src, WatchEventKind::Remove, WatchEventKind::RemoveDir);
          n.extend(notify_subtree(&mut st, &dl.root, moved.into_iter().map(|(_, n, d)| (n, d)), &d_segs, &dest, WatchEventKind::Create, WatchEventKind::CreateDir));
          n
        } else {
          let mut n = notify(&mut st, &sl.root, &s_segs, &src, WatchEventKind::Remove);
          n.extend(notify(&mut st, &dl.root, &d_segs, &dest, if has_dst { WatchEventKind::Modify } else { WatchEventKind::Create }));
          n
        }
      };
      emit(notes);
      Ok(())
    })
  }
  fn remove(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let loc = locate(&url, self.quotas)?;
      if loc.segs.is_empty() {
        return Err(fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"));
      }
      let now = now_millis();
      let notes = {
        let mut st = write(&self.state);
        let segs = st.resolve_segs(&loc, Mode::NoFollow, self.quotas)?;
        if segs.is_empty() {
          return Err(fserr(FsErrorCode::PermissionDenied, &url, "cannot remove root"));
        }
        let dir = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir();
        if loc.trail && !dir {
          return Err(not_dir(&url));
        }
        let (mut bd, mut ed, mut removed) = (0isize, 0isize, Vec::new());
        let tree = st.roots.get_mut(&loc.root).unwrap();
        if !dir || !recursive {
          if dir && has_children(tree, &segs) {
            return Err(fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"));
          }
          if let Some(old) = tree.remove(&segs) {
            bd -= old.bytes() as isize;
            ed -= 1;
          }
        } else {
          for k in subtree_keys(tree, &segs) {
            if let Some(old) = tree.remove(&k) {
              bd -= old.bytes() as isize;
              ed -= 1;
              removed.push((k, old.is_dir()));
            }
          }
        }
        touch_parent(tree, &segs, now);
        apply_delta(&mut st, &self.budget, bd, ed);
        if dir && recursive {
          notify_subtree(&mut st, &loc.root, removed.into_iter().rev(), &segs, &url, WatchEventKind::Remove, WatchEventKind::RemoveDir)
        } else {
          notify(&mut st, &loc.root, &segs, &url, if dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
        }
      };
      emit(notes);
      Ok(())
    })
  }
  fn stat(&self, url: Url, follow: bool) -> BoxFuture<'_, FsResult<Stats>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Node::dir(now_millis()).stats());
      }
      let segs = st.resolve_segs(&loc, if follow || loc.trail { Mode::Follow } else { Mode::NoFollow }, self.quotas)?;
      let node = st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?;
      if loc.trail && !node.is_dir() {
        return Err(not_dir(&url));
      }
      Ok(node.stats())
    })
  }
  fn readdir(&self, url: Url) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    Box::pin(async move {
      let (loc, st) = (locate(&url, self.quotas)?, read(&self.state));
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Box::pin(stream::empty()) as DirEntryStream);
      }
      let segs = st.resolve_segs(&loc, Mode::Follow, self.quotas)?;
      if !st.get(&loc.root, &segs).ok_or_else(|| nf(&url))?.is_dir() {
        return Err(not_dir(&url));
      }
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
            let mut skip = Vec::with_capacity(depth + 1);
            skip.extend_from_slice(&segs);
            skip.push(format!("{}\0", k[depth]));
            next_bound = Some(skip);
            continue 'scan;
          }
        }
        break;
      }
      Ok(Box::pin(stream::iter(entries)) as DirEntryStream)
    })
  }
  fn mkdir(&self, url: Url, recursive: bool) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(async move {
      let (loc, now) = (locate(&url, self.quotas)?, now_millis());
      let notes = {
        let mut st = write(&self.state);
        st.root_mut(&loc.root, now);
        if loc.segs.is_empty() {
          return if recursive { Ok(()) } else { Err(exists(&url)) };
        }
        let (segs, to_add) = if !recursive {
          let segs = st.resolve_segs(&loc, Mode::NoFollowMiss, self.quotas)?;
          if st.get(&loc.root, &segs).is_some() {
            return Err(exists(&url));
          }
          (segs.clone(), vec![segs])
        } else {
          let mut cur = Vec::new();
          let mut to_add = Vec::new();
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            cur.push(seg.clone());
            if cur.len() > self.quotas.max_depth {
              return Err(FsError::invalid_path(Some(url.clone()), "path too deep"));
            }
            if !to_add.is_empty() {
              to_add.push(cur.clone());
              continue;
            }
            match st.get(&loc.root, &cur) {
              Some(n) if n.link_target().is_some() => {
                let prefix_loc = Loc { root: loc.root.clone(), segs: cur, trail: false, url: url.clone() };
                match st.resolve_segs(&prefix_loc, Mode::Follow, self.quotas) {
                  Ok(resolved) => match st.get(&loc.root, &resolved) {
                    Some(target) if target.is_dir() => {
                      if is_last {
                        return Ok(());
                      }
                      cur = resolved;
                    }
                    Some(_) => return Err(if is_last { exists(&url) } else { not_dir(&url) }),
                    None => return Err(exists(&url)),
                  },
                  Err(e) if e.code == FsErrorCode::NotFound => return Err(exists(&url)),
                  Err(e) => return Err(e),
                }
              }
              Some(n) if is_last => return if n.is_dir() { Ok(()) } else { Err(exists(&url)) },
              Some(n) if n.is_dir() => {}
              Some(_) => return Err(not_dir(&url)),
              None => to_add.push(cur.clone()),
            }
          }
          (cur, to_add)
        };
        check_quotas(&st, self.quotas, 0, to_add.len() as isize, None, &url)?;
        let (ed, first_par) = (to_add.len() as isize, to_add.first().map(|p| p[..p.len() - 1].to_vec()));
        let tree = st.root_mut(&loc.root, now);
        if let Some(fp) = first_par
          && let Some(p) = tree.get_mut(&fp)
        {
          p.mtime = now;
        }
        for p in to_add {
          tree.insert(p, Node::dir(now));
        }
        apply_delta(&mut st, &self.budget, 0, ed);
        notify(&mut st, &loc.root, &segs, &url, WatchEventKind::CreateDir)
      };
      emit(notes);
      Ok(())
    })
  }
}
