//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsProvider,
  FsResult, MAX_READ_AT_LEN, OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteOptions,
  WriteResult, bytes_stream,
  entry::{clamp_range, validate_open_opts},
  error::{ensure, fserr, inv_path},
  now_millis,
  path::{FastHashMap, MAX_LINKS, ensure_trailing_slash, push_encoded_path},
  percent_decode_segment, resolve_path,
};
use cordis_core::lock::{read, write};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{BTreeMap, VecDeque},
  sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};
use url::Url;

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

fn ready_fut<'a, T: Send + 'a>(res: FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
  Box::pin(std::future::ready(res))
}
fn err(code: FsErrorCode, u: &Url) -> FsError {
  fserr(code, u, code.to_string())
}
fn ver_mismatch(u: &Url) -> FsError {
  fserr(FsErrorCode::VersionMismatch, u, "version mismatch")
}
fn map_not_found_im(e: FsError, has_im: bool, u: &Url) -> FsError {
  if e.code == FsErrorCode::NotFound && has_im { ver_mismatch(u) } else { e }
}
fn size_limit_err(len: u64, max: u64, u: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, u, format!("file size {len} exceeds limit of {max} bytes"))
}
fn virtual_root_stats() -> Stats {
  Entry::dir(now_millis()).stats()
}
fn with_write_lock<T>(state: &RwLock<State>, watchers: &WatchHub, f: impl FnOnce(&mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> FsResult<T> {
  let (val, pending) = {
    let mut st = write(state);
    f(&mut st, watchers.has_any())?
  };
  if let Some(batch) = pending {
    watchers.dispatch(batch);
  }
  Ok(val)
}
async fn collect_stream_bounded(mut s: ByteStream, max_bytes: u64, url: &Url) -> FsResult<Vec<u8>> {
  let mut out: Option<Vec<u8>> = None;
  let mut total: u64 = 0;
  while let Some(chunk) = s.next().await.transpose()? {
    if !chunk.is_empty() {
      total = total.saturating_add(chunk.len() as u64);
      ensure(total <= max_bytes, || size_limit_err(total, max_bytes, url))?;
      match &mut out {
        None => out = Some(chunk),
        Some(buf) => buf.extend_from_slice(&chunk),
      }
    }
  }
  Ok(out.unwrap_or_default())
}
fn split_parent_name(key: &str) -> (&str, &str) {
  key.rsplit_once('/').unwrap_or(("", key))
}
fn join_key(parent: &str, name: &str) -> String {
  if parent.is_empty() { name.to_owned() } else { format!("{parent}/{name}") }
}
fn push_seg(buf: &mut String, seg: &str) {
  if !buf.is_empty() {
    buf.push('/');
  }
  buf.push_str(seg);
}
fn pop_seg(buf: &mut String) {
  match buf.rfind('/') {
    Some(pos) => buf.truncate(pos),
    None => buf.clear(),
  }
}

fn apply_seg(buf: &mut String, seg: &str) {
  if seg == ".." {
    pop_seg(buf);
  } else {
    push_seg(buf, seg);
  }
}

enum PendingEvents {
  One((String, bool, WatchEventKind)),
  Many(Vec<(String, bool, WatchEventKind)>),
}
impl PendingEvents {
  fn is_empty(&self) -> bool {
    matches!(self, Self::Many(v) if v.is_empty())
  }
  fn as_slice(&self) -> &[(String, bool, WatchEventKind)] {
    match self {
      Self::One(ev) => std::slice::from_ref(ev),
      Self::Many(v) => v.as_slice(),
    }
  }
}
struct PendingBatch {
  root: String,
  events: PendingEvents,
}
#[inline]
fn pending_one(hw: bool, root: &str, key: &str, is_dir: bool, kind: WatchEventKind) -> Option<PendingBatch> {
  hw.then(|| PendingBatch { root: root.to_owned(), events: PendingEvents::One((key.to_owned(), is_dir, kind)) })
}

fn format_version(v: u64) -> String {
  let mut buf = [0u8; 20];
  let digits = cordis_integrity::ascii::fmt_u64(v, &mut buf);
  let mut out = String::with_capacity(1 + digits.len());
  out.push('v');
  if let Ok(s) = std::str::from_utf8(digits) {
    out.push_str(s);
  }
  out
}
fn matches_version(v: u64, expected: &str) -> bool {
  expected.strip_prefix('v').and_then(|s| s.parse::<u64>().ok()) == Some(v)
}
fn check_file_target(trail: bool, is_root: bool, has_im: bool, url: &Url) -> FsResult<()> {
  ensure(!trail && !is_root, || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, url, "is a directory"))
}
fn check_virtual_root<T>(st: &State, root: &str, is_root: bool, on_virtual_root: Option<fn() -> T>) -> Option<T> {
  (is_root && st.get_root(root).is_none()).then_some(on_virtual_root).flatten().map(|vr| vr())
}

struct FileNode {
  data: Arc<Vec<u8>>,
  version: u64,
  mtime: i64,
  atime: i64,
  birthtime: i64,
  mode: u32,
}
impl FileNode {
  fn stats(&self) -> Stats {
    Stats {
      entry_type: EntryType::File,
      size: self.data.len() as u64,
      mtime_ms: self.mtime,
      atime_ms: Some(self.atime),
      birthtime_ms: Some(self.birthtime),
      mode: Some(self.mode),
      version: Some(format_version(self.version)),
      dev: None,
      ino: None,
    }
  }
}

enum EntryKind {
  Dir,
  File(Arc<RwLock<FileNode>>),
  Symlink(String),
}
struct Entry {
  kind: EntryKind,
  mtime: i64,
  atime: i64,
  birthtime: i64,
  mode: u32,
}
impl Entry {
  fn dir(now: i64) -> Self {
    Self { kind: EntryKind::Dir, mtime: now, atime: now, birthtime: now, mode: 0o755 }
  }
  fn file(data: Vec<u8>, now: i64, mode: u32, version: u64) -> Self {
    Self::file_arc(Arc::new(data), now, now, now, mode, version)
  }
  fn file_arc(data: Arc<Vec<u8>>, mtime: i64, atime: i64, birthtime: i64, mode: u32, version: u64) -> Self {
    Self { kind: EntryKind::File(Arc::new(RwLock::new(FileNode { data, version, mtime, atime, birthtime, mode }))), mtime, atime, birthtime, mode }
  }
  fn file_node(&self) -> Option<&Arc<RwLock<FileNode>>> {
    match &self.kind {
      EntryKind::File(n) => Some(n),
      _ => None,
    }
  }
  fn is_dir(&self) -> bool {
    matches!(self.kind, EntryKind::Dir)
  }
  fn is_symlink(&self) -> bool {
    matches!(self.kind, EntryKind::Symlink(_))
  }
  fn entry_type(&self) -> EntryType {
    match &self.kind {
      EntryKind::Dir => EntryType::Directory,
      EntryKind::File(_) => EntryType::File,
      EntryKind::Symlink(_) => EntryType::Symlink,
    }
  }
  fn stats(&self) -> Stats {
    match &self.kind {
      EntryKind::File(node) => read(node).stats(),
      _ => Stats {
        entry_type: self.entry_type(),
        size: 0,
        mtime_ms: self.mtime,
        atime_ms: Some(self.atime),
        birthtime_ms: Some(self.birthtime),
        mode: Some(self.mode),
        version: None,
        dev: None,
        ino: None,
      },
    }
  }
}

struct Sub {
  watcher: Weak<Watcher>,
  filter: Option<CompiledWatchFilter>,
}
struct RootWatchers {
  base_url: Url,
  by_prefix: FastHashMap<String, FastHashMap<u64, Sub>>,
  non_root_prefixes: usize,
}
#[derive(Default)]
struct WatcherRegistry {
  next_sub: u64,
  roots: FastHashMap<String, RootWatchers>,
}
#[derive(Default)]
struct WatchHub {
  active: AtomicUsize,
  registry: RwLock<WatcherRegistry>,
}
impl WatchHub {
  fn has_any(&self) -> bool {
    self.active.load(Ordering::Acquire) > 0
  }
  fn register(&self, root: String, prefix: String, sub: Sub) -> FsResult<u64> {
    let base_url = Url::parse(&root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
    let mut reg = write(&self.registry);
    let id = reg.next_sub;
    reg.next_sub += 1;
    let rw = reg.roots.entry(root).or_insert_with(|| RootWatchers { base_url, by_prefix: FastHashMap::default(), non_root_prefixes: 0 });
    let is_non_root = !prefix.is_empty();
    let subs = rw.by_prefix.entry(prefix).or_insert_with(|| {
      if is_non_root {
        rw.non_root_prefixes += 1;
      }
      FastHashMap::default()
    });
    subs.insert(id, sub);
    self.active.fetch_add(1, Ordering::Release);
    Ok(id)
  }
  fn remove_sub(&self, rw: &mut RootWatchers, prefix: &str, id: u64) {
    if let Some(subs) = rw.by_prefix.get_mut(prefix) {
      if subs.remove(&id).is_some() {
        self.active.fetch_sub(1, Ordering::AcqRel);
      }
      if subs.is_empty() {
        rw.by_prefix.remove(prefix);
        if !prefix.is_empty() {
          rw.non_root_prefixes = rw.non_root_prefixes.saturating_sub(1);
        }
      }
    }
  }
  fn remove_subs(&self, root: &str, items: impl IntoIterator<Item = (impl AsRef<str>, u64)>) {
    let mut reg = write(&self.registry);
    if let Some(rw) = reg.roots.get_mut(root) {
      for (prefix, id) in items {
        self.remove_sub(rw, prefix.as_ref(), id);
      }
      if rw.by_prefix.is_empty() {
        reg.roots.remove(root);
      }
    }
  }
  fn unregister(&self, root: &str, prefix: &str, id: u64) {
    self.remove_subs(root, [(prefix, id)]);
  }
  fn dispatch(&self, batch: PendingBatch) {
    if batch.events.is_empty() || !self.has_any() {
      return;
    }
    let mut notes: Vec<(Arc<Watcher>, WatchEvent)> = Vec::new();
    let mut dead: Vec<(String, u64)> = Vec::new();
    {
      let reg = read(&self.registry);
      let Some(rw) = reg.roots.get(&batch.root) else { return };
      for (key, is_dir, kind) in batch.events.as_slice() {
        let mut url_cache: Option<Url> = None;
        let mut visit_prefix = |pre: &str| {
          let Some(subs) = rw.by_prefix.get(pre) else { return };
          let rel = if pre.is_empty() {
            key.as_str()
          } else if pre.len() == key.len() {
            ""
          } else {
            &key[pre.len() + 1..]
          };
          for (&id, sub) in subs {
            let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
              dead.push((pre.to_owned(), id));
              continue;
            };
            if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, kind.is_dir())) {
              let url = url_cache.get_or_insert_with(|| key_to_url_from_base(&rw.base_url, key, *is_dir)).clone();
              notes.push((w, WatchEvent { url, kind: *kind }));
            }
          }
        };
        visit_prefix("");
        if rw.non_root_prefixes > 0 {
          for (i, _) in key.match_indices('/') {
            visit_prefix(&key[..i]);
          }
          if !key.is_empty() {
            visit_prefix(key.as_str());
          }
        }
      }
    }
    if !dead.is_empty() {
      self.remove_subs(&batch.root, dead);
    }
    for (w, ev) in notes {
      w.emit_event(ev);
    }
  }
}
struct Loc {
  root: String,
  segs: Vec<String>,
  trail: bool,
  url: Url,
}
impl Loc {
  fn key(&self) -> String {
    self.segs.join("/")
  }
  fn check_file(&self, has_im: bool) -> FsResult<()> {
    check_file_target(self.trail, self.segs.is_empty(), has_im, &self.url)
  }
}

#[derive(Default)]
struct RootStore {
  entries: FastHashMap<String, Entry>,
  children: FastHashMap<String, FastHashMap<String, EntryType>>,
  symlink_count: usize,
  has_root: bool,
}
impl RootStore {
  #[inline]
  fn ensure_root(&mut self, now: i64) {
    if !self.has_root {
      self.entries.entry(String::new()).or_insert_with(|| Entry::dir(now));
      self.has_root = true;
    }
  }
  fn get(&self, key: &str) -> Option<&Entry> {
    self.entries.get(key)
  }
  fn get_mut(&mut self, key: &str) -> Option<&mut Entry> {
    self.entries.get_mut(key)
  }
  fn contains_key(&self, key: &str) -> bool {
    self.entries.contains_key(key)
  }
  fn can_fast_write(&self, key: &str) -> bool {
    self.symlink_count == 0 && (self.contains_key(key) || self.get(split_parent_name(key).0).is_some_and(Entry::is_dir))
  }
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let et = entry.entry_type();
    let new_sym = et == EntryType::Symlink;
    let prev = self.entries.insert(key.clone(), entry);
    if new_sym {
      self.symlink_count += 1;
    }
    if prev.as_ref().is_some_and(Entry::is_symlink) {
      self.symlink_count = self.symlink_count.saturating_sub(1);
    }
    if !key.is_empty() && prev.as_ref().is_none_or(|p| p.entry_type() != et) {
      let (parent, name) = split_parent_name(&key);
      if let Some(map) = self.children.get_mut(parent) {
        map.insert(name.to_owned(), et);
      } else {
        let mut map = FastHashMap::default();
        map.insert(name.to_owned(), et);
        self.children.insert(parent.to_owned(), map);
      }
    }
    prev
  }
  fn remove(&mut self, key: &str) -> Option<Entry> {
    let prev = self.entries.remove(key)?;
    if prev.is_symlink() {
      self.symlink_count = self.symlink_count.saturating_sub(1);
    }
    if !key.is_empty() {
      let (parent, name) = split_parent_name(key);
      if let Some(map) = self.children.get_mut(parent) {
        map.remove(name);
        if map.is_empty() {
          self.children.remove(parent);
        }
      }
    }
    if prev.is_dir() {
      self.children.remove(key);
    }
    Some(prev)
  }
  fn touch_parent(&mut self, key: &str, now: i64) {
    let parent = key.rsplit_once('/').map_or("", |(p, _)| p);
    if let Some(p) = self.entries.get_mut(parent) {
      p.mtime = now;
    }
  }
  fn has_children(&self, key: &str) -> bool {
    self.children.get(key).is_some_and(|s| !s.is_empty())
  }
  fn direct_children(&self, key: &str) -> Vec<DirEntry> {
    self.children.get(key).map_or_else(Vec::new, |names| names.iter().map(|(name, &entry_type)| DirEntry { name: name.clone(), entry_type }).collect())
  }
  fn collect_subtree_keys(&self, root_key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue = VecDeque::from([root_key.to_owned()]);
    while let Some(k) = queue.pop_front() {
      if let Some(names) = self.children.get(&k) {
        for name in names.keys() {
          queue.push_back(join_key(&k, name));
        }
      }
      out.push(k);
    }
    out
  }
}

#[derive(Default)]
struct State {
  roots: FastHashMap<String, RootStore>,
  next_ver: Arc<AtomicU64>,
}
impl State {
  fn next_version(&self) -> u64 {
    self.next_ver.fetch_add(1, Ordering::Relaxed) + 1
  }
  #[inline]
  fn get_root(&self, root: &str) -> Option<&RootStore> {
    self.roots.get(root)
  }
  #[inline]
  fn get_root_mut(&mut self, root: &str) -> Option<&mut RootStore> {
    self.roots.get_mut(root)
  }
  fn entry(&self, root: &str, key: &str) -> Option<&Entry> {
    self.get_root(root).and_then(|m| m.get(key))
  }
  fn entry_mut(&mut self, root: &str, key: &str) -> Option<&mut Entry> {
    self.get_root_mut(root).and_then(|m| m.get_mut(key))
  }
  fn entry_if(&self, root: &str, key: &str, exists: bool) -> Option<&Entry> {
    exists.then(|| self.entry(root, key)).flatten()
  }
  fn require_entry(&self, root: &str, key: &str, exists: bool, url: &Url) -> FsResult<&Entry> {
    self.entry_if(root, key, exists).ok_or_else(|| err(FsErrorCode::NotFound, url))
  }
  #[inline]
  fn mutate_file<T>(&mut self, root: &str, key: &str, url: &Url, f: impl FnOnce(&mut Arc<Vec<u8>>) -> FsResult<T>) -> FsResult<T> {
    let entry = self.entry(root, key).ok_or_else(|| err(FsErrorCode::NotFound, url))?;
    let node = entry.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, url))?;
    let mut guard = write(node);
    let out = f(&mut guard.data)?;
    guard.mtime = now_millis();
    guard.version = self.next_version();
    Ok(out)
  }
  fn root_mut(&mut self, root: &str, now: i64) -> &mut RootStore {
    if !self.roots.contains_key(root) {
      self.roots.insert(root.to_owned(), RootStore::default());
    }
    let store = self.roots.get_mut(root).expect("root inserted");
    store.ensure_root(now);
    store
  }
  fn resolve(&self, root: &str, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool)) -> FsResult<(String, bool)> {
    let Some(map) = self.get_root(root) else {
      if segs.is_empty() {
        return Ok((String::new(), false));
      }
      return if deep_miss || (allow_miss && segs.len() == 1) { Ok((segs.join("/"), false)) } else { Err(err(FsErrorCode::NotFound, url)) };
    };
    if segs.is_empty() {
      return Ok((String::new(), map.contains_key("")));
    }
    let cap: usize = segs.iter().map(|s| s.len() + 1).sum();
    let mut cur = String::with_capacity(cap);
    let mut idx = 0usize;
    let mut queue: Option<VecDeque<String>> = None;
    let mut links = 0usize;
    loop {
      let seg: Cow<'_, str> = if let Some(s) = queue.as_mut().and_then(VecDeque::pop_front) {
        Cow::Owned(s)
      } else if idx < segs.len() {
        let s = &segs[idx];
        idx += 1;
        Cow::Borrowed(s)
      } else {
        break;
      };
      let is_last = idx == segs.len() && queue.as_ref().is_none_or(VecDeque::is_empty);
      if seg.as_ref() == ".." {
        pop_seg(&mut cur);
        continue;
      }
      let prev_len = cur.len();
      push_seg(&mut cur, &seg);
      match map.get(&cur) {
        Some(Entry { kind: EntryKind::Symlink(target), .. }) if !is_last || follow_leaf => {
          ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
          links += 1;
          if target.starts_with('/') {
            cur.clear();
          } else {
            cur.truncate(prev_len);
          }
          let q = queue.get_or_insert_with(VecDeque::new);
          for p in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
            q.push_front(p.to_owned());
          }
        }
        Some(e) if !is_last && !e.is_dir() => return Err(err(FsErrorCode::NotADirectory, url)),
        Some(_) => {}
        None if is_last && allow_miss => return Ok((cur, false)),
        None if deep_miss => {
          for r in queue.into_iter().flatten() {
            apply_seg(&mut cur, &r);
          }
          for r in &segs[idx..] {
            apply_seg(&mut cur, r);
          }
          return Ok((cur, false));
        }
        None => return Err(err(FsErrorCode::NotFound, url)),
      }
    }
    let exists = map.contains_key(&cur);
    Ok((cur, exists))
  }
}

fn key_to_url_from_base(base: &Url, key: &str, trail: bool) -> Url {
  let mut out = base.clone();
  if key.is_empty() {
    if trail {
      ensure_trailing_slash(&mut out);
    }
    return out;
  }
  let mut p = String::with_capacity(1 + key.len() + usize::from(trail));
  p.push('/');
  push_encoded_path(&mut p, key);
  if trail && !p.ends_with('/') {
    p.push('/');
  }
  out.set_path(&p);
  out
}
fn key_to_url(root: &str, key: &str, trail: bool) -> FsResult<Url> {
  let base = Url::parse(root).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
  Ok(key_to_url_from_base(&base, key, trail))
}
fn is_clean_path_slice(s: &str) -> bool {
  let b = s.as_bytes();
  if b.is_empty() {
    return true;
  }
  let mut i = 0;
  let mut seg_start = 0;
  while i < b.len() {
    match b[i] {
      b'%' => return false,
      b'/' => {
        let seg = &b[seg_start..i];
        if seg.is_empty() || seg == b"." || seg == b".." {
          return false;
        }
        seg_start = i + 1;
      }
      _ => {}
    }
    i += 1;
  }
  let seg = &b[seg_start..];
  !(seg.is_empty() || seg == b"." || seg == b"..")
}
fn fast_root(url: &Url) -> Cow<'_, str> {
  let s = url.as_str();
  let scheme = url.scheme();
  let host = url.host_str().unwrap_or("");
  if url.username().is_empty() && url.password().is_none() && url.port().is_none() {
    let prefix_len = scheme.len() + 3 + host.len() + 1;
    if s.len() >= prefix_len && s.as_bytes()[scheme.len()..].starts_with(b"://") && s.as_bytes()[prefix_len - 1] == b'/' && &s[scheme.len() + 3..prefix_len - 1] == host {
      return Cow::Borrowed(&s[..prefix_len]);
    }
  }
  Cow::Owned(format!("{scheme}://{host}/"))
}
fn fast_key(url: &Url) -> Option<(&str, bool)> {
  let path = url.path();
  let trail = path.len() > 1 && path.ends_with('/');
  let trimmed = path.strip_prefix('/').unwrap_or(path);
  let trimmed = if trail { &trimmed[..trimmed.len() - 1] } else { trimmed };
  is_clean_path_slice(trimmed).then_some((trimmed, trail))
}
fn locate(url: Url) -> FsResult<Loc> {
  let (root, path) = (format!("{}://{}/", url.scheme(), url.host_str().unwrap_or("")), url.path());
  let (trail, mut segs) = (path.len() > 1 && path.ends_with('/'), Vec::new());
  for raw in path.split('/').filter(|s| !s.is_empty()) {
    let dec = percent_decode_segment(raw, &url)?;
    ensure(!matches!(dec.as_str(), "." | "..") && !dec.contains('/'), || FsError::invalid_path(Some(url.clone()), "dot or slash segment disallowed"))?;
    segs.push(dec);
  }
  Ok(Loc { root, segs, trail, url })
}

struct MemoryFileHandle {
  state: Arc<RwLock<State>>,
  watchers: Arc<WatchHub>,
  next_ver: Arc<AtomicU64>,
  node: Arc<RwLock<FileNode>>,
  root: String,
  key: String,
  url: Url,
  max_file_bytes: u64,
  can_read: bool,
  can_write: bool,
  append: bool,
  closed: AtomicBool,
}
impl MemoryFileHandle {
  fn check_open(&self) -> FsResult<()> {
    ensure(!self.closed.load(Ordering::Acquire), || inv_path(&self.url, "file handle is closed"))
  }
  fn check_read(&self) -> FsResult<()> {
    self.check_open()?;
    ensure(self.can_read, || fserr(FsErrorCode::PermissionDenied, &self.url, "file handle not opened for reading"))
  }
  fn check_write(&self) -> FsResult<()> {
    self.check_open()?;
    ensure(self.can_write, || fserr(FsErrorCode::PermissionDenied, &self.url, "file handle not opened for writing"))
  }
  fn emit_modify_if_linked(&self) {
    if !self.watchers.has_any() {
      return;
    }
    let linked = read(&self.state).entry(&self.root, &self.key).and_then(Entry::file_node).is_some_and(|n| Arc::ptr_eq(n, &self.node));
    if linked && let Some(batch) = pending_one(true, &self.root, &self.key, false, WatchEventKind::Modify) {
      self.watchers.dispatch(batch);
    }
  }
  fn mutate_node<T>(&self, f: impl FnOnce(&mut Arc<Vec<u8>>) -> FsResult<T>) -> FsResult<T> {
    self.check_write()?;
    let out = {
      let mut guard = write(&self.node);
      let out = f(&mut guard.data)?;
      guard.mtime = now_millis();
      guard.version = self.next_ver.fetch_add(1, Ordering::Relaxed) + 1;
      out
    };
    self.emit_modify_if_linked();
    Ok(out)
  }
}
impl FileHandle for MemoryFileHandle {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    ready_fut((|| {
      self.check_read()?;
      if len == 0 {
        return Ok(Vec::new());
      }
      let guard = read(&self.node);
      if offset >= guard.data.len() as u64 {
        return Ok(Vec::new());
      }
      let start = offset as usize;
      let end = start.saturating_add(len.min(MAX_READ_AT_LEN)).min(guard.data.len());
      Ok(guard.data[start..end].to_vec())
    })())
  }
  fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
    if data.is_empty() {
      return ready_fut(self.check_write().map(|()| 0));
    }
    ready_fut(self.mutate_node(|buf| {
      let n = data.len();
      let start_u64 = if self.append { buf.len() as u64 } else { offset };
      let end_u64 = start_u64.checked_add(n as u64).ok_or_else(|| size_limit_err(u64::MAX, self.max_file_bytes, &self.url))?;
      ensure(end_u64 <= self.max_file_bytes, || size_limit_err(end_u64, self.max_file_bytes, &self.url))?;
      let end = usize::try_from(end_u64).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "write offset overflow"))?;
      let vec = Arc::make_mut(buf);
      if self.append {
        vec.extend_from_slice(&data);
      } else {
        let start = start_u64 as usize;
        if end > vec.len() {
          vec.resize(end, 0);
        }
        vec[start..end].copy_from_slice(&data);
      }
      Ok(n)
    }))
  }
  fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_node(|data| {
      ensure(len <= self.max_file_bytes, || size_limit_err(len, self.max_file_bytes, &self.url))?;
      let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "truncate length overflow"))?;
      Arc::make_mut(data).resize(new_len, 0);
      Ok(())
    }))
  }
  fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut((|| {
      self.check_open()?;
      Ok(read(&self.node).stats())
    })())
  }
  fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.check_open())
  }
  fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.check_open())
  }
  fn close(&self) -> BoxFuture<'_, FsResult<()>> {
    self.closed.store(true, Ordering::Release);
    ready_fut(Ok(()))
  }
}

pub struct MemoryFs {
  state: Arc<RwLock<State>>,
  watchers: Arc<WatchHub>,
  max_file_bytes: u64,
}
impl Default for MemoryFs {
  fn default() -> Self {
    Self::new()
  }
}
impl MemoryFs {
  pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
  pub const FULL_CAPABILITIES: Capabilities = Capabilities {
    range: Some(RangeCapability::Signed),
    atomic: true,
    exclusive: true,
    conditional: ConditionalCapabilities { stat: true, read: true, write: true },
    append: true,
    local_confinement: false,
  };
  pub fn new() -> Self {
    Self::with_max_file_bytes(Self::DEFAULT_MAX_FILE_BYTES)
  }
  pub fn with_max_file_bytes(max_file_bytes: u64) -> Self {
    Self { state: Arc::new(RwLock::new(State::default())), watchers: Arc::new(WatchHub::default()), max_file_bytes }
  }
  pub fn max_file_bytes(&self) -> u64 {
    self.max_file_bytes
  }
  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = if mount_prefix.is_empty() {
      Url::parse("memory:///").map_err(|e| FsError::invalid_path(None, e.to_string()))?
    } else if let Some(sc) = mount_prefix.strip_suffix(':') {
      Url::parse(&format!("{sc}:///")).map_err(|e| FsError::invalid_path(None, e.to_string()))?
    } else {
      let mut u = Url::parse(mount_prefix).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
      crate::assert_location(&u)?;
      ensure_trailing_slash(&mut u);
      u
    };
    fn visit(st: &mut State, now: i64, max_file_bytes: u64, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) {
          let u = Url::parse(k).map_err(|e| FsError::invalid_path(None, e.to_string()))?;
          crate::assert_location(&u)?;
          u
        } else {
          resolve_path(k.as_str(), Some(base))?
        };
        let loc = locate(url)?;
        if let MemoryTree::File(data) = v {
          loc.check_file(false)?;
          let len = data.len() as u64;
          ensure(len <= max_file_bytes, || size_limit_err(len, max_file_bytes, &loc.url))?;
        }
        let is_file = matches!(v, MemoryTree::File(_));
        let dir_depth = loc.segs.len() - usize::from(is_file);
        let mut cur = String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum());
        {
          let store = st.root_mut(&loc.root, now);
          for seg in &loc.segs[..dir_depth] {
            push_seg(&mut cur, seg);
            match store.get(&cur) {
              Some(e) if e.is_dir() => {}
              Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
              None => {
                store.touch_parent(&cur, now);
                store.insert(cur.clone(), Entry::dir(now));
              }
            }
          }
        }
        match v {
          MemoryTree::File(data) => {
            push_seg(&mut cur, &loc.segs[dir_depth]);
            if st.entry(&loc.root, &cur).is_some_and(Entry::is_dir) {
              return Err(err(FsErrorCode::IsADirectory, &loc.url));
            }
            let ver = st.next_version();
            let store = st.root_mut(&loc.root, now);
            store.touch_parent(&cur, now);
            store.insert(cur, Entry::file(data.clone(), now, 0o644, ver));
          }
          MemoryTree::Dir(children) => {
            let mut sub = loc.url;
            ensure_trailing_slash(&mut sub);
            visit(st, now, max_file_bytes, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    visit(&mut write(&self.state), now_millis(), self.max_file_bytes, tree, &base)
  }
  fn with_write<T>(&self, f: impl FnOnce(&mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> FsResult<T> {
    with_write_lock(&self.state, &self.watchers, f)
  }
  fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.state))))
  }
  fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| self.with_write(|st, hw| f(loc, st, hw))))
  }
  fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut i64, &mut i64, &mut u32)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
      let next_ver = Arc::clone(&st.next_ver);
      let entry = st.entry_mut(&loc.root, &key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = entry.is_dir();
      ensure(!(loc.trail && !is_dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      if let EntryKind::File(node) = &entry.kind {
        let mut guard = write(node);
        let n = &mut *guard;
        f(&mut n.mtime, &mut n.atime, &mut n.mode);
        n.version = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
      } else {
        f(&mut entry.mtime, &mut entry.atime, &mut entry.mode);
      }
      Ok(((), if is_dir { None } else { pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify) }))
    })
  }
  fn read_lookup<T>(
    &self, url: Url, follow: bool, has_im: bool, file_only: bool, on_virtual_root: Option<fn() -> T>, f: impl FnOnce(&RootStore, &str, &Entry, bool, &Url) -> FsResult<T>,
  ) -> FsResult<T> {
    if let Some((key, trail)) = fast_key(&url) {
      if file_only {
        check_file_target(trail, key.is_empty(), has_im, &url)?;
      }
      let root = fast_root(&url);
      let st = read(&self.state);
      if let Some(vr) = check_virtual_root(&st, root.as_ref(), key.is_empty(), on_virtual_root) {
        return Ok(vr);
      }
      if let Some(store) = st.get_root(root.as_ref())
        && store.symlink_count == 0
        && let Some(entry) = store.get(key)
      {
        return f(store, key, entry, trail, &url);
      }
    }
    let loc = locate(url)?;
    if file_only {
      loc.check_file(has_im)?;
    }
    let st = read(&self.state);
    if let Some(vr) = check_virtual_root(&st, &loc.root, loc.segs.is_empty(), on_virtual_root) {
      return Ok(vr);
    }
    let mode = if follow || loc.trail { FOLLOW } else { NO_FOLLOW };
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
    let miss_code = if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound };
    let store = st.get_root(&loc.root).ok_or_else(|| fserr(miss_code, &loc.url, "not found"))?;
    let entry = exists.then(|| store.get(&key)).flatten().ok_or_else(|| fserr(miss_code, &loc.url, "not found"))?;
    f(store, &key, entry, loc.trail, &loc.url)
  }
  #[inline]
  fn write_in_store(
    store: &mut RootStore, next_ver: &AtomicU64, (root, key, url): (&str, &str, &Url), incoming: &mut Option<Vec<u8>>, opts: &WriteOptions, (max_bytes, now, hw): (u64, i64, bool),
  ) -> FsResult<(WriteResult, Option<PendingBatch>)> {
    let (res, kind) = if let Some(entry) = store.entries.get_mut(key) {
      let node = entry.file_node().ok_or_else(|| {
        if opts.if_match.is_some() {
          ver_mismatch(url)
        } else if opts.exclusive {
          err(FsErrorCode::AlreadyExists, url)
        } else {
          err(FsErrorCode::IsADirectory, url)
        }
      })?;
      if opts.atomic && !opts.append {
        let prev_mode = {
          let guard = read(node);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(guard.version, exp)), || ver_mismatch(url))?;
          ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
          guard.mode
        };
        let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
        let mode = opts.mode.unwrap_or(prev_mode) & 0o7777;
        *entry = Entry::file(incoming.take().unwrap_or_default(), now, mode, ver);
        store.touch_parent(key, now);
        (WriteResult { version: Some(format_version(ver)) }, WatchEventKind::Modify)
      } else {
        let ver = {
          let mut guard = write(node);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(guard.version, exp)), || ver_mismatch(url))?;
          ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
          let inc = incoming.take().unwrap_or_default();
          if opts.append {
            let new_len = (guard.data.len() as u64).saturating_add(inc.len() as u64);
            ensure(new_len <= max_bytes, || size_limit_err(new_len, max_bytes, url))?;
            Arc::make_mut(&mut guard.data).extend_from_slice(&inc);
          } else {
            guard.data = Arc::new(inc);
          }
          let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
          guard.mtime = now;
          if let Some(m) = opts.mode {
            guard.mode = m & 0o7777;
          }
          guard.version = ver;
          ver
        };
        store.touch_parent(key, now);
        (WriteResult { version: Some(format_version(ver)) }, WatchEventKind::Modify)
      }
    } else {
      ensure(opts.if_match.is_none(), || ver_mismatch(url))?;
      let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
      let mode = opts.mode.unwrap_or(0o644) & 0o7777;
      store.touch_parent(key, now);
      store.insert(key.to_owned(), Entry::file(incoming.take().unwrap_or_default(), now, mode, ver));
      (WriteResult { version: Some(format_version(ver)) }, WatchEventKind::Create)
    };
    Ok((res, pending_one(hw, root, key, false, kind)))
  }
  #[inline]
  fn try_fast_root_write(&self, url: &Url, f: impl FnOnce(&mut RootStore, &str, &str, bool, bool) -> FsResult<(bool, Option<PendingBatch>)>) -> Option<FsResult<()>> {
    let (key, trail) = fast_key(url)?;
    if key.is_empty() {
      return None;
    }
    let root = fast_root(url);
    match self.with_write(|st, hw| {
      let Some(store) = st.get_root_mut(root.as_ref()).filter(|s| s.symlink_count == 0) else {
        return Ok((false, None));
      };
      f(store, root.as_ref(), key, trail, hw)
    }) {
      Ok(true) => Some(Ok(())),
      Err(e) => Some(Err(e)),
      Ok(false) => None,
    }
  }
  fn apply_write(&self, url: Url, incoming: Vec<u8>, opts: WriteOptions) -> FsResult<WriteResult> {
    let mut incoming = Some(incoming);
    let has_im = opts.if_match.is_some();
    let max_bytes = self.max_file_bytes;
    if let Some((key, trail)) = fast_key(&url) {
      check_file_target(trail, key.is_empty(), has_im, &url)?;
      let root = fast_root(&url);
      let fast = self.with_write(|st, hw| {
        let now = now_millis();
        let Some(store) = st.roots.get_mut(root.as_ref()) else {
          return Ok((None, None));
        };
        if !store.can_fast_write(key) {
          return Ok((None, None));
        }
        store.ensure_root(now);
        let (res, pending) = Self::write_in_store(store, &st.next_ver, (root.as_ref(), key, &url), &mut incoming, &opts, (max_bytes, now, hw))?;
        Ok((Some(res), pending))
      })?;
      if let Some(res) = fast {
        return Ok(res);
      }
    }
    let loc = locate(url)?;
    loc.check_file(has_im)?;
    self.with_write(|st, hw| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS }).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      Self::write_in_store(store, &st.next_ver, (&loc.root, &key, &loc.url), &mut incoming, &opts, (max_bytes, now, hw))
    })
  }
  fn resolve_and_stat_one(st: &State, url: &Url, follow: bool) -> FsResult<crate::ResolveAndStatResult> {
    let fl = follow || crate::path::is_trailing_dir(url);
    if let Some((key, trail)) = fast_key(url) {
      let root = fast_root(url);
      if key.is_empty() && st.get_root(root.as_ref()).is_none() {
        return Ok(crate::ResolveAndStatResult { url: url.clone(), stats: virtual_root_stats() });
      }
      if let Some(store) = st.get_root(root.as_ref())
        && store.symlink_count == 0
        && let Some(entry) = store.get(key)
      {
        ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, url))?;
        return Ok(crate::ResolveAndStatResult { url: url.clone(), stats: entry.stats() });
      }
    }
    let loc = locate(url.clone())?;
    if loc.segs.is_empty() && st.get_root(&loc.root).is_none() {
      return Ok(crate::ResolveAndStatResult { url: key_to_url(&loc.root, "", loc.trail)?, stats: virtual_root_stats() });
    }
    let (key, exists) = if fl {
      st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?
    } else if let Some((leaf, par)) = loc.segs.split_last() {
      let (pkey, pok) = st.resolve(&loc.root, par, &loc.url, FOLLOW)?;
      ensure(pok, || err(FsErrorCode::NotFound, &loc.url))?;
      let full = join_key(&pkey, leaf);
      let ex = st.entry(&loc.root, &full).is_some();
      (full, ex)
    } else {
      st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?
    };
    let entry = st.require_entry(&loc.root, &key, exists, &loc.url)?;
    ensure(!(loc.trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
    Ok(crate::ResolveAndStatResult { url: key_to_url(&loc.root, &key, loc.trail)?, stats: entry.stats() })
  }
}

impl FsProvider for MemoryFs {
  fn capabilities(&self) -> Capabilities {
    Self::FULL_CAPABILITIES
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { hard_link: false, ..SupportedOps::ALL }
  }
  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    if url.path().starts_with('/')
      && url.query().is_none()
      && url.fragment().is_none()
      && let Some((key, _)) = fast_key(url)
    {
      let root = fast_root(url);
      let st = read(&self.state);
      match st.get_root(root.as_ref()) {
        None => return Some(Ok(url.clone())),
        Some(store) if (key.is_empty() && store.symlink_count == 0) || store.can_fast_write(key) => {
          return Some(Ok(url.clone()));
        }
        _ => {}
      }
    }
    Some(locate(url.clone()).and_then(|loc| {
      let st = read(&self.state);
      let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
      key_to_url(&loc.root, &key, loc.trail)
    }))
  }
  fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.read_op(url, |loc, st| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW_MISS)?;
      ensure(!(loc.trail && !key.is_empty() && exists && !st.entry(&loc.root, &key).is_some_and(Entry::is_dir)), || err(FsErrorCode::NotADirectory, &loc.url))?;
      Ok(RealpathResult { url: key_to_url(&loc.root, &key, loc.trail)? })
    })
  }
  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    let (loc, filter) = (locate(watcher.url().clone())?, watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?);
    let (prefix, root, watchers) = (loc.key(), loc.root, Arc::clone(&self.watchers));
    let id = watchers.register(root.clone(), prefix.clone(), Sub { watcher: Arc::downgrade(&watcher), filter })?;
    watcher.emit_ready();
    Ok(Box::new(move || watchers.unregister(&root, &prefix, id)))
  }
  fn read_bytes(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    ready_fut(self.read_lookup(url, true, false, true, None, |_, _, entry, _, u| match &entry.kind {
      EntryKind::File(node) => Ok((*read(node).data).clone()),
      _ => Err(fserr(FsErrorCode::IsADirectory, u, "is a directory")),
    }))
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    let has_im = opts.if_match.is_some();
    ready_fut(
      self
        .read_lookup(url, true, has_im, true, None, |_, _, entry, _, u| {
          let EntryKind::File(node) = &entry.kind else {
            return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, u, "is a directory"));
          };
          let guard = read(node);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(guard.version, exp)), || ver_mismatch(u))?;
          let (from, to) = clamp_range(opts.start, opts.end, guard.data.len() as u64);
          Ok((guard.data[from as usize..to as usize].to_vec(), guard.version))
        })
        .map(|(bytes, ver)| ReadResult { stream: bytes_stream(bytes), version: Some(format_version(ver)) }),
    )
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    ready_fut((|| {
      let len = data.len() as u64;
      ensure(len <= self.max_file_bytes, || size_limit_err(len, self.max_file_bytes, &url))?;
      self.apply_write(url, data, opts)
    })())
  }
  fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    Box::pin(async move {
      let incoming = collect_stream_bounded(body, self.max_file_bytes, &url).await?;
      self.apply_write(url, incoming, opts)
    })
  }
  fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.copy_with(src, dest, CopyOptions::default(), ctx)
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      sl.check_file(false)?;
      dl.check_file(false)?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, FOLLOW)?;
      let EntryKind::File(src_node) = &st.require_entry(&sl.root, &s_key, s_ok, &sl.url)?.kind else {
        return Err(err(FsErrorCode::IsADirectory, &sl.url));
      };
      let (data, mode, src_mtime, src_atime, len) = {
        let g = read(src_node);
        (Arc::clone(&g.data), g.mode, g.mtime, g.atime, g.data.len() as u64)
      };
      ensure(len <= self.max_file_bytes, || size_limit_err(len, self.max_file_bytes, &dl.url))?;
      let now = now_millis();
      st.root_mut(&dl.root, now);
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, if opts.force { FOLLOW_MISS } else { NO_FOLLOW_MISS })?;
      ensure(!d_key.is_empty(), || err(FsErrorCode::IsADirectory, &dl.url))?;
      let prev = st.entry_if(&dl.root, &d_key, d_ok);
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
      if !opts.force && prev.is_some() {
        return if opts.error_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, None)) };
      }
      if opts.force && sl.root == dl.root && s_key == d_key {
        return Ok((len, None));
      }
      let created = prev.is_none();
      let ver = st.next_version();
      let store = st.root_mut(&dl.root, now);
      store.touch_parent(&d_key, now);
      let (dst_mtime, dst_atime) = if opts.preserve_timestamps { (src_mtime, src_atime) } else { (now, now) };
      store.insert(d_key.clone(), Entry::file_arc(data, dst_mtime, dst_atime, now, mode, ver));
      Ok((len, pending_one(hw, &dl.root, &d_key, false, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    })
  }
  fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(link, |loc, st, hw| {
      loc.check_file(false)?;
      ensure(!target.is_empty(), || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
      ensure(!key.is_empty(), || err(FsErrorCode::IsADirectory, &loc.url))?;
      ensure(!exists, || err(FsErrorCode::AlreadyExists, &loc.url))?;
      let store = st.root_mut(&loc.root, now);
      store.touch_parent(&key, now);
      store.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), mtime: now, atime: now, birthtime: now, mode: 0o777 });
      Ok(((), pending_one(hw, &loc.root, &key, false, WatchEventKind::Create)))
    })
  }
  fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    self.read_op(url, |loc, st| {
      ensure(!loc.trail, || err(FsErrorCode::NotADirectory, &loc.url))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      match &st.require_entry(&loc.root, &key, exists, &loc.url)?.kind {
        EntryKind::Symlink(t) => Ok(t.clone()),
        _ => Err(FsError::invalid_path(Some(loc.url.clone()), "not a symlink")),
      }
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |_, _, m| *m = mode & 0o7777))
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st, hw| {
      loc.check_file(false)?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
      st.mutate_file(&loc.root, &key, &loc.url, |data| {
        ensure(len <= self.max_file_bytes, || size_limit_err(len, self.max_file_bytes, &loc.url))?;
        let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, &loc.url, "truncate length overflow"))?;
        Arc::make_mut(data).resize(new_len, 0);
        Ok(())
      })?;
      Ok(((), pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |mt, at, _| {
      if let Some(m) = times.modified_ms {
        *mt = m;
      }
      if let Some(a) = times.accessed_ms {
        *at = a;
      }
    }))
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW)?;
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?;
      ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let store = st.get_root(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      let src_dir = s_ok.then(|| store.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
      ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
      if s_key == d_key {
        return Ok(((), None));
      }
      let s_pre = format!("{s_key}/");
      ensure(!d_key.starts_with(&s_pre), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
      if let Some(dn) = d_ok.then(|| store.get(&d_key)).flatten() {
        ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
        ensure(!(dn.is_dir() && store.has_children(&d_key)), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
      }
      let now = now_millis();
      let store = st.get_root_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      store.remove(&d_key);
      let mut keys: Vec<String> = if src_dir { store.collect_subtree_keys(&s_key) } else { vec![s_key.clone()] };
      keys.reverse();
      let mut detached = Vec::with_capacity(keys.len());
      for old_k in keys {
        if let Some(entry) = store.remove(&old_k) {
          let new_k = if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) };
          detached.push((old_k, new_k, entry));
        }
      }
      let (mut removes, mut creates) = if hw { (Vec::with_capacity(detached.len() * 2), Vec::with_capacity(detached.len())) } else { (Vec::new(), Vec::new()) };
      for (old_k, new_k, entry) in detached.into_iter().rev() {
        let is_d = entry.is_dir();
        if hw {
          removes.push((old_k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          let kind = if is_d {
            WatchEventKind::CreateDir
          } else if d_ok && !src_dir {
            WatchEventKind::Modify
          } else {
            WatchEventKind::Create
          };
          creates.push((new_k.clone(), is_d, kind));
        }
        store.insert(new_k, entry);
      }
      removes.extend(creates);
      let pending = hw.then_some(PendingBatch { root: sl.root, events: PendingEvents::Many(removes) });
      store.touch_parent(&s_key, now);
      store.touch_parent(&d_key, now);
      Ok(((), pending))
    })
  }
  fn open(&self, url: Url, opts: OpenOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    if let Err(e) = validate_open_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let has_im = opts.if_match.is_some();
    self.write_op(url, |loc, st, hw| {
      loc.check_file(has_im)?;
      let now = now_millis();
      let allow_create = !has_im && (opts.create || opts.create_new);
      if allow_create {
        st.root_mut(&loc.root, now);
      }
      let mode = match (opts.create_new, allow_create) {
        (true, _) => NO_FOLLOW_MISS,
        (false, true) => FOLLOW_MISS,
        (false, false) => FOLLOW,
      };
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let (node, pending) = if exists {
        ensure(!opts.create_new, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let store = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let entry = store.get(&key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let Some(node) = entry.file_node().map(Arc::clone) else {
          return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"));
        };
        let pending = {
          let mut guard = write(&node);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(guard.version, exp)), || ver_mismatch(&loc.url))?;
          if opts.truncate {
            Arc::make_mut(&mut guard.data).clear();
            guard.mtime = now;
            guard.version = st.next_version();
            pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)
          } else {
            None
          }
        };
        (node, pending)
      } else {
        ensure(!has_im, || ver_mismatch(&loc.url))?;
        ensure(allow_create, || err(FsErrorCode::NotFound, &loc.url))?;
        let ver = st.next_version();
        let file_mode = opts.mode.unwrap_or(0o644) & 0o7777;
        let entry = Entry::file(Vec::new(), now, file_mode, ver);
        let node = Arc::clone(entry.file_node().expect("file entry"));
        let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        store.touch_parent(&key, now);
        store.insert(key.clone(), entry);
        (node, pending_one(hw, &loc.root, &key, false, WatchEventKind::Create))
      };
      let handle = MemoryFileHandle {
        state: Arc::clone(&self.state),
        watchers: Arc::clone(&self.watchers),
        next_ver: Arc::clone(&st.next_ver),
        node,
        root: loc.root,
        key,
        url: loc.url,
        max_file_bytes: self.max_file_bytes,
        can_read: opts.read,
        can_write: opts.write || opts.append,
        append: opts.append,
        closed: AtomicBool::new(false),
      };
      Ok((Box::new(handle) as Box<dyn FileHandle>, pending))
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    if let Some(res) = self.try_fast_root_write(&url, |store, root, key, trail, hw| {
      let Some(entry) = store.get(key) else {
        return Ok((false, None));
      };
      let is_dir = entry.is_dir();
      ensure(!(trail && !is_dir), || err(FsErrorCode::NotADirectory, &url))?;
      if is_dir && recursive {
        return Ok((false, None));
      }
      ensure(!(is_dir && store.has_children(key)), || fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"))?;
      store.remove(key);
      store.touch_parent(key, now_millis());
      Ok((true, pending_one(hw, root, key, is_dir, if is_dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })))
    }) {
      return ready_fut(res);
    }
    self.write_op(url, |loc, st, hw| {
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let store = st.get_root(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let dir = exists.then(|| store.get(&key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
      ensure(!(loc.trail && !dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      ensure(!(dir && !recursive && store.has_children(&key)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
      let now = now_millis();
      let store = st.get_root_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let mut keys: Vec<String> = if dir && recursive { store.collect_subtree_keys(&key) } else { vec![key.clone()] };
      keys.reverse();
      let mut events = if hw { Vec::with_capacity(keys.len()) } else { Vec::new() };
      for k in keys {
        if let Some(e) = store.remove(&k)
          && hw
        {
          let is_d = e.is_dir();
          events.push((k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
        }
      }
      store.touch_parent(&key, now);
      let pending = (hw && !events.is_empty()).then_some(PendingBatch { root: loc.root, events: PendingEvents::Many(events) });
      Ok(((), pending))
    })
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut(self.read_lookup(url, follow, false, false, Some(virtual_root_stats), |_, _, entry, trail, u| {
      ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, u))?;
      Ok(entry.stats())
    }))
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::ResolveAndStatResult>> {
    ready_fut(Self::resolve_and_stat_one(&read(&self.state), &url, follow))
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<crate::ResolveAndStatResult>>> {
    let st = read(&self.state);
    let out = urls.iter().map(|u| Self::resolve_and_stat_one(&st, u, opts.follow)).collect();
    Box::pin(std::future::ready(out))
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    ready_fut(self.read_lookup(url, true, false, false, Some(|| Box::pin(stream::empty()) as DirEntryStream), |store, key, entry, _, u| {
      ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u))?;
      Ok(Box::pin(stream::iter(store.direct_children(key).into_iter().map(Ok))) as DirEntryStream)
    }))
  }
  fn readdir_all(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
    ready_fut(self.read_lookup(url, true, false, false, Some(Vec::new), |store, key, entry, _, u| {
      ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u))?;
      Ok(store.direct_children(key))
    }))
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    if !recursive
      && let Some(res) = self.try_fast_root_write(&url, |store, root, key, _, hw| {
        let now = now_millis();
        store.ensure_root(now);
        ensure(!store.contains_key(key), || err(FsErrorCode::AlreadyExists, &url))?;
        let (parent, _) = split_parent_name(key);
        let Some(p_entry) = store.entries.get_mut(parent) else {
          return Ok((false, None));
        };
        ensure(p_entry.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
        p_entry.mtime = now;
        store.insert(key.to_owned(), Entry::dir(now));
        Ok((true, pending_one(hw, root, key, true, WatchEventKind::CreateDir)))
      })
    {
      return ready_fut(res);
    }
    self.write_op(url, |loc, st, hw| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      if loc.segs.is_empty() {
        return if recursive { Ok(((), None)) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
      }
      let created_key = if !recursive {
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
        ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let store = st.root_mut(&loc.root, now);
        store.touch_parent(&key, now);
        store.insert(key.clone(), Entry::dir(now));
        key
      } else {
        let mut cur = String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum());
        let mut any_new = false;
        for (idx, seg) in loc.segs.iter().enumerate() {
          let is_last = idx + 1 == loc.segs.len();
          push_seg(&mut cur, seg);
          match st.entry(&loc.root, &cur).map(Entry::entry_type) {
            Some(EntryType::Symlink) => {
              let cur_segs: Vec<String> = cur.split('/').map(str::to_owned).collect();
              let (res, ok) = st.resolve(&loc.root, &cur_segs, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
              match st.entry_if(&loc.root, &res, ok) {
                Some(t) if t.is_dir() && is_last => return Ok(((), None)),
                Some(t) if t.is_dir() => cur = res,
                Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
                None => return Err(err(FsErrorCode::AlreadyExists, &loc.url)),
              }
            }
            Some(EntryType::Directory) if is_last => return Ok(((), None)),
            Some(EntryType::Directory) => {}
            Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
            None => {
              let store = st.root_mut(&loc.root, now);
              store.touch_parent(&cur, now);
              store.insert(cur.clone(), Entry::dir(now));
              any_new = true;
            }
          }
        }
        if !any_new {
          return Ok(((), None));
        }
        cur
      };
      Ok(((), pending_one(hw, &loc.root, &created_key, true, WatchEventKind::CreateDir)))
    })
  }
}
