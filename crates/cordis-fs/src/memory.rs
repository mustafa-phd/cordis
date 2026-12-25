//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileTimes, FsError, FsErrorCode, FsProvider, FsResult,
  OpContext, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult, bytes_stream,
  entry::clamp_range,
  error::{ensure, fserr},
  now_millis,
  path::{FastHashMap, FastHashSet, MAX_LINKS, ensure_trailing_slash},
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
    atomic::{AtomicUsize, Ordering},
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
fn size_limit_err(len: u64, max: u64, u: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, u, format!("file size {len} exceeds limit of {max} bytes"))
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

struct PendingBatch {
  root: String,
  events: Vec<(String, bool, WatchEventKind)>,
}
fn pending_one(has_watchers: bool, root: String, key: String, is_dir: bool, kind: WatchEventKind) -> Option<PendingBatch> {
  has_watchers.then(|| PendingBatch { root, events: vec![(key, is_dir, kind)] })
}

fn format_version(mut v: u64) -> String {
  let mut buf = [0u8; 21];
  let mut i = buf.len();
  if v == 0 {
    i -= 1;
    buf[i] = b'0';
  } else {
    while v > 0 {
      i -= 1;
      buf[i] = b'0' + (v % 10) as u8;
      v /= 10;
    }
  }
  i -= 1;
  buf[i] = b'v';
  std::str::from_utf8(&buf[i..]).unwrap_or("v0").to_owned()
}
fn matches_version(v: u64, expected: &str) -> bool {
  expected.strip_prefix('v').and_then(|s| s.parse::<u64>().ok()) == Some(v)
}

enum EntryKind {
  Dir,
  File { data: Arc<Vec<u8>>, version: u64 },
  Symlink(String),
}
struct Entry {
  kind: EntryKind,
  mtime: i64,
  mode: u32,
}
impl Entry {
  fn dir(mtime: i64) -> Self {
    Self { kind: EntryKind::Dir, mtime, mode: 0o755 }
  }
  fn file(data: Vec<u8>, mtime: i64, mode: u32, version: u64) -> Self {
    Self::file_arc(Arc::new(data), mtime, mode, version)
  }
  fn file_arc(data: Arc<Vec<u8>>, mtime: i64, mode: u32, version: u64) -> Self {
    Self { kind: EntryKind::File { data, version }, mtime, mode }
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
      EntryKind::File { .. } => EntryType::File,
      EntryKind::Symlink(_) => EntryType::Symlink,
    }
  }
  fn stats(&self) -> Stats {
    match &self.kind {
      EntryKind::File { data, version } => {
        Stats { entry_type: EntryType::File, size: data.len() as u64, mtime_ms: self.mtime, mode: Some(self.mode), version: Some(format_version(*version)), dev: None, ino: None }
      }
      _ => Stats { entry_type: self.entry_type(), size: 0, mtime_ms: self.mtime, mode: Some(self.mode), version: None, dev: None, ino: None },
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
  fn unregister(&self, root: &str, prefix: &str, id: u64) {
    let mut reg = write(&self.registry);
    if let Some(rw) = reg.roots.get_mut(root) {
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
      if rw.by_prefix.is_empty() {
        reg.roots.remove(root);
      }
    }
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
      for (key, is_dir, kind) in &batch.events {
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
      let mut reg = write(&self.registry);
      if let Some(rw) = reg.roots.get_mut(&batch.root) {
        for (pre, id) in dead {
          if let Some(subs) = rw.by_prefix.get_mut(&pre) {
            if subs.remove(&id).is_some() {
              self.active.fetch_sub(1, Ordering::AcqRel);
            }
            if subs.is_empty() {
              rw.by_prefix.remove(&pre);
              if !pre.is_empty() {
                rw.non_root_prefixes = rw.non_root_prefixes.saturating_sub(1);
              }
            }
          }
        }
        if rw.by_prefix.is_empty() {
          reg.roots.remove(&batch.root);
        }
      }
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
    ensure(!self.trail && !self.segs.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &self.url, "is a directory"))
  }
}

#[derive(Default)]
struct RootStore {
  entries: FastHashMap<String, Entry>,
  children: FastHashMap<String, FastHashSet<String>>,
  symlink_count: usize,
}
impl RootStore {
  fn ensure_root(&mut self, now: i64) {
    self.entries.entry(String::new()).or_insert_with(|| Entry::dir(now));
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
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let new_sym = entry.is_symlink();
    let prev = self.entries.insert(key.clone(), entry);
    if new_sym {
      self.symlink_count += 1;
    }
    if prev.as_ref().is_some_and(Entry::is_symlink) {
      self.symlink_count = self.symlink_count.saturating_sub(1);
    }
    if prev.is_none() && !key.is_empty() {
      let (parent, name) = split_parent_name(&key);
      if let Some(set) = self.children.get_mut(parent) {
        set.insert(name.to_owned());
      } else {
        let mut set = FastHashSet::default();
        set.insert(name.to_owned());
        self.children.insert(parent.to_owned(), set);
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
      if let Some(set) = self.children.get_mut(parent) {
        set.remove(name);
        if set.is_empty() {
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
  fn direct_children(&self, key: &str) -> Vec<FsResult<DirEntry>> {
    let Some(names) = self.children.get(key) else { return Vec::new() };
    let mut out = Vec::with_capacity(names.len());
    if key.is_empty() {
      for name in names {
        if let Some(e) = self.entries.get(name.as_str()) {
          out.push(Ok(DirEntry { name: name.clone(), entry_type: e.entry_type() }));
        }
      }
    } else {
      let mut buf = String::with_capacity(key.len() + 32);
      buf.push_str(key);
      buf.push('/');
      let prefix_len = buf.len();
      for name in names {
        buf.truncate(prefix_len);
        buf.push_str(name);
        if let Some(e) = self.entries.get(buf.as_str()) {
          out.push(Ok(DirEntry { name: name.clone(), entry_type: e.entry_type() }));
        }
      }
    }
    out
  }
  fn collect_subtree_keys(&self, root_key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue = VecDeque::from([root_key.to_owned()]);
    while let Some(k) = queue.pop_front() {
      if let Some(names) = self.children.get(&k) {
        for name in names {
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
  next_ver: u64,
}
impl State {
  fn next_version(&mut self) -> u64 {
    self.next_ver += 1;
    self.next_ver
  }
  fn entry(&self, root: &str, key: &str) -> Option<&Entry> {
    self.roots.get(root).and_then(|m| m.get(key))
  }
  fn entry_mut(&mut self, root: &str, key: &str) -> Option<&mut Entry> {
    self.roots.get_mut(root).and_then(|m| m.get_mut(key))
  }
  fn entry_if(&self, root: &str, key: &str, exists: bool) -> Option<&Entry> {
    exists.then(|| self.entry(root, key)).flatten()
  }
  fn root_mut(&mut self, root: &str, now: i64) -> &mut RootStore {
    let store = self.roots.entry(root.to_owned()).or_default();
    store.ensure_root(now);
    store
  }
  fn resolve(&self, root: &str, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool)) -> FsResult<(String, bool)> {
    let Some(map) = self.roots.get(root) else {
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
          if let Some(q) = queue {
            for r in q {
              if r == ".." {
                pop_seg(&mut cur);
              } else {
                push_seg(&mut cur, &r);
              }
            }
          }
          for r in &segs[idx..] {
            if r == ".." {
              pop_seg(&mut cur);
            } else {
              push_seg(&mut cur, r);
            }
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
  p.push_str(key);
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
    let (val, pending) = {
      let mut st = write(&self.state);
      f(&mut st, self.watchers.has_any())?
    };
    if let Some(batch) = pending {
      self.watchers.dispatch(batch);
    }
    Ok(val)
  }
  fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.state))))
  }
  fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| self.with_write(|st, hw| f(loc, st, hw))))
  }
  fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut i64, &mut u32)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      ensure(exists, || err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = st.entry_if(&loc.root, &key, exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
      ensure(!(loc.trail && !is_dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      let ver = (!is_dir).then(|| st.next_version());
      if let Some(entry) = st.entry_mut(&loc.root, &key) {
        f(&mut entry.mtime, &mut entry.mode);
        if let (EntryKind::File { version, .. }, Some(v)) = (&mut entry.kind, ver) {
          *version = v;
        }
      }
      let pending = if is_dir { None } else { pending_one(hw, loc.root, key, false, WatchEventKind::Modify) };
      Ok(((), pending))
    })
  }
  fn apply_write(&self, url: Url, incoming: Vec<u8>, opts: WriteOptions) -> FsResult<WriteResult> {
    let mut incoming = Some(incoming);
    let (has_im, max_bytes) = (opts.if_match.is_some(), self.max_file_bytes);
    if let Some((key, trail)) = fast_key(&url) {
      ensure(!trail && !key.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &url, "is a directory"))?;
      let root = fast_root(&url);
      let fast = self.with_write(|st, hw| {
        let now = now_millis();
        let Some(store) = st.roots.get_mut(root.as_ref()) else {
          return Ok((None, None));
        };
        if store.symlink_count != 0 {
          return Ok((None, None));
        }
        store.ensure_root(now);
        let has_entry = store.contains_key(key);
        if !has_entry {
          let (parent, _) = split_parent_name(key);
          if !store.get(parent).is_some_and(Entry::is_dir) {
            return Ok((None, None));
          }
        }
        if let Some(prev) = store.get(key) {
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev.kind, EntryKind::File { version, .. } if matches_version(version, exp))), || {
            fserr(FsErrorCode::VersionMismatch, &url, "version mismatch")
          })?;
          ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, &url))?;
          ensure(!prev.is_dir(), || err(FsErrorCode::IsADirectory, &url))?;
          if opts.append
            && let EntryKind::File { data, .. } = &prev.kind
          {
            let inc_len = incoming.as_ref().map_or(0, Vec::len) as u64;
            let new_len = (data.len() as u64).saturating_add(inc_len);
            ensure(new_len <= max_bytes, || size_limit_err(new_len, max_bytes, &url))?;
          }
          let mode = opts.mode.unwrap_or(prev.mode) & 0o7777;
          let ver = st.next_version();
          let Some(store) = st.roots.get_mut(root.as_ref()) else {
            return Ok((None, None));
          };
          let bytes = incoming.take().unwrap_or_default();
          if let Some(Entry { kind: EntryKind::File { data, version }, mtime, mode: em }) = store.get_mut(key) {
            if opts.append {
              Arc::make_mut(data).extend_from_slice(&bytes);
            } else {
              *data = Arc::new(bytes);
            }
            (*mtime, *em, *version) = (now, mode, ver);
          }
          store.touch_parent(key, now);
          let pending = pending_one(hw, root.as_ref().to_owned(), key.to_owned(), false, WatchEventKind::Modify);
          return Ok((Some(WriteResult { version: Some(format_version(ver)) }), pending));
        }
        ensure(opts.if_match.is_none(), || fserr(FsErrorCode::VersionMismatch, &url, "version mismatch"))?;
        let mode = opts.mode.unwrap_or(0o644) & 0o7777;
        let ver = st.next_version();
        let Some(store) = st.roots.get_mut(root.as_ref()) else {
          return Ok((None, None));
        };
        let bytes = incoming.take().unwrap_or_default();
        store.touch_parent(key, now);
        store.insert(key.to_owned(), Entry::file(bytes, now, mode, ver));
        let pending = pending_one(hw, root.as_ref().to_owned(), key.to_owned(), false, WatchEventKind::Create);
        Ok((Some(WriteResult { version: Some(format_version(ver)) }), pending))
      })?;
      if let Some(res) = fast {
        return Ok(res);
      }
    }
    let incoming = incoming.unwrap_or_default();
    let loc = locate(url)?;
    loc.check_file(has_im)?;
    self.with_write(|st, hw| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, exists) = st
        .resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS })
        .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
      ensure(!key.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"))?;
      let prev = st.entry_if(&loc.root, &key, exists);
      ensure(opts.if_match.as_ref().is_none_or(|exp| matches!(prev, Some(Entry { kind: EntryKind::File { version, .. }, .. }) if matches_version(*version, exp))), || {
        fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch")
      })?;
      ensure(!(opts.exclusive && prev.is_some()), || err(FsErrorCode::AlreadyExists, &loc.url))?;
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
      if opts.append
        && let Some(Entry { kind: EntryKind::File { data, .. }, .. }) = prev
      {
        let new_len = (data.len() as u64).saturating_add(incoming.len() as u64);
        ensure(new_len <= max_bytes, || size_limit_err(new_len, max_bytes, &loc.url))?;
      }
      let mode = opts.mode.or_else(|| prev.map(|p| p.mode)).unwrap_or(0o644) & 0o7777;
      let created = prev.is_none();
      let ver = st.next_version();
      let store = st.root_mut(&loc.root, now);
      if opts.append
        && let Some(Entry { kind: EntryKind::File { data, version }, mtime, mode: em }) = store.get_mut(&key)
      {
        Arc::make_mut(data).extend_from_slice(&incoming);
        (*mtime, *em, *version) = (now, mode, ver);
      } else {
        store.touch_parent(&key, now);
        store.insert(key.clone(), Entry::file(incoming, now, mode, ver));
      }
      let pending = pending_one(hw, loc.root, key, false, if created { WatchEventKind::Create } else { WatchEventKind::Modify });
      Ok((WriteResult { version: Some(format_version(ver)) }, pending))
    })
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
    ready_fut((|| {
      if let Some((key, trail)) = fast_key(&url) {
        ensure(!trail && !key.is_empty(), || fserr(FsErrorCode::IsADirectory, &url, "is a directory"))?;
        let root = fast_root(&url);
        let st = read(&self.state);
        if let Some(store) = st.roots.get(root.as_ref())
          && store.symlink_count == 0
          && let Some(entry) = store.get(key)
        {
          return match &entry.kind {
            EntryKind::File { data, .. } => Ok((**data).clone()),
            _ => Err(fserr(FsErrorCode::IsADirectory, &url, "is a directory")),
          };
        }
      }
      let loc = locate(url)?;
      loc.check_file(false)?;
      let st = read(&self.state);
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let entry = st.entry_if(&loc.root, &key, exists).ok_or_else(|| fserr(FsErrorCode::NotFound, &loc.url, "not found"))?;
      let EntryKind::File { data, .. } = &entry.kind else {
        return Err(fserr(FsErrorCode::IsADirectory, &loc.url, "is a directory"));
      };
      Ok((**data).clone())
    })())
  }
  fn read(&self, url: Url, opts: ReadOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    ready_fut((|| {
      let has_im = opts.if_match.is_some();
      if let Some((key, trail)) = fast_key(&url) {
        ensure(!trail && !key.is_empty(), || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &url, "is a directory"))?;
        let root = fast_root(&url);
        let fast_res = {
          let st = read(&self.state);
          if let Some(store) = st.roots.get(root.as_ref())
            && store.symlink_count == 0
            && let Some(entry) = store.get(key)
          {
            Some(match &entry.kind {
              EntryKind::File { data, version } => {
                if opts.if_match.as_ref().is_some_and(|exp| !matches_version(*version, exp)) {
                  Err(fserr(FsErrorCode::VersionMismatch, &url, "version mismatch"))
                } else {
                  let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
                  Ok((data[from as usize..to as usize].to_vec(), *version))
                }
              }
              _ => Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &url, "is a directory")),
            })
          } else {
            None
          }
        };
        if let Some(res) = fast_res {
          let (bytes, ver) = res?;
          return Ok(ReadResult { stream: bytes_stream(bytes), version: Some(format_version(ver)) });
        }
      }
      let loc = locate(url)?;
      loc.check_file(has_im)?;
      let (data, from, to, version) = {
        let st = read(&self.state);
        let (key, exists) = st
          .resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)
          .map_err(|e| if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch") } else { e })?;
        let entry = st.entry_if(&loc.root, &key, exists).ok_or_else(|| fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found"))?;
        let EntryKind::File { data, version } = &entry.kind else {
          return Err(fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"));
        };
        ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(*version, exp)), || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
        let (from, to) = clamp_range(opts.start, opts.end, data.len() as u64);
        (Arc::clone(data), from as usize, to as usize, *version)
      };
      Ok(ReadResult { stream: bytes_stream(data[from..to].to_vec()), version: Some(format_version(version)) })
    })())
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
      let Entry { kind: EntryKind::File { data, .. }, mode, mtime, .. } = st.entry_if(&sl.root, &s_key, s_ok).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))? else {
        return Err(err(FsErrorCode::IsADirectory, &sl.url));
      };
      let (data, mode, src_mtime, len) = (Arc::clone(data), *mode, *mtime, data.len() as u64);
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
      let dst_mtime = if opts.preserve_timestamps { src_mtime } else { now };
      store.insert(d_key.clone(), Entry::file_arc(data, dst_mtime, mode, ver));
      Ok((len, pending_one(hw, dl.root, d_key, false, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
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
      store.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), mtime: now, mode: 0o777 });
      Ok(((), pending_one(hw, loc.root, key, false, WatchEventKind::Create)))
    })
  }
  fn read_link(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<String>> {
    self.read_op(url, |loc, st| {
      ensure(!loc.trail, || err(FsErrorCode::NotADirectory, &loc.url))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      let entry = st.entry_if(&loc.root, &key, exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      match &entry.kind {
        EntryKind::Symlink(t) => Ok(t.clone()),
        _ => Err(FsError::invalid_path(Some(loc.url.clone()), "not a symlink")),
      }
    })
  }
  fn set_permissions(&self, url: Url, mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |_, m| *m = mode & 0o7777))
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st, hw| {
      loc.check_file(false)?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let entry = st.entry_if(&loc.root, &key, exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      ensure(matches!(entry.kind, EntryKind::File { .. }), || err(FsErrorCode::IsADirectory, &loc.url))?;
      ensure(len <= self.max_file_bytes, || size_limit_err(len, self.max_file_bytes, &loc.url))?;
      let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, &loc.url, "truncate length overflow"))?;
      let (now, ver) = (now_millis(), st.next_version());
      if let Some(Entry { kind: EntryKind::File { data, version }, mtime, .. }) = st.entry_mut(&loc.root, &key) {
        Arc::make_mut(data).resize(new_len, 0);
        (*mtime, *version) = (now, ver);
      }
      Ok(((), pending_one(hw, loc.root, key, false, WatchEventKind::Modify)))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |mt, _| times.modified_ms.into_iter().for_each(|m| *mt = m)))
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW)?;
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?;
      ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let store = st.roots.get(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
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
      let store = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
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
      let pending = if hw {
        let mut removes = Vec::with_capacity(detached.len() * 2);
        let mut creates = Vec::with_capacity(detached.len());
        for (old_k, new_k, entry) in detached.into_iter().rev() {
          let is_d = entry.is_dir();
          store.insert(new_k.clone(), entry);
          removes.push((old_k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          let kind = if is_d {
            WatchEventKind::CreateDir
          } else if d_ok && !src_dir {
            WatchEventKind::Modify
          } else {
            WatchEventKind::Create
          };
          creates.push((new_k, is_d, kind));
        }
        removes.extend(creates);
        Some(PendingBatch { root: sl.root, events: removes })
      } else {
        for (_, new_k, entry) in detached.into_iter().rev() {
          store.insert(new_k, entry);
        }
        None
      };
      store.touch_parent(&s_key, now);
      store.touch_parent(&d_key, now);
      Ok(((), pending))
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st, hw| {
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let store = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let dir = exists.then(|| store.get(&key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
      ensure(!(loc.trail && !dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      ensure(!(dir && !recursive && store.has_children(&key)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
      let now = now_millis();
      let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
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
      let pending = (hw && !events.is_empty()).then_some(PendingBatch { root: loc.root, events });
      Ok(((), pending))
    })
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut((|| {
      if let Some((key, trail)) = fast_key(&url) {
        let root = fast_root(&url);
        let st = read(&self.state);
        if key.is_empty() && !st.roots.contains_key(root.as_ref()) {
          return Ok(Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: now_millis(), mode: Some(0o755), version: None, dev: None, ino: None });
        }
        if let Some(store) = st.roots.get(root.as_ref())
          && store.symlink_count == 0
          && let Some(entry) = store.get(key)
        {
          ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, &url))?;
          return Ok(entry.stats());
        }
      }
      let loc = locate(url)?;
      let st = read(&self.state);
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Stats { entry_type: EntryType::Directory, size: 0, mtime_ms: now_millis(), mode: Some(0o755), version: None, dev: None, ino: None });
      }
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW })?;
      let entry = st.entry_if(&loc.root, &key, exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      ensure(!(loc.trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, &loc.url))?;
      Ok(entry.stats())
    })())
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    ready_fut((|| {
      if let Some((key, _trail)) = fast_key(&url) {
        let root = fast_root(&url);
        let st = read(&self.state);
        if key.is_empty() && !st.roots.contains_key(root.as_ref()) {
          return Ok(Box::pin(stream::empty()) as DirEntryStream);
        }
        if let Some(store) = st.roots.get(root.as_ref())
          && store.symlink_count == 0
          && let Some(entry) = store.get(key)
        {
          ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
          return Ok(Box::pin(stream::iter(store.direct_children(key))) as DirEntryStream);
        }
      }
      let loc = locate(url)?;
      let st = read(&self.state);
      if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
        return Ok(Box::pin(stream::empty()) as DirEntryStream);
      }
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let store = st.roots.get(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      ensure(exists && store.get(&key).is_some_and(Entry::is_dir), || err(if exists { FsErrorCode::NotADirectory } else { FsErrorCode::NotFound }, &loc.url))?;
      Ok(Box::pin(stream::iter(store.direct_children(&key))) as DirEntryStream)
    })())
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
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
      Ok(((), pending_one(hw, loc.root, created_key, true, WatchEventKind::CreateDir)))
    })
  }
}
