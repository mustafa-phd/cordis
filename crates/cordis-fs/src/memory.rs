//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPolicy,
  FsProvider, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WalkEntry, WalkOptions, WatchDisposer,
  WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult, bytes_stream,
  entry::{clamp_range, validate_open_opts},
  error::{ensure, fserr, inv_path},
  now_millis,
  path::{ensure_trailing_slash, push_encoded_path},
  percent_decode_segment,
  provider::{WaiterFuture, WaiterQueue, collect_stream_with, fwd_file_handle, ready_fut},
  resolve_path,
  service::{WalkBackend, WalkDriver},
};
use cordis_core::{
  FastMap as FastHashMap,
  lock::{lock, read, write},
};
const MAX_LINKS: usize = 40;
use futures_util::stream::{self, BoxStream};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{BTreeMap, VecDeque},
  pin::Pin,
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
  },
  task::{Context, Poll, Waker},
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

fn err(code: FsErrorCode, u: &Url) -> FsError {
  fserr(code, u, code.to_string())
}
fn parse_url(s: &str) -> FsResult<Url> {
  Url::parse(s).map_err(|e| FsError::invalid_path(None, e.to_string()))
}
fn dir_err(has_im: bool, u: &Url) -> FsError {
  fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, u, "is a directory")
}
fn check_trail_dir(trail: bool, is_dir: bool, u: &Url) -> FsResult<()> {
  ensure(!(trail && !is_dir), || err(FsErrorCode::NotADirectory, u))
}
fn map_not_found_im(e: FsError, has_im: bool, u: &Url) -> FsError {
  if e.code == FsErrorCode::NotFound && has_im { fserr(FsErrorCode::VersionMismatch, u, "version mismatch") } else { e }
}
fn size_limit_err(len: u64, max: u64, u: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, u, format!("file size {len} exceeds limit of {max} bytes"))
}
fn check_ver(v: u64, expected: &Option<String>, u: &Url) -> FsResult<()> {
  ensure(expected.as_deref().is_none_or(|e| e.strip_prefix('v').and_then(|s| s.parse::<u64>().ok()) == Some(v)), || fserr(FsErrorCode::VersionMismatch, u, "version mismatch"))
}

struct QuotaCounter {
  max: AtomicU64,
  cur: AtomicU64,
  unit: &'static str,
  label: &'static str,
}
impl QuotaCounter {
  fn reserve(&self, add: u64, url: &Url) -> FsResult<()> {
    let max = self.max.load(Ordering::Acquire);
    (add > 0)
      .then(|| {
        self
          .cur
          .try_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_add(add).filter(|&n| n <= max))
          .map(|_| ())
          .map_err(|c| fserr(FsErrorCode::PermissionDenied, url, format!("memory fs {} {} exceeds limit of {max} {}", self.label, c.saturating_add(add), self.unit)))
      })
      .transpose()
      .map(|_| ())
  }
  fn adjust(&self, old: u64, new: u64, url: &Url) -> FsResult<()> {
    if new > old { self.reserve(new - old, url) } else { ((old > new).then(|| self.cur.fetch_sub(old - new, Ordering::AcqRel)), Ok(())).1 }
  }
}
struct MemoryQuota {
  bytes: QuotaCounter,
  entries: QuotaCounter,
}
impl MemoryQuota {
  fn reserve_replace(&self, old_entry: Option<&Entry>, new_len: u64, url: &Url) -> FsResult<()> {
    if let Some(node) = old_entry.and_then(Entry::file_node).filter(|n| Arc::strong_count(n) == 1) {
      let mut g = write(node);
      self.bytes.adjust(g.tracked_bytes, new_len, url)?;
      g.tracked_bytes = 0;
      return Ok(());
    }
    self.bytes.reserve(new_len, url)
  }
  fn reserve_file(&self, prev: Option<&Entry>, new_len: u64, url: &Url) -> FsResult<()> {
    prev.is_none().then(|| self.entries.reserve(1, url)).transpose()?;
    self.reserve_replace(prev, new_len, url).inspect_err(|_| _ = prev.is_none().then(|| self.entries.cur.fetch_sub(1, Ordering::AcqRel)))
  }
}

fn truncate_node(g: &mut FileNode, len: u64, max: u64, url: &Url) -> FsResult<()> {
  ensure(len <= max, || size_limit_err(len, max, url))?;
  let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, url, "truncate length overflow"))?;
  g.quota.bytes.adjust(g.tracked_bytes, len, url)?;
  Arc::make_mut(&mut g.data).resize(new_len, 0);
  g.tracked_bytes = len;
  Ok(())
}
fn virtual_root_stats() -> Stats {
  Meta::new(now_millis(), 0o755).stats(EntryType::Directory, 0, None)
}
fn split_parent_name(key: &str) -> (&str, &str) {
  key.rsplit_once('/').unwrap_or(("", key))
}
fn join_key(parent: &str, name: &str) -> String {
  if parent.is_empty() { name.to_owned() } else { format!("{parent}/{name}") }
}
fn push_seg(buf: &mut String, seg: &str) {
  (!buf.is_empty()).then(|| buf.push('/'));
  buf.push_str(seg);
}
type PendingBatch = (String, Vec<(String, bool, WatchEventKind)>);
#[inline]
fn pending_one(hw: bool, root: &str, key: &str, is_dir: bool, kind: WatchEventKind) -> Option<PendingBatch> {
  hw.then(|| (root.to_owned(), vec![(key.to_owned(), is_dir, kind)]))
}
fn format_version(v: u64) -> String {
  let mut buf = [0u8; 20];
  format!("v{}", std::str::from_utf8(cordis_integrity::ascii::fmt_u64(v, &mut buf)).unwrap_or(""))
}
fn check_file_target(trail: bool, is_root: bool, has_im: bool, url: &Url) -> FsResult<()> {
  ensure(!trail && !is_root, || dir_err(has_im, url))
}
#[derive(Clone, Copy)]
struct Meta {
  mtime: i64,
  atime: i64,
  birthtime: i64,
  mode: u32,
}
impl Meta {
  fn new(now: i64, mode: u32) -> Self {
    Self { mtime: now, atime: now, birthtime: now, mode }
  }
  fn stats(self, entry_type: EntryType, size: u64, version: Option<String>) -> Stats {
    Stats { entry_type, size, mtime_ms: self.mtime, atime_ms: Some(self.atime), birthtime_ms: Some(self.birthtime), mode: Some(self.mode), version, dev: None, ino: None }
  }
}

const LOCK_NONE: u8 = 0;
const LOCK_SHARED: u8 = 1;
const LOCK_EXCLUSIVE: u8 = 2;
static NEXT_HANDLE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct InodeLock {
  shared: usize,
  exclusive: Option<u64>,
  waiters: WaiterQueue,
}

struct FileNode {
  data: Arc<Vec<u8>>,
  tracked_bytes: u64,
  quota: Arc<MemoryQuota>,
  version: u64,
  meta: Meta,
  lock: Mutex<InodeLock>,
}
impl Drop for FileNode {
  fn drop(&mut self) {
    (self.tracked_bytes > 0).then(|| self.quota.bytes.cur.fetch_sub(self.tracked_bytes, Ordering::AcqRel));
  }
}
enum EntryKind {
  Dir,
  File(Arc<RwLock<FileNode>>),
  Symlink(String),
}
struct Entry {
  kind: EntryKind,
  meta: Meta,
}
impl Entry {
  fn dir(now: i64) -> Self {
    Self { kind: EntryKind::Dir, meta: Meta::new(now, 0o755) }
  }
  fn file(data: Vec<u8>, quota: Arc<MemoryQuota>, now: i64, mode: u32, version: u64) -> Self {
    Self::file_arc(Arc::new(data), quota, Meta::new(now, mode), version)
  }
  fn file_arc(data: Arc<Vec<u8>>, quota: Arc<MemoryQuota>, meta: Meta, version: u64) -> Self {
    let tracked_bytes = data.len() as u64;
    Self { kind: EntryKind::File(Arc::new(RwLock::new(FileNode { data, tracked_bytes, quota, version, meta, lock: Mutex::new(InodeLock::default()) }))), meta }
  }
  fn file_node(&self) -> Option<&Arc<RwLock<FileNode>>> {
    if let EntryKind::File(n) = &self.kind { Some(n) } else { None }
  }
  fn is_dir(&self) -> bool {
    matches!(self.kind, EntryKind::Dir)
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
      EntryKind::File(node) => {
        let g = read(node);
        g.meta.stats(EntryType::File, g.data.len() as u64, Some(format_version(g.version)))
      }
      _ => self.meta.stats(self.entry_type(), 0, None),
    }
  }
}

struct WatchSub {
  id: u64,
  weak: Weak<Watcher>,
  filter: Option<CompiledWatchFilter>,
}
struct PrefixBucket {
  prefix: Arc<str>,
  recursive: Vec<WatchSub>,
  direct: Vec<WatchSub>,
}
impl PrefixBucket {
  fn new(prefix: Arc<str>) -> Self {
    Self { prefix, recursive: Vec::new(), direct: Vec::new() }
  }
  fn is_empty(&self) -> bool {
    self.recursive.is_empty() && self.direct.is_empty()
  }
  fn vec_mut(&mut self, recursive: bool) -> &mut Vec<WatchSub> {
    if recursive { &mut self.recursive } else { &mut self.direct }
  }
}
struct RootWatchers {
  root: Arc<str>,
  base_url: Url,
  by_prefix: FastHashMap<Arc<str>, PrefixBucket>,
}
struct WatchLoc {
  root: Arc<str>,
  prefix: Arc<str>,
  recursive: bool,
  idx: usize,
}
#[derive(Default)]
struct WatchRegistry {
  next_id: u64,
  roots: FastHashMap<Arc<str>, RootWatchers>,
  by_id: FastHashMap<u64, WatchLoc>,
}
impl WatchRegistry {
  fn remove_in_root(re: &mut RootWatchers, by_id: &mut FastHashMap<u64, WatchLoc>, loc: &WatchLoc) {
    if let Some(bucket) = re.by_prefix.get_mut(&loc.prefix) {
      let subs = bucket.vec_mut(loc.recursive);
      if loc.idx < subs.len() {
        subs.swap_remove(loc.idx);
        if let Some(moved) = subs.get(loc.idx)
          && let Some(moved_loc) = by_id.get_mut(&moved.id)
        {
          moved_loc.idx = loc.idx;
        }
      }
      if bucket.is_empty() {
        re.by_prefix.remove(&loc.prefix);
      }
    }
  }
  fn remove_by_id(&mut self, id: u64) -> bool {
    let Some(loc) = self.by_id.remove(&id) else { return false };
    if let Some(re) = self.roots.get_mut(&loc.root) {
      Self::remove_in_root(re, &mut self.by_id, &loc);
      if re.by_prefix.is_empty() {
        self.roots.remove(&loc.root);
      }
    }
    true
  }
  fn prune_root_ids(&mut self, root: &str, ids: &[u64]) -> usize {
    let mut removed = 0usize;
    if let Some(re) = self.roots.get_mut(root) {
      for &id in ids {
        if let Some(loc) = self.by_id.remove(&id) {
          Self::remove_in_root(re, &mut self.by_id, &loc);
          removed += 1;
        }
      }
      if re.by_prefix.is_empty() {
        self.roots.remove(root);
      }
    }
    removed
  }
}

fn visit_watch_prefixes(key: &str, mut f: impl FnMut(&str, &str, bool)) {
  f(key, "", false);
  if key.is_empty() {
    return;
  }
  let (mut cur, mut is_nested) = (key, false);
  while let Some((parent, _)) = cur.rsplit_once('/') {
    f(parent, &key[parent.len() + 1..], is_nested);
    (cur, is_nested) = (parent, true);
  }
  f("", key, is_nested);
}

#[derive(Default)]
struct WatchHub {
  active: AtomicUsize,
  registry: RwLock<WatchRegistry>,
}
impl WatchHub {
  fn has_any(&self) -> bool {
    self.active.load(Ordering::Acquire) > 0
  }
  fn register(&self, root: &str, prefix: &str, recursive: bool, weak: Weak<Watcher>, filter: Option<CompiledWatchFilter>) -> FsResult<u64> {
    let mut reg = write(&self.registry);
    let root_arc = if let Some(re) = reg.roots.get(root) {
      Arc::clone(&re.root)
    } else {
      let base_url = parse_url(root)?;
      let r: Arc<str> = Arc::from(root);
      reg.roots.insert(Arc::clone(&r), RootWatchers { root: Arc::clone(&r), base_url, by_prefix: FastHashMap::default() });
      r
    };
    let id = (reg.next_id, reg.next_id += 1).0;
    let Some(re) = reg.roots.get_mut(root) else { return Ok(id) };
    let (prefix_arc, idx) = if let Some(bucket) = re.by_prefix.get_mut(prefix) {
      let subs = bucket.vec_mut(recursive);
      let idx = subs.len();
      subs.push(WatchSub { id, weak, filter });
      (Arc::clone(&bucket.prefix), idx)
    } else {
      let p: Arc<str> = Arc::from(prefix);
      let mut bucket = PrefixBucket::new(Arc::clone(&p));
      bucket.vec_mut(recursive).push(WatchSub { id, weak, filter });
      re.by_prefix.insert(Arc::clone(&p), bucket);
      (p, 0)
    };
    reg.by_id.insert(id, WatchLoc { root: root_arc, prefix: prefix_arc, recursive, idx });
    self.active.fetch_add(1, Ordering::Release);
    Ok(id)
  }
  fn unregister(&self, id: u64) {
    if write(&self.registry).remove_by_id(id) {
      self.active.fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn dispatch(&self, (root, events): PendingBatch) {
    if events.is_empty() || !self.has_any() {
      return;
    }
    let (mut notes, mut dead) = (Vec::new(), Vec::new());
    if let Some(re) = read(&self.registry).roots.get(root.as_str()) {
      let base_url = &re.base_url;
      for (key, is_dir, kind) in &events {
        let mut url_cache = None;
        visit_watch_prefixes(key, |pre, rel, is_nested| {
          if let Some(bucket) = re.by_prefix.get(pre) {
            let iter = bucket.recursive.iter().chain(if is_nested { &[][..] } else { &bucket.direct[..] });
            for sub in iter {
              match sub.weak.upgrade().filter(|w| !w.is_closed()) {
                None => dead.push(sub.id),
                Some(w) if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, kind.is_dir())) => {
                  notes.push((w, WatchEvent { url: url_cache.get_or_insert_with(|| key_to_url_from_base(base_url, key, *is_dir)).clone(), kind: *kind }));
                }
                Some(_) => {}
              }
            }
          }
        });
      }
    }
    if !dead.is_empty() {
      let removed = write(&self.registry).prune_root_ids(&root, &dead);
      if removed > 0 {
        self.active.fetch_sub(removed, Ordering::AcqRel);
      }
    }
    notes.into_iter().for_each(|(w, ev)| w.emit_event(ev));
  }
}
struct Loc {
  root: String,
  segs: Vec<String>,
  trail: bool,
  url: Url,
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
    (!self.has_root).then(|| (self.entries.entry(String::new()).or_insert_with(|| Entry::dir(now)), self.has_root = true));
  }
  fn can_fast_write(&self, key: &str) -> bool {
    self.symlink_count == 0 && (self.entries.contains_key(key) || self.entries.get(split_parent_name(key).0).is_some_and(Entry::is_dir))
  }
  fn add_child(&mut self, key: &str, et: EntryType) {
    if !key.is_empty() {
      let (parent, name) = split_parent_name(key);
      match self.children.get_mut(parent) {
        Some(m) => _ = m.insert(name.to_owned(), et),
        None => _ = self.children.insert(parent.to_owned(), FastHashMap::from_iter([(name.to_owned(), et)])),
      }
    }
  }
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let et = entry.entry_type();
    let prev = self.entries.insert(key.clone(), entry);
    let prev_et = prev.as_ref().map(Entry::entry_type);
    self.symlink_count = self.symlink_count + usize::from(et == EntryType::Symlink) - usize::from(prev_et == Some(EntryType::Symlink));
    (prev_et != Some(et)).then(|| self.add_child(&key, et));
    prev
  }
  fn insert_dir(&mut self, quota: &MemoryQuota, key: String, now: i64, url: &Url) -> FsResult<()> {
    quota.entries.reserve(1, url)?;
    self.touch_parent(&key, now);
    self.insert(key, Entry::dir(now));
    Ok(())
  }
  fn remove(&mut self, key: &str) -> Option<Entry> {
    let prev = self.entries.remove(key)?;
    self.symlink_count -= usize::from(prev.entry_type() == EntryType::Symlink);
    if !key.is_empty()
      && let (parent, name) = split_parent_name(key)
      && self.children.get_mut(parent).is_some_and(|map| (map.remove(name), map.is_empty()).1)
    {
      self.children.remove(parent);
    }
    prev.is_dir().then(|| self.children.remove(key));
    Some(prev)
  }
  fn touch_parent(&mut self, key: &str, now: i64) {
    if let Some(p) = self.entries.get_mut(split_parent_name(key).0) {
      p.meta.mtime = now;
    }
  }
  fn direct_children(&self, key: &str) -> Vec<DirEntry> {
    self.children.get(key).map_or_else(Vec::new, |names| names.iter().map(|(name, &entry_type)| DirEntry { name: name.clone(), entry_type }).collect())
  }
  fn collect_subtree_keys(&self, root_key: &str) -> Vec<String> {
    let (mut out, mut queue) = (Vec::new(), VecDeque::from([root_key.to_owned()]));
    while let Some(k) = queue.pop_front() {
      if let Some(names) = self.children.get(&k) {
        queue.extend(names.keys().map(|n| join_key(&k, n)));
      }
      out.push(k);
    }
    out
  }
}

#[derive(Default)]
struct State {
  roots: FastHashMap<String, RootStore>,
}
impl State {
  fn entry(&self, root: &str, key: &str) -> Option<&Entry> {
    self.roots.get(root).and_then(|m| m.entries.get(key))
  }
  fn require_entry(&self, root: &str, key: &str, exists: bool, url: &Url) -> FsResult<&Entry> {
    exists.then(|| self.entry(root, key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, url))
  }
  fn root_mut(&mut self, root: &str, now: i64) -> &mut RootStore {
    let store = self.roots.entry(root.to_owned()).or_default();
    store.ensure_root(now);
    store
  }
  fn resolve(&self, root: &str, segs: &[String], url: &Url, (follow_leaf, allow_miss, deep_miss): (bool, bool, bool)) -> FsResult<(String, bool)> {
    let Some(map) = self.roots.get(root) else {
      return match (segs.is_empty(), deep_miss || (allow_miss && segs.len() == 1)) {
        (true, _) => Ok((String::new(), false)),
        (false, true) => Ok((segs.join("/"), false)),
        _ => Err(err(FsErrorCode::NotFound, url)),
      };
    };
    if segs.is_empty() {
      return Ok((String::new(), map.entries.contains_key("")));
    }
    let (mut cur, mut idx, mut queue, mut links) = (String::with_capacity(segs.iter().map(|s| s.len() + 1).sum()), 0usize, None::<VecDeque<String>>, 0usize);
    while let Some(seg) = queue.as_mut().and_then(VecDeque::pop_front).map(Cow::Owned).or_else(|| segs.get(idx).map(|s| (idx += 1, Cow::Borrowed(s.as_str())).1)) {
      let is_last = idx == segs.len() && queue.as_ref().is_none_or(VecDeque::is_empty);
      if seg.as_ref() == ".." {
        cur.truncate(cur.rfind('/').unwrap_or(0));
        continue;
      }
      let prev_len = cur.len();
      push_seg(&mut cur, &seg);
      match map.entries.get(&cur) {
        Some(Entry { kind: EntryKind::Symlink(target), .. }) if !is_last || follow_leaf => {
          ensure(links < MAX_LINKS, || FsError::invalid_path(Some(url.clone()), "too many symlinks"))?;
          links += 1;
          cur.truncate(if target.starts_with('/') { 0 } else { prev_len });
          let q = queue.get_or_insert_with(VecDeque::new);
          target.split('/').filter(|s| !s.is_empty() && *s != ".").rev().for_each(|p| q.push_front(p.to_owned()));
        }
        Some(e) if !is_last && !e.is_dir() => return Err(err(FsErrorCode::NotADirectory, url)),
        Some(_) => {}
        None if is_last && allow_miss => return Ok((cur, false)),
        None if deep_miss => {
          for r in queue.into_iter().flatten().map(Cow::Owned).chain(segs[idx..].iter().map(|s| Cow::Borrowed(s.as_str()))) {
            if r.as_ref() == ".." { cur.truncate(cur.rfind('/').unwrap_or(0)) } else { push_seg(&mut cur, &r) }
          }
          return Ok((cur, false));
        }
        None => return Err(err(FsErrorCode::NotFound, url)),
      }
    }
    let exists = map.entries.contains_key(&cur);
    Ok((cur, exists))
  }
}

fn key_to_url_from_base(base: &Url, key: &str, trail: bool) -> Url {
  let mut out = base.clone();
  if key.is_empty() {
    return (trail.then(|| ensure_trailing_slash(&mut out)), out).1;
  }
  let mut p = String::with_capacity(1 + key.len() + usize::from(trail));
  p.push('/');
  push_encoded_path(&mut p, key);
  (trail && !p.ends_with('/')).then(|| p.push('/'));
  out.set_path(&p);
  out
}
fn key_to_url(root: &str, key: &str, trail: bool) -> FsResult<Url> {
  Ok(key_to_url_from_base(&parse_url(root)?, key, trail))
}
#[inline]
fn fast_root(url: &Url) -> Cow<'_, str> {
  let (s, scheme, host) = (url.as_str(), url.scheme(), url.host_str().unwrap_or(""));
  let prefix_len = scheme.len() + 3 + host.len() + 1;
  if url.username().is_empty()
    && url.password().is_none()
    && url.port().is_none()
    && s.len() >= prefix_len
    && s.as_bytes()[scheme.len()..].starts_with(b"://")
    && s.as_bytes()[prefix_len - 1] == b'/'
    && &s[scheme.len() + 3..prefix_len - 1] == host
  {
    return Cow::Borrowed(&s[..prefix_len]);
  }
  Cow::Owned(format!("{scheme}://{host}/"))
}
#[inline]
fn fast_key(url: &Url) -> Option<(&str, bool)> {
  let path = url.path();
  let trail = path.len() > 1 && path.ends_with('/');
  let trimmed = path.strip_prefix('/').unwrap_or(path);
  let trimmed = if trail { &trimmed[..trimmed.len() - 1] } else { trimmed };
  (trimmed.is_empty() || (!trimmed.as_bytes().contains(&b'%') && trimmed.split('/').all(|s| !s.is_empty() && s != "." && s != ".."))).then_some((trimmed, trail))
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

struct MemInner {
  state: RwLock<State>,
  watchers: WatchHub,
  next_ver: AtomicU64,
  max_file_bytes: u64,
  quota: Arc<MemoryQuota>,
}
impl MemInner {
  #[inline]
  fn next_ver(&self) -> u64 {
    self.next_ver.fetch_add(1, Ordering::Relaxed) + 1
  }
}

struct MemoryFileHandle {
  handle_id: u64,
  fs: Arc<MemInner>,
  node: Arc<RwLock<FileNode>>,
  root: String,
  key: String,
  url: Url,
  can_read: bool,
  can_write: bool,
  append: bool,
  closed: AtomicBool,
  held_lock: AtomicU8,
}
impl MemoryFileHandle {
  fn check_open(&self) -> FsResult<()> {
    ensure(!self.closed.load(Ordering::Acquire), || inv_path(&self.url, "file handle is closed"))
  }
  fn check_access(&self, allowed: bool, op: &str) -> FsResult<()> {
    self.check_open()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.url, format!("file handle not opened for {op}")))
  }
  fn acquire_lock(&self, exclusive: bool, waiter: Option<(&mut Option<u64>, &Waker)>) -> FsResult<bool> {
    self.check_open()?;
    let (ok, wakers) = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      self.check_open()?;
      let cur = self.held_lock.load(Ordering::Relaxed);
      let (ok, wakers) = match (exclusive, cur) {
        (true, LOCK_EXCLUSIVE) | (false, LOCK_SHARED) => (true, Vec::new()),
        (true, _) if lk.exclusive.is_some() || lk.shared > usize::from(cur == LOCK_SHARED) => (false, Vec::new()),
        (true, _) => ((lk.shared -= usize::from(cur == LOCK_SHARED), lk.exclusive = Some(self.handle_id), self.held_lock.store(LOCK_EXCLUSIVE, Ordering::Relaxed)), (true, Vec::new())).1,
        (false, LOCK_EXCLUSIVE) => ((lk.exclusive = None, lk.shared += 1, self.held_lock.store(LOCK_SHARED, Ordering::Relaxed)), (true, lk.waiters.take_all())).1,
        (false, _) if lk.exclusive.is_some() => (false, Vec::new()),
        (false, _) => ((lk.shared += 1, self.held_lock.store(LOCK_SHARED, Ordering::Relaxed)), (true, Vec::new())).1,
      };
      if let Some((slot, waker)) = waiter {
        if ok { lk.waiters.unregister(slot) } else { lk.waiters.register(slot, waker) }
      }
      (ok, wakers)
    };
    WaiterQueue::wake(wakers);
    Ok(ok)
  }
  fn release_lock(&self, wake_always: bool) {
    let wakers = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      let cur = self.held_lock.swap(LOCK_NONE, Ordering::Relaxed);
      match cur {
        LOCK_SHARED => lk.shared = lk.shared.saturating_sub(1),
        LOCK_EXCLUSIVE if lk.exclusive == Some(self.handle_id) => lk.exclusive = None,
        _ => {}
      }
      if cur != LOCK_NONE || wake_always { lk.waiters.take_all() } else { Vec::new() }
    };
    WaiterQueue::wake(wakers);
  }
  fn mutate_node_ex<T>(&self, bump_mtime: bool, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.check_access(self.can_write, "writing")?;
    let out = {
      let mut g = write(&self.node);
      let out = f(&mut g)?;
      if bump_mtime {
        g.meta.mtime = now_millis();
      }
      g.version = self.fs.next_ver();
      out
    };
    if self.fs.watchers.has_any() && read(&self.fs.state).entry(&self.root, &self.key).and_then(Entry::file_node).is_some_and(|n| Arc::ptr_eq(n, &self.node)) {
      self.fs.watchers.dispatch((self.root.clone(), vec![(self.key.clone(), false, WatchEventKind::Modify)]));
    }
    Ok(out)
  }
  fn mutate_node<T>(&self, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.mutate_node_ex(true, f)
  }
  fn write_impl(&self, offset: u64, data: Vec<u8>) -> FsResult<(usize, u64)> {
    if data.is_empty() {
      return self.check_access(self.can_write, "writing").map(|()| (0, offset));
    }
    self.mutate_node(|g| {
      let (n, max) = (data.len(), self.fs.max_file_bytes);
      let start_u64 = if self.append { g.data.len() as u64 } else { offset };
      let end_u64 = start_u64.checked_add(n as u64).ok_or_else(|| size_limit_err(u64::MAX, max, &self.url))?;
      ensure(end_u64 <= max, || size_limit_err(end_u64, max, &self.url))?;
      let end = usize::try_from(end_u64).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "write offset overflow"))?;
      let new_len = end_u64.max(g.data.len() as u64);
      g.quota.bytes.adjust(g.tracked_bytes, new_len, &self.url)?;
      let vec = Arc::make_mut(&mut g.data);
      if self.append {
        vec.extend_from_slice(&data);
      } else {
        (end > vec.len()).then(|| vec.resize(end, 0));
        vec[start_u64 as usize..end].copy_from_slice(&data);
      }
      (g.tracked_bytes = new_len, Ok((n, end_u64))).1
    })
  }
  fn write_vectored_impl(&self, offset: u64, bufs: Vec<Vec<u8>>) -> FsResult<(usize, u64)> {
    self.check_access(self.can_write, "writing")?;
    let total_u64: u64 = bufs.iter().try_fold(0u64, |acc, b| acc.checked_add(b.len() as u64)).ok_or_else(|| size_limit_err(u64::MAX, self.fs.max_file_bytes, &self.url))?;
    if total_u64 == 0 {
      return Ok((0, offset));
    }
    let total = usize::try_from(total_u64).map_err(|_| size_limit_err(total_u64, self.fs.max_file_bytes, &self.url))?;
    self.mutate_node(|g| {
      let max = self.fs.max_file_bytes;
      let start_u64 = if self.append { g.data.len() as u64 } else { offset };
      let end_u64 = start_u64.checked_add(total_u64).ok_or_else(|| size_limit_err(u64::MAX, max, &self.url))?;
      ensure(end_u64 <= max, || size_limit_err(end_u64, max, &self.url))?;
      let end = usize::try_from(end_u64).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "write offset overflow"))?;
      let new_len = end_u64.max(g.data.len() as u64);
      g.quota.bytes.adjust(g.tracked_bytes, new_len, &self.url)?;
      let vec = Arc::make_mut(&mut g.data);
      if self.append {
        vec.reserve(total);
        for b in &bufs {
          vec.extend_from_slice(b);
        }
      } else {
        (end > vec.len()).then(|| vec.resize(end, 0));
        let mut pos = start_u64 as usize;
        for b in &bufs {
          vec[pos..pos + b.len()].copy_from_slice(b);
          pos += b.len();
        }
      }
      (g.tracked_bytes = new_len, Ok((total, end_u64))).1
    })
  }
  fn lock_fut(&self, exclusive: bool) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(WaiterFuture::new(
      move |slot, waker| match self.acquire_lock(exclusive, Some((slot, waker))) {
        Ok(false) => Poll::Pending,
        res => Poll::Ready(res.map(|_| ())),
      },
      move |slot| lock(&read(&self.node).lock).waiters.unregister(slot),
    ))
  }
}
impl FileHandle for MemoryFileHandle {
  fwd_file_handle! {
    read_at(&self, offset: u64, len: usize) -> Vec<u8> => ready_fut((|| {
      self.check_access(self.can_read, "reading")?;
      let g = read(&self.node);
      if len == 0 || offset >= g.data.len() as u64 { return Ok(Vec::new()); }
      let start = offset as usize;
      Ok(g.data[start..start.saturating_add(len.min(MAX_READ_AT_LEN)).min(g.data.len())].to_vec())
    })());
    read_vectored_at(&self, offset: u64, lens: Vec<usize>) -> Vec<Vec<u8>> => ready_fut((|| {
      self.check_access(self.can_read, "reading")?;
      let g = read(&self.node);
      let mut out = Vec::with_capacity(lens.len());
      if offset >= g.data.len() as u64 {
        out.resize_with(lens.len(), Vec::new);
        return Ok(out);
      }
      let (mut pos, mut rem) = (offset as usize, MAX_READ_AT_LEN);
      for len in lens {
        let take = len.min(rem).min(g.data.len().saturating_sub(pos));
        out.push(if take == 0 { Vec::new() } else { g.data[pos..pos + take].to_vec() });
        pos += take;
        rem -= take;
      }
      Ok(out)
    })());
    write_at(&self, offset: u64, data: Vec<u8>) -> usize => ready_fut(self.write_impl(offset, data).map(|(n, _)| n));
    write_vectored_at(&self, offset: u64, bufs: Vec<Vec<u8>>) -> usize => ready_fut(self.write_vectored_impl(offset, bufs).map(|(n, _)| n));
    append_write(&self, offset: u64, data: Vec<u8>) -> (usize, u64) => ready_fut(self.write_impl(offset, data));
    append_write_vectored(&self, offset: u64, bufs: Vec<Vec<u8>>) -> (usize, u64) => ready_fut(self.write_vectored_impl(offset, bufs));
    truncate(&self, len: u64) -> () => ready_fut(self.mutate_node(|g| truncate_node(g, len, self.fs.max_file_bytes, &self.url)));
    stat(&self) -> Stats => ready_fut(self.check_open().map(|()| {
      let g = read(&self.node);
      g.meta.stats(EntryType::File, g.data.len() as u64, Some(format_version(g.version)))
    }));
    set_permissions(&self, mode: u32) -> () => ready_fut(self.mutate_node_ex(false, |g| {
      g.meta.mode = mode & 0o7777;
      Ok(())
    }));
    set_times(&self, times: FileTimes) -> () => ready_fut(self.mutate_node_ex(false, |g| {
      if let Some(mt) = times.modified_ms {
        g.meta.mtime = mt;
      }
      if let Some(at) = times.accessed_ms {
        g.meta.atime = at;
      }
      Ok(())
    }));
    sync_data(&self) -> () => ready_fut(self.check_open());
    sync_all(&self) -> () => ready_fut(self.check_open());
    lock(&self) -> () => self.lock_fut(true);
    lock_shared(&self) -> () => self.lock_fut(false);
    try_lock(&self) -> () => ready_fut(self.acquire_lock(true, None).and_then(|ok| ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))));
    try_lock_shared(&self) -> () => ready_fut(self.acquire_lock(false, None).and_then(|ok| ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))));
    unlock(&self) -> () => ready_fut(self.check_open().map(|()| self.release_lock(false)));
    close(&self) -> () => ready_fut((self.closed.store(true, Ordering::Release), self.release_lock(true), Ok(())).2);
  }
}
impl Drop for MemoryFileHandle {
  fn drop(&mut self) {
    (self.held_lock.load(Ordering::Relaxed) != LOCK_NONE).then(|| self.release_lock(false));
  }
}

pub struct MemoryFs {
  inner: Arc<MemInner>,
}
impl Default for MemoryFs {
  fn default() -> Self {
    Self::new()
  }
}
impl MemoryFs {
  pub const DEFAULT_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
  pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
  pub const DEFAULT_MAX_ENTRIES: usize = 100_000;
  pub const FULL_CAPABILITIES: Capabilities = Capabilities {
    range: Some(RangeCapability::Signed),
    atomic: true,
    exclusive: true,
    conditional: ConditionalCapabilities { stat: true, read: true, write: true },
    append: true,
    local_confinement: false,
  };
  pub fn new() -> Self {
    Self::with_limits(Self::DEFAULT_MAX_FILE_BYTES, Self::DEFAULT_MAX_TOTAL_BYTES, Self::DEFAULT_MAX_ENTRIES)
  }
  pub fn with_max_file_bytes(max_file_bytes: u64) -> Self {
    Self::with_limits(max_file_bytes, Self::DEFAULT_MAX_TOTAL_BYTES.max(max_file_bytes), Self::DEFAULT_MAX_ENTRIES)
  }
  pub fn with_limits(max_file_bytes: u64, max_total_bytes: u64, max_entries: usize) -> Self {
    let ctr = |max, label, unit| QuotaCounter { max: AtomicU64::new(max), cur: AtomicU64::new(0), label, unit };
    let quota = Arc::new(MemoryQuota { bytes: ctr(max_total_bytes, "total size", "bytes"), entries: ctr(max_entries as u64, "entry count", "entries") });
    Self { inner: Arc::new(MemInner { state: RwLock::new(State::default()), watchers: WatchHub::default(), next_ver: AtomicU64::new(0), max_file_bytes, quota }) }
  }
  pub fn with_max_total_bytes(self, max_total_bytes: u64) -> Self {
    self.inner.quota.bytes.max.store(max_total_bytes, Ordering::Release);
    self
  }
  pub fn with_max_entries(self, max_entries: usize) -> Self {
    self.inner.quota.entries.max.store(max_entries as u64, Ordering::Release);
    self
  }
  pub fn max_file_bytes(&self) -> u64 {
    self.inner.max_file_bytes
  }
  pub fn max_total_bytes(&self) -> u64 {
    self.inner.quota.bytes.max.load(Ordering::Acquire)
  }
  pub fn max_entries(&self) -> usize {
    self.inner.quota.entries.max.load(Ordering::Acquire) as usize
  }
  pub fn total_bytes(&self) -> u64 {
    self.inner.quota.bytes.cur.load(Ordering::Acquire)
  }
  pub fn entry_count(&self) -> usize {
    self.inner.quota.entries.cur.load(Ordering::Acquire) as usize
  }
  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = match mount_prefix {
      "" => parse_url("memory:///")?,
      s if s.ends_with(':') => parse_url(&format!("{s}///"))?,
      s => {
        let mut u = parse_url(s)?;
        (crate::assert_location(&u)?, ensure_trailing_slash(&mut u), u).2
      }
    };
    fn visit(inner: &MemInner, st: &mut State, now: i64, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) { parse_url(k).and_then(|u| crate::assert_location(&u).map(|()| u))? } else { resolve_path(k.as_str(), Some(base))? };
        let loc = locate(url)?;
        if let MemoryTree::File(data) = v {
          check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
          ensure((data.len() as u64) <= inner.max_file_bytes, || size_limit_err(data.len() as u64, inner.max_file_bytes, &loc.url))?;
        }
        let dir_depth = loc.segs.len() - usize::from(matches!(v, MemoryTree::File(_)));
        let mut cur = String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum());
        let store = st.root_mut(&loc.root, now);
        for seg in &loc.segs[..dir_depth] {
          push_seg(&mut cur, seg);
          match store.entries.get(&cur) {
            Some(e) if e.is_dir() => {}
            Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
            None => store.insert_dir(&inner.quota, cur.clone(), now, &loc.url)?,
          }
        }
        match v {
          MemoryTree::File(data) => {
            push_seg(&mut cur, &loc.segs[dir_depth]);
            let prev = store.entries.get(&cur);
            ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
            inner.quota.reserve_file(prev, data.len() as u64, &loc.url)?;
            store.touch_parent(&cur, now);
            store.insert(cur, Entry::file(data.clone(), Arc::clone(&inner.quota), now, 0o644, inner.next_ver()));
          }
          MemoryTree::Dir(children) => {
            let mut sub = loc.url;
            ensure_trailing_slash(&mut sub);
            visit(inner, st, now, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    visit(&self.inner, &mut write(&self.inner.state), now_millis(), tree, &base)
  }
  fn with_write<T>(&self, f: impl FnOnce(&mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> FsResult<T> {
    let (val, pending) = f(&mut write(&self.inner.state), self.inner.watchers.has_any())?;
    if let Some(b) = pending {
      self.inner.watchers.dispatch(b);
    }
    Ok(val)
  }
  fn read_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &State) -> FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| f(loc, &read(&self.inner.state))))
  }
  fn write_op<'a, T: Send + 'a>(&self, url: Url, f: impl FnOnce(Loc, &mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> BoxFuture<'a, FsResult<T>> {
    ready_fut(locate(url).and_then(|loc| self.with_write(|st, hw| f(loc, st, hw))))
  }
  fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut Meta)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let entry = exists.then(|| st.roots.get_mut(&loc.root).and_then(|m| m.entries.get_mut(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = entry.is_dir();
      check_trail_dir(loc.trail, is_dir, &loc.url)?;
      match &entry.kind {
        EntryKind::File(node) => {
          let mut g = write(node);
          f(&mut g.meta);
          g.version = self.inner.next_ver();
        }
        _ => f(&mut entry.meta),
      }
      Ok(((), (!is_dir).then(|| pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)).flatten()))
    })
  }
  #[inline]
  fn read_lookup<T>(
    &self, url: Url, follow: bool, has_im: bool, file_only: bool, on_virtual_root: Option<fn() -> T>, f: impl FnOnce(&RootStore, &str, &Entry, bool, &Url) -> FsResult<T>,
  ) -> FsResult<T> {
    if let Some((key, trail)) = fast_key(&url) {
      file_only.then(|| check_file_target(trail, key.is_empty(), has_im, &url)).transpose()?;
      let (root, st) = (fast_root(&url), read(&self.inner.state));
      match (st.roots.get(root.as_ref()), on_virtual_root) {
        (None, Some(vr)) if key.is_empty() => return Ok(vr()),
        (Some(store), _) if store.symlink_count == 0 => {
          if let Some(entry) = store.entries.get(key) {
            return f(store, key, entry, trail, &url);
          }
        }
        _ => {}
      }
    }
    let loc = locate(url)?;
    file_only.then(|| check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)).transpose()?;
    let st = read(&self.inner.state);
    if loc.segs.is_empty()
      && !st.roots.contains_key(&loc.root)
      && let Some(vr) = on_virtual_root
    {
      return Ok(vr());
    }
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if follow || loc.trail { FOLLOW } else { NO_FOLLOW }).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
    let miss = || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found");
    let store = st.roots.get(&loc.root).ok_or_else(miss)?;
    let entry = exists.then(|| store.entries.get(&key)).flatten().ok_or_else(miss)?;
    f(store, &key, entry, loc.trail, &loc.url)
  }
  #[inline]
  fn write_in_store(
    &self, store: &mut RootStore, (root, key, url): (&str, &str, &Url), incoming: &mut Option<Vec<u8>>, opts: &WriteOptions, (now, hw): (i64, bool),
  ) -> FsResult<(WriteResult, Option<PendingBatch>)> {
    let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
    let (ver, kind) = if let Some(entry) = store.entries.get_mut(key) {
      let node = entry.file_node().ok_or_else(|| match (opts.if_match.is_some(), opts.exclusive) {
        (true, _) => fserr(FsErrorCode::VersionMismatch, url, "version mismatch"),
        (false, true) => err(FsErrorCode::AlreadyExists, url),
        (false, false) => err(FsErrorCode::IsADirectory, url),
      })?;
      let (prev_mode, ver) = {
        let mut g = write(node);
        check_ver(g.version, &opts.if_match, url)?;
        ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
        let ver = self.inner.next_ver();
        if opts.atomic && !opts.append {
          (Some(g.meta.mode), ver)
        } else {
          let new_len = if opts.append { (g.data.len() as u64).saturating_add(inc_len) } else { inc_len };
          ensure(!opts.append || new_len <= self.inner.max_file_bytes, || size_limit_err(new_len, self.inner.max_file_bytes, url))?;
          self.inner.quota.bytes.adjust(g.tracked_bytes, new_len, url)?;
          let inc = incoming.take().unwrap_or_default();
          match (opts.append, Arc::get_mut(&mut g.data)) {
            (true, _) => Arc::make_mut(&mut g.data).extend_from_slice(&inc),
            (false, Some(v)) => *v = inc,
            (false, None) => g.data = Arc::new(inc),
          }
          (g.tracked_bytes, g.meta.mtime, g.version) = (new_len, now, ver);
          if let Some(m) = opts.mode {
            g.meta.mode = m & 0o7777;
          }
          (None, ver)
        }
      };
      if let Some(pm) = prev_mode {
        self.inner.quota.reserve_replace(Some(entry), inc_len, url)?;
        *entry = Entry::file(incoming.take().unwrap_or_default(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(pm) & 0o7777, ver);
      }
      store.touch_parent(key, now);
      (ver, WatchEventKind::Modify)
    } else {
      ensure(opts.if_match.is_none(), || fserr(FsErrorCode::VersionMismatch, url, "version mismatch"))?;
      self.inner.quota.reserve_file(None, inc_len, url)?;
      let ver = self.inner.next_ver();
      store.touch_parent(key, now);
      store.insert(key.to_owned(), Entry::file(incoming.take().unwrap_or_default(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(0o644) & 0o7777, ver));
      (ver, WatchEventKind::Create)
    };
    Ok((WriteResult { version: Some(format_version(ver)) }, pending_one(hw, root, key, false, kind)))
  }
  fn remove_in_store(&self, store: &mut RootStore, (root, key): (&str, &str), (trail, recursive, hw): (bool, bool, bool), url: &Url) -> FsResult<Option<PendingBatch>> {
    let is_dir = store.entries.get(key).ok_or_else(|| err(FsErrorCode::NotFound, url))?.is_dir();
    check_trail_dir(trail, is_dir, url)?;
    ensure(!(is_dir && !recursive && store.children.get(key).is_some_and(|s| !s.is_empty())), || fserr(FsErrorCode::DirectoryNotEmpty, url, "dir not empty"))?;
    let mut keys = if is_dir && recursive { store.collect_subtree_keys(key) } else { vec![key.to_owned()] };
    keys.reverse();
    let mut events = Vec::with_capacity(if hw { keys.len() } else { 0 });
    for k in keys {
      if let Some(e) = store.remove(&k) {
        self.inner.quota.entries.cur.fetch_sub(1, Ordering::AcqRel);
        hw.then(|| events.push((k, e.is_dir(), if e.is_dir() { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })));
      }
    }
    store.touch_parent(key, now_millis());
    Ok((hw && !events.is_empty()).then_some((root.to_owned(), events)))
  }
  fn try_fast_write<T>(&self, url: &Url, f: impl FnOnce(&mut RootStore, &str, &str, bool, bool) -> FsResult<(Option<T>, Option<PendingBatch>)>) -> FsResult<Option<T>> {
    let Some((key, trail)) = fast_key(url).filter(|(k, _)| !k.is_empty()) else { return Ok(None) };
    let root = fast_root(url);
    self.with_write(|st, hw| {
      let Some(store) = st.roots.get_mut(root.as_ref()).filter(|s| s.symlink_count == 0) else { return Ok((None, None)) };
      f(store, root.as_ref(), key, trail, hw)
    })
  }
  fn apply_write(&self, url: Url, incoming: Vec<u8>, opts: WriteOptions) -> FsResult<WriteResult> {
    let (mut incoming, has_im) = (Some(incoming), opts.if_match.is_some());
    if let Some((key, trail)) = fast_key(&url) {
      check_file_target(trail, key.is_empty(), has_im, &url)?;
      if let Some(res) = self.try_fast_write(&url, |store, root, key, _, hw| {
        if !store.can_fast_write(key) {
          return Ok((None, None));
        }
        let now = now_millis();
        store.ensure_root(now);
        self.write_in_store(store, (root, key, &url), &mut incoming, &opts, (now, hw)).map(|(r, p)| (Some(r), p))
      })? {
        return Ok(res);
      }
    }
    let loc = locate(url)?;
    check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)?;
    self.with_write(|st, hw| {
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, _) = st.resolve(&loc.root, &loc.segs, &loc.url, if opts.exclusive { NO_FOLLOW_MISS } else { FOLLOW_MISS }).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      self.write_in_store(store, (&loc.root, &key, &loc.url), &mut incoming, &opts, (now, hw))
    })
  }
  fn fast_stat_in(store: Option<&RootStore>, key: &str, trail: bool, url: &Url) -> Option<FsResult<crate::ResolveAndStatResult>> {
    match store {
      None if key.is_empty() => Some(Ok(crate::ResolveAndStatResult { url: url.clone(), stats: virtual_root_stats() })),
      Some(s) if s.symlink_count == 0 => s.entries.get(key).map(|entry| check_trail_dir(trail, entry.is_dir(), url).map(|()| crate::ResolveAndStatResult { url: url.clone(), stats: entry.stats() })),
      _ => None,
    }
  }
  fn readdir_sync(&self, url: Url) -> FsResult<Vec<DirEntry>> {
    self.read_lookup(url, true, false, false, Some(Vec::new), |store, key, entry, _, u| ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u)).map(|()| store.direct_children(key)))
  }
  fn resolve_and_stat_one(st: &State, url: &Url, follow: bool) -> FsResult<crate::ResolveAndStatResult> {
    let fl = follow || crate::path::is_trailing_dir(url);
    if let Some((key, trail)) = fast_key(url)
      && let Some(res) = Self::fast_stat_in(st.roots.get(fast_root(url).as_ref()), key, trail, url)
    {
      return res;
    }
    let loc = locate(url.clone())?;
    if loc.segs.is_empty() && !st.roots.contains_key(&loc.root) {
      return Ok(crate::ResolveAndStatResult { url: key_to_url(&loc.root, "", loc.trail)?, stats: virtual_root_stats() });
    }
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, if fl { FOLLOW } else { NO_FOLLOW })?;
    let entry = st.require_entry(&loc.root, &key, exists, &loc.url)?;
    check_trail_dir(loc.trail, entry.is_dir(), &loc.url)?;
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
    Some(locate(url.clone()).and_then(|loc| {
      let (key, _) = read(&self.inner.state).resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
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
    let inner = Arc::clone(&self.inner);
    let prefix = loc.segs.join("/");
    let id = inner.watchers.register(&loc.root, &prefix, watcher.options().recursive, Arc::downgrade(&watcher), filter)?;
    watcher.emit_ready();
    Ok(Box::new(move || inner.watchers.unregister(id)))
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
          let guard = read(entry.file_node().ok_or_else(|| dir_err(has_im, u))?);
          check_ver(guard.version, &opts.if_match, u)?;
          let (from, to) = clamp_range(opts.start, opts.end, guard.data.len() as u64);
          Ok((guard.data[from as usize..to as usize].to_vec(), guard.version))
        })
        .map(|(bytes, ver)| ReadResult { stream: bytes_stream(bytes), version: Some(format_version(ver)) }),
    )
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    ready_fut((|| {
      ensure((data.len() as u64) <= self.inner.max_file_bytes, || size_limit_err(data.len() as u64, self.inner.max_file_bytes, &url))?;
      self.apply_write(url, data, opts)
    })())
  }
  fn write(&self, url: Url, body: ByteStream, opts: WriteOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    let cap = self.inner.max_file_bytes.min(self.max_total_bytes());
    Box::pin(async move {
      let data = collect_stream_with(body, |total| ensure(total <= cap, || size_limit_err(total, cap, &url))).await?;
      self.apply_write(url, data, opts)
    })
  }
  fn copy(&self, src: Url, dest: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.copy_with(src, dest, CopyOptions::default(), ctx)
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      check_file_target(sl.trail, sl.segs.is_empty(), false, &sl.url)?;
      check_file_target(dl.trail, dl.segs.is_empty(), false, &dl.url)?;
      let (s_key, s_ok) = st.resolve(&sl.root, &sl.segs, &sl.url, FOLLOW)?;
      let src_node = st.require_entry(&sl.root, &s_key, s_ok, &sl.url)?.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, &sl.url))?;
      let (data, mut meta, len) = {
        let g = read(src_node);
        (Arc::clone(&g.data), g.meta, g.data.len() as u64)
      };
      ensure(len <= self.inner.max_file_bytes, || size_limit_err(len, self.inner.max_file_bytes, &dl.url))?;
      let now = now_millis();
      st.root_mut(&dl.root, now);
      let (d_key, d_ok) = st.resolve(&dl.root, &dl.segs, &dl.url, if opts.force { FOLLOW_MISS } else { NO_FOLLOW_MISS })?;
      ensure(!d_key.is_empty(), || err(FsErrorCode::IsADirectory, &dl.url))?;
      let prev = d_ok.then(|| st.entry(&dl.root, &d_key)).flatten();
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
      if !opts.force && prev.is_some() {
        return if opts.error_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, None)) };
      }
      if opts.force && sl.root == dl.root && s_key == d_key {
        return Ok((len, None));
      }
      let created = prev.is_none();
      self.inner.quota.reserve_file(prev, len, &dl.url)?;
      let (ver, store) = (self.inner.next_ver(), st.root_mut(&dl.root, now));
      store.touch_parent(&d_key, now);
      meta.birthtime = now;
      (!opts.preserve_timestamps).then(|| (meta.mtime, meta.atime) = (now, now));
      store.insert(d_key.clone(), Entry::file_arc(data, Arc::clone(&self.inner.quota), meta, ver));
      Ok((len, pending_one(hw, &dl.root, &d_key, false, if created { WatchEventKind::Create } else { WatchEventKind::Modify })))
    })
  }
  fn symlink(&self, target: String, link: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(link, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
      ensure(!target.is_empty(), || FsError::invalid_path(Some(loc.url.clone()), "invalid symlink target"))?;
      let now = now_millis();
      st.root_mut(&loc.root, now);
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
      ensure(!key.is_empty(), || err(FsErrorCode::IsADirectory, &loc.url))?;
      ensure(!exists, || err(FsErrorCode::AlreadyExists, &loc.url))?;
      self.inner.quota.entries.reserve(1, &loc.url)?;
      let store = st.root_mut(&loc.root, now);
      store.touch_parent(&key, now);
      store.insert(key.clone(), Entry { kind: EntryKind::Symlink(target), meta: Meta::new(now, 0o777) });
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
    ready_fut(self.mutate_meta(url, |m| m.mode = mode & 0o7777))
  }
  fn truncate(&self, url: Url, len: u64, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(url, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), false, &loc.url)?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let node = st.require_entry(&loc.root, &key, exists, &loc.url)?.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, &loc.url))?;
      let mut g = write(node);
      truncate_node(&mut g, len, self.inner.max_file_bytes, &loc.url)?;
      (g.meta.mtime, g.version) = (now_millis(), self.inner.next_ver());
      Ok(((), pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)))
    })
  }
  fn set_times(&self, url: Url, times: FileTimes, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut(self.mutate_meta(url, |m| {
      if let Some(mt) = times.modified_ms {
        m.mtime = mt;
      }
      if let Some(at) = times.accessed_ms {
        m.atime = at;
      }
    }))
  }
  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.write_op(src, |sl, st, hw| {
      let dl = locate(dest)?;
      ensure(sl.root == dl.root, || fserr(FsErrorCode::CrossesDevices, &sl.url, "cross-root rename"))?;
      ensure(!sl.segs.is_empty() && !dl.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let ((s_key, s_ok), (d_key, d_ok)) = (st.resolve(&sl.root, &sl.segs, &sl.url, NO_FOLLOW)?, st.resolve(&dl.root, &dl.segs, &dl.url, NO_FOLLOW_MISS)?);
      ensure(!s_key.is_empty() && !d_key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &sl.url, "cannot rename root"))?;
      let store = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      let src_dir = s_ok.then(|| store.entries.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
      ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
      if s_key == d_key {
        return Ok(((), None));
      }
      ensure(!d_key.starts_with(&format!("{s_key}/")), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
      if let Some(dn) = d_ok.then(|| store.entries.get(&d_key)).flatten() {
        ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
        ensure(!(dn.is_dir() && store.children.get(&d_key).is_some_and(|s| !s.is_empty())), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
      }
      let now = now_millis();
      store.remove(&d_key).map(|_| self.inner.quota.entries.cur.fetch_sub(1, Ordering::AcqRel));
      let mut keys = if src_dir { store.collect_subtree_keys(&s_key) } else { vec![s_key.clone()] };
      keys.reverse();
      let detached: Vec<_> =
        keys.into_iter().filter_map(|old_k| Some((old_k.clone(), if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) }, store.remove(&old_k)?))).collect();
      let (mut removes, mut creates) = if hw { (Vec::with_capacity(detached.len() * 2), Vec::with_capacity(detached.len())) } else { (Vec::new(), Vec::new()) };
      for (old_k, new_k, entry) in detached.into_iter().rev() {
        if hw {
          let is_d = entry.is_dir();
          removes.push((old_k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          let k = match (is_d, d_ok && !src_dir) {
            (true, _) => WatchEventKind::CreateDir,
            (_, true) => WatchEventKind::Modify,
            _ => WatchEventKind::Create,
          };
          creates.push((new_k.clone(), is_d, k));
        }
        store.insert(new_k, entry);
      }
      removes.extend(creates);
      store.touch_parent(&s_key, now);
      store.touch_parent(&d_key, now);
      Ok(((), hw.then_some((sl.root, removes))))
    })
  }
  fn open(&self, url: Url, opts: OpenOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Box<dyn FileHandle>>> {
    if let Err(e) = validate_open_opts(&opts, &url) {
      return ready_fut(Err(e));
    }
    let has_im = opts.if_match.is_some();
    self.write_op(url, |loc, st, hw| {
      check_file_target(loc.trail, loc.segs.is_empty(), has_im, &loc.url)?;
      let (now, allow_create) = (now_millis(), !has_im && (opts.create || opts.create_new));
      allow_create.then(|| st.root_mut(&loc.root, now));
      let mode = match (opts.create_new, allow_create) {
        (true, _) => NO_FOLLOW_MISS,
        (false, true) => FOLLOW_MISS,
        _ => FOLLOW,
      };
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let (node, pending) = if exists {
        ensure(!opts.create_new, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let node = Arc::clone(st.entry(&loc.root, &key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.file_node().ok_or_else(|| dir_err(has_im, &loc.url))?);
        let pending = {
          let mut g = write(&node);
          check_ver(g.version, &opts.if_match, &loc.url)?;
          opts
            .truncate
            .then(|| {
              let _ = truncate_node(&mut g, 0, self.inner.max_file_bytes, &loc.url);
              (g.meta.mtime, g.version) = (now, self.inner.next_ver());
              pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)
            })
            .flatten()
        };
        (node, pending)
      } else {
        ensure(!has_im, || fserr(FsErrorCode::VersionMismatch, &loc.url, "version mismatch"))?;
        ensure(allow_create, || err(FsErrorCode::NotFound, &loc.url))?;
        self.inner.quota.entries.reserve(1, &loc.url)?;
        let entry = Entry::file(Vec::new(), Arc::clone(&self.inner.quota), now, opts.mode.unwrap_or(0o644) & 0o7777, self.inner.next_ver());
        let node = Arc::clone(entry.file_node().unwrap());
        let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        store.touch_parent(&key, now);
        store.insert(key.clone(), entry);
        (node, pending_one(hw, &loc.root, &key, false, WatchEventKind::Create))
      };
      let h = MemoryFileHandle {
        handle_id: NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
        fs: Arc::clone(&self.inner),
        node,
        root: loc.root,
        key,
        url: loc.url,
        can_read: opts.read,
        can_write: opts.write || opts.append,
        append: opts.append,
        closed: AtomicBool::new(false),
        held_lock: AtomicU8::new(LOCK_NONE),
      };
      Ok((Box::new(h) as Box<dyn FileHandle>, pending))
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut((|| {
      let fast = self.try_fast_write(&url, |store, root, key, trail, hw| {
        store.entries.contains_key(key).then(|| self.remove_in_store(store, (root, key), (trail, recursive, hw), &url)).transpose().map(|p| (p.is_some().then_some(()), p.flatten()))
      })?;
      if fast.is_some() {
        return Ok(());
      }
      let loc = locate(url)?;
      self.with_write(|st, hw| {
        ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
        ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
        let store = st.roots.get_mut(&loc.root).filter(|_| exists).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        Ok(((), self.remove_in_store(store, (&loc.root, &key), (loc.trail, recursive, hw), &loc.url)?))
      })
    })())
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut(self.read_lookup(url, follow, false, false, Some(virtual_root_stats), |_, _, entry, trail, u| check_trail_dir(trail, entry.is_dir(), u).map(|()| entry.stats())))
  }
  fn statfs(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::StatFs>> {
    const BSIZE: u64 = 4096;
    ready_fut(self.read_lookup(url, true, false, false, Some(|| ()), |_, _, entry, trail, u| check_trail_dir(trail, entry.is_dir(), u)).map(|()| {
      let (max_bytes, max_entries) = (self.max_total_bytes(), self.max_entries() as u64);
      let bfree = max_bytes.saturating_sub(self.total_bytes()) / BSIZE;
      crate::StatFs { fs_type: 0, bsize: BSIZE, blocks: max_bytes / BSIZE, bfree, bavail: bfree, files: max_entries, ffree: max_entries.saturating_sub(self.entry_count() as u64) }
    }))
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::ResolveAndStatResult>> {
    ready_fut(Self::resolve_and_stat_one(&read(&self.inner.state), &url, follow))
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<crate::ResolveAndStatResult>>> {
    let st = read(&self.inner.state);
    let mut last_root: Option<(Cow<'_, str>, &RootStore)> = None;
    let out = urls
      .iter()
      .map(|u| {
        if let Some((key, trail)) = fast_key(u) {
          let root = fast_root(u);
          let store = match &last_root {
            Some((lr, ls)) if lr.as_ref() == root.as_ref() => Some(*ls),
            _ => st.roots.get(root.as_ref()).inspect(|s| last_root = Some((root, *s))),
          };
          if let Some(res) = Self::fast_stat_in(store, key, trail, u) {
            return res;
          }
        }
        Self::resolve_and_stat_one(&st, u, opts.follow)
      })
      .collect();
    Box::pin(std::future::ready(out))
  }
  fn walk(
    &self, root: Url, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>, _ctx: &OpContext,
  ) -> Option<BoxStream<'static, FsResult<WalkEntry>>> {
    Some(Box::pin(MemoryWalkState { fs: Arc::clone(&self.inner), root_key: None, base_url: None, driver: WalkDriver::new(root, opts, exclude, matcher, policy), batch: VecDeque::new() }))
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    ready_fut(self.readdir_sync(url).map(|entries| Box::pin(stream::iter(entries.into_iter().map(Ok))) as DirEntryStream))
  }
  fn readdir_all(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
    ready_fut(self.readdir_sync(url))
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut((|| {
      if !recursive
        && self
          .try_fast_write(&url, |store, root, key, _, hw| {
            let now = now_millis();
            store.ensure_root(now);
            ensure(!store.entries.contains_key(key), || err(FsErrorCode::AlreadyExists, &url))?;
            let Some(p) = store.entries.get(split_parent_name(key).0) else { return Ok((None, None)) };
            ensure(p.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
            store.insert_dir(&self.inner.quota, key.to_owned(), now, &url)?;
            Ok((Some(()), pending_one(hw, root, key, true, WatchEventKind::CreateDir)))
          })?
          .is_some()
      {
        return Ok(());
      }
      let loc = locate(url)?;
      self.with_write(|st, hw| {
        if loc.segs.is_empty() {
          return if recursive { Ok(((), None)) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
        }
        let now = now_millis();
        st.root_mut(&loc.root, now);
        if !recursive {
          let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
          ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
          st.root_mut(&loc.root, now).insert_dir(&self.inner.quota, key.clone(), now, &loc.url)?;
          Ok(((), pending_one(hw, &loc.root, &key, true, WatchEventKind::CreateDir)))
        } else {
          let (mut cur, mut events) = (String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum()), Vec::new());
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            push_seg(&mut cur, seg);
            let et = match st.entry(&loc.root, &cur).map(Entry::entry_type) {
              Some(EntryType::Symlink) => {
                let cur_segs: Vec<String> = cur.split('/').map(str::to_owned).collect();
                let (res, ok) = st.resolve(&loc.root, &cur_segs, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
                let t = ok.then(|| st.entry(&loc.root, &res)).flatten().ok_or_else(|| err(FsErrorCode::AlreadyExists, &loc.url))?;
                if t.is_dir() { (cur = res, Some(EntryType::Directory)).1 } else { Some(EntryType::File) }
              }
              other => other,
            };
            match et {
              Some(EntryType::Directory) if is_last => return Ok(((), None)),
              Some(EntryType::Directory) => {}
              Some(_) => return Err(err(if is_last { FsErrorCode::AlreadyExists } else { FsErrorCode::NotADirectory }, &loc.url)),
              None => {
                st.root_mut(&loc.root, now).insert_dir(&self.inner.quota, cur.clone(), now, &loc.url)?;
                if hw {
                  events.push((cur.clone(), true, WatchEventKind::CreateDir));
                }
              }
            }
          }
          Ok(((), (!events.is_empty()).then_some((loc.root, events))))
        }
      })
    })())
  }
}

struct MemoryWalkState {
  fs: Arc<MemInner>,
  root_key: Option<String>,
  base_url: Option<Url>,
  driver: WalkDriver<String>,
  batch: VecDeque<FsResult<WalkEntry>>,
}
impl futures_util::Stream for MemoryWalkState {
  type Item = FsResult<WalkEntry>;
  fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(item) = this.batch.pop_front() {
      return Poll::Ready(Some(item));
    }
    if this.driver.is_done() {
      return Poll::Ready(None);
    }
    let st = read(&this.fs.state);
    let mut backend = MemWalkBackend { st: &st, store: this.root_key.as_deref().and_then(|k| st.roots.get(k)), root_key: &mut this.root_key, base_url: &mut this.base_url };
    while this.batch.len() < 512 && !this.driver.is_done() {
      match this.driver.next_entry_sync(&mut backend) {
        Ok(Some(entry)) => this.batch.push_back(Ok(entry)),
        Ok(None) => break,
        Err(e) => {
          this.driver.mark_done();
          this.batch.push_back(Err(e));
          break;
        }
      }
    }
    Poll::Ready(this.batch.pop_front())
  }
}
struct MemWalkBackend<'a> {
  st: &'a State,
  root_key: &'a mut Option<String>,
  store: Option<&'a RootStore>,
  base_url: &'a mut Option<Url>,
}
impl WalkBackend for MemWalkBackend<'_> {
  type Dir = String;
  fn child_dir(parent: &String, name: &str) -> String {
    join_key(parent, name)
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, _same_fs: bool) -> impl std::future::Future<Output = FsResult<Option<(String, Option<u64>, Option<Url>)>>> {
    std::future::ready((|| {
      let loc = locate(root_url.clone())?;
      let (start_key, exists) = if loc.segs.is_empty() && !self.st.roots.contains_key(&loc.root) { (String::new(), false) } else { self.st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)? };
      let root = loc.root;
      let canon = follow_symlinks.then(|| Ok(key_to_url_from_base(self.base_url.insert(parse_url(&root)?), &start_key, true))).transpose()?;
      ensure(exists || (start_key.is_empty() && !self.st.roots.contains_key(&root)), || err(FsErrorCode::NotFound, root_url))?;
      ensure(!exists || self.st.entry(&root, &start_key).is_some_and(Entry::is_dir), || err(FsErrorCode::NotADirectory, root_url))?;
      self.store = self.st.roots.get(&root);
      *self.root_key = Some(root);
      Ok(Some((start_key, None, canon)))
    })())
  }
  fn read_dir(&mut self, dir: &String, _dir_url: &Url, _depth: usize) -> impl std::future::Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(Ok(Some(self.store.map_or_else(Vec::new, |s| s.direct_children(dir)))))
  }
  fn stat_child(&self, parent: &String, name: &str, _url: &Url) -> impl std::future::Future<Output = FsResult<Option<Stats>>> {
    std::future::ready(Ok(self.store.and_then(|s| s.entries.get(&join_key(parent, name))).map(Entry::stats)))
  }
  fn resolve_symlink(&mut self, parent: &String, name: &str, sym_url: &Url) -> impl std::future::Future<Output = FsResult<Option<(Url, EntryType, String, Option<Stats>)>>> {
    std::future::ready((|| {
      let Some(root_key) = self.root_key.as_deref() else { return Ok(None) };
      let segs: Vec<String> = join_key(parent, name).split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect();
      let (target_key, exists) = self.st.resolve(root_key, &segs, sym_url, FOLLOW)?;
      let target_entry = exists.then(|| self.store.and_then(|s| s.entries.get(&target_key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, sym_url))?;
      let et = target_entry.entry_type();
      let base_url = if let Some(u) = self.base_url.as_ref() { u } else { self.base_url.insert(parse_url(root_key)?) };
      Ok(Some((key_to_url_from_base(base_url, &target_key, et == EntryType::Directory), et, target_key, Some(target_entry.stats()))))
    })())
  }
}
