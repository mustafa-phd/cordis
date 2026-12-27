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
  provider::{WaiterQueue, fwd_file_handle, ready_fut},
  resolve_path,
  service::{SyncWalkBackend, WalkDriver},
};
use cordis_core::{
  FastMap as FastHashMap,
  lock::{lock, read, write},
};
const MAX_LINKS: usize = 40;
use futures_util::{
  StreamExt,
  stream::{self, BoxStream},
};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::{BTreeMap, VecDeque},
  future::Future,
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
fn bump_ver(v: &AtomicU64) -> u64 {
  v.fetch_add(1, Ordering::Relaxed) + 1
}
fn ver_mismatch(u: &Url) -> FsError {
  fserr(FsErrorCode::VersionMismatch, u, "version mismatch")
}
fn dir_err(has_im: bool, u: &Url) -> FsError {
  fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, u, "is a directory")
}
fn check_trail_dir(trail: bool, is_dir: bool, u: &Url) -> FsResult<()> {
  ensure(!(trail && !is_dir), || err(FsErrorCode::NotADirectory, u))
}
fn map_not_found_im(e: FsError, has_im: bool, u: &Url) -> FsError {
  if e.code == FsErrorCode::NotFound && has_im { ver_mismatch(u) } else { e }
}
fn size_limit_err(len: u64, max: u64, u: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, u, format!("file size {len} exceeds limit of {max} bytes"))
}
fn check_write_guards(ver: u64, opts: &WriteOptions, url: &Url) -> FsResult<()> {
  ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(ver, exp)), || ver_mismatch(url))?;
  ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))
}

struct QuotaCounter {
  max: AtomicU64,
  cur: AtomicU64,
  unit: &'static str,
  label: &'static str,
}
impl QuotaCounter {
  fn new(max: u64, label: &'static str, unit: &'static str) -> Self {
    Self { max: AtomicU64::new(max), cur: AtomicU64::new(0), unit, label }
  }
  fn reserve(&self, add: u64, url: &Url) -> FsResult<()> {
    if add == 0 {
      return Ok(());
    }
    let max = self.max.load(Ordering::Acquire);
    self
      .cur
      .try_update(Ordering::AcqRel, Ordering::Acquire, |c| c.checked_add(add).filter(|&n| n <= max))
      .map(|_| ())
      .map_err(|c| fserr(FsErrorCode::PermissionDenied, url, format!("memory fs {} {} exceeds limit of {max} {}", self.label, c.saturating_add(add), self.unit)))
  }
  fn release(&self, sub: u64) {
    if sub > 0 {
      self.cur.fetch_sub(sub, Ordering::AcqRel);
    }
  }
  fn adjust(&self, old: u64, new: u64, url: &Url) -> FsResult<()> {
    if new > old {
      self.reserve(new - old, url)
    } else {
      self.release(old - new);
      Ok(())
    }
  }
}
struct MemoryQuota {
  bytes: QuotaCounter,
  entries: QuotaCounter,
}
impl MemoryQuota {
  fn new(max_total_bytes: u64, max_entries: usize) -> Self {
    Self { bytes: QuotaCounter::new(max_total_bytes, "total size", "bytes"), entries: QuotaCounter::new(max_entries as u64, "entry count", "entries") }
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
fn reserve_file_replace(old_entry: Option<&Entry>, new_len: u64, quota: &MemoryQuota, url: &Url) -> FsResult<()> {
  if let Some(node) = old_entry.and_then(Entry::file_node)
    && Arc::strong_count(node) == 1
  {
    let mut g = write(node);
    quota.bytes.adjust(g.tracked_bytes, new_len, url)?;
    g.tracked_bytes = 0;
    return Ok(());
  }
  quota.bytes.reserve(new_len, url)
}
fn reserve_file_entry(quota: &MemoryQuota, prev: Option<&Entry>, new_len: u64, url: &Url) -> FsResult<()> {
  if prev.is_none() {
    quota.entries.reserve(1, url)?;
  }
  reserve_file_replace(prev, new_len, quota, url).inspect_err(|_| {
    if prev.is_none() {
      quota.entries.release(1);
    }
  })
}
async fn collect_stream_bounded(mut s: ByteStream, max_bytes: u64, url: &Url) -> FsResult<Vec<u8>> {
  let (mut out, mut total): (Option<Vec<u8>>, u64) = (None, 0);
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
  if seg == ".." { pop_seg(buf) } else { push_seg(buf, seg) }
}
type PendingBatch = (String, Vec<(String, bool, WatchEventKind)>);
#[inline]
fn pending_one(hw: bool, root: &str, key: &str, is_dir: bool, kind: WatchEventKind) -> Option<PendingBatch> {
  hw.then(|| (root.to_owned(), vec![(key.to_owned(), is_dir, kind)]))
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
  ensure(!trail && !is_root, || dir_err(has_im, url))
}
fn make_stats(entry_type: EntryType, size: u64, mtime: i64, atime: i64, birthtime: i64, mode: u32, version: Option<String>) -> Stats {
  Stats { entry_type, size, mtime_ms: mtime, atime_ms: Some(atime), birthtime_ms: Some(birthtime), mode: Some(mode), version, dev: None, ino: None }
}
fn virtual_root_stats() -> Stats {
  Entry::dir(now_millis()).stats()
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
  mtime: i64,
  atime: i64,
  birthtime: i64,
  mode: u32,
  lock: Mutex<InodeLock>,
}
impl FileNode {
  fn new(data: Arc<Vec<u8>>, quota: Arc<MemoryQuota>, version: u64, mtime: i64, atime: i64, birthtime: i64, mode: u32) -> Self {
    let tracked_bytes = data.len() as u64;
    Self { data, tracked_bytes, quota, version, mtime, atime, birthtime, mode, lock: Mutex::new(InodeLock::default()) }
  }
  fn stats(&self) -> Stats {
    make_stats(EntryType::File, self.data.len() as u64, self.mtime, self.atime, self.birthtime, self.mode, Some(format_version(self.version)))
  }
}
impl Drop for FileNode {
  fn drop(&mut self) {
    self.quota.bytes.release(self.tracked_bytes);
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
  fn file(data: Vec<u8>, quota: Arc<MemoryQuota>, now: i64, mode: u32, version: u64) -> Self {
    Self::file_arc(Arc::new(data), quota, now, now, now, mode, version)
  }
  fn file_arc(data: Arc<Vec<u8>>, quota: Arc<MemoryQuota>, mtime: i64, atime: i64, birthtime: i64, mode: u32, version: u64) -> Self {
    Self { kind: EntryKind::File(Arc::new(RwLock::new(FileNode::new(data, quota, version, mtime, atime, birthtime, mode)))), mtime, atime, birthtime, mode }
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
      EntryKind::File(node) => read(node).stats(),
      _ => make_stats(self.entry_type(), 0, self.mtime, self.atime, self.birthtime, self.mode, None),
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
    let base_url = parse_url(&root)?;
    let mut reg = write(&self.registry);
    let id = reg.next_sub;
    reg.next_sub += 1;
    let rw = reg.roots.entry(root).or_insert_with(|| RootWatchers { base_url, by_prefix: FastHashMap::default(), non_root_prefixes: 0 });
    let is_non_root = !prefix.is_empty();
    rw.by_prefix.entry(prefix).or_insert_with(|| (rw.non_root_prefixes += usize::from(is_non_root), FastHashMap::default()).1).insert(id, sub);
    self.active.fetch_add(1, Ordering::Release);
    Ok(id)
  }
  fn remove_subs(&self, root: &str, items: impl IntoIterator<Item = (impl AsRef<str>, u64)>) {
    let mut reg = write(&self.registry);
    let Some(rw) = reg.roots.get_mut(root) else { return };
    for (prefix, id) in items {
      let pre = prefix.as_ref();
      if let Some(subs) = rw.by_prefix.get_mut(pre) {
        if subs.remove(&id).is_some() {
          self.active.fetch_sub(1, Ordering::AcqRel);
        }
        if subs.is_empty() {
          rw.by_prefix.remove(pre);
          if !pre.is_empty() {
            rw.non_root_prefixes = rw.non_root_prefixes.saturating_sub(1);
          }
        }
      }
    }
    if rw.by_prefix.is_empty() {
      reg.roots.remove(root);
    }
  }
  fn dispatch(&self, (root, events): PendingBatch) {
    if events.is_empty() || !self.has_any() {
      return;
    }
    let (mut notes, mut dead) = (Vec::new(), Vec::new());
    {
      let reg = read(&self.registry);
      let Some(rw) = reg.roots.get(&root) else { return };
      for (key, is_dir, kind) in &events {
        let mut url_cache: Option<Url> = None;
        let mut visit = |pre: &str| {
          let Some(subs) = rw.by_prefix.get(pre) else { return };
          let rel = if pre.is_empty() { key.as_str() } else { key.get(pre.len() + 1..).unwrap_or("") };
          for (&id, sub) in subs {
            let Some(w) = sub.watcher.upgrade().filter(|w| !w.is_closed()) else {
              dead.push((pre.to_owned(), id));
              continue;
            };
            if rel.is_empty() || sub.filter.as_ref().is_none_or(|f| f.matches(rel, kind.is_dir())) {
              notes.push((w, WatchEvent { url: url_cache.get_or_insert_with(|| key_to_url_from_base(&rw.base_url, key, *is_dir)).clone(), kind: *kind }));
            }
          }
        };
        visit("");
        if rw.non_root_prefixes > 0 {
          key.match_indices('/').for_each(|(i, _)| visit(&key[..i]));
          if !key.is_empty() {
            visit(key.as_str());
          }
        }
      }
    }
    if !dead.is_empty() {
      self.remove_subs(&root, dead);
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
  fn can_fast_write(&self, key: &str) -> bool {
    self.symlink_count == 0 && (self.entries.contains_key(key) || self.entries.get(split_parent_name(key).0).is_some_and(Entry::is_dir))
  }
  fn add_child(&mut self, key: &str, et: EntryType) {
    if !key.is_empty() {
      let (parent, name) = split_parent_name(key);
      if let Some(map) = self.children.get_mut(parent) {
        map.insert(name.to_owned(), et);
      } else {
        self.children.insert(parent.to_owned(), FastHashMap::from_iter([(name.to_owned(), et)]));
      }
    }
  }
  fn insert_new(&mut self, key: String, entry: Entry) {
    let et = entry.entry_type();
    self.symlink_count += usize::from(et == EntryType::Symlink);
    self.add_child(&key, et);
    self.entries.insert(key, entry);
  }
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let et = entry.entry_type();
    let prev = self.entries.insert(key.clone(), entry);
    let prev_et = prev.as_ref().map(Entry::entry_type);
    self.symlink_count = self.symlink_count + usize::from(et == EntryType::Symlink) - usize::from(prev_et == Some(EntryType::Symlink));
    if prev_et != Some(et) {
      self.add_child(&key, et);
    }
    prev
  }
  fn insert_dir(&mut self, quota: &MemoryQuota, key: String, now: i64, url: &Url) -> FsResult<()> {
    quota.entries.reserve(1, url)?;
    self.touch_parent(&key, now);
    self.insert_new(key, Entry::dir(now));
    Ok(())
  }
  fn remove(&mut self, key: &str) -> Option<Entry> {
    let prev = self.entries.remove(key)?;
    if prev.entry_type() == EntryType::Symlink {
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
    if let Some(p) = self.entries.get_mut(split_parent_name(key).0) {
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
  next_ver: Arc<AtomicU64>,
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
      return if segs.is_empty() {
        Ok((String::new(), false))
      } else if deep_miss || (allow_miss && segs.len() == 1) {
        Ok((segs.join("/"), false))
      } else {
        Err(err(FsErrorCode::NotFound, url))
      };
    };
    if segs.is_empty() {
      return Ok((String::new(), map.entries.contains_key("")));
    }
    let (mut cur, mut idx, mut queue, mut links) = (String::with_capacity(segs.iter().map(|s| s.len() + 1).sum()), 0usize, None::<VecDeque<String>>, 0usize);
    loop {
      let seg = if let Some(s) = queue.as_mut().and_then(VecDeque::pop_front) {
        Cow::Owned(s)
      } else if let Some(s) = segs.get(idx) {
        idx += 1;
        Cow::Borrowed(s.as_str())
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
          queue.into_iter().flatten().for_each(|r| apply_seg(&mut cur, &r));
          segs[idx..].iter().for_each(|r| apply_seg(&mut cur, r));
          return Ok((cur, false));
        }
        None => return Err(err(FsErrorCode::NotFound, url)),
      }
    }
    Ok((cur.clone(), map.entries.contains_key(&cur)))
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
  Ok(key_to_url_from_base(&parse_url(root)?, key, trail))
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
#[inline]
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
#[inline]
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
  handle_id: u64,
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
  fn try_acquire_locked(&self, lk: &mut InodeLock, exclusive: bool) -> (bool, Vec<Waker>) {
    let cur = self.held_lock.load(Ordering::Relaxed);
    match (exclusive, cur) {
      (true, LOCK_EXCLUSIVE) | (false, LOCK_SHARED) => (true, Vec::new()),
      (true, _) if lk.exclusive.is_some() || lk.shared.saturating_sub(usize::from(cur == LOCK_SHARED)) > 0 => (false, Vec::new()),
      (true, _) => {
        if cur == LOCK_SHARED {
          lk.shared -= 1;
        }
        lk.exclusive = Some(self.handle_id);
        self.held_lock.store(LOCK_EXCLUSIVE, Ordering::Relaxed);
        (true, Vec::new())
      }
      (false, LOCK_EXCLUSIVE) => {
        lk.exclusive = None;
        lk.shared += 1;
        self.held_lock.store(LOCK_SHARED, Ordering::Relaxed);
        (true, lk.waiters.take_all())
      }
      (false, _) if lk.exclusive.is_some() => (false, Vec::new()),
      (false, _) => {
        lk.shared += 1;
        self.held_lock.store(LOCK_SHARED, Ordering::Relaxed);
        (true, Vec::new())
      }
    }
  }
  fn try_lock_impl(&self, exclusive: bool) -> FsResult<()> {
    self.check_open()?;
    let (ok, wakers) = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      self.check_open()?;
      self.try_acquire_locked(&mut lk, exclusive)
    };
    WaiterQueue::wake(wakers);
    ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))
  }
  fn release_lock(&self, wake_even_if_unlocked: bool) {
    let wakers = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      let cur = self.held_lock.swap(LOCK_NONE, Ordering::Relaxed);
      if cur == LOCK_SHARED {
        lk.shared = lk.shared.saturating_sub(1);
      } else if cur == LOCK_EXCLUSIVE && lk.exclusive == Some(self.handle_id) {
        lk.exclusive = None;
      }
      if cur != LOCK_NONE || wake_even_if_unlocked { lk.waiters.take_all() } else { Vec::new() }
    };
    WaiterQueue::wake(wakers);
  }
  fn mutate_node<T>(&self, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.check_access(self.can_write, "writing")?;
    let out = {
      let mut g = write(&self.node);
      let out = f(&mut g)?;
      (g.mtime, g.version) = (now_millis(), bump_ver(&self.next_ver));
      out
    };
    if self.watchers.has_any()
      && read(&self.state).entry(&self.root, &self.key).and_then(Entry::file_node).is_some_and(|n| Arc::ptr_eq(n, &self.node))
      && let Some(batch) = pending_one(true, &self.root, &self.key, false, WatchEventKind::Modify)
    {
      self.watchers.dispatch(batch);
    }
    Ok(out)
  }
  fn write_impl(&self, offset: u64, data: Vec<u8>) -> FsResult<(usize, u64)> {
    if data.is_empty() {
      return self.check_access(self.can_write, "writing").map(|()| (0, offset));
    }
    self.mutate_node(|g| {
      let n = data.len();
      let start_u64 = if self.append { g.data.len() as u64 } else { offset };
      let end_u64 = start_u64.checked_add(n as u64).ok_or_else(|| size_limit_err(u64::MAX, self.max_file_bytes, &self.url))?;
      ensure(end_u64 <= self.max_file_bytes, || size_limit_err(end_u64, self.max_file_bytes, &self.url))?;
      let end = usize::try_from(end_u64).map_err(|_| fserr(FsErrorCode::Unknown, &self.url, "write offset overflow"))?;
      let new_len = end_u64.max(g.data.len() as u64);
      g.quota.bytes.adjust(g.tracked_bytes, new_len, &self.url)?;
      let vec = Arc::make_mut(&mut g.data);
      if self.append {
        vec.extend_from_slice(&data);
      } else {
        if end > vec.len() {
          vec.resize(end, 0);
        }
        vec[start_u64 as usize..end].copy_from_slice(&data);
      }
      g.tracked_bytes = new_len;
      Ok((n, end_u64))
    })
  }
}
impl FileHandle for MemoryFileHandle {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    ready_fut((|| {
      self.check_access(self.can_read, "reading")?;
      let guard = read(&self.node);
      if len == 0 || offset >= guard.data.len() as u64 {
        return Ok(Vec::new());
      }
      let start = offset as usize;
      Ok(guard.data[start..start.saturating_add(len.min(MAX_READ_AT_LEN)).min(guard.data.len())].to_vec())
    })())
  }
  fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
    ready_fut(self.write_impl(offset, data).map(|(n, _)| n))
  }
  fn append_write(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    ready_fut(self.write_impl(offset, data))
  }
  fwd_file_handle! {
    truncate(&self, len: u64) -> () => ready_fut(self.mutate_node(|g| truncate_node(g, len, self.max_file_bytes, &self.url)));
    stat(&self) -> Stats => ready_fut(self.check_open().map(|()| read(&self.node).stats()));
    sync_data(&self) -> () => ready_fut(self.check_open());
    sync_all(&self) -> () => ready_fut(self.check_open());
    lock(&self) -> () => Box::pin(MemoryLockFuture { handle: self, exclusive: true, waiter_id: None });
    lock_shared(&self) -> () => Box::pin(MemoryLockFuture { handle: self, exclusive: false, waiter_id: None });
    try_lock(&self) -> () => ready_fut(self.try_lock_impl(true));
    try_lock_shared(&self) -> () => ready_fut(self.try_lock_impl(false));
    unlock(&self) -> () => ready_fut(self.check_open().map(|()| self.release_lock(false)));
  }
  fn close(&self) -> BoxFuture<'_, FsResult<()>> {
    self.closed.store(true, Ordering::Release);
    self.release_lock(true);
    ready_fut(Ok(()))
  }
}
impl Drop for MemoryFileHandle {
  fn drop(&mut self) {
    if self.held_lock.load(Ordering::Relaxed) != LOCK_NONE {
      self.release_lock(false);
    }
  }
}
struct MemoryLockFuture<'a> {
  handle: &'a MemoryFileHandle,
  exclusive: bool,
  waiter_id: Option<u64>,
}
impl Future for MemoryLockFuture<'_> {
  type Output = FsResult<()>;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    if let Err(e) = self.handle.check_open() {
      return Poll::Ready(Err(e));
    }
    let (acquired, wakers) = {
      let node = read(&self.handle.node);
      let mut lk = lock(&node.lock);
      if let Err(e) = self.handle.check_open() {
        return Poll::Ready(Err(e));
      }
      let (ok, wakers) = self.handle.try_acquire_locked(&mut lk, self.exclusive);
      if ok {
        lk.waiters.unregister(&mut self.waiter_id);
      } else {
        lk.waiters.register(&mut self.waiter_id, cx.waker());
      }
      (ok, wakers)
    };
    WaiterQueue::wake(wakers);
    if acquired { Poll::Ready(Ok(())) } else { Poll::Pending }
  }
}
impl Drop for MemoryLockFuture<'_> {
  fn drop(&mut self) {
    if self.waiter_id.is_some() {
      let node = read(&self.handle.node);
      lock(&node.lock).waiters.unregister(&mut self.waiter_id);
    }
  }
}

pub struct MemoryFs {
  state: Arc<RwLock<State>>,
  watchers: Arc<WatchHub>,
  max_file_bytes: u64,
  quota: Arc<MemoryQuota>,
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
    Self { state: Arc::new(RwLock::new(State::default())), watchers: Arc::new(WatchHub::default()), max_file_bytes, quota: Arc::new(MemoryQuota::new(max_total_bytes, max_entries)) }
  }
  pub fn with_max_total_bytes(self, max_total_bytes: u64) -> Self {
    self.quota.bytes.max.store(max_total_bytes, Ordering::Release);
    self
  }
  pub fn with_max_entries(self, max_entries: usize) -> Self {
    self.quota.entries.max.store(max_entries as u64, Ordering::Release);
    self
  }
  pub fn max_file_bytes(&self) -> u64 {
    self.max_file_bytes
  }
  pub fn max_total_bytes(&self) -> u64 {
    self.quota.bytes.max.load(Ordering::Acquire)
  }
  pub fn max_entries(&self) -> usize {
    self.quota.entries.max.load(Ordering::Acquire) as usize
  }
  pub fn total_bytes(&self) -> u64 {
    self.quota.bytes.cur.load(Ordering::Acquire)
  }
  pub fn entry_count(&self) -> usize {
    self.quota.entries.cur.load(Ordering::Acquire) as usize
  }
  pub fn populate(&self, mount_prefix: &str, tree: &BTreeMap<String, MemoryTree>) -> FsResult<()> {
    let base = if mount_prefix.is_empty() {
      parse_url("memory:///")?
    } else if let Some(sc) = mount_prefix.strip_suffix(':') {
      parse_url(&format!("{sc}:///"))?
    } else {
      let mut u = parse_url(mount_prefix)?;
      crate::assert_location(&u)?;
      ensure_trailing_slash(&mut u);
      u
    };
    fn visit(st: &mut State, now: i64, max_file_bytes: u64, quota: &Arc<MemoryQuota>, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
      for (k, v) in tree {
        let url = if crate::is_url(k) {
          let u = parse_url(k)?;
          crate::assert_location(&u)?;
          u
        } else {
          resolve_path(k.as_str(), Some(base))?
        };
        let loc = locate(url)?;
        if let MemoryTree::File(data) = v {
          loc.check_file(false)?;
          ensure((data.len() as u64) <= max_file_bytes, || size_limit_err(data.len() as u64, max_file_bytes, &loc.url))?;
        }
        let dir_depth = loc.segs.len() - usize::from(matches!(v, MemoryTree::File(_)));
        let mut cur = String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum());
        let store = st.root_mut(&loc.root, now);
        for seg in &loc.segs[..dir_depth] {
          push_seg(&mut cur, seg);
          match store.entries.get(&cur) {
            Some(e) if e.is_dir() => {}
            Some(_) => return Err(err(FsErrorCode::NotADirectory, &loc.url)),
            None => store.insert_dir(quota, cur.clone(), now, &loc.url)?,
          }
        }
        match v {
          MemoryTree::File(data) => {
            push_seg(&mut cur, &loc.segs[dir_depth]);
            let prev = store.entries.get(&cur);
            ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &loc.url))?;
            reserve_file_entry(quota, prev, data.len() as u64, &loc.url)?;
            let ver = bump_ver(&st.next_ver);
            let store = st.root_mut(&loc.root, now);
            store.touch_parent(&cur, now);
            store.insert(cur, Entry::file(data.clone(), Arc::clone(quota), now, 0o644, ver));
          }
          MemoryTree::Dir(children) => {
            let mut sub = loc.url;
            ensure_trailing_slash(&mut sub);
            visit(st, now, max_file_bytes, quota, children, &sub)?;
          }
        }
      }
      Ok(())
    }
    visit(&mut write(&self.state), now_millis(), self.max_file_bytes, &self.quota, tree, &base)
  }
  fn with_write<T>(&self, f: impl FnOnce(&mut State, bool) -> FsResult<(T, Option<PendingBatch>)>) -> FsResult<T> {
    let (val, pending) = f(&mut write(&self.state), self.watchers.has_any())?;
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
  fn mutate_meta(&self, url: Url, f: impl FnOnce(&mut i64, &mut i64, &mut u32)) -> FsResult<()> {
    let loc = locate(url)?;
    self.with_write(|st, hw| {
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)?;
      let next_ver = Arc::clone(&st.next_ver);
      let entry = exists.then(|| st.roots.get_mut(&loc.root).and_then(|m| m.entries.get_mut(&key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let is_dir = entry.is_dir();
      check_trail_dir(loc.trail, is_dir, &loc.url)?;
      if let EntryKind::File(node) = &entry.kind {
        let mut g = write(node);
        let n = &mut *g;
        f(&mut n.mtime, &mut n.atime, &mut n.mode);
        n.version = bump_ver(&next_ver);
      } else {
        f(&mut entry.mtime, &mut entry.atime, &mut entry.mode);
      }
      Ok(((), (!is_dir).then(|| pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)).flatten()))
    })
  }
  #[inline]
  fn read_lookup<T>(
    &self, url: Url, follow: bool, has_im: bool, file_only: bool, on_virtual_root: Option<fn() -> T>, f: impl FnOnce(&RootStore, &str, &Entry, bool, &Url) -> FsResult<T>,
  ) -> FsResult<T> {
    if let Some((key, trail)) = fast_key(&url) {
      if file_only {
        check_file_target(trail, key.is_empty(), has_im, &url)?;
      }
      let root = fast_root(&url);
      let st = read(&self.state);
      match st.roots.get(root.as_ref()) {
        None if key.is_empty() => {
          if let Some(vr) = on_virtual_root {
            return Ok(vr());
          }
        }
        Some(store) if store.symlink_count == 0 => {
          if let Some(entry) = store.entries.get(key) {
            return f(store, key, entry, trail, &url);
          }
        }
        _ => {}
      }
    }
    let loc = locate(url)?;
    if file_only {
      loc.check_file(has_im)?;
    }
    let st = read(&self.state);
    if loc.segs.is_empty()
      && !st.roots.contains_key(&loc.root)
      && let Some(vr) = on_virtual_root
    {
      return Ok(vr());
    }
    let mode = if follow || loc.trail { FOLLOW } else { NO_FOLLOW };
    let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
    let miss = || fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::NotFound }, &loc.url, "not found");
    let store = st.roots.get(&loc.root).ok_or_else(miss)?;
    let entry = exists.then(|| store.entries.get(&key)).flatten().ok_or_else(miss)?;
    f(store, &key, entry, loc.trail, &loc.url)
  }
  #[inline]
  fn write_in_store(
    store: &mut RootStore, next_ver: &AtomicU64, quota: &Arc<MemoryQuota>, (root, key, url): (&str, &str, &Url), incoming: &mut Option<Vec<u8>>, opts: &WriteOptions,
    (max_bytes, now, hw): (u64, i64, bool),
  ) -> FsResult<(WriteResult, Option<PendingBatch>)> {
    let (ver, kind) = if let Some(entry) = store.entries.get_mut(key) {
      let node =
        entry.file_node().ok_or_else(|| if opts.if_match.is_some() { ver_mismatch(url) } else { err(if opts.exclusive { FsErrorCode::AlreadyExists } else { FsErrorCode::IsADirectory }, url) })?;
      let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
      let ver = if opts.atomic && !opts.append {
        let prev_mode = {
          let g = read(node);
          check_write_guards(g.version, opts, url)?;
          g.mode
        };
        reserve_file_replace(Some(entry), inc_len, quota, url)?;
        let ver = bump_ver(next_ver);
        *entry = Entry::file(incoming.take().unwrap_or_default(), Arc::clone(quota), now, opts.mode.unwrap_or(prev_mode) & 0o7777, ver);
        ver
      } else {
        let mut g = write(node);
        check_write_guards(g.version, opts, url)?;
        let new_len = if opts.append { (g.data.len() as u64).saturating_add(inc_len) } else { inc_len };
        ensure(!opts.append || new_len <= max_bytes, || size_limit_err(new_len, max_bytes, url))?;
        quota.bytes.adjust(g.tracked_bytes, new_len, url)?;
        let inc = incoming.take().unwrap_or_default();
        if opts.append {
          Arc::make_mut(&mut g.data).extend_from_slice(&inc);
        } else if let Some(vec) = Arc::get_mut(&mut g.data) {
          *vec = inc;
        } else {
          g.data = Arc::new(inc);
        }
        let ver = bump_ver(next_ver);
        (g.tracked_bytes, g.mtime, g.version) = (new_len, now, ver);
        if let Some(m) = opts.mode {
          g.mode = m & 0o7777;
        }
        ver
      };
      store.touch_parent(key, now);
      (ver, WatchEventKind::Modify)
    } else {
      ensure(opts.if_match.is_none(), || ver_mismatch(url))?;
      let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
      reserve_file_entry(quota, None, inc_len, url)?;
      let ver = bump_ver(next_ver);
      store.touch_parent(key, now);
      store.insert_new(key.to_owned(), Entry::file(incoming.take().unwrap_or_default(), Arc::clone(quota), now, opts.mode.unwrap_or(0o644) & 0o7777, ver));
      (ver, WatchEventKind::Create)
    };
    Ok((WriteResult { version: Some(format_version(ver)) }, pending_one(hw, root, key, false, kind)))
  }
  fn remove_in_store(&self, store: &mut RootStore, (root, key): (&str, &str), (trail, recursive, hw): (bool, bool, bool), url: &Url) -> FsResult<Option<PendingBatch>> {
    let is_dir = store.entries.get(key).ok_or_else(|| err(FsErrorCode::NotFound, url))?.is_dir();
    check_trail_dir(trail, is_dir, url)?;
    ensure(!(is_dir && !recursive && store.has_children(key)), || fserr(FsErrorCode::DirectoryNotEmpty, url, "dir not empty"))?;
    let batch = if is_dir && recursive {
      let mut keys = store.collect_subtree_keys(key);
      keys.reverse();
      let mut events = if hw { Vec::with_capacity(keys.len()) } else { Vec::new() };
      for k in keys {
        if let Some(e) = store.remove(&k) {
          self.quota.entries.release(1);
          if hw {
            let is_d = e.is_dir();
            events.push((k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          }
        }
      }
      (hw && !events.is_empty()).then_some((root.to_owned(), events))
    } else {
      if store.remove(key).is_some() {
        self.quota.entries.release(1);
      }
      pending_one(hw, root, key, is_dir, if is_dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })
    };
    store.touch_parent(key, now_millis());
    Ok(batch)
  }
  fn apply_write(&self, url: Url, incoming: Vec<u8>, opts: WriteOptions) -> FsResult<WriteResult> {
    let (mut incoming, has_im, max_bytes) = (Some(incoming), opts.if_match.is_some(), self.max_file_bytes);
    if let Some((key, trail)) = fast_key(&url) {
      check_file_target(trail, key.is_empty(), has_im, &url)?;
      let root = fast_root(&url);
      if let Some(res) = self.with_write(|st, hw| {
        let now = now_millis();
        let Some(store) = st.roots.get_mut(root.as_ref()).filter(|s| s.can_fast_write(key)) else {
          return Ok((None, None));
        };
        store.ensure_root(now);
        let (res, pending) = Self::write_in_store(store, &st.next_ver, &self.quota, (root.as_ref(), key, &url), &mut incoming, &opts, (max_bytes, now, hw))?;
        Ok((Some(res), pending))
      })? {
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
      Self::write_in_store(store, &st.next_ver, &self.quota, (&loc.root, &key, &loc.url), &mut incoming, &opts, (max_bytes, now, hw))
    })
  }
  fn fast_stat_in(store: Option<&RootStore>, key: &str, trail: bool, url: &Url) -> Option<FsResult<crate::ResolveAndStatResult>> {
    match store {
      None if key.is_empty() => Some(Ok(crate::ResolveAndStatResult { url: url.clone(), stats: virtual_root_stats() })),
      Some(s) if s.symlink_count == 0 => s.entries.get(key).map(|entry| {
        check_trail_dir(trail, entry.is_dir(), url)?;
        Ok(crate::ResolveAndStatResult { url: url.clone(), stats: entry.stats() })
      }),
      _ => None,
    }
  }
  fn readdir_sync(&self, url: Url) -> FsResult<Vec<DirEntry>> {
    self.read_lookup(url, true, false, false, Some(Vec::new), |store, key, entry, _, u| {
      ensure(entry.is_dir(), || err(FsErrorCode::NotADirectory, u))?;
      Ok(store.direct_children(key))
    })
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
    if url.path().starts_with('/')
      && url.query().is_none()
      && url.fragment().is_none()
      && let Some((key, _)) = fast_key(url)
    {
      let root = fast_root(url);
      let st = read(&self.state);
      if st.roots.get(root.as_ref()).is_none_or(|s| (key.is_empty() && s.symlink_count == 0) || s.can_fast_write(key)) {
        return Some(Ok(url.clone()));
      }
    }
    Some(locate(url.clone()).and_then(|loc| {
      let (key, _) = read(&self.state).resolve(&loc.root, &loc.segs, &loc.url, DEEP)?;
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
    Ok(Box::new(move || watchers.remove_subs(&root, [(&prefix, id)])))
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
          let node = entry.file_node().ok_or_else(|| dir_err(has_im, u))?;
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
    let stream_cap = self.max_file_bytes.min(self.max_total_bytes());
    Box::pin(async move {
      let incoming = collect_stream_bounded(body, stream_cap, &url).await?;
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
      let prev = d_ok.then(|| st.entry(&dl.root, &d_key)).flatten();
      ensure(!prev.is_some_and(Entry::is_dir), || err(FsErrorCode::IsADirectory, &dl.url))?;
      if !opts.force && prev.is_some() {
        return if opts.error_on_exist { Err(err(FsErrorCode::AlreadyExists, &dl.url)) } else { Ok((0, None)) };
      }
      if opts.force && sl.root == dl.root && s_key == d_key {
        return Ok((len, None));
      }
      let created = prev.is_none();
      reserve_file_entry(&self.quota, prev, len, &dl.url)?;
      let (ver, store) = (bump_ver(&st.next_ver), st.root_mut(&dl.root, now));
      store.touch_parent(&d_key, now);
      let (dst_mtime, dst_atime) = if opts.preserve_timestamps { (src_mtime, src_atime) } else { (now, now) };
      store.insert(d_key.clone(), Entry::file_arc(data, Arc::clone(&self.quota), dst_mtime, dst_atime, now, mode, ver));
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
      self.quota.entries.reserve(1, &loc.url)?;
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
      let node = st.require_entry(&loc.root, &key, exists, &loc.url)?.file_node().ok_or_else(|| err(FsErrorCode::IsADirectory, &loc.url))?;
      let mut g = write(node);
      truncate_node(&mut g, len, self.max_file_bytes, &loc.url)?;
      g.mtime = now_millis();
      g.version = bump_ver(&st.next_ver);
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
      let store = st.roots.get_mut(&sl.root).ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?;
      let src_dir = s_ok.then(|| store.entries.get(&s_key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &sl.url))?.is_dir();
      ensure(!((sl.trail || dl.trail) && !src_dir), || err(FsErrorCode::NotADirectory, if sl.trail { &sl.url } else { &dl.url }))?;
      if s_key == d_key {
        return Ok(((), None));
      }
      ensure(!d_key.starts_with(&format!("{s_key}/")), || FsError::invalid_path(Some(dl.url.clone()), "cannot rename into self"))?;
      if let Some(dn) = d_ok.then(|| store.entries.get(&d_key)).flatten() {
        ensure(dn.is_dir() == src_dir, || fserr(if dn.is_dir() { FsErrorCode::IsADirectory } else { FsErrorCode::NotADirectory }, &dl.url, "type mismatch"))?;
        ensure(!(dn.is_dir() && store.has_children(&d_key)), || fserr(FsErrorCode::DirectoryNotEmpty, &dl.url, "dir not empty"))?;
      }
      let now = now_millis();
      if store.remove(&d_key).is_some() {
        self.quota.entries.release(1);
      }
      let mut keys: Vec<String> = if src_dir { store.collect_subtree_keys(&s_key) } else { vec![s_key.clone()] };
      keys.reverse();
      let detached: Vec<_> = keys
        .into_iter()
        .filter_map(|old_k| {
          let entry = store.remove(&old_k)?;
          let new_k = if old_k == s_key { d_key.clone() } else { format!("{d_key}{}", &old_k[s_key.len()..]) };
          Some((old_k, new_k, entry))
        })
        .collect();
      let (mut removes, mut creates) = if hw { (Vec::with_capacity(detached.len() * 2), Vec::with_capacity(detached.len())) } else { (Vec::new(), Vec::new()) };
      for (old_k, new_k, entry) in detached.into_iter().rev() {
        let is_d = entry.is_dir();
        if hw {
          removes.push((old_k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          let kind = match (is_d, d_ok && !src_dir) {
            (true, _) => WatchEventKind::CreateDir,
            (_, true) => WatchEventKind::Modify,
            _ => WatchEventKind::Create,
          };
          creates.push((new_k.clone(), is_d, kind));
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
      loc.check_file(has_im)?;
      let (now, allow_create) = (now_millis(), !has_im && (opts.create || opts.create_new));
      if allow_create {
        st.root_mut(&loc.root, now);
      }
      let mode = match (opts.create_new, allow_create) {
        (true, _) => NO_FOLLOW_MISS,
        (_, true) => FOLLOW_MISS,
        _ => FOLLOW,
      };
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let (node, pending) = if exists {
        ensure(!opts.create_new, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let entry = st.entry(&loc.root, &key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let node = Arc::clone(entry.file_node().ok_or_else(|| dir_err(has_im, &loc.url))?);
        let mut g = write(&node);
        ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(g.version, exp)), || ver_mismatch(&loc.url))?;
        let pending = opts
          .truncate
          .then(|| {
            let old_len = g.tracked_bytes;
            Arc::make_mut(&mut g.data).clear();
            (g.tracked_bytes, g.mtime, g.version) = (0, now, bump_ver(&st.next_ver));
            g.quota.bytes.release(old_len);
            pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)
          })
          .flatten();
        drop(g);
        (node, pending)
      } else {
        ensure(!has_im, || ver_mismatch(&loc.url))?;
        ensure(allow_create, || err(FsErrorCode::NotFound, &loc.url))?;
        self.quota.entries.reserve(1, &loc.url)?;
        let entry = Entry::file(Vec::new(), Arc::clone(&self.quota), now, opts.mode.unwrap_or(0o644) & 0o7777, bump_ver(&st.next_ver));
        let node = Arc::clone(entry.file_node().unwrap());
        let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        store.touch_parent(&key, now);
        store.insert(key.clone(), entry);
        (node, pending_one(hw, &loc.root, &key, false, WatchEventKind::Create))
      };
      let handle = MemoryFileHandle {
        handle_id: NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed),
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
        held_lock: AtomicU8::new(LOCK_NONE),
      };
      Ok((Box::new(handle) as Box<dyn FileHandle>, pending))
    })
  }
  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut((|| {
      if let Some((key, trail)) = fast_key(&url).filter(|(k, _)| !k.is_empty()) {
        let root = fast_root(&url);
        if self.with_write(|st, hw| match st.roots.get_mut(root.as_ref()).filter(|s| s.symlink_count == 0 && s.entries.contains_key(key)) {
          Some(store) => Ok((true, self.remove_in_store(store, (root.as_ref(), key), (trail, recursive, hw), &url)?)),
          None => Ok((false, None)),
        })? {
          return Ok(());
        }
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
    ready_fut(Self::resolve_and_stat_one(&read(&self.state), &url, follow))
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: crate::StatOptions, _ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<crate::ResolveAndStatResult>>> {
    let st = read(&self.state);
    let mut last_root: Option<(String, &RootStore)> = None;
    let out = urls
      .iter()
      .map(|u| {
        if let Some((key, trail)) = fast_key(u) {
          let root = fast_root(u);
          let store = match &last_root {
            Some((lr, ls)) if lr.as_str() == root.as_ref() => Some(*ls),
            _ => {
              let found = st.roots.get(root.as_ref());
              if let Some(s) = found {
                last_root = Some((root.into_owned(), s));
              }
              found
            }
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
    Some(Box::pin(MemoryWalkState { state: Arc::clone(&self.state), root_key: None, base_url: None, driver: WalkDriver::new(root, opts, exclude, matcher, policy), batch: VecDeque::new() }))
  }
  fn readdir(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<DirEntryStream>> {
    ready_fut(self.readdir_sync(url).map(|entries| Box::pin(stream::iter(entries.into_iter().map(Ok))) as DirEntryStream))
  }
  fn readdir_all(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
    ready_fut(self.readdir_sync(url))
  }
  fn mkdir(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    ready_fut((|| {
      if !recursive && let Some((key, _)) = fast_key(&url).filter(|(k, _)| !k.is_empty()) {
        let root = fast_root(&url);
        if self.with_write(|st, hw| {
          let Some(store) = st.roots.get_mut(root.as_ref()).filter(|s| s.symlink_count == 0) else { return Ok((false, None)) };
          let now = now_millis();
          store.ensure_root(now);
          ensure(!store.entries.contains_key(key), || err(FsErrorCode::AlreadyExists, &url))?;
          let Some(p) = store.entries.get_mut(split_parent_name(key).0) else { return Ok((false, None)) };
          ensure(p.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
          self.quota.entries.reserve(1, &url)?;
          p.mtime = now;
          store.insert_new(key.to_owned(), Entry::dir(now));
          Ok((true, pending_one(hw, root.as_ref(), key, true, WatchEventKind::CreateDir)))
        })? {
          return Ok(());
        }
      }
      let loc = locate(url)?;
      self.with_write(|st, hw| {
        if loc.segs.is_empty() {
          return if recursive { Ok(((), None)) } else { Err(err(FsErrorCode::AlreadyExists, &loc.url)) };
        }
        let now = now_millis();
        st.root_mut(&loc.root, now);
        let created_key = if !recursive {
          let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW_MISS)?;
          ensure(!exists && !key.is_empty(), || err(FsErrorCode::AlreadyExists, &loc.url))?;
          st.root_mut(&loc.root, now).insert_dir(&self.quota, key.clone(), now, &loc.url)?;
          key
        } else {
          let (mut cur, mut any_new) = (String::with_capacity(loc.segs.iter().map(|s| s.len() + 1).sum()), false);
          for (idx, seg) in loc.segs.iter().enumerate() {
            let is_last = idx + 1 == loc.segs.len();
            push_seg(&mut cur, seg);
            match st.entry(&loc.root, &cur).map(Entry::entry_type) {
              Some(EntryType::Symlink) => {
                let cur_segs: Vec<String> = cur.split('/').map(str::to_owned).collect();
                let (res, ok) = st.resolve(&loc.root, &cur_segs, &loc.url, FOLLOW).map_err(|e| if e.code == FsErrorCode::NotFound { err(FsErrorCode::AlreadyExists, &loc.url) } else { e })?;
                match ok.then(|| st.entry(&loc.root, &res)).flatten() {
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
                st.root_mut(&loc.root, now).insert_dir(&self.quota, cur.clone(), now, &loc.url)?;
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
    })())
  }
}

struct MemoryWalkState {
  state: Arc<RwLock<State>>,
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
    let st = read(&this.state);
    let store = this.root_key.as_deref().and_then(|k| st.roots.get(k));
    let mut backend = MemWalkBackend { st: &st, root_key: &mut this.root_key, store, base_url: &mut this.base_url };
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
impl SyncWalkBackend for MemWalkBackend<'_> {
  type Path = String;
  fn join_path(parent: &String, name: &str) -> String {
    join_key(parent, name)
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, _same_fs: bool) -> FsResult<Option<(String, Option<u64>, Option<Url>)>> {
    let (root, start_key, exists) = if let Some((k, _)) = fast_key(root_url)
      && let r = fast_root(root_url)
      && self.st.roots.get(r.as_ref()).is_none_or(|s| s.symlink_count == 0)
    {
      let ex = self.st.roots.get(r.as_ref()).is_some_and(|s| s.entries.contains_key(k));
      (r.into_owned(), k.to_owned(), ex)
    } else {
      let loc = locate(root_url.clone())?;
      let (sk, ex) = if loc.segs.is_empty() && !self.st.roots.contains_key(&loc.root) { (String::new(), false) } else { self.st.resolve(&loc.root, &loc.segs, &loc.url, FOLLOW)? };
      (loc.root, sk, ex)
    };
    let canon = follow_symlinks.then(|| Ok(key_to_url_from_base(self.base_url.insert(parse_url(&root)?), &start_key, true))).transpose()?;
    ensure(exists || (start_key.is_empty() && !self.st.roots.contains_key(&root)), || err(FsErrorCode::NotFound, root_url))?;
    ensure(!exists || self.st.entry(&root, &start_key).is_some_and(Entry::is_dir), || err(FsErrorCode::NotADirectory, root_url))?;
    self.store = self.st.roots.get(&root);
    *self.root_key = Some(root);
    Ok(Some((start_key, None, canon)))
  }
  fn read_dir(&mut self, dir: &String, _dir_url: &Url) -> FsResult<Option<Vec<DirEntry>>> {
    Ok(Some(self.store.map_or_else(Vec::new, |s| s.direct_children(dir))))
  }
  fn stat_opt(&self, path: &String, _url: &Url) -> FsResult<Option<Stats>> {
    Ok(self.store.and_then(|s| s.entries.get(path)).map(Entry::stats))
  }
  fn resolve_symlink(&mut self, path: &String, sym_url: &Url) -> FsResult<Option<(Url, EntryType, String, Option<Stats>)>> {
    let Some(root_key) = self.root_key.as_deref() else { return Ok(None) };
    let segs: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect();
    let (target_key, exists) = self.st.resolve(root_key, &segs, sym_url, FOLLOW)?;
    let target_entry = exists.then(|| self.store.and_then(|s| s.entries.get(&target_key))).flatten().ok_or_else(|| err(FsErrorCode::NotFound, sym_url))?;
    let et = target_entry.entry_type();
    let base_url = match self.base_url.as_ref() {
      Some(u) => u,
      None => self.base_url.insert(parse_url(root_key)?),
    };
    Ok(Some((key_to_url_from_base(base_url, &target_key, et == EntryType::Directory), et, target_key, Some(target_entry.stats()))))
  }
}
