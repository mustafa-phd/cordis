//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPolicy,
  FsProvider, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WalkEntry, WalkOptions, WatchDisposer,
  WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult, bytes_stream,
  entry::{clamp_range, validate_open_opts},
  error::{ensure, fserr, inv_path},
  now_millis,
  path::{ensure_trailing_slash, push_encoded_path},
  percent_decode_segment, resolve_path,
  service::{WalkBackend, WalkDriver},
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

struct MemoryQuota {
  max_total_bytes: AtomicU64,
  max_entries: AtomicUsize,
  total_bytes: AtomicU64,
  total_entries: AtomicUsize,
}
impl MemoryQuota {
  fn new(max_total_bytes: u64, max_entries: usize) -> Self {
    Self { max_total_bytes: AtomicU64::new(max_total_bytes), max_entries: AtomicUsize::new(max_entries), total_bytes: AtomicU64::new(0), total_entries: AtomicUsize::new(0) }
  }
  fn try_reserve_bytes(&self, add: u64, url: &Url) -> FsResult<()> {
    if add == 0 {
      return Ok(());
    }
    let max = self.max_total_bytes.load(Ordering::Acquire);
    self
      .total_bytes
      .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(add).filter(|&n| n <= max))
      .map(|_| ())
      .map_err(|cur| fserr(FsErrorCode::PermissionDenied, url, format!("memory fs total size {} exceeds limit of {max} bytes", cur.saturating_add(add))))
  }
  fn release_bytes(&self, sub: u64) {
    if sub > 0 {
      self.total_bytes.fetch_sub(sub, Ordering::AcqRel);
    }
  }
  fn try_adjust_bytes(&self, old: u64, new: u64, url: &Url) -> FsResult<()> {
    if new > old {
      self.try_reserve_bytes(new - old, url)
    } else {
      self.release_bytes(old - new);
      Ok(())
    }
  }
  fn try_reserve_entries(&self, add: usize, url: &Url) -> FsResult<()> {
    if add == 0 {
      return Ok(());
    }
    let max = self.max_entries.load(Ordering::Acquire);
    self
      .total_entries
      .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(add).filter(|&n| n <= max))
      .map(|_| ())
      .map_err(|cur| fserr(FsErrorCode::PermissionDenied, url, format!("memory fs entry count {} exceeds limit of {max} entries", cur.saturating_add(add))))
  }
  fn release_entries(&self, sub: usize) {
    if sub > 0 {
      self.total_entries.fetch_sub(sub, Ordering::AcqRel);
    }
  }
}

fn truncate_node(g: &mut FileNode, len: u64, max: u64, url: &Url) -> FsResult<()> {
  ensure(len <= max, || size_limit_err(len, max, url))?;
  let new_len = usize::try_from(len).map_err(|_| fserr(FsErrorCode::Unknown, url, "truncate length overflow"))?;
  g.quota.try_adjust_bytes(g.tracked_bytes, len, url)?;
  Arc::make_mut(&mut g.data).resize(new_len, 0);
  g.tracked_bytes = len;
  Ok(())
}
fn reserve_file_replace(old_entry: Option<&Entry>, new_len: u64, quota: &MemoryQuota, url: &Url) -> FsResult<()> {
  if let Some(node) = old_entry.and_then(Entry::file_node)
    && Arc::strong_count(node) == 1
  {
    let mut g = write(node);
    let old_len = g.tracked_bytes;
    quota.try_adjust_bytes(old_len, new_len, url)?;
    g.tracked_bytes = 0;
    return Ok(());
  }
  quota.try_reserve_bytes(new_len, url)
}
fn reserve_file_entry(quota: &MemoryQuota, prev: Option<&Entry>, new_len: u64, url: &Url) -> FsResult<()> {
  if prev.is_none() {
    quota.try_reserve_entries(1, url)?;
  }
  if let Err(e) = reserve_file_replace(prev, new_len, quota, url) {
    if prev.is_none() {
      quota.release_entries(1);
    }
    return Err(e);
  }
  Ok(())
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
enum PendingEvents {
  One((String, bool, WatchEventKind)),
  Many(Vec<(String, bool, WatchEventKind)>),
}
impl PendingEvents {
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
  next_waiter: u64,
  waiters: FastHashMap<u64, Waker>,
}
impl InodeLock {
  fn take_wakers(&mut self) -> Vec<Waker> {
    if self.waiters.is_empty() { Vec::new() } else { self.waiters.drain().map(|(_, w)| w).collect() }
  }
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
    self.quota.release_bytes(self.tracked_bytes);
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
    match &self.kind {
      EntryKind::File(n) => Some(n),
      _ => None,
    }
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
  fn dispatch(&self, batch: PendingBatch) {
    let slice = batch.events.as_slice();
    if slice.is_empty() || !self.has_any() {
      return;
    }
    let (mut notes, mut dead) = (Vec::new(), Vec::new());
    {
      let reg = read(&self.registry);
      let Some(rw) = reg.roots.get(&batch.root) else { return };
      for (key, is_dir, kind) in slice {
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
      self.remove_subs(&batch.root, dead);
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
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let et = entry.entry_type();
    let prev = self.entries.insert(key.clone(), entry);
    self.symlink_count = self.symlink_count + usize::from(et == EntryType::Symlink) - usize::from(prev.as_ref().is_some_and(|p| p.entry_type() == EntryType::Symlink));
    if !key.is_empty() && prev.as_ref().is_none_or(|p| p.entry_type() != et) {
      let (parent, name) = split_parent_name(&key);
      if let Some(map) = self.children.get_mut(parent) {
        map.insert(name.to_owned(), et);
      } else {
        self.children.insert(parent.to_owned(), FastHashMap::from_iter([(name.to_owned(), et)]));
      }
    }
    prev
  }
  fn insert_dir(&mut self, quota: &MemoryQuota, key: String, now: i64, url: &Url) -> FsResult<()> {
    quota.try_reserve_entries(1, url)?;
    self.touch_parent(&key, now);
    self.insert(key, Entry::dir(now));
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
  fn next_version(&self) -> u64 {
    self.next_ver.fetch_add(1, Ordering::Relaxed) + 1
  }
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
        (true, lk.take_wakers())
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
    wakers.into_iter().for_each(Waker::wake);
    ensure(ok, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))
  }
  fn release_lock(&self, wake_even_if_unlocked: bool) {
    let wakers = {
      let node = read(&self.node);
      let mut lk = lock(&node.lock);
      let released = match self.held_lock.swap(LOCK_NONE, Ordering::Relaxed) {
        LOCK_SHARED => (lk.shared = lk.shared.saturating_sub(1), true).1,
        LOCK_EXCLUSIVE => {
          if lk.exclusive == Some(self.handle_id) {
            lk.exclusive = None;
          }
          true
        }
        _ => false,
      };
      if released || wake_even_if_unlocked { lk.take_wakers() } else { Vec::new() }
    };
    wakers.into_iter().for_each(Waker::wake);
  }
  fn mutate_node<T>(&self, f: impl FnOnce(&mut FileNode) -> FsResult<T>) -> FsResult<T> {
    self.check_access(self.can_write, "writing")?;
    let out = {
      let mut g = write(&self.node);
      let out = f(&mut g)?;
      g.mtime = now_millis();
      g.version = self.next_ver.fetch_add(1, Ordering::Relaxed) + 1;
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
      g.quota.try_adjust_bytes(g.tracked_bytes, new_len, &self.url)?;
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
macro_rules! fwd_mem_handle {
  ($($name:ident(&$this:ident $(, $a:ident: $t:ty)*) -> $ret:ty => $body:expr;)*) => {
    $(fn $name(&$this $(, $a: $t)*) -> BoxFuture<'_, FsResult<$ret>> { $body })*
  };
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
  fwd_mem_handle! {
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
        if let Some(id) = self.waiter_id.take() {
          lk.waiters.remove(&id);
        }
      } else {
        let id = *self.waiter_id.get_or_insert_with(|| {
          lk.next_waiter = lk.next_waiter.wrapping_add(1);
          lk.next_waiter
        });
        lk.waiters.insert(id, cx.waker().clone());
      }
      (ok, wakers)
    };
    wakers.into_iter().for_each(Waker::wake);
    if acquired { Poll::Ready(Ok(())) } else { Poll::Pending }
  }
}
impl Drop for MemoryLockFuture<'_> {
  fn drop(&mut self) {
    if let Some(id) = self.waiter_id.take() {
      let node = read(&self.handle.node);
      lock(&node.lock).waiters.remove(&id);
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
    self.quota.max_total_bytes.store(max_total_bytes, Ordering::Release);
    self
  }
  pub fn with_max_entries(self, max_entries: usize) -> Self {
    self.quota.max_entries.store(max_entries, Ordering::Release);
    self
  }
  pub fn max_file_bytes(&self) -> u64 {
    self.max_file_bytes
  }
  pub fn max_total_bytes(&self) -> u64 {
    self.quota.max_total_bytes.load(Ordering::Acquire)
  }
  pub fn max_entries(&self) -> usize {
    self.quota.max_entries.load(Ordering::Acquire)
  }
  pub fn total_bytes(&self) -> u64 {
    self.quota.total_bytes.load(Ordering::Acquire)
  }
  pub fn entry_count(&self) -> usize {
    self.quota.total_entries.load(Ordering::Acquire)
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
    fn visit(st: &mut State, now: i64, max_file_bytes: u64, quota: &Arc<MemoryQuota>, tree: &BTreeMap<String, MemoryTree>, base: &Url) -> FsResult<()> {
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
            let ver = st.next_version();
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
      ensure(!(loc.trail && !is_dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      if let EntryKind::File(node) = &entry.kind {
        let mut g = write(node);
        let n = &mut *g;
        f(&mut n.mtime, &mut n.atime, &mut n.mode);
        n.version = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
      } else {
        f(&mut entry.mtime, &mut entry.atime, &mut entry.mode);
      }
      Ok(((), (!is_dir).then(|| pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)).flatten()))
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
      let node = entry.file_node().ok_or_else(|| {
        if opts.if_match.is_some() {
          ver_mismatch(url)
        } else if opts.exclusive {
          err(FsErrorCode::AlreadyExists, url)
        } else {
          err(FsErrorCode::IsADirectory, url)
        }
      })?;
      let ver = if opts.atomic && !opts.append {
        let prev_mode = {
          let g = read(node);
          ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(g.version, exp)), || ver_mismatch(url))?;
          ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
          g.mode
        };
        let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
        reserve_file_replace(Some(entry), inc_len, quota, url)?;
        let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
        *entry = Entry::file(incoming.take().unwrap_or_default(), Arc::clone(quota), now, opts.mode.unwrap_or(prev_mode) & 0o7777, ver);
        ver
      } else {
        let mut g = write(node);
        ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(g.version, exp)), || ver_mismatch(url))?;
        ensure(!opts.exclusive, || err(FsErrorCode::AlreadyExists, url))?;
        let inc_len = incoming.as_deref().map_or(0, <[u8]>::len) as u64;
        let new_len = if opts.append { (g.data.len() as u64).saturating_add(inc_len) } else { inc_len };
        ensure(!opts.append || new_len <= max_bytes, || size_limit_err(new_len, max_bytes, url))?;
        quota.try_adjust_bytes(g.tracked_bytes, new_len, url)?;
        let inc = incoming.take().unwrap_or_default();
        if opts.append {
          Arc::make_mut(&mut g.data).extend_from_slice(&inc);
        } else if let Some(vec) = Arc::get_mut(&mut g.data) {
          *vec = inc;
        } else {
          g.data = Arc::new(inc);
        }
        let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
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
      let ver = next_ver.fetch_add(1, Ordering::Relaxed) + 1;
      store.touch_parent(key, now);
      store.insert(key.to_owned(), Entry::file(incoming.take().unwrap_or_default(), Arc::clone(quota), now, opts.mode.unwrap_or(0o644) & 0o7777, ver));
      (ver, WatchEventKind::Create)
    };
    Ok((WriteResult { version: Some(format_version(ver)) }, pending_one(hw, root, key, false, kind)))
  }
  #[inline]
  fn try_fast_root_write(&self, url: &Url, f: impl FnOnce(&mut RootStore, &str, &str, bool, bool) -> FsResult<(bool, Option<PendingBatch>)>) -> Option<FsResult<()>> {
    let (key, trail) = fast_key(url).filter(|(k, _)| !k.is_empty())?;
    let root = fast_root(url);
    match self.with_write(|st, hw| match st.roots.get_mut(root.as_ref()).filter(|s| s.symlink_count == 0) {
      Some(store) => f(store, root.as_ref(), key, trail, hw),
      None => Ok((false, None)),
    }) {
      Ok(true) => Some(Ok(())),
      Err(e) => Some(Err(e)),
      Ok(false) => None,
    }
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
        ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, url))?;
        Ok(crate::ResolveAndStatResult { url: url.clone(), stats: entry.stats() })
      }),
      _ => None,
    }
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
      let (ver, store) = (st.next_version(), st.root_mut(&dl.root, now));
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
      self.quota.try_reserve_entries(1, &loc.url)?;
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
      g.version = st.next_version();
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
        self.quota.release_entries(1);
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
      store.touch_parent(&s_key, now);
      store.touch_parent(&d_key, now);
      Ok(((), hw.then_some(PendingBatch { root: sl.root, events: PendingEvents::Many(removes) })))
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
      let mode = if opts.create_new {
        NO_FOLLOW_MISS
      } else if allow_create {
        FOLLOW_MISS
      } else {
        FOLLOW
      };
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, mode).map_err(|e| map_not_found_im(e, has_im, &loc.url))?;
      check_file_target(false, key.is_empty(), has_im, &loc.url)?;
      let (node, pending) = if exists {
        ensure(!opts.create_new, || err(FsErrorCode::AlreadyExists, &loc.url))?;
        let entry = st.entry(&loc.root, &key).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
        let node = Arc::clone(entry.file_node().ok_or_else(|| fserr(if has_im { FsErrorCode::VersionMismatch } else { FsErrorCode::IsADirectory }, &loc.url, "is a directory"))?);
        let mut g = write(&node);
        ensure(opts.if_match.as_ref().is_none_or(|exp| matches_version(g.version, exp)), || ver_mismatch(&loc.url))?;
        let pending = if opts.truncate {
          let old_len = g.tracked_bytes;
          Arc::make_mut(&mut g.data).clear();
          (g.tracked_bytes, g.mtime, g.version) = (0, now, st.next_version());
          g.quota.release_bytes(old_len);
          pending_one(hw, &loc.root, &key, false, WatchEventKind::Modify)
        } else {
          None
        };
        drop(g);
        (node, pending)
      } else {
        ensure(!has_im, || ver_mismatch(&loc.url))?;
        ensure(allow_create, || err(FsErrorCode::NotFound, &loc.url))?;
        self.quota.try_reserve_entries(1, &loc.url)?;
        let (ver, file_mode) = (st.next_version(), opts.mode.unwrap_or(0o644) & 0o7777);
        let node = Arc::new(RwLock::new(FileNode::new(Arc::new(Vec::new()), Arc::clone(&self.quota), ver, now, now, now, file_mode)));
        let entry = Entry { kind: EntryKind::File(Arc::clone(&node)), mtime: now, atime: now, birthtime: now, mode: file_mode };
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
    if let Some(res) = self.try_fast_root_write(&url, |store, root, key, trail, hw| {
      let Some(entry) = store.entries.get(key) else {
        return Ok((false, None));
      };
      let is_dir = entry.is_dir();
      ensure(!(trail && !is_dir), || err(FsErrorCode::NotADirectory, &url))?;
      if is_dir && recursive {
        return Ok((false, None));
      }
      ensure(!(is_dir && store.has_children(key)), || fserr(FsErrorCode::DirectoryNotEmpty, &url, "dir not empty"))?;
      if store.remove(key).is_some() {
        self.quota.release_entries(1);
      }
      store.touch_parent(key, now_millis());
      Ok((true, pending_one(hw, root, key, is_dir, if is_dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove })))
    }) {
      return ready_fut(res);
    }
    self.write_op(url, |loc, st, hw| {
      ensure(!loc.segs.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let (key, exists) = st.resolve(&loc.root, &loc.segs, &loc.url, NO_FOLLOW)?;
      ensure(!key.is_empty(), || fserr(FsErrorCode::PermissionDenied, &loc.url, "cannot remove root"))?;
      let store = st.roots.get_mut(&loc.root).ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?;
      let dir = exists.then(|| store.entries.get(&key)).flatten().ok_or_else(|| err(FsErrorCode::NotFound, &loc.url))?.is_dir();
      ensure(!(loc.trail && !dir), || err(FsErrorCode::NotADirectory, &loc.url))?;
      ensure(!(dir && !recursive && store.has_children(&key)), || fserr(FsErrorCode::DirectoryNotEmpty, &loc.url, "dir not empty"))?;
      let mut keys: Vec<String> = if dir && recursive { store.collect_subtree_keys(&key) } else { vec![key.clone()] };
      keys.reverse();
      let mut events = if hw { Vec::with_capacity(keys.len()) } else { Vec::new() };
      for k in keys {
        if let Some(e) = store.remove(&k) {
          self.quota.release_entries(1);
          if hw {
            let is_d = e.is_dir();
            events.push((k, is_d, if is_d { WatchEventKind::RemoveDir } else { WatchEventKind::Remove }));
          }
        }
      }
      store.touch_parent(&key, now_millis());
      Ok(((), (hw && !events.is_empty()).then_some(PendingBatch { root: loc.root, events: PendingEvents::Many(events) })))
    })
  }
  fn stat(&self, url: Url, follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    ready_fut(self.read_lookup(url, follow, false, false, Some(virtual_root_stats), |_, _, entry, trail, u| {
      ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, u))?;
      Ok(entry.stats())
    }))
  }
  fn statfs(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<crate::StatFs>> {
    const BSIZE: u64 = 4096;
    ready_fut(
      self
        .read_lookup(url, true, false, false, Some(|| ()), |_, _, entry, trail, u| {
          ensure(!(trail && !entry.is_dir()), || err(FsErrorCode::NotADirectory, u))?;
          Ok(())
        })
        .map(|()| {
          let max_bytes = self.max_total_bytes();
          let free_bytes = max_bytes.saturating_sub(self.total_bytes());
          let bfree = free_bytes / BSIZE;
          let max_entries = self.max_entries() as u64;
          let ffree = max_entries.saturating_sub(self.entry_count() as u64);
          crate::StatFs { fs_type: 0, bsize: BSIZE, blocks: max_bytes / BSIZE, bfree, bavail: bfree, files: max_entries, ffree }
        }),
    )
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
        ensure(!store.entries.contains_key(key), || err(FsErrorCode::AlreadyExists, &url))?;
        let Some(p_entry) = store.entries.get_mut(split_parent_name(key).0) else {
          return Ok((false, None));
        };
        ensure(p_entry.is_dir(), || err(FsErrorCode::NotADirectory, &url))?;
        self.quota.try_reserve_entries(1, &url)?;
        p_entry.mtime = now;
        store.insert(key.to_owned(), Entry::dir(now));
        Ok((true, pending_one(hw, root, key, true, WatchEventKind::CreateDir)))
      })
    {
      return ready_fut(res);
    }
    self.write_op(url, |loc, st, hw| {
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
    let state = Arc::clone(&this.state);
    if let Err(e) = this.fill_batch(&read(&state)) {
      this.driver.mark_done();
      this.batch.push_back(Err(e));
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
  type Path = String;
  fn join_path(parent: &String, name: &str) -> String {
    join_key(parent, name)
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, _same_fs: bool) -> impl std::future::Future<Output = FsResult<Option<(String, Option<u64>, Option<Url>)>>> {
    std::future::ready((|| {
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
      let canon = if follow_symlinks {
        let base_url = self.base_url.insert(Url::parse(&root).map_err(|e| FsError::invalid_path(None, e.to_string()))?);
        Some(key_to_url_from_base(base_url, &start_key, true))
      } else {
        None
      };
      ensure(exists || (start_key.is_empty() && !self.st.roots.contains_key(&root)), || err(FsErrorCode::NotFound, root_url))?;
      ensure(!exists || self.st.entry(&root, &start_key).is_some_and(Entry::is_dir), || err(FsErrorCode::NotADirectory, root_url))?;
      self.store = self.st.roots.get(&root);
      *self.root_key = Some(root);
      Ok(Some((start_key, None, canon)))
    })())
  }
  fn read_dir(&mut self, dir: &String, _dir_url: &Url) -> impl std::future::Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready(Ok(Some(self.store.map_or_else(Vec::new, |s| s.direct_children(dir)))))
  }
  fn stat_opt(&self, path: &String, _url: &Url) -> impl std::future::Future<Output = FsResult<Option<Stats>>> {
    std::future::ready(Ok(self.store.and_then(|s| s.entries.get(path)).map(Entry::stats)))
  }
  fn resolve_symlink(&mut self, path: &String, sym_url: &Url) -> impl std::future::Future<Output = FsResult<Option<(Url, EntryType, String, Option<Stats>)>>> {
    std::future::ready((|| {
      let Some(root_key) = self.root_key.as_deref() else { return Ok(None) };
      let segs: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(str::to_owned).collect();
      let (target_key, exists) = self.st.resolve(root_key, &segs, sym_url, FOLLOW)?;
      let Some(target_entry) = exists.then(|| self.store.and_then(|s| s.entries.get(&target_key))).flatten() else {
        return Err(err(FsErrorCode::NotFound, sym_url));
      };
      let et = target_entry.entry_type();
      let base_url = match self.base_url.as_ref() {
        Some(u) => u,
        None => self.base_url.insert(Url::parse(root_key).map_err(|e| FsError::invalid_path(None, e.to_string()))?),
      };
      Ok(Some((key_to_url_from_base(base_url, &target_key, et == EntryType::Directory), et, target_key, Some(target_entry.stats()))))
    })())
  }
}

impl MemoryWalkState {
  fn fill_batch(&mut self, st: &State) -> FsResult<()> {
    let store = self.root_key.as_deref().and_then(|k| st.roots.get(k));
    let mut backend = MemWalkBackend { st, root_key: &mut self.root_key, store, base_url: &mut self.base_url };
    while self.batch.len() < 512 && !self.driver.is_done() {
      match self.driver.next_entry_sync(&mut backend)? {
        Some(entry) => self.batch.push_back(Ok(entry)),
        None => break,
      }
    }
    Ok(())
  }
}
