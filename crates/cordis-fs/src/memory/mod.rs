//! Pure-Rust in-memory virtual filesystem provider for Cordis.

use crate::{
  BoxFuture, ByteStream, Capabilities, CompiledWatchFilter, ConditionalCapabilities, CopyOptions, DirEntry, DirEntryStream, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPermissionSet,
  FsPolicy, FsProvider, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpContext, OpenOptions, RangeCapability, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps, WalkEntry, WalkOptions,
  WatchDisposer, WatchEvent, WatchEventKind, Watcher, WriteOptions, WriteResult, bytes_stream,
  entry::{clamp_range, validate_open_opts, validate_write_opts},
  error::{ensure, fserr, inv_path},
  now_millis,
  path::{ensure_trailing_slash, push_encoded_path},
  percent_decode_segment,
  provider::{WaiterFuture, WaiterQueue, collect_stream_with, fwd_file_handle, ready_fut},
  resolve_path,
  service::{AncestorIgnoreLayer, WalkBackend, WalkDriver, WalkSymTarget, parse_gitdir_file},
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
    if new > old {
      self.reserve(new - old, url)
    } else {
      if old > new {
        self.cur.fetch_sub(old - new, Ordering::AcqRel);
      }
      Ok(())
    }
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
    self.reserve_replace(prev, new_len, url).inspect_err(|_| {
      if prev.is_none() {
        self.entries.cur.fetch_sub(1, Ordering::AcqRel);
      }
    })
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
  if !buf.is_empty() {
    buf.push('/');
  }
  buf.push_str(seg);
}
struct PendingEvent {
  key: String,
  is_dir: bool,
  kind: WatchEventKind,
  from_key: Option<String>,
  replaced: bool,
}
impl PendingEvent {
  #[inline]
  fn simple(key: String, is_dir: bool, kind: WatchEventKind) -> Self {
    Self { key, is_dir, kind, from_key: None, replaced: false }
  }
  #[inline]
  fn rename(from_key: String, key: String, is_dir: bool, replaced: bool) -> Self {
    Self { key, is_dir, kind: if is_dir { WatchEventKind::RenameDir } else { WatchEventKind::Rename }, from_key: Some(from_key), replaced }
  }
}
type PendingBatch = (String, Vec<PendingEvent>);
#[inline]
fn pending_one(hw: bool, root: &str, key: &str, is_dir: bool, kind: WatchEventKind) -> Option<PendingBatch> {
  hw.then(|| (root.to_owned(), vec![PendingEvent::simple(key.to_owned(), is_dir, kind)]))
}
fn format_version(v: u64) -> String {
  format!("v{v}")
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
    if self.tracked_bytes > 0 {
      self.quota.bytes.cur.fetch_sub(self.tracked_bytes, Ordering::AcqRel);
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
  meta: Meta,
}
impl Entry {
  fn dir(now: i64) -> Self {
    Self::dir_with_mode(now, 0o755)
  }
  fn dir_with_mode(now: i64, mode: u32) -> Self {
    Self { kind: EntryKind::Dir, meta: Meta::new(now, mode & 0o7777) }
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
      match self.children.get_mut(parent) {
        Some(m) => _ = m.insert(name.to_owned(), et),
        None => _ = self.children.insert(parent.to_owned(), FastHashMap::from_iter([(name.to_owned(), et)])),
      }
    }
  }
  fn insert(&mut self, key: String, entry: Entry) -> Option<Entry> {
    let et = entry.entry_type();
    let prev_et = self.entries.get(&key).map(Entry::entry_type);
    self.symlink_count = self.symlink_count + usize::from(et == EntryType::Symlink) - usize::from(prev_et == Some(EntryType::Symlink));
    if prev_et != Some(et) {
      self.add_child(&key, et);
    }
    self.entries.insert(key, entry)
  }
  fn insert_dir(&mut self, quota: &MemoryQuota, key: String, now: i64, url: &Url) -> FsResult<()> {
    self.insert_dir_with_mode(quota, key, now, None, url)
  }
  fn insert_dir_with_mode(&mut self, quota: &MemoryQuota, key: String, now: i64, mode: Option<u32>, url: &Url) -> FsResult<()> {
    quota.entries.reserve(1, url)?;
    self.touch_parent(&key, now);
    self.insert(key, Entry::dir_with_mode(now, mode.unwrap_or(0o755)));
    Ok(())
  }
  fn remove(&mut self, key: &str) -> Option<Entry> {
    let prev = self.entries.remove(key)?;
    self.symlink_count -= usize::from(prev.entry_type() == EntryType::Symlink);
    if !key.is_empty()
      && let (parent, name) = split_parent_name(key)
      && self.children.get_mut(parent).is_some_and(|map| {
        map.remove(name);
        map.is_empty()
      })
    {
      self.children.remove(parent);
    }
    if prev.is_dir() {
      self.children.remove(key);
    }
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
    while let Some(seg) = queue.as_mut().and_then(VecDeque::pop_front).map(Cow::Owned).or_else(|| {
      segs.get(idx).map(|s| {
        idx += 1;
        Cow::Borrowed(s.as_str())
      })
    }) {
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

pub struct MemoryFs {
  inner: Arc<MemInner>,
}
impl Default for MemoryFs {
  fn default() -> Self {
    Self::new()
  }
}

mod handle;
mod ops;
mod provider;
mod watch;
use handle::MemoryFileHandle;
use watch::WatchHub;
