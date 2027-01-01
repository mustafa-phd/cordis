//! Internal facade for confined root caching and shared file-serving helpers.
//!
//! Shared by `response::file` (single-file responses / `NamedFile`) and
//! `middleware::static_files` so both paths enforce identical per-request root
//! confinement, range/freshness negotiation, and streaming semantics behind a
//! narrow crate-internal API.

use crate::http::{append_vary_accept_encoding, format_http_date_hv, if_range_matches, is_fresh, sanitized_header_value};
use crate::middleware::static_files::{DotfilesPolicy, mime_type_for_path, parse_single_byte_range};
use crate::response::{FinalizedBody, Response};
use crate::{Headers, NativeBytes, Request, Res, ServerError};
use cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, OpenedBody, ResolveAndOpenResult, StatOptions, Stats};
use futures_util::{Stream, StreamExt};
use ntex::http::header::{self, HeaderName, HeaderValue};
use std::borrow::{Borrow, Cow};
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, RwLock};
use std::task::{Context, Poll};
use url::Url;

const INLINE_STATIC_LIMIT: u64 = 64 * 1024;
const SINGLE_FILE_ROOT_CACHE_MAX: usize = 64;
const NONE: usize = usize::MAX;

// ---------------------------------------------------------------------------
// Path, segment, and error helpers
// ---------------------------------------------------------------------------

pub(crate) struct SegBuf<'a>(crate::InlineBuf<&'a str, 16>);

impl<'a> SegBuf<'a> {
  pub(crate) fn from_rel_path(dec: &'a str) -> Self {
    let mut out = crate::InlineBuf::new("");
    for seg in dec.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".") {
      out.push(seg);
    }
    Self(out)
  }

  #[inline]
  pub(crate) fn as_slice(&self) -> &[&'a str] {
    self.0.as_slice()
  }
}

pub(crate) fn decode_rel<'a>(s: &'a str) -> Option<Cow<'a, str>> {
  if s.contains('%') { cordis_fs::decode_percent_strict(s).map(Cow::Owned) } else { Some(Cow::Borrowed(s)) }
}

pub(crate) fn validate_rel_path(path: &str) -> Result<Cow<'_, str>, FsError> {
  let dec = decode_rel(path).ok_or_else(|| FsError::new(FsErrorCode::InvalidPath, None, "invalid percent-encoding"))?;
  ensure!(!dec.trim_start_matches('/').split('/').any(|s| s == ".." || s.contains(['\\', '\0'])), FsError::new(FsErrorCode::InvalidPath, None, "invalid path traversal"));
  Ok(dec)
}

pub(crate) fn dotfile_err(dotfiles: DotfilesPolicy) -> FsError {
  FsError::new(if dotfiles == DotfilesPolicy::Deny { FsErrorCode::PermissionDenied } else { FsErrorCode::NotFound }, None, "dotfile")
}

pub(crate) fn check_single_path_dotfiles(path: &str, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
  ensure!(dotfiles == DotfilesPolicy::Allow || !path.split('/').any(|s| s.len() > 1 && s.starts_with('.')), dotfile_err(dotfiles));
  Ok(())
}

fn resolve_root_url(root: &str) -> Res<Url> {
  if root.contains("://") {
    let mut raw = Url::parse(root).map_err(|e| ServerError::internal(e.to_string()))?;
    let path = raw.path();
    let trimmed = path.trim_end_matches('/');
    if path.len() != trimmed.len() + 1 || !path.ends_with('/') {
      let mut normalized = String::with_capacity(trimmed.len() + 1);
      normalized.push_str(trimmed);
      normalized.push('/');
      raw.set_path(&normalized);
    }
    Ok(raw)
  } else {
    let p = std::path::PathBuf::from(root);
    Url::from_directory_path(if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) }).map_err(|_| ServerError::internal(format!("invalid root: {root}")))
  }
}

pub(crate) fn push_segments<S: AsRef<str>>(base: &Url, segs: &[S]) -> Result<Url, FsError> {
  let mut u = base.clone();
  if !segs.is_empty() {
    let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?;
    ps.pop_if_empty();
    for s in segs {
      let s = s.as_ref();
      if !s.is_empty() {
        ps.push(s);
      }
    }
  }
  Ok(u)
}

pub(crate) fn fs_error_status(code: FsErrorCode) -> u16 {
  match code {
    FsErrorCode::NotFound => 404,
    FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => 403,
    FsErrorCode::InvalidPath => 400,
    _ => 500,
  }
}

pub(crate) async fn retry_fs_transient<T, Fut: Future<Output = Result<T, FsError>>>(mut f: impl FnMut() -> Fut) -> Result<T, FsError> {
  let mut attempt = 0u8;
  loop {
    match f().await {
      Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy | FsErrorCode::VersionMismatch) && attempt < 4 => attempt += 1,
      other => return other,
    }
  }
}

// ---------------------------------------------------------------------------
// Precompressed probe batching
// ---------------------------------------------------------------------------

fn build_precompressed_url(logical: &Url, ext: &str) -> Option<Url> {
  let mut u = logical.clone();
  let dec = cordis_fs::decode_percent_strict(u.path_segments()?.next_back().filter(|s| !s.is_empty())?)?;
  u.path_segments_mut().ok()?.pop().push(&format!("{dec}{ext}"));
  Some(u)
}

pub(crate) type ProbeMatch = (Url, ResolveAndOpenResult, Option<&'static str>);

pub(crate) struct FileProbeBatch {
  probe_urls: Vec<Url>,
  logical_urls: Vec<Url>,
  meta: Vec<(usize, Option<&'static str>)>,
}

impl FileProbeBatch {
  pub(crate) fn new() -> Self {
    Self { probe_urls: Vec::new(), logical_urls: Vec::new(), meta: Vec::new() }
  }

  pub(crate) fn single(logical: Url, pre_encs: &[(&'static str, &'static str)]) -> Self {
    let mut batch = Self { probe_urls: Vec::with_capacity(pre_encs.len() + 1), logical_urls: Vec::with_capacity(1), meta: Vec::with_capacity(pre_encs.len() + 1) };
    batch.push_variants(logical, pre_encs);
    batch
  }

  pub(crate) fn push_variants(&mut self, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
    let logical_idx = self.logical_urls.len();
    for &(enc, ext) in pre_encs {
      if let Some(u) = build_precompressed_url(&logical, ext) {
        self.probe_urls.push(u);
        self.meta.push((logical_idx, Some(enc)));
      }
    }
    self.probe_urls.push(logical.clone());
    self.logical_urls.push(logical);
    self.meta.push((logical_idx, None));
  }

  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.probe_urls.is_empty()
  }

  #[inline]
  pub(crate) fn probe_urls(&self) -> &[Url] {
    &self.probe_urls
  }

  pub(crate) fn take_last_result(&mut self, results: &mut Vec<Result<ResolveAndOpenResult, FsError>>) -> Option<Result<ResolveAndOpenResult, FsError>> {
    let total = self.probe_urls.len();
    self.meta.pop();
    (results.len() >= total && total > 0).then(|| results.swap_remove(total - 1))
  }

  pub(crate) fn select_match<E>(
    mut self, results: Vec<Result<ResolveAndOpenResult, FsError>>, mut eval: impl FnMut(&Url, Option<&'static str>, Result<ResolveAndOpenResult, FsError>) -> Result<Option<ResolveAndOpenResult>, E>,
  ) -> Result<Option<ProbeMatch>, E> {
    for ((logical_idx, pre), res) in self.meta.into_iter().zip(results) {
      if let Some(matched) = eval(&self.logical_urls[logical_idx], pre, res)? {
        let logical = self.logical_urls.swap_remove(logical_idx);
        return Ok(Some((logical, matched, pre)));
      }
    }
    Ok(None)
  }
}

// ---------------------------------------------------------------------------
// Confined root resolution, per-request validation, and O(1) bounded cache
// ---------------------------------------------------------------------------

struct PathEntryCheck {
  entry_type: EntryType,
  dev: u64,
  ino: u64,
  symlink_mtime: Option<i64>,
}

struct RootValidation {
  urls: Box<[Url]>,
  checks: Box<[PathEntryCheck]>,
  target_id: Option<(u64, u64)>,
}

/// A canonicalized, intercept-confined filesystem root validated for the current request.
#[derive(Clone)]
pub(crate) struct ConfinedRoot {
  root: Url,
  fs: Fs,
}

impl ConfinedRoot {
  #[inline]
  pub(crate) fn root(&self) -> &Url {
    &self.root
  }

  #[inline]
  pub(crate) fn fs(&self) -> &Fs {
    &self.fs
  }
}

#[derive(Clone)]
struct CachedConfinedRoot {
  cache_identity: (u64, u64),
  raw_root: Url,
  confined: ConfinedRoot,
  validation: Option<Arc<RootValidation>>,
}

/// Per-instance confined-root cache used by static-file middleware.
pub(crate) struct ConfinedRootCache {
  fs: Fs,
  raw_root: Url,
  entry: RwLock<Option<CachedConfinedRoot>>,
}

impl ConfinedRootCache {
  pub(crate) fn new(fs: Fs, root: &str) -> Res<Self> {
    Ok(Self { fs, raw_root: resolve_root_url(root)?, entry: RwLock::new(None) })
  }

  pub(crate) async fn resolve(&self) -> Result<ConfinedRoot, FsError> {
    let fs = &self.fs;
    let raw_root = &self.raw_root;
    let identity = fs.cache_identity();
    let candidate = cordis_core::lock::read(&self.entry)
      .as_ref()
      .filter(|e| e.cache_identity == identity && e.raw_root == *raw_root)
      .and_then(|e| e.validation.as_ref().map(|v| (e.confined.clone(), Arc::clone(v))));
    if let Some((confined, v)) = candidate
      && is_cached_root_valid(fs, raw_root, &v).await
    {
      return Ok(confined);
    }
    let real = fs.realpath(raw_root.clone()).await?;
    let trimmed = real.as_str().trim_end_matches('/');
    let confined = match cordis_core::lock::read(&self.entry).as_ref().filter(|e| e.cache_identity == identity && e.confined.root.as_str().trim_end_matches('/') == trimmed).map(|e| e.confined.clone())
    {
      Some(reused) => reused,
      None => confine_root_dir(fs, trimmed)?,
    };
    let validation = capture_root_validation(fs, raw_root, &confined.root).await.map(Arc::new);
    if fs.cache_identity() == identity {
      *cordis_core::lock::write(&self.entry) = Some(CachedConfinedRoot { cache_identity: identity, raw_root: raw_root.clone(), confined: confined.clone(), validation });
    }
    Ok(confined)
  }
}

struct SharedRootEntry {
  raw_root: Url,
  confined: ConfinedRoot,
  validation: Arc<RootValidation>,
}

trait SharedRootKeyLike {
  fn fs_id(&self) -> u64;
  fn mount_gen(&self) -> u64;
  fn policy_id(&self) -> u64;
  fn root(&self) -> &str;
}

impl PartialEq for dyn SharedRootKeyLike + '_ {
  fn eq(&self, other: &Self) -> bool {
    self.fs_id() == other.fs_id() && self.mount_gen() == other.mount_gen() && self.policy_id() == other.policy_id() && self.root() == other.root()
  }
}

impl Eq for dyn SharedRootKeyLike + '_ {}

impl Hash for dyn SharedRootKeyLike + '_ {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.fs_id().hash(state);
    self.mount_gen().hash(state);
    self.policy_id().hash(state);
    self.root().hash(state);
  }
}

#[derive(Clone)]
struct SharedRootKey {
  fs_id: u64,
  mount_gen: u64,
  policy_id: u64,
  root: Arc<str>,
}

impl SharedRootKeyLike for SharedRootKey {
  #[inline]
  fn fs_id(&self) -> u64 {
    self.fs_id
  }

  #[inline]
  fn mount_gen(&self) -> u64 {
    self.mount_gen
  }

  #[inline]
  fn policy_id(&self) -> u64 {
    self.policy_id
  }

  #[inline]
  fn root(&self) -> &str {
    &self.root
  }
}

impl PartialEq for SharedRootKey {
  fn eq(&self, other: &Self) -> bool {
    self.fs_id == other.fs_id && self.mount_gen == other.mount_gen && self.policy_id == other.policy_id && self.root == other.root
  }
}

impl Eq for SharedRootKey {}

impl Hash for SharedRootKey {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.fs_id.hash(state);
    self.mount_gen.hash(state);
    self.policy_id.hash(state);
    self.root.hash(state);
  }
}

impl<'a> Borrow<dyn SharedRootKeyLike + 'a> for SharedRootKey {
  #[inline]
  fn borrow(&self) -> &(dyn SharedRootKeyLike + 'a) {
    self
  }
}

struct SharedRootKeyRef<'a> {
  fs_id: u64,
  mount_gen: u64,
  policy_id: u64,
  root: &'a str,
}

impl SharedRootKeyLike for SharedRootKeyRef<'_> {
  #[inline]
  fn fs_id(&self) -> u64 {
    self.fs_id
  }

  #[inline]
  fn mount_gen(&self) -> u64 {
    self.mount_gen
  }

  #[inline]
  fn policy_id(&self) -> u64 {
    self.policy_id
  }

  #[inline]
  fn root(&self) -> &str {
    self.root
  }
}

struct CacheSlot {
  key: SharedRootKey,
  entry: SharedRootEntry,
  prev: usize,
  next: usize,
}

/// Bounded O(1) FIFO cache with borrowed `&str` lookups and O(1) removal/eviction.
struct SharedRootCache {
  index: cordis_core::FastMap<SharedRootKey, usize>,
  slots: Vec<Option<CacheSlot>>,
  free: Vec<usize>,
  head: usize,
  tail: usize,
  cap: usize,
}

impl SharedRootCache {
  fn new(cap: usize) -> Self {
    Self { index: cordis_core::FastMap::default(), slots: Vec::new(), free: Vec::new(), head: NONE, tail: NONE, cap }
  }

  fn get(&self, fs_id: u64, mount_gen: u64, policy_id: u64, root: &str) -> Option<&SharedRootEntry> {
    let lookup = SharedRootKeyRef { fs_id, mount_gen, policy_id, root };
    let &idx = self.index.get(&lookup as &dyn SharedRootKeyLike)?;
    self.slots[idx].as_ref().map(|s| &s.entry)
  }

  fn unlink(&mut self, idx: usize) {
    let Some((prev, next)) = self.slots[idx].as_mut().map(|slot| {
      let pair = (slot.prev, slot.next);
      slot.prev = NONE;
      slot.next = NONE;
      pair
    }) else {
      return;
    };
    if prev != NONE {
      if let Some(p) = self.slots[prev].as_mut() {
        p.next = next;
      }
    } else {
      self.head = next;
    }
    if next != NONE {
      if let Some(n) = self.slots[next].as_mut() {
        n.prev = prev;
      }
    } else {
      self.tail = prev;
    }
  }

  fn push_tail(&mut self, idx: usize) {
    let old_tail = self.tail;
    if let Some(slot) = self.slots[idx].as_mut() {
      slot.prev = old_tail;
      slot.next = NONE;
    }
    if old_tail != NONE {
      if let Some(t) = self.slots[old_tail].as_mut() {
        t.next = idx;
      }
    } else {
      self.head = idx;
    }
    self.tail = idx;
  }

  fn insert(&mut self, fs_id: u64, mount_gen: u64, policy_id: u64, root: &str, entry: SharedRootEntry) {
    if self.cap == 0 {
      return;
    }
    let lookup = SharedRootKeyRef { fs_id, mount_gen, policy_id, root };
    if let Some(&idx) = self.index.get(&lookup as &dyn SharedRootKeyLike) {
      if let Some(slot) = self.slots[idx].as_mut() {
        slot.entry = entry;
      }
      return;
    }
    if self.index.len() >= self.cap && self.head != NONE {
      let evicted = self.head;
      self.unlink(evicted);
      if let Some(slot) = self.slots[evicted].take() {
        self.index.remove(&slot.key);
      }
      self.free.push(evicted);
    }
    let key = SharedRootKey { fs_id, mount_gen, policy_id, root: Arc::from(root) };
    let idx = if let Some(free_idx) = self.free.pop() {
      self.slots[free_idx] = Some(CacheSlot { key: key.clone(), entry, prev: NONE, next: NONE });
      free_idx
    } else {
      let idx = self.slots.len();
      self.slots.push(Some(CacheSlot { key: key.clone(), entry, prev: NONE, next: NONE }));
      idx
    };
    self.push_tail(idx);
    self.index.insert(key, idx);
  }

  fn remove(&mut self, fs_id: u64, mount_gen: u64, policy_id: u64, root: &str) {
    let lookup = SharedRootKeyRef { fs_id, mount_gen, policy_id, root };
    if let Some(idx) = self.index.remove(&lookup as &dyn SharedRootKeyLike) {
      self.unlink(idx);
      self.slots[idx] = None;
      self.free.push(idx);
    }
  }
}

static SINGLE_FILE_ROOT_CACHE: LazyLock<RwLock<SharedRootCache>> = LazyLock::new(|| RwLock::new(SharedRootCache::new(SINGLE_FILE_ROOT_CACHE_MAX)));

fn is_windows_drive_root(path: &str) -> bool {
  let b = path.as_bytes();
  (b.len() == 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':') || (b.len() == 5 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2..].eq_ignore_ascii_case(b"%3a"))
}

fn push_prefix_urls(url: &Url, out: &mut Vec<Url>) {
  let path = url.path().trim_end_matches('/');
  if path.is_empty() {
    return;
  }
  let bytes = path.as_bytes();
  let mut i = usize::from(bytes[0] == b'/');
  while i < bytes.len() {
    let seg_end = bytes[i..].iter().position(|&b| b == b'/').map_or(bytes.len(), |off| i + off);
    if seg_end > i {
      let prefix = &path[..seg_end];
      if !is_windows_drive_root(prefix) {
        let mut u = url.clone();
        u.set_path(prefix);
        if !out.contains(&u) {
          out.push(u);
        }
      }
    }
    i = seg_end.saturating_add(1);
  }
}

async fn capture_root_validation(fs: &Fs, raw_root: &Url, canonical_root: &Url) -> Option<RootValidation> {
  let mut urls = Vec::new();
  push_prefix_urls(raw_root, &mut urls);
  let differs = raw_root.as_str().trim_end_matches('/') != canonical_root.as_str().trim_end_matches('/');
  if differs {
    push_prefix_urls(canonical_root, &mut urls);
  }
  if urls.is_empty() {
    return None;
  }
  let batch = fs.resolve_and_stat_batch(&urls, StatOptions { follow: false }).await.ok()?;
  if batch.len() != urls.len() {
    return None;
  }
  let mut checks = Vec::with_capacity(urls.len());
  let mut has_symlink = false;
  for res in batch {
    let ls = res.ok()?.stats;
    let (dev, ino) = (ls.dev?, ls.ino?);
    let is_symlink = ls.entry_type == EntryType::Symlink;
    has_symlink |= is_symlink;
    checks.push(PathEntryCheck { entry_type: ls.entry_type, dev, ino, symlink_mtime: is_symlink.then_some(ls.mtime_ms) });
  }
  let target_id = if has_symlink || differs {
    let st = fs.stat(raw_root).await.ok()?;
    if st.entry_type != EntryType::Directory {
      return None;
    }
    Some((st.dev?, st.ino?))
  } else {
    None
  };
  Some(RootValidation { urls: urls.into_boxed_slice(), checks: checks.into_boxed_slice(), target_id })
}

#[inline]
fn validation_permitted(fs: &Fs, v: &RootValidation) -> bool {
  fs.policy().is_none_or(|p| v.urls.iter().all(|u| p.permits(u, FsPermissionSet::READ)))
}

async fn validate_cached_root(fs: &Fs, raw_root: &Url, v: &RootValidation) -> bool {
  let Ok(batch) = fs.resolve_and_stat_batch(&v.urls, StatOptions { follow: false }).await else { return false };
  if batch.len() != v.checks.len() {
    return false;
  }
  for (check, res) in v.checks.iter().zip(batch) {
    let Ok(r) = res else { return false };
    let ls = r.stats;
    if ls.entry_type != check.entry_type || ls.dev != Some(check.dev) || ls.ino != Some(check.ino) || check.symlink_mtime.is_some_and(|m| ls.mtime_ms != m) {
      return false;
    }
  }
  if let Some((tdev, tino)) = v.target_id {
    let Ok(st) = fs.stat(raw_root).await else { return false };
    if st.entry_type != EntryType::Directory || st.dev != Some(tdev) || st.ino != Some(tino) {
      return false;
    }
  }
  true
}

fn confine_root_dir(fs: &Fs, trimmed: &str) -> Result<ConfinedRoot, FsError> {
  let pfx = format!("{trimmed}/");
  let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
  let intercept = FsIntercept::allow(pfx, FsPermissionSet::READ);
  Ok(ConfinedRoot { fs: fs.with_intercept(intercept)?, root })
}

async fn is_cached_root_valid(fs: &Fs, raw_root: &Url, v: &RootValidation) -> bool {
  validation_permitted(fs, v) && validate_cached_root(fs, raw_root, v).await
}

pub(in crate::response) async fn resolve_shared_confined_root(fs: &Fs, root_str: &str) -> Result<ConfinedRoot, FsError> {
  let direct_key = root_str.contains("://") || std::path::Path::new(root_str).is_absolute();
  let initial_raw_root = if direct_key { None } else { Some(resolve_root_url(root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?) };
  let (fs_id, mount_gen) = fs.cache_identity();
  let policy_id = fs.policy_id();
  let cached = {
    let cache_key = initial_raw_root.as_ref().map_or(root_str, Url::as_str);
    cordis_core::lock::read(&SINGLE_FILE_ROOT_CACHE).get(fs_id, mount_gen, policy_id, cache_key).map(|e| (e.raw_root.clone(), e.confined.clone(), Arc::clone(&e.validation)))
  };
  let mut stale_raw_root = None;
  if let Some((raw_root, confined, v)) = cached {
    if is_cached_root_valid(fs, &raw_root, &v).await {
      return Ok(confined);
    }
    stale_raw_root = Some(raw_root);
  }
  let raw_root = match initial_raw_root.or(stale_raw_root) {
    Some(u) => u,
    None => resolve_root_url(root_str).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?,
  };
  let real = fs.realpath(raw_root.clone()).await?;
  let confined = confine_root_dir(fs, real.as_str().trim_end_matches('/'))?;
  let validation = capture_root_validation(fs, &raw_root, &confined.root).await.map(Arc::new);
  let mut cache = cordis_core::lock::write(&SINGLE_FILE_ROOT_CACHE);
  if fs.cache_identity() == (fs_id, mount_gen) {
    let cache_key = if direct_key { root_str } else { raw_root.as_str() };
    if let Some(validation) = validation {
      cache.insert(fs_id, mount_gen, policy_id, cache_key, SharedRootEntry { raw_root: raw_root.clone(), confined: confined.clone(), validation });
    } else {
      cache.remove(fs_id, mount_gen, policy_id, cache_key);
    }
  }
  Ok(confined)
}

// ---------------------------------------------------------------------------
// File body streaming, freshness/range negotiation, and response assembly
// ---------------------------------------------------------------------------

enum OpenedStatic {
  Empty,
  Inline(NativeBytes),
  Stream(NativeBytes, cordis_fs::ByteStream),
}

struct StaticNativeStream {
  first: Option<NativeBytes>,
  rest: Option<cordis_fs::ByteStream>,
}

impl Stream for StaticNativeStream {
  type Item = Res<NativeBytes>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if let Some(chunk) = this.first.take() {
      return Poll::Ready(Some(Ok(chunk)));
    }
    let Some(strm) = this.rest.as_mut() else { return Poll::Ready(None) };
    match Pin::new(strm).poll_next(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(NativeBytes::from(chunk)))),
      Poll::Ready(Some(Err(e))) => {
        this.rest = None;
        Poll::Ready(Some(Err(ServerError::internal(e.to_string()))))
      }
      Poll::Ready(None) => {
        this.rest = None;
        Poll::Ready(None)
      }
    }
  }
}

fn negotiate_precompressed(header: &str) -> ([(&'static str, &'static str); 3], usize) {
  let (zstd, br, gz) = crate::http::accept::encoding_q_triple(header);
  let mut items = [(zstd, 0u8, ("zstd", ".zst")), (br, 1u8, ("br", ".br")), (gz, 2u8, ("gzip", ".gz"))];
  items.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
  let (mut out, mut len) = ([("", ""); 3], 0usize);
  items.into_iter().filter(|(q, _, _)| *q > 0).for_each(|(_, _, p)| (out[len], len) = (p, len + 1));
  (out, len)
}

fn format_etag<'a>(size: u64, mtime_ms: i64, pre: Option<&'static str>, buf: &'a mut [u8; 64]) -> &'a [u8] {
  let m = mtime_ms.max(0) as u64;
  crate::fmt_stack(format_args!("W/\"{:x}-{m:x}{}{}\"", size, if pre.is_some() { "-" } else { "" }, pre.unwrap_or("")), buf)
}

async fn drain_empty(strm: &mut cordis_fs::ByteStream) -> Result<(), FsError> {
  while let Some(c) = strm.next().await.transpose()? {
    ensure!(c.is_empty(), FsError::new(FsErrorCode::VersionMismatch, None, "static file grew during read"));
  }
  Ok(())
}

async fn consume_or_stream_body(mut strm: cordis_fs::ByteStream, expected_len: u64) -> Result<OpenedStatic, FsError> {
  let ver_err = |msg| FsError::new(FsErrorCode::VersionMismatch, None, msg);
  if expected_len == 0 {
    drain_empty(&mut strm).await?;
    return Ok(OpenedStatic::Empty);
  }
  let first = strm.next().await.ok_or_else(|| ver_err("static file truncated during read"))??;
  let mut rem = expected_len.checked_sub(first.len() as u64).ok_or_else(|| ver_err("static file grew during read"))?;
  if rem == 0 {
    drain_empty(&mut strm).await?;
    return Ok(OpenedStatic::Inline(NativeBytes::from(first)));
  }
  bail_if!(expected_len > INLINE_STATIC_LIMIT, Ok(OpenedStatic::Stream(NativeBytes::from(first), strm)));
  let mut buf = Vec::with_capacity(expected_len as usize);
  buf.extend_from_slice(&first);
  while let Some(chunk) = strm.next().await.transpose()? {
    rem = rem.checked_sub(chunk.len() as u64).ok_or_else(|| ver_err("static file grew during read"))?;
    buf.extend_from_slice(&chunk);
  }
  (rem == 0).then(|| OpenedStatic::Inline(NativeBytes::from(buf))).ok_or_else(|| ver_err("static file shrank during read"))
}

async fn finalize_opened_body(fs: &Fs, url: Url, body: OpenedBody, s: &mut Stats, range: Option<(u64, u64)>, is_head: bool) -> Result<OpenedStatic, FsError> {
  let expected_len = if is_head { return Ok(OpenedStatic::Empty) } else { range.map_or(s.size, |(a, b)| b - a + 1) };
  match body {
    OpenedBody::Inline(buf) => {
      ensure!(buf.len() as u64 == s.size, FsError::new(FsErrorCode::VersionMismatch, None, if buf.len() as u64 > s.size { "static file grew during read" } else { "static file shrank during read" }));
      bail_if!(expected_len == 0, Ok(OpenedStatic::Empty));
      let nb = NativeBytes::from(buf);
      match range {
        None => Ok(OpenedStatic::Inline(nb)),
        Some((a, b)) => {
          let (start, end) = (a as usize, (b as usize).saturating_add(1));
          (start <= end && end <= nb.len()).then(|| OpenedStatic::Inline(nb.slice(start..end))).ok_or_else(|| FsError::new(FsErrorCode::VersionMismatch, None, "static file shrank during read"))
        }
      }
    }
    OpenedBody::Stream(strm) if range.is_none() => consume_or_stream_body(strm, expected_len).await,
    OpenedBody::Stream(_) | OpenedBody::None if expected_len == 0 => Ok(OpenedStatic::Empty),
    OpenedBody::Stream(_) | OpenedBody::None => {
      let strm = fs.file(url).and_then(|f| (if let Some((a, b)) = range { f.slice(Some(a as i64), Some((b + 1) as i64)) } else { f }).stream_with(s.version.take()))?;
      consume_or_stream_body(strm, expected_len).await
    }
  }
}

fn opened_to_body(opened: OpenedStatic, expected_len: u64) -> FinalizedBody {
  match opened {
    OpenedStatic::Empty => FinalizedBody::Empty,
    OpenedStatic::Inline(b) => FinalizedBody::from_native_bytes(b),
    OpenedStatic::Stream(first, rest) => FinalizedBody::NativeStream { stream: Box::pin(StaticNativeStream { first: Some(first), rest: Some(rest) }), content_length: Some(expected_len) },
  }
}

fn apply_file_common_headers(
  h: &mut Headers, etag: Option<HeaderValue>, last_mod: Option<HeaderValue>, cache_control: Option<&HeaderValue>, pre: Option<&'static str>, precompressed_enabled: bool,
  custom_headers: &[(HeaderName, HeaderValue)],
) {
  if let Some(hv) = etag {
    h.set_ntex_header(header::ETAG, hv);
  }
  if let Some(hv) = last_mod {
    h.set_ntex_header(header::LAST_MODIFIED, hv);
  }
  if let Some(hv) = cache_control {
    h.set_ntex_header(header::CACHE_CONTROL, hv.clone());
  }
  if let Some(enc) = pre {
    h.set_ntex_header(header::CONTENT_ENCODING, HeaderValue::from_static(enc));
  }
  custom_headers.iter().for_each(|(k, v)| h.set_ntex_header(k.clone(), v.clone()));
  precompressed_enabled.then(|| append_vary_accept_encoding(h));
}

/// Request-scoped negotiation parameters and serving policy for file responses.
pub(crate) struct FileRequest<'a> {
  req_hdrs: Option<&'a Headers>,
  is_head: bool,
  pre_buf: [(&'static str, &'static str); 3],
  pre_len: usize,
  inline_limit: usize,
  etag: bool,
  last_modified: bool,
  accept_ranges: bool,
  content_type: Option<&'a str>,
}

impl<'a> FileRequest<'a> {
  pub(crate) fn new(req: Option<&'a Request>, precompressed: bool, etag: bool, last_modified: bool, accept_ranges: bool, content_type: Option<&'a str>) -> Self {
    let (req_hdrs, is_head) = req.map_or((None, false), |r| ((!r.headers().is_empty()).then_some(r.headers()), r.method() == "HEAD"));
    let (pre_buf, pre_len) = precompressed.then(|| req_hdrs.and_then(|h| h.get_ntex_joined(&header::ACCEPT_ENCODING)).map(|ae| negotiate_precompressed(&ae))).flatten().unwrap_or(([("", ""); 3], 0));
    let inline_limit = if is_head || req_hdrs.is_some_and(|h| h.contains_ntex(&header::IF_NONE_MATCH) || h.contains_ntex(&header::IF_MODIFIED_SINCE)) { 0 } else { INLINE_STATIC_LIMIT as usize };
    Self { req_hdrs, is_head, pre_buf, pre_len, inline_limit, etag, last_modified, accept_ranges, content_type }
  }

  #[inline]
  pub(crate) fn pre_encs(&self) -> &[(&'static str, &'static str)] {
    &self.pre_buf[..self.pre_len]
  }

  #[inline]
  pub(crate) fn inline_limit(&self) -> usize {
    self.inline_limit
  }

  pub(crate) async fn prepare(&self, fs: &Fs, logical: Url, canonical: Url, mut s: Stats, body: OpenedBody, pre: Option<&'static str>) -> Result<FileResponseOutcome, FsError> {
    let mut etag_buf = [0u8; 64];
    let etag_bytes = self.etag.then(|| format_etag(s.size, s.mtime_ms, pre, &mut etag_buf));
    let etag_str = etag_bytes.and_then(|b| std::str::from_utf8(b).ok());
    let etag_hv = etag_bytes.and_then(|b| HeaderValue::from_bytes(b).ok());
    let last_mod = (self.last_modified && s.mtime_ms >= 0).then(|| format_http_date_hv((s.mtime_ms / 1000) as u64)).flatten();
    if let Some(h) = self.req_hdrs
      && is_fresh(h, etag_str, self.last_modified.then_some(s.mtime_ms))
    {
      return Ok(FileResponseOutcome(FileResponseOutcomeInner::NotModified { etag: etag_hv, last_mod, pre }));
    }
    let range = match self.accept_ranges.then(|| self.req_hdrs.and_then(|h| h.get_ntex_joined(&header::RANGE))).flatten() {
      Some(rh) if self.req_hdrs.is_some_and(|h| if_range_matches(h, etag_str, last_mod.is_some().then_some(s.mtime_ms))) => match parse_single_byte_range(&rh, s.size) {
        Ok(r) => r,
        Err(_) => return Ok(FileResponseOutcome(FileResponseOutcomeInner::RangeNotSatisfiable { total: s.size })),
      },
      _ => None,
    };
    let opened = finalize_opened_body(fs, canonical, body, &mut s, range, self.is_head).await?;
    let expected_len = range.map_or(s.size, |(a, b)| b - a + 1);
    let (ct_str, ct_hv) = match self.content_type {
      Some(custom) => (Cow::Owned(custom.to_owned()), sanitized_header_value(custom).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"))),
      None => {
        let m = mime_type_for_path(logical.path());
        (Cow::Borrowed(m), HeaderValue::from_static(m))
      }
    };
    Ok(FileResponseOutcome(FileResponseOutcomeInner::Body(Box::new(PreparedFileBody {
      status: if range.is_some() { 206 } else { 200 },
      content_type: ct_hv,
      content_type_str: ct_str,
      content_length: expected_len,
      total_size: s.size,
      range,
      etag: etag_hv,
      last_mod,
      pre,
      opened,
    }))))
  }
}

struct PreparedFileBody {
  status: u16,
  content_type: HeaderValue,
  content_type_str: Cow<'static, str>,
  content_length: u64,
  total_size: u64,
  range: Option<(u64, u64)>,
  etag: Option<HeaderValue>,
  last_mod: Option<HeaderValue>,
  pre: Option<&'static str>,
  opened: OpenedStatic,
}

enum FileResponseOutcomeInner {
  NotModified { etag: Option<HeaderValue>, last_mod: Option<HeaderValue>, pre: Option<&'static str> },
  RangeNotSatisfiable { total: u64 },
  Body(Box<PreparedFileBody>),
}

/// Prepared outcome of opening and negotiating a static or single file response.
pub(crate) struct FileResponseOutcome(FileResponseOutcomeInner);

impl FileResponseOutcome {
  pub(crate) fn apply(
    self, res: &Response, accept_ranges: bool, precompressed: bool, cache_control: Option<&HeaderValue>, disposition: Option<HeaderValue>, custom_headers: &[(HeaderName, HeaderValue)],
  ) {
    match self.0 {
      FileResponseOutcomeInner::NotModified { etag, last_mod, pre } => {
        res.finish_with(
          |d| {
            d.set_status(304);
            apply_file_common_headers(&mut d.headers, etag, last_mod, cache_control, pre, precompressed, custom_headers);
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcomeInner::RangeNotSatisfiable { total } => {
        res.finish_with(
          |d| {
            d.set_status(416);
            d.headers.set_str("content-range", std::str::from_utf8(crate::fmt_stack(format_args!("bytes */{total}"), &mut [0u8; 32])).unwrap_or("bytes */0"));
          },
          FinalizedBody::Empty,
        );
      }
      FileResponseOutcomeInner::Body(b) => {
        let PreparedFileBody { status, content_type, content_length, total_size, range, etag, last_mod, pre, opened, .. } = *b;
        let mut cl_buf = [0u8; 20];
        let cl_hv = HeaderValue::from_bytes(cordis_integrity::ascii::fmt_u64(content_length, &mut cl_buf)).unwrap_or_else(|_| HeaderValue::from_static("0"));
        let mut cr_buf = [0u8; 72];
        let body = opened_to_body(opened, content_length);
        res.finish_with(
          |d| {
            apply_file_common_headers(&mut d.headers, etag, last_mod, cache_control, pre, precompressed, custom_headers);
            d.headers.set_ntex_header(header::CONTENT_TYPE, content_type);
            if let Some(hv) = disposition {
              d.headers.set_ntex_header(header::CONTENT_DISPOSITION, hv);
            }
            if accept_ranges {
              d.headers.set_ntex_header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            }
            if let Some((a, end)) = range {
              d.set_status(206);
              if let Ok(hv) = HeaderValue::from_bytes(crate::fmt_stack(format_args!("bytes {a}-{end}/{total_size}"), &mut cr_buf)) {
                d.headers.set_ntex_header(header::CONTENT_RANGE, hv);
              }
            } else if status != 200 {
              d.set_status(status);
            }
            d.headers.set_ntex_header(header::CONTENT_LENGTH, cl_hv);
          },
          body,
        );
      }
    }
  }

  pub(in crate::response) fn set_content_type(&mut self, ct: String) {
    if let FileResponseOutcomeInner::Body(ref mut b) = self.0 {
      b.content_type = sanitized_header_value(&ct).unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
      b.content_type_str = Cow::Owned(ct);
    }
  }

  pub(in crate::response) fn content_type(&self) -> Option<&str> {
    match &self.0 {
      FileResponseOutcomeInner::Body(b) => Some(&b.content_type_str),
      _ => None,
    }
  }

  pub(in crate::response) fn content_length(&self) -> Option<u64> {
    match &self.0 {
      FileResponseOutcomeInner::Body(b) => Some(b.content_length),
      _ => None,
    }
  }
}
