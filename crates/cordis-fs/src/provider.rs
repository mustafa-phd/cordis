use super::{
  CopyOptions, DirEntry, EntryType, FileTimes, FsError, FsPolicy, FsResult, GlobMatcher, OpenOptions, ReadOptions, RealpathResult, ResolveAndStatResult, StatFs, StatOptions, Stats, WalkEntry,
  WalkOptions, WatchDisposer, Watcher, WriteOptions, WriteResult,
  path::{append_encoded_segments, is_trailing_dir, split_parent_leaf},
};
use futures_util::{
  Stream, StreamExt,
  future::join_all,
  stream::{self, BoxStream},
};
use serde::{Deserialize, Serialize};
use std::{
  future::Future,
  path::{Path, PathBuf},
  pin::Pin,
  sync::Arc,
};
use url::Url;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpContext {
  primary: Option<Arc<Path>>,
  secondary: Option<Arc<Path>>,
}
impl OpContext {
  pub const fn unconfined() -> Self {
    Self { primary: None, secondary: None }
  }
  pub fn confined(root: impl Into<PathBuf>) -> Self {
    Self::confined_pair(Some(root.into()), None)
  }
  pub fn confined_pair(primary: impl Into<Option<PathBuf>>, secondary: impl Into<Option<PathBuf>>) -> Self {
    let arc = |o: Option<PathBuf>| o.map(|p| Arc::from(p.into_boxed_path()));
    Self { primary: arc(primary.into()), secondary: arc(secondary.into()) }
  }
  pub(crate) fn from_arcs(primary: Option<Arc<Path>>, secondary: Option<Arc<Path>>) -> Self {
    Self { primary, secondary }
  }
  #[cfg(all(feature = "local", not(target_arch = "wasm32")))]
  pub(crate) fn roots_arc(&self) -> (Option<&Arc<Path>>, Option<&Arc<Path>>) {
    (self.primary.as_ref(), self.secondary.as_ref())
  }
  pub fn primary_root(&self) -> Option<&Path> {
    self.primary.as_deref()
  }
  pub fn secondary_root(&self) -> Option<&Path> {
    self.secondary.as_deref()
  }
  pub fn is_confined(&self) -> bool {
    self.primary.is_some() || self.secondary.is_some()
  }
}
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type ByteStream = Pin<Box<dyn Stream<Item = FsResult<Vec<u8>>> + Send>>;
pub type DirEntryStream = Pin<Box<dyn Stream<Item = FsResult<DirEntry>> + Send>>;
pub fn empty_stream() -> ByteStream {
  Box::pin(stream::empty())
}
pub fn bytes_stream(b: Vec<u8>) -> ByteStream {
  if b.is_empty() { empty_stream() } else { Box::pin(stream::once(async move { Ok(b) })) }
}
pub async fn collect_stream(mut s: ByteStream) -> FsResult<Vec<u8>> {
  let mut out: Option<Vec<u8>> = None;
  while let Some(chunk) = s.next().await.transpose()? {
    if !chunk.is_empty() {
      match &mut out {
        None => out = Some(chunk),
        Some(buf) => buf.extend_from_slice(&chunk),
      }
    }
  }
  Ok(out.unwrap_or_default())
}
pub struct ReadResult {
  pub stream: ByteStream,
  pub version: Option<String>,
}
pub enum OpenedBody {
  None,
  Inline(Vec<u8>),
  Stream(ByteStream),
}
pub struct ResolveAndOpenResult {
  pub url: Url,
  pub stats: Stats,
  pub body: OpenedBody,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RangeCapability {
  Unsigned,
  Signed,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConditionalCapabilities {
  pub stat: bool,
  pub read: bool,
  pub write: bool,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Capabilities {
  pub range: Option<RangeCapability>,
  pub atomic: bool,
  pub exclusive: bool,
  pub conditional: ConditionalCapabilities,
  pub append: bool,
  pub local_confinement: bool,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct SupportedOps {
  pub read: bool,
  pub write: bool,
  pub rename: bool,
  pub remove: bool,
  pub stat: bool,
  pub readdir: bool,
  pub mkdir: bool,
  pub realpath: bool,
  pub watch: bool,
  pub set_permissions: bool,
  pub copy: bool,
  pub symlink: bool,
  pub read_link: bool,
  pub hard_link: bool,
  pub truncate: bool,
  pub set_times: bool,
  pub open: bool,
  pub statfs: bool,
}
impl SupportedOps {
  pub const ALL: Self = Self {
    read: true,
    write: true,
    rename: true,
    remove: true,
    stat: true,
    readdir: true,
    mkdir: true,
    realpath: true,
    watch: true,
    set_permissions: true,
    copy: true,
    symlink: true,
    read_link: true,
    hard_link: true,
    truncate: true,
    set_times: true,
    open: true,
    statfs: true,
  };
}
pub const MAX_READ_AT_LEN: usize = 16 * 1024 * 1024;
fn unsup_handle(op: &'static str) -> BoxFuture<'static, FsResult<()>> {
  Box::pin(std::future::ready(Err(FsError::not_supported(None, format!("file handle does not support {op}()")))))
}
macro_rules! unsup_handle_methods {
  ($($name:ident),+ $(,)?) => {
    $(fn $name(&self) -> BoxFuture<'_, FsResult<()>> { unsup_handle(stringify!($name)) })+
  };
}
pub trait FileHandle: Send + Sync {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>>;
  fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>>;
  fn append_write(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    Box::pin(async move {
      let n = self.write_at(offset, data).await?;
      Ok((n, offset.saturating_add(n as u64)))
    })
  }
  fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>>;
  fn stat(&self) -> BoxFuture<'_, FsResult<Stats>>;
  fn sync_data(&self) -> BoxFuture<'_, FsResult<()>>;
  fn sync_all(&self) -> BoxFuture<'_, FsResult<()>>;
  unsup_handle_methods!(lock, lock_shared, try_lock, try_lock_shared, unlock);
  fn close(&self) -> BoxFuture<'_, FsResult<()>>;
}
fn unsup<T: Send + 'static>(url: Url, op: &'static str) -> BoxFuture<'static, FsResult<T>> {
  Box::pin(async move { Err(FsError::not_supported(Some(url), format!("provider does not support {op}()"))) })
}
macro_rules! unsup_methods {
  ($(fn $name:ident(&self, $($arg:ident: $ty:ty),*) -> $ret:ty => $url:ident;)*) => {
    $(fn $name(&self, $($arg: $ty),*) -> BoxFuture<'_, FsResult<$ret>> { unsup($url, stringify!($name)) })*
  };
}
pub trait FsProvider: Send + Sync {
  fn capabilities(&self) -> Capabilities {
    Capabilities::default()
  }
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps::default()
  }
  fn is_confined(&self) -> bool {
    false
  }
  unsup_methods! {
    fn read(&self, url: Url, _o: ReadOptions, _ctx: &OpContext) -> ReadResult => url;
    fn write(&self, url: Url, _b: ByteStream, _o: WriteOptions, _ctx: &OpContext) -> WriteResult => url;
    fn rename(&self, src: Url, _d: Url, _ctx: &OpContext) -> () => src;
    fn remove(&self, url: Url, _r: bool, _ctx: &OpContext) -> () => url;
    fn stat(&self, url: Url, _f: bool, _ctx: &OpContext) -> Stats => url;
    fn readdir(&self, url: Url, _ctx: &OpContext) -> DirEntryStream => url;
    fn mkdir(&self, url: Url, _r: bool, _ctx: &OpContext) -> () => url;
    fn realpath(&self, url: Url, _ctx: &OpContext) -> RealpathResult => url;
    fn set_permissions(&self, url: Url, _m: u32, _ctx: &OpContext) -> () => url;
    fn copy(&self, src: Url, _d: Url, _ctx: &OpContext) -> u64 => src;
    fn symlink(&self, _t: String, link: Url, _ctx: &OpContext) -> () => link;
    fn read_link(&self, url: Url, _ctx: &OpContext) -> String => url;
    fn hard_link(&self, src: Url, _dst: Url, _ctx: &OpContext) -> () => src;
    fn truncate(&self, url: Url, _len: u64, _ctx: &OpContext) -> () => url;
    fn set_times(&self, url: Url, _times: FileTimes, _ctx: &OpContext) -> () => url;
    fn open(&self, url: Url, _o: OpenOptions, _ctx: &OpContext) -> Box<dyn FileHandle> => url;
    fn statfs(&self, url: Url, _ctx: &OpContext) -> StatFs => url;
  }
  fn copy_with(&self, src: Url, dest: Url, opts: CopyOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<u64>> {
    if opts.force { self.copy(src, dest, ctx) } else { unsup(src, "copy_with") }
  }
  fn write_bytes(&self, url: Url, data: Vec<u8>, opts: WriteOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    self.write(url, bytes_stream(data), opts, ctx)
  }
  fn read_bytes(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    let fut = self.read(url, ReadOptions::default(), ctx);
    Box::pin(async move { collect_stream(fut.await?.stream).await })
  }
  fn readdir_all(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<Vec<DirEntry>>> {
    let fut = self.readdir(url, ctx);
    Box::pin(async move {
      let mut st = fut.await?;
      let mut out = Vec::with_capacity(st.size_hint().0);
      while let Some(item) = st.next().await {
        out.push(item?);
      }
      Ok(out)
    })
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
    let ctx = ctx.clone();
    Box::pin(async move {
      let fl = follow || is_trailing_dir(&url);
      let canonical = if self.supported_ops().realpath {
        if !fl && let Some((p, l, tr)) = split_parent_leaf(&url) { append_encoded_segments(&self.realpath(p, &ctx).await?.url, &[l], tr) } else { self.realpath(url, &ctx).await?.url }
      } else {
        url
      };
      Ok(ResolveAndStatResult { stats: self.stat(canonical.clone(), follow, &ctx).await?, url: canonical })
    })
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    let (urls, ctx) = (urls.to_vec(), ctx.clone());
    Box::pin(async move { join_all(urls.into_iter().map(|u| self.resolve_and_stat(u, opts.follow, &ctx))).await })
  }
  fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndOpenResult>>> {
    let (urls, ctx) = (urls.to_vec(), ctx.clone());
    Box::pin(async move {
      let stats_res = self.resolve_and_stat_batch(&urls, opts, &ctx).await;
      if inline_limit == 0 || !self.supported_ops().read {
        return stats_res.into_iter().map(|r| r.map(|rs| ResolveAndOpenResult { url: rs.url, stats: rs.stats, body: OpenedBody::None })).collect();
      }
      join_all(stats_res.into_iter().map(|r| {
        let ctx = ctx.clone();
        async move {
          let rs = r?;
          if rs.stats.entry_type != EntryType::File {
            return Ok(ResolveAndOpenResult { url: rs.url, stats: rs.stats, body: OpenedBody::None });
          }
          let rd = self.read(rs.url.clone(), ReadOptions::default(), &ctx).await?;
          let body = if rs.stats.size <= inline_limit as u64 { OpenedBody::Inline(collect_stream(rd.stream).await?) } else { OpenedBody::Stream(rd.stream) };
          Ok(ResolveAndOpenResult { url: rs.url, stats: rs.stats, body })
        }
      }))
      .await
    })
  }
  fn walk(
    &self, _root: Url, _opts: WalkOptions, _exclude: Option<GlobMatcher>, _matcher: Option<GlobMatcher>, _policy: Option<Arc<FsPolicy>>, _ctx: &OpContext,
  ) -> Option<BoxStream<'static, FsResult<WalkEntry>>> {
    None
  }
  fn watch(&self, w: Arc<Watcher>) -> FsResult<WatchDisposer> {
    Err(FsError::not_supported(Some(w.url().clone()), "provider does not support watch()"))
  }
  fn resolve_watch_url(&self, _url: &Url) -> Option<FsResult<Url>> {
    None
  }
  fn resolve_watch_url_with_policy(&self, url: &Url, _policy: Option<&FsPolicy>) -> Option<FsResult<Url>> {
    self.resolve_watch_url(url)
  }
  fn resolve_policy_url(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, Option<FsResult<Url>>> {
    let res = self.resolve_watch_url(&url);
    Box::pin(async move { res })
  }
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
#[inline]
pub(crate) fn ready_fut<'a, T: Send + 'a>(res: FsResult<T>) -> BoxFuture<'a, FsResult<T>> {
  Box::pin(std::future::ready(res))
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
#[derive(Default)]
pub(crate) struct WaiterQueue {
  next_id: u64,
  waiters: cordis_core::FastMap<u64, std::task::Waker>,
}
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
impl WaiterQueue {
  pub(crate) fn register(&mut self, slot: &mut Option<u64>, waker: &std::task::Waker) {
    let id = *slot.get_or_insert_with(|| {
      self.next_id = self.next_id.wrapping_add(1);
      self.next_id
    });
    self.waiters.insert(id, waker.clone());
  }
  pub(crate) fn unregister(&mut self, slot: &mut Option<u64>) {
    if let Some(id) = slot.take() {
      self.waiters.remove(&id);
    }
  }
  pub(crate) fn take_all(&mut self) -> Vec<std::task::Waker> {
    if self.waiters.is_empty() { Vec::new() } else { self.waiters.drain().map(|(_, w)| w).collect() }
  }
  pub(crate) fn wake(wakers: Vec<std::task::Waker>) {
    wakers.into_iter().for_each(std::task::Waker::wake);
  }
}

#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
macro_rules! fwd_file_handle {
  ($($name:ident(&$this:ident $(, $a:ident: $t:ty)*) -> $ret:ty => $body:expr;)*) => {
    $(fn $name(&$this $(, $a: $t)*) -> BoxFuture<'_, FsResult<$ret>> { $body })*
  };
}
#[cfg(any(feature = "memory", all(not(target_arch = "wasm32"), feature = "local")))]
pub(crate) use fwd_file_handle;
