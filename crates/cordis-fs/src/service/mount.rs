use super::Fs;
use crate::{
  FsProvider, FsResult, SupportedOps,
  error::{ensure, not_sup},
  intercept::UrlPrefixTrie,
};
use cordis_core::lock::write;
use std::sync::Arc;
use url::Url;

pub(super) struct MountInner {
  pub(super) id: u64,
  pub(super) prefix: Box<str>,
  pub(super) provider: Arc<dyn FsProvider>,
}
#[derive(Clone)]
pub(super) struct Mount(Arc<MountInner>);
impl std::ops::Deref for Mount {
  type Target = MountInner;
  #[inline]
  fn deref(&self) -> &MountInner {
    &self.0
  }
}
impl Mount {
  pub(super) fn new(id: u64, prefix: &str, provider: Arc<dyn FsProvider>) -> Self {
    Self(Arc::new(MountInner { id, prefix: Box::from(prefix), provider }))
  }
  pub(super) fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    ensure(chk(self.provider.supported_ops()), || not_sup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)))
  }
}
#[derive(Default)]
pub(super) struct MountTable(UrlPrefixTrie<Mount>);
impl MountTable {
  pub(super) fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.to_string();
    self.0.insert_unique(&p, m).map_err(|e| e.map_or(p, |old| old.prefix.to_string()))
  }
  pub(super) fn remove(&mut self, prefix: &str) {
    self.0.remove(prefix);
  }
  pub(super) fn match_url_ref(&self, url: &Url) -> Option<&Mount> {
    let (sc, mut best) = (url.scheme(), None);
    self.0.walk_prefixes(sc, url.as_str(), |m| {
      best = Some(m);
      false
    });
    best.or_else(|| self.0.get_scheme(sc)).or(self.0.catch_all.as_ref())
  }
  pub(super) fn match_url(&self, url: &Url) -> Option<Mount> {
    self.match_url_ref(url).cloned()
  }
  pub(super) fn has_submounts(&self, url: &Url) -> bool {
    self.0.has_descendant(url)
  }
}
pub struct MountGuard {
  pub(super) fs: Option<Fs>,
  pub(super) prefix: String,
}
impl MountGuard {
  pub fn detach(mut self) {
    self.fs = None;
  }
}
impl Drop for MountGuard {
  fn drop(&mut self) {
    if let Some(fs) = self.fs.take() {
      write(&fs.inner.state).mounts.remove(&self.prefix);
      fs.reroute_watchers();
    }
  }
}
