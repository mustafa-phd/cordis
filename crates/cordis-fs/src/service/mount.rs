use super::Fs;
use crate::{
  FsProvider, FsResult, SupportedOps,
  error::{ensure, not_sup},
  intercept,
};
use cordis_core::lock::write;
use std::{collections::HashMap, sync::Arc};
use url::Url;

#[derive(Clone)]
pub(super) struct Mount {
  pub(super) id: u64,
  pub(super) prefix: String,
  pub(super) provider: Arc<dyn FsProvider>,
}
impl Mount {
  pub(super) fn require_op(&self, chk: fn(SupportedOps) -> bool, name: &str, url: &Url) -> FsResult<()> {
    ensure(chk(self.provider.supported_ops()), || not_sup(url, format!("the provider mounted at {} does not support {name}()", self.prefix)))
  }
}
#[derive(Default)]
struct MountNode {
  mount: Option<Mount>,
  children: HashMap<String, MountNode>,
}
impl MountNode {
  fn remove_path(&mut self, segs: &[&str]) -> bool {
    match segs.split_first() {
      None => self.mount = None,
      Some((&first, rest)) => {
        if let Some(child) = self.children.get_mut(first)
          && child.remove_path(rest)
        {
          self.children.remove(first);
        }
      }
    }
    self.mount.is_none() && self.children.is_empty()
  }
}
#[derive(Default)]
pub(super) struct MountTable {
  catch_all: Option<Mount>,
  schemes: HashMap<String, Mount>,
  prefixes: HashMap<String, MountNode>,
}
impl MountTable {
  pub(super) fn insert(&mut self, m: Mount) -> Result<(), String> {
    let p = m.prefix.as_str();
    if p.is_empty() {
      if let Some(e) = &self.catch_all {
        return Err(e.prefix.clone());
      }
      self.catch_all = Some(m);
      return Ok(());
    }
    if let Some(sc) = p.strip_suffix(':') {
      if let Some(e) = self.schemes.get(sc) {
        return Err(e.prefix.clone());
      }
      self.schemes.insert(sc.to_owned(), m);
      return Ok(());
    }
    let Some((sc, root_seg, tail)) = intercept::url_segments(p) else { return Err(p.to_owned()) };
    let node = intercept::trie_segs(root_seg, tail).fold(self.prefixes.entry(sc.to_owned()).or_default(), |n, s| n.children.entry(s.to_owned()).or_default());
    if let Some(e) = &node.mount {
      return Err(e.prefix.clone());
    }
    node.mount = Some(m);
    Ok(())
  }
  pub(super) fn remove(&mut self, prefix: &str) {
    if prefix.is_empty() {
      self.catch_all = None;
    } else if let Some(sc) = prefix.strip_suffix(':') {
      self.schemes.remove(sc);
    } else if let Some((sc, root_seg, tail)) = intercept::url_segments(prefix)
      && let Some(root) = self.prefixes.get_mut(sc)
    {
      let segs: Vec<&str> = intercept::trie_segs(root_seg, tail).collect();
      if root.remove_path(&segs) {
        self.prefixes.remove(sc);
      }
    }
  }
  pub(super) fn match_url_ref(&self, url: &Url) -> Option<&Mount> {
    let sc = url.scheme();
    if let Some(mut node) = self.prefixes.get(sc)
      && let Some((_, root_seg, tail)) = intercept::url_segments(url.as_str())
    {
      let mut best = node.mount.as_ref();
      for seg in intercept::trie_segs(root_seg, tail) {
        let Some(next) = node.children.get(seg) else { break };
        node = next;
        if node.mount.is_some() {
          best = node.mount.as_ref();
        }
      }
      if best.is_some() {
        return best;
      }
    }
    self.schemes.get(sc).or(self.catch_all.as_ref())
  }
  pub(super) fn match_url(&self, url: &Url) -> Option<Mount> {
    self.match_url_ref(url).cloned()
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
