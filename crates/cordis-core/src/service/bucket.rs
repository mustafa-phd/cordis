use crate::{
  reflect::RealmId,
  utils::{RealmMap, lock::lock},
};
use arc_swap::ArcSwap;
use std::sync::{Arc, Mutex};

pub(super) trait SortedRealmEntry: Clone {
  fn id(&self) -> u64;
  fn priority(&self) -> i32;
}

pub(super) trait RealmBucket {
  type Entry: SortedRealmEntry;
  fn entries(&self) -> &[Self::Entry];
}

pub(super) struct RealmBucketRegistry<B> {
  write_lock: Mutex<()>,
  buckets: ArcSwap<RealmMap<Arc<B>>>,
}

impl<B: RealmBucket> RealmBucketRegistry<B> {
  pub(super) fn new(empty: Arc<RealmMap<Arc<B>>>) -> Self {
    Self { write_lock: Mutex::new(()), buckets: ArcSwap::new(empty) }
  }
  pub(super) fn insert_with(&self, name: Arc<str>, realm: RealmId, entry: B::Entry, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) {
    let old = {
      let _lk = lock(&self.write_lock);
      let mut next = (**self.buckets.load()).clone();
      let mut list = next.get(&name, realm).map_or_else(Vec::new, |b| b.entries().to_vec());
      let pos = list.partition_point(|e| (e.priority(), e.id()) <= (entry.priority(), entry.id()));
      list.insert(pos, entry);
      next.insert(name, realm, build(list));
      self.buckets.swap(Arc::new(next))
    };
    drop(old);
  }
  pub(super) fn remove_with(&self, name: &str, realm: RealmId, id: u64, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) -> bool {
    let (removed, old) = {
      let _lk = lock(&self.write_lock);
      let cur = self.buckets.load();
      let Some(bucket) = cur.get(name, realm) else { return false };
      let entries = bucket.entries();
      let Some(pos) = entries.iter().position(|e| e.id() == id) else { return false };
      let mut next = (**cur).clone();
      if entries.len() == 1 {
        next.remove(name, realm);
      } else {
        let mut list = entries.to_vec();
        list.remove(pos);
        next.insert(Arc::from(name), realm, build(list));
      }
      (true, self.buckets.swap(Arc::new(next)))
    };
    drop(old);
    removed
  }
  #[inline(always)]
  pub(super) fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<B>> {
    self.buckets.load().get(name, realm).cloned()
  }
}
