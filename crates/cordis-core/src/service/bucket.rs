use crate::{
  reflect::RealmId,
  utils::{CachePadded, HASH_GOLDEN_RATIO, RealmMap, hash_str_const, lock::lock},
};
use arc_swap::ArcSwap;
use std::sync::{Arc, Mutex};

const BUCKET_SHARDS: usize = 32;

pub(super) trait SortedRealmEntry: Clone {
  fn id(&self) -> u64;
  fn priority(&self) -> i32;
}

pub(super) trait RealmBucket {
  type Entry: SortedRealmEntry;
  fn entries(&self) -> &[Self::Entry];
}

pub(super) struct RealmBucketRegistry<B> {
  shards: [CachePadded<ArcSwap<RealmMap<Arc<B>>>>; BUCKET_SHARDS],
  write_locks: [CachePadded<Mutex<()>>; BUCKET_SHARDS],
}

impl<B> Default for RealmBucketRegistry<B> {
  fn default() -> Self {
    Self { shards: std::array::from_fn(|_| CachePadded(ArcSwap::from_pointee(RealmMap::default()))), write_locks: std::array::from_fn(|_| CachePadded(Mutex::new(()))) }
  }
}

impl<B: RealmBucket> RealmBucketRegistry<B> {
  #[inline(always)]
  fn shard_idx(name: &str, realm: RealmId) -> usize {
    let h = hash_str_const(name) ^ realm.raw().wrapping_mul(HASH_GOLDEN_RATIO);
    ((h ^ (h >> 32)) as usize) & (BUCKET_SHARDS - 1)
  }
  pub(super) fn insert_with(&self, name: Arc<str>, realm: RealmId, entry: B::Entry, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) {
    let si = Self::shard_idx(&name, realm);
    let old = {
      let _w = lock(&self.write_locks[si]);
      let mut next = (**self.shards[si].load()).clone();
      let mut list = next.get(&name, realm).map_or_else(Vec::new, |b| b.entries().to_vec());
      let pos = list.partition_point(|e| (e.priority(), e.id()) <= (entry.priority(), entry.id()));
      list.insert(pos, entry);
      next.insert(name, realm, build(list));
      self.shards[si].swap(Arc::new(next))
    };
    drop(old);
  }
  pub(super) fn remove_with(&self, name: &str, realm: RealmId, id: u64, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) -> bool {
    let si = Self::shard_idx(name, realm);
    let old = {
      let _w = lock(&self.write_locks[si]);
      let cur = self.shards[si].load();
      let Some(bucket) = cur.get(name, realm) else { return false };
      let entries = bucket.entries();
      let Some(pos) = entries.iter().position(|e| e.id() == id) else { return false };
      let mut next = (**cur).clone();
      if entries.len() == 1 {
        next.remove(name, realm);
      } else {
        let mut list = entries.to_vec();
        list.remove(pos);
        if let Some(slot) = next.get_mut(name, realm) {
          *slot = build(list);
        }
      }
      drop(cur);
      self.shards[si].swap(Arc::new(next))
    };
    drop(old);
    true
  }
  #[inline(always)]
  pub(super) fn with_bucket<R>(&self, name: &str, realm: RealmId, f: impl FnOnce(&B) -> R) -> Option<R> {
    let guard = self.shards[Self::shard_idx(name, realm)].load();
    guard.get(name, realm).map(|b| f(b.as_ref()))
  }
  #[inline(always)]
  pub(super) fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<B>> {
    self.shards[Self::shard_idx(name, realm)].load().get(name, realm).cloned()
  }
}
