use crate::{
  reflect::RealmId,
  utils::{
    CachePadded, HASH_GOLDEN_RATIO, RealmMap, hash_str_const,
    lock::{read, write},
  },
};
use std::sync::{Arc, RwLock};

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
  shards: [CachePadded<RwLock<RealmMap<Arc<B>>>>; BUCKET_SHARDS],
}

impl<B> Default for RealmBucketRegistry<B> {
  fn default() -> Self {
    Self { shards: std::array::from_fn(|_| CachePadded(RwLock::new(RealmMap::default()))) }
  }
}

impl<B: RealmBucket> RealmBucketRegistry<B> {
  #[inline(always)]
  fn shard_idx(name: &str, realm: RealmId) -> usize {
    let h = hash_str_const(name) ^ realm.raw().wrapping_mul(HASH_GOLDEN_RATIO);
    ((h ^ (h >> 32)) as usize) & (BUCKET_SHARDS - 1)
  }
  pub(super) fn insert_with(&self, name: Arc<str>, realm: RealmId, entry: B::Entry, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) {
    let old = {
      let mut shard = write(&self.shards[Self::shard_idx(&name, realm)]);
      let mut list = shard.get(&name, realm).map_or_else(Vec::new, |b| b.entries().to_vec());
      let pos = list.partition_point(|e| (e.priority(), e.id()) <= (entry.priority(), entry.id()));
      list.insert(pos, entry);
      shard.insert(name, realm, build(list))
    };
    drop(old);
  }
  pub(super) fn remove_with(&self, name: &str, realm: RealmId, id: u64, build: impl FnOnce(Vec<B::Entry>) -> Arc<B>) -> bool {
    let (removed, old) = {
      let mut shard = write(&self.shards[Self::shard_idx(name, realm)]);
      let Some(bucket) = shard.get(name, realm) else { return false };
      let entries = bucket.entries();
      let Some(pos) = entries.iter().position(|e| e.id() == id) else { return false };
      let old = if entries.len() == 1 {
        shard.remove(name, realm)
      } else {
        let mut list = entries.to_vec();
        list.remove(pos);
        shard.insert(Arc::from(name), realm, build(list))
      };
      (true, old)
    };
    drop(old);
    removed
  }
  #[inline(always)]
  pub(super) fn get_bucket(&self, name: &str, realm: RealmId) -> Option<Arc<B>> {
    read(&self.shards[Self::shard_idx(name, realm)]).get(name, realm).cloned()
  }
}
