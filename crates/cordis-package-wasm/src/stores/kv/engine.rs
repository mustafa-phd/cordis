use super::*;
impl StoreBucket {
  #[inline]
  pub(super) fn get_live(&self, key: &str, now: Instant) -> Option<&KvEntry> {
    self.entries.get(key).filter(|e| e.expires_at.is_none_or(|t| t > now))
  }
  pub(super) fn maybe_compact_expiry_heap(&mut self) {
    if self.expiry_heap.len() >= EXPIRY_HEAP_COMPACT_MIN && self.expiry_heap.len() > self.live_ttl_entries.saturating_mul(2) {
      let entries = &self.entries;
      self.expiry_heap.retain(|Reverse((_, ver, key))| entries.get(key).is_some_and(|e| e.version == *ver));
    }
  }
  pub(super) fn remove_entry(&mut self, key: &str, compact_heap: bool) -> Option<(usize, KvEntry)> {
    let removed = self.entries.remove(key)?;
    self.sorted_keys = None;
    let entry_bytes = key.len().saturating_add(removed.value.len());
    self.bytes = self.bytes.saturating_sub(entry_bytes);
    if removed.expires_at.is_some() {
      self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
      if compact_heap {
        self.maybe_compact_expiry_heap();
      }
    }
    Some((entry_bytes, removed))
  }
  #[inline]
  pub(super) fn ensure_sorted_keys(&mut self) -> &[Arc<str>] {
    if self.sorted_keys.is_none() {
      let mut keys: Vec<Arc<str>> = self.entries.keys().cloned().collect();
      keys.sort_unstable();
      self.sorted_keys = Some(keys);
    }
    self.sorted_keys.as_deref().unwrap_or(&[])
  }
  fn insert_entry(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    self.insert_entry_with_version(key, value, expires_at, None, compact_heap)
  }
  #[inline(always)]
  fn finish_insert_ttl(&mut self, key: Arc<str>, version: u64, expires_at: Option<Instant>, old_had_ttl: bool, compact_heap: bool) -> bool {
    if old_had_ttl {
      self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
    }
    if let Some(exp) = expires_at {
      self.live_ttl_entries = self.live_ttl_entries.saturating_add(1);
      self.expiry_heap.push(Reverse((exp, version, key)));
    }
    let touched_ttl = old_had_ttl || expires_at.is_some();
    if compact_heap && touched_ttl {
      self.maybe_compact_expiry_heap();
    }
    touched_ttl
  }
  pub(super) fn insert_entry_with_version(&mut self, key: &str, value: Arc<[u8]>, expires_at: Option<Instant>, explicit_version: Option<u64>, compact_heap: bool) -> (u64, Option<KvEntry>, bool) {
    let version = if let Some(v) = explicit_version {
      self.next_version = self.next_version.max(v);
      v
    } else {
      self.next_version = self.next_version.wrapping_add(1);
      self.next_version
    };
    let new_bytes = key.len().saturating_add(value.len());
    if let Some(existing) = self.entries.get_mut(key) {
      let old_bytes = key.len().saturating_add(existing.value.len());
      let (old_had_ttl, displaced) = (existing.expires_at.is_some(), std::mem::replace(existing, KvEntry { value, expires_at, version }));
      self.bytes = self.bytes.saturating_sub(old_bytes).saturating_add(new_bytes);
      let touched_ttl = if expires_at.is_some() {
        self.finish_insert_ttl(Arc::from(key), version, expires_at, old_had_ttl, compact_heap)
      } else {
        if old_had_ttl {
          self.live_ttl_entries = self.live_ttl_entries.saturating_sub(1);
          if compact_heap {
            self.maybe_compact_expiry_heap();
          }
        }
        old_had_ttl
      };
      return (version, Some(displaced), touched_ttl);
    }
    let shared_key: Arc<str> = Arc::from(key);
    self.sorted_keys = None;
    let touched_ttl = if expires_at.is_some() {
      self.entries.insert(Arc::clone(&shared_key), KvEntry { value, expires_at, version });
      self.finish_insert_ttl(shared_key, version, expires_at, false, compact_heap)
    } else {
      self.entries.insert(shared_key, KvEntry { value, expires_at, version });
      false
    };
    self.bytes = self.bytes.saturating_add(new_bytes);
    (version, None, touched_ttl)
  }
  pub(super) fn apply_batch_entries<K: AsRef<str>, V: Into<Arc<[u8]>>>(&mut self, ops: impl IntoIterator<Item = (K, Option<(V, Option<Instant>)>)>, displaced: &mut Vec<KvEntry>) -> usize {
    let (mut applied, mut touched_ttl) = (0usize, false);
    for (key, value_opt) in ops {
      match value_opt {
        Some((value, expires_at)) => {
          let (_, old, t) = self.insert_entry(key.as_ref(), value.into(), expires_at, false);
          touched_ttl |= t;
          if let Some(old) = old {
            displaced.push(old);
          }
          applied = applied.saturating_add(1);
        }
        None => {
          if let Some((_, old)) = self.remove_entry(key.as_ref(), false) {
            touched_ttl |= old.expires_at.is_some();
            displaced.push(old);
          }
        }
      }
    }
    if touched_ttl {
      self.maybe_compact_expiry_heap();
    }
    applied
  }
  pub(super) fn apply_cas_zero_ttl(&mut self, key: &str, next_ver: u64, had_current: bool) -> (KvCasResult, Option<(usize, KvEntry)>) {
    let removed = had_current.then(|| self.remove_entry(key, true)).flatten();
    self.next_version = next_ver;
    (KvCasResult::Swapped { version: next_ver }, removed)
  }
  pub(super) fn purge_expired(&mut self, now: Instant) -> (usize, usize) {
    let (mut rk, mut rb) = (0usize, 0usize);
    while let Some(Reverse((exp, ver, _))) = self.expiry_heap.peek() {
      if *exp > now {
        break;
      }
      let ver = *ver;
      let Some(Reverse((_, _, key))) = self.expiry_heap.pop() else {
        break;
      };
      if self.entries.get(&key).is_some_and(|e| e.version == ver)
        && let Some((eb, _)) = self.remove_entry(&key, false)
      {
        rk = rk.saturating_add(1);
        rb = rb.saturating_add(eb);
      }
    }
    (rk, rb)
  }
  #[inline]
  pub(super) fn get_live_lazy(&self, key: &str, now: &mut Option<Instant>, get_now: impl FnOnce() -> Instant) -> Option<&KvEntry> {
    let entry = self.entries.get(key)?;
    if self.live_ttl_entries != 0
      && let Some(t) = entry.expires_at
      && t <= *now.get_or_insert_with(get_now)
    {
      return None;
    }
    Some(entry)
  }
}
impl KvInner {
  pub(super) fn now(&self) -> Instant {
    let (offset_ms, now) = (self.clock_offset_ms.load(Ordering::Acquire), Instant::now());
    if offset_ms == 0 { now } else { now.checked_add(Duration::from_millis(offset_ms)).unwrap_or(now) }
  }
  pub(super) fn unix_now_ms(&self) -> u64 {
    cordis_core::now_epoch_ms().saturating_add(self.clock_offset_ms.load(Ordering::Acquire))
  }
  pub(super) fn expires_at_to_unix_ms(&self, now: Instant, expires_at: Option<Instant>) -> Option<u64> {
    let exp = expires_at?;
    let rem_ms = u64::try_from(exp.saturating_duration_since(now).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS);
    Some(self.unix_now_ms().saturating_add(rem_ms))
  }
  #[inline]
  pub(super) fn backend_for(&self, store: &str) -> Option<Arc<dyn KvBackend>> {
    if !self.has_backends.load(Ordering::Acquire) {
      return None;
    }
    let g = read(&self.backends);
    g.per_store.get(store).cloned().or_else(|| g.default_backend.clone())
  }
  pub(super) fn rollback_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) {
    if add_keys > 0 {
      self.hot.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
    }
    if new_bytes > old_bytes {
      self.hot.total_bytes.fetch_sub(new_bytes - old_bytes, Ordering::AcqRel);
    } else if old_bytes > new_bytes {
      self.hot.total_bytes.fetch_add(old_bytes - new_bytes, Ordering::AcqRel);
    }
  }
  pub(super) fn purge_bucket_lazy(&self, g: &mut StoreBucket, now: &mut Option<Instant>) {
    if !g.expiry_heap.is_empty() {
      let cur = *now.get_or_insert_with(|| self.now());
      let (rk, rb) = g.purge_expired(cur);
      self.apply_purged(rk, rb);
    }
  }
  pub(super) fn apply_purged(&self, removed_keys: usize, removed_bytes: usize) {
    if removed_keys > 0 {
      self.hot.total_keys.fetch_sub(removed_keys, Ordering::AcqRel);
    }
    if removed_bytes > 0 {
      self.hot.total_bytes.fetch_sub(removed_bytes, Ordering::AcqRel);
    }
  }
  pub(super) fn finish_removed(&self, rk: usize, rb: usize, removed: Option<(usize, KvEntry)>) -> bool {
    self.apply_purged(rk, rb);
    removed.is_some_and(|(entry_bytes, old)| {
      drop(old);
      self.apply_purged(1, entry_bytes);
      true
    })
  }
  pub(super) fn get_bucket(&self, store: &str) -> Option<Arc<BucketSlot>> {
    read(&self.stores).get(store).cloned()
  }
  pub(super) fn get_or_create_bucket(&self, store: &str) -> Arc<BucketSlot> {
    if let Some(b) = read(&self.stores).get(store).cloned() {
      return b;
    }
    write(&self.stores).get_or_insert(store)
  }
  pub(super) fn snapshot_buckets(&self) -> Vec<Arc<BucketSlot>> {
    read(&self.stores).snapshot()
  }
  pub(super) fn try_purge_bucket(&self, bucket: &BucketSlot, now: Instant) -> Option<usize> {
    let _wguard = if self.has_backends.load(Ordering::Acquire) { Some(try_lock(&bucket.write_mu)?) } else { None };
    let (rk, rb, bytes) = {
      let mut g = try_write(&bucket.data)?;
      let (rk, rb) = if g.expiry_heap.is_empty() { (0, 0) } else { g.purge_expired(now) };
      (rk, rb, g.bytes)
    };
    self.apply_purged(rk, rb);
    Some(bytes)
  }
  pub(super) fn purge_all_expired(&self, now: Instant) {
    for bucket in self.snapshot_buckets() {
      let _ = self.try_purge_bucket(&bucket, now);
    }
  }
  pub(super) fn format_reserve_err(err: GlobalReserveErr) -> String {
    match err {
      GlobalReserveErr::KeysOverflow => "kv total key count overflow".to_owned(),
      GlobalReserveErr::KeysLimit(max) => format!("kv global key limit exceeded (max {max} total keys)"),
      GlobalReserveErr::BytesOverflow => "kv global byte size overflow".to_owned(),
      GlobalReserveErr::BytesLimit { next_total, max } => format!("kv global byte limit exceeded ({next_total} > {max} bytes)"),
    }
  }
  pub(super) fn resolve_expires_at_lazy(&self, now: &mut Option<Instant>, ttl_ms: Option<u64>) -> Result<Option<Instant>, String> {
    let Some(ms) = ttl_ms else {
      return Ok(None);
    };
    if ms > MAX_DURATION_MS {
      return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
    }
    let overflow = || format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms): store clock overflow");
    let _ = self.clock_offset_ms.load(Ordering::Acquire).checked_add(ms).ok_or_else(overflow)?;
    now.get_or_insert_with(|| self.now()).checked_add(Duration::from_millis(ms)).map(Some).ok_or_else(overflow)
  }
  fn cas_add_bounded(atom: &AtomicUsize, delta: usize, max: usize) -> Result<(), Option<usize>> {
    let mut cur = atom.load(Ordering::Acquire);
    loop {
      let next = cur.checked_add(delta).ok_or(None)?;
      if next > max {
        return Err(Some(next));
      }
      match atom.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => return Ok(()),
        Err(obs) => cur = obs,
      }
    }
  }
  pub(super) fn try_reserve_global(&self, add_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), GlobalReserveErr> {
    if add_keys == 0 && new_bytes == old_bytes {
      return Ok(());
    }
    let (max_keys, max_bytes) = (self.max_total_keys.load(Ordering::Acquire), self.max_total_bytes.load(Ordering::Acquire));
    if add_keys > 0 {
      Self::cas_add_bounded(&self.hot.total_keys, add_keys, max_keys).map_err(|e| if e.is_some() { GlobalReserveErr::KeysLimit(max_keys) } else { GlobalReserveErr::KeysOverflow })?;
    }
    if new_bytes > old_bytes {
      if let Err(e) = Self::cas_add_bounded(&self.hot.total_bytes, new_bytes - old_bytes, max_bytes) {
        if add_keys > 0 {
          self.hot.total_keys.fetch_sub(add_keys, Ordering::AcqRel);
        }
        return Err(e.map_or(GlobalReserveErr::BytesOverflow, |next_total| GlobalReserveErr::BytesLimit { next_total, max: max_bytes }));
      }
    } else if old_bytes > new_bytes {
      self.hot.total_bytes.fetch_sub(old_bytes - new_bytes, Ordering::AcqRel);
    }
    Ok(())
  }
  pub(super) fn check_store_quota(&self, store: &str, bucket: &StoreBucket, removed_keys: usize, added_keys: usize, old_bytes: usize, new_bytes: usize) -> Result<(), String> {
    let (mk, mb) = (self.max_keys_per_store.load(Ordering::Acquire), self.max_bytes_per_store.load(Ordering::Acquire));
    let nk = bucket.entries.len().saturating_sub(removed_keys).checked_add(added_keys).ok_or_else(|| "kv store key count overflow".to_owned())?;
    if nk > mk {
      return Err(format!("kv store {store:?} key limit exceeded (max {mk} keys per store)"));
    }
    let nb = bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
    if nb > mb {
      return Err(format!("kv store {store:?} byte limit exceeded ({nb} > {mb} bytes)"));
    }
    Ok(())
  }
  #[inline]
  fn reserve_single_put(&self, store: &str, key: &str, g: &StoreBucket, val_len: usize) -> Result<(bool, usize, usize), Result<GlobalReserveErr, String>> {
    let new_bytes = key.len().checked_add(val_len).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
    let (old_bytes, is_new_key) = g.entries.get(key).map_or((0, true), |e| (key.len().saturating_add(e.value.len()), false));
    self.check_store_quota(store, g, 0, usize::from(is_new_key), old_bytes, new_bytes).map_err(Err)?;
    self.try_reserve_global(usize::from(is_new_key), old_bytes, new_bytes).map_err(Ok)?;
    Ok((is_new_key, old_bytes, new_bytes))
  }
  pub(super) fn put_into_bucket_in_mem(&self, (store, key): (&str, &str), bucket: &mut StoreBucket, value: Vec<u8>, expires_at: Option<Instant>) -> PutBucketResult {
    let Some(new_bytes) = key.len().checked_add(value.len()) else {
      return Err(Err("kv entry byte size overflow".to_owned()));
    };
    if let Some(existing) = bucket.entries.get_mut(key) {
      let old_bytes = key.len().saturating_add(existing.value.len());
      let mb = self.max_bytes_per_store.load(Ordering::Acquire);
      let nb = match bucket.bytes.saturating_sub(old_bytes).checked_add(new_bytes) {
        Some(n) if n <= mb => n,
        Some(n) => return Err(Err(format!("kv store {store:?} byte limit exceeded ({n} > {mb} bytes)"))),
        None => return Err(Err("kv store byte size overflow".to_owned())),
      };
      if let Err(ge) = self.try_reserve_global(0, old_bytes, new_bytes) {
        return Err(Ok((ge, value)));
      }
      bucket.next_version = bucket.next_version.wrapping_add(1);
      let version = bucket.next_version;
      let old_had_ttl = existing.expires_at.is_some();
      let displaced = std::mem::replace(existing, KvEntry { value: Arc::from(value), expires_at, version });
      bucket.bytes = nb;
      if old_had_ttl {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_sub(1);
      }
      if let Some(exp) = expires_at {
        bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_add(1);
        bucket.expiry_heap.push(Reverse((exp, version, Arc::from(key))));
      }
      if old_had_ttl || expires_at.is_some() {
        bucket.maybe_compact_expiry_heap();
      }
      return Ok(Some(displaced));
    }
    if let Err(err) = self.check_store_quota(store, bucket, 0, 1, 0, new_bytes) {
      return Err(Err(err));
    }
    if let Err(ge) = self.try_reserve_global(1, 0, new_bytes) {
      return Err(Ok((ge, value)));
    }
    bucket.next_version = bucket.next_version.wrapping_add(1);
    let version = bucket.next_version;
    let shared_key: Arc<str> = Arc::from(key);
    bucket.sorted_keys = None;
    if let Some(exp) = expires_at {
      bucket.expiry_heap.push(Reverse((exp, version, Arc::clone(&shared_key))));
      bucket.live_ttl_entries = bucket.live_ttl_entries.saturating_add(1);
    }
    bucket.entries.insert(shared_key, KvEntry { value: Arc::from(value), expires_at, version });
    bucket.bytes = bucket.bytes.saturating_add(new_bytes);
    if expires_at.is_some() {
      bucket.maybe_compact_expiry_heap();
    }
    Ok(None)
  }
  pub(super) fn prepare_put_mutation(
    &self, store: &str, key: &str, g: &StoreBucket, value: Vec<u8>, cur: Instant, expires_at: Option<Instant>,
  ) -> Result<PreparedPut, Result<(GlobalReserveErr, Vec<u8>), String>> {
    let (is_new_key, old_bytes, new_bytes) = match self.reserve_single_put(store, key, g, value.len()) {
      Ok(reserved) => reserved,
      Err(err) => return Err(err.map(|ge| (ge, value))),
    };
    let version = g.next_version.wrapping_add(1);
    let expires_at_unix_ms = self.expires_at_to_unix_ms(cur, expires_at);
    Ok(PreparedPut { is_new_key, old_bytes, new_bytes, version, value, expires_at_unix_ms })
  }
  pub(super) fn commit_put_with_backend(
    &self, slot: &BucketSlot, store: &str, key: &str, expires_at: Option<Instant>, backend: &dyn KvBackend, prep: PreparedPut,
  ) -> Result<(Option<KvEntry>, u64), String> {
    if let Err(err) = backend.apply_ref(KvMutationRef::Put { store, key, value: &prep.value, expires_at_unix_ms: prep.expires_at_unix_ms, version: prep.version }) {
      self.rollback_global(usize::from(prep.is_new_key), prep.old_bytes, prep.new_bytes);
      return Err(err);
    }
    let mut g = write(&slot.data);
    let (_, displaced, _) = g.insert_entry(key, Arc::from(prep.value), expires_at, true);
    Ok((displaced, prep.version))
  }
  pub(super) fn put_with_backend(
    &self, (store, key): (&str, &str), slot: &BucketSlot, value: Vec<u8>, expires_at: Option<Instant>, backend: &dyn KvBackend, now: &mut Option<Instant>,
  ) -> Result<(Option<KvEntry>, u64), String> {
    let _wguard = lock(&slot.write_mu);
    let mut val_slot = Some(value);
    let prep = self.retry_in_bucket_lazy(slot, now, |g| {
      let cur = self.now();
      self.prepare_put_mutation(store, key, g, val_slot.take().unwrap_or_default(), cur, expires_at).map_err(|e| {
        e.map(|(ge, r)| {
          val_slot = Some(r);
          ge
        })
      })
    })?;
    self.commit_put_with_backend(slot, store, key, expires_at, backend, prep)
  }
  pub(super) fn compute_increment(&self, g: &StoreBucket, key: &str, delta: i64, now: &mut Option<Instant>) -> Result<(i64, Option<Instant>), String> {
    let (current, existing_exp) = KvStore::parse_i64_entry(g.get_live_lazy(key, now, || self.now()))?;
    let next = current.checked_add(delta).ok_or_else(|| "kv increment overflow".to_owned())?;
    Ok((next, existing_exp))
  }
  pub(super) fn check_cas(&self, g: &StoreBucket, key: &str, expected_version: Option<u64>, zero_ttl: bool, now: &mut Option<Instant>) -> CasCheck {
    let current_version = g.get_live_lazy(key, now, || self.now()).map(|e| e.version);
    if current_version != expected_version {
      return CasCheck::Conflict(current_version);
    }
    if zero_ttl {
      return CasCheck::ZeroTtl { next_ver: g.next_version.wrapping_add(1), had_current: current_version.is_some() };
    }
    CasCheck::Proceed
  }
  pub(super) fn reserve_batch_deltas(&self, store: &str, g: &StoreBucket, effective: &[(KvSetEntry, Option<Instant>)]) -> Result<BatchQuotaDelta, Result<GlobalReserveErr, String>> {
    let (mut added_keys, mut removed_keys, mut old_bytes, mut new_bytes) = (0usize, 0usize, 0usize, 0usize);
    for (entry, _) in effective {
      let existing = g.entries.get(entry.key.as_str());
      if let Some(e) = existing {
        old_bytes = old_bytes.checked_add(entry.key.len().saturating_add(e.value.len())).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
      }
      if entry.ttl_ms == Some(0) {
        if existing.is_some() {
          removed_keys += 1;
        }
      } else {
        if existing.is_none() {
          added_keys += 1;
        }
        let entry_bytes = entry.key.len().checked_add(entry.value.len()).ok_or_else(|| Err("kv entry byte size overflow".to_owned()))?;
        new_bytes = new_bytes.checked_add(entry_bytes).ok_or_else(|| Err("kv store byte size overflow".to_owned()))?;
      }
    }
    let net_add_keys = added_keys.saturating_sub(removed_keys);
    self.check_store_quota(store, g, removed_keys, added_keys, old_bytes, new_bytes).map_err(Err)?;
    self.try_reserve_global(net_add_keys, old_bytes, new_bytes).map_err(Ok)?;
    Ok(BatchQuotaDelta { added_keys, removed_keys, net_add_keys, old_bytes, new_bytes })
  }
  pub(super) fn finish_batch_removed_keys(&self, delta: &BatchQuotaDelta) {
    if delta.removed_keys > delta.added_keys {
      self.hot.total_keys.fetch_sub(delta.removed_keys - delta.added_keys, Ordering::AcqRel);
    }
  }
  pub(super) fn retry_in_bucket_lazy<T>(
    &self, bucket: &BucketSlot, now: &mut Option<Instant>, mut op: impl FnMut(&mut StoreBucket) -> Result<T, Result<GlobalReserveErr, String>>,
  ) -> Result<T, String> {
    for retried in [false, true] {
      let res = {
        let mut g = write(&bucket.data);
        self.purge_bucket_lazy(&mut g, now);
        op(&mut g)
      };
      match res {
        Ok(val) => return Ok(val),
        Err(Err(fatal)) => return Err(fatal),
        Err(Ok(global_err)) => {
          if retried {
            return Err(Self::format_reserve_err(global_err));
          }
          let cur = *now.get_or_insert_with(|| self.now());
          self.purge_all_expired(cur);
        }
      }
    }
    Err("kv global limit exceeded".to_owned())
  }
}
