use super::*;
impl KvStore {
  fn scan_keys_inner(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: Option<usize>, paginated: bool) -> Result<KvListKeysPageResponse, String> {
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let empty_encoded = Self::encoded_keys_size(0, 0, paginated, None).unwrap_or(usize::MAX);
    if let Some(cap) = max_bytes
      && empty_encoded > cap
    {
      return Err(format!("kv {op} payload ({empty_encoded} bytes) exceeds maximum allowed ({cap} bytes)"));
    }
    if paginated && limit == Some(0) {
      return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
    }
    let mut now = None;
    let query = KeyScanQuery { prefix, cursor, limit, max_bytes, paginated };
    let bucket = {
      let dir = read(&self.inner.stores);
      let Some(bucket) = dir.get(store) else {
        return Ok(KvListKeysPageResponse { keys: Vec::new(), next_cursor: None });
      };
      let g = read(&bucket.data);
      let needs_purge = !g.expiry_heap.is_empty() && {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        g.expiry_heap.peek().is_some_and(|Reverse((exp, _, _))| *exp <= cur)
      };
      if !needs_purge && let Some(ref sorted) = g.sorted_keys {
        return self.scan_sorted_keys(&g, sorted, &mut now, query);
      }
      Arc::clone(bucket)
    };
    let (rk, rb, res) = {
      let wguard = if self.inner.has_backends.load(Ordering::Acquire) {
        match bucket.write_mu.try_lock() {
          Ok(guard) => Some(guard),
          Err(std::sync::TryLockError::Poisoned(err)) => Some(err.into_inner()),
          Err(std::sync::TryLockError::WouldBlock) => None,
        }
      } else {
        None
      };
      let can_purge = !self.inner.has_backends.load(Ordering::Acquire) || wguard.is_some();
      let mut g = write(&bucket.data);
      let (rk, rb) = if can_purge && !g.expiry_heap.is_empty() {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        g.purge_expired(cur)
      } else {
        (0, 0)
      };
      drop(wguard);
      let _ = g.ensure_sorted_keys();
      let sorted = g.sorted_keys.as_deref().unwrap_or(&[]);
      let res = self.scan_sorted_keys(&g, sorted, &mut now, query);
      (rk, rb, res)
    };
    self.inner.apply_purged(rk, rb);
    res
  }
  fn scan_sorted_keys(&self, g: &StoreBucket, sorted: &[Arc<str>], now: &mut Option<Instant>, query: KeyScanQuery<'_>) -> Result<KvListKeysPageResponse, String> {
    let KeyScanQuery { prefix, cursor, limit, max_bytes, paginated } = query;
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let all_live = g.expiry_heap.is_empty() || {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      g.expiry_heap.peek().is_none_or(|Reverse((exp, _, _))| *exp > cur)
    };
    let pfx = prefix.filter(|p| !p.is_empty());
    let start_idx = match (cursor, pfx) {
      (Some(c), Some(p)) if c >= p => sorted.partition_point(|k| k.as_ref() <= c),
      (_, Some(p)) => sorted.partition_point(|k| k.as_ref() < p),
      (Some(c), None) => sorted.partition_point(|k| k.as_ref() <= c),
      (None, None) => 0,
    };
    let tail = &sorted[start_idx..];
    let max_items = limit.map(|l| l as usize);
    let initial_cap = max_items.map_or_else(|| if pfx.is_none() { tail.len().min(1024) } else { 0 }, |l| l.min(tail.len()).min(1024));
    let (mut keys, mut keys_encoded_bytes, mut last_key_frame, mut has_more) = (Vec::with_capacity(initial_cap), 0usize, 0usize, false);
    for k in tail {
      if pfx.is_some_and(|p| !k.starts_with(p)) {
        break;
      }
      if !all_live && g.get_live(k, *now.get_or_insert_with(|| self.inner.now())).is_none() {
        continue;
      }
      if let Some(cap) = max_bytes {
        let over = || format!("kv {op} payload exceeds maximum allowed ({cap} bytes)");
        let key_frame = postcard_varint_len(k.len()).checked_add(k.len()).ok_or_else(over)?;
        let next_kb = keys_encoded_bytes.checked_add(key_frame);
        if !paginated {
          let total = next_kb.and_then(|kb| Self::encoded_keys_size(keys.len() + 1, kb, false, None)).ok_or_else(over)?;
          if total > cap {
            return Err(format!("kv {op} payload ({total} bytes) exceeds maximum allowed ({cap} bytes)"));
          }
          keys_encoded_bytes = next_kb.unwrap_or(usize::MAX);
        } else if keys.is_empty() {
          if Self::encoded_keys_size(1, key_frame, true, None).is_none_or(|t| t > cap) {
            return Err(format!("kv list_keys_page single key ({} bytes) exceeds maximum allowed ({cap} bytes)", k.len()));
          }
          (keys_encoded_bytes, last_key_frame) = (key_frame, key_frame);
        } else if max_items.is_none_or(|lim| keys.len() < lim)
          && let Some(kb) = next_kb
          && Self::encoded_keys_size(keys.len() + 1, kb, true, Some(key_frame)).is_some_and(|t| t <= cap)
        {
          (keys_encoded_bytes, last_key_frame) = (kb, key_frame);
        } else {
          if Self::encoded_keys_size(keys.len(), keys_encoded_bytes, true, Some(last_key_frame)).is_none_or(|t| t > cap) {
            return Err(format!("kv list_keys_page single key with cursor exceeds maximum allowed ({cap} bytes)"));
          }
          has_more = true;
          break;
        }
      }
      keys.push(k.as_ref().to_owned());
    }
    Ok(KvListKeysPageResponse { next_cursor: has_more.then(|| keys.last().cloned()).flatten(), keys })
  }
  pub fn list_keys(&self, store: &str, prefix: Option<&str>) -> Vec<String> {
    self.scan_keys_inner(store, prefix, None, None, None, false).map_or_default(|r| r.keys)
  }
  pub fn list_keys_bounded(&self, store: &str, prefix: Option<&str>, max_bytes: usize) -> Result<Vec<String>, String> {
    self.scan_keys_inner(store, prefix, None, None, Some(max_bytes), false).map(|r| r.keys)
  }
  pub fn list_keys_page(&self, store: &str, prefix: Option<&str>, cursor: Option<&str>, limit: Option<u32>, max_bytes: usize) -> Result<KvListKeysPageResponse, String> {
    self.scan_keys_inner(store, prefix, cursor, limit, Some(max_bytes), true)
  }
  pub fn get_many_bounded(&self, store: &str, keys: &[String], max_bytes: usize) -> Result<Vec<Option<Arc<[u8]>>>, String> {
    self.check_batch_len("get_many", keys.len())?;
    let min_encoded = postcard_varint_len(keys.len()).checked_add(keys.len());
    if min_encoded.is_none_or(|n| n > max_bytes) {
      return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
    }
    if keys.is_empty() {
      return Ok(Vec::new());
    }
    let dir = read(&self.inner.stores);
    let Some(bucket) = dir.get(store) else {
      return Ok(vec![None; keys.len()]);
    };
    let g = read(&bucket.data);
    let now = (g.live_ttl_entries > 0).then(|| self.inner.now());
    let (mut total_encoded, mut values) = (postcard_varint_len(keys.len()), Vec::with_capacity(keys.len()));
    for key in keys {
      let entry = match now {
        Some(t) => g.get_live(key.as_str(), t),
        None => g.entries.get(key.as_str()),
      };
      let item_bytes = match entry {
        Some(e) => 1usize.checked_add(postcard_varint_len(e.value.len())).and_then(|n| n.checked_add(e.value.len())),
        None => Some(1),
      };
      let next_total = item_bytes.and_then(|b| total_encoded.checked_add(b));
      let Some(next_total) = next_total else {
        return Err(format!("kv get_many payload exceeds maximum allowed ({max_bytes} bytes)"));
      };
      if next_total > max_bytes {
        return Err(format!("kv get_many payload ({next_total} bytes) exceeds maximum allowed ({max_bytes} bytes)"));
      }
      total_encoded = next_total;
      values.push(entry.map(|e| Arc::clone(&e.value)));
    }
    Ok(values)
  }
  pub fn set_many(&self, store: String, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> Result<(), String> {
    let res = self.set_many_ref(&store, entries, max_value_bytes);
    drop(store);
    res
  }
  fn set_many_ref(&self, store: &str, entries: Vec<KvSetEntry>, max_value_bytes: Option<usize>) -> Result<(), String> {
    enum BatchOutcome {
      Done(Vec<KvEntry>),
      Backend { delta: BatchQuotaDelta, ops: Vec<KvBatchMutation>, put_exps: Vec<Option<Instant>> },
    }
    self.check_batch_len("set_many", entries.len())?;
    if entries.is_empty() {
      return Ok(());
    }
    let mut now = None;
    let mut resolved: Vec<(KvSetEntry, Option<Instant>)> = Vec::with_capacity(entries.len());
    let mut strictly_sorted = true;
    for entry in entries {
      if let Some(max) = max_value_bytes {
        check_kv_val_len(entry.value.len(), max)?;
      }
      let exp = if entry.ttl_ms == Some(0) { None } else { self.inner.resolve_expires_at_lazy(&mut now, entry.ttl_ms)? };
      entry.key.len().checked_add(entry.value.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
      if strictly_sorted && resolved.last().is_some_and(|(prev, _)| prev.key >= entry.key) {
        strictly_sorted = false;
      }
      resolved.push((entry, exp));
    }
    if resolved.len() > 1 && !strictly_sorted {
      let mut last_idx: FxHashMap<&str, usize> = FxHashMap::with_capacity_and_hasher(resolved.len(), Default::default());
      for (idx, (entry, _)) in resolved.iter().enumerate() {
        last_idx.insert(entry.key.as_str(), idx);
      }
      if last_idx.len() < resolved.len() {
        let mut keep = vec![false; resolved.len()];
        last_idx.into_values().for_each(|idx| keep[idx] = true);
        let mut i = 0;
        resolved.retain(|_| {
          i += 1;
          keep[i - 1]
        });
      }
    }
    let bucket = if resolved.iter().any(|(e, _)| e.ttl_ms != Some(0)) {
      self.inner.get_or_create_bucket(store)
    } else {
      let Some(b) = self.inner.get_bucket(store) else {
        return Ok(());
      };
      b
    };
    let backend = self.inner.backend_for(store);
    let _wguard = backend.as_ref().map(|_| lock(&bucket.write_mu));
    let mut effective_slot = Some(resolved);
    let plan = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let delta = self.inner.reserve_batch_deltas(store, g, effective_slot.as_deref().unwrap_or(&[]))?;
      let taken = effective_slot.take().unwrap_or_default();
      if backend.is_some() {
        let (cur, mut next_ver) = (self.inner.now(), g.next_version);
        let (mut ops, mut put_exps) = (Vec::with_capacity(taken.len()), Vec::with_capacity(taken.len()));
        for (entry, expires_at) in taken {
          if entry.ttl_ms == Some(0) {
            if g.entries.contains_key(entry.key.as_str()) {
              ops.push(KvBatchMutation::Delete { key: entry.key });
            }
          } else {
            next_ver = next_ver.wrapping_add(1);
            ops.push(KvBatchMutation::Put { key: entry.key, value: entry.value, expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, expires_at), version: next_ver });
            put_exps.push(expires_at);
          }
        }
        Ok(BatchOutcome::Backend { delta, ops, put_exps })
      } else {
        self.inner.finish_batch_removed_keys(&delta);
        let mut displaced = Vec::new();
        g.apply_batch_entries(taken.into_iter().map(|(e, exp)| (e.key, (e.ttl_ms != Some(0)).then_some((e.value, exp)))), &mut displaced);
        Ok(BatchOutcome::Done(displaced))
      }
    })?;
    let displaced = match (plan, backend.as_deref()) {
      (BatchOutcome::Done(displaced), _) => displaced,
      (BatchOutcome::Backend { delta, ops, put_exps }, Some(be)) => {
        if !ops.is_empty()
          && let Err(err) = be.apply_ref(KvMutationRef::Batch { store, ops: &ops })
        {
          self.inner.rollback_global(delta.net_add_keys, delta.old_bytes, delta.new_bytes);
          return Err(err);
        }
        self.inner.finish_batch_removed_keys(&delta);
        let (mut displaced, mut exps) = (Vec::new(), put_exps.into_iter());
        write(&bucket.data).apply_batch_entries(
          ops.into_iter().map(|op| match op {
            KvBatchMutation::Delete { key } => (key, None),
            KvBatchMutation::Put { key, value, .. } => (key, Some((value, exps.next().flatten()))),
          }),
          &mut displaced,
        );
        displaced
      }
      _ => unreachable!("backend plan requires backend"),
    };
    drop(_wguard);
    drop(displaced);
    self.maybe_auto_compact(backend.as_ref());
    Ok(())
  }
  pub fn delete_many(&self, store: &str, keys: &[String]) -> Result<u32, String> {
    self.check_batch_len("delete_many", keys.len())?;
    if keys.is_empty() {
      return Ok(0);
    }
    let backend = self.inner.backend_for(store);
    let Some(bucket) = self.inner.get_bucket(store) else {
      return Ok(0);
    };
    let (deleted_count, deleted_bytes, displaced) = if let Some(ref be) = backend {
      let _wguard = lock(&bucket.write_mu);
      let (rk, rb, ops) = {
        let mut g = write(&bucket.data);
        let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
        let mut seen = cordis_integrity::fxhash::FxHashSet::with_capacity_and_hasher(keys.len(), Default::default());
        let ops: Vec<_> = keys.iter().filter(|k| g.entries.contains_key(k.as_str()) && seen.insert(k.as_str())).map(|k| KvBatchMutation::Delete { key: k.clone() }).collect();
        (rk, rb, ops)
      };
      if rk > 0 || rb > 0 {
        self.inner.apply_purged(rk, rb);
      }
      if !ops.is_empty() {
        be.apply_ref(KvMutationRef::Batch { store, ops: &ops })?;
      }
      let mut g = write(&bucket.data);
      let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
      let (mut displaced, mut touched_ttl) = (Vec::new(), false);
      for key in keys {
        if let Some((entry_bytes, old)) = g.remove_entry(key.as_str(), false) {
          touched_ttl |= old.expires_at.is_some();
          deleted_count = deleted_count.saturating_add(1);
          deleted_bytes = deleted_bytes.saturating_add(entry_bytes);
          displaced.push(old);
        }
      }
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      drop(g);
      drop(_wguard);
      (deleted_count, deleted_bytes, displaced)
    } else {
      let (rk, rb, deleted_count, deleted_bytes, displaced) = {
        let mut g = write(&bucket.data);
        let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
        let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
        let (mut displaced, mut touched_ttl) = (Vec::new(), false);
        for key in keys {
          if let Some((entry_bytes, old)) = g.remove_entry(key.as_str(), false) {
            touched_ttl |= old.expires_at.is_some();
            deleted_count = deleted_count.saturating_add(1);
            deleted_bytes = deleted_bytes.saturating_add(entry_bytes);
            displaced.push(old);
          }
        }
        if touched_ttl {
          g.maybe_compact_expiry_heap();
        }
        (rk, rb, deleted_count, deleted_bytes, displaced)
      };
      if rk > 0 || rb > 0 {
        self.inner.apply_purged(rk, rb);
      }
      (deleted_count, deleted_bytes, displaced)
    };
    drop(displaced);
    self.inner.apply_purged(deleted_count, deleted_bytes);
    if deleted_count > 0 {
      self.maybe_auto_compact(backend.as_ref());
    }
    Ok(u32::try_from(deleted_count).unwrap_or(u32::MAX))
  }
  pub fn export_snapshot(&self) -> Result<Vec<u8>, String> {
    use crate::wire::codec::BorrowedBytes;
    fn push_entry<'a>(scratch: &mut Vec<(&'a str, BorrowedBytes<'a>, Option<u64>)>, cur: Option<Instant>, key: &'a str, entry: &'a KvEntry) {
      let ttl = match (cur, entry.expires_at) {
        (Some(t), Some(exp)) => {
          if exp <= t {
            return;
          }
          Some(u64::try_from(exp.saturating_duration_since(t).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS))
        }
        _ => None,
      };
      scratch.push((key, BorrowedBytes(entry.value.as_ref()), ttl));
    }
    let mut now: Option<Instant> = None;
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let mut out = Vec::with_capacity(self.inner.hot.total_bytes.load(Ordering::Acquire).min(256 * 1024).saturating_add(64));
    out.extend_from_slice(&[KV_SNAPSHOT_VERSION, 0]);
    let mut non_empty_stores = 0usize;
    for (name, bucket) in named_buckets {
      let g = {
        let r = read(&bucket.data);
        if r.entries.is_empty() {
          continue;
        }
        if r.sorted_keys.is_none() {
          drop(r);
          let _ = write(&bucket.data).ensure_sorted_keys();
          read(&bucket.data)
        } else {
          r
        }
      };
      if g.entries.is_empty() {
        continue;
      }
      let mut scratch = Vec::with_capacity(g.entries.len());
      let cur = (g.live_ttl_entries > 0).then(|| *now.get_or_insert_with(|| self.inner.now()));
      if let Some(ref sorted) = g.sorted_keys {
        for key in sorted {
          if let Some(entry) = g.entries.get(key) {
            push_entry(&mut scratch, cur, key.as_ref(), entry);
          }
        }
      } else {
        let mut pairs: Vec<(&str, &KvEntry)> = g.entries.iter().map(|(k, v)| (k.as_ref(), v)).collect();
        pairs.sort_unstable_by(|a, b| a.0.cmp(b.0));
        for (key, entry) in pairs {
          push_entry(&mut scratch, cur, key, entry);
        }
      }
      if scratch.is_empty() {
        continue;
      }
      out = postcard::to_extend(&(name.as_str(), &scratch), out).map_err(|e| format!("failed to encode kv snapshot: {e}"))?;
      non_empty_stores += 1;
    }
    if non_empty_stores < 128 {
      out[1] = non_empty_stores as u8;
    } else {
      let mut hdr = Vec::with_capacity(10);
      hdr = postcard::to_extend(&non_empty_stores, hdr).map_err(|e| format!("failed to encode kv snapshot: {e}"))?;
      out.splice(1..2, hdr);
    }
    Ok(out)
  }
  fn decode_and_stage_snapshot<'a>(&self, bytes: &'a [u8], now: &mut Option<Instant>) -> Result<Vec<(&'a str, Vec<StagedSnapshotEntry<'a>>)>, String> {
    use serde::de::{DeserializeSeed, Error as DeError, SeqAccess, Visitor};
    const MAX_SNAPSHOT_STORE_NAME_BYTES: usize = 1024;
    let (max_keys_per_store, max_total_keys, max_bytes_per_store, max_total_bytes) = (
      self.inner.max_keys_per_store.load(Ordering::Acquire),
      self.inner.max_total_keys.load(Ordering::Acquire),
      self.inner.max_bytes_per_store.load(Ordering::Acquire),
      self.inner.max_total_bytes.load(Ordering::Acquire),
    );
    let max_stores = max_total_keys.saturating_add(64);
    let max_snapshot_bytes = max_total_bytes.saturating_add(max_total_keys.saturating_mul(64)).saturating_add(max_stores.saturating_mul(MAX_SNAPSHOT_STORE_NAME_BYTES + 16)).saturating_add(4096);
    if bytes.len() > max_snapshot_bytes {
      return Err(format!("kv snapshot size ({} bytes) exceeds maximum allowed ({max_snapshot_bytes} bytes)", bytes.len()));
    }
    let (&version, rest) = bytes.split_first().ok_or_else(|| "failed to decode kv snapshot: unexpected end".to_owned())?;
    if version != KV_SNAPSHOT_VERSION {
      return Err(format!("unsupported kv snapshot version {version} (expected {KV_SNAPSHOT_VERSION})"));
    }
    let max_possible_entries = rest.len() / 3;
    type RawSnapshotEntry<'a> = (&'a str, &'a [u8], Option<u64>, Option<Instant>);
    enum StagedEntries<'a> {
      Canonical(Vec<StagedSnapshotEntry<'a>>),
      NonCanonical(Vec<RawSnapshotEntry<'a>>),
    }
    impl<'a> StagedEntries<'a> {
      fn is_empty(&self) -> bool {
        match self {
          Self::Canonical(v) => v.is_empty(),
          Self::NonCanonical(v) => v.is_empty(),
        }
      }
    }
    struct EntriesSeed<'s, 'n> {
      inner: &'s KvInner,
      now: &'n mut Option<Instant>,
      max_keys_per_store: usize,
      max_bytes_per_store: usize,
      max_total_keys: usize,
      max_total_bytes: usize,
      max_possible_entries: usize,
      running_total_keys: &'n mut usize,
      running_total_bytes: &'n mut usize,
      all_canonical: &'n mut bool,
      err_slot: &'n mut Option<String>,
    }
    impl<'de> DeserializeSeed<'de> for EntriesSeed<'_, '_> {
      type Value = StagedEntries<'de>;
      fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
      }
    }
    impl<'de> Visitor<'de> for EntriesSeed<'_, '_> {
      type Value = StagedEntries<'de>;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sequence of kv snapshot entries")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if let Some(hint) = seq.size_hint()
          && hint > self.max_possible_entries
        {
          *self.err_slot = Some("failed to decode kv snapshot: declared length exceeds allowed limit (unexpected end)".to_owned());
          return Err(DeError::custom("declared entries length exceeds snapshot bounds"));
        }
        let cap = seq.size_hint().unwrap_or(0).min(self.max_keys_per_store).min(self.max_possible_entries);
        let mut out = if *self.all_canonical { StagedEntries::Canonical(Vec::with_capacity(cap)) } else { StagedEntries::NonCanonical(Vec::with_capacity(cap)) };
        let mut prev_key: Option<&str> = None;
        let mut store_bytes = 0usize;
        while let Some((key, val, ttl_ms)) = seq.next_element::<(&'de str, &'de [u8], Option<u64>)>()? {
          if let Some(ms) = ttl_ms
            && ms > MAX_DURATION_MS
          {
            *self.err_slot = Some(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
            return Err(DeError::custom("kv ttl_ms exceeds limit"));
          }
          if ttl_ms == Some(0) || prev_key.is_some_and(|p| p >= key) {
            *self.all_canonical = false;
            if let StagedEntries::Canonical(v) = out {
              out = StagedEntries::NonCanonical(v.into_iter().map(|(k, b, e)| (k, b, None, e)).collect());
            }
          }
          prev_key = Some(key);
          let exp = if ttl_ms == Some(0) {
            None
          } else {
            match self.inner.resolve_expires_at_lazy(self.now, ttl_ms) {
              Ok(e) => e,
              Err(e) => {
                *self.err_slot = Some(e);
                return Err(DeError::custom("kv ttl resolve error"));
              }
            }
          };
          match &mut out {
            StagedEntries::Canonical(v) => {
              let entry_bytes = match key.len().checked_add(val.len()) {
                Some(b) => b,
                None => {
                  *self.err_slot = Some("kv entry byte size overflow".to_owned());
                  return Err(DeError::custom("kv entry byte size overflow"));
                }
              };
              let next_store_bytes = store_bytes.saturating_add(entry_bytes);
              let next_total_keys = self.running_total_keys.saturating_add(1);
              let next_total_bytes = self.running_total_bytes.saturating_add(entry_bytes);
              if v.len() >= self.max_keys_per_store || next_store_bytes > self.max_bytes_per_store || next_total_keys > self.max_total_keys || next_total_bytes > self.max_total_bytes {
                // Transition to NonCanonical so later duplicate or zero-TTL entries in this or
                // subsequent store blocks can deduplicate/cancel before exact quota enforcement.
                *self.all_canonical = false;
                let mut nc: Vec<RawSnapshotEntry<'de>> = v.drain(..).map(|(k, b, e)| (k, b, None, e)).collect();
                nc.push((key, val, ttl_ms, exp));
                out = StagedEntries::NonCanonical(nc);
              } else {
                store_bytes = next_store_bytes;
                *self.running_total_keys = next_total_keys;
                *self.running_total_bytes = next_total_bytes;
                v.push((key, val, exp));
              }
            }
            StagedEntries::NonCanonical(v) => {
              let hard_cap = self.max_possible_entries.min(self.max_total_keys.saturating_mul(4).max(1024));
              if v.len() >= hard_cap {
                *self.err_slot = Some(format!("kv global key limit exceeded (max {} total keys)", self.max_total_keys));
                return Err(DeError::custom("kv snapshot entries exceed hard decode bound"));
              }
              v.push((key, val, ttl_ms, exp));
            }
          }
        }
        Ok(out)
      }
    }
    struct StorePairSeed<'s, 'de, 'n> {
      inner: &'s KvInner,
      now: &'n mut Option<Instant>,
      max_keys_per_store: usize,
      max_bytes_per_store: usize,
      max_total_keys: usize,
      max_total_bytes: usize,
      max_possible_entries: usize,
      running_total_keys: &'n mut usize,
      running_total_bytes: &'n mut usize,
      all_canonical: &'n mut bool,
      prev_store: &'n mut Option<&'de str>,
      err_slot: &'n mut Option<String>,
    }
    type RawStoreEntries<'a> = (&'a str, StagedEntries<'a>);
    impl<'de> DeserializeSeed<'de> for StorePairSeed<'_, 'de, '_> {
      type Value = RawStoreEntries<'de>;
      fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_tuple(2, self)
      }
    }
    impl<'de> Visitor<'de> for StorePairSeed<'_, 'de, '_> {
      type Value = RawStoreEntries<'de>;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("kv snapshot store tuple")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let name: &'de str = seq.next_element()?.ok_or_else(|| DeError::invalid_length(0, &self))?;
        if name.len() > MAX_SNAPSHOT_STORE_NAME_BYTES {
          *self.err_slot = Some(format!("kv snapshot store name length ({}) exceeds allowed limit", name.len()));
          return Err(DeError::custom("kv snapshot store name length exceeds limit"));
        }
        if self.prev_store.is_some_and(|p| p >= name) {
          *self.all_canonical = false;
        }
        *self.prev_store = Some(name);
        let entries = seq
          .next_element_seed(EntriesSeed {
            inner: self.inner,
            now: self.now,
            max_keys_per_store: self.max_keys_per_store,
            max_bytes_per_store: self.max_bytes_per_store,
            max_total_keys: self.max_total_keys,
            max_total_bytes: self.max_total_bytes,
            max_possible_entries: self.max_possible_entries,
            running_total_keys: self.running_total_keys,
            running_total_bytes: self.running_total_bytes,
            all_canonical: self.all_canonical,
            err_slot: self.err_slot,
          })?
          .ok_or_else(|| DeError::invalid_length(1, &self))?;
        if entries.is_empty() {
          *self.all_canonical = false;
        }
        Ok((name, entries))
      }
    }
    struct StoresSeed<'s, 'n> {
      inner: &'s KvInner,
      now: &'n mut Option<Instant>,
      max_stores: usize,
      max_keys_per_store: usize,
      max_bytes_per_store: usize,
      max_total_keys: usize,
      max_total_bytes: usize,
      max_possible_entries: usize,
      all_canonical: &'n mut bool,
      err_slot: &'n mut Option<String>,
    }
    impl<'de> DeserializeSeed<'de> for StoresSeed<'_, '_> {
      type Value = Vec<RawStoreEntries<'de>>;
      fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
      }
    }
    impl<'de> Visitor<'de> for StoresSeed<'_, '_> {
      type Value = Vec<RawStoreEntries<'de>>;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sequence of kv snapshot stores")
      }
      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        if let Some(hint) = seq.size_hint()
          && hint > self.max_stores
        {
          *self.err_slot = Some(format!("kv snapshot store count ({hint}) exceeds allowed limit"));
          return Err(DeError::custom("kv snapshot store count exceeds limit"));
        }
        let cap = seq.size_hint().unwrap_or(0).min(self.max_stores).min(256);
        let mut stores = Vec::with_capacity(cap);
        let (mut running_total_keys, mut running_total_bytes) = (0usize, 0usize);
        let mut prev_store: Option<&'de str> = None;
        while let Some(pair) = seq.next_element_seed(StorePairSeed {
          inner: self.inner,
          now: self.now,
          max_keys_per_store: self.max_keys_per_store,
          max_bytes_per_store: self.max_bytes_per_store,
          max_total_keys: self.max_total_keys,
          max_total_bytes: self.max_total_bytes,
          max_possible_entries: self.max_possible_entries,
          running_total_keys: &mut running_total_keys,
          running_total_bytes: &mut running_total_bytes,
          all_canonical: self.all_canonical,
          prev_store: &mut prev_store,
          err_slot: self.err_slot,
        })? {
          if stores.len() >= self.max_stores {
            *self.err_slot = Some(format!("kv snapshot store count ({}) exceeds allowed limit", stores.len() + 1));
            return Err(DeError::custom("kv snapshot store count exceeds limit"));
          }
          stores.push(pair);
        }
        Ok(stores)
      }
    }
    let mut all_canonical = true;
    let mut err_slot: Option<String> = None;
    let mut de = postcard::Deserializer::from_bytes(rest);
    let raw_stores = StoresSeed {
      inner: &self.inner,
      now,
      max_stores,
      max_keys_per_store,
      max_bytes_per_store,
      max_total_keys,
      max_total_bytes,
      max_possible_entries,
      all_canonical: &mut all_canonical,
      err_slot: &mut err_slot,
    }
    .deserialize(&mut de)
    .map_err(|e| {
      if let Some(msg) = err_slot.take() {
        msg
      } else if e == postcard::Error::DeserializeUnexpectedEnd {
        "failed to decode kv snapshot: declared length exceeds allowed limit (unexpected end)".to_owned()
      } else {
        format!("failed to decode kv snapshot: {e}")
      }
    })?;
    let rem = de.finalize().map_err(|e| format!("failed to decode kv snapshot: {e}"))?;
    if !rem.is_empty() {
      return Err(format!("kv snapshot contains {} trailing byte(s)", rem.len()));
    }
    if all_canonical {
      Ok(
        raw_stores
          .into_iter()
          .map(|(n, raw)| match raw {
            StagedEntries::Canonical(v) => (n, v),
            StagedEntries::NonCanonical(v) => (n, v.into_iter().map(|(k, b, _, e)| (k, b, e)).collect()),
          })
          .collect(),
      )
    } else {
      let mut map = std::collections::BTreeMap::<_, FxHashMap<_, _>>::new();
      for (name, raw) in raw_stores {
        match raw {
          StagedEntries::Canonical(v) => {
            let bm = map.entry(name).or_insert_with(|| FxHashMap::with_capacity_and_hasher(v.len().min(max_keys_per_store), Default::default()));
            for (k, b, exp) in v {
              bm.insert(k, (b, exp));
            }
          }
          StagedEntries::NonCanonical(v) => {
            let bm = map.entry(name).or_insert_with(|| FxHashMap::with_capacity_and_hasher(v.len().min(max_keys_per_store), Default::default()));
            for (k, b, ttl, exp) in v {
              if ttl == Some(0) {
                bm.remove(k);
                continue;
              }
              bm.insert(k, (b, exp));
            }
          }
        }
      }
      Ok(map.into_iter().filter(|(_, e)| !e.is_empty()).map(|(n, e)| (n, e.into_iter().map(|(k, (v, exp))| (k, v, exp)).collect())).collect())
    }
  }
  pub fn import_snapshot(&self, bytes: &[u8]) -> Result<usize, String> {
    let mut now = None;
    let staged = self.decode_and_stage_snapshot(bytes, &mut now)?;
    if staged.is_empty() {
      return Ok(0);
    }
    let has_backends = self.inner.has_backends.load(Ordering::Acquire);
    let target_buckets: Vec<Arc<BucketSlot>> = staged.iter().map(|(name, _)| self.inner.get_or_create_bucket(name)).collect();
    let _write_guards: Vec<_> = if has_backends { target_buckets.iter().map(|b| lock(&b.write_mu)).collect() } else { Vec::new() };
    let mut locked_existing: Vec<Option<_>> = target_buckets
      .iter()
      .map(|b| {
        let mut g = write(&b.data);
        self.inner.purge_bucket_lazy(&mut g, &mut now);
        Some(g)
      })
      .collect();
    struct PendingStoreImport {
      backend: Option<Arc<dyn KvBackend>>,
      ops: Vec<KvBatchMutation>,
      added_keys: usize,
      old_bytes: usize,
      new_bytes: usize,
    }
    let (mut total_added_keys, mut total_old_bytes, mut total_new_bytes) = (0usize, 0usize, 0usize);
    let mut per_store_mutations: Vec<PendingStoreImport> = Vec::with_capacity(staged.len());
    for ((store_name, entries), g_opt) in staged.iter().zip(locked_existing.iter()) {
      let Some(g) = g_opt.as_ref() else {
        continue;
      };
      let (mut store_added_keys, mut store_old_bytes, mut store_new_bytes) = (0usize, 0usize, 0usize);
      for (key, val, _) in entries {
        let entry_bytes = key.len().checked_add(val.len()).ok_or_else(|| "kv entry byte size overflow".to_owned())?;
        store_new_bytes = store_new_bytes.checked_add(entry_bytes).ok_or_else(|| "kv store byte size overflow".to_owned())?;
        if let Some(existing) = g.entries.get(*key) {
          store_old_bytes = store_old_bytes.saturating_add(key.len().saturating_add(existing.value.len()));
        } else {
          store_added_keys = store_added_keys.saturating_add(1);
        }
      }
      self.inner.check_store_quota(store_name, g, 0, store_added_keys, store_old_bytes, store_new_bytes)?;
      let backend = if has_backends { self.inner.backend_for(store_name) } else { None };
      let ops = if backend.is_some() {
        let cur = *now.get_or_insert_with(|| self.inner.now());
        let mut next_ver = g.next_version;
        entries
          .iter()
          .map(|(k, v, exp)| {
            next_ver = next_ver.wrapping_add(1);
            KvBatchMutation::Put { key: (*k).to_owned(), value: v.to_vec(), expires_at_unix_ms: self.inner.expires_at_to_unix_ms(cur, *exp), version: next_ver }
          })
          .collect()
      } else {
        Vec::new()
      };
      per_store_mutations.push(PendingStoreImport { backend, ops, added_keys: store_added_keys, old_bytes: store_old_bytes, new_bytes: store_new_bytes });
      total_added_keys = total_added_keys.checked_add(store_added_keys).ok_or_else(|| "kv total key count overflow".to_owned())?;
      total_old_bytes = total_old_bytes.saturating_add(store_old_bytes);
      total_new_bytes = total_new_bytes.checked_add(store_new_bytes).ok_or_else(|| "kv global byte size overflow".to_owned())?;
    }
    if self.inner.try_reserve_global(total_added_keys, total_old_bytes, total_new_bytes).is_err() {
      let other_buckets: Vec<_> = read(&self.inner.stores).snapshot_named().into_iter().filter(|(name, _)| staged.binary_search_by_key(&name.as_str(), |(s, _)| *s).is_err()).collect();
      let cur = *now.get_or_insert_with(|| self.inner.now());
      for (_, bucket) in other_buckets {
        let _ = self.inner.try_purge_bucket(&bucket, cur);
      }
      self.inner.try_reserve_global(total_added_keys, total_old_bytes, total_new_bytes).map_err(KvInner::format_reserve_err)?;
    }
    for (guard, pending) in locked_existing.iter_mut().zip(&per_store_mutations) {
      if pending.backend.is_some() {
        *guard = None;
      }
    }
    let (mut imported, mut displaced) = (0usize, Vec::new());
    let mut compact_targets: Vec<Arc<dyn KvBackend>> = Vec::new();
    let mut remaining_stores = staged.into_iter().zip(target_buckets.iter()).zip(locked_existing).zip(per_store_mutations);
    while let Some(((((store_name, entries), bucket), existing_guard), pending)) = remaining_stores.next() {
      let PendingStoreImport { backend, ops, added_keys: s_add, old_bytes: s_old, new_bytes: s_new } = pending;
      if let Some(ref be) = backend
        && !ops.is_empty()
        && let Err(err) = be.apply_ref(KvMutationRef::Batch { store: store_name, ops: &ops })
      {
        self.inner.rollback_global(s_add, s_old, s_new);
        for (_, rem) in remaining_stores {
          self.inner.rollback_global(rem.added_keys, rem.old_bytes, rem.new_bytes);
        }
        return Err(err);
      }
      let applied_ops = ops;
      {
        let mut g = existing_guard.unwrap_or_else(|| write(&bucket.data));
        if s_add > 0 {
          g.entries.reserve(s_add);
        }
        let count = if !applied_ops.is_empty() {
          g.apply_batch_entries(
            applied_ops.into_iter().zip(entries).filter_map(|(op, (_, _, exp))| match op {
              KvBatchMutation::Put { key, value, .. } => Some((key, Some((value, exp)))),
              KvBatchMutation::Delete { .. } => None,
            }),
            &mut displaced,
          )
        } else {
          g.apply_batch_entries(entries.into_iter().map(|(key, val, exp)| (key, Some((val, exp)))), &mut displaced)
        };
        imported = imported.saturating_add(count);
      }
      if let Some(be) = backend {
        compact_targets.push(be);
      }
    }
    drop((_write_guards, displaced));
    for be in compact_targets {
      self.maybe_auto_compact(Some(&be));
    }
    Ok(imported)
  }
}
