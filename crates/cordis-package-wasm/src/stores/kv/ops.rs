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
      if !needs_purge {
        return self.scan_sorted_keys(&g, &mut now, query);
      }
      Arc::clone(bucket)
    };
    let cur = *now.get_or_insert_with(|| self.inner.now());
    let _ = self.inner.try_purge_bucket(&bucket, cur);
    let g = read(&bucket.data);
    self.scan_sorted_keys(&g, &mut now, query)
  }
  fn scan_sorted_keys(&self, g: &StoreBucket, now: &mut Option<Instant>, query: KeyScanQuery<'_>) -> Result<KvListKeysPageResponse, String> {
    let KeyScanQuery { prefix, cursor, limit, max_bytes, paginated } = query;
    let op = if paginated { "list_keys_page" } else { "list_keys" };
    let all_live = g.expiry_heap.is_empty() || {
      let cur = *now.get_or_insert_with(|| self.inner.now());
      g.expiry_heap.peek().is_none_or(|Reverse((exp, _, _))| *exp > cur)
    };
    let pfx = prefix.filter(|p| !p.is_empty());
    let start_bound = match (cursor, pfx) {
      (Some(c), Some(p)) if c >= p => Bound::Excluded(c),
      (_, Some(p)) => Bound::Included(p),
      (Some(c), None) => Bound::Excluded(c),
      (None, None) => Bound::Unbounded,
    };
    let max_items = limit.map(|l| l as usize);
    let initial_cap = max_items.map_or_else(|| if pfx.is_none() { g.sorted_keys.len().min(1024) } else { 0 }, |l| l.min(g.sorted_keys.len()).min(1024));
    let (mut keys, mut keys_encoded_bytes, mut last_key_frame, mut has_more) = (Vec::with_capacity(initial_cap), 0usize, 0usize, false);
    for k in g.sorted_keys.range::<str, _>((start_bound, Bound::Unbounded)) {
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
    self.scan_keys_inner(store, prefix, None, None, None, false).map(|r| r.keys).unwrap_or_default()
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
      self.inner.get_or_create_bucket(&store)
    } else {
      let Some(b) = self.inner.get_bucket(&store) else {
        return Ok(());
      };
      b
    };
    let backend = self.inner.backend_for(&store);
    let _wguard = backend.as_ref().map(|_| lock(&bucket.write_mu));
    let mut effective_slot = Some(resolved);
    let plan = self.inner.retry_in_bucket_lazy(&bucket, &mut now, |g| {
      let delta = self.inner.reserve_batch_deltas(&store, g, effective_slot.as_deref().unwrap_or(&[]))?;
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
        let ops = if ops.is_empty() {
          ops
        } else {
          let mutation = KvMutation::Batch { store: store.clone(), ops };
          if let Err(err) = be.apply(&mutation) {
            self.inner.rollback_global(delta.net_add_keys, delta.old_bytes, delta.new_bytes);
            return Err(err);
          }
          let KvMutation::Batch { ops, .. } = mutation else {
            unreachable!("set_many always constructs KvMutation::Batch");
          };
          ops
        };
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
    self.maybe_auto_compact(backend.as_ref(), &store);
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
    let _wguard = backend.as_ref().map(|_| lock(&bucket.write_mu));
    let (rk, rb, ops) = {
      let mut g = write(&bucket.data);
      let (rk, rb) = if !g.expiry_heap.is_empty() { g.purge_expired(self.inner.now()) } else { (0, 0) };
      let ops = if backend.is_some() {
        let mut seen = BTreeSet::new();
        keys.iter().filter(|k| g.entries.contains_key(k.as_str()) && seen.insert(k.as_str())).map(|k| KvBatchMutation::Delete { key: k.clone() }).collect()
      } else {
        Vec::new()
      };
      (rk, rb, ops)
    };
    if rk > 0 || rb > 0 {
      self.inner.apply_purged(rk, rb);
    }
    if let Some(ref be) = backend
      && !ops.is_empty()
    {
      be.apply(&KvMutation::Batch { store: store.to_owned(), ops })?;
    }
    let (deleted_count, deleted_bytes, displaced) = {
      let mut g = write(&bucket.data);
      let (mut deleted_count, mut deleted_bytes) = (0usize, 0usize);
      let (mut displaced, mut touched_ttl) = (Vec::new(), false);
      for key in keys {
        if let Some((entry_bytes, old)) = g.remove_entry(key.as_str(), false) {
          if old.expires_at.is_some() {
            touched_ttl = true;
          }
          deleted_count = deleted_count.saturating_add(1);
          deleted_bytes = deleted_bytes.saturating_add(entry_bytes);
          displaced.push(old);
        }
      }
      if touched_ttl {
        g.maybe_compact_expiry_heap();
      }
      (deleted_count, deleted_bytes, displaced)
    };
    drop(_wguard);
    drop(displaced);
    self.inner.apply_purged(deleted_count, deleted_bytes);
    if deleted_count > 0 {
      self.maybe_auto_compact(backend.as_ref(), store);
    }
    Ok(u32::try_from(deleted_count).unwrap_or(u32::MAX))
  }
  pub fn export_snapshot(&self) -> Result<Vec<u8>, String> {
    struct RawBytes<'a>(&'a [u8]);
    impl serde::Serialize for RawBytes<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
      }
    }
    fn push_entry<'a>(scratch: &mut Vec<(&'a str, RawBytes<'a>, Option<u64>)>, cur: Option<Instant>, key: &'a str, entry: &'a KvEntry) {
      let ttl = match (cur, entry.expires_at) {
        (Some(t), Some(exp)) => {
          if exp <= t {
            return;
          }
          Some(u64::try_from(exp.saturating_duration_since(t).as_millis()).unwrap_or(MAX_DURATION_MS).clamp(1, MAX_DURATION_MS))
        }
        _ => None,
      };
      scratch.push((key, RawBytes(entry.value.as_ref()), ttl));
    }
    let mut now: Option<Instant> = None;
    let mut named_buckets = read(&self.inner.stores).snapshot_named();
    named_buckets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    let mut out = Vec::with_capacity(self.inner.total_bytes.load(Ordering::Acquire).min(256 * 1024).saturating_add(64));
    out.extend_from_slice(&[KV_SNAPSHOT_VERSION, 0]);
    let mut non_empty_stores = 0usize;
    for (name, bucket) in named_buckets {
      let g = read(&bucket.data);
      if g.entries.is_empty() {
        continue;
      }
      let mut scratch = Vec::with_capacity(g.entries.len());
      let cur = (g.live_ttl_entries > 0).then(|| *now.get_or_insert_with(|| self.inner.now()));
      for key in &g.sorted_keys {
        if let Some(entry) = g.entries.get(key) {
          push_entry(&mut scratch, cur, key.as_ref(), entry);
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
    const MAX_SNAPSHOT_STORE_NAME_BYTES: usize = 1024;
    let (max_keys_per_store, max_total_keys, max_total_bytes) =
      (self.inner.max_keys_per_store.load(Ordering::Acquire), self.inner.max_total_keys.load(Ordering::Acquire), self.inner.max_total_bytes.load(Ordering::Acquire));
    let max_stores = max_total_keys.saturating_add(64);
    let max_snapshot_bytes = max_total_bytes.saturating_add(max_total_keys.saturating_mul(64)).saturating_add(max_stores.saturating_mul(MAX_SNAPSHOT_STORE_NAME_BYTES + 16)).saturating_add(4096);
    if bytes.len() > max_snapshot_bytes {
      return Err(format!("kv snapshot size ({} bytes) exceeds maximum allowed ({max_snapshot_bytes} bytes)", bytes.len()));
    }
    let (&version, _) = bytes.split_first().ok_or_else(|| "failed to decode kv snapshot: unexpected end".to_owned())?;
    if version != KV_SNAPSHOT_VERSION {
      return Err(format!("unsupported kv snapshot version {version} (expected {KV_SNAPSHOT_VERSION})"));
    }
    type WireEntry<'a> = (&'a str, &'a [u8], Option<u64>);
    #[derive(serde::Deserialize)]
    struct SnapshotWire<'a> {
      _version: u8,
      #[serde(borrow)]
      stores: Vec<(&'a str, Vec<WireEntry<'a>>)>,
    }
    let (wire, rest): (SnapshotWire<'_>, &[u8]) = postcard::take_from_bytes(bytes).map_err(|e| match e {
      postcard::Error::DeserializeUnexpectedEnd => "failed to decode kv snapshot: declared length exceeds allowed limit (unexpected end)".to_owned(),
      other => format!("failed to decode kv snapshot: {other}"),
    })?;
    if !rest.is_empty() {
      return Err(format!("kv snapshot contains {} trailing byte(s)", rest.len()));
    }
    if wire.stores.len() > max_stores {
      return Err(format!("kv snapshot store count ({}) exceeds allowed limit", wire.stores.len()));
    }
    let (mut all_canonical, mut prev_store) = (true, None::<&str>);
    for (name, entries) in &wire.stores {
      if name.len() > MAX_SNAPSHOT_STORE_NAME_BYTES {
        return Err(format!("kv snapshot store name length ({}) exceeds allowed limit", name.len()));
      }
      if entries.is_empty() {
        all_canonical = false;
        continue;
      }
      if prev_store.is_some_and(|p| p >= *name) {
        all_canonical = false;
      }
      prev_store = Some(name);
      let mut prev_key: Option<&str> = None;
      for &(key, _, ttl_ms) in entries {
        if let Some(ms) = ttl_ms
          && ms > MAX_DURATION_MS
        {
          return Err(format!("kv ttl_ms ({ms}) exceeds maximum allowed ({MAX_DURATION_MS}ms)"));
        }
        if ttl_ms == Some(0) || prev_key.is_some_and(|p| p >= key) {
          all_canonical = false;
        }
        prev_key = Some(key);
      }
    }
    if all_canonical {
      wire.stores.into_iter().map(|(n, raw)| Ok((n, raw.into_iter().map(|(k, v, ttl)| Ok((k, v, self.inner.resolve_expires_at_lazy(now, ttl)?))).collect::<Result<Vec<_>, String>>()?))).collect()
    } else {
      let mut map = std::collections::BTreeMap::<_, FxHashMap<_, _>>::new();
      for (name, raw) in wire.stores {
        let bm = map.entry(name).or_insert_with(|| FxHashMap::with_capacity_and_hasher(raw.len().min(max_keys_per_store), Default::default()));
        for (k, v, ttl) in raw {
          if ttl == Some(0) {
            continue;
          }
          bm.insert(k, (v, self.inner.resolve_expires_at_lazy(now, ttl)?));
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
    let mut compact_targets: Vec<(String, Arc<dyn KvBackend>)> = Vec::new();
    let mut remaining_stores = staged.into_iter().zip(target_buckets.iter()).zip(locked_existing).zip(per_store_mutations);
    while let Some(((((store_name, entries), bucket), existing_guard), pending)) = remaining_stores.next() {
      let PendingStoreImport { backend, ops, added_keys: s_add, old_bytes: s_old, new_bytes: s_new } = pending;
      let applied_ops = if let Some(ref be) = backend
        && !ops.is_empty()
      {
        let mutation = KvMutation::Batch { store: store_name.to_owned(), ops };
        if let Err(err) = be.apply(&mutation) {
          self.inner.rollback_global(s_add, s_old, s_new);
          for (_, rem) in remaining_stores {
            self.inner.rollback_global(rem.added_keys, rem.old_bytes, rem.new_bytes);
          }
          return Err(err);
        }
        let KvMutation::Batch { ops, .. } = mutation else {
          unreachable!("import_snapshot always constructs KvMutation::Batch");
        };
        ops
      } else {
        ops
      };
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
        compact_targets.push((store_name.to_owned(), be));
      }
    }
    drop((_write_guards, displaced));
    for (store_name, be) in compact_targets {
      self.maybe_auto_compact(Some(&be), &store_name);
    }
    Ok(imported)
  }
}
