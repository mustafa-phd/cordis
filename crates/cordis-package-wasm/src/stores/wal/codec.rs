use crate::stores::{KvBatchMutation, KvLoadedEntry, KvLoadedState, KvMutation};
use cordis_integrity::fxhash::FxHashMap;

pub(super) const KV_WAL_MAGIC: &[u8; 8] = b"CKVWAL01";
pub(super) const KV_WAL_FRAME_MUTATION: u8 = 1;
pub(super) const KV_WAL_FRAME_SNAPSHOT: u8 = 2;
pub(super) const KV_WAL_FRAME_SNAPSHOT_CHUNK: u8 = 3;
pub(super) const KV_WAL_FRAME_HDR_LEN: usize = 1 + 4 + 32;
pub(super) const KV_WAL_SNAPSHOT_CHUNK_META_LEN: usize = 8;
pub(super) const MAX_WAL_FRAME_BYTES: usize = 64 * 1024 * 1024;
const WAL_SNAPSHOT_CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;

pub(super) enum FrameBatch {
  One(Vec<u8>),
  Many(Vec<Vec<u8>>),
}

impl FrameBatch {
  pub(super) fn as_slice(&self) -> &[Vec<u8>] {
    match self {
      Self::One(f) => std::slice::from_ref(f),
      Self::Many(v) => v.as_slice(),
    }
  }
  pub(super) fn push_into(self, dst: &mut Vec<Vec<u8>>) {
    match self {
      Self::One(f) => dst.push(f),
      Self::Many(v) => dst.extend(v),
    }
  }
}

pub(super) fn write_all_frames(file: &mut std::fs::File, frames: &[Vec<u8>]) -> std::io::Result<()> {
  use std::io::{IoSlice, Write};
  if let [single] = frames {
    return file.write_all(single);
  }
  const MAX_IOV: usize = 64;
  let (mut idx, mut off) = (0usize, 0usize);
  while idx < frames.len() {
    let end = (idx + MAX_IOV).min(frames.len());
    let count = end - idx;
    let mut slices = [IoSlice::new(&[]); MAX_IOV];
    slices[0] = IoSlice::new(&frames[idx][off..]);
    for (i, frame) in frames[idx + 1..end].iter().enumerate() {
      slices[i + 1] = IoSlice::new(frame);
    }
    let n = match file.write_vectored(&slices[..count]) {
      Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "failed to write WAL batch")),
      Ok(n) => n,
      Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
      Err(e) => return Err(e),
    };
    let mut rem = n;
    while rem > 0 && idx < frames.len() {
      let avail = frames[idx].len() - off;
      if rem < avail {
        off += rem;
        rem = 0;
      } else {
        rem -= avail;
        idx += 1;
        off = 0;
      }
    }
  }
  Ok(())
}

pub(super) fn frame_checksum(frame_type: u8, len_le: [u8; 4], payload: &[u8]) -> [u8; 32] {
  let mut hasher = cordis_integrity::Blake3Hasher::new();
  hasher.update(&[frame_type]);
  hasher.update(&len_le);
  hasher.update(payload);
  *hasher.finalize().as_bytes()
}

pub(super) fn encode_frame_buf<T: serde::Serialize + ?Sized>(frame_type: u8, value: &T, prefix: &[u8], est_payload: usize) -> Result<Vec<u8>, String> {
  let hdr_plus_prefix = KV_WAL_FRAME_HDR_LEN.saturating_add(prefix.len());
  let max_total = KV_WAL_FRAME_HDR_LEN.saturating_add(MAX_WAL_FRAME_BYTES);
  let mut buf = Vec::with_capacity(hdr_plus_prefix.saturating_add(est_payload).min(max_total));
  buf.resize(KV_WAL_FRAME_HDR_LEN, 0);
  buf.extend_from_slice(prefix);
  let mut tmp = cordis_integrity::codec::StackOrVecBuf::<0>::Heap(buf);
  let mut overflow = None;
  postcard::serialize_with_flavor(value, cordis_integrity::codec::StackOrVecFlavor::new(&mut tmp, max_total, &mut overflow)).map_err(|err| {
    if let (postcard::Error::SerializeBufferFull, Some(actual)) = (&err, overflow) {
      let payload_bytes = actual.saturating_sub(KV_WAL_FRAME_HDR_LEN);
      format!("KV WAL frame payload ({payload_bytes} bytes) exceeds maximum allowed ({MAX_WAL_FRAME_BYTES} bytes)")
    } else {
      format!("failed to encode KV WAL frame: {err}")
    }
  })?;
  let mut out = tmp.into_vec();
  let payload = &out[KV_WAL_FRAME_HDR_LEN..];
  let len = u32::try_from(payload.len()).map_err(|_| "KV WAL frame exceeds u32 maximum".to_owned())?;
  let len_le = len.to_le_bytes();
  let checksum = frame_checksum(frame_type, len_le, payload);
  out[0] = frame_type;
  out[1..5].copy_from_slice(&len_le);
  out[5..KV_WAL_FRAME_HDR_LEN].copy_from_slice(&checksum);
  Ok(out)
}

pub(super) fn encode_snapshot_frames(loaded_state: &KvLoadedState) -> Result<Vec<Vec<u8>>, String> {
  #[derive(serde::Serialize)]
  struct KvLoadedStateRef<'a> {
    entries: &'a [KvLoadedEntry],
    store_versions: &'a [(String, u64)],
  }
  let mut ranges: Vec<(usize, usize)> = Vec::new();
  let mut idx = 0usize;
  let total = loaded_state.entries.len();
  loop {
    let start = idx;
    let mut est_bytes = if ranges.is_empty() { loaded_state.store_versions.iter().map(|(s, _)| s.len().saturating_add(16)).sum::<usize>() } else { 0 };
    while idx < total {
      let entry = &loaded_state.entries[idx];
      let entry_est = entry.store.len().saturating_add(entry.key.len()).saturating_add(entry.value.len()).saturating_add(32);
      if idx > start && est_bytes.saturating_add(entry_est) > WAL_SNAPSHOT_CHUNK_TARGET_BYTES {
        break;
      }
      est_bytes = est_bytes.saturating_add(entry_est);
      idx += 1;
    }
    ranges.push((start, idx));
    if idx >= total {
      break;
    }
  }
  if ranges.len() == 1 {
    let (start, end) = ranges[0];
    let chunk_state = KvLoadedStateRef { entries: &loaded_state.entries[start..end], store_versions: &loaded_state.store_versions };
    return Ok(vec![encode_frame_buf(KV_WAL_FRAME_SNAPSHOT, &chunk_state, &[], 512)?]);
  }
  let total_chunks = u32::try_from(ranges.len()).map_err(|_| "KV WAL snapshot chunk count exceeds u32 maximum".to_owned())?;
  let mut frames = Vec::with_capacity(ranges.len());
  for (chunk_idx, (start, end)) in ranges.into_iter().enumerate() {
    let chunk_idx_u32 = u32::try_from(chunk_idx).map_err(|_| "KV WAL snapshot chunk index exceeds u32 maximum".to_owned())?;
    let chunk_state = KvLoadedStateRef { entries: &loaded_state.entries[start..end], store_versions: if chunk_idx == 0 { &loaded_state.store_versions } else { &[] } };
    let mut meta = [0u8; KV_WAL_SNAPSHOT_CHUNK_META_LEN];
    meta[..4].copy_from_slice(&chunk_idx_u32.to_le_bytes());
    meta[4..8].copy_from_slice(&total_chunks.to_le_bytes());
    frames.push(encode_frame_buf(KV_WAL_FRAME_SNAPSHOT_CHUNK, &chunk_state, &meta, WAL_SNAPSHOT_CHUNK_TARGET_BYTES)?);
  }
  Ok(frames)
}

pub(super) fn decode_snapshot_payload(payload: &[u8]) -> Result<KvLoadedState, String> {
  if let Ok(state) = cordis_integrity::decode_postcard_with_limits::<KvLoadedState>(payload, MAX_WAL_FRAME_BYTES, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH) {
    return Ok(state);
  }
  if let Ok((_legacy_snap, state)) = cordis_integrity::decode_postcard_with_limits::<(Vec<u8>, KvLoadedState)>(payload, MAX_WAL_FRAME_BYTES, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_DEPTH) {
    return Ok(state);
  }
  Err("invalid KV WAL snapshot payload".to_owned())
}

type ReplayEntry = (Vec<u8>, Option<u64>, u64);
type ReplayBucket = FxHashMap<String, ReplayEntry>;

#[derive(Default)]
pub(super) struct ReplayState {
  stores: FxHashMap<String, ReplayBucket>,
  store_versions: FxHashMap<String, u64>,
}

impl ReplayState {
  fn bump_store_version(&mut self, store: &str, version: u64) {
    if let Some(slot) = self.store_versions.get_mut(store) {
      if version > *slot {
        *slot = version;
      }
    } else {
      self.store_versions.insert(store.to_owned(), version);
    }
  }

  fn store_map_mut(&mut self, store: String) -> &mut ReplayBucket {
    self.stores.entry(store).or_default()
  }

  pub(super) fn merge_loaded_state(&mut self, state: KvLoadedState, reset: bool) {
    if reset {
      self.stores.clear();
      self.store_versions.clear();
    }
    for (s, v) in state.store_versions {
      self.bump_store_version(&s, v);
    }
    for e in state.entries {
      let bucket = if let Some(b) = self.stores.get_mut(&e.store) { b } else { self.store_map_mut(e.store) };
      bucket.insert(e.key, (e.value, e.expires_at_unix_ms, e.version));
    }
  }

  pub(super) fn apply_mutation(&mut self, mutation: KvMutation) {
    match mutation {
      KvMutation::Put { store, key, value, expires_at_unix_ms, version } => {
        self.bump_store_version(&store, version);
        let bucket = if let Some(b) = self.stores.get_mut(&store) { b } else { self.store_map_mut(store) };
        bucket.insert(key, (value, expires_at_unix_ms, version));
      }
      KvMutation::Delete { store, key, next_version } => {
        if let Some(v) = next_version {
          self.bump_store_version(&store, v);
        }
        if let Some(bucket) = self.stores.get_mut(&store) {
          bucket.remove(&key);
        }
      }
      KvMutation::Batch { store, ops } => {
        let mut max_ver = self.store_versions.get(&store).copied().unwrap_or(0);
        let mut had_put = false;
        let bucket = if let Some(b) = self.stores.get_mut(&store) { b } else { self.stores.entry(store.clone()).or_default() };
        for op in ops {
          match op {
            KvBatchMutation::Put { key, value, expires_at_unix_ms, version } => {
              max_ver = max_ver.max(version);
              had_put = true;
              bucket.insert(key, (value, expires_at_unix_ms, version));
            }
            KvBatchMutation::Delete { key } => {
              bucket.remove(&key);
            }
          }
        }
        if had_put {
          self.bump_store_version(&store, max_ver);
        } else {
          self.store_versions.entry(store).or_insert(0);
        }
      }
    }
  }

  pub(super) fn into_loaded_state(self) -> KvLoadedState {
    let total_entries: usize = self.stores.values().map(FxHashMap::len).sum();
    let mut entries = Vec::with_capacity(total_entries);
    for (store, map) in self.stores {
      let mut store_opt = Some(store);
      let mut rem = map.len();
      for (key, (value, expires_at_unix_ms, version)) in map {
        rem -= 1;
        let store_name = if rem == 0 { store_opt.take().unwrap_or_default() } else { store_opt.as_deref().unwrap_or_default().to_owned() };
        entries.push(KvLoadedEntry { store: store_name, key, value, expires_at_unix_ms, version });
      }
    }
    KvLoadedState { entries, store_versions: self.store_versions.into_iter().collect() }
  }
}
