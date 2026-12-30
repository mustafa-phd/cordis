use super::{
  dispatch::EventBus,
  store::{HookEntry, HookSlot, TopicBucket, TopicBuckets, bump_even_version},
  types::{EVENT_SHARDS, MAX_WILD_CACHE_PER_SHARD, MAX_WILDCARD_MULTI_SEGMENTS, MAX_WILDCARD_PATTERN_BYTES, MAX_WILDCARD_SEGMENTS, WILD_PREFIX_SHARDS},
};
use crate::utils::{
  CachePadded, CoreError, DirtyKeys, EffectLabel, FastMap, SingleOrMap, hash_str_const,
  lock::{lock, read, write},
};
use arc_swap::ArcSwapOption;
use std::{
  hash::Hash,
  sync::{
    Arc, LazyLock, Mutex, RwLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
  },
};

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum WildcardSeg {
  Literal(Arc<str>),
  Single,
  Multi,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum WildcardKey {
  CatchAll,
  SingleAny,
  Delimited { delim: u8, segments: Arc<[WildcardSeg]>, pattern: Arc<str> },
}
impl WildcardKey {
  pub(super) fn as_str(&self) -> &str {
    match self {
      Self::CatchAll => "**",
      Self::SingleAny => "*",
      Self::Delimited { pattern, .. } => pattern,
    }
  }
  pub(super) fn effect_label(&self) -> EffectLabel {
    match self {
      Self::CatchAll => EffectLabel::Borrowed("**"),
      Self::SingleAny => EffectLabel::Borrowed("*"),
      Self::Delimited { pattern, .. } => EffectLabel::Shared(Arc::clone(pattern)),
    }
  }
  pub(super) fn matches_event(&self, name: &str) -> bool {
    match self {
      Self::CatchAll => true,
      Self::SingleAny => !name.is_empty() && !name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')),
      Self::Delimited { delim, segments, .. } => matches_delimited(*delim, segments, name),
    }
  }
}

#[inline]
pub(super) fn next_delim_seg(bytes: &[u8], delim: u8, pos: usize) -> Option<(&[u8], usize)> {
  if pos == usize::MAX {
    return None;
  }
  let mut end = pos;
  while end < bytes.len() && bytes[end] != delim {
    end += 1;
  }
  let next = if end < bytes.len() { end + 1 } else { usize::MAX };
  Some((&bytes[pos..end], next))
}

pub(super) fn matches_delimited(delim: u8, segments: &[WildcardSeg], name: &str) -> bool {
  let bytes = name.as_bytes();
  if bytes.is_empty() {
    return false;
  }
  let (mut has_any_delim, mut has_my_delim) = (false, false);
  for &b in bytes {
    if b == delim {
      has_my_delim = true;
      break;
    }
    if matches!(b, b'.' | b'/' | b':') {
      has_any_delim = true;
    }
  }
  if has_any_delim && !has_my_delim {
    return false;
  }
  let (mut pos, mut si, mut star) = (0usize, 0usize, None::<(usize, usize)>);
  if !segments.iter().any(|s| matches!(s, WildcardSeg::Multi)) {
    for seg in segments {
      let Some((part, next_pos)) = next_delim_seg(bytes, delim, pos) else { return false };
      if part.is_empty() || matches!(seg, WildcardSeg::Literal(l) if l.as_bytes() != part) {
        return false;
      }
      pos = next_pos;
    }
    return pos == usize::MAX;
  }
  while let Some((part, next_pos)) = next_delim_seg(bytes, delim, pos) {
    match segments.get(si) {
      Some(WildcardSeg::Multi) => (star, si) = (Some((si, pos)), si + 1),
      Some(WildcardSeg::Single) if !part.is_empty() => (pos, si) = (next_pos, si + 1),
      Some(WildcardSeg::Literal(lit)) if !part.is_empty() && lit.as_bytes() == part => (pos, si) = (next_pos, si + 1),
      _ => {
        let Some((msi, mpos)) = star else { return false };
        let Some((_, mnext)) = next_delim_seg(bytes, delim, mpos) else { return false };
        (star, pos, si) = (Some((msi, mnext)), mnext, msi + 1);
      }
    }
  }
  segments[si..].iter().all(|s| matches!(s, WildcardSeg::Multi))
}

pub(super) fn parse_wildcard_pattern(pattern: &str) -> Result<WildcardKey, CoreError> {
  match pattern {
    "**" => return Ok(WildcardKey::CatchAll),
    "*" => return Ok(WildcardKey::SingleAny),
    _ => {}
  }
  let (invalid, mut delim) = (|| CoreError::custom(format!("invalid wildcard pattern \"{pattern}\"")), None);
  if pattern.is_empty() || pattern.len() > MAX_WILDCARD_PATTERN_BYTES || pattern.bytes().filter(|b| matches!(b, b'.' | b'/' | b':')).any(|b| *delim.get_or_insert(b) != b) {
    return Err(invalid());
  }
  let (d, mut segments, mut has_wild, mut multi_count, mut collapsed) = (delim.ok_or_else(invalid)?, Vec::new(), false, 0usize, false);
  let ch = d as char;
  for raw in pattern.split(ch) {
    match raw {
      "" => return Err(invalid()),
      "*" => (has_wild, _) = (true, segments.push(WildcardSeg::Single)),
      "**" if matches!(segments.last(), Some(WildcardSeg::Multi)) => (has_wild, collapsed) = (true, true),
      "**" if multi_count < MAX_WILDCARD_MULTI_SEGMENTS => (has_wild, multi_count, _) = (true, multi_count + 1, segments.push(WildcardSeg::Multi)),
      s if s.contains('*') => return Err(invalid()),
      s => segments.push(WildcardSeg::Literal(Arc::from(s))),
    }
    if segments.len() > MAX_WILDCARD_SEGMENTS {
      return Err(invalid());
    }
  }
  if !has_wild {
    return Err(invalid());
  }
  let canonical: Arc<str> = if !collapsed {
    Arc::from(pattern)
  } else if matches!(segments.as_slice(), [WildcardSeg::Multi]) {
    Arc::from(format!("**{ch}**"))
  } else {
    Arc::from(
      segments
        .iter()
        .map(|s| match s {
          WildcardSeg::Literal(l) => l.as_ref(),
          WildcardSeg::Single => "*",
          WildcardSeg::Multi => "**",
        })
        .collect::<Vec<_>>()
        .join(&ch.to_string()),
    )
  };
  Ok(WildcardKey::Delimited { delim: d, segments: Arc::from(segments), pattern: canonical })
}

pub(super) const DELIMS: [u8; 3] = *b"./:";
pub(super) const fn delim_idx(delim: u8) -> usize {
  match delim {
    b'.' => 0,
    b'/' => 1,
    _ => 2,
  }
}
pub(super) const fn wild_seg_shard(delim: u8, h: u64) -> usize {
  let mixed = (h ^ (delim as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0x517c_c1b7_2722_0a95);
  ((mixed ^ (mixed >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

pub(super) type WildPat = (u8, Arc<[WildcardSeg]>, Arc<str>, Arc<[Arc<HookEntry>]>);
pub(super) type WildSegMap = FastMap<Arc<str>, Arc<[WildPat]>>;
pub(super) struct WildSlice(pub(super) Arc<[Arc<HookEntry>]>);

pub(super) enum WildIndexKind {
  Prefix(usize, Arc<str>),
  Other(usize),
}
pub(super) fn classify_wild(delim: u8, segments: &[WildcardSeg]) -> WildIndexKind {
  if let Some(WildcardSeg::Literal(l)) = segments.first() { WildIndexKind::Prefix(wild_seg_shard(delim, hash_str_const(l)), Arc::clone(l)) } else { WildIndexKind::Other(delim_idx(delim)) }
}

#[inline]
pub(super) fn visit_wild_pats(pats: &[WildPat], delim: u8, name: &str, f: &mut impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) -> bool {
  pats.iter().any(|p| p.0 == delim && !p.3.is_empty() && matches_delimited(p.0, &p.1, name) && f(p.1.len(), &p.2, &p.3))
}
pub(super) fn upsert_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
  if let Some(p) = vec.iter_mut().find(|p| p.0 == delim && p.1.as_ref() == segments.as_ref()) {
    p.3 = entries;
    false
  } else {
    vec.push((delim, Arc::clone(segments), Arc::clone(pattern), entries));
    true
  }
}
pub(super) fn remove_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &[WildcardSeg]) -> bool {
  if let Some(pos) = vec.iter().position(|p| p.0 == delim && p.1.as_ref() == segments) {
    vec.swap_remove(pos);
    true
  } else {
    false
  }
}
pub(super) fn update_seg_map<K: Eq + Hash>(
  map: &mut FastMap<K, Arc<[WildPat]>>, key: K, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Option<Arc<[Arc<HookEntry>]>>,
) -> isize {
  match entries {
    Some(es) => {
      let mut vec = map.get(&key).map(|s| s.to_vec()).unwrap_or_else(|| Vec::with_capacity(1));
      let added = upsert_wild_pat(&mut vec, delim, segments, pattern, es);
      map.insert(key, Arc::from(vec));
      isize::from(added)
    }
    None => {
      let Some(cur) = map.get(&key) else { return 0 };
      let mut vec = cur.to_vec();
      if !remove_wild_pat(&mut vec, delim, segments) {
        return 0;
      }
      if vec.is_empty() {
        map.remove(&key);
      } else {
        map.insert(key, Arc::from(vec));
      }
      -1
    }
  }
}

pub(super) type WildHooks = Arc<[Arc<HookEntry>]>;

pub(super) struct WildResolveShard {
  pub(crate) epoch: u64,
  pub(crate) entries: FastMap<Arc<str>, Option<WildHooks>>,
}

pub(super) struct WildCacheShard {
  pub(crate) inner: RwLock<WildResolveShard>,
}
impl Default for WildCacheShard {
  fn default() -> Self {
    Self { inner: RwLock::new(WildResolveShard { epoch: 0, entries: FastMap::default() }) }
  }
}

pub(super) struct WildIndexState {
  pub(crate) prefix: [Arc<WildSegMap>; WILD_PREFIX_SHARDS],
  pub(crate) other: [Vec<WildPat>; 3],
}
impl Default for WildIndexState {
  fn default() -> Self {
    Self { prefix: std::array::from_fn(|_| Arc::new(FastMap::default())), other: std::array::from_fn(|_| Vec::new()) }
  }
}

pub(super) struct WildcardState {
  pub(crate) buckets: SingleOrMap<WildcardKey, TopicBucket>,
  pub(crate) dirty_keys: DirtyKeys<WildcardKey>,
  pub(crate) prefix_mask: u64,
  pub(crate) other_mask: u8,
  pub(crate) pattern_count: usize,
  pub(crate) index: Option<Box<WildIndexState>>,
}
#[derive(Default)]
pub(super) struct WildDrops(pub(super) Vec<Arc<WildSlice>>, pub(super) Vec<Arc<WildSegMap>>, pub(super) Vec<Arc<Arc<[WildPat]>>>);

#[repr(align(64))]
pub(super) struct WildcardRegistry {
  pub(crate) counts: [CachePadded<AtomicUsize>; 2],
  pub(crate) epochs: [CachePadded<AtomicU64>; 2],
  pub(crate) cache_mask: [AtomicU64; 2],
  pub(crate) locks: [Mutex<()>; 2],
  pub(crate) version: AtomicU64,
  pub(crate) pattern_count: AtomicUsize,
  pub(crate) other_mask: std::sync::atomic::AtomicU8,
  pub(crate) catch_all: ArcSwapOption<WildSlice>,
  pub(crate) single_any: ArcSwapOption<WildSlice>,
  pub(crate) prefix_maps: [ArcSwapOption<WildSegMap>; WILD_PREFIX_SHARDS],
  pub(crate) other_pats: [ArcSwapOption<Arc<[WildPat]>>; 3],
  pub(crate) state: Mutex<WildcardState>,
  pub(crate) resolve_cache: [[WildCacheShard; EVENT_SHARDS]; 2],
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self {
      counts: [CachePadded(AtomicUsize::new(0)), CachePadded(AtomicUsize::new(0))],
      epochs: [CachePadded(AtomicU64::new(1)), CachePadded(AtomicU64::new(1))],
      cache_mask: Default::default(),
      locks: Default::default(),
      version: AtomicU64::new(0),
      pattern_count: AtomicUsize::new(0),
      other_mask: std::sync::atomic::AtomicU8::new(0),
      catch_all: ArcSwapOption::empty(),
      single_any: ArcSwapOption::empty(),
      prefix_maps: std::array::from_fn(|_| ArcSwapOption::empty()),
      other_pats: std::array::from_fn(|_| ArcSwapOption::empty()),
      state: Mutex::new(WildcardState { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default(), prefix_mask: 0, other_mask: 0, pattern_count: 0, index: None }),
      resolve_cache: [std::array::from_fn(|_| WildCacheShard::default()), std::array::from_fn(|_| WildCacheShard::default())],
    }
  }
}
impl WildcardRegistry {
  impl_ctx_fwd!(priv:
    has_any_for(sync_only: bool) -> bool => |s| s.counts[0].load(Ordering::Acquire) > 0 || (!sync_only && s.counts[1].load(Ordering::Acquire) > 0);
    bump_epochs(bump_sync: bool, bump_all: bool) -> () => |s| { bump_sync.then(|| s.epochs[0].fetch_add(1, Ordering::AcqRel)); bump_all.then(|| s.epochs[1].fetch_add(1, Ordering::AcqRel)); };
    mark_clean_version() -> () => |s| bump_even_version(&s.version, !0, 0);
    mark_dirty() -> () => |s| { ((s.version.load(Ordering::Relaxed) & 1) == 0).then(|| s.version.fetch_or(1, Ordering::Release)); };
    ensure_clean() -> () => |s| { ((s.version.load(Ordering::Acquire) & 1) != 0).then(|| s.flush_dirty()); };
    finish_remove(has_sync: bool) -> () => |s| { s.bump_epochs(has_sync, true); s.clear_resolve_cache(has_sync, true); };
  );
  #[inline(always)]
  pub(super) fn epoch_for(&self, sync_only: bool) -> u64 {
    self.epochs[usize::from(!sync_only)].load(Ordering::Acquire)
  }
  pub(super) fn clear_resolve_cache(&self, clear_sync: bool, clear_all: bool) {
    for mode in [clear_sync.then_some(0), clear_all.then_some(1)].into_iter().flatten() {
      let mut mask = self.cache_mask[mode].swap(0, Ordering::AcqRel);
      while mask != 0 {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let mut shard = write(&self.resolve_cache[mode][i].inner);
        shard.entries.clear();
        shard.epoch = 0;
      }
    }
  }
  pub(super) fn bucket(&self, wk: &WildcardKey) -> Option<Arc<[Arc<HookEntry>]>> {
    self.ensure_clean();
    match wk {
      WildcardKey::CatchAll => self.catch_all.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::SingleAny => self.single_any.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::Delimited { delim, segments, .. } => {
        let find_in = |pats: &[WildPat]| pats.iter().find(|p| p.0 == *delim && p.1.as_ref() == segments.as_ref()).map(|p| Arc::clone(&p.3));
        match classify_wild(*delim, segments) {
          WildIndexKind::Prefix(si, ref lit) => self.prefix_maps[si].load().as_deref().and_then(|m| m.get(lit.as_ref())).and_then(|v| find_in(v)),
          WildIndexKind::Other(di) => self.other_pats[di].load().as_deref().and_then(|v| find_in(v)),
        }
      }
    }
  }
  pub(super) fn visit_all(&self, mut f: impl FnMut(&str, &[Arc<HookEntry>]) -> bool) -> bool {
    self.ensure_clean();
    if self.catch_all.load().as_deref().is_some_and(|w| !w.0.is_empty() && f("**", &w.0)) || self.single_any.load().as_deref().is_some_and(|w| !w.0.is_empty() && f("*", &w.0)) {
      return true;
    }
    if self.pattern_count.load(Ordering::Acquire) == 0 {
      return false;
    }
    if self.prefix_maps.iter().any(|slot| slot.load().as_deref().is_some_and(|m| m.values().any(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3))))) {
      return true;
    }
    self.other_pats.iter().any(|slot| slot.load().as_deref().is_some_and(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3))))
  }
  pub(super) fn visit_matching(&self, name: &str, mut f: impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) {
    static CATCH_ALL_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("**"));
    static SINGLE_ANY_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("*"));
    self.ensure_clean();
    if self.catch_all.load().as_deref().is_some_and(|w| !w.0.is_empty() && f(0, &CATCH_ALL_PAT, &w.0)) {
      return;
    }
    let pat_count = self.pattern_count.load(Ordering::Acquire);
    let single = self.single_any.load();
    if single.is_none() && pat_count == 0 {
      return;
    }
    let mask = name.bytes().fold(0u8, |m, b| m | DELIMS.iter().position(|&d| d == b).map_or(0, |i| 1 << i));
    if (mask == 0 && !name.is_empty() && single.as_deref().is_some_and(|w| !w.0.is_empty() && f(1, &SINGLE_ANY_PAT, &w.0))) || pat_count == 0 || name.is_empty() {
      return;
    }
    drop(single);
    let other_mask = self.other_mask.load(Ordering::Acquire);
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let ch = delim as char;
      let seg0 = name.split_once(ch).map_or(name, |(s, _)| s);
      if !seg0.is_empty() {
        let si = wild_seg_shard(delim, hash_str_const(seg0));
        if self.prefix_maps[si].load().as_deref().and_then(|m| m.get(seg0)).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
          return;
        }
      }
      if (other_mask & (1u8 << di)) != 0 && self.other_pats[di].load().as_deref().is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut f)) {
        return;
      }
    }
  }
  pub(super) fn matching_entries(&self, name: &str) -> Option<Arc<[Arc<HookEntry>]>> {
    let (mut first, mut multi) = (None::<(usize, Arc<str>, Arc<[Arc<HookEntry>]>)>, None::<Vec<(usize, Arc<str>, Arc<[Arc<HookEntry>]>)>>);
    self.visit_matching(name, |depth, pat, es| {
      let item = (depth, Arc::clone(pat), Arc::clone(es));
      match (&mut multi, first.take()) {
        (Some(buf), _) => buf.push(item),
        (None, Some(prev)) => multi = Some(vec![prev, item]),
        (None, None) => first = Some(item),
      }
      false
    });
    match multi {
      Some(mut parts) => {
        parts.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total: usize = parts.iter().map(|(_, _, es)| es.len()).sum();
        let mut v = Vec::with_capacity(total);
        parts.into_iter().for_each(|(_, _, es)| v.extend(es.iter().cloned()));
        v.sort_by_key(|h| h.priority);
        Some(Arc::from(v))
      }
      None => first.map(|f| f.2),
    }
  }
  pub(super) fn resolve_for(&self, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let matched = self.matching_entries(name)?;
    if !sync_only || matched.iter().all(|h| (h.handler.wild_bits() & 1) != 0) {
      return Some(matched);
    }
    let filtered: Vec<_> = matched.iter().filter(|h| (h.handler.wild_bits() & 1) != 0).cloned().collect();
    (!filtered.is_empty()).then(|| Arc::from(filtered))
  }
  #[cold]
  #[inline(never)]
  pub(super) fn flush_dirty(&self) {
    let mut drops = WildDrops::default();
    {
      let mut st = lock(&self.state);
      if (self.version.load(Ordering::Acquire) & 1) == 0 {
        return;
      }
      let WildcardState { buckets, dirty_keys, prefix_mask, other_mask, pattern_count, index } = &mut *st;
      let (mut dirty_prefix, mut dirty_other) = (0u64, 0u8);
      dirty_keys.drain_keys(|wk| {
        let bucket = buckets.get(&wk).map(|b| &b.1).filter(|b| !b.is_empty());
        match &wk {
          WildcardKey::CatchAll => drops.0.extend(self.catch_all.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::SingleAny => drops.0.extend(self.single_any.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::Delimited { delim, segments, pattern } => {
            let idx = index.get_or_insert_with(|| Box::new(WildIndexState::default()));
            let entries = bucket.map(TopicBuckets::flatten);
            let delta = match classify_wild(*delim, segments) {
              WildIndexKind::Prefix(si, lit) => {
                let d = update_seg_map(Arc::make_mut(&mut idx.prefix[si]), lit, *delim, segments, pattern, entries);
                dirty_prefix |= 1u64 << si;
                d
              }
              WildIndexKind::Other(di) => {
                let d = match entries {
                  Some(es) => isize::from(upsert_wild_pat(&mut idx.other[di], *delim, segments, pattern, es)),
                  None => -isize::from(remove_wild_pat(&mut idx.other[di], *delim, segments)),
                };
                dirty_other |= 1u8 << di;
                d
              }
            };
            *pattern_count = pattern_count.saturating_add_signed(delta);
          }
        }
      });
      if let Some(idx) = index.as_ref() {
        while dirty_prefix != 0 {
          let i = dirty_prefix.trailing_zeros() as usize;
          dirty_prefix &= dirty_prefix - 1;
          let val = (!idx.prefix[i].is_empty()).then(|| Arc::clone(&idx.prefix[i]));
          if val.is_some() {
            *prefix_mask |= 1u64 << i;
          } else {
            *prefix_mask &= !(1u64 << i);
          }
          drops.1.extend(self.prefix_maps[i].swap(val));
        }
        for di in 0..3 {
          let bit = 1u8 << di;
          if (dirty_other & bit) != 0 {
            let val = (!idx.other[di].is_empty()).then(|| Arc::new(Arc::from(idx.other[di].as_slice())));
            if val.is_some() {
              *other_mask |= bit;
            } else {
              *other_mask &= !bit;
            }
            drops.2.extend(self.other_pats[di].swap(val));
          }
        }
      }
      self.other_mask.store(*other_mask, Ordering::Release);
      self.pattern_count.store(*pattern_count, Ordering::Release);
      self.mark_clean_version();
    }
    drop(drops);
  }
  pub(super) fn invalidate_after_remove(&self, st: &mut WildcardState, drops: &mut WildDrops) {
    if st.buckets.is_empty() {
      st.dirty_keys.clear_keep_cap();
      drops.0.extend(self.catch_all.swap(None));
      drops.0.extend(self.single_any.swap(None));
      let mut pm = std::mem::take(&mut st.prefix_mask);
      while pm != 0 {
        let i = pm.trailing_zeros() as usize;
        pm &= pm - 1;
        if let Some(old) = self.prefix_maps[i].swap(None) {
          if Arc::strong_count(&old) > 2 {
            drops.1.push(old);
          } else {
            drop(old);
          }
        }
        if let Some(idx) = st.index.as_mut() {
          Arc::make_mut(&mut idx.prefix[i]).clear();
        }
      }
      for (di, slot) in self.other_pats.iter().enumerate() {
        if (st.other_mask & (1u8 << di)) != 0 {
          drops.2.extend(slot.swap(None));
          if let Some(idx) = st.index.as_mut() {
            idx.other[di].clear();
          }
        }
      }
      (st.other_mask, st.pattern_count) = (0, 0);
      self.other_mask.store(0, Ordering::Release);
      self.pattern_count.store(0, Ordering::Release);
      self.mark_clean_version();
      return;
    }
    self.mark_dirty();
  }
  #[inline(always)]
  pub(super) fn lookup_resolved<R>(&self, name_hash: u64, name: &str, sync_only: bool, f: impl FnOnce(Option<&WildHooks>) -> R) -> R {
    let mode = usize::from(!sync_only);
    let ep = self.epochs[mode].load(Ordering::Acquire);
    let shard_idx = EventBus::shard_idx(name_hash);
    let cache = &self.resolve_cache[mode][shard_idx];
    let hit = {
      let guard = read(&cache.inner);
      if guard.epoch == ep { guard.entries.get(name).cloned() } else { None }
    };
    if let Some(cached) = hit {
      return f(cached.as_ref());
    }
    let resolved = self.populate_resolved(mode, shard_idx, cache, ep, name, sync_only);
    f(resolved.as_ref())
  }
  #[cold]
  #[inline(never)]
  pub(super) fn populate_resolved(&self, mode: usize, shard_idx: usize, cache: &WildCacheShard, ep: u64, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let resolved = self.resolve_for(name, sync_only);
    if self.epoch_for(sync_only) != ep {
      return resolved;
    }
    let mut shard = write(&cache.inner);
    if self.epoch_for(sync_only) != ep {
      return resolved;
    }
    if shard.epoch != ep {
      shard.entries.clear();
      shard.epoch = ep;
    } else if let Some(existing) = shard.entries.get(name) {
      return existing.clone();
    }
    if shard.entries.len() >= MAX_WILD_CACHE_PER_SHARD
      && let Some(evict) = shard.entries.keys().next().cloned()
    {
      shard.entries.remove(&evict);
    }
    shard.entries.insert(Arc::from(name), resolved.clone());
    self.cache_mask[mode].fetch_or(1u64 << shard_idx, Ordering::AcqRel);
    if self.epoch_for(sync_only) != ep {
      shard.entries.clear();
      shard.epoch = 0;
    }
    resolved
  }
  pub(super) fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = (entry.handler.wild_bits() & 1) != 0;
    _ = entry.slot.set(HookSlot::Wildcard(wk.clone(), priority));
    let warn = {
      let mut st = lock(&self.state);
      let bucket = st.buckets.entry_or_default(wk.clone());
      bucket.1.insert(priority, entry, prepend);
      let warn = max_guard.and_then(|(max, gen_id)| {
        let n = bucket.1.len();
        (n > max && bucket.0 != gen_id).then(|| (bucket.0 = gen_id, n).1)
      });
      _ = st.dirty_keys.insert(wk, ());
      self.mark_dirty();
      warn
    };
    self.bump_epochs(is_sync, true);
    warn
  }
  pub(super) fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    let has_sync = items.iter().any(|(_, _, e)| (e.handler.wild_bits() & 1) != 0);
    let mut drops = WildDrops::default();
    let hit = {
      let (mut st, mut hit) = (lock(&self.state), false);
      for &(k, p, e) in items {
        if let Some(bp) = st.buckets.get_mut(k)
          && bp.1.remove(p, e).is_some()
        {
          let empty = bp.1.is_empty();
          (!empty || st.buckets.len() > 1).then(|| st.dirty_keys.insert(k.clone(), ()));
          empty.then(|| st.buckets.remove(k));
          hit = true;
        }
      }
      if hit {
        self.invalidate_after_remove(&mut st, &mut drops);
      }
      hit
    };
    drop(drops);
    if hit {
      self.finish_remove(has_sync);
    }
    hit
  }
  pub(super) fn remove_matching(&self, key: Option<&WildcardKey>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let (mut touched, mut removed, mut drops) = (Vec::new(), Vec::new(), WildDrops::default());
    {
      let mut st = lock(&self.state);
      if let Some(k) = key {
        if st.buckets.get_mut(k).is_some_and(|bp| bp.1.remove_where(pred, &mut removed)) {
          st.buckets.get(k).is_some_and(|bp| bp.1.is_empty()).then(|| st.buckets.remove(k));
          touched.push(k.clone());
        }
      } else {
        st.buckets.retain_kv_mut(|k, bp| (bp.1.remove_where(&mut pred, &mut removed).then(|| touched.push(k.clone())), !bp.1.is_empty()).1);
      }
      if !touched.is_empty() {
        touched.into_iter().for_each(|k| _ = st.dirty_keys.insert(k, ()));
        self.invalidate_after_remove(&mut st, &mut drops);
      }
    }
    drop(drops);
    if !removed.is_empty() {
      self.finish_remove(removed.iter().any(|e| (e.handler.wild_bits() & 1) != 0));
    }
    removed
  }
}
