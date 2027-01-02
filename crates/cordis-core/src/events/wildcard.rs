use super::{
  bus::EventBus,
  store::{DirtyKeys, HookEntry, HookHandler, TopicBucket, TopicBuckets, bump_even_version, clear_keep_cap, drain_keys, is_internal_event_name, pack_scope_tags},
  types::{EVENT_SHARDS, MAX_WILD_CACHE_PER_SHARD, MAX_WILDCARD_MULTI_SEGMENTS, MAX_WILDCARD_PATTERN_BYTES, MAX_WILDCARD_SEGMENTS, ScopeTag, WILD_PREFIX_SHARDS, WildcardFn},
};
use crate::utils::{CachePadded, CoreError, EffectLabel, FAST_HASH_K, FastMap, HASH_GOLDEN_RATIO, SingleOrMap, hash_str_const, lock::lock};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::{
  collections::VecDeque,
  hash::Hash,
  sync::{
    Arc, LazyLock, Mutex,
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
  impl_ctx_fwd!(priv:
    as_str() -> &str => |s| match s { Self::CatchAll => "**", Self::SingleAny => "*", Self::Delimited { pattern, .. } => pattern };
    effect_label() -> EffectLabel => |s| match s { Self::CatchAll => EffectLabel::Borrowed("**"), Self::SingleAny => EffectLabel::Borrowed("*"), Self::Delimited { pattern, .. } => EffectLabel::Shared(Arc::clone(pattern)) };
    matches_event(name: &str) -> bool => |s| match s { Self::CatchAll => true, Self::SingleAny => !name.is_empty() && !name.bytes().any(|b| matches!(b, b'.' | b'/' | b':')), Self::Delimited { delim, segments, .. } => matches_delimited(*delim, segments, name) };
  );
}

#[inline]
fn next_delim_seg(bytes: &[u8], delim: u8, pos: usize) -> Option<(&[u8], usize)> {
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

fn matches_delimited(delim: u8, segments: &[WildcardSeg], name: &str) -> bool {
  let bytes = name.as_bytes();
  if bytes.is_empty() || (!bytes.contains(&delim) && bytes.iter().any(|b| matches!(b, b'.' | b'/' | b':'))) {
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
    if part.is_empty() {
      return false;
    }
    match segments.get(si) {
      Some(WildcardSeg::Multi) => (star, si) = (Some((si, pos)), si + 1),
      Some(WildcardSeg::Single) => (pos, si) = (next_pos, si + 1),
      Some(WildcardSeg::Literal(lit)) if lit.as_bytes() == part => (pos, si) = (next_pos, si + 1),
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

const DELIMS: [u8; 3] = *b"./:";
const fn delim_idx(delim: u8) -> usize {
  match delim {
    b'.' => 0,
    b'/' => 1,
    _ => 2,
  }
}
const fn wild_seg_shard(delim: u8, h: u64) -> usize {
  let mixed = (h ^ (delim as u64).wrapping_mul(HASH_GOLDEN_RATIO)).wrapping_mul(FAST_HASH_K);
  ((mixed ^ (mixed >> 32)) as usize) & (WILD_PREFIX_SHARDS - 1)
}

type WildPat = (u8, Arc<[WildcardSeg]>, Arc<str>, Arc<[Arc<HookEntry>]>);
#[derive(Clone)]
enum WildSegMap {
  Small(Vec<(u64, Arc<str>, Arc<[WildPat]>)>),
  Large(FastMap<Arc<str>, Arc<[WildPat]>>),
}
impl Default for WildSegMap {
  fn default() -> Self {
    Self::Small(Vec::new())
  }
}
impl WildSegMap {
  const MAX_SMALL: usize = 16;
  #[inline]
  fn is_empty(&self) -> bool {
    match self {
      Self::Small(v) => v.is_empty(),
      Self::Large(m) => m.is_empty(),
    }
  }
  #[inline]
  fn get(&self, key: &str, h: u64) -> Option<&Arc<[WildPat]>> {
    match self {
      Self::Small(v) => v.iter().find(|(kh, k, _)| *kh == h && k.as_ref() == key).map(|(_, _, p)| p),
      Self::Large(m) => m.get(key),
    }
  }
  fn any_pat(&self, mut f: impl FnMut(&WildPat) -> bool) -> bool {
    match self {
      Self::Small(v) => v.iter().any(|(_, _, pats)| pats.iter().any(&mut f)),
      Self::Large(m) => m.values().any(|pats| pats.iter().any(&mut f)),
    }
  }
  fn upsert(&mut self, h: u64, key: Arc<str>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, es: Arc<[Arc<HookEntry>]>) -> isize {
    match self {
      Self::Small(v) => {
        if let Some((_, _, slot)) = v.iter_mut().find(|(kh, k, _)| *kh == h && k.as_ref() == key.as_ref()) {
          return update_wild_pat_slot(slot, delim, segments, pattern, es);
        }
        v.push((h, key, Arc::from([(delim, Arc::clone(segments), Arc::clone(pattern), es)])));
        if v.len() > Self::MAX_SMALL {
          let mut m = FastMap::with_capacity_and_hasher(v.len() * 2, Default::default());
          for (_, k, p) in std::mem::take(v) {
            m.insert(k, p);
          }
          *self = Self::Large(m);
        }
        1
      }
      Self::Large(m) => match m.get_mut(key.as_ref()) {
        Some(slot) => update_wild_pat_slot(slot, delim, segments, pattern, es),
        None => (m.insert(key, Arc::from([(delim, Arc::clone(segments), Arc::clone(pattern), es)])), 1).1,
      },
    }
  }
  fn remove_pat(&mut self, h: u64, key: &str, delim: u8, segments: &[WildcardSeg]) -> isize {
    match self {
      Self::Small(v) => {
        let Some(pos) = v.iter().position(|(kh, k, _)| *kh == h && k.as_ref() == key) else { return 0 };
        match remove_from_wild_pats(&v[pos].2, delim, segments) {
          Some(Some(arc)) => (v[pos].2 = arc, -1).1,
          Some(None) => (v.swap_remove(pos), -1).1,
          None => 0,
        }
      }
      Self::Large(m) => match m.get(key).and_then(|cur| remove_from_wild_pats(cur, delim, segments)) {
        Some(Some(arc)) => (m.insert(Arc::from(key), arc), -1).1,
        Some(None) => (m.remove(key), -1).1,
        None => 0,
      },
    }
  }
}
struct WildSlice(Arc<[Arc<HookEntry>]>);

enum WildIndexKind {
  Prefix(usize, Arc<str>),
  Other(usize),
}
fn classify_wild(delim: u8, segments: &[WildcardSeg]) -> WildIndexKind {
  if let Some(WildcardSeg::Literal(l)) = segments.first() { WildIndexKind::Prefix(wild_seg_shard(delim, hash_str_const(l)), Arc::clone(l)) } else { WildIndexKind::Other(delim_idx(delim)) }
}

#[inline]
fn visit_wild_pats(pats: &[WildPat], delim: u8, name: &str, f: &mut impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) -> bool {
  pats.iter().any(|p| p.0 == delim && !p.3.is_empty() && matches_delimited(p.0, &p.1, name) && f(p.1.len(), &p.2, &p.3))
}
fn upsert_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> bool {
  match vec.iter_mut().find(|p| p.0 == delim && p.1.as_ref() == segments.as_ref()) {
    Some(p) => (p.3 = entries, false).1,
    None => (vec.push((delim, Arc::clone(segments), Arc::clone(pattern), entries)), true).1,
  }
}
fn remove_wild_pat(vec: &mut Vec<WildPat>, delim: u8, segments: &[WildcardSeg]) -> bool {
  vec.iter().position(|p| p.0 == delim && p.1.as_ref() == segments).is_some_and(|pos| (vec.swap_remove(pos), true).1)
}
fn remove_from_wild_pats(cur: &[WildPat], delim: u8, segments: &[WildcardSeg]) -> Option<Option<Arc<[WildPat]>>> {
  if cur.len() == 1 && cur[0].0 == delim && cur[0].1.as_ref() == segments {
    return Some(None);
  }
  let mut vec = cur.to_vec();
  remove_wild_pat(&mut vec, delim, segments).then(|| (!vec.is_empty()).then(|| Arc::from(vec)))
}
fn update_wild_pat_slot(slot: &mut Arc<[WildPat]>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Arc<[Arc<HookEntry>]>) -> isize {
  let mut vec = slot.to_vec();
  let added = upsert_wild_pat(&mut vec, delim, segments, pattern, entries);
  *slot = Arc::from(vec);
  isize::from(added)
}
fn update_wild_seg_map(map: &mut WildSegMap, key: Arc<str>, delim: u8, segments: &Arc<[WildcardSeg]>, pattern: &Arc<str>, entries: Option<Arc<[Arc<HookEntry>]>>) -> isize {
  let h = hash_str_const(key.as_ref());
  match entries {
    Some(es) => map.upsert(h, key, delim, segments, pattern, es),
    None => map.remove_pat(h, key.as_ref(), delim, segments),
  }
}

type WildHooks = Arc<[Arc<HookEntry>]>;
pub(super) struct WildSyncFast {
  pub(super) fns: Box<[Arc<WildcardFn>]>,
  pub(super) scopes: Box<[ScopeTag]>,
  pub(super) all_unscoped: bool,
}
pub(super) struct WildCachedEntry {
  pub(super) entries: WildHooks,
  pub(super) sync_fast: Option<WildSyncFast>,
}
impl WildCachedEntry {
  fn new(entries: WildHooks, sync_only: bool) -> Self {
    let sync_fast = (sync_only && !entries.is_empty() && entries.iter().all(|h| !h.capped))
      .then(|| {
        let fns: Box<[Arc<WildcardFn>]> = entries
          .iter()
          .map(|h| match &h.handler {
            HookHandler::Wildcard(slot) => slot.load_full(),
            _ => None,
          })
          .collect::<Option<Box<[_]>>>()?;
        let (all_unscoped, scopes) = pack_scope_tags(&entries);
        Some(WildSyncFast { fns, scopes, all_unscoped })
      })
      .flatten();
    Self { entries, sync_fast }
  }
}
type WildCacheVal = Option<Arc<WildCachedEntry>>;
#[derive(Clone, Default)]
struct WildCacheEntries {
  map: SingleOrMap<Arc<str>, WildCacheVal>,
  order: VecDeque<Arc<str>>,
}
impl WildCacheEntries {
  #[inline]
  fn get(&self, name: &str) -> Option<&WildCacheVal> {
    self.map.get(name)
  }
  fn insert(&mut self, name: &str, val: WildCacheVal) {
    if let Some(slot) = self.map.get_mut(name) {
      *slot = val;
      return;
    }
    if self.map.len() >= MAX_WILD_CACHE_PER_SHARD
      && let Some(oldest) = self.order.pop_front()
    {
      self.map.remove(oldest.as_ref());
    }
    let key: Arc<str> = Arc::from(name);
    if let SingleOrMap::Single(k0, _) = &self.map {
      self.order.push_back(Arc::clone(k0));
    }
    if !self.map.is_empty() {
      self.order.push_back(Arc::clone(&key));
    }
    self.map.insert(key, val);
  }
}
#[derive(Clone, Default)]
struct WildCacheSnap {
  epoch: u64,
  entries: WildCacheEntries,
}
static EMPTY_WILD_CACHE_SNAP: LazyLock<Arc<WildCacheSnap>> = LazyLock::new(|| Arc::new(WildCacheSnap::default()));

struct WildCacheShard {
  snap: CachePadded<ArcSwap<WildCacheSnap>>,
  write_lock: Mutex<()>,
}
impl Default for WildCacheShard {
  fn default() -> Self {
    Self { snap: CachePadded(ArcSwap::new(Arc::clone(&EMPTY_WILD_CACHE_SNAP))), write_lock: Mutex::new(()) }
  }
}

struct WildcardState {
  buckets: SingleOrMap<WildcardKey, TopicBucket>,
  dirty_keys: DirtyKeys<WildcardKey>,
  prefix_mask: u64,
  other_mask: u8,
  pattern_count: usize,
  other: Option<Box<[Vec<WildPat>; 3]>>,
}
#[derive(Default)]
struct WildDrops(Vec<Arc<WildSlice>>, Vec<Arc<Arc<[WildPat]>>>, Vec<Arc<WildSegMap>>);

#[repr(align(64))]
pub(super) struct WildcardRegistry {
  epochs: [CachePadded<AtomicU64>; 2],
  version: AtomicU64,
  pattern_count: AtomicUsize,
  prefix_mask: AtomicU64,
  other_mask: std::sync::atomic::AtomicU8,
  catch_all: ArcSwapOption<WildSlice>,
  single_any: ArcSwapOption<WildSlice>,
  prefix_maps: [CachePadded<ArcSwapOption<WildSegMap>>; WILD_PREFIX_SHARDS],
  other_pats: [ArcSwapOption<Arc<[WildPat]>>; 3],
  state: Mutex<WildcardState>,
  resolve_cache_mask: [AtomicU64; 2],
  resolve_cache: [[WildCacheShard; EVENT_SHARDS]; 2],
}
impl Default for WildcardRegistry {
  fn default() -> Self {
    Self {
      epochs: [CachePadded(AtomicU64::new(1)), CachePadded(AtomicU64::new(1))],
      version: AtomicU64::new(0),
      pattern_count: AtomicUsize::new(0),
      prefix_mask: AtomicU64::new(0),
      other_mask: std::sync::atomic::AtomicU8::new(0),
      catch_all: ArcSwapOption::empty(),
      single_any: ArcSwapOption::empty(),
      prefix_maps: std::array::from_fn(|_| CachePadded(ArcSwapOption::empty())),
      other_pats: std::array::from_fn(|_| ArcSwapOption::empty()),
      state: Mutex::new(WildcardState { buckets: SingleOrMap::Empty, dirty_keys: DirtyKeys::default(), prefix_mask: 0, other_mask: 0, pattern_count: 0, other: None }),
      resolve_cache_mask: [AtomicU64::new(0), AtomicU64::new(0)],
      resolve_cache: [std::array::from_fn(|_| WildCacheShard::default()), std::array::from_fn(|_| WildCacheShard::default())],
    }
  }
}
impl WildcardRegistry {
  impl_ctx_fwd!(priv:
    bump_epochs(bump_sync: bool, bump_all: bool) -> () => |s| { bump_sync.then(|| s.epochs[0].fetch_add(1, Ordering::AcqRel)); bump_all.then(|| s.epochs[1].fetch_add(1, Ordering::AcqRel)); };
    mark_clean_version() -> () => |s| bump_even_version(&s.version, !0, 0);
    mark_dirty() -> () => |s| { ((s.version.load(Ordering::Relaxed) & 1) == 0).then(|| s.version.fetch_or(1, Ordering::Release)); };
    ensure_clean() -> () => |s| { ((s.version.load(Ordering::Acquire) & 1) != 0).then(|| s.flush_dirty()); };
    finish_remove(has_sync: bool) -> () => |s| {
      s.bump_epochs(has_sync, true);
      if has_sync {
        s.clear_resolve_cache(0);
      }
      s.clear_resolve_cache(1);
    };
  );
  fn clear_resolve_cache(&self, mode: usize) {
    let mut mask = self.resolve_cache_mask[mode].swap(0, Ordering::AcqRel);
    while mask != 0 {
      let si = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      let shard = &self.resolve_cache[mode][si];
      let old = {
        let _w = lock(&shard.write_lock);
        shard.snap.swap(Arc::clone(&EMPTY_WILD_CACHE_SNAP))
      };
      drop(old);
    }
  }
  #[inline(always)]
  pub(super) fn epoch_for(&self, sync_only: bool) -> u64 {
    self.epochs[usize::from(!sync_only)].load(Ordering::Acquire)
  }
  pub(super) fn bucket(&self, wk: &WildcardKey) -> Option<Arc<[Arc<HookEntry>]>> {
    self.ensure_clean();
    match wk {
      WildcardKey::CatchAll => self.catch_all.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::SingleAny => self.single_any.load().as_deref().map(|w| Arc::clone(&w.0)),
      WildcardKey::Delimited { delim, segments, .. } => {
        let find_in = |pats: &[WildPat]| pats.iter().find(|p| p.0 == *delim && p.1.as_ref() == segments.as_ref()).map(|p| Arc::clone(&p.3));
        match classify_wild(*delim, segments) {
          WildIndexKind::Prefix(si, ref lit) => self.prefix_maps[si].load().as_deref().and_then(|m| m.get(lit.as_ref(), hash_str_const(lit.as_ref()))).and_then(|v| find_in(v)),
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
    let mut pm = self.prefix_mask.load(Ordering::Acquire);
    while pm != 0 {
      let si = pm.trailing_zeros() as usize;
      pm &= pm - 1;
      if self.prefix_maps[si].load().as_deref().is_some_and(|m| m.any_pat(|p| !p.3.is_empty() && f(&p.2, &p.3))) {
        return true;
      }
    }
    let other_mask = self.other_mask.load(Ordering::Acquire);
    (0..3).any(|di| (other_mask & (1u8 << di)) != 0 && self.other_pats[di].load().as_deref().is_some_and(|pats| pats.iter().any(|p| !p.3.is_empty() && f(&p.2, &p.3))))
  }
  pub(super) fn visit_matching(&self, name: &str, mut f: impl FnMut(usize, &Arc<str>, &Arc<[Arc<HookEntry>]>) -> bool) {
    static CATCH_ALL_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("**"));
    static SINGLE_ANY_PAT: LazyLock<Arc<str>> = LazyLock::new(|| Arc::from("*"));
    self.ensure_clean();
    let internal = is_internal_event_name(name);
    let mut call_f = |depth: usize, pat: &Arc<str>, es: &Arc<[Arc<HookEntry>]>| -> bool {
      if es.is_empty() {
        return false;
      }
      if !internal || es.iter().all(|h| h.is_root) {
        return f(depth, pat, es);
      }
      let filtered: Vec<_> = es.iter().filter(|h| h.is_root).cloned().collect();
      if filtered.is_empty() {
        return false;
      }
      let arc: Arc<[Arc<HookEntry>]> = Arc::from(filtered);
      f(depth, pat, &arc)
    };
    if self.catch_all.load().as_deref().is_some_and(|w| call_f(0, &CATCH_ALL_PAT, &w.0)) {
      return;
    }
    let pat_count = self.pattern_count.load(Ordering::Acquire);
    let single = self.single_any.load();
    if single.is_none() && pat_count == 0 {
      return;
    }
    let mut mask = 0u8;
    for b in name.bytes() {
      mask |= match b {
        b'.' => 1,
        b'/' => 2,
        b':' => 4,
        _ => 0,
      };
      if mask == 0b111 {
        break;
      }
    }
    if (mask == 0 && !name.is_empty() && single.as_deref().is_some_and(|w| call_f(1, &SINGLE_ANY_PAT, &w.0))) || pat_count == 0 || name.is_empty() {
      return;
    }
    drop(single);
    let prefix_mask = self.prefix_mask.load(Ordering::Acquire);
    let other_mask = self.other_mask.load(Ordering::Acquire);
    for (di, &delim) in DELIMS.iter().enumerate() {
      if mask != 0 && (mask & (1 << di)) == 0 {
        continue;
      }
      let ch = delim as char;
      let seg0 = name.split_once(ch).map_or(name, |(s, _)| s);
      if !seg0.is_empty() {
        let h0 = hash_str_const(seg0);
        let si = wild_seg_shard(delim, h0);
        if (prefix_mask & (1u64 << si)) != 0 && self.prefix_maps[si].load().as_deref().and_then(|m| m.get(seg0, h0)).is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut call_f)) {
          return;
        }
      }
      if (other_mask & (1u8 << di)) != 0 && self.other_pats[di].load().as_deref().is_some_and(|pats| visit_wild_pats(pats, delim, name, &mut call_f)) {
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
  fn resolve_for(&self, name: &str, sync_only: bool) -> Option<Arc<[Arc<HookEntry>]>> {
    let matched = self.matching_entries(name)?;
    if !sync_only || matched.iter().all(|h| (h.handler.wild_bits() & 1) != 0) {
      return Some(matched);
    }
    let filtered: Vec<_> = matched.iter().filter(|h| (h.handler.wild_bits() & 1) != 0).cloned().collect();
    (!filtered.is_empty()).then(|| Arc::from(filtered))
  }
  #[cold]
  #[inline(never)]
  fn flush_dirty(&self) {
    let mut drops = WildDrops::default();
    {
      let mut st = lock(&self.state);
      if (self.version.load(Ordering::Acquire) & 1) == 0 {
        return;
      }
      let WildcardState { buckets, dirty_keys, prefix_mask, other_mask, pattern_count, other } = &mut *st;
      let mut dirty_other = 0u8;
      let mut dirty_prefix: SingleOrMap<usize, WildSegMap> = SingleOrMap::Empty;
      drain_keys(dirty_keys, |wk| {
        let bucket = buckets.get(&wk).map(|b| &b.1).filter(|b| !b.is_empty());
        match &wk {
          WildcardKey::CatchAll => drops.0.extend(self.catch_all.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::SingleAny => drops.0.extend(self.single_any.swap(bucket.map(|b| Arc::new(WildSlice(b.flatten()))))),
          WildcardKey::Delimited { delim, segments, pattern } => {
            let entries = bucket.map(TopicBuckets::flatten);
            let delta = match classify_wild(*delim, segments) {
              WildIndexKind::Prefix(si, lit) => {
                if dirty_prefix.get(&si).is_none() {
                  dirty_prefix.insert(si, self.prefix_maps[si].load().as_deref().cloned().unwrap_or_default());
                }
                dirty_prefix.get_mut(&si).map_or(0, |map| update_wild_seg_map(map, lit, *delim, segments, pattern, entries))
              }
              WildIndexKind::Other(di) => {
                let oth = other.get_or_insert_with(|| Box::new(std::array::from_fn(|_| Vec::new())));
                dirty_other |= 1u8 << di;
                match entries {
                  Some(es) => isize::from(upsert_wild_pat(&mut oth[di], *delim, segments, pattern, es)),
                  None => -isize::from(remove_wild_pat(&mut oth[di], *delim, segments)),
                }
              }
            };
            *pattern_count = pattern_count.saturating_add_signed(delta);
          }
        }
      });
      let mut publish_prefix = |si: usize, map: WildSegMap| {
        let next = (!map.is_empty()).then(|| Arc::new(map));
        *prefix_mask = if next.is_some() { *prefix_mask | (1u64 << si) } else { *prefix_mask & !(1u64 << si) };
        drops.2.extend(self.prefix_maps[si].swap(next));
      };
      match dirty_prefix {
        SingleOrMap::Empty => {}
        SingleOrMap::Single(si, map) => publish_prefix(si, map),
        SingleOrMap::Map(m) => m.into_iter().for_each(|(si, map)| publish_prefix(si, map)),
      }
      if let Some(oth) = other.as_ref() {
        for di in (0..3).filter(|&di| (dirty_other & (1u8 << di)) != 0) {
          let val = (!oth[di].is_empty()).then(|| Arc::new(Arc::from(oth[di].as_slice())));
          *other_mask = if val.is_some() { *other_mask | (1u8 << di) } else { *other_mask & !(1u8 << di) };
          drops.1.extend(self.other_pats[di].swap(val));
        }
      }
      self.prefix_mask.store(*prefix_mask, Ordering::Release);
      self.other_mask.store(*other_mask, Ordering::Release);
      self.pattern_count.store(*pattern_count, Ordering::Release);
      self.mark_clean_version();
    }
    drop(drops);
  }
  fn invalidate_after_remove(&self, st: &mut WildcardState, drops: &mut WildDrops) {
    if !st.buckets.is_empty() {
      return self.mark_dirty();
    }
    clear_keep_cap(&mut st.dirty_keys);
    drops.0.extend(self.catch_all.swap(None));
    drops.0.extend(self.single_any.swap(None));
    let mut pm = std::mem::take(&mut st.prefix_mask);
    while pm != 0 {
      drops.2.extend(self.prefix_maps[pm.trailing_zeros() as usize].swap(None));
      pm &= pm - 1;
    }
    for (di, slot) in self.other_pats.iter().enumerate().filter(|(di, _)| (st.other_mask & (1u8 << di)) != 0) {
      drops.1.extend(slot.swap(None));
      _ = st.other.as_mut().map(|oth| oth[di].clear());
    }
    (st.other_mask, st.pattern_count) = (0, 0);
    self.prefix_mask.store(0, Ordering::Release);
    self.other_mask.store(0, Ordering::Release);
    self.pattern_count.store(0, Ordering::Release);
    self.mark_clean_version();
  }
  #[inline(always)]
  pub(super) fn lookup_resolved<R>(&self, name_hash: u64, name: &str, sync_only: bool, f: impl FnOnce(Option<&WildCachedEntry>) -> R) -> R {
    let (mode, ep) = (usize::from(!sync_only), self.epoch_for(sync_only));
    let si = EventBus::shard_idx(name_hash);
    let cache = &self.resolve_cache[mode][si];
    let guard = cache.snap.load();
    if guard.epoch == ep
      && let Some(cached) = guard.entries.get(name)
    {
      return f(cached.as_deref());
    }
    drop(guard);
    f(self.populate_resolved(mode, si, cache, ep, name, sync_only).as_deref())
  }
  #[cold]
  #[inline(never)]
  fn populate_resolved(&self, mode: usize, si: usize, cache: &WildCacheShard, ep: u64, name: &str, sync_only: bool) -> Option<Arc<WildCachedEntry>> {
    let resolved = self.resolve_for(name, sync_only).map(|es| Arc::new(WildCachedEntry::new(es, sync_only)));
    if self.epoch_for(sync_only) != ep {
      return resolved;
    }
    let old = {
      let _w = lock(&cache.write_lock);
      if self.epoch_for(sync_only) != ep {
        return resolved;
      }
      let cur = cache.snap.load();
      let mut next = if cur.epoch == ep {
        if let Some(existing) = cur.entries.get(name) {
          return existing.clone();
        }
        (**cur).clone()
      } else {
        WildCacheSnap { epoch: ep, entries: WildCacheEntries::default() }
      };
      drop(cur);
      next.entries.insert(name, resolved.clone());
      self.resolve_cache_mask[mode].fetch_or(1u64 << si, Ordering::SeqCst);
      let old = cache.snap.swap(Arc::new(next));
      let old_reset = (self.epoch_for(sync_only) != ep).then(|| cache.snap.swap(Arc::clone(&EMPTY_WILD_CACHE_SNAP)));
      (old, old_reset)
    };
    drop(old);
    resolved
  }
  pub(super) fn insert(&self, wk: WildcardKey, priority: i32, entry: Arc<HookEntry>, prepend: bool, max_guard: Option<(usize, u64)>) -> Option<usize> {
    let is_sync = (entry.handler.wild_bits() & 1) != 0;
    let warn = {
      let mut st = lock(&self.state);
      if !entry.is_alive() {
        return None;
      }
      let warn = st.buckets.with_entry_or_default(wk.clone(), |bucket| {
        bucket.1.insert(priority, entry, prepend);
        max_guard.and_then(|(max, gen_id)| {
          let n = bucket.1.len();
          (n > max && bucket.0 != gen_id).then(|| (bucket.0 = gen_id, n).1)
        })
      });
      _ = st.dirty_keys.insert(wk, ());
      self.mark_dirty();
      warn
    };
    self.bump_epochs(is_sync, true);
    warn
  }
  pub(super) fn remove_items(&self, items: &[(&WildcardKey, i32, &HookEntry)]) -> bool {
    let (has_sync, mut drops) = (items.iter().any(|(_, _, e)| (e.handler.wild_bits() & 1) != 0), WildDrops::default());
    let hit = {
      let (mut st, mut hit) = (lock(&self.state), false);
      for &(k, p, e) in items {
        if let Some(bp) = st.buckets.get_mut(k)
          && bp.1.remove(p, e).is_some()
        {
          let empty = bp.1.is_empty();
          if !empty || st.buckets.len() > 1 {
            _ = st.dirty_keys.insert(k.clone(), ());
          }
          if empty {
            st.buckets.remove(k);
          }
          hit = true;
        }
      }
      hit.then(|| self.invalidate_after_remove(&mut st, &mut drops));
      hit
    };
    (drop(drops), hit.then(|| self.finish_remove(has_sync)), hit).2
  }
  pub(super) fn remove_matching(&self, key: Option<&WildcardKey>, mut pred: impl FnMut(&HookEntry) -> bool) -> Vec<Arc<HookEntry>> {
    let (mut touched, mut removed, mut drops) = (Vec::new(), Vec::new(), WildDrops::default());
    {
      let mut st = lock(&self.state);
      if let Some(k) = key {
        if st.buckets.get_mut(k).is_some_and(|bp| bp.1.remove_where(pred, &mut removed)) {
          if st.buckets.get(k).is_some_and(|bp| bp.1.is_empty()) {
            st.buckets.remove(k);
          }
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
    (drop(drops), (!removed.is_empty()).then(|| self.finish_remove(removed.iter().any(|e| (e.handler.wild_bits() & 1) != 0))), removed).2
  }
}
