use super::KeyRoles;
use crate::error::{IntegrityError, check_bounded_str, check_limit};
use crate::fxhash::FxHashMap;
use crate::hash::Blake3Hash;
use std::borrow::Cow;

/// Bounded TUF-inspired path delegation rule restricting authorized keys to matching target paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathDelegation {
  pub name: String,
  pub roles: KeyRoles,
  pub key_ids: Vec<Blake3Hash>,
  pub path_patterns: Vec<String>,
  pub path_hash_prefixes: Vec<String>,
  pub terminating: bool,
}

impl PathDelegation {
  pub const MAX_NAME_BYTES: usize = 128;
  pub const MAX_PATH_BYTES: usize = 256;
  pub const MAX_PATTERNS: usize = 64;
  pub const MAX_HASH_PREFIX_BYTES: usize = 64;
  pub const MAX_HASH_PREFIXES: usize = 256;
  pub const MAX_KEYS: usize = 64;

  /// Creates and validates a canonical [`PathDelegation`] with sorted, deduplicated `key_ids` and
  /// normalized `path_patterns`.
  pub fn new(name: impl Into<String>, roles: KeyRoles, key_ids: Vec<Blake3Hash>, path_patterns: Vec<String>, terminating: bool) -> Result<Self, IntegrityError> {
    let mut delegation = Self { name: name.into(), roles, key_ids, path_patterns, path_hash_prefixes: Vec::new(), terminating };
    delegation.normalize_and_validate()?;
    Ok(delegation)
  }

  /// Creates and validates a canonical [`PathDelegation`] with sorted, deduplicated `key_ids` and
  /// canonical lowercase sorted `path_hash_prefixes` (TUF §4.3.2 hash-bin delegation).
  pub fn new_hash_prefixes(name: impl Into<String>, roles: KeyRoles, key_ids: Vec<Blake3Hash>, path_hash_prefixes: Vec<String>, terminating: bool) -> Result<Self, IntegrityError> {
    let mut delegation = Self { name: name.into(), roles, key_ids, path_patterns: Vec::new(), path_hash_prefixes, terminating };
    delegation.normalize_and_validate()?;
    Ok(delegation)
  }

  fn validate_common(&self) -> Result<(), IntegrityError> {
    validate_delegation_name(&self.name)?;
    if self.roles.is_empty() {
      return Err(IntegrityError::PolicyViolation(format!("path delegation {:?} must specify at least one KeyRoles bit", self.name)));
    }
    if !(self.roles & (KeyRoles::ROOT | KeyRoles::TIMESTAMP | KeyRoles::SNAPSHOT)).is_empty() {
      return Err(IntegrityError::PolicyViolation(format!("path delegation {:?} cannot delegate KeyRoles::ROOT, KeyRoles::TIMESTAMP, or KeyRoles::SNAPSHOT", self.name)));
    }
    check_limit(self.key_ids.len(), Self::MAX_KEYS, "path delegation keys")?;
    let has_patterns = !self.path_patterns.is_empty();
    let has_prefixes = !self.path_hash_prefixes.is_empty();
    if has_patterns == has_prefixes {
      let msg = if has_patterns {
        format!("path delegation {:?} cannot specify both path_patterns and path_hash_prefixes", self.name)
      } else {
        format!("path delegation {:?} must contain at least one path pattern or path hash prefix", self.name)
      };
      return Err(IntegrityError::PolicyViolation(msg));
    }
    check_limit(self.path_patterns.len(), Self::MAX_PATTERNS, "path delegation patterns")?;
    check_limit(self.path_hash_prefixes.len(), Self::MAX_HASH_PREFIXES, "path delegation hash prefixes")
  }

  /// Validates and canonicalizes this delegation in place.
  pub(super) fn normalize_and_validate(&mut self) -> Result<(), IntegrityError> {
    self.validate_common()?;
    self.key_ids.sort_unstable();
    self.key_ids.dedup();
    normalize_paths_and_prefixes(&mut self.path_patterns, &mut self.path_hash_prefixes)
  }

  /// Validates that this delegation is already in canonical wire form.
  pub(super) fn validate_canonical(&self) -> Result<(), IntegrityError> {
    self.validate_common()?;
    if !self.key_ids.windows(2).all(|w| w[0] < w[1]) {
      return Err(IntegrityError::Serialization(format!("path delegation {:?} key_ids must be strictly sorted and unique", self.name)));
    }
    validate_canonical_paths_and_prefixes(&self.name, &self.path_patterns, &self.path_hash_prefixes, "path delegation")
  }

  pub(super) fn prune_revoked_keys(&mut self, revoked: &[Blake3Hash]) {
    self.key_ids.retain(|id| revoked.binary_search(id).is_err());
  }

  /// Returns whether `key_id` is authorized by this delegation.
  #[inline]
  pub fn authorizes_key(&self, key_id: &Blake3Hash) -> bool {
    self.key_ids.binary_search(key_id).is_ok()
  }

  #[inline]
  pub(super) fn uses_hash_prefixes(&self) -> bool {
    !self.path_hash_prefixes.is_empty()
  }

  /// Returns whether `target_path` (validated and normalized) matches any pattern or hash prefix in this delegation.
  pub fn matches_path(&self, target_path: &str) -> Result<bool, IntegrityError> {
    let normalized = normalize_target_path(target_path)?;
    if self.uses_hash_prefixes() {
      let hex_buf = target_path_hash_hex(&normalized);
      let hex_str = core::str::from_utf8(&hex_buf).unwrap_or("");
      Ok(self.matches_normalized_path_with_hash(&normalized, Some(hex_str)))
    } else {
      Ok(self.matches_normalized_path(&normalized))
    }
  }

  #[inline]
  pub(super) fn matches_normalized_path(&self, normalized_path: &str) -> bool {
    self.path_patterns.iter().any(|pattern| pattern_matches(pattern, normalized_path))
  }

  #[inline]
  pub(super) fn matches_normalized_path_with_hash(&self, normalized_path: &str, target_hash_hex: Option<&str>) -> bool {
    if self.uses_hash_prefixes() { target_hash_hex.is_some_and(|hex| hash_prefix_matches(&self.path_hash_prefixes, hex)) } else { self.matches_normalized_path(normalized_path) }
  }
}

#[inline]
pub(super) fn target_path_hash_hex(normalized_path: &str) -> [u8; 64] {
  let digest = crate::hash::blake3_hash(normalized_path.as_bytes());
  crate::codec::encode_hex_lower_stack::<32, 64>(digest.as_bytes())
}

pub(super) fn normalize_paths_and_prefixes(patterns: &mut [String], prefixes: &mut Vec<String>) -> Result<(), IntegrityError> {
  normalize_items(patterns, normalize_path_pattern)?;
  if !prefixes.is_empty() {
    normalize_items(prefixes, normalize_hash_prefix)?;
    prefixes.sort_unstable();
    prefixes.dedup();
  }
  Ok(())
}

pub(super) fn validate_canonical_paths_and_prefixes(name: &str, patterns: &[String], prefixes: &[String], label: &str) -> Result<(), IntegrityError> {
  for item in patterns {
    if normalize_path_pattern(item)?.as_ref() != item.as_str() {
      return Err(IntegrityError::Serialization(format!("non-canonical {label} pattern {item:?}")));
    }
  }
  for item in prefixes {
    if normalize_hash_prefix(item)?.as_ref() != item.as_str() {
      return Err(IntegrityError::Serialization(format!("non-canonical {label} hash prefix {item:?}")));
    }
  }
  if !prefixes.windows(2).all(|w| w[0] < w[1]) {
    return Err(IntegrityError::Serialization(format!("{label} {name:?} path_hash_prefixes must be strictly sorted and unique")));
  }
  Ok(())
}

fn normalize_items(items: &mut [String], normalize: fn(&str) -> Result<Cow<'_, str>, IntegrityError>) -> Result<(), IntegrityError> {
  for item in items {
    if let Cow::Owned(owned) = normalize(item)? {
      *item = owned;
    }
  }
  Ok(())
}

pub(super) fn normalize_hash_prefix(raw: &str) -> Result<Cow<'_, str>, IntegrityError> {
  if raw.is_empty() {
    return Err(IntegrityError::PolicyViolation("path delegation hash prefix cannot be empty".into()));
  }
  check_limit(raw.len(), PathDelegation::MAX_HASH_PREFIX_BYTES, "path delegation hash prefix bytes")?;
  let mut has_upper = false;
  for &b in raw.as_bytes() {
    if !b.is_ascii_hexdigit() {
      return Err(IntegrityError::PolicyViolation(format!("path delegation hash prefix must contain only ASCII hex characters: {raw:?}")));
    }
    if b.is_ascii_uppercase() {
      has_upper = true;
    }
  }
  if has_upper { Ok(Cow::Owned(raw.to_ascii_lowercase())) } else { Ok(Cow::Borrowed(raw)) }
}

/// O(log P) prefix match against strictly sorted canonical lowercase hex prefixes.
pub(super) fn hash_prefix_matches(prefixes: &[String], digest_hex: &str) -> bool {
  let idx = prefixes.partition_point(|p| p.as_str() <= digest_hex);
  if idx == 0 {
    return false;
  }
  let cand = prefixes[idx - 1].as_str();
  if digest_hex.starts_with(cand) {
    return true;
  }
  // If a shorter prefix exists earlier in the sorted slice, it must also be a prefix of `cand`,
  // hence its length is bounded by `lcp(cand, digest_hex)`.
  let lcp = cand.bytes().zip(digest_hex.bytes()).take_while(|(a, b)| a == b).count();
  let mut hi = idx - 1;
  for len in (1..=lcp).rev() {
    if hi == 0 {
      break;
    }
    match prefixes[..hi].binary_search_by(|p| p.as_str().cmp(&digest_hex[..len])) {
      Ok(_) => return true,
      Err(pos) => hi = pos,
    }
  }
  false
}

pub(super) fn validate_delegation_name(name: &str) -> Result<(), IntegrityError> {
  check_bounded_str(name.len(), PathDelegation::MAX_NAME_BYTES, "path delegation name bytes", Some("path delegation name cannot be empty"))?;
  (!name.chars().any(char::is_control)).then_some(()).ok_or_else(|| IntegrityError::PolicyViolation(format!("path delegation name must not contain control characters: {name:?}")))
}

fn normalize_path_inner<'a>(raw: &'a str, allow_trailing_slash: bool, kind: &'static str) -> Result<Cow<'a, str>, IntegrityError> {
  if raw.is_empty() {
    return Err(IntegrityError::PolicyViolation(format!("{kind} cannot be empty")));
  }
  check_limit(raw.len(), PathDelegation::MAX_PATH_BYTES, kind)?;
  if raw.chars().any(|c| c.is_control() || c == '\\') {
    return Err(IntegrityError::PolicyViolation(format!("{kind} must not contain control characters or backslashes: {raw:?}")));
  }
  let keep_trailing_slash = allow_trailing_slash && raw.ends_with('/');
  let mut needs_alloc = raw.starts_with('/') || (!keep_trailing_slash && raw.ends_with('/'));
  let mut has_segment = false;
  for seg in raw.split('/') {
    match seg {
      ".." => return Err(IntegrityError::PolicyViolation(format!("{kind} must not contain '..' traversal segments: {raw:?}"))),
      "" | "." => needs_alloc = true,
      _ => has_segment = true,
    }
  }
  if !has_segment {
    return Err(IntegrityError::PolicyViolation(format!("{kind} must contain at least one path segment: {raw:?}")));
  }
  // If raw only had a single trailing slash for a prefix pattern and no other normalization needed,
  // borrow it directly without allocating.
  if keep_trailing_slash && !raw.starts_with('/') && raw.strip_suffix('/').is_some_and(|s| s.split('/').all(|seg| !seg.is_empty() && seg != ".")) {
    return Ok(Cow::Borrowed(raw));
  }
  if !needs_alloc {
    return Ok(Cow::Borrowed(raw));
  }
  let mut out = String::with_capacity(raw.len());
  for seg in raw.split('/') {
    if seg.is_empty() || seg == "." {
      continue;
    }
    if !out.is_empty() {
      out.push('/');
    }
    out.push_str(seg);
  }
  if keep_trailing_slash {
    out.push('/');
  }
  Ok(Cow::Owned(out))
}

pub(super) fn normalize_target_path(raw: &str) -> Result<Cow<'_, str>, IntegrityError> {
  normalize_path_inner(raw, false, "target path bytes")
}

pub(super) fn normalize_path_pattern(raw: &str) -> Result<Cow<'_, str>, IntegrityError> {
  normalize_path_inner(raw, true, "path delegation pattern bytes")
}

/// Deterministic zero-regex matcher supporting exact paths, segment prefixes (`dir/`),
/// single-segment `*` / `?` wildcards, and multi-segment `**` wildcards over UTF-8 target paths.
pub(super) fn pattern_matches(pattern: &str, text: &str) -> bool {
  let has_wildcards = pattern.bytes().any(|b| b == b'*' || b == b'?');
  if !has_wildcards {
    return if pattern.ends_with('/') { text.starts_with(pattern) } else { text == pattern };
  }
  if pattern.ends_with('/') {
    return wildcard_match(pattern, "") || text.match_indices('/').any(|(idx, _)| wildcard_match(pattern, &text[..=idx]));
  }
  wildcard_match(pattern, text)
}

/// Extracts the longest literal directory prefix (ending in `/`) before the first wildcard segment.
fn literal_dir_prefix(pattern: &str) -> &str {
  let mut last_slash_end = 0usize;
  for (i, &b) in pattern.as_bytes().iter().enumerate() {
    if b == b'*' || b == b'?' {
      return &pattern[..last_slash_end];
    }
    if b == b'/' {
      last_slash_end = i + 1;
    }
  }
  pattern
}

/// Common pattern/hash-prefix accessors shared by [`PathDelegation`] and TUF [`super::DelegatedRole`]
/// for zero-allocation indexed delegation matching.
pub(super) trait DelegationRule {
  fn roles_bits(&self) -> u8;
  fn path_patterns(&self) -> &[String];
  fn path_hash_prefixes(&self) -> &[String];
  #[inline]
  fn uses_hash_prefixes(&self) -> bool {
    !self.path_hash_prefixes().is_empty()
  }
}

impl DelegationRule for PathDelegation {
  #[inline]
  fn roles_bits(&self) -> u8 {
    self.roles.bits()
  }
  #[inline]
  fn path_patterns(&self) -> &[String] {
    &self.path_patterns
  }
  #[inline]
  fn path_hash_prefixes(&self) -> &[String] {
    &self.path_hash_prefixes
  }
}

/// Iterates set rule indices in a 256-bit delegation match mask in ascending declaration order.
#[inline]
pub(super) fn for_each_rule_bit<B>(mask: &[u64; 4], mut f: impl FnMut(usize) -> core::ops::ControlFlow<B>) -> core::ops::ControlFlow<B> {
  for (word_idx, &word) in mask.iter().enumerate() {
    let mut w = word;
    while w != 0 {
      let tz = w.trailing_zeros() as usize;
      w &= w - 1;
      f((word_idx << 6) + tz)?;
    }
  }
  core::ops::ControlFlow::Continue(())
}

/// Precompiled zero-regex delegation index for O(1) exact/prefix/hash-bin lookup and
/// prefix-pruned wildcard evaluation with zero heap allocations during lookup.
#[derive(Debug, Clone, Default)]
pub(super) struct DelegationIndex {
  exact_paths: FxHashMap<String, Vec<u16>>,
  dir_prefixes: FxHashMap<String, Vec<u16>>,
  prefix_wildcards: FxHashMap<String, Vec<(u16, u16)>>,
  root_wildcards: Vec<(u16, u16)>,
  has_hash_prefixes: bool,
  hash_nibble_buckets: [Vec<u16>; 16],
  hash_byte_exact: FxHashMap<u8, Vec<u16>>,
  hash_byte_long: FxHashMap<u8, Vec<u16>>,
}

#[inline(always)]
fn set_rule_bit(bits: &mut [u64; 4], idx: u16) {
  let i = idx as usize;
  bits[i >> 6] |= 1u64 << (i & 63);
}

#[inline(always)]
fn push_unique_u16(vec: &mut Vec<u16>, val: u16) {
  if vec.last().copied() != Some(val) {
    vec.push(val);
  }
}

#[inline]
fn parse_hex_nibble(b: u8) -> u8 {
  match b {
    b'0'..=b'9' => b - b'0',
    b'a'..=b'f' => b - b'a' + 10,
    _ => 0,
  }
}

#[inline]
fn mark_matching_rules<R: DelegationRule>(matched: &mut [u64; 4], delegations: &[R], rules: &[u16], role_mask: u8) {
  for &r in rules {
    if (delegations[r as usize].roles_bits() & role_mask) != 0 {
      set_rule_bit(matched, r);
    }
  }
}

#[inline]
fn mark_matching_wildcards<R: DelegationRule>(matched: &mut [u64; 4], delegations: &[R], entries: &[(u16, u16)], normalized_path: &str, role_mask: u8) {
  for &(r, pat_idx) in entries {
    let ri = r as usize;
    if (matched[ri >> 6] & (1u64 << (ri & 63))) != 0 {
      continue;
    }
    let rule = &delegations[ri];
    if (rule.roles_bits() & role_mask) != 0 && pattern_matches(&rule.path_patterns()[pat_idx as usize], normalized_path) {
      set_rule_bit(matched, r);
    }
  }
}

impl DelegationIndex {
  pub(super) fn from_rules<R: DelegationRule>(delegations: &[R]) -> Self {
    let mut index = Self::default();
    index.rebuild(delegations);
    index
  }

  pub(super) fn rebuild<R: DelegationRule>(&mut self, delegations: &[R]) {
    self.exact_paths.clear();
    self.dir_prefixes.clear();
    self.prefix_wildcards.clear();
    self.root_wildcards.clear();
    self.has_hash_prefixes = false;
    for b in &mut self.hash_nibble_buckets {
      b.clear();
    }
    self.hash_byte_exact.clear();
    self.hash_byte_long.clear();

    for (rule_idx, rule) in delegations.iter().enumerate() {
      let r = rule_idx as u16;
      if rule.uses_hash_prefixes() {
        self.has_hash_prefixes = true;
        for prefix in rule.path_hash_prefixes() {
          let pb = prefix.as_bytes();
          if pb.len() == 1 {
            let nib = parse_hex_nibble(pb[0]) as usize;
            push_unique_u16(&mut self.hash_nibble_buckets[nib], r);
          } else if pb.len() >= 2 {
            let byte = (parse_hex_nibble(pb[0]) << 4) | parse_hex_nibble(pb[1]);
            if pb.len() == 2 {
              push_unique_u16(self.hash_byte_exact.entry(byte).or_default(), r);
            } else {
              push_unique_u16(self.hash_byte_long.entry(byte).or_default(), r);
            }
          }
        }
        continue;
      }
      for (pat_idx, pat) in rule.path_patterns().iter().enumerate() {
        let has_wild = pat.bytes().any(|b| b == b'*' || b == b'?');
        if !has_wild {
          if pat.ends_with('/') {
            push_unique_u16(self.dir_prefixes.entry(pat.clone()).or_default(), r);
          } else {
            push_unique_u16(self.exact_paths.entry(pat.clone()).or_default(), r);
          }
        } else {
          let pfx = literal_dir_prefix(pat);
          if pfx.is_empty() {
            self.root_wildcards.push((r, pat_idx as u16));
          } else {
            self.prefix_wildcards.entry(pfx.to_owned()).or_default().push((r, pat_idx as u16));
          }
        }
      }
    }
  }

  /// Returns a 256-bit mask of delegation indices (in `delegations`) matching `normalized_path`
  /// whose `roles` overlap `role_mask`, with zero heap allocations.
  #[inline]
  pub(super) fn match_rules<R: DelegationRule>(&self, delegations: &[R], normalized_path: &str, role_mask: u8) -> [u64; 4] {
    self.match_rules_with_digest(delegations, normalized_path, role_mask, &mut None)
  }

  /// Same as [`Self::match_rules`], reusing a lazily computed target-path BLAKE3 digest across
  /// multiple delegation levels when hash-prefix rules are present.
  pub(super) fn match_rules_with_digest<R: DelegationRule>(&self, delegations: &[R], normalized_path: &str, role_mask: u8, target_digest: &mut Option<Blake3Hash>) -> [u64; 4] {
    let mut matched = [0u64; 4];

    if let Some(rules) = self.exact_paths.get(normalized_path) {
      mark_matching_rules(&mut matched, delegations, rules, role_mask);
    }

    let check_dir = !self.dir_prefixes.is_empty();
    let check_pw = !self.prefix_wildcards.is_empty();
    if check_dir || check_pw {
      let bytes = normalized_path.as_bytes();
      for (i, &b) in bytes.iter().enumerate() {
        if b != b'/' {
          continue;
        }
        let prefix = &normalized_path[..=i];
        if check_dir && let Some(rules) = self.dir_prefixes.get(prefix) {
          mark_matching_rules(&mut matched, delegations, rules, role_mask);
        }
        if check_pw && let Some(entries) = self.prefix_wildcards.get(prefix) {
          mark_matching_wildcards(&mut matched, delegations, entries, normalized_path, role_mask);
        }
      }
    }

    mark_matching_wildcards(&mut matched, delegations, &self.root_wildcards, normalized_path, role_mask);

    if self.has_hash_prefixes {
      let digest = *target_digest.get_or_insert_with(|| crate::hash::blake3_hash(normalized_path.as_bytes()));
      let b0 = digest.as_bytes()[0];
      mark_matching_rules(&mut matched, delegations, &self.hash_nibble_buckets[(b0 >> 4) as usize], role_mask);
      if let Some(rules) = self.hash_byte_exact.get(&b0) {
        mark_matching_rules(&mut matched, delegations, rules, role_mask);
      }
      if let Some(rules) = self.hash_byte_long.get(&b0) {
        let mut hex_buf: Option<[u8; 64]> = None;
        for &r in rules {
          let ri = r as usize;
          if (matched[ri >> 6] & (1u64 << (ri & 63))) != 0 {
            continue;
          }
          let rule = &delegations[ri];
          if (rule.roles_bits() & role_mask) == 0 {
            continue;
          }
          let buf = hex_buf.get_or_insert_with(|| crate::codec::encode_hex_lower_stack::<32, 64>(digest.as_bytes()));
          if hash_prefix_matches(rule.path_hash_prefixes(), core::str::from_utf8(buf).unwrap_or("")) {
            set_rule_bit(&mut matched, r);
          }
        }
      }
    }

    matched
  }
}

/// Linear-time single-segment glob matching with `*` (zero or more UTF-8 chars) and `?` (one UTF-8 char).
/// Neither `pattern` nor `text` contains `'/'`.
fn segment_wildcard_match(pattern: &str, text: &str) -> bool {
  let (pb, tb) = (pattern.as_bytes(), text.as_bytes());
  let (mut pi, mut ti) = (0usize, 0usize);
  let (mut star_pi, mut star_ti) = (None, 0usize);
  while ti < tb.len() {
    if pi < pb.len() && pb[pi] == b'*' {
      star_pi = Some(pi);
      pi += 1;
      star_ti = ti;
    } else if pi < pb.len() && pb[pi] == b'?' {
      pi += 1;
      ti += text[ti..].chars().next().map_or(1, char::len_utf8);
    } else if pi < pb.len() {
      let Some(pc) = pattern[pi..].chars().next() else { break };
      let Some(tc) = text[ti..].chars().next() else { break };
      if pc == tc {
        pi += pc.len_utf8();
        ti += tc.len_utf8();
      } else if let Some(sp) = star_pi {
        pi = sp + 1;
        star_ti += text[star_ti..].chars().next().map_or(1, char::len_utf8);
        ti = star_ti;
      } else {
        return false;
      }
    } else if let Some(sp) = star_pi {
      pi = sp + 1;
      star_ti += text[star_ti..].chars().next().map_or(1, char::len_utf8);
      ti = star_ti;
    } else {
      return false;
    }
  }
  while pi < pb.len() && pb[pi] == b'*' {
    pi += 1;
  }
  pi == pb.len()
}

/// Stack-allocated zero-heap globstar DP over slices of `Copy + Eq` tokens (ASCII bytes or UTF-8 chars).
fn globstar_dp<T: Copy + Eq>(p_tokens: &[T], t_tokens: &[T], star: T, qmark: T, slash: T) -> bool {
  let n = t_tokens.len();
  let mut dp_stack = [false; PathDelegation::MAX_PATH_BYTES + 1];
  let mut next_stack = [false; PathDelegation::MAX_PATH_BYTES + 1];
  let mut dp_heap;
  let mut next_heap;
  let (dp, next): (&mut [bool], &mut [bool]) = if n <= PathDelegation::MAX_PATH_BYTES {
    (&mut dp_stack[..=n], &mut next_stack[..=n])
  } else {
    dp_heap = vec![false; n + 1];
    next_heap = vec![false; n + 1];
    (&mut dp_heap, &mut next_heap)
  };
  dp[0] = true;

  let mut pi = 0usize;
  while pi < p_tokens.len() {
    next.fill(false);
    if p_tokens[pi] == star {
      let start = pi;
      while pi < p_tokens.len() && p_tokens[pi] == star {
        pi += 1;
      }
      if pi - start >= 2 {
        let is_seg_start = start == 0 || p_tokens[start - 1] == slash;
        if is_seg_start && pi < p_tokens.len() && p_tokens[pi] == slash {
          pi += 1;
          let mut active = false;
          for j in 0..=n {
            if dp[j] {
              next[j] = true;
              active = true;
            }
            if active && j < n && t_tokens[j] == slash {
              next[j + 1] = true;
            }
          }
        } else {
          let mut active = false;
          for j in 0..=n {
            if dp[j] {
              active = true;
            }
            if active {
              next[j] = true;
            }
          }
        }
      } else {
        let mut active = false;
        for j in 0..=n {
          if dp[j] {
            active = true;
          }
          if active {
            next[j] = true;
          }
          if j < n && t_tokens[j] == slash {
            active = false;
          }
        }
      }
    } else if p_tokens[pi] == qmark {
      pi += 1;
      for j in 0..n {
        if dp[j] && t_tokens[j] != slash {
          next[j + 1] = true;
        }
      }
    } else {
      let pc = p_tokens[pi];
      pi += 1;
      for j in 0..n {
        if dp[j] && t_tokens[j] == pc {
          next[j + 1] = true;
        }
      }
    }
    dp.copy_from_slice(next);
    if !dp.iter().any(|&b| b) {
      return false;
    }
  }
  dp[n]
}

/// Path-aware glob matching:
/// - `*` matches zero or more non-`/` UTF-8 characters (never crosses `/`).
/// - `?` matches one non-`/` UTF-8 scalar value.
/// - `**` matches zero or more UTF-8 characters including `/` (`**/` also matches zero segments).
fn wildcard_match(pattern: &str, text: &str) -> bool {
  if !pattern.contains("**") {
    let mut p_segs = pattern.split('/');
    let mut t_segs = text.split('/');
    loop {
      match (p_segs.next(), t_segs.next()) {
        (Some(p), Some(t)) => {
          if !segment_wildcard_match(p, t) {
            return false;
          }
        }
        (None, None) => return true,
        _ => return false,
      }
    }
  }

  if pattern.is_ascii() && text.is_ascii() {
    return globstar_dp(pattern.as_bytes(), text.as_bytes(), b'*', b'?', b'/');
  }

  if pattern.len() <= PathDelegation::MAX_PATH_BYTES && text.len() <= PathDelegation::MAX_PATH_BYTES {
    let mut p_buf = ['\0'; PathDelegation::MAX_PATH_BYTES];
    let mut t_buf = ['\0'; PathDelegation::MAX_PATH_BYTES];
    let mut pn = 0usize;
    for c in pattern.chars() {
      p_buf[pn] = c;
      pn += 1;
    }
    let mut tn = 0usize;
    for c in text.chars() {
      t_buf[tn] = c;
      tn += 1;
    }
    return globstar_dp(&p_buf[..pn], &t_buf[..tn], '*', '?', '/');
  }

  let p_chars: Vec<char> = pattern.chars().collect();
  let t_chars: Vec<char> = text.chars().collect();
  globstar_dp(&p_chars, &t_chars, '*', '?', '/')
}
