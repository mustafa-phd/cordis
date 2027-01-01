use super::KeyRoles;
use crate::error::{IntegrityError, check_bounded_str, check_limit};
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
    normalize_items(&mut self.path_patterns, normalize_path_pattern)?;
    if !self.path_hash_prefixes.is_empty() {
      normalize_items(&mut self.path_hash_prefixes, normalize_hash_prefix)?;
      self.path_hash_prefixes.sort_unstable();
      self.path_hash_prefixes.dedup();
    }
    Ok(())
  }

  /// Validates that this delegation is already in canonical wire form.
  pub(super) fn validate_canonical(&self) -> Result<(), IntegrityError> {
    self.validate_common()?;
    if !self.key_ids.windows(2).all(|w| w[0] < w[1]) {
      return Err(IntegrityError::Serialization(format!("path delegation {:?} key_ids must be strictly sorted and unique", self.name)));
    }
    check_canonical_items(&self.path_patterns, normalize_path_pattern, "path delegation pattern")?;
    check_canonical_items(&self.path_hash_prefixes, normalize_hash_prefix, "path delegation hash prefix")?;
    if !self.path_hash_prefixes.windows(2).all(|w| w[0] < w[1]) {
      return Err(IntegrityError::Serialization(format!("path delegation {:?} path_hash_prefixes must be strictly sorted and unique", self.name)));
    }
    Ok(())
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

fn normalize_items(items: &mut [String], normalize: fn(&str) -> Result<Cow<'_, str>, IntegrityError>) -> Result<(), IntegrityError> {
  for item in items {
    if let Cow::Owned(owned) = normalize(item)? {
      *item = owned;
    }
  }
  Ok(())
}

fn check_canonical_items(items: &[String], normalize: fn(&str) -> Result<Cow<'_, str>, IntegrityError>, label: &str) -> Result<(), IntegrityError> {
  for item in items {
    if normalize(item)?.as_ref() != item.as_str() {
      return Err(IntegrityError::Serialization(format!("non-canonical {label} {item:?}")));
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
fn hash_prefix_matches(prefixes: &[String], digest_hex: &str) -> bool {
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
fn pattern_matches(pattern: &str, text: &str) -> bool {
  let has_wildcards = pattern.bytes().any(|b| b == b'*' || b == b'?');
  if !has_wildcards {
    return if pattern.ends_with('/') { text.starts_with(pattern) } else { text == pattern };
  }
  if pattern.ends_with('/') {
    return wildcard_match(pattern, "") || text.match_indices('/').any(|(idx, _)| wildcard_match(pattern, &text[..=idx]));
  }
  wildcard_match(pattern, text)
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

  let text_chars: Vec<char> = text.chars().collect();
  let n = text_chars.len();
  let mut dp = vec![false; n + 1];
  let mut next = vec![false; n + 1];
  dp[0] = true;

  let p_chars: Vec<char> = pattern.chars().collect();
  let mut pi = 0usize;
  while pi < p_chars.len() {
    next.fill(false);
    if p_chars[pi] == '*' {
      let start = pi;
      while pi < p_chars.len() && p_chars[pi] == '*' {
        pi += 1;
      }
      if pi - start >= 2 {
        let is_seg_start = start == 0 || p_chars[start - 1] == '/';
        if is_seg_start && pi < p_chars.len() && p_chars[pi] == '/' {
          pi += 1;
          let mut active = false;
          for j in 0..=n {
            if dp[j] {
              next[j] = true;
              active = true;
            }
            if active && j < n && text_chars[j] == '/' {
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
          if j < n && text_chars[j] == '/' {
            active = false;
          }
        }
      }
    } else if p_chars[pi] == '?' {
      pi += 1;
      for j in 0..n {
        if dp[j] && text_chars[j] != '/' {
          next[j + 1] = true;
        }
      }
    } else {
      let pc = p_chars[pi];
      pi += 1;
      for j in 0..n {
        if dp[j] && text_chars[j] == pc {
          next[j + 1] = true;
        }
      }
    }
    core::mem::swap(&mut dp, &mut next);
    if !dp.iter().any(|&b| b) {
      return false;
    }
  }
  dp[n]
}
