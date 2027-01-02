use crate::{
  error::WasmHostError,
  topic_trie::{DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS, TopicTrie, validate_messaging_topic, validate_messaging_topic_pattern},
};

/// Compiled NATS-compatible messaging topic allowlist matcher backed by `TopicTrie`.
///
/// Exact literal topics resolve in O(1) via `FxHashMap`; `*` and trailing `>` wildcard patterns
/// resolve in O(segment depth) with zero heap allocations during lookup.
#[derive(Debug, Clone)]
pub struct MessagingTopicMatcher {
  trie: TopicTrie<()>,
  max_patterns: usize,
}

impl Default for MessagingTopicMatcher {
  fn default() -> Self {
    Self::with_max_patterns(DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS)
  }
}

impl MessagingTopicMatcher {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn with_max_patterns(max_patterns: usize) -> Self {
    Self { trie: TopicTrie::default(), max_patterns }
  }

  #[inline]
  pub fn max_patterns(&self) -> usize {
    self.max_patterns
  }

  fn cap_exceeded_err(max_patterns: usize) -> WasmHostError {
    WasmHostError::InvalidManifest(format!("messaging topic allowlist pattern count exceeds maximum ({max_patterns})"))
  }

  fn try_insert(&mut self, pattern: &str) -> Result<(), WasmHostError> {
    self.trie.try_insert_with(pattern, self.max_patterns, || ()).map(|_| ()).map_err(|()| Self::cap_exceeded_err(self.max_patterns))
  }

  pub fn compile<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Result<Self, WasmHostError> {
    let mut matcher = Self::empty();
    let mut count = 0usize;
    for raw in patterns {
      count += 1;
      if count > matcher.max_patterns {
        return Err(Self::cap_exceeded_err(matcher.max_patterns));
      }
      validate_messaging_topic_pattern(raw).map_err(WasmHostError::InvalidManifest)?;
      matcher.try_insert(raw)?;
    }
    Ok(matcher)
  }

  #[inline]
  pub fn is_empty(&self) -> bool {
    self.trie.is_empty()
  }

  #[inline]
  pub fn len(&self) -> usize {
    self.trie.len()
  }

  pub(in crate::runtime) fn canonical_patterns(&self) -> Vec<String> {
    let mut out = Vec::with_capacity(self.trie.len());
    self.trie.for_each_exact(|p| out.push(p.to_owned()));
    let _ = self.trie.try_for_each_wildcard_pattern(|p| {
      out.push(p.to_owned());
      Ok::<(), ()>(())
    });
    out.sort_unstable();
    out
  }

  /// Returns `true` if concrete `topic` is permitted by this matcher.
  #[inline]
  pub fn is_allowed(&self, topic: &str) -> bool {
    if self.trie.is_empty() {
      return false;
    }
    if self.trie.contains_exact(topic) {
      return true;
    }
    if self.trie.wildcard_count() == 0 {
      return false;
    }
    validate_messaging_topic(topic).is_ok() && self.trie.matches_wildcard(topic)
  }

  /// Returns `true` if concrete topic or wildcard `pattern` is subsumed by this matcher.
  #[inline]
  pub fn is_pattern_allowed(&self, pattern: &str) -> bool {
    if self.trie.is_empty() {
      return false;
    }
    if self.trie.contains_exact(pattern) {
      return true;
    }
    if self.trie.wildcard_count() == 0 {
      return false;
    }
    validate_messaging_topic_pattern(pattern).is_ok() && self.trie.subsumes_pattern(pattern)
  }

  /// Alias for [`Self::is_allowed`] for ergonomic exact and wildcard checks.
  #[inline]
  pub fn contains(&self, topic: &str) -> bool {
    self.is_allowed(topic)
  }

  pub(super) fn try_merge(&mut self, other: &Self) -> Result<(), WasmHostError> {
    if other.is_empty() {
      return Ok(());
    }
    let cap = self.max_patterns.min(other.max_patterns);
    let mut staged = self.clone();
    staged.max_patterns = cap;
    if staged.len() > cap {
      return Err(Self::cap_exceeded_err(cap));
    }
    let mut err = None;
    other.trie.for_each_exact(|pat| {
      if err.is_none()
        && let Err(e) = staged.try_insert(pat)
      {
        err = Some(e);
      }
    });
    if let Some(e) = err {
      return Err(e);
    }
    other.trie.try_for_each_wildcard_pattern(|pat| staged.try_insert(pat))?;
    *self = staged;
    Ok(())
  }

  pub(super) fn merge(&mut self, other: &Self) {
    let cap = self.max_patterns.min(other.max_patterns);
    if self.try_merge(other).is_err() {
      *self = Self::with_max_patterns(cap);
    }
  }

  /// Returns a sound and complete intersection of `self` and `ceiling`, returning an error if
  /// the resulting pattern count would exceed the configured pattern cap.
  pub fn try_clamp_to(&self, ceiling: &Self) -> Result<Self, WasmHostError> {
    let cap = self.max_patterns.min(ceiling.max_patterns);
    if self.is_empty() || ceiling.is_empty() {
      return Ok(Self::with_max_patterns(cap));
    }
    let mut out = Self::with_max_patterns(cap);
    if self.trie.wildcard_count() == 0 && ceiling.trie.wildcard_count() == 0 {
      let (small, large) = if self.trie.len() <= ceiling.trie.len() { (&self.trie, &ceiling.trie) } else { (&ceiling.trie, &self.trie) };
      let mut err = None;
      small.for_each_exact(|topic| {
        if err.is_none()
          && large.contains_exact(topic)
          && let Err(e) = out.try_insert(topic)
        {
          err = Some(e);
        }
      });
      return match err {
        Some(e) => Err(e),
        None => Ok(out),
      };
    }
    if self.trie.wildcard_count() > 0 && ceiling.trie.wildcard_count() > 0 {
      self.trie.intersect_wildcards(&ceiling.trie, |inter| {
        if out.is_pattern_allowed(inter) {
          return Ok(());
        }
        out.try_insert(inter)
      })?;
    }
    let mut err = None;
    self.trie.for_each_exact(|topic| {
      if err.is_none()
        && ceiling.is_allowed(topic)
        && !out.is_allowed(topic)
        && let Err(e) = out.try_insert(topic)
      {
        err = Some(e);
      }
    });
    if let Some(e) = err {
      return Err(e);
    }
    ceiling.trie.for_each_exact(|topic| {
      if err.is_none()
        && self.is_allowed(topic)
        && !out.is_allowed(topic)
        && let Err(e) = out.try_insert(topic)
      {
        err = Some(e);
      }
    });
    if let Some(e) = err {
      return Err(e);
    }
    Ok(out)
  }

  /// Returns a sound and complete intersection of `self` and `ceiling`, failing closed (empty)
  /// if the resulting pattern count would exceed the configured pattern cap.
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    let cap = self.max_patterns.min(ceiling.max_patterns);
    self.try_clamp_to(ceiling).unwrap_or_else(|_| Self::with_max_patterns(cap))
  }
}
