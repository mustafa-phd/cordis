use crate::{
  error::WasmHostError,
  topic_trie::{DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS, TopicTrie, validate_messaging_topic, validate_messaging_topic_pattern},
};

/// Compiled NATS-compatible messaging topic allowlist matcher backed by `TopicTrie`.
///
/// Exact literal topics resolve in O(1) via `FxHashMap`; `*` and trailing `>` wildcard patterns
/// resolve in O(segment depth) with zero heap allocations during lookup.
#[derive(Debug, Default, Clone)]
pub struct MessagingTopicMatcher {
  trie: TopicTrie<()>,
}

impl MessagingTopicMatcher {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn compile<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Result<Self, WasmHostError> {
    let mut matcher = Self::empty();
    let mut count = 0usize;
    for raw in patterns {
      count += 1;
      if count > DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS {
        return Err(WasmHostError::InvalidManifest(format!("messaging topic allowlist pattern count exceeds maximum ({DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS})")));
      }
      validate_messaging_topic_pattern(raw).map_err(WasmHostError::InvalidManifest)?;
      let _ = matcher.trie.get_or_insert_with(raw, || ());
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

  pub(super) fn merge(&mut self, other: &Self) {
    if other.is_empty() {
      return;
    }
    other.trie.for_each_exact(|pat| {
      let _ = self.trie.get_or_insert_with(pat, || ());
    });
    other.trie.for_each_wildcard_pattern(|pat| {
      let _ = self.trie.get_or_insert_with(pat, || ());
    });
  }

  /// Returns a sound and complete intersection of `self` and `ceiling`.
  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    if self.is_empty() || ceiling.is_empty() {
      return Self::empty();
    }
    let mut out = Self::empty();
    if self.trie.wildcard_count() == 0 && ceiling.trie.wildcard_count() == 0 {
      let (small, large) = if self.trie.len() <= ceiling.trie.len() { (&self.trie, &ceiling.trie) } else { (&ceiling.trie, &self.trie) };
      small.for_each_exact(|topic| {
        if large.contains_exact(topic) {
          let _ = out.trie.get_or_insert_with(topic, || ());
        }
      });
      return out;
    }
    self.trie.for_each_exact(|topic| {
      if ceiling.is_allowed(topic) {
        let _ = out.trie.get_or_insert_with(topic, || ());
      }
    });
    ceiling.trie.for_each_exact(|topic| {
      if self.is_allowed(topic) {
        let _ = out.trie.get_or_insert_with(topic, || ());
      }
    });
    if self.trie.wildcard_count() > 0 && ceiling.trie.wildcard_count() > 0 {
      self.trie.intersect_wildcards(&ceiling.trie, |inter| {
        let _ = out.trie.get_or_insert_with(inter, || ());
      });
    }
    out
  }
}
