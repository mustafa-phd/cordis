#[cfg(not(target_arch = "wasm32"))]
use cordis_integrity::fxhash::FxHashMap;

pub const DEFAULT_MAX_MESSAGING_TOPIC_BYTES: usize = 256;
pub const DEFAULT_MAX_MESSAGING_TOPIC_PATTERNS: usize = 256;

fn validate_topic_base(input: &str, kind: &str) -> Result<(), String> {
  if input.is_empty() {
    return Err(format!("invalid messaging {kind}: cannot be empty"));
  }
  if input.len() > DEFAULT_MAX_MESSAGING_TOPIC_BYTES {
    return Err(format!("invalid messaging {kind}: length {} exceeds maximum ({DEFAULT_MAX_MESSAGING_TOPIC_BYTES} bytes)", input.len()));
  }
  if input.as_bytes().contains(&0) {
    return Err(format!("invalid messaging {kind}: contains NUL byte"));
  }
  if input.chars().any(char::is_whitespace) {
    return Err(format!("invalid messaging {kind}: cannot contain whitespace"));
  }
  Ok(())
}

/// Validates a concrete `wasi:messaging` publish or request topic (NATS dot-delimited subject without wildcards).
pub fn validate_messaging_topic(topic: &str) -> Result<(), String> {
  validate_topic_base(topic, "topic")?;
  for token in topic.split('.') {
    if token.is_empty() {
      return Err("invalid messaging topic: cannot contain empty dot-delimited tokens".to_owned());
    }
    if token.contains('*') || token.contains('>') {
      return Err("invalid messaging topic: wildcards '*' and '>' are not allowed on concrete topics".to_owned());
    }
  }
  Ok(())
}

/// Validates a `wasi:messaging` subscription or allowlist pattern (NATS dot-delimited subject allowing whole-token `*` and trailing `>`).
pub fn validate_messaging_topic_pattern(pattern: &str) -> Result<(), String> {
  validate_topic_base(pattern, "topic pattern")?;
  let mut saw_gt = false;
  for token in pattern.split('.') {
    if saw_gt {
      return Err("invalid messaging topic pattern: '>' wildcard is only allowed as the final token".to_owned());
    }
    if token.is_empty() {
      return Err("invalid messaging topic pattern: cannot contain empty dot-delimited tokens".to_owned());
    }
    if token == ">" {
      saw_gt = true;
    } else if token != "*" && (token.contains('*') || token.contains('>')) {
      return Err("invalid messaging topic pattern: '*' and '>' must occupy an entire dot-delimited token".to_owned());
    }
  }
  Ok(())
}

/// Validates a `wasi:messaging` queue group name.
pub fn validate_queue_group(group: &str) -> Result<(), String> {
  validate_topic_base(group, "queue group")
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn is_wildcard_topic_pattern(pattern: &str) -> bool {
  pattern.as_bytes().iter().any(|&b| b == b'*' || b == b'>')
}

#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn split_first_segment(s: &str) -> (&str, Option<&str>) {
  match s.find('.') {
    Some(idx) => (&s[..idx], Some(&s[idx + 1..])),
    None => (s, None),
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
struct TrieNode<V> {
  children: FxHashMap<String, TrieNode<V>>,
  star: Option<Box<TrieNode<V>>>,
  gt: Option<V>,
  value: Option<V>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<V> Default for TrieNode<V> {
  fn default() -> Self {
    Self { children: FxHashMap::default(), star: None, gt: None, value: None }
  }
}

#[cfg(all(feature = "wasi-messaging", not(target_arch = "wasm32")))]
impl<V> TrieNode<V> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.value.is_none() && self.gt.is_none() && self.star.is_none() && self.children.is_empty()
  }
}

/// Shared zero-regex dot-segment trie with an `FxHashMap` O(1) exact-topic fast path.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub(crate) struct TopicTrie<V> {
  exact: FxHashMap<String, V>,
  wildcard_root: Option<Box<TrieNode<V>>>,
  wildcard_count: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl<V> Default for TopicTrie<V> {
  fn default() -> Self {
    Self { exact: FxHashMap::default(), wildcard_root: None, wildcard_count: 0 }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl<V> TopicTrie<V> {
  #[inline]
  pub(crate) fn is_empty(&self) -> bool {
    self.exact.is_empty() && self.wildcard_count == 0
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.exact.len() + self.wildcard_count
  }

  #[inline]
  pub(crate) fn wildcard_count(&self) -> usize {
    self.wildcard_count
  }

  #[inline]
  pub(crate) fn contains_exact(&self, topic: &str) -> bool {
    self.exact.contains_key(topic)
  }

  #[inline]
  #[cfg(feature = "wasi-messaging")]
  pub(crate) fn get_exact(&self, topic: &str) -> Option<&V> {
    self.exact.get(topic)
  }

  #[cfg(feature = "wasi-messaging")]
  pub(crate) fn get_pattern(&self, pattern: &str) -> Option<&V> {
    if !is_wildcard_topic_pattern(pattern) {
      return self.exact.get(pattern);
    }
    let mut node = self.wildcard_root.as_deref()?;
    for token in pattern.split('.') {
      if token == ">" {
        return node.gt.as_ref();
      }
      node = if token == "*" { node.star.as_deref()? } else { node.children.get(token)? };
    }
    node.value.as_ref()
  }

  fn get_wildcard_mut(&mut self, pattern: &str) -> Option<&mut V> {
    let mut node = self.wildcard_root.as_deref_mut()?;
    for token in pattern.split('.') {
      if token == ">" {
        return node.gt.as_mut();
      }
      node = if token == "*" { node.star.as_deref_mut()? } else { node.children.get_mut(token)? };
    }
    node.value.as_mut()
  }

  pub(crate) fn try_insert_with(&mut self, pattern: &str, max_patterns: usize, init: impl FnOnce() -> V) -> Result<&mut V, ()> {
    if !is_wildcard_topic_pattern(pattern) {
      if self.exact.contains_key(pattern) {
        return Ok(self.exact.entry(pattern.to_owned()).or_insert_with(init));
      }
      if self.len() >= max_patterns {
        return Err(());
      }
      return Ok(self.exact.entry(pattern.to_owned()).or_insert_with(init));
    }
    if self.len() >= max_patterns {
      return self.get_wildcard_mut(pattern).ok_or(());
    }
    Ok(self.get_or_insert_with(pattern, init))
  }

  pub(crate) fn get_or_insert_with(&mut self, pattern: &str, init: impl FnOnce() -> V) -> &mut V {
    if !is_wildcard_topic_pattern(pattern) {
      return self.exact.entry(pattern.to_owned()).or_insert_with(init);
    }
    let mut node = self.wildcard_root.get_or_insert_with(|| Box::new(TrieNode::default())).as_mut();
    for token in pattern.split('.') {
      if token == ">" {
        if node.gt.is_none() {
          self.wildcard_count += 1;
        }
        return node.gt.get_or_insert_with(init);
      }
      node = if token == "*" { node.star.get_or_insert_with(|| Box::new(TrieNode::default())).as_mut() } else { node.children.entry(token.to_owned()).or_default() };
    }
    if node.value.is_none() {
      self.wildcard_count += 1;
    }
    node.value.get_or_insert_with(init)
  }

  #[cfg(feature = "wasi-messaging")]
  pub(crate) fn mutate_and_prune(&mut self, pattern: &str, f: impl FnOnce(&mut V) -> bool) {
    if !is_wildcard_topic_pattern(pattern) {
      if let Some(val) = self.exact.get_mut(pattern)
        && f(val)
      {
        self.exact.remove(pattern);
      }
      return;
    }
    let Some(root) = self.wildcard_root.as_deref_mut() else {
      return;
    };
    let (removed, root_empty) = Self::remove_wildcard(root, pattern, f);
    if removed {
      self.wildcard_count = self.wildcard_count.saturating_sub(1);
    }
    if root_empty {
      self.wildcard_root = None;
    }
  }

  #[cfg(feature = "wasi-messaging")]
  fn remove_in_child(child: &mut TrieNode<V>, rest: Option<&str>, f: impl FnOnce(&mut V) -> bool) -> (bool, bool) {
    match rest {
      Some(next) => Self::remove_wildcard(child, next, f),
      None => {
        let mut removed = false;
        if let Some(val) = child.value.as_mut()
          && f(val)
        {
          child.value = None;
          removed = true;
        }
        (removed, child.is_empty())
      }
    }
  }

  #[cfg(feature = "wasi-messaging")]
  fn remove_wildcard(node: &mut TrieNode<V>, remaining: &str, f: impl FnOnce(&mut V) -> bool) -> (bool, bool) {
    let (seg, rest) = split_first_segment(remaining);
    let mut removed = false;
    if seg == ">" {
      if let Some(val) = node.gt.as_mut()
        && f(val)
      {
        node.gt = None;
        removed = true;
      }
    } else if seg == "*" {
      if let Some(star) = node.star.as_deref_mut() {
        let (r, child_empty) = Self::remove_in_child(star, rest, f);
        removed = r;
        if child_empty {
          node.star = None;
        }
      }
    } else if let Some(child) = node.children.get_mut(seg) {
      let (r, child_empty) = Self::remove_in_child(child, rest, f);
      removed = r;
      if child_empty {
        node.children.remove(seg);
      }
    }
    (removed, node.is_empty())
  }

  /// Zero-allocation lookup visiting all exact and wildcard entries matching concrete `topic`.
  #[cfg(feature = "wasi-messaging")]
  pub(crate) fn for_each_match<'a>(&'a self, topic: &str, mut f: impl FnMut(&'a V)) {
    if let Some(val) = self.exact.get(topic) {
      f(val);
    }
    if self.wildcard_count == 0 {
      return;
    }
    if let Some(root) = self.wildcard_root.as_deref() {
      Self::visit_wildcard(root, topic, &mut f);
    }
  }

  #[cfg(feature = "wasi-messaging")]
  fn visit_wildcard<'a>(node: &'a TrieNode<V>, remaining: &str, f: &mut impl FnMut(&'a V)) {
    if let Some(ref gt_val) = node.gt {
      f(gt_val);
    }
    let (seg, rest) = split_first_segment(remaining);
    match rest {
      Some(next) => {
        if let Some(child) = node.children.get(seg) {
          Self::visit_wildcard(child, next, f);
        }
        if let Some(star) = node.star.as_deref() {
          Self::visit_wildcard(star, next, f);
        }
      }
      None => {
        if let Some(child) = node.children.get(seg)
          && let Some(ref val) = child.value
        {
          f(val);
        }
        if let Some(star) = node.star.as_deref()
          && let Some(ref val) = star.value
        {
          f(val);
        }
      }
    }
  }

  /// Zero-allocation short-circuiting wildcard match check (assumes `topic` is a validated concrete topic).
  pub(crate) fn matches_wildcard(&self, topic: &str) -> bool {
    if self.wildcard_count == 0 {
      return false;
    }
    self.wildcard_root.as_deref().is_some_and(|root| Self::any_wildcard(root, topic))
  }

  fn any_wildcard(node: &TrieNode<V>, remaining: &str) -> bool {
    if node.gt.is_some() {
      return true;
    }
    let (seg, rest) = split_first_segment(remaining);
    match rest {
      Some(next) => node.children.get(seg).is_some_and(|c| Self::any_wildcard(c, next)) || node.star.as_deref().is_some_and(|s| Self::any_wildcard(s, next)),
      None => node.children.get(seg).is_some_and(|c| c.value.is_some()) || node.star.as_deref().is_some_and(|s| s.value.is_some()),
    }
  }

  /// Zero-allocation short-circuiting wildcard subsumption check (assumes `pattern` is a validated topic pattern).
  pub(crate) fn subsumes_pattern(&self, pattern: &str) -> bool {
    if self.wildcard_count == 0 {
      return false;
    }
    self.wildcard_root.as_deref().is_some_and(|root| Self::any_subsumes_pattern(root, pattern))
  }

  fn any_subsumes_pattern(node: &TrieNode<V>, remaining: &str) -> bool {
    if node.gt.is_some() {
      return true;
    }
    let (seg, rest) = split_first_segment(remaining);
    if seg == ">" {
      return false;
    }
    if seg == "*" {
      return match rest {
        Some(next) => node.star.as_deref().is_some_and(|s| Self::any_subsumes_pattern(s, next)),
        None => node.star.as_deref().is_some_and(|s| s.value.is_some()),
      };
    }
    match rest {
      Some(next) => node.children.get(seg).is_some_and(|c| Self::any_subsumes_pattern(c, next)) || node.star.as_deref().is_some_and(|s| Self::any_subsumes_pattern(s, next)),
      None => node.children.get(seg).is_some_and(|c| c.value.is_some()) || node.star.as_deref().is_some_and(|s| s.value.is_some()),
    }
  }

  pub(crate) fn for_each_exact<'a>(&'a self, mut f: impl FnMut(&'a str)) {
    for key in self.exact.keys() {
      f(key.as_str());
    }
  }

  pub(crate) fn try_for_each_wildcard_pattern<E>(&self, mut f: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    if let Some(root) = self.wildcard_root.as_deref() {
      let mut buf = String::new();
      Self::collect_wildcard_patterns(root, &mut buf, &mut f)?;
    }
    Ok(())
  }

  fn collect_wildcard_patterns<E>(node: &TrieNode<V>, buf: &mut String, f: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    if node.value.is_some() {
      f(buf.as_str())?;
    }
    if node.gt.is_some() {
      let prev = Self::push_seg(buf, ">");
      let res = f(buf.as_str());
      buf.truncate(prev);
      return res;
    }
    Self::collect_non_terminal_wildcards(node, buf, f)
  }

  pub(crate) fn intersect_wildcards<E>(&self, other: &Self, mut f: impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    if self.wildcard_count == 0 || other.wildcard_count == 0 {
      return Ok(());
    }
    if let (Some(ra), Some(rb)) = (self.wildcard_root.as_deref(), other.wildcard_root.as_deref()) {
      let mut buf = String::new();
      Self::intersect_nodes(ra, rb, &mut buf, &mut f)?;
    }
    Ok(())
  }

  fn push_seg(buf: &mut String, seg: &str) -> usize {
    let prev = buf.len();
    if prev > 0 {
      buf.push('.');
    }
    buf.push_str(seg);
    prev
  }

  fn collect_non_terminal_wildcards<E>(node: &TrieNode<V>, buf: &mut String, f: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    if let Some(star) = node.star.as_deref() {
      let prev = Self::push_seg(buf, "*");
      let res = Self::collect_wildcard_patterns(star, buf, f);
      buf.truncate(prev);
      res?;
    }
    for (seg, child) in &node.children {
      let prev = Self::push_seg(buf, seg);
      let res = Self::collect_wildcard_patterns(child, buf, f);
      buf.truncate(prev);
      res?;
    }
    Ok(())
  }

  fn intersect_nodes<E>(a: &TrieNode<V>, b: &TrieNode<V>, buf: &mut String, f: &mut impl FnMut(&str) -> Result<(), E>) -> Result<(), E> {
    if a.value.is_some() && b.value.is_some() {
      f(buf.as_str())?;
    }
    match (a.gt.is_some(), b.gt.is_some()) {
      (true, true) => {
        let prev = Self::push_seg(buf, ">");
        let res = f(buf.as_str());
        buf.truncate(prev);
        return res;
      }
      (true, false) => return Self::collect_non_terminal_wildcards(b, buf, f),
      (false, true) => return Self::collect_non_terminal_wildcards(a, buf, f),
      (false, false) => {}
    }
    if let (Some(sa), Some(sb)) = (a.star.as_deref(), b.star.as_deref()) {
      let prev = Self::push_seg(buf, "*");
      let res = Self::intersect_nodes(sa, sb, buf, f);
      buf.truncate(prev);
      res?;
    }
    if let Some(sa) = a.star.as_deref() {
      for (seg, cb) in &b.children {
        let prev = Self::push_seg(buf, seg);
        let res = Self::intersect_nodes(sa, cb, buf, f);
        buf.truncate(prev);
        res?;
      }
    }
    if let Some(sb) = b.star.as_deref() {
      for (seg, ca) in &a.children {
        let prev = Self::push_seg(buf, seg);
        let res = Self::intersect_nodes(ca, sb, buf, f);
        buf.truncate(prev);
        res?;
      }
    }
    let (smaller, larger) = if a.children.len() <= b.children.len() { (&a.children, &b.children) } else { (&b.children, &a.children) };
    for (seg, cs) in smaller {
      if let Some(cl) = larger.get(seg) {
        let prev = Self::push_seg(buf, seg);
        let res = Self::intersect_nodes(cs, cl, buf, f);
        buf.truncate(prev);
        res?;
      }
    }
    Ok(())
  }
}
