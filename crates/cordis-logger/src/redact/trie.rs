use std::collections::HashMap;

use super::config::RedactConfig;

pub(super) const SMALL_EXACT_THRESHOLD: usize = 4;
const INLINE_ACTIVE_NODES: usize = 8;

fn parse_redact_path(path: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = path[i..].chars().next().unwrap();
        if ch == '.' {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            i += 1;
        } else if ch == '[' {
            if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
            }
            if let Some(rel_close) = path[i + 1..].find(']') {
                let mut inner = path[i + 1..i + 1 + rel_close].trim();
                if (inner.starts_with('"') && inner.ends_with('"') && inner.len() >= 2)
                    || (inner.starts_with('\'') && inner.ends_with('\'') && inner.len() >= 2)
                {
                    inner = &inner[1..inner.len() - 1];
                }
                if !inner.is_empty() {
                    segments.push(inner.to_string());
                }
                i += rel_close + 2;
            } else {
                current.push_str(&path[i..]);
                break;
            }
        } else {
            current.push(ch);
            i += ch.len_utf8();
        }
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

#[inline]
pub(super) fn is_numeric_index(segment: &str) -> bool {
    if segment == "0" {
        return true;
    }
    !segment.is_empty()
        && !segment.starts_with('0')
        && segment.bytes().all(|b| b.is_ascii_digit())
        && segment.parse::<usize>().is_ok()
}

#[inline]
pub(super) fn format_usize_stack(mut n: usize, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while n > 0 {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    std::str::from_utf8(&buf[i..]).expect("ASCII digits are valid UTF-8")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ExactChildren {
    Small(Vec<(String, RedactTrieNode)>),
    Map(HashMap<String, RedactTrieNode>),
}

impl Default for ExactChildren {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl ExactChildren {
    #[inline]
    pub(super) fn get(&self, key: &str) -> Option<&RedactTrieNode> {
        match self {
            Self::Small(entries) => {
                for (k, node) in entries {
                    if k == key {
                        return Some(node);
                    }
                }
                None
            }
            Self::Map(map) => map.get(key),
        }
    }

    fn entry_or_insert(&mut self, key: String) -> &mut RedactTrieNode {
        let should_promote = match self {
            Self::Small(entries) => {
                !entries.iter().any(|(k, _)| k == &key) && entries.len() >= SMALL_EXACT_THRESHOLD
            }
            Self::Map(_) => false,
        };
        if should_promote {
            let mut map = HashMap::with_capacity(SMALL_EXACT_THRESHOLD + 1);
            if let Self::Small(entries) = self {
                for (k, node) in entries.drain(..) {
                    map.insert(k, node);
                }
            }
            *self = Self::Map(map);
        }
        match self {
            Self::Small(entries) => {
                if let Some(pos) = entries.iter().position(|(k, _)| k == &key) {
                    return &mut entries[pos].1;
                }
                entries.push((key, RedactTrieNode::default()));
                &mut entries
                    .last_mut()
                    .expect("just pushed an exact trie edge")
                    .1
            }
            Self::Map(map) => map.entry(key).or_default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RedactTrieNode {
    pub(super) terminal: bool,
    pub(super) is_globstar: bool,
    pub(super) exact: ExactChildren,
    pub(super) wildcard: Option<Box<RedactTrieNode>>,
    pub(super) globstar: Option<Box<RedactTrieNode>>,
    pub(super) has_numeric_children: bool,
}

impl RedactTrieNode {
    fn insert(&mut self, segments: &[String]) {
        let Some((head, rest)) = segments.split_first() else {
            self.terminal = true;
            return;
        };
        if head == "**" {
            // Collapse consecutive `**` segments since `**.**` is semantically identical to `**`.
            let mut rest = rest;
            while let Some((next_head, next_rest)) = rest.split_first() {
                if next_head == "**" {
                    rest = next_rest;
                } else {
                    break;
                }
            }
            let gs = self.globstar.get_or_insert_with(|| {
                Box::new(RedactTrieNode {
                    is_globstar: true,
                    ..RedactTrieNode::default()
                })
            });
            gs.insert(rest);
        } else if head == "*" {
            let wc = self
                .wildcard
                .get_or_insert_with(|| Box::new(RedactTrieNode::default()));
            wc.insert(rest);
        } else {
            if is_numeric_index(head) {
                self.has_numeric_children = true;
            }
            let child = self.exact.entry_or_insert(head.clone());
            child.insert(rest);
        }
    }

    #[inline]
    pub(super) fn can_match_array(&self) -> bool {
        self.has_numeric_children
            || self.wildcard.is_some()
            || self.globstar.is_some()
            || self.is_globstar
    }

    #[inline]
    pub(super) fn needs_index_key(&self) -> bool {
        self.has_numeric_children
            || self
                .globstar
                .as_ref()
                .is_some_and(|gs| gs.has_numeric_children)
    }
}

pub(crate) enum ActiveNodes<'t> {
    Empty,
    Single(&'t RedactTrieNode),
    Inline {
        nodes: [Option<&'t RedactTrieNode>; INLINE_ACTIVE_NODES],
        len: usize,
    },
    Overflow(Vec<&'t RedactTrieNode>),
}

impl<'t> ActiveNodes<'t> {
    #[inline]
    pub(crate) fn single(node: &'t RedactTrieNode) -> Self {
        Self::Single(node)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Single(_) => false,
            Self::Inline { len, .. } => *len == 0,
            Self::Overflow(nodes) => nodes.is_empty(),
        }
    }

    #[inline]
    fn push(&mut self, node: &'t RedactTrieNode) {
        match self {
            Self::Empty => {
                *self = Self::Single(node);
            }
            Self::Single(existing) => {
                if std::ptr::eq(*existing, node) {
                    return;
                }
                let mut nodes = [None; INLINE_ACTIVE_NODES];
                nodes[0] = Some(*existing);
                nodes[1] = Some(node);
                *self = Self::Inline { nodes, len: 2 };
            }
            Self::Inline { nodes, len } => {
                for existing in nodes[..*len].iter().flatten() {
                    if std::ptr::eq(*existing, node) {
                        return;
                    }
                }
                if *len < INLINE_ACTIVE_NODES {
                    nodes[*len] = Some(node);
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(INLINE_ACTIVE_NODES + 4);
                    for existing in nodes.iter().flatten() {
                        vec.push(*existing);
                    }
                    vec.push(node);
                    *self = Self::Overflow(vec);
                }
            }
            Self::Overflow(vec) => {
                if !vec.iter().any(|existing| std::ptr::eq(*existing, node)) {
                    vec.push(node);
                }
            }
        }
    }

    #[inline]
    pub(super) fn can_match_array(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::Single(node) => node.can_match_array(),
            Self::Inline { nodes, len } => nodes[..*len]
                .iter()
                .flatten()
                .any(|node| node.can_match_array()),
            Self::Overflow(nodes) => nodes.iter().any(|node| node.can_match_array()),
        }
    }

    #[inline]
    pub(super) fn needs_index_key(&self) -> bool {
        match self {
            Self::Empty => false,
            Self::Single(node) => node.needs_index_key(),
            Self::Inline { nodes, len } => nodes[..*len]
                .iter()
                .flatten()
                .any(|node| node.needs_index_key()),
            Self::Overflow(nodes) => nodes.iter().any(|node| node.needs_index_key()),
        }
    }
}

pub(super) enum StepResult<'t> {
    NoMatch,
    Matched,
    Continue(ActiveNodes<'t>),
}

#[inline]
fn step_node<'t>(node: &'t RedactTrieNode, key: Option<&str>, next: &mut ActiveNodes<'t>) -> bool {
    if let Some(k) = key
        && let Some(child) = node.exact.get(k)
    {
        if child.terminal {
            return true;
        }
        next.push(child);
    }

    if let Some(wc) = &node.wildcard {
        if wc.terminal {
            return true;
        }
        next.push(wc);
    }

    if let Some(gs) = &node.globstar {
        if gs.terminal {
            return true;
        }
        if step_node(gs, key, next) {
            return true;
        }
    }

    if node.is_globstar {
        next.push(node);
    }

    false
}

#[inline]
pub(super) fn step_active<'t>(active: &ActiveNodes<'t>, key: Option<&str>) -> StepResult<'t> {
    let mut next = ActiveNodes::Empty;
    let matched = match active {
        ActiveNodes::Empty => false,
        ActiveNodes::Single(node) => step_node(node, key, &mut next),
        ActiveNodes::Inline { nodes, len } => {
            let mut found = false;
            for node in nodes[..*len].iter().flatten() {
                if step_node(node, key, &mut next) {
                    found = true;
                    break;
                }
            }
            found
        }
        ActiveNodes::Overflow(nodes) => {
            let mut found = false;
            for node in nodes {
                if step_node(node, key, &mut next) {
                    found = true;
                    break;
                }
            }
            found
        }
    };

    if matched {
        StepResult::Matched
    } else if next.is_empty() {
        StepResult::NoMatch
    } else {
        StepResult::Continue(next)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompiledRedact {
    pub(crate) source: RedactConfig,
    root: RedactTrieNode,
}

impl CompiledRedact {
    pub(crate) fn from_config(config: &RedactConfig) -> Option<Self> {
        if config.paths.is_empty() {
            return None;
        }
        let mut root = RedactTrieNode::default();
        let mut has_any = false;
        for path in &config.paths {
            let segments = parse_redact_path(path);
            if !segments.is_empty() {
                has_any = true;
                root.insert(&segments);
            }
        }
        if !has_any {
            return None;
        }
        Some(Self {
            source: config.clone(),
            root,
        })
    }

    #[inline]
    pub(crate) fn root(&self) -> &RedactTrieNode {
        &self.root
    }
}
