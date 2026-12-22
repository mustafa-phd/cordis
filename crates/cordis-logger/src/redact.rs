use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::value::{LogError, LogValue, Message};

/// Default replacement string for redacted values.
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

/// Maximum nesting depth traversed by declarative path redaction before truncating containers.
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

/// Default maximum nesting depth for [`sanitize_for_json`] and [`encode_message_postcard`].
pub const DEFAULT_INSPECT_DEPTH: usize = 6;

pub const SMALL_EXACT_THRESHOLD: usize = 4;
const INLINE_ACTIVE_NODES: usize = 8;

fn default_redact_censor() -> String {
    DEFAULT_REDACT_CENSOR.to_string()
}

/// Declarative path-based redaction configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactConfig {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default = "default_redact_censor")]
    pub censor: String,
    #[serde(default)]
    pub remove: bool,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            censor: default_redact_censor(),
            remove: false,
        }
    }
}

impl RedactConfig {
    pub fn new<I: IntoIterator<Item = S>, S: Into<String>>(paths: I) -> Self {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    pub fn with_censor(mut self, censor: impl Into<String>) -> Self {
        self.censor = censor.into();
        self
    }

    pub fn with_remove(mut self, remove: bool) -> Self {
        self.remove = remove;
        self
    }
}

/// Options for [`sanitize_for_json`] and [`encode_message_postcard`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizeOptions {
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub redact: Option<RedactConfig>,
}

impl SanitizeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = Some(max_depth);
        self
    }

    pub fn with_redact(mut self, redact: RedactConfig) -> Self {
        self.redact = Some(redact);
        self
    }
}

/// Immutably merges two binding maps, recursively merging nested [`LogValue::Object`] entries.
pub fn merge_bindings(
    base: &BTreeMap<String, LogValue>,
    overrides: &BTreeMap<String, LogValue>,
) -> BTreeMap<String, LogValue> {
    let mut merged = base.clone();
    for (key, next_val) in overrides {
        let val = match (merged.get(key), next_val) {
            (Some(LogValue::Object(prev)), LogValue::Object(next)) => {
                LogValue::Object(merge_bindings(prev, next))
            }
            _ => next_val.clone(),
        };
        merged.insert(key.clone(), val);
    }
    merged
}

// ---------------------------------------------------------------------------
// Shared Copy-on-Write Collection Walkers
// ---------------------------------------------------------------------------

enum CowAction<T> {
    Keep,
    Replace(T),
    Remove,
}

fn cow_map_slice<T: Clone>(
    items: &[T],
    mut f: impl FnMut(usize, &T) -> CowAction<T>,
) -> Option<Vec<T>> {
    let mut out: Option<Vec<T>> = None;
    for (idx, item) in items.iter().enumerate() {
        match f(idx, item) {
            CowAction::Keep => {
                if let Some(vec) = out.as_mut() {
                    vec.push(item.clone());
                }
            }
            CowAction::Replace(next) => {
                out.get_or_insert_with(|| items[..idx].to_vec()).push(next);
            }
            CowAction::Remove => {
                out.get_or_insert_with(|| items[..idx].to_vec());
            }
        }
    }
    out
}

fn cow_map_btree(
    map: &BTreeMap<String, LogValue>,
    mut f: impl FnMut(&str, &LogValue) -> CowAction<LogValue>,
) -> Option<BTreeMap<String, LogValue>> {
    let mut out: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (k, v)) in map.iter().enumerate() {
        let init = || {
            map.iter()
                .take(idx)
                .map(|(pk, pv)| (pk.clone(), pv.clone()))
                .collect()
        };
        match f(k, v) {
            CowAction::Keep => {
                if let Some(m) = out.as_mut() {
                    m.insert(k.clone(), v.clone());
                }
            }
            CowAction::Replace(next) => {
                out.get_or_insert_with(init).insert(k.clone(), next);
            }
            CowAction::Remove => {
                out.get_or_insert_with(init);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Compiled Path-Redaction Trie
// ---------------------------------------------------------------------------

fn parse_redact_path(path: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut i = 0;
    while i < path.len() {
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
                if inner.len() >= 2
                    && ((inner.starts_with('"') && inner.ends_with('"'))
                        || (inner.starts_with('\'') && inner.ends_with('\'')))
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
pub fn is_numeric_index(segment: &str) -> bool {
    segment == "0"
        || (!segment.is_empty()
            && !segment.starts_with('0')
            && segment.bytes().all(|b| b.is_ascii_digit())
            && segment.parse::<usize>().is_ok())
}

#[inline]
pub fn format_usize_stack(mut n: usize, buf: &mut [u8; 20]) -> &str {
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
pub enum ExactChildren {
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
    fn get(&self, key: &str) -> Option<&RedactTrieNode> {
        match self {
            Self::Small(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, n)| n),
            Self::Map(map) => map.get(key),
        }
    }

    fn entry_or_insert(&mut self, key: String) -> &mut RedactTrieNode {
        if let Self::Small(entries) = self
            && !entries.iter().any(|(k, _)| k == &key)
            && entries.len() >= SMALL_EXACT_THRESHOLD
        {
            let mut map = HashMap::with_capacity(SMALL_EXACT_THRESHOLD + 1);
            for (k, node) in entries.drain(..) {
                map.insert(k, node);
            }
            *self = Self::Map(map);
        }
        match self {
            Self::Small(entries) => {
                if let Some(pos) = entries.iter().position(|(k, _)| k == &key) {
                    return &mut entries[pos].1;
                }
                entries.push((key, RedactTrieNode::default()));
                &mut entries.last_mut().unwrap().1
            }
            Self::Map(map) => map.entry(key).or_default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactTrieNode {
    terminal: bool,
    is_globstar: bool,
    pub exact: ExactChildren,
    wildcard: Option<Box<RedactTrieNode>>,
    globstar: Option<Box<RedactTrieNode>>,
    pub has_numeric_children: bool,
}

impl RedactTrieNode {
    fn insert(&mut self, segments: &[String]) {
        let Some((head, mut rest)) = segments.split_first() else {
            self.terminal = true;
            return;
        };
        if head == "**" {
            while let Some((next, next_rest)) = rest.split_first() {
                if next == "**" {
                    rest = next_rest;
                } else {
                    break;
                }
            }
            let gs = self.globstar.get_or_insert_with(|| {
                Box::new(RedactTrieNode {
                    is_globstar: true,
                    ..Default::default()
                })
            });
            gs.insert(rest);
        } else if head == "*" {
            self.wildcard
                .get_or_insert_with(|| Box::new(Self::default()))
                .insert(rest);
        } else {
            if is_numeric_index(head) {
                self.has_numeric_children = true;
            }
            self.exact.entry_or_insert(head.clone()).insert(rest);
        }
    }

    #[inline]
    pub fn can_match_array(&self) -> bool {
        self.has_numeric_children
            || self.wildcard.is_some()
            || self.globstar.is_some()
            || self.is_globstar
    }

    #[inline]
    pub fn needs_index_key(&self) -> bool {
        self.has_numeric_children
            || self
                .globstar
                .as_ref()
                .is_some_and(|gs| gs.has_numeric_children)
    }
}

pub enum ActiveNodes<'t> {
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
    pub fn single(node: &'t RedactTrieNode) -> Self {
        Self::Single(node)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Single(_) => false,
            Self::Inline { len, .. } => *len == 0,
            Self::Overflow(v) => v.is_empty(),
        }
    }

    #[inline]
    fn push(&mut self, node: &'t RedactTrieNode) {
        match self {
            Self::Empty => *self = Self::Single(node),
            Self::Single(existing) if !std::ptr::eq(*existing, node) => {
                let mut nodes = [None; INLINE_ACTIVE_NODES];
                nodes[0] = Some(*existing);
                nodes[1] = Some(node);
                *self = Self::Inline { nodes, len: 2 };
            }
            Self::Inline { nodes, len } => {
                if nodes[..*len]
                    .iter()
                    .flatten()
                    .any(|e| std::ptr::eq(*e, node))
                {
                    return;
                }
                if *len < INLINE_ACTIVE_NODES {
                    nodes[*len] = Some(node);
                    *len += 1;
                } else {
                    let mut vec: Vec<_> = nodes.iter().flatten().copied().collect();
                    vec.push(node);
                    *self = Self::Overflow(vec);
                }
            }
            Self::Overflow(vec) => {
                if !vec.iter().any(|e| std::ptr::eq(*e, node)) {
                    vec.push(node);
                }
            }
            Self::Single(_) => {}
        }
    }

    #[inline]
    fn any_node(&self, mut f: impl FnMut(&'t RedactTrieNode) -> bool) -> bool {
        match self {
            Self::Empty => false,
            Self::Single(n) => f(n),
            Self::Inline { nodes, len } => nodes[..*len].iter().flatten().any(|n| f(n)),
            Self::Overflow(v) => v.iter().any(|n| f(n)),
        }
    }

    #[inline]
    fn can_match_array(&self) -> bool {
        self.any_node(RedactTrieNode::can_match_array)
    }

    #[inline]
    fn needs_index_key(&self) -> bool {
        self.any_node(RedactTrieNode::needs_index_key)
    }
}

pub enum StepResult<'t> {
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
    if let Some(gs) = &node.globstar
        && (gs.terminal || step_node(gs, key, next))
    {
        return true;
    }
    if node.is_globstar {
        next.push(node);
    }
    false
}

#[inline]
pub fn step_active<'t>(active: &ActiveNodes<'t>, key: Option<&str>) -> StepResult<'t> {
    let mut next = ActiveNodes::Empty;
    if active.any_node(|n| step_node(n, key, &mut next)) {
        StepResult::Matched
    } else if next.is_empty() {
        StepResult::NoMatch
    } else {
        StepResult::Continue(next)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRedact {
    pub(crate) source: RedactConfig,
    root: RedactTrieNode,
}

impl CompiledRedact {
    pub fn from_config(config: &RedactConfig) -> Option<Self> {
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
        has_any.then(|| Self {
            source: config.clone(),
            root,
        })
    }

    #[inline]
    pub fn root(&self) -> &RedactTrieNode {
        &self.root
    }
}

// ---------------------------------------------------------------------------
// Redaction Engine
// ---------------------------------------------------------------------------

#[inline]
fn matched_action(censor: &str, remove: bool) -> CowAction<LogValue> {
    if remove {
        CowAction::Remove
    } else {
        CowAction::Replace(LogValue::String(censor.to_string()))
    }
}

pub(crate) fn redact_value_cow<'a>(
    value: &'a LogValue,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    if active.is_empty() {
        return Cow::Borrowed(value);
    }
    match value {
        LogValue::Array(_) if depth >= DEFAULT_REDACT_MAX_DEPTH => {
            Cow::Owned(LogValue::String("[Array]".to_string()))
        }
        LogValue::Object(_) | LogValue::TaggedObject { .. } | LogValue::Error(_)
            if depth >= DEFAULT_REDACT_MAX_DEPTH =>
        {
            Cow::Owned(LogValue::String("[Object]".to_string()))
        }
        LogValue::Object(map) | LogValue::TaggedObject { fields: map, .. } => {
            match redact_map_cow(map, active, censor, remove, depth + 1, ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::Array(items) => {
            if items.is_empty() || !active.can_match_array() {
                return Cow::Borrowed(value);
            }
            let out = if active.needs_index_key() {
                let mut key_buf = [0u8; 20];
                cow_map_slice(items, |idx, item| {
                    let key = format_usize_stack(idx, &mut key_buf);
                    match step_active(active, Some(key)) {
                        StepResult::Matched => matched_action(censor, remove),
                        StepResult::Continue(next) => {
                            match redact_value_cow(
                                item,
                                &next,
                                censor,
                                remove,
                                depth + 1,
                                ancestors,
                            ) {
                                Cow::Borrowed(_) => CowAction::Keep,
                                Cow::Owned(r) => CowAction::Replace(r),
                            }
                        }
                        StepResult::NoMatch => CowAction::Keep,
                    }
                })
            } else {
                match step_active(active, None) {
                    StepResult::Matched => {
                        return Cow::Owned(LogValue::Array(if remove {
                            Vec::new()
                        } else {
                            vec![LogValue::String(censor.to_string()); items.len()]
                        }));
                    }
                    StepResult::Continue(next) => cow_map_slice(items, |_, item| {
                        match redact_value_cow(item, &next, censor, remove, depth + 1, ancestors) {
                            Cow::Borrowed(_) => CowAction::Keep,
                            Cow::Owned(r) => CowAction::Replace(r),
                        }
                    }),
                    StepResult::NoMatch => None,
                }
            };
            match out {
                Some(vec) => Cow::Owned(LogValue::Array(vec)),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::Error(err) => {
            if err.id.is_some_and(|id| ancestors.contains(&id)) {
                return Cow::Owned(LogValue::Circular);
            }
            match redact_error_cow(err, active, censor, remove, depth + 1, ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(r) => Cow::Owned(LogValue::Error(r)),
            }
        }
        _ => Cow::Borrowed(value),
    }
}

pub(crate) fn redact_map_cow<'a>(
    map: &'a BTreeMap<String, LogValue>,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() || active.is_empty() {
        return Cow::Borrowed(map);
    }
    let out = cow_map_btree(map, |key, val| match step_active(active, Some(key)) {
        StepResult::Matched => matched_action(censor, remove),
        StepResult::Continue(next) => {
            match redact_value_cow(val, &next, censor, remove, depth, ancestors) {
                Cow::Borrowed(_) => CowAction::Keep,
                Cow::Owned(r) => CowAction::Replace(r),
            }
        }
        StepResult::NoMatch => CowAction::Keep,
    });
    match out {
        Some(m) => Cow::Owned(m),
        None => Cow::Borrowed(map),
    }
}

enum ErrorSlot<'a> {
    Unchanged(&'a LogError),
    Updated(LogError),
    Replaced(LogValue),
    Removed,
}

fn eval_error_slot<'a>(
    slot: &'a LogError,
    step: StepResult<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    ancestors: &mut Vec<u64>,
) -> ErrorSlot<'a> {
    match step {
        StepResult::Matched => {
            if remove {
                ErrorSlot::Removed
            } else {
                ErrorSlot::Replaced(LogValue::String(censor.to_string()))
            }
        }
        StepResult::Continue(next) => {
            if slot.id.is_some_and(|id| ancestors.contains(&id)) {
                ErrorSlot::Replaced(LogValue::Circular)
            } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                ErrorSlot::Replaced(LogValue::String("[Object]".to_string()))
            } else {
                match redact_error_cow(slot, &next, censor, remove, depth + 1, ancestors) {
                    Cow::Borrowed(_) => ErrorSlot::Unchanged(slot),
                    Cow::Owned(r) => ErrorSlot::Updated(r),
                }
            }
        }
        StepResult::NoMatch => ErrorSlot::Unchanged(slot),
    }
}

pub(crate) fn redact_error_cow<'a>(
    err: &'a LogError,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    if active.is_empty()
        || (err.properties.is_empty()
            && err.cause.is_none()
            && err.errors.is_none()
            && err.suppressed.is_none())
    {
        return Cow::Borrowed(err);
    }

    let pushed = err.id.inspect(|&id| ancestors.push(id)).is_some();
    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        let step = step_active(active, Some("cause"));
        match eval_error_slot(cause, step, censor, remove, depth, ancestors) {
            ErrorSlot::Unchanged(_) => {}
            ErrorSlot::Updated(c) => {
                changed = true;
                new_cause = Some(Some(Box::new(c)));
            }
            ErrorSlot::Replaced(v) => {
                changed = true;
                new_cause = Some(None);
                extra_props.push(("cause".to_string(), v));
            }
            ErrorSlot::Removed => {
                changed = true;
                new_cause = Some(None);
            }
        }
    }

    if let Some(members) = &err.errors {
        match step_active(active, Some("errors")) {
            StepResult::Matched => {
                changed = true;
                new_errors = Some(None);
                if !remove {
                    extra_props.push(("errors".to_string(), LogValue::String(censor.to_string())));
                }
            }
            StepResult::Continue(next) if !members.is_empty() && next.can_match_array() => {
                let mut out_members: Option<Vec<LogError>> = None;
                let mut fallback: Option<Vec<LogValue>> = None;
                let needs_idx = next.needs_index_key();
                let bulk = (!needs_idx).then(|| step_active(&next, None));

                if matches!(bulk, Some(StepResult::Matched)) {
                    fallback = Some(if remove {
                        Vec::new()
                    } else {
                        vec![LogValue::String(censor.to_string()); members.len()]
                    });
                } else if needs_idx || matches!(bulk, Some(StepResult::Continue(_))) {
                    let mut key_buf = [0u8; 20];
                    for (idx, member) in members.iter().enumerate() {
                        let slot = if needs_idx {
                            let k = format_usize_stack(idx, &mut key_buf);
                            eval_error_slot(
                                member,
                                step_active(&next, Some(k)),
                                censor,
                                remove,
                                depth,
                                ancestors,
                            )
                        } else if let Some(StepResult::Continue(sub)) = &bulk {
                            eval_error_slot(
                                member,
                                StepResult::Continue(match sub {
                                    ActiveNodes::Empty => ActiveNodes::Empty,
                                    ActiveNodes::Single(n) => ActiveNodes::Single(n),
                                    ActiveNodes::Inline { nodes, len } => ActiveNodes::Inline {
                                        nodes: *nodes,
                                        len: *len,
                                    },
                                    ActiveNodes::Overflow(v) => ActiveNodes::Overflow(v.clone()),
                                }),
                                censor,
                                remove,
                                depth,
                                ancestors,
                            )
                        } else {
                            ErrorSlot::Unchanged(member)
                        };
                        match slot {
                            ErrorSlot::Unchanged(_) => {
                                if let Some(vals) = fallback.as_mut() {
                                    vals.push(LogValue::Error(member.clone()));
                                } else if let Some(vec) = out_members.as_mut() {
                                    vec.push(member.clone());
                                }
                            }
                            ErrorSlot::Updated(m) => {
                                if let Some(vals) = fallback.as_mut() {
                                    vals.push(LogValue::Error(m));
                                } else {
                                    out_members
                                        .get_or_insert_with(|| members[..idx].to_vec())
                                        .push(m);
                                }
                            }
                            ErrorSlot::Replaced(v) => {
                                let vals = fallback.get_or_insert_with(|| {
                                    out_members
                                        .take()
                                        .map(|p| p.into_iter().map(LogValue::Error).collect())
                                        .unwrap_or_else(|| {
                                            members[..idx]
                                                .iter()
                                                .cloned()
                                                .map(LogValue::Error)
                                                .collect()
                                        })
                                });
                                vals.push(v);
                            }
                            ErrorSlot::Removed => {
                                fallback.get_or_insert_with(|| {
                                    out_members
                                        .take()
                                        .map(|p| p.into_iter().map(LogValue::Error).collect())
                                        .unwrap_or_else(|| {
                                            members[..idx]
                                                .iter()
                                                .cloned()
                                                .map(LogValue::Error)
                                                .collect()
                                        })
                                });
                            }
                        }
                    }
                }
                if let Some(vals) = fallback {
                    changed = true;
                    new_errors = Some(None);
                    extra_props.push(("errors".to_string(), LogValue::Array(vals)));
                } else if let Some(vec) = out_members {
                    changed = true;
                    new_errors = Some(Some(vec));
                }
            }
            _ => {}
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let s_res = eval_error_slot(
            sup,
            step_active(active, Some("suppressed")),
            censor,
            remove,
            depth,
            ancestors,
        );
        let e_res = eval_error_slot(
            primary,
            step_active(active, Some("error")),
            censor,
            remove,
            depth,
            ancestors,
        );
        match (s_res, e_res) {
            (ErrorSlot::Unchanged(_), ErrorSlot::Unchanged(_)) => {}
            (ErrorSlot::Unchanged(s), ErrorSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.clone()), Box::new(e))));
            }
            (ErrorSlot::Updated(s), ErrorSlot::Unchanged(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e.clone()))));
            }
            (ErrorSlot::Updated(s), ErrorSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e))));
            }
            (s_slot, e_slot) => {
                changed = true;
                new_suppressed = Some(None);
                for (key, slot) in [("suppressed", s_slot), ("error", e_slot)] {
                    match slot {
                        ErrorSlot::Unchanged(e) => {
                            extra_props.push((key.to_string(), LogValue::Error(e.clone())));
                        }
                        ErrorSlot::Updated(e) => {
                            extra_props.push((key.to_string(), LogValue::Error(e)));
                        }
                        ErrorSlot::Replaced(v) => extra_props.push((key.to_string(), v)),
                        ErrorSlot::Removed => {}
                    }
                }
            }
        }
    }

    let props_cow = redact_map_cow(&err.properties, active, censor, remove, depth, ancestors);
    if matches!(props_cow, Cow::Owned(_)) {
        changed = true;
    }
    if pushed {
        ancestors.pop();
    }
    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = props_cow.into_owned();
    properties.extend(extra_props);
    Cow::Owned(LogError {
        id: err.id,
        name: err.name.clone(),
        message: err.message.clone(),
        stack: err.stack.clone(),
        cause: new_cause.unwrap_or_else(|| err.cause.clone()),
        errors: new_errors.unwrap_or_else(|| err.errors.clone()),
        suppressed: new_suppressed.unwrap_or_else(|| err.suppressed.clone()),
        properties,
    })
}

pub fn redact_value_compiled<'a>(
    value: &'a LogValue,
    compiled: &CompiledRedact,
) -> Cow<'a, LogValue> {
    let root = ActiveNodes::single(compiled.root());
    let mut ancestors = Vec::new();
    redact_value_cow(
        value,
        &root,
        &compiled.source.censor,
        compiled.source.remove,
        0,
        &mut ancestors,
    )
}

pub fn redact_map_compiled<'a>(
    map: &'a BTreeMap<String, LogValue>,
    compiled: &CompiledRedact,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() {
        return Cow::Borrowed(map);
    }
    let root = ActiveNodes::single(compiled.root());
    let mut ancestors = Vec::new();
    redact_map_cow(
        map,
        &root,
        &compiled.source.censor,
        compiled.source.remove,
        0,
        &mut ancestors,
    )
}

pub fn redact_message_compiled<'a>(
    message: &'a Message,
    compiled: &CompiledRedact,
) -> Cow<'a, Message> {
    let root = ActiveNodes::single(compiled.root());
    let (censor, remove) = (&compiled.source.censor, compiled.source.remove);
    let mut ancestors = Vec::new();
    let new_args = cow_map_slice(&message.args, |_, arg| {
        ancestors.clear();
        match redact_value_cow(arg, &root, censor, remove, 0, &mut ancestors) {
            Cow::Borrowed(_) => CowAction::Keep,
            Cow::Owned(r) => CowAction::Replace(r),
        }
    });
    ancestors.clear();
    let bindings_cow = redact_map_cow(&message.bindings, &root, censor, remove, 0, &mut ancestors);
    if new_args.is_none() && matches!(bindings_cow, Cow::Borrowed(_)) {
        return Cow::Borrowed(message);
    }
    Cow::Owned(Message {
        sn: message.sn,
        ts: message.ts,
        name: Arc::clone(&message.name),
        kind: message.kind,
        level: message.level,
        args: new_args.unwrap_or_else(|| message.args.clone()),
        fiber: message.fiber.clone(),
        bindings: match bindings_cow {
            Cow::Borrowed(_) => Arc::clone(&message.bindings),
            Cow::Owned(m) => Arc::new(m),
        },
        trace_id: message.trace_id.clone(),
        span_id: message.span_id.clone(),
        trace_flags: message.trace_flags,
    })
}

pub fn redact_value(value: &LogValue, config: &RedactConfig) -> LogValue {
    CompiledRedact::from_config(config)
        .map(|c| redact_value_compiled(value, &c).into_owned())
        .unwrap_or_else(|| value.clone())
}

pub fn redact_map(
    map: &BTreeMap<String, LogValue>,
    config: &RedactConfig,
) -> BTreeMap<String, LogValue> {
    CompiledRedact::from_config(config)
        .map(|c| redact_map_compiled(map, &c).into_owned())
        .unwrap_or_else(|| map.clone())
}

pub fn redact_message(message: &Message, config: &RedactConfig) -> Message {
    CompiledRedact::from_config(config)
        .map(|c| redact_message_compiled(message, &c).into_owned())
        .unwrap_or_else(|| message.clone())
}

pub fn redact_value_postcard(
    value_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let value: LogValue = postcard::from_bytes(value_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    match CompiledRedact::from_config(&config) {
        Some(c) => postcard::to_allocvec(redact_value_compiled(&value, &c).as_ref()),
        None => postcard::to_allocvec(&value),
    }
}

pub fn redact_message_postcard(
    message_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let message: Message = postcard::from_bytes(message_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    match CompiledRedact::from_config(&config) {
        Some(c) => postcard::to_allocvec(redact_message_compiled(&message, &c).as_ref()),
        None => postcard::to_allocvec(&message),
    }
}

// ---------------------------------------------------------------------------
// Sanitization (JSON & Postcard Depth / Cycle Truncation)
// ---------------------------------------------------------------------------

fn sanitize_error_for_json(
    err: &LogError,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> LogValue {
    if err.id.is_some_and(|id| ancestors.contains(&id)) {
        return LogValue::String("[Circular]".to_string());
    }
    if depth >= max_depth {
        return LogValue::String("[Object]".to_string());
    }
    let pushed = err.id.inspect(|&id| ancestors.push(id)).is_some();
    let mut out = BTreeMap::new();
    out.insert(
        "name".to_string(),
        LogValue::String(if err.name.is_empty() {
            "Error".to_string()
        } else {
            err.name.clone()
        }),
    );
    out.insert("message".to_string(), LogValue::String(err.message.clone()));
    if let Some(stack) = &err.stack
        && !stack.is_empty()
    {
        out.insert("stack".to_string(), LogValue::String(stack.clone()));
    }
    if let Some(cause) = &err.cause {
        out.insert(
            "cause".to_string(),
            sanitize_error_for_json(cause, depth + 1, max_depth, ancestors),
        );
    }
    if let Some(errors) = &err.errors {
        out.insert(
            "errors".to_string(),
            LogValue::Array(
                errors
                    .iter()
                    .map(|e| sanitize_error_for_json(e, depth + 1, max_depth, ancestors))
                    .collect(),
            ),
        );
    }
    if let Some((sup, primary)) = &err.suppressed {
        out.insert(
            "suppressed".to_string(),
            sanitize_error_for_json(sup, depth + 1, max_depth, ancestors),
        );
        out.insert(
            "error".to_string(),
            sanitize_error_for_json(primary, depth + 1, max_depth, ancestors),
        );
    }
    for (k, v) in &err.properties {
        if !out.contains_key(k) {
            out.insert(
                k.clone(),
                sanitize_node_for_json(v, depth + 1, max_depth, ancestors),
            );
        }
    }
    if pushed {
        ancestors.pop();
    }
    LogValue::Object(out)
}

fn sanitize_node_for_json(
    value: &LogValue,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> LogValue {
    match value {
        LogValue::Null => LogValue::Null,
        LogValue::Bool(b) => LogValue::Bool(*b),
        LogValue::Int(n) => LogValue::Int(*n),
        LogValue::Float(n) if n.is_finite() => LogValue::Float(*n),
        LogValue::Float(_) => LogValue::Null,
        LogValue::BigInt(s) => LogValue::String(format!("{s}n")),
        LogValue::String(s) | LogValue::Date(s) => LogValue::String(s.clone()),
        LogValue::Bytes(b) => LogValue::Bytes(b.clone()),
        LogValue::Circular => LogValue::String("[Circular]".to_string()),
        LogValue::Unformattable => LogValue::String("[unformattable]".to_string()),
        LogValue::Error(err) => sanitize_error_for_json(err, depth, max_depth, ancestors),
        LogValue::Array(_) if depth >= max_depth => LogValue::String("[Array]".to_string()),
        LogValue::Array(items) => LogValue::Array(
            items
                .iter()
                .map(|i| sanitize_node_for_json(i, depth + 1, max_depth, ancestors))
                .collect(),
        ),
        LogValue::Object(_) | LogValue::TaggedObject { .. } if depth >= max_depth => {
            LogValue::String("[Object]".to_string())
        }
        LogValue::Object(map) | LogValue::TaggedObject { fields: map, .. } => LogValue::Object(
            map.iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        sanitize_node_for_json(v, depth + 1, max_depth, ancestors),
                    )
                })
                .collect(),
        ),
    }
}

/// Sanitizes a [`LogValue`] for safe JSON serialization without mutating input.
pub fn sanitize_for_json(value: &LogValue, options: &SanitizeOptions) -> LogValue {
    let max_depth = options.max_depth.unwrap_or(DEFAULT_INSPECT_DEPTH);
    let compiled = options
        .redact
        .as_ref()
        .and_then(CompiledRedact::from_config);
    let effective = compiled
        .as_ref()
        .map_or(Cow::Borrowed(value), |c| redact_value_compiled(value, c));
    let mut ancestors = Vec::new();
    sanitize_node_for_json(effective.as_ref(), 0, max_depth, &mut ancestors)
}

fn truncate_error_for_postcard<'a>(
    err: &'a LogError,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    let pushed = err.id.inspect(|&id| ancestors.push(id)).is_some();
    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        if cause.id.is_some_and(|id| ancestors.contains(&id)) {
            changed = true;
            new_cause = Some(None);
            extra_props.push(("cause".to_string(), LogValue::Circular));
        } else if depth + 1 >= max_depth {
            changed = true;
            new_cause = Some(None);
            extra_props.push((
                "cause".to_string(),
                LogValue::String("[Object]".to_string()),
            ));
        } else if let Cow::Owned(c) =
            truncate_error_for_postcard(cause, depth + 1, max_depth, ancestors)
        {
            changed = true;
            new_cause = Some(Some(Box::new(c)));
        }
    }

    if let Some(members) = &err.errors {
        if depth + 1 >= max_depth {
            changed = true;
            new_errors = Some(None);
            extra_props.push((
                "errors".to_string(),
                LogValue::String("[Array]".to_string()),
            ));
        } else if let Some(vec) = cow_map_slice(members, |_, member| {
            if member.id.is_some_and(|id| ancestors.contains(&id)) {
                CowAction::Replace(LogError::new("[Circular]"))
            } else {
                match truncate_error_for_postcard(member, depth + 1, max_depth, ancestors) {
                    Cow::Borrowed(_) => CowAction::Keep,
                    Cow::Owned(m) => CowAction::Replace(m),
                }
            }
        }) {
            changed = true;
            new_errors = Some(Some(vec));
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let sup_cyc = sup.id.is_some_and(|id| ancestors.contains(&id));
        let pri_cyc = primary.id.is_some_and(|id| ancestors.contains(&id));
        if sup_cyc || pri_cyc || depth + 1 >= max_depth {
            changed = true;
            new_suppressed = Some(None);
            for (key, is_cyc) in [("suppressed", sup_cyc), ("error", pri_cyc)] {
                extra_props.push((
                    key.to_string(),
                    if is_cyc {
                        LogValue::Circular
                    } else {
                        LogValue::String("[Object]".to_string())
                    },
                ));
            }
        } else {
            let s = truncate_error_for_postcard(sup, depth + 1, max_depth, ancestors);
            let p = truncate_error_for_postcard(primary, depth + 1, max_depth, ancestors);
            if matches!(s, Cow::Owned(_)) || matches!(p, Cow::Owned(_)) {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.into_owned()), Box::new(p.into_owned()))));
            }
        }
    }

    let new_props = cow_map_btree(&err.properties, |_, v| {
        match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
            Cow::Borrowed(_) => CowAction::Keep,
            Cow::Owned(tv) => CowAction::Replace(tv),
        }
    });
    if new_props.is_some() {
        changed = true;
    }
    if pushed {
        ancestors.pop();
    }
    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = new_props.unwrap_or_else(|| err.properties.clone());
    properties.extend(extra_props);
    Cow::Owned(LogError {
        id: err.id,
        name: err.name.clone(),
        message: err.message.clone(),
        stack: err.stack.clone(),
        cause: new_cause.unwrap_or_else(|| err.cause.clone()),
        errors: new_errors.unwrap_or_else(|| err.errors.clone()),
        suppressed: new_suppressed.unwrap_or_else(|| err.suppressed.clone()),
        properties,
    })
}

fn truncate_value_for_postcard<'a>(
    value: &'a LogValue,
    depth: usize,
    max_depth: usize,
    ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    match value {
        LogValue::Array(_) if depth >= max_depth => {
            Cow::Owned(LogValue::String("[Array]".to_string()))
        }
        LogValue::Object(_) | LogValue::TaggedObject { .. } | LogValue::Error(_)
            if depth >= max_depth =>
        {
            Cow::Owned(LogValue::String("[Object]".to_string()))
        }
        LogValue::Array(items) => {
            cow_map_slice(items, |_, item| {
                match truncate_value_for_postcard(item, depth + 1, max_depth, ancestors) {
                    Cow::Borrowed(_) => CowAction::Keep,
                    Cow::Owned(tv) => CowAction::Replace(tv),
                }
            })
            .map_or(Cow::Borrowed(value), |v| Cow::Owned(LogValue::Array(v)))
        }
        LogValue::Object(map) => cow_map_btree(map, |_, v| {
            match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
                Cow::Borrowed(_) => CowAction::Keep,
                Cow::Owned(tv) => CowAction::Replace(tv),
            }
        })
        .map_or(Cow::Borrowed(value), |m| Cow::Owned(LogValue::Object(m))),
        LogValue::TaggedObject { tag, fields } => cow_map_btree(fields, |_, v| {
            match truncate_value_for_postcard(v, depth + 1, max_depth, ancestors) {
                Cow::Borrowed(_) => CowAction::Keep,
                Cow::Owned(tv) => CowAction::Replace(tv),
            }
        })
        .map_or(Cow::Borrowed(value), |m| {
            Cow::Owned(LogValue::TaggedObject {
                tag: tag.clone(),
                fields: m,
            })
        }),
        LogValue::Error(err) => {
            if err.id.is_some_and(|id| ancestors.contains(&id)) {
                return Cow::Owned(LogValue::Circular);
            }
            match truncate_error_for_postcard(err, depth, max_depth, ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(te) => Cow::Owned(LogValue::Error(te)),
            }
        }
        _ => Cow::Borrowed(value),
    }
}

/// Encodes a [`Message`] into compact `postcard` binary bytes after applying optional
/// declarative redaction and bounded depth / cycle truncation without mutating the input.
pub fn encode_message_postcard(
    message: &Message,
    options: &SanitizeOptions,
) -> Result<Vec<u8>, postcard::Error> {
    let max_depth = options.max_depth.unwrap_or(DEFAULT_INSPECT_DEPTH);
    let compiled = options
        .redact
        .as_ref()
        .and_then(CompiledRedact::from_config);
    let redacted = compiled.as_ref().map_or(Cow::Borrowed(message), |c| {
        redact_message_compiled(message, c)
    });

    let mut ancestors = Vec::new();
    let new_args = cow_map_slice(&redacted.args, |_, arg| {
        ancestors.clear();
        match truncate_value_for_postcard(arg, 0, max_depth, &mut ancestors) {
            Cow::Borrowed(_) => CowAction::Keep,
            Cow::Owned(tv) => CowAction::Replace(tv),
        }
    });
    let new_bindings = cow_map_btree(&redacted.bindings, |_, v| {
        ancestors.clear();
        match truncate_value_for_postcard(v, 0, max_depth, &mut ancestors) {
            Cow::Borrowed(_) => CowAction::Keep,
            Cow::Owned(tv) => CowAction::Replace(tv),
        }
    });

    if new_args.is_none() && new_bindings.is_none() {
        return redacted.to_postcard();
    }
    Message {
        sn: redacted.sn,
        ts: redacted.ts,
        name: Arc::clone(&redacted.name),
        kind: redacted.kind,
        level: redacted.level,
        args: new_args.unwrap_or_else(|| redacted.args.clone()),
        fiber: redacted.fiber.clone(),
        bindings: new_bindings.map_or_else(|| Arc::clone(&redacted.bindings), Arc::new),
        trace_id: redacted.trace_id.clone(),
        span_id: redacted.span_id.clone(),
        trace_flags: redacted.trace_flags,
    }
    .to_postcard()
}
