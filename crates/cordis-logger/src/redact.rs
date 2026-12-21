use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::value::{LogError, LogValue, Message};

/// Default replacement string for redacted values.
pub const DEFAULT_REDACT_CENSOR: &str = "[Redacted]";

/// Maximum nesting depth traversed by declarative path redaction before truncating containers.
pub const DEFAULT_REDACT_MAX_DEPTH: usize = 64;

fn default_redact_censor() -> String {
    DEFAULT_REDACT_CENSOR.to_string()
}

/// Declarative path-based redaction configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactConfig {
    /// Dot-separated paths (supporting `*` and `**` wildcards) to redact.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Replacement string for redacted values (defaults to `"[Redacted]"`).
    #[serde(default = "default_redact_censor")]
    pub censor: String,
    /// When `true`, omit matched keys instead of replacing them with `censor`.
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
    pub fn new<I, S>(paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            paths: paths.into_iter().map(Into::into).collect(),
            censor: default_redact_censor(),
            remove: false,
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

/// Immutably merges two binding maps, recursively merging nested [`LogValue::Object`] entries.
pub fn merge_bindings(
    base: &BTreeMap<String, LogValue>,
    overrides: &BTreeMap<String, LogValue>,
) -> BTreeMap<String, LogValue> {
    let mut merged = base.clone();
    for (key, next_val) in overrides {
        match (merged.get(key), next_val) {
            (Some(LogValue::Object(prev_obj)), LogValue::Object(next_obj)) => {
                merged.insert(
                    key.clone(),
                    LogValue::Object(merge_bindings(prev_obj, next_obj)),
                );
            }
            _ => {
                merged.insert(key.clone(), next_val.clone());
            }
        }
    }
    merged
}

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

const SMALL_EXACT_THRESHOLD: usize = 4;
const INLINE_ACTIVE_NODES: usize = 8;

#[inline]
fn is_numeric_index(segment: &str) -> bool {
    if segment == "0" {
        return true;
    }
    !segment.is_empty()
        && !segment.starts_with('0')
        && segment.bytes().all(|b| b.is_ascii_digit())
        && segment.parse::<usize>().is_ok()
}

#[inline]
fn format_usize_stack(mut n: usize, buf: &mut [u8; 20]) -> &str {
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
enum ExactChildren {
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
    terminal: bool,
    is_globstar: bool,
    exact: ExactChildren,
    wildcard: Option<Box<RedactTrieNode>>,
    globstar: Option<Box<RedactTrieNode>>,
    has_numeric_children: bool,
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
    fn can_match_array(&self) -> bool {
        self.has_numeric_children
            || self.wildcard.is_some()
            || self.globstar.is_some()
            || self.is_globstar
    }

    #[inline]
    fn needs_index_key(&self) -> bool {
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
    fn can_match_array(&self) -> bool {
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
    fn needs_index_key(&self) -> bool {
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

enum StepResult<'t> {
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
fn step_active<'t>(active: &ActiveNodes<'t>, key: Option<&str>) -> StepResult<'t> {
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

pub(crate) fn redact_value_cow<'a>(
    value: &'a LogValue,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogValue> {
    if active.is_empty() {
        return Cow::Borrowed(value);
    }
    match value {
        LogValue::Null
        | LogValue::Bool(_)
        | LogValue::Int(_)
        | LogValue::Float(_)
        | LogValue::BigInt(_)
        | LogValue::String(_)
        | LogValue::Date(_)
        | LogValue::Bytes(_)
        | LogValue::Circular
        | LogValue::Unformattable => Cow::Borrowed(value),
        LogValue::Array(_) if depth >= DEFAULT_REDACT_MAX_DEPTH => {
            Cow::Owned(LogValue::String("[Array]".to_string()))
        }
        LogValue::Object(_) | LogValue::TaggedObject { .. } | LogValue::Error(_)
            if depth >= DEFAULT_REDACT_MAX_DEPTH =>
        {
            Cow::Owned(LogValue::String("[Object]".to_string()))
        }
        LogValue::Object(map) => {
            match redact_map_cow(map, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::TaggedObject { fields, .. } => {
            if fields.is_empty() {
                return Cow::Borrowed(value);
            }
            match redact_map_cow(fields, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(out) => Cow::Owned(LogValue::Object(out)),
            }
        }
        LogValue::Array(items) => {
            if items.is_empty() || !active.can_match_array() {
                return Cow::Borrowed(value);
            }
            let mut out: Option<Vec<LogValue>> = None;
            if active.needs_index_key() {
                let mut key_buf = [0u8; 20];
                for (idx, item) in items.iter().enumerate() {
                    let key = format_usize_stack(idx, &mut key_buf);
                    match step_active(active, Some(key)) {
                        StepResult::Matched => {
                            let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                            if !remove {
                                vec.push(LogValue::String(censor.to_string()));
                            }
                        }
                        StepResult::Continue(next) => {
                            match redact_value_cow(
                                item,
                                &next,
                                censor,
                                remove,
                                depth + 1,
                                error_ancestors,
                            ) {
                                Cow::Borrowed(_) => {
                                    if let Some(vec) = out.as_mut() {
                                        vec.push(item.clone());
                                    }
                                }
                                Cow::Owned(redacted) => {
                                    let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                                    vec.push(redacted);
                                }
                            }
                        }
                        StepResult::NoMatch => {
                            if let Some(vec) = out.as_mut() {
                                vec.push(item.clone());
                            }
                        }
                    }
                }
            } else {
                match step_active(active, None) {
                    StepResult::Matched => {
                        if remove {
                            return Cow::Owned(LogValue::Array(Vec::new()));
                        }
                        return Cow::Owned(LogValue::Array(vec![
                            LogValue::String(
                                censor.to_string()
                            );
                            items.len()
                        ]));
                    }
                    StepResult::Continue(next) => {
                        for (idx, item) in items.iter().enumerate() {
                            match redact_value_cow(
                                item,
                                &next,
                                censor,
                                remove,
                                depth + 1,
                                error_ancestors,
                            ) {
                                Cow::Borrowed(_) => {
                                    if let Some(vec) = out.as_mut() {
                                        vec.push(item.clone());
                                    }
                                }
                                Cow::Owned(redacted) => {
                                    let vec = out.get_or_insert_with(|| items[..idx].to_vec());
                                    vec.push(redacted);
                                }
                            }
                        }
                    }
                    StepResult::NoMatch => {}
                }
            }
            match out {
                Some(vec) => Cow::Owned(LogValue::Array(vec)),
                None => Cow::Borrowed(value),
            }
        }
        LogValue::Error(err) => {
            if let Some(id) = err.id
                && error_ancestors.contains(&id)
            {
                return Cow::Owned(LogValue::Circular);
            }
            match redact_error_cow(err, active, censor, remove, depth + 1, error_ancestors) {
                Cow::Borrowed(_) => Cow::Borrowed(value),
                Cow::Owned(redacted) => Cow::Owned(LogValue::Error(redacted)),
            }
        }
    }
}

pub(crate) fn redact_error_cow<'a>(
    err: &'a LogError,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, LogError> {
    if active.is_empty()
        || (err.properties.is_empty()
            && err.cause.is_none()
            && err.errors.is_none()
            && err.suppressed.is_none())
    {
        return Cow::Borrowed(err);
    }

    let pushed_id = if let Some(id) = err.id {
        error_ancestors.push(id);
        true
    } else {
        false
    };

    let mut changed = false;
    let mut new_cause: Option<Option<Box<LogError>>> = None;
    let mut new_errors: Option<Option<Vec<LogError>>> = None;
    let mut new_suppressed: Option<Option<(Box<LogError>, Box<LogError>)>> = None;
    let mut extra_props: Vec<(String, LogValue)> = Vec::new();

    if let Some(cause) = &err.cause {
        match step_active(active, Some("cause")) {
            StepResult::Matched => {
                changed = true;
                new_cause = Some(None);
                if !remove {
                    extra_props.push(("cause".to_string(), LogValue::String(censor.to_string())));
                }
            }
            StepResult::Continue(next) => {
                if cause.id.is_some_and(|id| error_ancestors.contains(&id)) {
                    changed = true;
                    new_cause = Some(None);
                    extra_props.push(("cause".to_string(), LogValue::Circular));
                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                    changed = true;
                    new_cause = Some(None);
                    extra_props.push((
                        "cause".to_string(),
                        LogValue::String("[Object]".to_string()),
                    ));
                } else if let Cow::Owned(redacted_cause) =
                    redact_error_cow(cause, &next, censor, remove, depth + 1, error_ancestors)
                {
                    changed = true;
                    new_cause = Some(Some(Box::new(redacted_cause)));
                }
            }
            StepResult::NoMatch => {}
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
                let mut fallback_values: Option<Vec<LogValue>> = None;
                fn promote_fallback<'v>(
                    fallback_values: &'v mut Option<Vec<LogValue>>,
                    out_members: &mut Option<Vec<LogError>>,
                    members: &[LogError],
                    idx: usize,
                ) -> &'v mut Vec<LogValue> {
                    fallback_values.get_or_insert_with(|| match out_members.take() {
                        Some(prev) => prev.into_iter().map(LogValue::Error).collect(),
                        None => members[..idx]
                            .iter()
                            .cloned()
                            .map(LogValue::Error)
                            .collect(),
                    })
                }
                if next.needs_index_key() {
                    let mut key_buf = [0u8; 20];
                    for (idx, member) in members.iter().enumerate() {
                        let key = format_usize_stack(idx, &mut key_buf);
                        match step_active(&next, Some(key)) {
                            StepResult::Matched => {
                                let vals = promote_fallback(
                                    &mut fallback_values,
                                    &mut out_members,
                                    members,
                                    idx,
                                );
                                if !remove {
                                    vals.push(LogValue::String(censor.to_string()));
                                }
                            }
                            StepResult::Continue(sub_next) => {
                                if member.id.is_some_and(|id| error_ancestors.contains(&id)) {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::Circular);
                                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::String("[Object]".to_string()));
                                } else {
                                    match redact_error_cow(
                                        member,
                                        &sub_next,
                                        censor,
                                        remove,
                                        depth + 1,
                                        error_ancestors,
                                    ) {
                                        Cow::Borrowed(_) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(member.clone()));
                                            } else if let Some(vec) = out_members.as_mut() {
                                                vec.push(member.clone());
                                            }
                                        }
                                        Cow::Owned(redacted_member) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(redacted_member));
                                            } else {
                                                let vec = out_members
                                                    .get_or_insert_with(|| members[..idx].to_vec());
                                                vec.push(redacted_member);
                                            }
                                        }
                                    }
                                }
                            }
                            StepResult::NoMatch => {
                                if let Some(vals) = fallback_values.as_mut() {
                                    vals.push(LogValue::Error(member.clone()));
                                } else if let Some(vec) = out_members.as_mut() {
                                    vec.push(member.clone());
                                }
                            }
                        }
                    }
                } else {
                    match step_active(&next, None) {
                        StepResult::Matched => {
                            let vals = if remove {
                                Vec::new()
                            } else {
                                vec![LogValue::String(censor.to_string()); members.len()]
                            };
                            fallback_values = Some(vals);
                        }
                        StepResult::Continue(sub_next) => {
                            for (idx, member) in members.iter().enumerate() {
                                if member.id.is_some_and(|id| error_ancestors.contains(&id)) {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::Circular);
                                } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                                    let vals = promote_fallback(
                                        &mut fallback_values,
                                        &mut out_members,
                                        members,
                                        idx,
                                    );
                                    vals.push(LogValue::String("[Object]".to_string()));
                                } else {
                                    match redact_error_cow(
                                        member,
                                        &sub_next,
                                        censor,
                                        remove,
                                        depth + 1,
                                        error_ancestors,
                                    ) {
                                        Cow::Borrowed(_) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(member.clone()));
                                            } else if let Some(vec) = out_members.as_mut() {
                                                vec.push(member.clone());
                                            }
                                        }
                                        Cow::Owned(redacted_member) => {
                                            if let Some(vals) = fallback_values.as_mut() {
                                                vals.push(LogValue::Error(redacted_member));
                                            } else {
                                                let vec = out_members
                                                    .get_or_insert_with(|| members[..idx].to_vec());
                                                vec.push(redacted_member);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        StepResult::NoMatch => {}
                    }
                }
                if let Some(vals) = fallback_values {
                    changed = true;
                    new_errors = Some(None);
                    extra_props.push(("errors".to_string(), LogValue::Array(vals)));
                } else if let Some(vec) = out_members {
                    changed = true;
                    new_errors = Some(Some(vec));
                }
            }
            StepResult::Continue(_) | StepResult::NoMatch => {}
        }
    }

    if let Some((sup, primary)) = &err.suppressed {
        let sup_step = step_active(active, Some("suppressed"));
        let err_step = step_active(active, Some("error"));

        enum RedactSlot<'b> {
            Unchanged(&'b LogError),
            Updated(LogError),
            Replaced(LogValue),
            Removed,
        }

        let eval_slot = |slot: &'a LogError,
                         step: StepResult<'_>,
                         ancestors: &mut Vec<u64>|
         -> RedactSlot<'a> {
            match step {
                StepResult::Matched => {
                    if remove {
                        RedactSlot::Removed
                    } else {
                        RedactSlot::Replaced(LogValue::String(censor.to_string()))
                    }
                }
                StepResult::Continue(next) => {
                    if slot.id.is_some_and(|id| ancestors.contains(&id)) {
                        RedactSlot::Replaced(LogValue::Circular)
                    } else if depth >= DEFAULT_REDACT_MAX_DEPTH {
                        RedactSlot::Replaced(LogValue::String("[Object]".to_string()))
                    } else {
                        match redact_error_cow(slot, &next, censor, remove, depth + 1, ancestors) {
                            Cow::Borrowed(_) => RedactSlot::Unchanged(slot),
                            Cow::Owned(redacted) => RedactSlot::Updated(redacted),
                        }
                    }
                }
                StepResult::NoMatch => RedactSlot::Unchanged(slot),
            }
        };

        let sup_res = eval_slot(sup, sup_step, error_ancestors);
        let err_res = eval_slot(primary, err_step, error_ancestors);

        match (sup_res, err_res) {
            (RedactSlot::Unchanged(_), RedactSlot::Unchanged(_)) => {}
            (RedactSlot::Unchanged(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s.clone()), Box::new(e))));
            }
            (RedactSlot::Updated(s), RedactSlot::Unchanged(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e.clone()))));
            }
            (RedactSlot::Updated(s), RedactSlot::Updated(e)) => {
                changed = true;
                new_suppressed = Some(Some((Box::new(s), Box::new(e))));
            }
            (s_slot, e_slot) => {
                changed = true;
                new_suppressed = Some(None);
                match s_slot {
                    RedactSlot::Unchanged(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s.clone())));
                    }
                    RedactSlot::Updated(s) => {
                        extra_props.push(("suppressed".to_string(), LogValue::Error(s)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("suppressed".to_string(), v)),
                    RedactSlot::Removed => {}
                }
                match e_slot {
                    RedactSlot::Unchanged(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e.clone())));
                    }
                    RedactSlot::Updated(e) => {
                        extra_props.push(("error".to_string(), LogValue::Error(e)));
                    }
                    RedactSlot::Replaced(v) => extra_props.push(("error".to_string(), v)),
                    RedactSlot::Removed => {}
                }
            }
        }
    }

    let props_cow = redact_map_cow(
        &err.properties,
        active,
        censor,
        remove,
        depth,
        error_ancestors,
    );
    if matches!(props_cow, Cow::Owned(_)) {
        changed = true;
    }

    if pushed_id {
        error_ancestors.pop();
    }

    if !changed {
        return Cow::Borrowed(err);
    }

    let mut properties = props_cow.into_owned();
    for (k, v) in extra_props {
        properties.insert(k, v);
    }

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

pub(crate) fn redact_map_cow<'a>(
    map: &'a BTreeMap<String, LogValue>,
    active: &ActiveNodes<'_>,
    censor: &str,
    remove: bool,
    depth: usize,
    error_ancestors: &mut Vec<u64>,
) -> Cow<'a, BTreeMap<String, LogValue>> {
    if map.is_empty() || active.is_empty() {
        return Cow::Borrowed(map);
    }
    if let ActiveNodes::Single(node) = active
        && !node.is_globstar
        && node.wildcard.is_none()
        && node.globstar.is_none()
    {
        let mut out: Option<BTreeMap<String, LogValue>> = None;
        for (idx, (key, val)) in map.iter().enumerate() {
            if let Some(child) = node.exact.get(key) {
                if child.terminal {
                    let m = out.get_or_insert_with(|| {
                        map.iter()
                            .take(idx)
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect()
                    });
                    if !remove {
                        m.insert(key.clone(), LogValue::String(censor.to_string()));
                    }
                } else {
                    let next = ActiveNodes::single(child);
                    match redact_value_cow(val, &next, censor, remove, depth, error_ancestors) {
                        Cow::Borrowed(_) => {
                            if let Some(m) = out.as_mut() {
                                m.insert(key.clone(), val.clone());
                            }
                        }
                        Cow::Owned(redacted) => {
                            let m = out.get_or_insert_with(|| {
                                map.iter()
                                    .take(idx)
                                    .map(|(k, v)| (k.clone(), v.clone()))
                                    .collect()
                            });
                            m.insert(key.clone(), redacted);
                        }
                    }
                }
            } else if let Some(m) = out.as_mut() {
                m.insert(key.clone(), val.clone());
            }
        }
        return match out {
            Some(m) => Cow::Owned(m),
            None => Cow::Borrowed(map),
        };
    }

    let mut out: Option<BTreeMap<String, LogValue>> = None;
    for (idx, (key, val)) in map.iter().enumerate() {
        match step_active(active, Some(key)) {
            StepResult::Matched => {
                let m = out.get_or_insert_with(|| {
                    map.iter()
                        .take(idx)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                });
                if !remove {
                    m.insert(key.clone(), LogValue::String(censor.to_string()));
                }
            }
            StepResult::Continue(next) => {
                match redact_value_cow(val, &next, censor, remove, depth, error_ancestors) {
                    Cow::Borrowed(_) => {
                        if let Some(m) = out.as_mut() {
                            m.insert(key.clone(), val.clone());
                        }
                    }
                    Cow::Owned(redacted) => {
                        let m = out.get_or_insert_with(|| {
                            map.iter()
                                .take(idx)
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect()
                        });
                        m.insert(key.clone(), redacted);
                    }
                }
            }
            StepResult::NoMatch => {
                if let Some(m) = out.as_mut() {
                    m.insert(key.clone(), val.clone());
                }
            }
        }
    }
    match out {
        Some(m) => Cow::Owned(m),
        None => Cow::Borrowed(map),
    }
}

pub(crate) fn redact_value_compiled<'a>(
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

fn redact_map_compiled<'a>(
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

pub(crate) fn redact_message_compiled<'a>(
    message: &'a Message,
    compiled: &CompiledRedact,
) -> Cow<'a, Message> {
    let root = ActiveNodes::single(compiled.root());
    let censor = &compiled.source.censor;
    let remove = compiled.source.remove;
    let mut ancestors = Vec::new();

    let mut new_args: Option<Vec<LogValue>> = None;
    for (idx, arg) in message.args.iter().enumerate() {
        ancestors.clear();
        match redact_value_cow(arg, &root, censor, remove, 0, &mut ancestors) {
            Cow::Borrowed(_) => {
                if let Some(vec) = new_args.as_mut() {
                    vec.push(arg.clone());
                }
            }
            Cow::Owned(redacted) => {
                let vec = new_args.get_or_insert_with(|| message.args[..idx].to_vec());
                vec.push(redacted);
            }
        }
    }

    ancestors.clear();
    let bindings_cow = redact_map_cow(&message.bindings, &root, censor, remove, 0, &mut ancestors);

    if new_args.is_none() && matches!(bindings_cow, Cow::Borrowed(_)) {
        return Cow::Borrowed(message);
    }

    let bindings = match bindings_cow {
        Cow::Borrowed(_) => Arc::clone(&message.bindings),
        Cow::Owned(redacted) => Arc::new(redacted),
    };

    Cow::Owned(Message {
        sn: message.sn,
        ts: message.ts,
        name: Arc::clone(&message.name),
        kind: message.kind,
        level: message.level,
        args: new_args.unwrap_or_else(|| message.args.clone()),
        fiber: message.fiber.clone(),
        bindings,
        trace_id: message.trace_id.clone(),
        span_id: message.span_id.clone(),
        trace_flags: message.trace_flags,
    })
}

/// Applies declarative path-based redaction to a [`LogValue`] without mutating the input.
pub fn redact_value(value: &LogValue, config: &RedactConfig) -> LogValue {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return value.clone();
    };
    redact_value_compiled(value, &compiled).into_owned()
}

/// Applies declarative path-based redaction to a binding map without mutating the input.
pub fn redact_map(
    map: &BTreeMap<String, LogValue>,
    config: &RedactConfig,
) -> BTreeMap<String, LogValue> {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return map.clone();
    };
    redact_map_compiled(map, &compiled).into_owned()
}

/// Applies declarative path-based redaction to a [`Message`] (`args` and `bindings`).
pub fn redact_message(message: &Message, config: &RedactConfig) -> Message {
    let Some(compiled) = CompiledRedact::from_config(config) else {
        return message.clone();
    };
    redact_message_compiled(message, &compiled).into_owned()
}

/// Decodes a `postcard`-encoded [`LogValue`] and [`RedactConfig`], applies declarative
/// redaction, and returns the redacted `postcard` bytes (native & `wasm32` compatible).
pub fn redact_value_postcard(
    value_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let value: LogValue = postcard::from_bytes(value_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    let Some(compiled) = CompiledRedact::from_config(&config) else {
        return postcard::to_allocvec(&value);
    };
    let redacted = redact_value_compiled(&value, &compiled);
    postcard::to_allocvec(redacted.as_ref())
}

/// Decodes a `postcard`-encoded [`Message`] and [`RedactConfig`], applies declarative
/// redaction, and returns the redacted `postcard` bytes (native & `wasm32` compatible).
pub fn redact_message_postcard(
    message_bytes: &[u8],
    config_bytes: &[u8],
) -> Result<Vec<u8>, postcard::Error> {
    let message: Message = postcard::from_bytes(message_bytes)?;
    let config: RedactConfig = postcard::from_bytes(config_bytes)?;
    let Some(compiled) = CompiledRedact::from_config(&config) else {
        return postcard::to_allocvec(&message);
    };
    let redacted = redact_message_compiled(&message, &compiled);
    postcard::to_allocvec(redacted.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value::LoggerType;

    fn obj<const N: usize>(entries: [(&str, LogValue); N]) -> LogValue {
        let mut map = BTreeMap::new();
        for (k, v) in entries {
            map.insert(k.to_string(), v);
        }
        LogValue::Object(map)
    }

    fn s(val: &str) -> LogValue {
        LogValue::String(val.to_string())
    }

    fn pad_paths(base: &[&str], extra_count: usize) -> Vec<String> {
        let mut paths: Vec<String> = base.iter().map(|p| (*p).to_string()).collect();
        for i in 0..extra_count {
            paths.push(format!("unrelated_key_{i:02}"));
        }
        paths
    }

    #[test]
    fn hybrid_exact_children_uses_small_slice_up_to_4_and_hashmap_above_4() {
        assert!(CompiledRedact::from_config(&RedactConfig::default()).is_none());
        assert!(CompiledRedact::from_config(&RedactConfig::new(["", "...", "[]"])).is_none());

        for count in 1..=SMALL_EXACT_THRESHOLD {
            let cfg = RedactConfig::new((0..count).map(|i| format!("k{i}")));
            let compiled = CompiledRedact::from_config(&cfg).unwrap();
            assert!(
                matches!(compiled.root().exact, ExactChildren::Small(_)),
                "expected Small storage for {count} exact edges"
            );
        }

        // Duplicate keys on a 4-key config must not trigger promotion to HashMap.
        let dup_cfg = RedactConfig::new(["k0", "k1", "k2", "k3", "k0.nested", "k1"]);
        let dup_compiled = CompiledRedact::from_config(&dup_cfg).unwrap();
        assert!(matches!(dup_compiled.root().exact, ExactChildren::Small(_)));

        // Adding a 5th distinct exact key promotes to HashMap.
        let five_cfg = RedactConfig::new(["k0", "k1", "k2", "k3", "k4"]);
        let five_compiled = CompiledRedact::from_config(&five_cfg).unwrap();
        assert!(matches!(five_compiled.root().exact, ExactChildren::Map(_)));

        // Verify Debug, Clone, PartialEq, Eq derives on CompiledRedact.
        let cloned = five_compiled.clone();
        assert_eq!(five_compiled, cloned);
        assert!(!format!("{five_compiled:?}").is_empty());
    }

    #[test]
    fn exact_and_bracketed_keys_small_and_large_fanout() {
        for extra in [0usize, 8usize] {
            let paths = pad_paths(
                &[
                    "user.password",
                    "headers['x-api-key']",
                    "headers[\"set.cookie\"]",
                    "a['b.c'].d",
                ],
                extra,
            );
            let cfg = RedactConfig::new(paths.clone()).with_censor("***");
            let input = obj([
                ("user", obj([("name", s("alice")), ("password", s("pw"))])),
                (
                    "headers",
                    obj([
                        ("x-api-key", s("key-1")),
                        ("set.cookie", s("sid=1")),
                        ("host", s("example.com")),
                    ]),
                ),
                (
                    "a",
                    obj([("b.c", obj([("d", s("secret")), ("e", s("ok"))]))]),
                ),
            ]);

            let redacted = redact_value(&input, &cfg);
            let expected = obj([
                ("user", obj([("name", s("alice")), ("password", s("***"))])),
                (
                    "headers",
                    obj([
                        ("x-api-key", s("***")),
                        ("set.cookie", s("***")),
                        ("host", s("example.com")),
                    ]),
                ),
                ("a", obj([("b.c", obj([("d", s("***")), ("e", s("ok"))]))])),
            ]);
            assert_eq!(redacted, expected, "extra={extra}");

            let remove_cfg = RedactConfig::new(paths).with_remove(true);
            let removed = redact_value(&input, &remove_cfg);
            let expected_removed = obj([
                ("user", obj([("name", s("alice"))])),
                ("headers", obj([("host", s("example.com"))])),
                ("a", obj([("b.c", obj([("e", s("ok"))]))])),
            ]);
            assert_eq!(removed, expected_removed, "remove extra={extra}");
        }
    }

    #[test]
    fn wildcards_globstars_and_overlapping_patterns_small_and_large() {
        for extra in [0usize, 10usize] {
            let paths = pad_paths(
                &[
                    "*.single_secret",
                    "**.deep_secret",
                    "a.**.**.target",
                    "**.*.after_one",
                    "*.a.**.overlap",
                    "**.a.*.overlap",
                    "wipe.**",
                ],
                extra,
            );
            let cfg = RedactConfig::new(paths);
            let input = obj([
                ("deep_secret", s("top-secret")),
                ("after_one", s("keep-at-root")),
                (
                    "svc",
                    obj([
                        ("single_secret", s("s1")),
                        ("after_one", s("s2")),
                        ("keep", s("ok")),
                    ]),
                ),
                (
                    "a",
                    obj([
                        ("target", s("t0")),
                        ("x", obj([("y", obj([("target", s("t2"))]))])),
                    ]),
                ),
                (
                    "root1",
                    obj([(
                        "a",
                        obj([("mid", obj([("overlap", s("ov1"))])), ("overlap", s("ov2"))]),
                    )]),
                ),
                (
                    "wipe",
                    obj([("k1", s("v1")), ("k2", obj([("n", s("v2"))]))]),
                ),
            ]);

            let redacted = redact_value(&input, &cfg);
            let expected = obj([
                ("deep_secret", s(DEFAULT_REDACT_CENSOR)),
                ("after_one", s("keep-at-root")),
                (
                    "svc",
                    obj([
                        ("single_secret", s(DEFAULT_REDACT_CENSOR)),
                        ("after_one", s(DEFAULT_REDACT_CENSOR)),
                        ("keep", s("ok")),
                    ]),
                ),
                (
                    "a",
                    obj([
                        ("target", s(DEFAULT_REDACT_CENSOR)),
                        (
                            "x",
                            obj([("y", obj([("target", s(DEFAULT_REDACT_CENSOR))]))]),
                        ),
                    ]),
                ),
                (
                    "root1",
                    obj([(
                        "a",
                        obj([
                            ("mid", obj([("overlap", s(DEFAULT_REDACT_CENSOR))])),
                            ("overlap", s(DEFAULT_REDACT_CENSOR)),
                        ]),
                    )]),
                ),
                (
                    "wipe",
                    obj([
                        ("k1", s(DEFAULT_REDACT_CENSOR)),
                        ("k2", s(DEFAULT_REDACT_CENSOR)),
                    ]),
                ),
            ]);
            assert_eq!(redacted, expected, "extra={extra}");
        }
    }

    #[test]
    fn numeric_array_indices_and_array_fast_path_flags() {
        // Verify format_usize_stack parity with usize::to_string.
        let mut buf = [0u8; 20];
        for n in [0usize, 1, 9, 10, 42, 999_999, usize::MAX] {
            assert_eq!(format_usize_stack(n, &mut buf), n.to_string());
        }
        assert!(is_numeric_index("0"));
        assert!(is_numeric_index("42"));
        assert!(!is_numeric_index(""));
        assert!(!is_numeric_index("01"));
        assert!(!is_numeric_index("-1"));
        assert!(!is_numeric_index("abc"));

        // Non-numeric exact patterns skip arrays completely.
        let exact_compiled =
            CompiledRedact::from_config(&RedactConfig::new(["password", "token"])).unwrap();
        assert!(!exact_compiled.root().has_numeric_children);
        assert!(!exact_compiled.root().can_match_array());
        assert!(!exact_compiled.root().needs_index_key());

        // Globstar without numeric children enters arrays without formatting index strings.
        let gs_compiled = CompiledRedact::from_config(&RedactConfig::new(["**.password"])).unwrap();
        assert!(!gs_compiled.root().has_numeric_children);
        assert!(gs_compiled.root().can_match_array());
        assert!(!gs_compiled.root().needs_index_key());

        // Globstar with numeric child requires index formatting.
        let gs_num_compiled =
            CompiledRedact::from_config(&RedactConfig::new(["**.0.password"])).unwrap();
        assert!(gs_num_compiled.root().can_match_array());
        assert!(gs_num_compiled.root().needs_index_key());

        // Direct numeric child sets has_numeric_children.
        let num_compiled = CompiledRedact::from_config(&RedactConfig::new(["0.password"])).unwrap();
        assert!(num_compiled.root().has_numeric_children);
        assert!(num_compiled.root().can_match_array());
        assert!(num_compiled.root().needs_index_key());

        for extra in [0usize, 8usize] {
            let paths = pad_paths(&["items[0].secret", "items[2]", "nested.**.token"], extra);
            let input = obj([
                (
                    "items",
                    LogValue::Array(vec![
                        obj([("secret", s("s0")), ("ok", s("k0"))]),
                        obj([("secret", s("keep1"))]),
                        s("redact-me"),
                    ]),
                ),
                (
                    "nested",
                    LogValue::Array(vec![obj([("token", s("tok"))]), LogValue::Int(7)]),
                ),
            ]);

            let redacted = redact_value(&input, &RedactConfig::new(paths.clone()));
            let expected = obj([
                (
                    "items",
                    LogValue::Array(vec![
                        obj([("secret", s(DEFAULT_REDACT_CENSOR)), ("ok", s("k0"))]),
                        obj([("secret", s("keep1"))]),
                        s(DEFAULT_REDACT_CENSOR),
                    ]),
                ),
                (
                    "nested",
                    LogValue::Array(vec![
                        obj([("token", s(DEFAULT_REDACT_CENSOR))]),
                        LogValue::Int(7),
                    ]),
                ),
            ]);
            assert_eq!(redacted, expected, "extra={extra}");

            let removed = redact_value(&input, &RedactConfig::new(paths).with_remove(true));
            let expected_removed = obj([
                (
                    "items",
                    LogValue::Array(vec![obj([("ok", s("k0"))]), obj([("secret", s("keep1"))])]),
                ),
                ("nested", LogValue::Array(vec![obj([]), LogValue::Int(7)])),
            ]);
            assert_eq!(removed, expected_removed, "remove extra={extra}");
        }
    }

    #[test]
    fn error_chains_circular_detection_and_remove_small_and_large() {
        for extra in [0usize, 8usize] {
            let mut cause_err = LogError::new("inner");
            cause_err.id = Some(2);
            cause_err
                .properties
                .insert("secret".to_string(), s("cause-secret"));
            cause_err
                .properties
                .insert("public".to_string(), s("cause-public"));

            let mut member0 = LogError::new("m0");
            member0
                .properties
                .insert("token".to_string(), s("m0-token"));
            let mut member1 = LogError::new("m1");
            member1.id = Some(1); // circular back to root error id=1

            let mut sup_err = LogError::new("sup");
            sup_err
                .properties
                .insert("secret".to_string(), s("sup-secret"));
            let mut primary_err = LogError::new("prim");
            primary_err
                .properties
                .insert("secret".to_string(), s("prim-secret"));

            let mut root_err = LogError::new("boom");
            root_err.id = Some(1);
            root_err.cause = Some(Box::new(cause_err));
            root_err.errors = Some(vec![member0, member1]);
            root_err.suppressed = Some((Box::new(sup_err), Box::new(primary_err)));
            root_err
                .properties
                .insert("apiKey".to_string(), s("root-key"));

            let paths = pad_paths(
                &[
                    "apiKey",
                    "cause.secret",
                    "errors[0].token",
                    "errors[1].token",
                    "suppressed.secret",
                    "error.secret",
                ],
                extra,
            );

            let redacted = redact_value(
                &LogValue::Error(root_err.clone()),
                &RedactConfig::new(paths.clone()),
            );
            let LogValue::Error(redacted_err) = redacted else {
                panic!("expected LogValue::Error");
            };
            assert_eq!(
                redacted_err.properties.get("apiKey"),
                Some(&s(DEFAULT_REDACT_CENSOR))
            );
            assert_eq!(
                redacted_err
                    .cause
                    .as_ref()
                    .and_then(|c| c.properties.get("secret")),
                Some(&s(DEFAULT_REDACT_CENSOR))
            );
            assert_eq!(
                redacted_err
                    .cause
                    .as_ref()
                    .and_then(|c| c.properties.get("public")),
                Some(&s("cause-public"))
            );
            // Circular member1 triggered fallback_values into properties["errors"].
            assert!(redacted_err.errors.is_none());
            let Some(LogValue::Array(err_vals)) = redacted_err.properties.get("errors") else {
                panic!("expected fallback errors array");
            };
            assert_eq!(err_vals.len(), 2);
            let LogValue::Error(redacted_m0) = &err_vals[0] else {
                panic!("expected redacted member0 error");
            };
            assert_eq!(
                redacted_m0.properties.get("token"),
                Some(&s(DEFAULT_REDACT_CENSOR))
            );
            assert_eq!(err_vals[1], LogValue::Circular);

            let (redacted_sup, redacted_prim) = redacted_err.suppressed.as_ref().unwrap();
            assert_eq!(
                redacted_sup.properties.get("secret"),
                Some(&s(DEFAULT_REDACT_CENSOR))
            );
            assert_eq!(
                redacted_prim.properties.get("secret"),
                Some(&s(DEFAULT_REDACT_CENSOR))
            );

            // Also verify remove: true on cause and suppressed.
            let rm_paths = pad_paths(&["cause", "suppressed"], extra);
            let removed = redact_value(
                &LogValue::Error(root_err),
                &RedactConfig::new(rm_paths).with_remove(true),
            );
            let LogValue::Error(removed_err) = removed else {
                panic!("expected LogValue::Error");
            };
            assert!(removed_err.cause.is_none());
            assert!(!removed_err.properties.contains_key("cause"));
            assert!(removed_err.suppressed.is_none());
            assert!(!removed_err.properties.contains_key("suppressed"));
            assert!(removed_err.properties.contains_key("error"));
        }
    }

    #[test]
    fn max_depth_truncation_for_objects_arrays_and_errors() {
        let mut deep_obj = obj([("secret", s("leaf"))]);
        for _ in 0..=DEFAULT_REDACT_MAX_DEPTH {
            deep_obj = obj([("child", deep_obj)]);
        }

        let mut deep_arr = LogValue::Array(vec![s("leaf")]);
        for _ in 0..=DEFAULT_REDACT_MAX_DEPTH {
            deep_arr = LogValue::Array(vec![deep_arr]);
        }

        for extra in [0usize, 8usize] {
            let cfg = RedactConfig::new(pad_paths(&["**.secret"], extra));

            let redacted_obj = redact_value(&deep_obj, &cfg);
            let mut cur = &redacted_obj;
            for _ in 0..DEFAULT_REDACT_MAX_DEPTH {
                let LogValue::Object(map) = cur else {
                    panic!("expected nested object before max depth");
                };
                cur = map.get("child").unwrap();
            }
            assert_eq!(cur, &s("[Object]"), "extra={extra}");

            let redacted_arr = redact_value(&deep_arr, &cfg);
            let mut cur_arr = &redacted_arr;
            for _ in 0..DEFAULT_REDACT_MAX_DEPTH {
                let LogValue::Array(items) = cur_arr else {
                    panic!("expected nested array before max depth");
                };
                cur_arr = &items[0];
            }
            assert_eq!(cur_arr, &s("[Array]"), "extra={extra}");
        }
    }

    #[test]
    fn non_matching_objects_globstars_and_arrays_borrow_without_heap_overflow() {
        let mut map = BTreeMap::new();
        for i in 0..50 {
            map.insert(format!("field_{i:02}"), LogValue::Int(i as i64));
        }
        let obj_val = LogValue::Object(map.clone());
        let arr_val = LogValue::Array((0..50).map(|i| LogValue::Int(i as i64)).collect());
        let msg = Message {
            sn: 1,
            ts: 0,
            name: Arc::from("test"),
            kind: LoggerType::Info,
            level: 2,
            args: vec![obj_val.clone(), arr_val.clone()],
            fiber: None,
            bindings: Arc::new(map.clone()),
            trace_id: None,
            span_id: None,
            trace_flags: None,
        };

        for p in [1usize, 4, 10, 50] {
            let exact_cfg = RedactConfig::new((0..p).map(|i| format!("secret_{i:02}")));
            let exact_compiled = CompiledRedact::from_config(&exact_cfg).unwrap();
            assert!(matches!(
                redact_value_compiled(&obj_val, &exact_compiled),
                Cow::Borrowed(_)
            ));
            assert!(matches!(
                redact_value_compiled(&arr_val, &exact_compiled),
                Cow::Borrowed(_)
            ));
            assert!(matches!(
                redact_map_compiled(&map, &exact_compiled),
                Cow::Borrowed(_)
            ));
            assert!(matches!(
                redact_message_compiled(&msg, &exact_compiled),
                Cow::Borrowed(_)
            ));

            let gs_cfg = RedactConfig::new((0..p).map(|i| format!("**.secret_{i:02}")));
            let gs_compiled = CompiledRedact::from_config(&gs_cfg).unwrap();
            assert!(matches!(
                redact_value_compiled(&obj_val, &gs_compiled),
                Cow::Borrowed(_)
            ));
            assert!(matches!(
                redact_value_compiled(&arr_val, &gs_compiled),
                Cow::Borrowed(_)
            ));
            assert!(matches!(
                redact_message_compiled(&msg, &gs_compiled),
                Cow::Borrowed(_)
            ));

            // Confirm globstar transition stays stack-only (Single) with zero Vec overflow.
            let root = ActiveNodes::single(gs_compiled.root());
            match step_active(&root, Some("field_00")) {
                StepResult::Continue(next) => {
                    assert!(
                        matches!(next, ActiveNodes::Single(_)),
                        "expected Single stack state for globstar descent at P={p}"
                    );
                }
                _ => panic!("expected Continue for non-matching globstar key"),
            }
        }
    }

    #[test]
    fn postcard_helpers_preserve_small_and_large_trie_semantics() {
        for extra in [0usize, 8usize] {
            let cfg = RedactConfig::new(pad_paths(&["user.password", "**.token"], extra));
            let val = obj([
                ("user", obj([("password", s("pw")), ("name", s("bob"))])),
                ("nested", obj([("token", s("tok"))])),
            ]);

            let val_bytes = postcard::to_allocvec(&val).unwrap();
            let cfg_bytes = postcard::to_allocvec(&cfg).unwrap();
            let out_bytes = redact_value_postcard(&val_bytes, &cfg_bytes).unwrap();
            let decoded: LogValue = postcard::from_bytes(&out_bytes).unwrap();
            assert_eq!(decoded, redact_value(&val, &cfg), "extra={extra}");

            let msg = Message {
                sn: 7,
                ts: 42,
                name: Arc::from("auth"),
                kind: LoggerType::Info,
                level: 2,
                args: vec![val.clone()],
                fiber: None,
                bindings: Arc::new(BTreeMap::from([("token".to_string(), s("bind-tok"))])),
                trace_id: None,
                span_id: None,
                trace_flags: None,
            };
            let msg_bytes = postcard::to_allocvec(&msg).unwrap();
            let msg_out_bytes = redact_message_postcard(&msg_bytes, &cfg_bytes).unwrap();
            let decoded_msg: Message = postcard::from_bytes(&msg_out_bytes).unwrap();
            assert_eq!(decoded_msg, redact_message(&msg, &cfg), "extra={extra}");
        }
    }
}
