use std::collections::{HashMap, HashSet};

use crate::value::ConfigValue;

use super::ast::{MAX_EVAL_DEPTH, MAX_EVAL_NODES, Utf16Range, YamlError, YamlNode};
use super::parser::format_unresolved_aliases;

/// Detect aliases that have no preceding anchor in document order, matching
/// `unresolvedAliases()` in `packages/include/src/yaml.ts`.
pub fn unresolved_aliases(root: &YamlNode) -> Vec<YamlError> {
    let mut seen_anchors = HashSet::new();
    let mut unresolved: Vec<(String, Utf16Range)> = Vec::new();
    collect_alias_issues(root, &mut seen_anchors, &mut unresolved, 0);

    format_unresolved_aliases(unresolved, &seen_anchors)
}

fn collect_alias_issues(
    node: &YamlNode,
    seen_anchors: &mut HashSet<String>,
    unresolved: &mut Vec<(String, Utf16Range)>,
    depth: usize,
) {
    if let Some(anchor) = node.anchor() {
        seen_anchors.insert(anchor.to_string());
    }
    match node {
        YamlNode::Alias { name, range } => {
            if !seen_anchors.contains(name) {
                unresolved.push((name.clone(), *range));
            }
        }
        YamlNode::Scalar { .. } => {}
        YamlNode::Seq { items, .. } => {
            if depth >= MAX_EVAL_DEPTH {
                return;
            }
            for item in items {
                collect_alias_issues(item, seen_anchors, unresolved, depth + 1);
            }
        }
        YamlNode::Map { entries, .. } => {
            if depth >= MAX_EVAL_DEPTH {
                return;
            }
            for (k, v) in entries {
                collect_alias_issues(k, seen_anchors, unresolved, depth + 1);
                collect_alias_issues(v, seen_anchors, unresolved, depth + 1);
            }
        }
    }
}

pub(super) struct EvalBudget {
    remaining_nodes: usize,
    depth: usize,
}

impl EvalBudget {
    pub(super) fn new() -> Self {
        Self {
            remaining_nodes: MAX_EVAL_NODES,
            depth: 0,
        }
    }

    fn charge(&mut self, nodes: usize, range: Utf16Range) -> Result<(), YamlError> {
        match self.remaining_nodes.checked_sub(nodes) {
            Some(remaining) => {
                self.remaining_nodes = remaining;
                Ok(())
            }
            None => Err(YamlError::new(
                format!("YAML evaluation node budget exceeded (limit: {MAX_EVAL_NODES} nodes)"),
                range,
            )),
        }
    }

    fn enter(&mut self, range: Utf16Range) -> Result<(), YamlError> {
        if self.depth >= MAX_EVAL_DEPTH {
            return Err(YamlError::new(
                format!("YAML evaluation nesting depth exceeded (limit: {MAX_EVAL_DEPTH})"),
                range,
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn exit(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }
}

pub(super) fn eval_node(
    node: &YamlNode,
    anchors: &mut HashMap<String, (ConfigValue, usize)>,
    budget: &mut EvalBudget,
) -> Result<(ConfigValue, usize), YamlError> {
    let (result, count) = match node {
        YamlNode::Scalar { value, range, .. } => {
            budget.charge(1, *range)?;
            (value.clone(), 1)
        }
        YamlNode::Seq {
            items, raw, range, ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(items.len());
            let mut total_nodes = 1usize;
            for item in items {
                match eval_node(item, anchors, budget) {
                    Ok((val, item_nodes)) => {
                        total_nodes = total_nodes.saturating_add(item_nodes);
                        evaluated.push(val);
                    }
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let seq = ConfigValue::Array(evaluated);
            let val = if *raw {
                ConfigValue::RawValue(Box::new(seq))
            } else {
                seq
            };
            (val, total_nodes)
        }
        YamlNode::Map {
            entries,
            raw,
            range,
            ..
        } => {
            budget.charge(1, *range)?;
            budget.enter(*range)?;
            let mut evaluated = Vec::with_capacity(entries.len());
            let mut total_nodes = 1usize;
            for (k, v) in entries {
                match eval_node(v, anchors, budget) {
                    Ok((val, val_nodes)) => {
                        total_nodes = total_nodes.saturating_add(val_nodes);
                        evaluated.push((k.scalar_key_string(), val));
                    }
                    Err(err) => {
                        budget.exit();
                        return Err(err);
                    }
                }
            }
            budget.exit();
            let map = ConfigValue::object(evaluated);
            let val = if *raw {
                ConfigValue::RawValue(Box::new(map))
            } else {
                map
            };
            (val, total_nodes)
        }
        YamlNode::Alias { name, range } => {
            if let Some((val, cached_nodes)) = anchors.get(name) {
                budget.charge(*cached_nodes, *range)?;
                (val.clone(), *cached_nodes)
            } else {
                budget.charge(1, *range)?;
                (ConfigValue::Null, 1)
            }
        }
    };
    if let Some(anchor) = node.anchor() {
        anchors.insert(anchor.to_string(), (result.clone(), count));
    }
    Ok((result, count))
}
