use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::value::{ConfigValue, deep_equal};

/// Explicit lifecycle action emitted by keyed group reconciliation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GroupAction {
    Create { id: String, config: ConfigValue },
    Update { id: String, config: ConfigValue },
    Remove { id: String },
}

/// Computes the keyed diff between `prev` and `next` declaration lists, matching
/// `Group._update()` in `packages/group/src/index.ts`.
///
/// - Entries present in `next` but absent in `prev` emit `GroupAction::Create`.
/// - Entries present in both whose declaration changed (via `deep_equal`) emit `GroupAction::Update`.
/// - Entries present in `prev` but absent in `next` emit `GroupAction::Remove` in `prev` order.
pub fn diff_group(prev: &[ConfigValue], next: &[ConfigValue]) -> Vec<GroupAction> {
    let mut prev_map: HashMap<&str, &ConfigValue> = HashMap::with_capacity(prev.len());
    for decl in prev {
        if let Some(id) = decl.spec_id() {
            prev_map.insert(id, decl);
        }
    }

    let mut actions = Vec::new();
    let mut next_ids: HashSet<&str> = HashSet::with_capacity(next.len());

    for decl in next {
        let Some(id) = decl.spec_id() else {
            continue;
        };
        next_ids.insert(id);
        match prev_map.get(id) {
            None => actions.push(GroupAction::Create {
                id: id.to_string(),
                config: decl.clone(),
            }),
            Some(old_decl) => {
                if !deep_equal(old_decl, decl) {
                    actions.push(GroupAction::Update {
                        id: id.to_string(),
                        config: decl.clone(),
                    });
                }
            }
        }
    }

    for decl in prev {
        let Some(id) = decl.spec_id() else {
            continue;
        };
        if !next_ids.contains(id) {
            actions.push(GroupAction::Remove { id: id.to_string() });
        }
    }

    actions
}
