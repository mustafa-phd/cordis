use std::collections::HashMap;
use std::fmt;

use cordis_core::CoreError;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};

#[doc(hidden)]
pub fn decl_id(decl: &ConfigValue) -> Option<&str> {
    decl.get("id").and_then(ConfigValue::as_str)
}

/// Validation issue reported for a group's declaration list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupValidationIssue {
    pub message: String,
    pub path: Vec<String>,
}

impl fmt::Display for GroupValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}", self.message)
        } else {
            write!(f, "{} (at {})", self.message, self.path.join("."))
        }
    }
}

/// Validate a list of group declarations, ensuring every entry is an object with
/// a non-empty, unique string `id`.
pub fn validate_group_config(declarations: &[ConfigValue]) -> Vec<GroupValidationIssue> {
    let mut issues = Vec::new();
    let mut counts: HashMap<&str, usize> = HashMap::with_capacity(declarations.len());

    for decl in declarations {
        if let Some(id) = decl_id(decl)
            && !id.is_empty()
        {
            *counts.entry(id).or_insert(0) += 1;
        }
    }

    for (index, decl) in declarations.iter().enumerate() {
        let idx_str = index.to_string();
        if decl.as_object().is_none() {
            issues.push(GroupValidationIssue {
                message: "declaration must be an object".to_owned(),
                path: vec![idx_str],
            });
            continue;
        }
        match decl_id(decl) {
            None | Some("") => {
                issues.push(GroupValidationIssue {
                    message: "id is required".to_owned(),
                    path: vec![idx_str, "id".to_owned()],
                });
            }
            Some(id) => {
                if counts.get(id).copied().unwrap_or(0) > 1 {
                    issues.push(GroupValidationIssue {
                        message: format!("duplicate id {id}"),
                        path: vec![idx_str, "id".to_owned()],
                    });
                }
            }
        }
    }

    issues
}

pub(crate) fn ensure_valid_group_config(declarations: &[ConfigValue]) -> Result<(), CoreError> {
    let issues = validate_group_config(declarations);
    if !issues.is_empty() {
        let message = issues
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CoreError::custom(format!(
            "invalid group config: {message}"
        )));
    }
    Ok(())
}
