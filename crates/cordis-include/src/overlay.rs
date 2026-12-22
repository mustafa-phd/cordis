use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::patch::{OverrideMap, PatchOptions};
use crate::yaml::{Utf16Range, YamlError, parse_yaml_with_offsets};
use cordis_spec::value::ConfigValue;

/// Error returned when a configuration mode name is invalid or unsafe for path resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
    pub mode: String,
    pub reason: String,
}

impl InvalidModeError {
    fn new(mode: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            mode: mode.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for InvalidModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
    }
}

impl std::error::Error for InvalidModeError {}

/// Validates a configuration mode name without regular expressions.
///
/// Rejects empty/whitespace-only names, null bytes (`\0`), path separators (`/` or `\`),
/// and `.` / `..` traversal segments before any overlay path is constructed.
pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
    if mode.contains('\0') {
        return Err(InvalidModeError::new(
            mode,
            "mode name cannot contain null bytes",
        ));
    }
    if mode.contains('/') || mode.contains('\\') {
        return Err(InvalidModeError::new(
            mode,
            "mode name cannot contain path separators ('/' or '\\')",
        ));
    }
    let trimmed = mode.trim();
    if trimmed.is_empty() {
        return Err(InvalidModeError::new(mode, "mode name cannot be empty"));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(InvalidModeError::new(
            mode,
            "mode name cannot contain '..' segments",
        ));
    }
    Ok(trimmed)
}

/// Resolves up to three optional Vite-style overlay paths beside `base_path` using exact
/// suffix splitting with zero regular expressions.
///
/// Returned slots are strictly ordered from lowest to highest precedence:
/// - `[0]`: `<stem>.local.<ext>`
/// - `[1]`: `<stem>.<mode>.<ext>` (present when `mode` is `Some`)
/// - `[2]`: `<stem>.<mode>.local.<ext>` (present when `mode` is `Some`)
pub fn resolve_overlay_paths(
    base_path: &str,
    mode: Option<&str>,
) -> Result<[Option<String>; 3], InvalidModeError> {
    let validated_mode = match mode {
        Some(raw) => Some(validate_mode_name(raw)?),
        None => None,
    };

    let (dir_prefix, file_name) = match base_path.rfind(['/', '\\']) {
        Some(sep_idx) => (&base_path[..=sep_idx], &base_path[sep_idx + 1..]),
        None => ("", base_path),
    };

    if file_name.is_empty() {
        return Ok([None, None, None]);
    }

    let (stem, ext) = match file_name.rfind('.') {
        Some(dot_idx) if dot_idx > 0 => (&file_name[..dot_idx], &file_name[dot_idx..]),
        _ => (file_name, ""),
    };

    let local = Some(format!("{dir_prefix}{stem}.local{ext}"));
    let (mode_file, mode_local) = match validated_mode {
        Some(m) => (
            Some(format!("{dir_prefix}{stem}.{m}{ext}")),
            Some(format!("{dir_prefix}{stem}.{m}.local{ext}")),
        ),
        None => (None, None),
    };

    Ok([local, mode_file, mode_local])
}

/// Parses an overlay YAML/JSON config file with [`parse_yaml_with_offsets`], annotating
/// any parse or top-level-array errors with `filename`.
pub fn parse_overlay_yaml(
    filename: &str,
    content: &str,
) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
    let (mut doc, offsets) = parse_yaml_with_offsets(content);
    if !doc.errors.is_empty() {
        if !filename.is_empty() {
            for err in &mut doc.errors {
                err.filename = Some(filename.to_owned());
            }
        }
        return Err(doc.errors);
    }

    match doc.value {
        ConfigValue::Array(items) => Ok(items),
        _ => {
            let range = doc
                .root
                .as_ref()
                .map(|n| n.range())
                .unwrap_or(Utf16Range { start: 0, end: 0 });
            let mut err = YamlError::new("config file must be a top-level array", range);
            if !filename.is_empty() {
                err.filename = Some(filename.to_owned());
            }
            err.populate_location(content, &doc.lines, &offsets);
            Err(vec![err])
        }
    }
}

fn index_entries<'a>(list: &'a [ConfigValue], index: &mut HashMap<&'a str, Cow<'a, ConfigValue>>) {
    for entry in list {
        if let Some(id) = entry.spec_id() {
            index.insert(id, Cow::Borrowed(entry));
        }
        if let Some(children) = entry.group_members() {
            index_entries(children, index);
        }
    }
}

fn merge_config_objects(base: &ConfigValue, overlay: &ConfigValue) -> ConfigValue {
    match (base, overlay) {
        (ConfigValue::Object(base_obj), ConfigValue::Object(overlay_obj)) => {
            let mut merged = base_obj.clone();
            for (k, v) in overlay_obj.iter() {
                let next_val = match merged.get(k) {
                    Some(existing)
                        if matches!(
                            (existing, v),
                            (ConfigValue::Object(_), ConfigValue::Object(_))
                        ) =>
                    {
                        merge_config_objects(existing, v)
                    }
                    _ => v.clone(),
                };
                merged.insert(k.clone(), next_val);
            }
            ConfigValue::Object(merged)
        }
        _ => overlay.clone(),
    }
}

/// Converts ordered overlay declaration layers (e.g. `.local`, `.<mode>`, `.<mode>.local`)
/// into ordered [`PatchOptions`] records on top of `base_data`.
///
/// Uses an O(1) `HashMap` entry index and [`OverrideMap`] so all entry and key lookups
/// stay O(1) while preserving key order:
/// - Entries whose `id` already exists in `base_data` or an earlier overlay layer become
///   targeted override patches (deep-merging `config` objects so partial overrides preserve
///   non-overridden keys).
/// - Entries with a new `id` (or no `id`) become root insert patches and are indexed so
///   higher-precedence overlay layers can override them.
pub fn overlay_layers_to_patches(
    base_data: &[ConfigValue],
    layers: &[&[ConfigValue]],
) -> Vec<PatchOptions> {
    let mut known_entries: HashMap<&str, Cow<'_, ConfigValue>> =
        HashMap::with_capacity(base_data.len());
    index_entries(base_data, &mut known_entries);

    let total_entries: usize = layers.iter().map(|l| l.len()).sum();
    let mut patches = Vec::with_capacity(total_entries);

    for layer in layers {
        for entry in *layer {
            let Some(id) = entry.spec_id() else {
                patches.push(PatchOptions {
                    id: None,
                    insert: Some(vec![entry.clone()]),
                    name: None,
                    overrides: OverrideMap::new(),
                });
                continue;
            };

            let Some(existing) = known_entries.get_mut(id) else {
                patches.push(PatchOptions {
                    id: None,
                    insert: Some(vec![entry.clone()]),
                    name: None,
                    overrides: OverrideMap::new(),
                });
                known_entries.insert(id, Cow::Borrowed(entry));
                if let Some(children) = entry.group_members() {
                    index_entries(children, &mut known_entries);
                }
                continue;
            };

            let Some(fields) = entry.as_object() else {
                continue;
            };

            let mut patch = PatchOptions {
                id: Some(id.to_owned()),
                insert: None,
                name: None,
                overrides: OverrideMap::with_capacity(fields.len()),
            };

            for (key, value) in fields {
                if key == "id" {
                    continue;
                }
                if key == "name" {
                    if let (Some(existing_name), Some(overlay_name)) =
                        (existing.spec_name(), value.as_str())
                        && existing_name == overlay_name
                    {
                        patch.name = Some(overlay_name.to_owned());
                        continue;
                    }
                    patch.set_override(key.clone(), value.clone());
                    existing.to_mut().set_field(key.clone(), value.clone());
                    continue;
                }

                let effective_value = if key == "config"
                    && let Some(existing_cfg) = existing.get("config")
                    && matches!(
                        (existing_cfg, value),
                        (ConfigValue::Object(_), ConfigValue::Object(_))
                    ) {
                    merge_config_objects(existing_cfg, value)
                } else {
                    value.clone()
                };

                patch.set_override(key.clone(), effective_value.clone());
                existing.to_mut().set_field(key.clone(), effective_value);
            }

            if !patch.overrides.is_empty() {
                patches.push(patch);
            }
        }
    }

    patches
}
