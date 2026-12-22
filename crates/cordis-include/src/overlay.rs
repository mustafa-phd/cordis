use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use cordis_spec::value::ConfigValue;
use serde::{Deserialize, Serialize};

use crate::patch::PatchOptions;
use crate::yaml::{YamlError, parse_top_level_array};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
    pub mode: String,
    pub reason: String,
}

impl InvalidModeError {
    fn new(mode: &str, reason: &str) -> Self {
        Self {
            mode: mode.to_owned(),
            reason: reason.to_owned(),
        }
    }
}

impl fmt::Display for InvalidModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
    }
}
impl std::error::Error for InvalidModeError {}

pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
    if mode.contains('\0') {
        return Err(InvalidModeError::new(
            mode,
            "mode name cannot contain null bytes",
        ));
    }
    if mode.contains(['/', '\\']) {
        return Err(InvalidModeError::new(
            mode,
            "mode name cannot contain path separators",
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

pub fn resolve_overlay_paths(
    base_path: &str,
    mode: Option<&str>,
) -> Result<[Option<String>; 3], InvalidModeError> {
    let mode = mode.map(validate_mode_name).transpose()?;
    let (dir, file) = match base_path.rfind(['/', '\\']) {
        Some(i) => (&base_path[..=i], &base_path[i + 1..]),
        None => ("", base_path),
    };
    if file.is_empty() {
        return Ok([None, None, None]);
    }
    let (stem, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (&file[..i], &file[i..]),
        _ => (file, ""),
    };
    Ok([
        Some(format!("{dir}{stem}.local{ext}")),
        mode.map(|m| format!("{dir}{stem}.{m}{ext}")),
        mode.map(|m| format!("{dir}{stem}.{m}.local{ext}")),
    ])
}

pub fn parse_overlay_yaml(
    filename: &str,
    content: &str,
) -> Result<Vec<ConfigValue>, Vec<YamlError>> {
    parse_top_level_array(filename, content)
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

fn merge_objects(base: &ConfigValue, overlay: &ConfigValue) -> ConfigValue {
    let (ConfigValue::Object(b), ConfigValue::Object(o)) = (base, overlay) else {
        return overlay.clone();
    };
    let mut merged = b.clone();
    for (k, v) in o {
        let next = match merged.get(k) {
            Some(ex) if matches!((ex, v), (ConfigValue::Object(_), ConfigValue::Object(_))) => {
                merge_objects(ex, v)
            }
            _ => v.clone(),
        };
        merged.insert(k.clone(), next);
    }
    ConfigValue::Object(merged)
}

pub fn overlay_layers_to_patches(
    base_data: &[ConfigValue],
    layers: &[&[ConfigValue]],
) -> Vec<PatchOptions> {
    let mut known: HashMap<&str, Cow<'_, ConfigValue>> = HashMap::with_capacity(base_data.len());
    index_entries(base_data, &mut known);
    let mut patches = Vec::new();
    for &layer in layers {
        for entry in layer {
            let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
                patches.push(PatchOptions {
                    insert: Some(vec![entry.clone()]),
                    ..Default::default()
                });
                if let Some(id) = entry.spec_id() {
                    known.insert(id, Cow::Borrowed(entry));
                    if let Some(c) = entry.group_members() {
                        index_entries(c, &mut known);
                    }
                }
                continue;
            };
            let Some(fields) = entry.as_object() else {
                continue;
            };
            let existing = known.get_mut(id).expect("checked");
            let mut patch = PatchOptions {
                id: Some(id.to_owned()),
                ..Default::default()
            };
            for (key, value) in fields {
                if key == "id" {
                    continue;
                }
                if key == "name" && existing.spec_name() == value.as_str() {
                    patch.name = value.as_str().map(str::to_owned);
                    continue;
                }
                let eff = if key == "config"
                    && let Some(ex) = existing.get("config")
                    && matches!(
                        (ex, value),
                        (ConfigValue::Object(_), ConfigValue::Object(_))
                    ) {
                    merge_objects(ex, value)
                } else {
                    value.clone()
                };
                patch.set_override(key.clone(), eff.clone());
                existing.to_mut().set_field(key.clone(), eff);
            }
            if !patch.overrides.is_empty() {
                patches.push(patch);
            }
        }
    }
    patches
}
