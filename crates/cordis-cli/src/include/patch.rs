use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use cordis_spec::value::ConfigValue;
use serde::{Deserialize, Serialize};

use super::error::DiagnosticWarning;
use super::yaml::{YamlError, parse_top_level_array};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
    pub mode: String,
    pub reason: String,
}

impl fmt::Display for InvalidModeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
    }
}
impl std::error::Error for InvalidModeError {}

pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
    let trimmed = mode.trim();
    let reason = if mode.contains('\0') {
        "mode name cannot contain null bytes"
    } else if mode.contains(['/', '\\']) {
        "mode name cannot contain path separators"
    } else if trimmed.is_empty() {
        "mode name cannot be empty"
    } else if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        "mode name cannot contain '..' segments"
    } else {
        return Ok(trimmed);
    };
    Err(InvalidModeError {
        mode: mode.to_owned(),
        reason: reason.to_owned(),
    })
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
        let next = merged
            .get(k)
            .map_or_else(|| v.clone(), |ex| merge_objects(ex, v));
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
                index_entries(std::slice::from_ref(entry), &mut known);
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
                let eff = match (key.as_str(), existing.get("config")) {
                    ("config", Some(ex)) => merge_objects(ex, value),
                    _ => value.clone(),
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

fn vec_upsert<T>(list: &mut Vec<(String, T)>, k: String, val: T) {
    if let Some(slot) = list.iter_mut().find(|(ek, _)| ek == &k) {
        slot.1 = val;
    } else {
        list.push((k, val));
    }
}

fn find_entry_mut<'a>(list: &'a mut [ConfigValue], id: &str) -> Option<&'a mut ConfigValue> {
    for item in list {
        if item.spec_id() == Some(id) {
            return Some(item);
        }
        if let Some(found) = item.group_members_mut().and_then(|m| find_entry_mut(m, id)) {
            return Some(found);
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
    pub id: Option<String>,
    pub insert: Option<Vec<ConfigValue>>,
    pub name: Option<String>,
    pub overrides: Vec<(String, ConfigValue)>,
}

impl PatchOptions {
    pub fn set_override(&mut self, key: String, value: ConfigValue) {
        vec_upsert(&mut self.overrides, key, value);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
    pub data: Vec<ConfigValue>,
    pub warnings: Vec<DiagnosticWarning>,
}

pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
    if patches.is_empty() {
        return PatchResult {
            data: data.to_vec(),
            warnings: Vec::new(),
        };
    }
    apply_patches_owned(data.to_vec(), patches)
}

fn apply_patches_owned(mut out: Vec<ConfigValue>, patches: &[PatchOptions]) -> PatchResult {
    if patches.is_empty() {
        return PatchResult {
            data: out,
            warnings: Vec::new(),
        };
    }
    let mut warnings = Vec::new();
    let mut warn = |fmt: &str, args| warnings.push(DiagnosticWarning::new(fmt, args));
    for p in patches {
        if let Some(ref ins) = p.insert {
            match p.id.as_deref() {
                None => out.extend(ins.iter().cloned()),
                Some(gid) => {
                    let Some(entry) = find_entry_mut(&mut out, gid) else {
                        warn(
                            "cannot insert into group %C: not found",
                            vec![gid.to_owned()],
                        );
                        continue;
                    };
                    if let Some(ref exp) = p.name
                        && entry.spec_name() != Some(exp.as_str())
                    {
                        warn(
                            "patch name mismatch for %C: expected %C",
                            vec![gid.to_owned(), exp.clone()],
                        );
                        continue;
                    }
                    match entry.group_members_mut() {
                        Some(m) => m.extend(ins.iter().cloned()),
                        None => warn(
                            "cannot insert into group %C: not a group",
                            vec![gid.to_owned()],
                        ),
                    }
                }
            }
            continue;
        }
        let Some(ref id) = p.id else { continue };
        let Some(entry) = find_entry_mut(&mut out, id) else {
            warn("cannot patch entry %C: not found", vec![id.clone()]);
            continue;
        };
        if let Some(ref exp) = p.name
            && entry.spec_name() != Some(exp.as_str())
        {
            warn(
                "patch name mismatch for %C: expected %C",
                vec![id.clone(), exp.clone()],
            );
            continue;
        }
        for (k, v) in &p.overrides {
            entry.set_field(k.clone(), v.clone());
        }
    }
    PatchResult {
        data: out,
        warnings,
    }
}
