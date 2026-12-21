use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::patch::{OverrideIndex, PatchOptions};
use crate::value::ConfigValue;
use crate::yaml::{Utf16Range, YamlError, parse_yaml_with_offsets};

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

fn index_entries(list: &[ConfigValue], index: &mut HashMap<String, ConfigValue>) {
    for entry in list {
        if let Some(id) = entry.spec_id() {
            index.insert(id.to_owned(), entry.clone());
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
/// Uses an O(1) `HashMap` entry index and [`OverrideIndex`] so all entry and key lookups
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
    let mut known_entries: HashMap<String, ConfigValue> = HashMap::with_capacity(base_data.len());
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
                    overrides: Vec::new(),
                });
                continue;
            };

            let Some(existing) = known_entries.get_mut(id) else {
                patches.push(PatchOptions {
                    id: None,
                    insert: Some(vec![entry.clone()]),
                    name: None,
                    overrides: Vec::new(),
                });
                known_entries.insert(id.to_owned(), entry.clone());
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
                overrides: Vec::with_capacity(fields.len()),
            };
            let mut override_index = OverrideIndex::from_patch(&patch);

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
                    override_index.set(&mut patch, key.clone(), value.clone());
                    existing.set_field(key.clone(), value.clone());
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

                override_index.set(&mut patch, key.clone(), effective_value.clone());
                existing.set_field(key.clone(), effective_value);
            }

            if !patch.overrides.is_empty() {
                patches.push(patch);
            }
        }
    }

    patches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::apply_patches;

    #[test]
    fn validate_mode_name_accepts_valid_and_rejects_unsafe() {
        assert_eq!(validate_mode_name("production").unwrap(), "production");
        assert_eq!(
            validate_mode_name("staging-us.east").unwrap(),
            "staging-us.east"
        );
        assert_eq!(validate_mode_name(" dev ").unwrap(), "dev");

        for bad in [
            "",
            "   ",
            "../prod",
            "a/b",
            "a\\b",
            "..",
            ".",
            "foo..bar",
            "prod\0local",
            "\0",
        ] {
            assert!(
                validate_mode_name(bad).is_err(),
                "expected mode {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn resolve_overlay_paths_uses_exact_suffix_splitting() {
        let paths = resolve_overlay_paths("cordis.yml", Some("staging")).unwrap();
        assert_eq!(
            paths,
            [
                Some("cordis.local.yml".to_owned()),
                Some("cordis.staging.yml".to_owned()),
                Some("cordis.staging.local.yml".to_owned()),
            ]
        );

        let nested = resolve_overlay_paths("/etc/my.app/cordis.config.yaml", Some("prod")).unwrap();
        assert_eq!(
            nested,
            [
                Some("/etc/my.app/cordis.config.local.yaml".to_owned()),
                Some("/etc/my.app/cordis.config.prod.yaml".to_owned()),
                Some("/etc/my.app/cordis.config.prod.local.yaml".to_owned()),
            ]
        );

        let no_mode = resolve_overlay_paths("memory:///dir/cordis.json", None).unwrap();
        assert_eq!(
            no_mode,
            [
                Some("memory:///dir/cordis.local.json".to_owned()),
                None,
                None
            ]
        );

        let no_ext = resolve_overlay_paths("/tmp/cordis", Some("dev")).unwrap();
        assert_eq!(
            no_ext,
            [
                Some("/tmp/cordis.local".to_owned()),
                Some("/tmp/cordis.dev".to_owned()),
                Some("/tmp/cordis.dev.local".to_owned()),
            ]
        );

        assert!(resolve_overlay_paths("cordis.yml", Some("../escape")).is_err());
    }

    #[test]
    fn overlay_layers_apply_in_vite_order_and_keep_overlay_keys_non_file_owned() {
        let base = parse_overlay_yaml(
            "cordis.yml",
            "- id: srv\n  name: server\n  config:\n    host: 0.0.0.0\n    port: 3000\n    log: info\n- id: base-only\n  name: demo\n  config:\n    flag: true\n",
        )
        .unwrap();
        let local = parse_overlay_yaml(
            "cordis.local.yml",
            "- id: srv\n  config:\n    port: 3001\n    local_only: true\n",
        )
        .unwrap();
        let staging = parse_overlay_yaml(
            "cordis.staging.yml",
            "- id: srv\n  config:\n    port: 8080\n    env: staging\n- id: metrics\n  name: metrics\n  config:\n    interval: 30\n",
        )
        .unwrap();
        let staging_local = parse_overlay_yaml(
            "cordis.staging.local.yml",
            "- id: srv\n  config:\n    port: 9090\n- id: metrics\n  config:\n    interval: 5\n",
        )
        .unwrap();

        let patches = overlay_layers_to_patches(&base, &[&local, &staging, &staging_local]);
        let res = apply_patches(&base, &patches);
        assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
        assert_eq!(res.data.len(), 3);

        let srv_cfg = res.data[0].get("config").unwrap();
        assert_eq!(
            srv_cfg.get("host"),
            Some(&ConfigValue::String("0.0.0.0".into()))
        );
        assert_eq!(srv_cfg.get("port"), Some(&ConfigValue::Int(9090)));
        assert_eq!(
            srv_cfg.get("log"),
            Some(&ConfigValue::String("info".into()))
        );
        assert_eq!(srv_cfg.get("local_only"), Some(&ConfigValue::Bool(true)));
        assert_eq!(
            srv_cfg.get("env"),
            Some(&ConfigValue::String("staging".into()))
        );

        let metrics_cfg = res.data[2].get("config").unwrap();
        assert_eq!(metrics_cfg.get("interval"), Some(&ConfigValue::Int(5)));

        // Ownership checks: base-only is file-owned, srv.config and metrics are patch-owned.
        assert!(res.index.file_owned("base-only", None));
        assert!(res.index.file_owned("base-only", Some("config")));
        assert!(res.index.file_owned("srv", Some("name")));
        assert!(!res.index.file_owned("srv", Some("config")));
        assert!(!res.index.file_owned("metrics", None));
    }

    #[test]
    fn parse_overlay_yaml_annotates_errors_with_filename() {
        let errs = parse_overlay_yaml("cordis.staging.yml", "not_a_list: true\n").unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].filename.as_deref(), Some("cordis.staging.yml"));

        let syntax_errs = parse_overlay_yaml("cordis.local.yml", "- id: [unclosed\n").unwrap_err();
        assert!(!syntax_errs.is_empty());
        assert_eq!(syntax_errs[0].filename.as_deref(), Some("cordis.local.yml"));
    }
}
