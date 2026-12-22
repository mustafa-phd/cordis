use cordis_spec::value::ConfigValue;
use serde::{Deserialize, Serialize};

use crate::error::DiagnosticWarning;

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
                    match find_entry_mut(&mut out, gid).and_then(ConfigValue::group_members_mut) {
                        Some(m) => m.extend(ins.iter().cloned()),
                        None => warn(
                            "cannot insert into group %C: not found",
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
