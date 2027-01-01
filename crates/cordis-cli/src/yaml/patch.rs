use crate::GROUP_NAME;
use crate::config::merge_objects_tracked;
use crate::include::{DiagnosticWarning, group_members};
use cordis_integrity::FxHashMap;
use cordis_spec::{ConfigObject, value::ConfigValue};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::HashMap};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidModeError {
  pub mode: String,
  pub reason: String,
}
impl std::fmt::Display for InvalidModeError {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    write!(f, "invalid config mode {:?}: {}", self.mode, self.reason)
  }
}
impl std::error::Error for InvalidModeError {}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
  #[serde(default)]
  pub id: Option<String>,
  #[serde(default, with = "untagged_opt_vec")]
  pub insert: Option<Vec<ConfigValue>>,
  #[serde(default)]
  pub name: Option<String>,
  #[serde(flatten, default, with = "untagged_map")]
  pub overrides: HashMap<String, ConfigValue>,
}

struct UntaggedConfigValue(ConfigValue);

struct UntaggedConfigValueRef<'a>(&'a ConfigValue);

impl Serialize for UntaggedConfigValueRef<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap, SerializeSeq};
    match self.0 {
      ConfigValue::Null => serializer.serialize_unit(),
      ConfigValue::Bool(b) => serializer.serialize_bool(*b),
      ConfigValue::Int(i) => serializer.serialize_i64(*i),
      ConfigValue::Float(f) => serializer.serialize_f64(*f),
      ConfigValue::String(s) => serializer.serialize_str(s),
      ConfigValue::Array(xs) => {
        let mut seq = serializer.serialize_seq(Some(xs.len()))?;
        for x in xs {
          seq.serialize_element(&UntaggedConfigValueRef(x))?;
        }
        seq.end()
      }
      ConfigValue::Object(obj) => {
        let mut map = serializer.serialize_map(Some(obj.len()))?;
        for (k, v) in obj {
          map.serialize_entry(k, &UntaggedConfigValueRef(v))?;
        }
        map.end()
      }
    }
  }
}

impl<'de> Deserialize<'de> for UntaggedConfigValue {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
      type Value = ConfigValue;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a YAML or JSON value")
      }
      fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(ConfigValue::Null)
      }
      fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(ConfigValue::Null)
      }
      fn visit_some<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
      }
      fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
        Ok(ConfigValue::Bool(v))
      }
      fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
        Ok(ConfigValue::Int(v))
      }
      fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
        Ok(i64::try_from(v).map(ConfigValue::Int).unwrap_or_else(|_| ConfigValue::Float(v as f64)))
      }
      fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
        Ok(ConfigValue::Float(v))
      }
      fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(ConfigValue::String(v.to_owned()))
      }
      fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(ConfigValue::String(v))
      }
      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
        while let Some(el) = seq.next_element::<UntaggedConfigValue>()? {
          items.push(el.0);
        }
        Ok(ConfigValue::Array(items))
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::with_capacity(map.size_hint().unwrap_or(0));
        while let Some((k, v)) = map.next_entry::<String, UntaggedConfigValue>()? {
          entries.push((k, v.0));
        }
        Ok(ConfigValue::Object(ConfigObject::from_entries(entries)))
      }
    }
    deserializer.deserialize_any(Visitor).map(Self)
  }
}

mod untagged_opt_vec {
  use super::{ConfigValue, UntaggedConfigValue, UntaggedConfigValueRef};
  use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeSeq};

  pub(super) fn serialize<S: Serializer>(val: &Option<Vec<ConfigValue>>, serializer: S) -> Result<S::Ok, S::Error> {
    struct SeqRef<'a>(&'a [ConfigValue]);
    impl Serialize for SeqRef<'_> {
      fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for item in self.0 {
          seq.serialize_element(&UntaggedConfigValueRef(item))?;
        }
        seq.end()
      }
    }
    match val {
      Some(items) => serializer.serialize_some(&SeqRef(items)),
      None => serializer.serialize_none(),
    }
  }

  pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<ConfigValue>>, D::Error> {
    let opt = Option::<Vec<UntaggedConfigValue>>::deserialize(deserializer)?;
    Ok(opt.map(|xs| xs.into_iter().map(|x| x.0).collect()))
  }
}

mod untagged_map {
  use super::{ConfigValue, HashMap, UntaggedConfigValue, UntaggedConfigValueRef};
  use serde::{Deserializer, Serializer, de::MapAccess, ser::SerializeMap};

  pub(super) fn serialize<S: Serializer>(map: &HashMap<String, ConfigValue>, serializer: S) -> Result<S::Ok, S::Error> {
    let mut s = serializer.serialize_map(Some(map.len()))?;
    for (k, v) in map {
      s.serialize_entry(k, &UntaggedConfigValueRef(v))?;
    }
    s.end()
  }

  pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<HashMap<String, ConfigValue>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
      type Value = HashMap<String, ConfigValue>;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a map of override fields")
      }
      fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
        let mut out = HashMap::with_capacity(access.size_hint().unwrap_or(0));
        while let Some((k, v)) = access.next_entry::<String, UntaggedConfigValue>()? {
          out.insert(k, v.0);
        }
        Ok(out)
      }
    }
    deserializer.deserialize_map(Visitor)
  }
}
impl PatchOptions {
  pub fn set_override(&mut self, key: String, value: ConfigValue) {
    self.overrides.insert(key, value);
  }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
  pub data: Vec<ConfigValue>,
  pub warnings: Vec<DiagnosticWarning>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum EntryPath {
  Top(usize),
  Nested(Vec<usize>),
}
impl EntryPath {
  pub(crate) fn from_slice(s: &[usize]) -> Self {
    if s.len() == 1 { Self::Top(s[0]) } else { Self::Nested(s.to_vec()) }
  }
  #[inline]
  pub(crate) fn as_slice(&self) -> &[usize] {
    match self {
      Self::Top(i) => std::slice::from_ref(i),
      Self::Nested(v) => v.as_slice(),
    }
  }
}

pub(crate) fn entry_by_path_mut<'a>(list: &'a mut [ConfigValue], path: &[usize]) -> Option<&'a mut ConfigValue> {
  let (&first, rest) = path.split_first()?;
  rest.iter().try_fold(list.get_mut(first)?, |cur, &idx| crate::include::group_members_mut(cur)?.get_mut(idx))
}
pub fn validate_mode_name(mode: &str) -> Result<&str, InvalidModeError> {
  crate::check_mode_name(mode).map_err(|r| InvalidModeError { mode: mode.to_owned(), reason: r.to_owned() })
}
pub fn resolve_overlay_paths(base_path: &str, mode: Option<&str>) -> Result<[Option<String>; 3], InvalidModeError> {
  let mode = mode.map(validate_mode_name).transpose()?;
  let (dir, file) = base_path.rfind(['/', '\\']).map_or(("", base_path), |i| (&base_path[..=i], &base_path[i + 1..]));
  let false = file.is_empty() else { return Ok([None, None, None]) };
  let (stem, ext) = file.rfind('.').filter(|&i| i > 0).map_or((file, ""), |i| (&file[..i], &file[i..]));
  Ok([Some(format!("{dir}{stem}.local{ext}")), mode.map(|m| format!("{dir}{stem}.{m}{ext}")), mode.map(|m| format!("{dir}{stem}.{m}.local{ext}"))])
}
pub fn overlay_layers_to_patches(base_data: &[ConfigValue], layers: &[&[ConfigValue]]) -> Vec<PatchOptions> {
  let total_layer_entries: usize = layers.iter().map(|l| l.len()).sum();
  let mut id_uses: FxHashMap<&str, u32> = FxHashMap::with_capacity_and_hasher(total_layer_entries, Default::default());
  layers.iter().flat_map(|l| l.iter()).filter_map(ConfigValue::spec_id).for_each(|id| *id_uses.entry(id).or_insert(0) += 1);
  let mut known: FxHashMap<&str, Cow<'_, ConfigValue>> = FxHashMap::with_capacity_and_hasher(base_data.len(), Default::default());
  index_entries(base_data, &mut known);
  let (mut patches, mut empty_path) = (Vec::with_capacity(total_layer_entries), Vec::new());
  for &layer in layers {
    for entry in layer {
      let Some(id) = entry.spec_id().filter(|id| known.contains_key(id)) else {
        _ = (patches.push(PatchOptions { insert: Some(vec![entry.clone()]), ..Default::default() }), index_entries(std::slice::from_ref(entry), &mut known));
        continue;
      };
      let remaining = id_uses.get_mut(id).map_or(0, |c| (*c = c.saturating_sub(1), *c).1);
      let (Some(fields), Some(existing)) = (entry.as_object(), known.get_mut(id)) else { continue };
      let mut patch = PatchOptions { id: Some(id.to_owned()), overrides: HashMap::with_capacity(fields.len()), ..Default::default() };
      for (key, value) in fields {
        let false = key == "id" else { continue };
        if key == "name" && existing.spec_name() == value.as_str() {
          patch.name = value.as_str().map(str::to_owned);
          continue;
        }
        let eff = match (key.as_str(), existing.get("config")) {
          ("config", Some(ex)) => merge_objects_tracked(ex, value, &mut empty_path, "", None),
          _ => value.clone(),
        };
        if remaining > 0 {
          _ = (patch.overrides.insert(key.clone(), eff.clone()), existing.to_mut().set_field(key.clone(), eff));
        } else {
          patch.overrides.insert(key.clone(), eff);
        }
      }
      (!patch.overrides.is_empty()).then(|| patches.push(patch));
    }
  }
  patches
}
pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
  let false = patches.is_empty() else { return PatchResult { data: data.to_vec(), warnings: Vec::new() } };
  let (mut out, mut warnings, mut id_index, mut prefix) = (data.to_vec(), Vec::new(), FxHashMap::with_capacity_and_hasher(data.len(), Default::default()), Vec::new());
  index_entry_paths(&out, &mut prefix, 0, &mut id_index);
  for p in patches {
    if let Some(ref ins) = p.insert {
      match p.id.as_deref() {
        None => {
          let start = out.len();
          _ = (out.extend(ins.iter().cloned()), prefix.clear(), index_entry_paths(&out[start..], &mut prefix, start, &mut id_index));
        }
        Some(gid) => {
          let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, gid, p.name.as_deref(), "cannot insert into group %C: not found", &mut warnings) else { continue };
          let Some(m) = crate::include::group_members_mut(entry) else {
            warnings.push(DiagnosticWarning::new("cannot insert into group %C: not a group", vec![gid.to_owned()]));
            continue;
          };
          let start = m.len();
          _ = (m.extend(ins.iter().cloned()), prefix.clear(), prefix.extend_from_slice(path.as_slice()), index_entry_paths(&m[start..], &mut prefix, start, &mut id_index));
        }
      }
      continue;
    }
    let Some(ref id) = p.id else { continue };
    let Some((path, entry)) = resolve_patch_target(&mut out, &id_index, id, p.name.as_deref(), "cannot patch entry %C: not found", &mut warnings) else { continue };
    let mutates_id = p.overrides.contains_key("id");
    let old_id = mutates_id.then(|| entry.spec_id().map(str::to_owned)).flatten();
    let touches_group = p.overrides.contains_key("name") || (entry.spec_name() == Some(GROUP_NAME) && p.overrides.contains_key("config"));
    touches_group.then(|| group_members(entry).map(|m| remove_subtree_paths(m, path.as_slice(), &mut id_index)));
    if let ConfigValue::Object(obj) = entry {
      if p.overrides.keys().any(|k| !obj.contains_key(k)) {
        let mut entries = Vec::with_capacity(obj.len() + p.overrides.len());
        entries.extend_from_slice(obj.as_slice());
        let mut sorted: Vec<(&String, &ConfigValue)> = p.overrides.iter().collect();
        sorted.sort_unstable_by_key(|(a, _)| *a);
        entries.extend(sorted.into_iter().map(|(k, v)| (k.clone(), v.clone())));
        *obj = ConfigObject::from_entries(entries);
      } else {
        p.overrides.iter().for_each(|(k, v)| _ = obj.get_mut(k).map(|slot| *slot = v.clone()));
      }
    } else {
      let mut sorted: Vec<(&String, &ConfigValue)> = p.overrides.iter().collect();
      sorted.sort_unstable_by_key(|(a, _)| *a);
      sorted.into_iter().for_each(|(k, v)| entry.set_field(k.clone(), v.clone()));
    }
    if mutates_id && old_id.as_deref() != entry.spec_id() {
      old_id.filter(|old| id_index.get(old) == Some(&path)).map(|old| id_index.remove(&old));
      entry.spec_id().map(|nid| id_index.entry(nid.to_owned()).or_insert_with(|| path.clone()));
    }
    if touches_group && let Some(new_members) = group_members(entry) {
      _ = (prefix.clear(), prefix.extend_from_slice(path.as_slice()), index_entry_paths(new_members, &mut prefix, 0, &mut id_index));
    }
  }
  PatchResult { data: out, warnings }
}
fn index_entries<'a>(list: &'a [ConfigValue], index: &mut FxHashMap<&'a str, Cow<'a, ConfigValue>>) {
  list.iter().for_each(|e| _ = (e.spec_id().map(|id| index.insert(id, Cow::Borrowed(e))), group_members(e).map(|c| index_entries(c, index))));
}
fn index_entry_paths(list: &[ConfigValue], prefix: &mut Vec<usize>, start_offset: usize, index: &mut FxHashMap<String, EntryPath>) {
  for (i, item) in list.iter().enumerate() {
    prefix.push(start_offset + i);
    item.spec_id().map(|id| index.entry(id.to_owned()).or_insert_with(|| EntryPath::from_slice(prefix)));
    group_members(item).into_iter().for_each(|m| index_entry_paths(m, prefix, 0, index));
    prefix.pop();
  }
}
fn remove_subtree_paths(list: &[ConfigValue], group_path: &[usize], index: &mut FxHashMap<String, EntryPath>) {
  for item in list {
    item.spec_id().filter(|&id| index.get(id).is_some_and(|p| p.as_slice().len() > group_path.len() && p.as_slice().starts_with(group_path))).map(|id| index.remove(id));
    group_members(item).into_iter().for_each(|m| remove_subtree_paths(m, group_path, index));
  }
}
fn resolve_patch_target<'a>(
  out: &'a mut [ConfigValue], id_index: &FxHashMap<String, EntryPath>, id: &str, exp: Option<&str>, missing_fmt: &str, warnings: &mut Vec<DiagnosticWarning>,
) -> Option<(EntryPath, &'a mut ConfigValue)> {
  let Some((path, entry)) = id_index.get(id).cloned().and_then(|p| entry_by_path_mut(out, p.as_slice()).map(|e| (p, e))) else {
    warnings.push(DiagnosticWarning::new(missing_fmt, vec![id.to_owned()]));
    return None;
  };
  let false = exp.is_some_and(|e| entry.spec_name() != Some(e)) else {
    return (warnings.push(DiagnosticWarning::new("patch name mismatch for %C: expected %C", vec![id.to_owned(), exp.unwrap_or("").to_owned()])), None).1;
  };
  Some((path, entry))
}
