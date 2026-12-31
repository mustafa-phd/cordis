use super::*;

pub(super) fn walk_origin_paths(v: &ConfigValue, pos: &mut Vec<PathSegment>, visit_interior: bool, f: &mut impl FnMut(&[PathSegment])) {
  (visit_interior && !pos.is_empty()).then(|| f(pos));
  match v {
    ConfigValue::Object(es) if !es.is_empty() => es.iter().for_each(|(k, val)| _ = (pos.push(PathSegment::Key(k.clone())), walk_origin_paths(val, pos, visit_interior, f), pos.pop())),
    ConfigValue::Array(xs) if !xs.is_empty() => xs.iter().enumerate().for_each(|(i, val)| _ = (pos.push(PathSegment::Index(i)), walk_origin_paths(val, pos, visit_interior, f), pos.pop())),
    _ if !visit_interior && !pos.is_empty() => f(pos),
    _ => {}
  }
}
fn interpolate_string<E: EnvLookup>(
  s: &str, env: &E, base: &[PathSegment], path: &[PathSegRef<'_>], issues: &mut Vec<InterpolationIssue>, pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>, depth: usize,
) -> ConfigValue {
  let (mut used_vars, mut resolved) = (Vec::new(), String::with_capacity(s.len()));
  let mut interp = Interp { env, base, path, issues, used_vars: pos_vars.is_some().then_some(&mut used_vars) };
  expand_template(s, &mut resolved, depth, &mut interp);
  pos_vars.filter(|_| !used_vars.is_empty() && !(base.is_empty() && path.is_empty())).map(|pv| pv.insert(materialize_path(base, path), used_vars));
  ConfigValue::String(resolved)
}
#[inline]
fn is_static_leaf(v: &ConfigValue) -> bool {
  matches!(v, ConfigValue::Null | ConfigValue::Bool(_) | ConfigValue::Int(_) | ConfigValue::Float(_)) || matches!(v, ConfigValue::String(s) if !s.as_bytes().contains(&b'$'))
}
fn find_obj_key_idx(obj: &ConfigObject, seg: &str) -> Option<usize> {
  let s = obj.as_slice();
  s.iter().position(|(k, _)| k.as_bytes() == seg.as_bytes()).or_else(|| s.iter().position(|(k, _)| k.eq_ignore_ascii_case(seg)))
}
fn apply_origin_leaf(origins: &mut Option<OriginTrack<'_>>, pos_path: &mut Vec<PathSegment>, prev: Option<&ConfigValue>, value: &ConfigValue) {
  if let Some(o) = origins.as_mut() {
    prev.into_iter().for_each(|old| walk_origin_paths(old, pos_path, true, &mut |p| _ = (o.file_origins.remove(p), o.env_origins.remove(p))));
    record_leaf_origins(value, pos_path, o.source, o.file_origins);
  }
}
fn is_numeric_index_collision(id: &str, idx: usize, len: usize) -> bool {
  let b = id.as_bytes();
  !b.is_empty() && (b.len() == 1 || b[0] != b'0') && b.iter().all(u8::is_ascii_digit) && id.parse::<usize>().is_ok_and(|n| n < len && n != idx)
}
fn array_spec_id_counts(xs: &[ConfigValue]) -> Option<FxHashMap<&str, usize>> {
  let mut counts: Option<FxHashMap<&str, usize>> = None;
  xs.iter().filter_map(ConfigValue::spec_id).for_each(|id| *counts.get_or_insert_with(|| FxHashMap::with_capacity_and_hasher(xs.len(), Default::default())).entry(id).or_insert(0) += 1);
  counts
}
pub(super) fn push_array_seg(item: &ConfigValue, idx: usize, len: usize, unique: bool, out: &mut String) {
  if let Some(id) = item.spec_id().filter(|id| unique && !is_numeric_index_collision(id, idx, len)) { out.push_str(id) } else { push_u64(out, idx as u64) }
}
pub(super) fn format_path_segments(segs: &[PathSegment]) -> String {
  let mut out = String::new();
  segs.iter().for_each(|seg| {
    (!out.is_empty()).then(|| out.push('.'));
    match seg {
      PathSegment::Key(k) => out.push_str(k),
      PathSegment::Index(i) => push_u64(&mut out, *i as u64),
    }
  });
  out
}
#[inline]
fn cow_step<T: Clone>(out: &mut Option<Vec<T>>, slice: &[T], idx: usize, changed: Option<T>, orig: &T) {
  let Some(new_val) = changed else { return out.as_mut().into_iter().for_each(|vec| vec.push(orig.clone())) };
  let v = out.get_or_insert_with(|| Vec::with_capacity(slice.len()));
  if v.is_empty() {
    v.extend_from_slice(&slice[..idx]);
  }
  v.push(new_val);
}
pub(super) fn interpolate_walk_inner<'a, E: EnvLookup>(
  v: &'a ConfigValue, env: &E, base: &[PathSegment], path: &mut Vec<PathSegRef<'a>>, issues: &mut Vec<InterpolationIssue>, mut pos_vars: Option<&mut HashMap<Vec<PathSegment>, Vec<String>>>,
  depth: usize,
) -> Option<ConfigValue> {
  let true = depth < MAX_INTERPOLATION_DEPTH else {
    push_issue_ref(issues, "", base, path, "interpolation recursion depth limit exceeded");
    return Some(ConfigValue::Null);
  };
  let next_depth = depth + 1;
  let mut step = |val: &'a ConfigValue, seg: PathSegRef<'a>| -> Option<ConfigValue> {
    let false = (is_static_leaf(val) && next_depth < MAX_INTERPOLATION_DEPTH) else { return None };
    path.push(seg);
    let res = interpolate_walk_inner(val, env, base, path, issues, pos_vars.as_deref_mut(), next_depth);
    path.pop();
    res
  };
  match v {
    ConfigValue::String(s) if s.as_bytes().contains(&b'$') => Some(interpolate_string(s, env, base, path, issues, pos_vars, depth)),
    ConfigValue::Array(items) => {
      let mut out = None;
      items.iter().enumerate().for_each(|(idx, item)| cow_step(&mut out, items, idx, step(item, PathSegRef::Index(idx)), item));
      out.map(ConfigValue::Array)
    }
    ConfigValue::Object(entries) => {
      let (slice, mut out) = (entries.as_slice(), None);
      slice.iter().enumerate().for_each(|(idx, pair @ (k, val))| cow_step(&mut out, slice, idx, step(val, PathSegRef::Key(k.as_str())).map(|nv| (k.clone(), nv)), pair));
      out.map(|v| ConfigValue::Object(ConfigObject::from_entries(v)))
    }
    _ => None,
  }
}
pub(super) fn set_nested_value(
  root: &mut ConfigValue, segments: &[&str], value: ConfigValue, (into_config, lowercase_new, allow_array_index): (bool, bool, bool), mut origins: Option<OriginTrack<'_>>,
  mut canonical: Option<&mut String>,
) -> Option<Vec<String>> {
  let false = segments.is_empty() else { return None };
  let total_segs = segments.len() + usize::from(into_config);
  let (mut resolved_keys, mut pos_path, mut cur) =
    (if canonical.is_none() { Vec::with_capacity(total_segs) } else { Vec::new() }, origins.as_ref().map_or_else(Vec::new, |o| o.base_pos.to_vec()), root);
  for (idx, seg) in into_config.then_some("config").into_iter().chain(segments.iter().copied()).enumerate() {
    let is_last = idx + 1 == total_segs;
    match cur {
      ConfigValue::Object(obj) => {
        let pos = find_obj_key_idx(obj, seg);
        let key = pos.map_or_else(|| if lowercase_new { seg.to_ascii_lowercase() } else { seg.to_owned() }, |p| obj.as_slice()[p].0.clone());
        canonical.as_deref_mut().map_or_else(|| resolved_keys.push(key.clone()), |c| _ = (c.push('.'), c.push_str(&key)));
        origins.is_some().then(|| pos_path.push(PathSegment::Key(key.clone())));
        if is_last {
          apply_origin_leaf(&mut origins, &mut pos_path, pos.map(|p| &obj.as_slice()[p].1), &value);
          if let Some(slot) = obj.get_mut(&key) {
            *slot = value
          } else {
            obj.insert(key, value)
          }
          return Some(resolved_keys);
        }
        pos.is_none().then(|| obj.insert(key.clone(), ConfigValue::Object(ConfigObject::new())));
        cur = obj.get_mut(&key)?;
        let true = (allow_array_index || cur.as_object_mut().is_some()) else { return None };
      }
      ConfigValue::Array(xs) if allow_array_index => {
        let i = seg.parse::<usize>().ok().filter(|&i| i < xs.len())?;
        canonical.as_deref_mut().map_or_else(|| resolved_keys.push(i.to_string()), |c| _ = (c.push('.'), push_u64(c, i as u64)));
        origins.is_some().then(|| pos_path.push(PathSegment::Index(i)));
        if is_last {
          _ = (apply_origin_leaf(&mut origins, &mut pos_path, Some(&xs[i]), &value), xs[i] = value);
          return Some(resolved_keys);
        }
        cur = xs.get_mut(i)?;
      }
      _ => return None,
    }
  }
  None
}
pub(super) fn apply_cli_overrides_to_items(
  items: &mut [ConfigValue], overrides: &[(String, String)], mut origins: Option<(&mut OriginMap, &mut OriginMap)>, parse_val: impl Fn(&str) -> ConfigValue,
) -> Vec<(String, String)> {
  let false = (items.is_empty() || overrides.is_empty()) else { return Vec::new() };
  let (index, mut applied) = (DeclPosIndex::build(items), Vec::with_capacity(overrides.len()));
  for (raw_key, raw_val) in overrides {
    let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
    let false = (segs.len() < 2 || segs[1].eq_ignore_ascii_case("id")) else { continue };
    let idx_pos;
    let decl_pos = if let Some(i) = segs[0].parse::<usize>().ok().filter(|&i| i < items.len()) {
      (idx_pos = DeclPos::Top(i), &idx_pos).1
    } else {
      let Some(p) = index.resolve_ci(items, segs[0]) else { continue };
      p
    };
    let Some(target) = entry_by_path_mut(items, decl_pos.as_slice()) else { continue };
    let mut canon = String::with_capacity(target.spec_id().unwrap_or(segs[0]).len() + raw_key.len() + 8);
    canon.push_str(target.spec_id().unwrap_or(segs[0]));
    let base_pos_owned = origins.is_some().then(|| decl_pos_to_path_segments(decl_pos, &[]));
    let track = origins.as_mut().and_then(|(fo, eo)| base_pos_owned.as_deref().map(|bp| OriginTrack { base_pos: bp, source: "cli", file_origins: fo, env_origins: eo }));
    let opts = (!is_reserved_or_existing_field(target, segs[1]), false, true);
    set_nested_value(target, &segs[1..], parse_val(raw_val), opts, track, Some(&mut canon)).into_iter().for_each(|_| applied.push((canon.clone(), raw_key.clone())));
  }
  applied
}
pub(super) fn find_array_element<'a>(xs: &'a [ConfigValue], seg: &str) -> Option<(usize, &'a ConfigValue)> {
  let mut by_name = None;
  for (i, it) in xs.iter().enumerate() {
    if let ConfigValue::Object(obj) = it {
      for (k, v) in obj.as_slice() {
        if k == "id" && v.as_str() == Some(seg) {
          return Some((i, it));
        }
        if by_name.is_none() && k == "name" && v.as_str() == Some(seg) {
          by_name = Some((i, it));
        }
      }
    }
  }
  by_name.or_else(|| seg.parse::<usize>().ok().and_then(|i| xs.get(i).map(|it| (i, it))))
}
pub(super) fn collect_diff_leaf_refs_buf<'a>(v: &'a ConfigValue, prefix: &mut String, pos: &mut Vec<PathSegment>, out: &mut Vec<(String, Vec<PathSegment>, &'a ConfigValue)>) {
  match v {
    ConfigValue::Object(es) if !es.is_empty() => {
      let saved = prefix.len();
      es.iter().for_each(|(k, val)| {
        _ = ((saved > 0).then(|| prefix.push('.')), prefix.push_str(k), pos.push(PathSegment::Key(k.clone())));
        _ = (collect_diff_leaf_refs_buf(val, prefix, pos, out), pos.pop(), prefix.truncate(saved));
      });
    }
    ConfigValue::Array(xs) if !xs.is_empty() => {
      let (counts, saved) = (array_spec_id_counts(xs), prefix.len());
      xs.iter().enumerate().for_each(|(i, val)| {
        (saved > 0).then(|| prefix.push('.'));
        let unique = counts.as_ref().zip(val.spec_id()).is_some_and(|(c, id)| c.get(id) == Some(&1));
        _ = (push_array_seg(val, i, xs.len(), unique, prefix), pos.push(PathSegment::Index(i)));
        _ = (collect_diff_leaf_refs_buf(val, prefix, pos, out), pos.pop(), prefix.truncate(saved));
      });
    }
    other if !prefix.is_empty() => out.push((prefix.clone(), pos.clone(), other)),
    _ => {}
  }
}
pub(crate) struct EnvOverrideSpec<'a> {
  pub(crate) env_sources: Option<&'a BTreeMap<String, EnvValueSource>>,
  pub(crate) env_prefix: Option<&'a str>,
  pub(crate) env_separator: &'a str,
  pub(crate) cli_overrides: &'a [(String, String)],
}
pub(crate) fn apply_env_and_overrides_generic<'a, E: EnvLookup>(
  merged: &ConfigValue, env_lookup: &E, env_iter: impl Iterator<Item = (&'a str, &'a str)>, EnvOverrideSpec { env_sources, env_prefix, env_separator, cli_overrides }: EnvOverrideSpec<'_>,
  file_origins: Option<&mut OriginMap>,
) -> Result<(ConfigValue, OriginMap), Vec<InterpolationIssue>> {
  let (mut pos_vars, mut issues) = (HashMap::new(), Vec::new());
  let mut resolved = interpolate_walk(merged, env_lookup, &[], &mut issues, env_sources.map(|_| &mut pos_vars));
  ensure(issues.is_empty(), || issues)?;
  let mut env_origins: OriginMap = env_sources.map_or_else(HashMap::new, |sources| {
    pos_vars
      .into_iter()
      .filter_map(|(p, vars)| {
        let srcs: Vec<String> = vars.iter().filter_map(|v| sources.get(v).map(format_env_source)).collect();
        (!srcs.is_empty()).then(|| (p, srcs.join(", ")))
      })
      .collect()
  });
  if let Some(prefix) = env_prefix.map(str::trim).filter(|s| !s.is_empty())
    && let Some((items, root_seg)) = match &mut resolved {
      ConfigValue::Array(items) => Some((items.as_mut_slice(), None)),
      ConfigValue::Object(obj) => obj.get_mut("plugins").and_then(ConfigValue::as_array_mut).map(|items| (items.as_mut_slice(), Some(PathSegment::Key("plugins".to_owned())))),
      _ => None,
    }
  {
    let ctx = env_sources.map(|sources| (sources, root_seg.as_slice(), &mut env_origins));
    _ = bind_prefixed_env_core(items, env_iter, prefix, env_separator, ctx);
  }
  if !cli_overrides.is_empty() {
    match (&mut resolved, file_origins) {
      (ConfigValue::Array(items), Some(fo)) => _ = apply_cli_overrides_to_items(items, cli_overrides, Some((fo, &mut env_origins)), parse_cli_config_value),
      (ConfigValue::Array(items), None) => _ = bind_cli_overrides(items, cli_overrides),
      (other, Some(fo)) => {
        for (raw_key, raw_val) in cli_overrides {
          let segs: Vec<&str> = raw_key.split('.').map(str::trim).filter(|s| !s.is_empty()).collect();
          let false = segs.is_empty() else { continue };
          let trk = OriginTrack { base_pos: &[], source: "cli", file_origins: fo, env_origins: &mut env_origins };
          _ = set_nested_value(other, &segs, parse_cli_config_value(raw_val), (false, false, true), Some(trk), None);
        }
      }
      _ => {}
    }
  }
  Ok((resolved, env_origins))
}
#[derive(Clone, Copy)]
pub(super) struct CliConfigNode<'a>(pub(super) &'a ConfigValue);
impl<'de> cordis_integrity::ConfigNode<'de> for CliConfigNode<'de> {
  #[inline]
  fn kind(self) -> cordis_integrity::ConfigNodeKind<'de> {
    use cordis_integrity::ConfigNodeKind as K;
    match self.0 {
      ConfigValue::Null => K::Null,
      ConfigValue::Bool(b) => K::Bool(*b),
      ConfigValue::Int(i) => K::Int(*i),
      ConfigValue::Float(f) => K::Float(*f),
      ConfigValue::String(s) => K::String(s.as_str()),
      ConfigValue::Array(items) => K::Array(items.len()),
      ConfigValue::Object(obj) => K::Object(obj.as_slice().len()),
    }
  }
  #[inline]
  fn array_get(self, index: usize) -> Option<Self> {
    self.0.as_array().and_then(|items| items.get(index)).map(Self)
  }
  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    self.0.as_object_ref().and_then(|obj| obj.as_slice().get(index)).map(|(k, v)| (k.as_str(), Self(v)))
  }
  #[inline]
  fn type_name(self) -> &'static str {
    self.0.kind()
  }
}
