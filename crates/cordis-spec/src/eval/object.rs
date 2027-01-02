use super::*;

#[inline(always)]
fn cur_obj<'a>(cur: &'a Option<ConfigValue>, entries: &'a ConfigObject) -> &'a ConfigObject {
  cur.as_ref().and_then(ConfigValue::as_object_ref).unwrap_or(entries)
}

#[derive(Clone, Copy)]
pub(super) struct DepSchemaCtx<'a> {
  pub(super) obj: &'a CompiledObject,
  pub(super) fields: &'a [CompiledField],
  pub(super) val: &'a ConfigValue,
  pub(super) entries: &'a ConfigObject,
}

impl CompiledSchema {
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn check_missing_req<const SILENT: bool>(&self, fields: &[CompiledField], wi: usize, missing: u64) -> Result<(), EvalErr> {
    (missing == 0)
      .then_some(())
      .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::MissingRequired, || format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))
  }
  #[inline(always)]
  pub(super) fn has_dep_key(&self, field_idx: u32, span: Span, seen: &[u64], entries: &ConfigObject) -> bool {
    if field_idx != NO_IDX { (seen[field_idx as usize >> 6] & (1u64 << (field_idx & 63))) != 0 } else { entries.contains_key(self.str_at(span)) }
  }
  #[cold]
  pub(super) fn check_dep_req<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), EvalErr> {
    let mw = seen.len();
    for dr in &self.dep_reqs[obj.dep_reqs.0 as usize..obj.dep_reqs.1 as usize] {
      if !self.has_dep_key(dr.trig_field, dr.trig_span, seen, entries) {
        continue;
      }
      let miss_err = |req: &str| Err(err_plain::<SILENT>(SchemaErrorCode::DependentRequired, || format!("missing required field \"{req}\" (required by \"{}\")", self.str_at(dr.trig_span))));
      if dr.req_mask_off != NO_IDX {
        let off = dr.req_mask_off as usize;
        for (wi, (&rm, &s)) in self.bitmasks[off..off + mw].iter().zip(seen).enumerate() {
          let miss = rm & !s;
          if miss != 0 {
            return miss_err(self.str_at(fields[(wi << 6) + miss.trailing_zeros() as usize].0));
          }
        }
      }
      if dr.extra_reqs.0 != dr.extra_reqs.1
        && let Some(req) = self.span_slice(dr.extra_reqs).iter().map(|&sp| self.str_at(sp)).find(|x| !entries.contains_key(x))
      {
        return miss_err(req);
      }
    }
    Ok(())
  }
  #[cold]
  #[inline(never)]
  pub(super) fn eval_dep_schemas<const SILENT: bool, M: EvalMode>(&self, ctx: DepSchemaCtx<'_>, seen: &mut [u64], cur: &mut Option<ConfigValue>, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    let DepSchemaCtx { obj, fields, val, entries } = ctx;
    let (ds, bytes, child_depth) = (&self.dep_schemas[obj.dep_schemas.0 as usize..obj.dep_schemas.1 as usize], self.strings.as_bytes(), d + 1);
    if !M::CARRY_VALUE {
      consume_steps(steps, ds.len())?;
      for dep in ds {
        if self.has_dep_key(dep.trig_field, dep.trig_span, seen, entries) {
          self.eval_val::<SILENT>(dep.sub_node, val, child_depth, steps)?;
        }
      }
      return Ok(false);
    }
    let lookup = self.obj_lookup(obj);
    let base_obj = cur_obj(cur, entries).clone();
    let (mut dep_mutated, mut need_full_reval, mut i, mut clean, mut checks, max_checks) = (false, false, 0usize, 0usize, 0usize, ds.len().saturating_mul(ds.len()));
    while clean < ds.len() && checks < max_checks {
      consume_step(steps)?;
      let dep = ds[i];
      let cur_obj = cur_obj(cur, entries);
      if self.has_dep_key(dep.trig_field, dep.trig_span, seen, cur_obj) {
        let target = cur.as_ref().unwrap_or(val);
        if (self.node_flags[dep.sub_node as usize] & M::NEEDED_FLAGS) == 0 {
          self.eval_val::<SILENT>(dep.sub_node, target, child_depth, steps)?;
          clean += 1;
        } else if let Some(next) = self.eval_node::<SILENT, M>(dep.sub_node, target, child_depth, steps)?.into_opt() {
          if let Some(next_obj) = next.as_object_ref() {
            let (prev, next_s) = (cur_obj.as_slice(), next_obj.as_slice());
            let scan = if next_s.len() >= prev.len() && prev.iter().zip(next_s).all(|((pk, _), (nk, _))| pk == nk) {
              &next_s[prev.len()..]
            } else {
              seen.fill(0);
              need_full_reval = true;
              next_s
            };
            for (k, _) in scan {
              if let Some(fi) = find_span(lookup, bytes, fields, |cf| cf.0, k) {
                seen[fi >> 6] |= 1u64 << (fi & 63);
              }
            }
          }
          (*cur, dep_mutated, clean) = (Some(next), true, 1);
        } else {
          clean += 1;
        }
      } else {
        clean += 1;
      }
      checks += 1;
      i = if i + 1 == ds.len() { 0 } else { i + 1 };
    }
    if dep_mutated {
      let Some(resolved) = cur.as_ref() else { return Ok(false) };
      let ConfigValue::Object(final_obj) = resolved else {
        return Err(err_type::<SILENT>("object", resolved));
      };
      let (base, fin) = (base_obj.as_slice(), final_obj.as_slice());
      if need_full_reval || clean < ds.len() || fin.len() < base.len() || base.iter().zip(fin).any(|((bk, _), (fk, _))| bk != fk) {
        self.reval_object::<SILENT>(obj, resolved, final_obj, d, steps, false)?;
      } else {
        let check_entry = |k: &str, v: &ConfigValue, steps: &mut usize| -> Result<(), EvalErr> {
          let node_id = if let Some(fi) = find_span(lookup, bytes, fields, |cf| cf.0, k) {
            fields[fi].1
          } else if obj.addl == NO_IDX {
            return Err(err_unknown_field::<SILENT>(k));
          } else if obj.addl >= ADDL_STRIP {
            return Ok(());
          } else {
            obj.addl
          };
          self.reval_node::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))
        };
        for ((_, bv), (fk, fv)) in base.iter().zip(fin) {
          let changed = match (bv, fv) {
            (ConfigValue::Null, ConfigValue::Null) => false,
            (ConfigValue::Bool(a), ConfigValue::Bool(b)) => a != b,
            (ConfigValue::Int(a), ConfigValue::Int(b)) => a != b,
            (ConfigValue::Float(a), ConfigValue::Float(b)) => a.to_bits() != b.to_bits(),
            (ConfigValue::String(a), ConfigValue::String(b)) => a != b,
            (ConfigValue::Object(a), ConfigValue::Object(b)) => !a.ptr_eq(b),
            _ => true,
          };
          if changed {
            check_entry(fk, fv, steps)?;
          }
        }
        for (fk, fv) in &fin[base.len()..] {
          check_entry(fk, fv, steps)?;
        }
        if obj.dep_reqs.0 != obj.dep_reqs.1 {
          self.check_dep_req::<SILENT>(obj, fields, seen, final_obj)?;
        }
        check_len::<SILENT>(fin.len(), obj.min_props, obj.max_props, false)?;
      }
      return Ok(true);
    }
    Ok(false)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn eval_object_fast<const SILENT: bool, M: EvalMode>(
    &self, obj: &CompiledObject, fields: &[CompiledField], val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize,
  ) -> Result<M, EvalErr> {
    let (slice, bytes) = (entries.as_slice(), self.strings.as_bytes());
    if slice.len() == fields.len() {
      consume_steps(steps, slice.len())?;
      let mut it = slice.iter().zip(fields);
      while let Some(((k, v), &cf)) = it.next() {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          let prefix = fields.len() - 1 - it.len();
          if prefix == 0 {
            *steps += slice.len();
          }
          return self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, prefix, None);
        }
        if M::CARRY_VALUE && (self.node_flags[cf.1 as usize] & M::NEEDED_FLAGS) != 0 {
          if let Some(u) = self.eval_node::<SILENT, M>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?.into_opt() {
            let idx = fields.len() - 1 - it.len();
            let mut out = Vec::with_capacity(slice.len());
            out.extend_from_slice(&slice[..idx]);
            out.push((k.clone(), u));
            return self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, idx + 1, Some(out));
          }
        } else if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(M::default());
    }
    self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, 0, None)
  }
  #[inline(never)]
  #[allow(clippy::too_many_arguments)]
  pub(super) fn eval_object_slow<const SILENT: bool, M: EvalMode>(
    &self, obj: &CompiledObject, val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize, prefix: usize, mut out: Option<Vec<(String, ConfigValue)>>,
  ) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (self.field_slice(obj.fields), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup, strip) = (fields.len().div_ceil(64).max(1), self.obj_lookup(obj), M::APPLY_DEFAULTS && obj.addl == ADDL_STRIP);
    if prefix == 0 {
      if !strip {
        check_len::<SILENT>(entries.len(), if M::APPLY_DEFAULTS { 0 } else { obj.min_props }, obj.max_props, false)?;
      }
      consume_steps(steps, slice.len())?;
    }
    let (mut stack, mut large) = ([0u64; 4], Vec::new());
    let seen = validate::bitmask_slice(&mut stack, &mut large, mw);
    if prefix > 0 {
      let full = prefix >> 6;
      seen[..full].fill(u64::MAX);
      let rem = prefix & 63;
      if rem != 0 {
        seen[full] = (1u64 << rem) - 1;
      }
    }
    let (mut first_unknown, mut stripped, target_cap, mut cursor, child_depth) = (None::<&str>, false, entries.len().max(fields.len()), prefix, d + 1);
    for (off, (k, v)) in slice[prefix..].iter().enumerate() {
      let node_id = if let Some(idx) = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) { Some(cursor) } else { find_span(lookup, bytes, fields, |cf| cf.0, k) } {
        (cursor = if idx < cursor { usize::MAX } else { idx + 1 }, seen[idx >> 6] |= 1u64 << (idx & 63), fields[idx].1).2
      } else if obj.addl >= ADDL_STRIP {
        if obj.addl == NO_IDX {
          first_unknown.get_or_insert(k.as_str());
        } else if strip {
          stripped = true;
          cow_vec(&mut out, &slice[..prefix + off], target_cap);
          continue;
        }
        if let Some(v_out) = &mut out {
          v_out.push((k.clone(), v.clone()));
        }
        continue;
      } else {
        obj.addl
      };
      let updated = if !M::CARRY_VALUE || (self.node_flags[node_id as usize] & M::NEEDED_FLAGS) == 0 {
        self.eval_val::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        None
      } else {
        self.eval_node::<SILENT, M>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?.into_opt()
      };
      if let Some(u) = updated {
        cow_vec(&mut out, &slice[..prefix + off], target_cap).push((k.clone(), u));
      } else if let Some(v_out) = &mut out {
        v_out.push((k.clone(), v.clone()));
      }
    }
    let (req_m, def_m) = (&self.bitmasks[obj.masks as usize..obj.masks as usize + mw], &self.bitmasks[obj.masks as usize + mw..obj.masks as usize + mw * 2]);
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      self.check_missing_req::<SILENT>(fields, wi, (if M::APPLY_DEFAULTS { r & !dm } else { r }) & !s)?;
      let mut rem = if M::APPLY_DEFAULTS { dm & !s } else { 0 };
      if rem != 0 {
        let count = rem.count_ones() as usize;
        consume_steps(steps, count)?;
        let out_vec = cow_vec(&mut out, slice, target_cap.max(slice.len() + count));
        out_vec.reserve(count);
        while rem != 0 {
          let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
          let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
          let resolved = if child_depth < usize::from(cd.cache_until)
            && let Some(cached) = &cd.cached
          {
            cached.clone()
          } else {
            self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.raw, child_depth, steps).map_err(|e| err_key::<SILENT>(e, fname))?.unwrap_or_else(|| cd.raw.clone())
          };
          out_vec.push((fname.to_owned(), resolved));
        }
      }
    }
    first_unknown.map_or(Ok(()), |u| Err(err_unknown_field::<SILENT>(u)))?;
    if M::APPLY_DEFAULTS {
      seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm);
    }
    let mut cur = out.map(|e| {
      let idx = (!stripped).then(|| entries.clone_index_for(&e, slice.len())).flatten();
      ConfigValue::Object(ConfigObject::from_deduped(e, idx))
    });
    if obj.dep_reqs.0 != obj.dep_reqs.1 && (!M::CARRY_VALUE || obj.dep_schemas.0 == obj.dep_schemas.1) {
      self.check_dep_req::<SILENT>(obj, fields, seen, cur_obj(&cur, entries))?;
    }
    let handled = if obj.dep_schemas.0 != obj.dep_schemas.1 { self.eval_dep_schemas::<SILENT, M>(DepSchemaCtx { obj, fields, val, entries }, seen, &mut cur, d, steps)? } else { false };
    if !handled {
      if M::CARRY_VALUE && obj.dep_reqs.0 != obj.dep_reqs.1 && obj.dep_schemas.0 != obj.dep_schemas.1 {
        self.check_dep_req::<SILENT>(obj, fields, seen, cur_obj(&cur, entries))?;
      }
      if M::APPLY_DEFAULTS {
        check_len::<SILENT>(cur_obj(&cur, entries).len(), obj.min_props, obj.max_props, false)?;
      }
    }
    Ok(M::from_opt(cur))
  }
  #[inline(always)]
  pub(super) fn obj_fast_ok(obj: &CompiledObject, d: usize) -> bool {
    obj.dep_reqs.0 == obj.dep_reqs.1 && obj.dep_schemas.0 == obj.dep_schemas.1 && d + 1 < MAX_SCHEMA_DEPTH && (obj.min_props..=obj.max_props).contains(&((obj.fields.1 - obj.fields.0) as usize))
  }
  #[inline(never)]
  pub(super) fn validate_obj_arr<const SILENT: bool>(&self, oid: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let obj = &self.objects[oid as usize];
    let fields = self.field_slice(obj.fields);
    for (i, it) in arr.iter().enumerate() {
      let ConfigValue::Object(e) = it else { return Err(err_idx::<SILENT>(err_type::<SILENT>("object", it), base + i)) };
      self.eval_object_fast::<SILENT, ()>(obj, fields, it, e, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))?;
    }
    Ok(())
  }
  #[cold]
  #[inline(never)]
  pub(super) fn reval_object<const SILENT: bool>(&self, obj: &CompiledObject, val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize, check_dep_schemas: bool) -> Result<(), EvalErr> {
    let (fields, slice, bytes) = (self.field_slice(obj.fields), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), self.obj_lookup(obj));
    check_len::<SILENT>(entries.len(), obj.min_props, obj.max_props, false)?;
    consume_steps(steps, slice.len())?;
    let (mut stack, mut large) = ([0u64; 4], Vec::new());
    let seen = validate::bitmask_slice(&mut stack, &mut large, mw);
    let mut first_unknown = None::<&str>;
    for (k, v) in slice {
      let node_id = if let Some(idx) = find_span(lookup, bytes, fields, |cf| cf.0, k) {
        seen[idx >> 6] |= 1u64 << (idx & 63);
        fields[idx].1
      } else if obj.addl >= ADDL_STRIP {
        if obj.addl == NO_IDX {
          first_unknown.get_or_insert(k.as_str());
        }
        continue;
      } else {
        obj.addl
      };
      self.reval_node::<SILENT>(node_id, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
    }
    let req_m = &self.bitmasks[obj.masks as usize..obj.masks as usize + mw];
    for (wi, (&r, &s)) in req_m.iter().zip(seen.iter()).enumerate() {
      self.check_missing_req::<SILENT>(fields, wi, r & !s)?;
    }
    first_unknown.map_or(Ok(()), |u| Err(err_unknown_field::<SILENT>(u)))?;
    if obj.dep_reqs.0 != obj.dep_reqs.1 {
      self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
    }
    if check_dep_schemas && obj.dep_schemas.0 != obj.dep_schemas.1 {
      let ds = &self.dep_schemas[obj.dep_schemas.0 as usize..obj.dep_schemas.1 as usize];
      consume_steps(steps, ds.len())?;
      for dep in ds {
        if self.has_dep_key(dep.trig_field, dep.trig_span, seen, entries) {
          self.reval_node::<SILENT>(dep.sub_node, val, d + 1, steps)?;
        }
      }
    }
    Ok(())
  }
  #[cold]
  #[inline(never)]
  fn eval_dep_schemas_owned<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &mut [u64], val: &mut ConfigValue, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    let (ds, bytes, lookup, child_depth) = (&self.dep_schemas[obj.dep_schemas.0 as usize..obj.dep_schemas.1 as usize], self.strings.as_bytes(), self.obj_lookup(obj), d + 1);
    let (mut dep_mutated, mut i, mut clean, mut checks, max_checks) = (false, 0usize, 0usize, 0usize, ds.len().saturating_mul(ds.len()));
    while clean < ds.len() && checks < max_checks {
      consume_step(steps)?;
      let dep = ds[i];
      let triggered = val.as_object_ref().is_some_and(|cur_obj| self.has_dep_key(dep.trig_field, dep.trig_span, seen, cur_obj));
      if triggered {
        if (self.node_flags[dep.sub_node as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
          self.eval_val::<SILENT>(dep.sub_node, val, child_depth, steps)?;
          clean += 1;
        } else if self.eval_node_owned::<SILENT>(dep.sub_node, val, child_depth, steps)? {
          if let Some(next_obj) = val.as_object_ref() {
            seen.fill(0);
            for (k, _) in next_obj.as_slice() {
              if let Some(fi) = find_span(lookup, bytes, fields, |cf| cf.0, k) {
                seen[fi >> 6] |= 1u64 << (fi & 63);
              }
            }
          }
          (dep_mutated, clean) = (true, 1);
        } else {
          clean += 1;
        }
      } else {
        clean += 1;
      }
      checks += 1;
      i = if i + 1 == ds.len() { 0 } else { i + 1 };
    }
    if dep_mutated {
      let ConfigValue::Object(final_obj) = &*val else {
        return Err(err_type::<SILENT>("object", val));
      };
      self.reval_object::<SILENT>(obj, val, final_obj, d, steps, false)?;
      return Ok(true);
    }
    Ok(false)
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn eval_object_owned<const SILENT: bool>(&self, obj: &CompiledObject, val: &mut ConfigValue, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    let fields = self.field_slice(obj.fields);
    if Self::obj_fast_ok(obj, d)
      && let ConfigValue::Object(entries) = val
      && entries.len() == fields.len()
    {
      let (bytes, len, mut changed) = (self.strings.as_bytes(), entries.len(), false);
      consume_steps(steps, len)?;
      let slice = entries.entries_mut();
      for (idx, ((k, v), &cf)) in slice.iter_mut().zip(fields).enumerate() {
        if !eq_span(bytes, cf.0, k.as_bytes()) {
          if idx == 0 {
            *steps += len;
          }
          return self.eval_object_owned_slow::<SILENT>(obj, val, d, steps, idx, changed);
        }
        if (self.node_flags[cf.1 as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) != 0 {
          changed |= self.eval_node_owned::<SILENT>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        } else if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(changed);
    }
    self.eval_object_owned_slow::<SILENT>(obj, val, d, steps, 0, false)
  }
  #[inline(never)]
  fn eval_object_owned_slow<const SILENT: bool>(&self, obj: &CompiledObject, val: &mut ConfigValue, d: usize, steps: &mut usize, prefix: usize, mut changed: bool) -> Result<bool, EvalErr> {
    let (fields, bytes) = (self.field_slice(obj.fields), self.strings.as_bytes());
    let (mw, lookup, strip) = (fields.len().div_ceil(64).max(1), self.obj_lookup(obj), obj.addl == ADDL_STRIP);
    let (mut stack, mut large) = ([0u64; 4], Vec::new());
    let seen = validate::bitmask_slice(&mut stack, &mut large, mw);
    {
      let ConfigValue::Object(entries) = val else { unreachable!() };
      let len = entries.len();
      if prefix == 0 {
        if !strip {
          check_len::<SILENT>(len, 0, obj.max_props, false)?;
        }
        consume_steps(steps, len)?;
      }
      if prefix > 0 {
        let full = prefix >> 6;
        seen[..full].fill(u64::MAX);
        let rem = prefix & 63;
        if rem != 0 {
          seen[full] = (1u64 << rem) - 1;
        }
      }
      let (mut first_unknown, mut stripped, mut write, mut cursor, child_depth) = (None::<usize>, false, prefix, prefix, d + 1);
      {
        let slice = entries.entries_mut();
        for read in prefix..len {
          let node_id = {
            let k = slice[read].0.as_str();
            if let Some(idx) = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) { Some(cursor) } else { find_span(lookup, bytes, fields, |cf| cf.0, k) } {
              (cursor = if idx < cursor { usize::MAX } else { idx + 1 }, seen[idx >> 6] |= 1u64 << (idx & 63), fields[idx].1).2
            } else if obj.addl >= ADDL_STRIP {
              if obj.addl == NO_IDX {
                first_unknown.get_or_insert(read);
              } else if strip {
                stripped = true;
                continue;
              }
              if write != read {
                slice.swap(write, read);
              }
              write += 1;
              continue;
            } else {
              obj.addl
            }
          };
          let (k, v) = &mut slice[read];
          if (self.node_flags[node_id as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
            self.eval_val::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?;
          } else {
            changed |= self.eval_node_owned::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?;
          }
          if write != read {
            slice.swap(write, read);
          }
          write += 1;
        }
      }
      if stripped {
        entries.truncate_and_reindex(write);
        changed = true;
      }
      let old_len = entries.len();
      let (req_m, def_m) = (&self.bitmasks[obj.masks as usize..obj.masks as usize + mw], &self.bitmasks[obj.masks as usize + mw..obj.masks as usize + mw * 2]);
      for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
        self.check_missing_req::<SILENT>(fields, wi, (r & !dm) & !s)?;
        let mut rem = dm & !s;
        if rem != 0 {
          let count = rem.count_ones() as usize;
          consume_steps(steps, count)?;
          let out_vec = entries.extend_new_entries(count);
          while rem != 0 {
            let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
            let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
            let resolved = if child_depth < usize::from(cd.cache_until)
              && let Some(cached) = &cd.cached
            {
              cached.clone()
            } else {
              self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.raw, child_depth, steps).map_err(|e| err_key::<SILENT>(e, fname))?.unwrap_or_else(|| cd.raw.clone())
            };
            out_vec.push((fname.to_owned(), resolved));
          }
        }
      }
      if entries.len() > old_len {
        entries.sync_index_after_append(old_len);
        changed = true;
      }
      if let Some(ui) = first_unknown {
        return Err(err_unknown_field::<SILENT>(&entries.as_slice()[ui].0));
      }
      seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm);
      if obj.dep_schemas.0 == obj.dep_schemas.1 {
        if obj.dep_reqs.0 != obj.dep_reqs.1 {
          self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
        }
        check_len::<SILENT>(entries.len(), obj.min_props, obj.max_props, false)?;
        return Ok(changed);
      }
    }
    let handled = self.eval_dep_schemas_owned::<SILENT>(obj, fields, seen, val, d, steps)?;
    if !handled {
      let ConfigValue::Object(entries) = val else { unreachable!() };
      if obj.dep_reqs.0 != obj.dep_reqs.1 {
        self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
      }
      check_len::<SILENT>(entries.len(), obj.min_props, obj.max_props, false)?;
    }
    Ok(changed || handled)
  }
}
