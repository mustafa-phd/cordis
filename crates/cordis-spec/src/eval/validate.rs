use super::*;

#[inline(never)]
fn all_ints_in_range(arr: &[ConfigValue], min: i64, max: i64) -> bool {
  let (lo, span, (chunks, rem)) = (min as u64, (max as u64).wrapping_sub(min as u64), arr.as_chunks::<8>());
  #[inline(always)]
  fn scan(c: &[[ConfigValue; 8]], r: &[ConfigValue], ok: impl Fn(&ConfigValue) -> bool) -> bool {
    c.iter().all(|x| ok(&x[0]) & ok(&x[1]) & ok(&x[2]) & ok(&x[3]) & ok(&x[4]) & ok(&x[5]) & ok(&x[6]) & ok(&x[7])) && r.iter().all(ok)
  }
  if min == 0 {
    scan(chunks, rem, |v| matches!(*v, ConfigValue::Int(n) if (n as u64) <= span))
  } else {
    scan(chunks, rem, |v| matches!(*v, ConfigValue::Int(n) if (n as u64).wrapping_sub(lo) <= span))
  }
}
#[inline]
fn needs_case(s: &str, case: StringCase) -> bool {
  let lower = matches!(case, StringCase::Lower);
  if s.is_ascii() {
    s.bytes().any(|b| if lower { b.is_ascii_uppercase() } else { b.is_ascii_lowercase() })
  } else {
    fn differs(c: char, mut it: impl Iterator<Item = char>) -> bool {
      it.next() != Some(c) || it.next().is_some()
    }
    s.chars().any(|c| if lower { differs(c, c.to_lowercase()) } else { differs(c, c.to_uppercase()) })
  }
}
#[inline(always)]
fn cur_obj<'a>(cur: &'a Option<ConfigValue>, entries: &'a ConfigObject) -> &'a ConfigObject {
  cur.as_ref().and_then(ConfigValue::as_object_ref).unwrap_or(entries)
}
#[inline]
fn coerce_bool_str(s: &str) -> Option<bool> {
  let t = s.trim();
  if t.eq_ignore_ascii_case("true") || t == "1" {
    Some(true)
  } else if t.eq_ignore_ascii_case("false") || t == "0" {
    Some(false)
  } else {
    None
  }
}
impl CompiledSchema {
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn eval_val<const SILENT: bool>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    if d >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
  }
  #[inline(always)]
  fn eval_carrying<const SILENT: bool, M: EvalMode>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<Option<ConfigValue>, EvalErr> {
    if M::CARRY_VALUE {
      self.eval_node::<SILENT, M>(node, val, d, steps).map(M::into_opt)
    } else if (self.node_flags[node as usize] & FLAG_TRANSFORM) != 0 {
      self.eval_node::<SILENT, TransformOut>(node, val, d, steps).map(EvalMode::into_opt)
    } else {
      self.eval_val::<SILENT>(node, val, d, steps)?;
      Ok(None)
    }
  }
  #[inline(always)]
  fn find_in_str_set(&self, (sp, l): &CompiledStrSet, s: &str) -> Option<usize> {
    find_span(l.as_ref(), self.strings.as_bytes(), self.span_slice(*sp), |&x| x, s)
  }
  #[inline(always)]
  fn check_str_set<const SILENT: bool>(&self, set: &CompiledStrSet, s: &str) -> Result<(), EvalErr> {
    self
      .find_in_str_set(set, s)
      .map(|_| ())
      .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::EnumMismatch, || format!("value must be one of {:?}", self.span_slice(set.0).iter().map(|&x| self.str_at(x)).collect::<Vec<_>>())))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn check_str_node<const SILENT: bool>(&self, node: CompiledNode, s: &str) -> Result<(), EvalErr> {
    match node {
      CompiledNode::String(min_l, max_l) => check_str::<SILENT>(s, min_l as usize, if max_l == u32::MAX { usize::MAX } else { max_l as usize }, None),
      CompiledNode::StringConst(sp) => {
        eq_span(self.strings.as_bytes(), sp, s.as_bytes()).then_some(()).ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::EnumMismatch, || format!("value must be one of [{:?}]", self.str_at(sp))))
      }
      CompiledNode::StringEnum(ei) => self.check_str_set::<SILENT>(&self.str_enums[ei as usize], s),
      _ => Ok(()),
    }
  }
  fn eval_str_rule<const SILENT: bool, M: EvalMode>(&self, ri: u32, s: &str) -> Result<M, EvalErr> {
    let rule = &self.str_rules[ri as usize];
    let trimmed = if rule.trim { s.trim() } else { s };
    if rule.max_len < usize::MAX {
      let max_err = || err_plain::<SILENT>(SchemaErrorCode::MaxLength, || format!("string longer than {} chars", rule.max_len));
      if trimmed.len() > rule.max_len.saturating_mul(4) && trimmed.len() >= rule.min_len.saturating_mul(4) {
        return Err(max_err());
      }
      if trimmed.len() > rule.max_len && rule.min_len <= rule.max_len {
        let mut chars = 0usize;
        for &b in trimmed.as_bytes() {
          if (b as i8) >= -64 {
            chars += 1;
            if chars > rule.max_len {
              return Err(max_err());
            }
          }
        }
      }
    }
    let need_materialized = M::CARRY_VALUE || rule.format.is_some() || rule.starts_with.is_some() || rule.ends_with.is_some() || rule.contains.is_some() || rule.one_of.is_some();
    if !need_materialized {
      if let Some(case) = rule.case
        && !trimmed.is_ascii()
      {
        let (mut folded_len, early_max) = (0usize, rule.min_len <= rule.max_len);
        for c in trimmed.chars() {
          folded_len += match case {
            StringCase::Lower => c.to_lowercase().count(),
            StringCase::Upper => c.to_uppercase().count(),
          };
          if early_max && folded_len > rule.max_len {
            return Err(err_plain::<SILENT>(SchemaErrorCode::MaxLength, || format!("string longer than {} chars", rule.max_len)));
          }
        }
        if folded_len < rule.min_len {
          return Err(err_plain::<SILENT>(SchemaErrorCode::MinLength, || format!("string shorter than {} chars", rule.min_len)));
        }
        if folded_len > rule.max_len {
          return Err(err_plain::<SILENT>(SchemaErrorCode::MaxLength, || format!("string longer than {} chars", rule.max_len)));
        }
        return Ok(M::default());
      }
      check_str::<SILENT>(trimmed, rule.min_len, rule.max_len, None)?;
      return Ok(M::default());
    }
    let normalized = match rule.case {
      Some(c) if needs_case(trimmed, c) => Cow::Owned(match c {
        StringCase::Lower => trimmed.to_lowercase(),
        StringCase::Upper => trimmed.to_uppercase(),
      }),
      _ => Cow::Borrowed(trimmed),
    };
    let target = normalized.as_ref();
    check_str::<SILENT>(target, rule.min_len, rule.max_len, rule.format)?;
    check_str_affixes::<SILENT>(target, rule.starts_with.map(|sp| self.str_at(sp)), rule.ends_with.map(|sp| self.str_at(sp)), rule.contains.map(|sp| self.str_at(sp)))?;
    if let Some(set) = &rule.one_of {
      self.check_str_set::<SILENT>(set, target)?;
    }
    Ok(if M::CARRY_VALUE && target != s { M::from_opt(Some(ConfigValue::String(normalized.into_owned()))) } else { M::default() })
  }
  #[inline(always)]
  fn has_dep_key(&self, field_idx: u32, span: Span, seen: &[u64], entries: &ConfigObject) -> bool {
    if field_idx != NO_IDX { (seen[field_idx as usize >> 6] & (1u64 << (field_idx & 63))) != 0 } else { entries.contains_key(self.str_at(span)) }
  }
  #[cold]
  fn check_dep_req<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), EvalErr> {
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
  fn eval_dep_schemas<const SILENT: bool, M: EvalMode>(
    &self, ctx: (&CompiledObject, &[CompiledField], &ConfigValue, &ConfigObject), seen: &mut [u64], cur: &mut Option<ConfigValue>, d: usize, steps: &mut usize,
  ) -> Result<bool, EvalErr> {
    let (obj, fields, val, entries) = ctx;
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
    let lookup = (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]);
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
        return Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected object, got {}", resolved.kind())));
      };
      let (base, fin) = (base_obj.as_slice(), final_obj.as_slice());
      if need_full_reval || clean < ds.len() || fin.len() < base.len() || base.iter().zip(fin).any(|((bk, _), (fk, _))| bk != fk) {
        self.reval_object::<SILENT>(obj, resolved, final_obj, d, steps, false)?;
      } else {
        let check_entry = |k: &str, v: &ConfigValue, steps: &mut usize| -> Result<(), EvalErr> {
          let node_id = if let Some(fi) = find_span(lookup, bytes, fields, |cf| cf.0, k) {
            fields[fi].1
          } else if obj.addl == NO_IDX {
            return Err(err_plain::<SILENT>(SchemaErrorCode::UnknownField, || format!("unknown field \"{k}\"")));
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
  fn eval_object_fast<const SILENT: bool, M: EvalMode>(
    &self, obj: &CompiledObject, fields: &[CompiledField], val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize,
  ) -> Result<M, EvalErr> {
    let (slice, bytes) = (entries.as_slice(), self.strings.as_bytes());
    if slice.len() == fields.len() {
      consume_steps(steps, slice.len())?;
      let mut it = slice.iter().zip(fields);
      while let Some(((k, v), &cf)) = it.next() {
        if !eq_span(bytes, cf.0, k.as_bytes()) || (M::CARRY_VALUE && (self.node_flags[cf.1 as usize] & M::NEEDED_FLAGS) != 0) {
          let prefix = fields.len() - 1 - it.len();
          if prefix == 0 {
            *steps += slice.len();
          }
          return self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, prefix);
        }
        if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(M::default());
    }
    self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, 0)
  }
  #[inline(never)]
  fn eval_object_slow<const SILENT: bool, M: EvalMode>(&self, obj: &CompiledObject, val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize, prefix: usize) -> Result<M, EvalErr> {
    let (fields, slice, bytes) = (self.field_slice(obj.fields), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup, strip) = (fields.len().div_ceil(64).max(1), (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]), M::APPLY_DEFAULTS && obj.addl == ADDL_STRIP);
    if prefix == 0 {
      if !strip {
        check_len::<SILENT>(entries.len(), if M::APPLY_DEFAULTS { 0 } else { obj.min_props }, obj.max_props, false)?;
      }
      consume_steps(steps, slice.len())?;
    }
    let (mut stack, mut large) = ([0u64; 4], Vec::new());
    let seen = if mw <= 4 { &mut stack[..mw] } else { (large.resize(mw, 0), &mut large[..]).1 };
    if prefix > 0 {
      let full = prefix >> 6;
      seen[..full].fill(u64::MAX);
      let rem = prefix & 63;
      if rem != 0 {
        seen[full] = (1u64 << rem) - 1;
      }
    }
    let (mut first_unknown, mut out, mut stripped, target_cap, mut cursor, child_depth) = (None::<&str>, None::<Vec<(String, ConfigValue)>>, false, entries.len().max(fields.len()), prefix, d + 1);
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
      let missing = (if M::APPLY_DEFAULTS { r & !dm } else { r }) & !s;
      (missing == 0)
        .then_some(())
        .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::MissingRequired, || format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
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
    first_unknown.map_or(Ok(()), |u| Err(err_plain::<SILENT>(SchemaErrorCode::UnknownField, || format!("unknown field \"{u}\""))))?;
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
    let handled = if obj.dep_schemas.0 != obj.dep_schemas.1 { self.eval_dep_schemas::<SILENT, M>((obj, fields, val, entries), seen, &mut cur, d, steps)? } else { false };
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
  fn num_bounds_ok(num: CompiledNumber, v: f64) -> bool {
    ((num.flags & NUM_MIN) == 0 || if (num.flags & NUM_EMIN) != 0 { v > num.min } else { v >= num.min })
      && ((num.flags & NUM_MAX) == 0 || if (num.flags & NUM_EMAX) != 0 { v < num.max } else { v <= num.max })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn validate_leaf(&self, node: u32, val: &ConfigValue) -> bool {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Null, V::Null) | (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => true,
      (CompiledNode::Integer32(lo, hi), V::Int(i)) => *i >= i64::from(lo) && *i <= i64::from(hi),
      (CompiledNode::Integer(ix), V::Int(i)) => self.integers[ix as usize].2.is_none() && *i >= self.integers[ix as usize].0 && *i <= self.integers[ix as usize].1,
      (CompiledNode::Number(nx), V::Float(f)) => {
        let num = self.numbers[nx as usize];
        f.is_finite() && Self::num_bounds_ok(num, *f) && (num.mult == NO_IDX || self.mults[num.mult as usize].matches_f64(*f))
      }
      (CompiledNode::Number(nx), V::Int(i)) => {
        let num = self.numbers[nx as usize];
        ((num.flags & (NUM_MIN | NUM_MAX)) == 0 || (i.unsigned_abs() <= (1u64 << 53) && Self::num_bounds_ok(num, *i as f64))) && (num.mult == NO_IDX || self.mults[num.mult as usize].matches_i64(*i))
      }
      (CompiledNode::String(min_l, max_l), V::String(s)) => min_l <= 1 && s.len() >= min_l as usize && (max_l == u32::MAX || s.len() <= max_l as usize),
      (CompiledNode::StringConst(sp), V::String(s)) => eq_span(self.strings.as_bytes(), sp, s.as_bytes()),
      (CompiledNode::StringEnum(ei), V::String(s)) => self.find_in_str_set(&self.str_enums[ei as usize], s).is_some(),
      (CompiledNode::StringRule(ri), V::String(s)) => self.check_str_rule_fast(ri, s),
      _ => false,
    }
  }
  #[inline(never)]
  fn check_str_rule_fast(&self, ri: u32, s: &str) -> bool {
    let rule = &self.str_rules[ri as usize];
    !rule.trim
      && rule.case.is_none()
      && rule.min_len <= 1
      && s.len() >= rule.min_len
      && s.len() <= rule.max_len
      && rule.starts_with.is_none_or(|sp| s.starts_with(self.str_at(sp)))
      && rule.ends_with.is_none_or(|sp| s.ends_with(self.str_at(sp)))
      && rule.contains.is_none_or(|sp| s.contains(self.str_at(sp)))
      && rule.one_of.as_ref().is_none_or(|set| self.find_in_str_set(set, s).is_some())
      && rule.format.is_none_or(|fmt| check_format(fmt, s))
  }
  #[cold]
  #[inline(never)]
  fn check_contains<const SILENT: bool>(&self, cidx: u32, arr: &[ConfigValue], d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let (cnode, min, max) = self.tuple_contains[cidx as usize];
    if min > max {
      return Err(err_plain::<SILENT>(SchemaErrorCode::InvalidSchema, || format!("unsatisfiable contains bounds (minContains {min} > maxContains {max})")));
    }
    if min == 0 && max == usize::MAX {
      return Ok(());
    }
    let too_few = || err_plain::<SILENT>(SchemaErrorCode::Contains, || format!("fewer than {min} matching items for contains"));
    if arr.len() < min {
      return Err(too_few());
    }
    if arr.is_empty() {
      return Ok(());
    }
    if d + 1 >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    let mut matches = 0usize;
    for (i, item) in arr.iter().enumerate() {
      consume_step(steps)?;
      match self.eval_val::<true>(cnode, item, d + 1, steps) {
        Ok(()) => {
          matches += 1;
          if matches > max {
            return Err(err_plain::<SILENT>(SchemaErrorCode::Contains, || format!("more than {max} matching items for contains")));
          }
          if max == usize::MAX && matches >= min {
            return Ok(());
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
      if matches + (arr.len() - i - 1) < min {
        return Err(too_few());
      }
    }
    Ok(())
  }
  #[inline(always)]
  fn obj_fast_ok(obj: &CompiledObject, d: usize) -> bool {
    obj.dep_reqs.0 == obj.dep_reqs.1 && obj.dep_schemas.0 == obj.dep_schemas.1 && d + 1 < MAX_SCHEMA_DEPTH && (obj.min_props..=obj.max_props).contains(&((obj.fields.1 - obj.fields.0) as usize))
  }
  #[inline(never)]
  fn validate_obj_arr<const SILENT: bool>(&self, oid: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    let obj = &self.objects[oid as usize];
    let fields = self.field_slice(obj.fields);
    for (i, it) in arr.iter().enumerate() {
      let ConfigValue::Object(e) = it else { return Err(err_idx::<SILENT>(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected object, got {}", it.kind())), base + i)) };
      self.eval_object_fast::<SILENT, ()>(obj, fields, it, e, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))?;
    }
    Ok(())
  }
  #[inline(never)]
  fn validate_array_items<const SILENT: bool>(&self, items: u32, arr: &[ConfigValue], d: usize, base: usize, steps: &mut usize) -> Result<(), EvalErr> {
    (arr.is_empty() || d + 1 < MAX_SCHEMA_DEPTH).then_some(()).ok_or_else(|| err_idx::<SILENT>(EvalErr::Fatal(FatalKind::MaxDepth), base))?;
    consume_steps(steps, arr.len())?;
    match self.nodes[items as usize] {
      CompiledNode::Integer32(lo, hi) if lo <= hi && all_ints_in_range(arr, i64::from(lo), i64::from(hi)) => Ok(()),
      CompiledNode::Integer(ix) if matches!(self.integers[ix as usize], (lo, hi, None) if lo <= hi && all_ints_in_range(arr, lo, hi)) => Ok(()),
      CompiledNode::Object(oid, false) if Self::obj_fast_ok(&self.objects[oid as usize], d + 1) => self.validate_obj_arr::<SILENT>(oid, arr, d, base, steps),
      CompiledNode::Union(uid) => arr.iter().enumerate().try_for_each(|(i, it)| self.eval_union::<SILENT, ()>(uid, it, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
      _ => arr.iter().enumerate().try_for_each(|(i, it)| self.eval_val::<SILENT>(items, it, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, base + i))),
    }
  }
  #[cold]
  fn union_none<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    (*steps > 0).then_some(()).ok_or(EvalErr::Fatal(FatalKind::StepBudget))?;
    (!SILENT).then_some(()).ok_or(EvalErr::Mismatch(None))?;
    let (vbit, at_limit, vs, mut reasons) = (1u8 << v.kind_idx(), d + 1 >= MAX_SCHEMA_DEPTH, self.variant_slice(vspan), Vec::new());
    for &(var, mask) in vs.iter().take(8) {
      if !at_limit && (mask & vbit) == 0 {
        let (mut leaf, mut ld) = (var, d + 1);
        while ld < MAX_SCHEMA_DEPTH
          && let CompiledNode::Optional(i) | CompiledNode::Ref(i) = self.nodes[leaf as usize]
        {
          (leaf, ld) = (i, ld + 1);
        }
        reasons.push(("$".into(), format!("expected {}, got {}", if ld >= MAX_SCHEMA_DEPTH { "schema" } else { self.node_names[leaf as usize] }, v.kind())));
      } else {
        consume_step(steps)?;
        if let Err(raw) = self.eval_node::<false, M>(var, v, d + 1, steps) {
          if raw.is_fatal() {
            return Err(raw);
          }
          let e = into_schema_error(self, raw);
          reasons.push((e.path, e.message));
        }
      }
    }
    Err(EvalErr::Mismatch(Some(Box::new((Vec::new(), ErrBody::Union(v.kind(), reasons, vs.len()))))))
  }
  fn resolve_discriminated_variant<const SILENT: bool>(&self, union: &CompiledUnion, v: &ConfigValue) -> Result<(usize, usize, u32), EvalErr> {
    let ConfigValue::Object(entries) = v else {
      return Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected object, got {}", v.kind())));
    };
    let (tag, slice) = (&self.union_tags[union.tag_idx as usize], entries.as_slice());
    let disc_name = self.str_at(tag.field);
    let Some(pos) = entries.pos(disc_name, Some(tag.hash)) else {
      return Err(err_key::<SILENT>(err_plain::<SILENT>(SchemaErrorCode::MissingRequired, || format!("missing required discriminator field \"{disc_name}\"")), disc_name));
    };
    let Some(tv) = slice[pos].1.as_str() else {
      return Err(err_key::<SILENT>(
        err_plain::<SILENT>(SchemaErrorCode::InvalidDiscriminator, || {
          format!("expected string discriminator for \"{disc_name}\", got {} (expected one of: {})", slice[pos].1.kind(), self.format_tag_list(&tag.tags))
        }),
        disc_name,
      ));
    };
    let Some(vi) = self.find_in_str_set(&tag.tags, tv) else {
      return Err(err_key::<SILENT>(
        err_plain::<SILENT>(SchemaErrorCode::InvalidDiscriminator, || format!("unknown discriminator value \"{tv}\" for \"{disc_name}\" (expected one of: {})", self.format_tag_list(&tag.tags))),
        disc_name,
      ));
    };
    Ok((pos, vi, self.variant_slice(union.variants)[vi].0))
  }
  #[inline]
  fn try_fast_tagged_obj(&self, tag: &CompiledUnionTag, entries: &ConfigObject, (pos, vi, var): (usize, usize, u32), cd: usize, steps: &mut usize) -> Result<Option<bool>, EvalErr> {
    if cd + 1 >= MAX_SCHEMA_DEPTH {
      return Ok(None);
    }
    let CompiledNode::Object(oid, false) = self.nodes[var as usize] else { return Ok(None) };
    let (slice, bytes) = (entries.as_slice(), self.strings.as_bytes());
    let obj = &self.objects[oid as usize];
    let f = self.field_slice(obj.fields);
    let tag_fi = self.tag_field_indices[tag.field_indices as usize + vi] as usize;
    if slice.len() != f.len() || obj.addl != NO_IDX || !Self::obj_fast_ok(obj, cd) || tag_fi >= f.len() {
      return Ok(None);
    }
    consume_steps(steps, f.len())?;
    let lookup = (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]);
    let mut fi_hint = usize::from(tag_fi == 0);
    for (si, (ek, ev)) in slice.iter().enumerate() {
      if si == pos {
        continue;
      }
      let fi = if fi_hint < f.len() && eq_span(bytes, f[fi_hint].0, ek.as_bytes()) {
        let cur = fi_hint;
        fi_hint += 1 + usize::from(fi_hint + 1 == tag_fi);
        cur
      } else if let Some(found) = find_span(lookup, bytes, f, |cf| cf.0, ek) {
        found
      } else {
        return Ok(Some(false));
      };
      if !self.validate_leaf(f[fi].1, ev) {
        match self.eval_node::<true, ()>(f[fi].1, ev, cd + 1, steps) {
          Ok(()) => {}
          Err(e) if e.is_fatal() => return Err(e),
          Err(_) => return Ok(Some(false)),
        }
      }
    }
    Ok(Some(true))
  }
  fn eval_union<const SILENT: bool, M: EvalMode>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    consume_step(steps)?;
    let (union, cd) = (&self.unions[uid as usize], d + 1);
    let at_limit = cd >= MAX_SCHEMA_DEPTH;
    if union.discriminated {
      if at_limit {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      let (pos, vi, var) = self.resolve_discriminated_variant::<SILENT>(union, v)?;
      if !M::CARRY_VALUE
        && let ConfigValue::Object(entries) = v
        && let Some(ok) = self.try_fast_tagged_obj(&self.union_tags[union.tag_idx as usize], entries, (pos, vi, var), cd, steps)?
      {
        return if ok {
          Ok(M::default())
        } else if SILENT {
          Err(EvalErr::Mismatch(None))
        } else {
          self.eval_val::<false>(var, v, cd, steps).map(|()| M::default())
        };
      }
      return if !M::CARRY_VALUE { self.eval_val::<SILENT>(var, v, cd, steps).map(|()| M::default()) } else { self.eval_node::<SILENT, M>(var, v, cd, steps) };
    }
    let try_m = |var: u32, steps: &mut usize| -> Result<M, EvalErr> {
      if !M::CARRY_VALUE { self.eval_val::<true>(var, v, cd, steps).map(|()| M::default()) } else { self.eval_node::<true, M>(var, v, cd, steps) }
    };
    let try_single = |var: u32, steps: &mut usize| -> Result<M, EvalErr> {
      match try_m(var, steps) {
        Ok(m) => Ok(m),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, M>(union.variants, v, d, steps),
      }
    };
    if !at_limit && union.tag_idx != NO_IDX {
      let ConfigValue::Object(entries) = v else { return self.union_none::<SILENT, M>(union.variants, v, d, steps) };
      let (tag, slice) = (&self.union_tags[union.tag_idx as usize], entries.as_slice());
      if let Some(pos) = entries.pos(self.str_at(tag.field), Some(tag.hash))
        && let Some(tv) = slice[pos].1.as_str()
        && let Some(vi) = self.find_in_str_set(&tag.tags, tv)
      {
        let var = self.variant_slice(union.variants)[vi].0;
        if !M::CARRY_VALUE
          && let Some(ok) = self.try_fast_tagged_obj(tag, entries, (pos, vi, var), cd, steps)?
        {
          return if ok { Ok(M::default()) } else { self.union_none::<SILENT, M>(union.variants, v, d, steps) };
        }
        return try_single(var, steps);
      }
      return self.union_none::<SILENT, M>(union.variants, v, d, steps);
    }
    let kidx = v.kind_idx();
    if !at_limit && union.unique_by_kind[kidx] != NO_IDX {
      return try_single(union.unique_by_kind[kidx], steps);
    }
    let vbit = 1u8 << kidx;
    if !at_limit && (union.all_mask & vbit) == 0 {
      return self.union_none::<SILENT, M>(union.variants, v, d, steps);
    }
    let (mut matched, mut tried) = (None::<M>, 0usize);
    for &(var, mask) in self.variant_slice(union.variants) {
      if !at_limit && (mask & vbit) == 0 {
        continue;
      }
      if tried > 0 {
        consume_step(steps)?;
      }
      tried += 1;
      match try_m(var, steps) {
        Ok(m) => {
          if matched.is_none() {
            if !union.exclusive {
              return Ok(m);
            }
            matched = Some(m);
          } else {
            return Err(err_plain::<SILENT>(SchemaErrorCode::OneOfAmbiguous, || format!("value matched more than one oneOf variant for a {}", v.kind())));
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
    }
    if let Some(m) = matched { Ok(m) } else { self.union_none::<SILENT, M>(union.variants, v, d, steps) }
  }
  #[cold]
  #[inline(never)]
  fn reval_object<const SILENT: bool>(&self, obj: &CompiledObject, val: &ConfigValue, entries: &ConfigObject, d: usize, steps: &mut usize, check_dep_schemas: bool) -> Result<(), EvalErr> {
    let (fields, slice, bytes) = (self.field_slice(obj.fields), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]));
    check_len::<SILENT>(entries.len(), obj.min_props, obj.max_props, false)?;
    consume_steps(steps, slice.len())?;
    let (mut stack, mut large) = ([0u64; 4], Vec::new());
    let seen = if mw <= 4 { &mut stack[..mw] } else { (large.resize(mw, 0), &mut large[..]).1 };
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
      let missing = r & !s;
      (missing == 0)
        .then_some(())
        .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::MissingRequired, || format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
    }
    first_unknown.map_or(Ok(()), |u| Err(err_plain::<SILENT>(SchemaErrorCode::UnknownField, || format!("unknown field \"{u}\""))))?;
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
  fn reval_node<const SILENT: bool>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    loop {
      if (self.node_flags[node as usize] & FLAG_CUSTOM_TRANSFORM) == 0 {
        return self.eval_val::<SILENT>(node, val, d, steps);
      }
      if d >= MAX_SCHEMA_DEPTH {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      return match self.nodes[node as usize] {
        CompiledNode::Refine(rid) => {
          let r = self.refines[rid as usize];
          let hooks = &self.refine_fns[r.funcs.0 as usize..r.funcs.1 as usize];
          let post_start = if let Some(last_tf) = hooks.iter().rposition(|h| matches!(h.0, SchemaHook::Transform(_))) {
            last_tf + 1
          } else {
            self.reval_node::<SILENT>(r.inner, val, d + 1, steps)?;
            0
          };
          for hook in &hooks[post_start..] {
            consume_step(steps)?;
            if let SchemaHook::Refine(f) = &hook.0 {
              let mut ctx = RefinementContext::default();
              f(val, &mut ctx);
              if let Some((rel_path, msg)) = ctx.into_issue() {
                return Err(err_custom::<SILENT>(rel_path, msg));
              }
            }
          }
          Ok(())
        }
        CompiledNode::Object(oid, _) => {
          let ConfigValue::Object(entries) = val else {
            return Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected object, got {}", val.kind())));
          };
          self.reval_object::<SILENT>(&self.objects[oid as usize], val, entries, d, steps, true)
        }
        CompiledNode::Tuple(tid) => {
          let ConfigValue::Array(arr) = val else {
            return Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected array, got {}", val.kind())));
          };
          let tuple = self.tuples[tid as usize];
          check_len::<SILENT>(arr.len(), tuple.min_items, tuple.max_items, true)?;
          let ps = self.variant_slice(tuple.prefix);
          let head = if tuple.rest != NO_IDX { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter().enumerate() {
              let n = ps.get(i).map_or(tuple.rest, |&(n, _)| n);
              self.reval_node::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
            }
          }
          tuple.unique_items.then(|| check_unique::<SILENT>(arr, d, steps)).transpose()?;
          if tuple.contains != NO_IDX {
            self.check_contains::<SILENT>(tuple.contains, arr, d, steps)?;
          }
          Ok(())
        }
        CompiledNode::Pipe(pid) => {
          ((node, d) = (self.pipes[pid as usize].1, d + 1));
          continue;
        }
        CompiledNode::Optional(inner) => {
          if matches!(val, ConfigValue::Null) {
            return Ok(());
          }
          ((node, d) = (inner, d + 1));
          continue;
        }
        CompiledNode::Ref(inner) => {
          consume_step(steps)?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        CompiledNode::AllOf(vspan) => {
          consume_step(steps)?;
          for &(var, _) in self.variant_slice(vspan) {
            consume_step(steps)?;
            self.reval_node::<SILENT>(var, val, d + 1, steps)?;
          }
          Ok(())
        }
        CompiledNode::Conditional(ci) => {
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let branch = match self.eval_val::<true>(if_n, val, d + 1, steps) {
            Ok(()) => then_n,
            Err(e) if e.is_fatal() => return Err(e),
            Err(_) => else_n,
          };
          if branch == NO_IDX {
            Ok(())
          } else {
            ((node, d) = (branch, d + 1));
            continue;
          }
        }
        CompiledNode::Union(uid) => {
          consume_step(steps)?;
          let union = &self.unions[uid as usize];
          if union.discriminated {
            if d + 1 >= MAX_SCHEMA_DEPTH {
              return Err(EvalErr::Fatal(FatalKind::MaxDepth));
            }
            let (_, _, var) = self.resolve_discriminated_variant::<SILENT>(union, val)?;
            return self.reval_node::<SILENT>(var, val, d + 1, steps);
          }
          let mut matched = false;
          for &(var, _) in self.variant_slice(union.variants) {
            consume_step(steps)?;
            match self.reval_node::<true>(var, val, d + 1, steps) {
              Ok(()) if !union.exclusive => return Ok(()),
              Ok(()) if matched => return Err(err_plain::<SILENT>(SchemaErrorCode::OneOfAmbiguous, || format!("value matched more than one oneOf variant for a {}", val.kind()))),
              Ok(()) => matched = true,
              Err(e) if e.is_fatal() => return Err(e),
              Err(_) => {}
            }
          }
          if matched { Ok(()) } else { self.union_none::<SILENT, ()>(union.variants, val, d, steps) }
        }
        CompiledNode::Fallback(fi) => {
          consume_step(steps)?;
          ((node, d) = (self.fallbacks[fi as usize].0, d + 1));
          continue;
        }
        _ => self.eval_val::<SILENT>(node, val, d, steps),
      };
    }
  }
  #[inline(never)]
  fn eval_all_of_carry<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    let variants = self.variant_slice(vspan);
    let last_mutating = variants.iter().rposition(|&(var, _)| (self.node_flags[var as usize] & M::NEEDED_FLAGS) != 0).unwrap_or(0);
    let words = variants.len().div_ceil(64).max(1);
    let (mut stack_def, mut large_def) = ([0u64; 1], Vec::new());
    let deferred = if words == 1 { &mut stack_def[..] } else { (large_def.resize(words, 0), &mut large_def[..]).1 };
    let (mut stack_mut, mut large_mut) = ([0u64; 1], Vec::new());
    let transformed = if words == 1 { &mut stack_mut[..] } else { (large_mut.resize(words, 0), &mut large_mut[..]).1 };
    let (mut cur, mut last_changed, mut deferred_err, mut last_deferred) = (None::<ConfigValue>, 0usize, None::<EvalErr>, 0usize);
    for (i, &(var, _)) in variants.iter().enumerate() {
      consume_step(steps)?;
      match self.eval_node::<SILENT, M>(var, cur.as_ref().unwrap_or(v), d + 1, steps) {
        Ok(m) => {
          if let Some(next) = m.into_opt() {
            if (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
              transformed[i >> 6] |= 1u64 << (i & 63);
            }
            (cur, last_changed) = (Some(next), i);
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(e) if i < last_mutating => {
          if deferred_err.is_none() || (cur.is_some() && last_changed > last_deferred) {
            deferred_err = Some(e);
          }
          last_deferred = i;
          deferred[i >> 6] |= 1u64 << (i & 63);
        }
        Err(e) => return Err(if cur.is_none() || last_changed <= last_deferred { deferred_err.unwrap_or(e) } else { e }),
      }
    }
    if let Some(err) = deferred_err
      && (cur.is_none() || last_changed <= last_deferred)
    {
      return Err(err);
    }
    if cur.is_some() && last_changed > 0 {
      let mut last_reval_changed = None::<usize>;
      for (i, &(var, _)) in variants[..last_changed].iter().enumerate() {
        let bit = 1u64 << (i & 63);
        consume_step(steps)?;
        let target = cur.as_ref().unwrap_or(v);
        if (deferred[i >> 6] & bit) != 0 {
          if let Some(next) = self.eval_node::<SILENT, M>(var, target, d + 1, steps)?.into_opt() {
            if (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
              transformed[i >> 6] |= bit;
            }
            cur = Some(next);
            last_reval_changed = Some(i);
          }
        } else if (transformed[i >> 6] & bit) != 0 || (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
          self.reval_node::<SILENT>(var, target, d + 1, steps)?;
        } else if (self.node_flags[var as usize] & M::NEEDED_FLAGS) != 0 {
          if let Some(next) = self.eval_node::<SILENT, M>(var, target, d + 1, steps)?.into_opt() {
            cur = Some(next);
            last_reval_changed = Some(i);
          }
        } else {
          self.eval_val::<SILENT>(var, target, d + 1, steps)?;
        }
      }
      while let Some(last_rc) = last_reval_changed.take() {
        for (i, &(var, _)) in variants.iter().enumerate() {
          if i == last_rc {
            continue;
          }
          consume_step(steps)?;
          let resolved = cur.as_ref().unwrap_or(v);
          if (transformed[i >> 6] & (1u64 << (i & 63))) != 0 || (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
            self.reval_node::<SILENT>(var, resolved, d + 1, steps)?;
          } else if (self.node_flags[var as usize] & M::NEEDED_FLAGS) != 0 {
            if let Some(next) = self.eval_node::<SILENT, M>(var, resolved, d + 1, steps)?.into_opt() {
              cur = Some(next);
              last_reval_changed = Some(i);
            }
          } else {
            self.eval_val::<SILENT>(var, resolved, d + 1, steps)?;
          }
        }
      }
    }
    Ok(M::from_opt(cur))
  }
  pub(super) fn eval_node<const SILENT: bool, M: EvalMode>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    use ConfigValue as V;
    loop {
      if M::CARRY_VALUE && (self.node_flags[node as usize] & M::NEEDED_FLAGS) == 0 {
        return self.eval_node::<SILENT, ()>(node, val, d, steps).map(|()| M::default());
      }
      if d >= MAX_SCHEMA_DEPTH {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Null, V::Null) | (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(M::default()),
        (CompiledNode::Integer32(lo, hi), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, (i64::from(lo), i64::from(hi), None)).map(|()| M::default()),
        (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, self.integers[ix as usize]).map(|()| M::default()),
        (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => {
          let num = self.numbers[nx as usize];
          check_f64::<SILENT>(val, (num.min, num.max, num.flags), (num.mult != NO_IDX).then(|| self.mults[num.mult as usize])).map(|()| M::default())
        }
        (n @ (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_)), V::String(s)) => self.check_str_node::<SILENT>(n, s).map(|()| M::default()),
        (CompiledNode::StringRule(ri), V::String(s)) => self.eval_str_rule::<SILENT, M>(ri, s),
        (CompiledNode::Const(ci), v) => deep_equal_budgeted(&self.vals[ci as usize], v, d, steps)
          .map_err(budget_err)?
          .then(M::default)
          .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::ConstMismatch, || format!("value must equal {:?}", self.vals[ci as usize]))),
        (CompiledNode::Enum(ei), v) => {
          consume_step(steps)?;
          let (sp, mask, t) = &self.enums[ei as usize];
          let sl = &self.vals[sp.0 as usize..sp.1 as usize];
          let ok = if (mask & (1u8 << v.kind_idx())) == 0 {
            false
          } else if let Some((seed, t)) = t {
            let h = hash_config_value_budgeted(v, d, *seed, steps).map_err(budget_err)?;
            try_lookup_or_empty_slice(&t.0, h, steps, || EvalErr::Fatal(FatalKind::StepBudget), |i, s| deep_equal_budgeted(&sl[i], v, d, s).map_err(budget_err))?.is_ok()
          } else {
            let mut hit = false;
            for x in sl {
              if deep_equal_budgeted(x, v, d, steps).map_err(budget_err)? {
                hit = true;
                break;
              }
            }
            hit
          };
          ok.then(M::default).ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::EnumMismatch, || format!("value must be one of {sl:?}")))
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let tuple = self.tuples[tid as usize];
          if !M::CARRY_VALUE && (tuple.unique_items || tuple.contains != NO_IDX) && (self.node_flags[node as usize] & FLAG_TRANSFORM) != 0 {
            return self.eval_node::<SILENT, TransformOut>(node, val, d, steps).map(|_| M::default());
          }
          let (_, ps, mut out) = (check_len::<SILENT>(arr.len(), tuple.min_items, tuple.max_items, true)?, self.variant_slice(tuple.prefix), None::<Vec<ConfigValue>>);
          let head = if M::CARRY_VALUE && tuple.rest != NO_IDX { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter().enumerate() {
              let n = ps.get(i).map_or(tuple.rest, |&(n, _)| n);
              if !M::CARRY_VALUE {
                self.eval_val::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
              } else if let Some(io) = self.eval_node::<SILENT, M>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?.into_opt() {
                cow_vec(&mut out, arr, arr.len())[i] = io;
              }
            }
          }
          if !M::CARRY_VALUE && tuple.rest != NO_IDX && arr.len() > ps.len() {
            self.validate_array_items::<SILENT>(tuple.rest, &arr[ps.len()..], d, ps.len(), steps)?;
          }
          let cur = out.as_deref().unwrap_or(arr);
          tuple.unique_items.then(|| check_unique::<SILENT>(cur, d, steps)).transpose()?;
          if tuple.contains != NO_IDX {
            self.check_contains::<SILENT>(tuple.contains, cur, d, steps)?;
          }
          Ok(M::from_opt(out.map(V::Array)))
        }
        (CompiledNode::Object(oid, _), V::Object(entries)) => {
          let obj = &self.objects[oid as usize];
          if !M::CARRY_VALUE && obj.dep_schemas.0 != obj.dep_schemas.1 && (self.node_flags[node as usize] & FLAG_TRANSFORM) != 0 {
            return self.eval_object_slow::<SILENT, TransformOut>(obj, val, entries, d, steps, 0).map(|_| M::default());
          }
          if Self::obj_fast_ok(obj, d) {
            self.eval_object_fast::<SILENT, M>(obj, self.field_slice(obj.fields), val, entries, d, steps)
          } else {
            self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, 0)
          }
        }
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<SILENT, M>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          if !M::CARRY_VALUE && (self.node_flags[node as usize] & FLAG_TRANSFORM) != 0 {
            return self.eval_node::<SILENT, TransformOut>(node, val, d, steps).map(|_| M::default());
          }
          consume_step(steps)?;
          if !M::CARRY_VALUE {
            for &(var, _) in self.variant_slice(vspan) {
              consume_step(steps)?;
              self.eval_val::<SILENT>(var, v, d + 1, steps)?;
            }
            return Ok(M::default());
          }
          self.eval_all_of_carry::<SILENT, M>(vspan, v, d, steps)
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          let (if_n, then_n, else_n) = self.conditionals[ci as usize];
          let pick = |target: &ConfigValue, steps: &mut usize| match self.eval_val::<true>(if_n, target, d + 1, steps) {
            Ok(()) => Ok(then_n),
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => Ok(else_n),
          };
          let branch = pick(v, steps)?;
          if branch == NO_IDX {
            return Ok(M::default());
          }
          let needed = if M::CARRY_VALUE { M::NEEDED_FLAGS } else { FLAG_TRANSFORM };
          if (self.node_flags[branch as usize] & needed) == 0 {
            (node, d) = (branch, d + 1);
            continue;
          }
          let mut out = self.eval_carrying::<SILENT, M>(branch, v, d + 1, steps)?;
          if let Some(ref resolved) = out {
            consume_step(steps)?;
            let new_branch = pick(resolved, steps)?;
            if new_branch != branch && new_branch != NO_IDX {
              if (self.node_flags[new_branch as usize] & needed) == 0 {
                self.eval_val::<SILENT>(new_branch, resolved, d + 1, steps)?;
              } else if let Some(resolved2) = self.eval_carrying::<SILENT, M>(new_branch, resolved, d + 1, steps)? {
                consume_step(steps)?;
                let final_branch = pick(&resolved2, steps)?;
                if final_branch != new_branch && final_branch != NO_IDX {
                  self.reval_node::<SILENT>(final_branch, &resolved2, d + 1, steps)?;
                }
                out = Some(resolved2);
              }
            }
          }
          Ok(M::from_opt(out))
        }
        (CompiledNode::Not(inner), v) => {
          consume_step(steps)?;
          if d + 1 >= MAX_SCHEMA_DEPTH {
            return Err(EvalErr::Fatal(FatalKind::MaxDepth));
          }
          match self.eval_val::<true>(inner, v, d + 1, steps) {
            Ok(()) => Err(err_plain::<SILENT>(SchemaErrorCode::NotMatched, || "value matched negated schema".to_owned())),
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => Ok(M::default()),
          }
        }
        (CompiledNode::Refine(rid), v) => {
          let r = self.refines[rid as usize];
          let mut cur = self.eval_carrying::<SILENT, M>(r.inner, v, d + 1, steps)?;
          for hook in &self.refine_fns[r.funcs.0 as usize..r.funcs.1 as usize] {
            consume_step(steps)?;
            let mut ctx = RefinementContext::default();
            match &hook.0 {
              SchemaHook::Refine(f) => {
                f(cur.as_ref().unwrap_or(v), &mut ctx);
                if let Some((rel_path, msg)) = ctx.into_issue() {
                  return Err(err_custom::<SILENT>(rel_path, msg));
                }
              }
              SchemaHook::Transform(f) => {
                let input = cur.take().unwrap_or_else(|| v.clone());
                let res = f(input, &mut ctx);
                if let Some((rel_path, msg)) = ctx.into_issue() {
                  return Err(err_custom::<SILENT>(rel_path, msg));
                }
                cur = Some(res.ok_or_else(|| err_custom::<SILENT>(Vec::new(), "transform failed".to_owned()))?);
              }
            }
          }
          Ok(M::from_opt(cur))
        }
        (CompiledNode::Fallback(fi), v) => {
          consume_step(steps)?;
          let (inner, ref fb) = self.fallbacks[fi as usize];
          match self.eval_node::<true, M>(inner, v, d + 1, steps) {
            Ok(m) => Ok(m),
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => Ok(if M::CARRY_VALUE { M::from_opt(Some(fb.clone())) } else { M::default() }),
          }
        }
        (CompiledNode::Pipe(pid), v) => {
          let (from, to) = self.pipes[pid as usize];
          let mid = self.eval_carrying::<SILENT, M>(from, v, d + 1, steps)?;
          let target = mid.as_ref().unwrap_or(v);
          if M::CARRY_VALUE {
            let out = self.eval_node::<SILENT, M>(to, target, d + 1, steps)?.into_opt();
            Ok(M::from_opt(out.or(mid)))
          } else {
            self.eval_val::<SILENT>(to, target, d + 1, steps)?;
            Ok(M::default())
          }
        }
        (CompiledNode::Coerce(inner), v) => match (self.nodes[inner as usize], v) {
          (CompiledNode::Boolean, V::Bool(_)) => Ok(M::default()),
          (CompiledNode::Boolean, V::String(s)) => match coerce_bool_str(s) {
            Some(b) => Ok(M::from_opt(Some(V::Bool(b)))),
            None => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to boolean"))),
          },
          (CompiledNode::Integer32(..) | CompiledNode::Integer(_) | CompiledNode::Number(_), V::Int(_) | V::Float(_)) => self.eval_node::<SILENT, M>(inner, v, d, steps),
          (CompiledNode::Integer32(..) | CompiledNode::Integer(_), V::String(s)) => match s.trim().parse::<i64>() {
            Ok(i) => {
              let coerced = V::Int(i);
              self.eval_node::<SILENT, ()>(inner, &coerced, d, steps)?;
              Ok(M::from_opt(Some(coerced)))
            }
            Err(_) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to integer"))),
          },
          (CompiledNode::Number(_), V::String(s)) => match s.trim().parse::<f64>() {
            Ok(f) if f.is_finite() => {
              let coerced = V::Float(f);
              self.eval_node::<SILENT, ()>(inner, &coerced, d, steps)?;
              Ok(M::from_opt(Some(coerced)))
            }
            Ok(f) => Err(err_plain::<SILENT>(SchemaErrorCode::NonFiniteNumber, || format!("expected finite number, got {f}"))),
            Err(_) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to number"))),
          },
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::String(_)) => self.eval_node::<SILENT, M>(inner, v, d, steps),
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::Bool(_) | V::Int(_) | V::Float(_)) => {
            let coerced = V::String(match *v {
              V::Bool(b) => if b { "true" } else { "false" }.to_owned(),
              V::Int(i) => i.to_string(),
              V::Float(f) if f.is_finite() => f.to_string(),
              V::Float(f) => return Err(err_plain::<SILENT>(SchemaErrorCode::NonFiniteNumber, || format!("expected finite number, got {f}"))),
              _ => String::new(),
            });
            let out = self.eval_node::<SILENT, M>(inner, &coerced, d, steps)?.into_opt();
            Ok(M::from_opt(Some(out.unwrap_or(coerced))))
          }
          (_, got) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected {}, got {}", self.node_names[node as usize], got.kind()))),
        },
        (CompiledNode::UnresolvedRef(sp), _) => Err(EvalErr::Fatal(FatalKind::UnresolvedRef(sp))),
        (CompiledNode::InvalidSchema(sp), _) => Err(err_plain::<SILENT>(SchemaErrorCode::InvalidSchema, || self.str_at(sp).to_owned())),
        (CompiledNode::Limit(node), _) => Err(EvalErr::Fatal(if node { FatalKind::MaxNodes } else { FatalKind::MaxDepth })),
        (_, got) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected {}, got {}", self.node_names[node as usize], got.kind()))),
      };
    }
  }
}
