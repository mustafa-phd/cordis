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
impl CompiledSchema {
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn eval_val<const SILENT: bool>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    if d >= MAX_SCHEMA_DEPTH {
      return Err(EvalErr::Fatal(FatalKind::MaxDepth));
    }
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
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
      CompiledNode::StringRule(ri) => {
        let rule = &self.str_rules[ri as usize];
        check_str::<SILENT>(s, rule.min_len, rule.max_len, rule.format)
          .and_then(|()| check_str_affixes::<SILENT>(s, rule.starts_with.map(|sp| self.str_at(sp)), rule.ends_with.map(|sp| self.str_at(sp)), rule.contains.map(|sp| self.str_at(sp))))
          .and_then(|()| rule.one_of.as_ref().map_or(Ok(()), |set| self.check_str_set::<SILENT>(set, s)))
      }
      _ => Ok(()),
    }
  }
  #[inline(always)]
  fn obj_has_key(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject, name: &str) -> bool {
    let lookup = (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]);
    find_span(lookup, self.strings.as_bytes(), fields, |cf| cf.0, name).map_or_else(|| entries.contains_key(name), |fi| (seen[fi >> 6] & (1u64 << (fi & 63))) != 0)
  }
  #[cold]
  fn check_dep_req<const SILENT: bool>(&self, obj: &CompiledObject, fields: &[CompiledField], seen: &[u64], entries: &ConfigObject) -> Result<(), EvalErr> {
    self.dep_reqs[obj.dep_reqs.0 as usize..obj.dep_reqs.1 as usize].iter().try_for_each(|&(t, r)| {
      let trig = self.str_at(t);
      let miss = self.obj_has_key(obj, fields, seen, entries, trig).then(|| self.span_slice(r).iter().map(|&sp| self.str_at(sp)).find(|x| !self.obj_has_key(obj, fields, seen, entries, x))).flatten();
      miss.map_or(Ok(()), |req| Err(err_plain::<SILENT>(SchemaErrorCode::DependentRequired, || format!("missing required field \"{req}\" (required by \"{trig}\")"))))
    })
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
        if !eq_span(bytes, cf.0, k.as_bytes()) || (M::RESOLVE && self.has_defaults[cf.1 as usize]) {
          let prefix = fields.len() - 1 - it.len();
          if prefix == 0 {
            *steps += slice.len();
          }
          return self.eval_object_slow::<SILENT, M>(obj, val, d, steps, prefix);
        }
        if !self.validate_leaf(cf.1, v) {
          self.eval_node::<SILENT, ()>(cf.1, v, d + 1, steps).map_err(|e| err_key::<SILENT>(e, k))?;
        }
      }
      return Ok(M::default());
    }
    self.eval_object_slow::<SILENT, M>(obj, val, d, steps, 0)
  }
  #[inline(never)]
  fn eval_object_slow<const SILENT: bool, M: EvalMode>(&self, obj: &CompiledObject, val: &ConfigValue, d: usize, steps: &mut usize, prefix: usize) -> Result<M, EvalErr> {
    let Some(entries) = val.as_object_ref() else { return Ok(M::default()) };
    let (fields, slice, bytes) = (self.field_slice(obj.fields), entries.as_slice(), self.strings.as_bytes());
    let (mw, lookup) = (fields.len().div_ceil(64).max(1), (obj.lookup != NO_IDX).then(|| &self.obj_lookups[obj.lookup as usize]));
    if prefix == 0 {
      check_len::<SILENT>(entries.len(), if M::RESOLVE { 0 } else { obj.min_props }, obj.max_props, false)?;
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
    let (mut first_unknown, mut out, target_cap, mut cursor, child_depth) = (None::<&str>, None::<Vec<(String, ConfigValue)>>, entries.len().max(fields.len()), prefix, d + 1);
    for (off, (k, v)) in slice[prefix..].iter().enumerate() {
      let node_id = if let Some(idx) = if cursor < fields.len() && eq_span(bytes, fields[cursor].0, k.as_bytes()) { Some(cursor) } else { find_span(lookup, bytes, fields, |cf| cf.0, k) } {
        (cursor = if idx < cursor { usize::MAX } else { idx + 1 }, seen[idx >> 6] |= 1u64 << (idx & 63), fields[idx].1).2
      } else if obj.addl >= ADDL_OPEN {
        _ = (obj.addl == NO_IDX).then(|| first_unknown.get_or_insert(k.as_str()));
        continue;
      } else {
        obj.addl
      };
      if !M::RESOLVE || !self.has_defaults[node_id as usize] {
        self.eval_val::<SILENT>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))?;
      } else if let Some(u) = self.eval_node::<SILENT, Option<ConfigValue>>(node_id, v, child_depth, steps).map_err(|e| err_key::<SILENT>(e, k))? {
        cow_vec(&mut out, slice, target_cap)[prefix + off].1 = u;
      }
    }
    let (req_m, def_m) = (&self.bitmasks[obj.masks as usize..obj.masks as usize + mw], &self.bitmasks[obj.masks as usize + mw..obj.masks as usize + mw * 2]);
    for (wi, ((&r, &dm), &s)) in req_m.iter().zip(def_m).zip(seen.iter()).enumerate() {
      let missing = (if M::RESOLVE { r & !dm } else { r }) & !s;
      (missing == 0)
        .then_some(())
        .ok_or_else(|| err_plain::<SILENT>(SchemaErrorCode::MissingRequired, || format!("missing required field \"{}\"", self.str_at(fields[(wi << 6) + missing.trailing_zeros() as usize].0))))?;
      let mut rem = if M::RESOLVE { dm & !s } else { 0 };
      if rem != 0 {
        let count = rem.count_ones() as usize;
        consume_steps(steps, count)?;
        let out_vec = cow_vec(&mut out, slice, target_cap.max(slice.len() + count));
        out_vec.reserve(count);
        while rem != 0 {
          let (name_sp, node_id, def_idx) = fields[(wi << 6) + rem.trailing_zeros() as usize];
          let (cd, fname) = ((rem &= rem - 1, &self.defaults[def_idx as usize]).1, self.str_at(name_sp));
          let resolved =
            if child_depth < usize::from(cd.2) { None } else { self.eval_node::<SILENT, Option<ConfigValue>>(node_id, &cd.1, child_depth, steps).map_err(|e| err_key::<SILENT>(e, fname))? }
              .unwrap_or_else(|| cd.1.clone());
          out_vec.push((fname.to_owned(), resolved));
        }
      }
    }
    first_unknown.map_or(Ok(()), |u| Err(err_plain::<SILENT>(SchemaErrorCode::UnknownField, || format!("unknown field \"{u}\""))))?;
    if obj.dep_reqs.0 != obj.dep_reqs.1 && (!M::RESOLVE || obj.dep_schemas.0 == obj.dep_schemas.1) {
      _ = M::RESOLVE.then(|| seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm));
      self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
    }
    let (mut cur, mut dep_mutated) = (
      out.map(|e| {
        let idx = entries.clone_index_for(&e, slice.len());
        ConfigValue::Object(ConfigObject::from_deduped(e, idx))
      }),
      false,
    );
    if obj.dep_schemas.0 != obj.dep_schemas.1 {
      let ds = &self.dep_schemas[obj.dep_schemas.0 as usize..obj.dep_schemas.1 as usize];
      let mut pass = 0usize;
      loop {
        consume_steps(steps, ds.len())?;
        let mut changed = false;
        for &(trig_sp, sub_node) in ds {
          let trig = self.str_at(trig_sp);
          let present = cur.as_ref().and_then(ConfigValue::as_object_ref).map_or_else(|| self.obj_has_key(obj, fields, seen, entries, trig), |co| co.contains_key(trig));
          if present {
            let target = cur.as_ref().unwrap_or(val);
            if !M::RESOLVE || !self.has_defaults[sub_node as usize] {
              self.eval_val::<SILENT>(sub_node, target, child_depth, steps)?;
            } else if let Some(next) = self.eval_node::<SILENT, Option<ConfigValue>>(sub_node, target, child_depth, steps)? {
              (cur, changed, dep_mutated) = (Some(next), true, true);
            }
          }
        }
        pass += 1;
        if !M::RESOLVE || !changed || pass >= ds.len() {
          break;
        }
      }
    }
    if M::RESOLVE {
      if dep_mutated && let Some(resolved @ ConfigValue::Object(_)) = cur.as_ref() {
        self.eval_object_slow::<SILENT, ()>(obj, resolved, d, steps, 0)?;
      } else {
        if obj.dep_reqs.0 != obj.dep_reqs.1 && obj.dep_schemas.0 != obj.dep_schemas.1 {
          seen.iter_mut().zip(def_m).for_each(|(s, &dm)| *s |= dm);
          self.check_dep_req::<SILENT>(obj, fields, seen, entries)?;
        }
        check_len::<SILENT>(cur.as_ref().and_then(ConfigValue::as_object_ref).map_or(entries.len(), |co| co.len()), obj.min_props, obj.max_props, false)?;
      }
    }
    Ok(M::from_opt(cur))
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn validate_leaf(&self, node: u32, val: &ConfigValue) -> bool {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => true,
      (CompiledNode::Integer32(lo, hi), V::Int(i)) => *i >= i64::from(lo) && *i <= i64::from(hi),
      (CompiledNode::Integer(ix), V::Int(i)) => self.integers[ix as usize].2.is_none() && *i >= self.integers[ix as usize].0 && *i <= self.integers[ix as usize].1,
      (CompiledNode::Number(nx), V::Float(f)) => {
        let num = self.numbers[nx as usize];
        f.is_finite()
          && (num.flags & NUM_INT) == 0
          && ((num.flags & NUM_MIN) == 0 || if (num.flags & NUM_EMIN) != 0 { *f > num.min } else { *f >= num.min })
          && ((num.flags & NUM_MAX) == 0 || if (num.flags & NUM_EMAX) != 0 { *f < num.max } else { *f <= num.max })
          && (num.mult == NO_IDX || self.mults[num.mult as usize].matches_f64(*f))
      }
      (CompiledNode::Number(nx), V::Int(i)) => {
        let num = self.numbers[nx as usize];
        ((num.flags & (NUM_MIN | NUM_MAX)) == 0
          || (i.unsigned_abs() <= (1u64 << 53)
            && ((num.flags & NUM_MIN) == 0 || if (num.flags & NUM_EMIN) != 0 { (*i as f64) > num.min } else { (*i as f64) >= num.min })
            && ((num.flags & NUM_MAX) == 0 || if (num.flags & NUM_EMAX) != 0 { (*i as f64) < num.max } else { (*i as f64) <= num.max })))
          && (num.mult == NO_IDX || self.mults[num.mult as usize].matches_i64(*i))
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
    rule.min_len <= 1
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
    if arr.len() < min {
      return Err(err_plain::<SILENT>(SchemaErrorCode::Contains, || format!("fewer than {min} matching items for contains")));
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
        return Err(err_plain::<SILENT>(SchemaErrorCode::Contains, || format!("fewer than {min} matching items for contains")));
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
  fn eval_union<const SILENT: bool, M: EvalMode>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    consume_step(steps)?;
    let (union, cd) = (&self.unions[uid as usize], d + 1);
    let at_limit = cd >= MAX_SCHEMA_DEPTH;
    let try_m =
      |var: u32, steps: &mut usize| -> Result<M, EvalErr> { if !M::RESOLVE { self.eval_val::<true>(var, v, cd, steps).map(|()| M::default()) } else { self.eval_node::<true, M>(var, v, cd, steps) } };
    let try_single = |var: u32, steps: &mut usize| -> Result<M, EvalErr> {
      match try_m(var, steps) {
        Ok(m) => Ok(m),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, M>(union.variants, v, d, steps),
      }
    };
    if !at_limit && union.tag_idx != NO_IDX {
      let ConfigValue::Object(entries) = v else { return self.union_none::<SILENT, M>(union.variants, v, d, steps) };
      let ((field_sp, hash, tag_set), slice, bytes) = (&self.union_tags[union.tag_idx as usize], entries.as_slice(), self.strings.as_bytes());
      let field_str = self.str_at(*field_sp);
      if let Some(pos) = entries.pos(field_str, Some(*hash))
        && let Some(tv) = slice[pos].1.as_str()
        && let Some(vi) = self.find_in_str_set(tag_set, tv)
      {
        let var = self.variant_slice(union.variants)[vi].0;
        if !M::RESOLVE
          && cd + 1 < MAX_SCHEMA_DEPTH
          && let CompiledNode::Object(oid, false) = self.nodes[var as usize]
        {
          let obj = &self.objects[oid as usize];
          let f = self.field_slice(obj.fields);
          if slice.len() == f.len() && obj.dep_reqs.0 == obj.dep_reqs.1 && obj.dep_schemas.0 == obj.dep_schemas.1 && (obj.min_props..=obj.max_props).contains(&f.len()) {
            if f.len() == 2 {
              let (ek, ev) = &slice[1 - pos];
              let fi = usize::from(eq_span(bytes, f[0].0, field_str.as_bytes()));
              if eq_span(bytes, f[fi].0, ek.as_bytes()) {
                consume_steps(steps, 2)?;
                match self.eval_val::<true>(f[fi].1, ev, cd + 1, steps) {
                  Ok(()) => return Ok(M::default()),
                  Err(e) if e.is_fatal() => return Err(e),
                  Err(_) => return self.union_none::<SILENT, M>(union.variants, v, d, steps),
                }
              }
            } else if f.len() == 3 {
              let (s0, s1) = match pos {
                0 => (&slice[1], &slice[2]),
                1 => (&slice[0], &slice[2]),
                _ => (&slice[0], &slice[1]),
              };
              let (f0, f1) = if eq_span(bytes, f[0].0, field_str.as_bytes()) {
                (f[1], f[2])
              } else if eq_span(bytes, f[1].0, field_str.as_bytes()) {
                (f[0], f[2])
              } else {
                (f[0], f[1])
              };
              let pair = if eq_span(bytes, f0.0, s0.0.as_bytes()) && eq_span(bytes, f1.0, s1.0.as_bytes()) {
                Some(((f0.1, &s0.1), (f1.1, &s1.1)))
              } else if eq_span(bytes, f0.0, s1.0.as_bytes()) && eq_span(bytes, f1.0, s0.0.as_bytes()) {
                Some(((f0.1, &s1.1), (f1.1, &s0.1)))
              } else {
                None
              };
              if let Some(((n0, v0), (n1, v1))) = pair {
                consume_steps(steps, 3)?;
                for (n, val) in [(n0, v0), (n1, v1)] {
                  match self.eval_val::<true>(n, val, cd + 1, steps) {
                    Ok(()) => {}
                    Err(e) if e.is_fatal() => return Err(e),
                    Err(_) => return self.union_none::<SILENT, M>(union.variants, v, d, steps),
                  }
                }
                return Ok(M::default());
              }
            }
          }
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
          } else if union.exclusive {
            return Err(err_plain::<SILENT>(SchemaErrorCode::OneOfAmbiguous, || format!("value matched more than one oneOf variant for a {}", v.kind())));
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
    }
    if let Some(m) = matched { Ok(m) } else { self.union_none::<SILENT, M>(union.variants, v, d, steps) }
  }
  pub(super) fn eval_node<const SILENT: bool, M: EvalMode>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    use ConfigValue as V;
    loop {
      if M::RESOLVE && !self.has_defaults[node as usize] {
        return self.eval_node::<SILENT, ()>(node, val, d, steps).map(|()| M::default());
      }
      if d >= MAX_SCHEMA_DEPTH {
        return Err(EvalErr::Fatal(FatalKind::MaxDepth));
      }
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(M::default()),
        (CompiledNode::Integer32(lo, hi), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, (i64::from(lo), i64::from(hi), None)).map(|()| M::default()),
        (CompiledNode::Integer(ix), V::Int(_) | V::Float(_)) => check_i64::<SILENT>(val, self.integers[ix as usize]).map(|()| M::default()),
        (CompiledNode::Number(nx), V::Int(_) | V::Float(_)) => {
          let num = self.numbers[nx as usize];
          check_f64::<SILENT>(val, (num.min, num.max, num.flags), (num.mult != NO_IDX).then(|| self.mults[num.mult as usize])).map(|()| M::default())
        }
        (n @ (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_)), V::String(s)) => {
          self.check_str_node::<SILENT>(n, s).map(|()| M::default())
        }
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
          let (_, ps, mut out) = (check_len::<SILENT>(arr.len(), tuple.min_items, tuple.max_items, true)?, self.variant_slice(tuple.prefix), None::<Vec<ConfigValue>>);
          let head = if M::RESOLVE && tuple.rest != NO_IDX { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter().enumerate() {
              let n = ps.get(i).map_or(tuple.rest, |&(n, _)| n);
              if !M::RESOLVE {
                self.eval_val::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
              } else if let Some(io) = self.eval_node::<SILENT, Option<ConfigValue>>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))? {
                cow_vec(&mut out, arr, arr.len())[i] = io;
              }
            }
          }
          if !M::RESOLVE && tuple.rest != NO_IDX && arr.len() > ps.len() {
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
          if Self::obj_fast_ok(obj, d) {
            self.eval_object_fast::<SILENT, M>(obj, self.field_slice(obj.fields), val, entries, d, steps)
          } else {
            self.eval_object_slow::<SILENT, M>(obj, val, d, steps, 0)
          }
        }
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step(steps)).transpose()?;
          ((node, d) = (inner, d + 1));
          continue;
        }
        (CompiledNode::Union(uid), v) => self.eval_union::<SILENT, M>(uid, v, d, steps),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step(steps)?;
          let (variants, mut cur, mut last_changed) = (self.variant_slice(vspan), None::<ConfigValue>, 0usize);
          for (i, &(var, _)) in variants.iter().enumerate() {
            consume_step(steps)?;
            if !M::RESOLVE {
              self.eval_val::<SILENT>(var, v, d + 1, steps)?;
            } else if let Some(next) = self.eval_node::<SILENT, Option<ConfigValue>>(var, cur.as_ref().unwrap_or(v), d + 1, steps)? {
              (cur, last_changed) = (Some(next), i);
            }
          }
          if M::RESOLVE
            && let Some(ref resolved) = cur
            && last_changed > 0
          {
            for &(var, _) in &variants[..last_changed] {
              consume_step(steps)?;
              self.eval_val::<SILENT>(var, resolved, d + 1, steps)?;
            }
          }
          Ok(M::from_opt(cur))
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
          if !M::RESOLVE || !self.has_defaults[branch as usize] {
            (node, d) = (branch, d + 1);
            continue;
          }
          let out = self.eval_node::<SILENT, Option<ConfigValue>>(branch, v, d + 1, steps)?;
          if let Some(ref resolved) = out {
            consume_step(steps)?;
            let new_branch = pick(resolved, steps)?;
            if new_branch != branch && new_branch != NO_IDX {
              self.eval_val::<SILENT>(new_branch, resolved, d + 1, steps)?;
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
        (CompiledNode::UnresolvedRef(sp), _) => Err(EvalErr::Fatal(FatalKind::UnresolvedRef(sp))),
        (CompiledNode::Limit(node), _) => Err(EvalErr::Fatal(if node { FatalKind::MaxNodes } else { FatalKind::MaxDepth })),
        (_, got) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("expected {}, got {}", self.node_names[node as usize], got.kind()))),
      };
    }
  }
}
