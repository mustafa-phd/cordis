use super::*;

impl CompiledSchema {
  #[cold]
  pub(super) fn union_none<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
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
  pub(super) fn resolve_discriminated_variant<const SILENT: bool>(&self, union: &CompiledUnion, v: &ConfigValue) -> Result<(usize, usize, u32), EvalErr> {
    let ConfigValue::Object(entries) = v else {
      return Err(err_type::<SILENT>("object", v));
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
    let lookup = self.obj_lookup(obj);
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
  pub(super) fn eval_union<const SILENT: bool, M: EvalMode>(&self, uid: u32, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    consume_step(steps)?;
    let (union, cd) = (&self.unions[uid as usize], d + 1);
    let at_limit = cd >= MAX_SCHEMA_DEPTH;
    if union.discriminated {
      check_depth(cd)?;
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
      return self.eval_mode::<SILENT, M>(var, v, cd, steps);
    }
    let try_m = |var: u32, steps: &mut usize| self.eval_mode::<true, M>(var, v, cd, steps);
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
            return Err(err_one_of_ambiguous::<SILENT>(v));
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
    }
    if let Some(m) = matched { Ok(m) } else { self.union_none::<SILENT, M>(union.variants, v, d, steps) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn reval_all_of_branch<const SILENT: bool, M: EvalMode>(&self, var: u32, is_transformed: bool, target: &ConfigValue, d: usize, steps: &mut usize) -> Result<Option<ConfigValue>, EvalErr> {
    if is_transformed || (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
      self.reval_node::<SILENT>(var, target, d + 1, steps)?;
      Ok(None)
    } else if (self.node_flags[var as usize] & M::NEEDED_FLAGS) != 0 {
      self.eval_node::<SILENT, M>(var, target, d + 1, steps).map(M::into_opt)
    } else {
      self.eval_val::<SILENT>(var, target, d + 1, steps)?;
      Ok(None)
    }
  }
  #[inline(never)]
  pub(super) fn eval_all_of_carry<const SILENT: bool, M: EvalMode>(&self, vspan: Span, v: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    let variants = self.variant_slice(vspan);
    let last_mutating = variants.iter().rposition(|&(var, _)| (self.node_flags[var as usize] & M::NEEDED_FLAGS) != 0).unwrap_or(0);
    let words = variants.len().div_ceil(64).max(1);
    let (mut stack_def, mut large_def) = ([0u64; 1], Vec::new());
    let deferred = validate::bitmask_slice(&mut stack_def, &mut large_def, words);
    let (mut stack_mut, mut large_mut) = ([0u64; 1], Vec::new());
    let transformed = validate::bitmask_slice(&mut stack_mut, &mut large_mut, words);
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
        } else if let Some(next) = self.reval_all_of_branch::<SILENT, M>(var, (transformed[i >> 6] & bit) != 0, target, d, steps)? {
          cur = Some(next);
          last_reval_changed = Some(i);
        }
      }
      while let Some(last_rc) = last_reval_changed.take() {
        for (i, &(var, _)) in variants.iter().enumerate() {
          if i == last_rc {
            continue;
          }
          consume_step(steps)?;
          let resolved = cur.as_ref().unwrap_or(v);
          if let Some(next) = self.reval_all_of_branch::<SILENT, M>(var, (transformed[i >> 6] & (1u64 << (i & 63))) != 0, resolved, d, steps)? {
            cur = Some(next);
            last_reval_changed = Some(i);
          }
        }
      }
    }
    Ok(M::from_opt(cur))
  }
  fn try_single_union_owned<const SILENT: bool>(&self, vspan: Span, var: u32, v: &mut ConfigValue, d: usize, cd: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    let flags = self.node_flags[var as usize];
    if (flags & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
      return match self.eval_val::<true>(var, v, cd, steps) {
        Ok(()) => Ok(false),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, ()>(vspan, v, d, steps).map(|()| false),
      };
    }
    if (flags & FLAG_CUSTOM_TRANSFORM) == 0 {
      return match self.eval_node_owned::<true>(var, v, cd, steps) {
        Ok(ch) => Ok(ch),
        Err(e) if e.is_fatal() => Err(e),
        Err(_) => self.union_none::<SILENT, ()>(vspan, v, d, steps).map(|()| false),
      };
    }
    match self.eval_node::<true, Option<ConfigValue>>(var, v, cd, steps) {
      Ok(Some(next)) => {
        *v = next;
        Ok(true)
      }
      Ok(None) => Ok(false),
      Err(e) if e.is_fatal() => Err(e),
      Err(_) => self.union_none::<SILENT, ()>(vspan, v, d, steps).map(|()| false),
    }
  }
  pub(super) fn eval_union_owned<const SILENT: bool>(&self, uid: u32, v: &mut ConfigValue, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    consume_step(steps)?;
    let (union, cd) = (&self.unions[uid as usize], d + 1);
    let at_limit = cd >= MAX_SCHEMA_DEPTH;
    if union.discriminated {
      check_depth(cd)?;
      let (_, _, var) = self.resolve_discriminated_variant::<SILENT>(union, v)?;
      return self.eval_node_owned::<SILENT>(var, v, cd, steps);
    }
    if !at_limit && union.tag_idx != NO_IDX {
      let matched_var = if let ConfigValue::Object(entries) = v {
        let (tag, slice) = (&self.union_tags[union.tag_idx as usize], entries.as_slice());
        entries.pos(self.str_at(tag.field), Some(tag.hash)).and_then(|pos| slice[pos].1.as_str()).and_then(|tv| self.find_in_str_set(&tag.tags, tv)).map(|vi| self.variant_slice(union.variants)[vi].0)
      } else {
        None
      };
      return match matched_var {
        Some(var) => self.try_single_union_owned::<SILENT>(union.variants, var, v, d, cd, steps),
        None => self.union_none::<SILENT, ()>(union.variants, v, d, steps).map(|()| false),
      };
    }
    let kidx = v.kind_idx();
    if !at_limit && union.unique_by_kind[kidx] != NO_IDX {
      return self.try_single_union_owned::<SILENT>(union.variants, union.unique_by_kind[kidx], v, d, cd, steps);
    }
    let vbit = 1u8 << kidx;
    if !at_limit && (union.all_mask & vbit) == 0 {
      return self.union_none::<SILENT, ()>(union.variants, v, d, steps).map(|()| false);
    }
    let (mut matched, mut tried) = (None::<Option<ConfigValue>>, 0usize);
    for &(var, mask) in self.variant_slice(union.variants) {
      if !at_limit && (mask & vbit) == 0 {
        continue;
      }
      if tried > 0 {
        consume_step(steps)?;
      }
      tried += 1;
      let res = if (self.node_flags[var as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
        self.eval_val::<true>(var, v, cd, steps).map(|()| None)
      } else {
        self.eval_node::<true, Option<ConfigValue>>(var, v, cd, steps)
      };
      match res {
        Ok(m) => {
          if matched.is_none() {
            if !union.exclusive {
              if let Some(next) = m {
                *v = next;
                return Ok(true);
              }
              return Ok(false);
            }
            matched = Some(m);
          } else {
            return Err(err_one_of_ambiguous::<SILENT>(v));
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(_) => {}
      }
    }
    match matched {
      Some(Some(next)) => {
        *v = next;
        Ok(true)
      }
      Some(None) => Ok(false),
      None => self.union_none::<SILENT, ()>(union.variants, v, d, steps).map(|()| false),
    }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn reval_all_of_branch_owned<const SILENT: bool>(&self, var: u32, is_transformed: bool, target: &mut ConfigValue, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    if is_transformed || (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
      self.reval_node::<SILENT>(var, target, d + 1, steps)?;
      Ok(false)
    } else if (self.node_flags[var as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) != 0 {
      self.eval_node_owned::<SILENT>(var, target, d + 1, steps)
    } else {
      self.eval_val::<SILENT>(var, target, d + 1, steps)?;
      Ok(false)
    }
  }
  #[inline(never)]
  pub(super) fn eval_all_of_owned<const SILENT: bool>(&self, vspan: Span, v: &mut ConfigValue, d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    let variants = self.variant_slice(vspan);
    let last_mutating = variants.iter().rposition(|&(var, _)| (self.node_flags[var as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) != 0).unwrap_or(0);
    let words = variants.len().div_ceil(64).max(1);
    let (mut stack_def, mut large_def) = ([0u64; 1], Vec::new());
    let deferred = validate::bitmask_slice(&mut stack_def, &mut large_def, words);
    let (mut stack_mut, mut large_mut) = ([0u64; 1], Vec::new());
    let transformed = validate::bitmask_slice(&mut stack_mut, &mut large_mut, words);
    let (mut any_changed, mut last_changed, mut deferred_err, mut last_deferred) = (false, 0usize, None::<EvalErr>, 0usize);
    for (i, &(var, _)) in variants.iter().enumerate() {
      consume_step(steps)?;
      let res = if i < last_mutating && (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
        self.eval_node::<SILENT, Option<ConfigValue>>(var, v, d + 1, steps).map(|opt| {
          if let Some(next) = opt {
            *v = next;
            true
          } else {
            false
          }
        })
      } else {
        self.eval_node_owned::<SILENT>(var, v, d + 1, steps)
      };
      match res {
        Ok(changed) => {
          if changed {
            if (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
              transformed[i >> 6] |= 1u64 << (i & 63);
            }
            (any_changed, last_changed) = (true, i);
          }
        }
        Err(e) if e.is_fatal() => return Err(e),
        Err(e) if i < last_mutating => {
          if deferred_err.is_none() || (any_changed && last_changed > last_deferred) {
            deferred_err = Some(e);
          }
          last_deferred = i;
          deferred[i >> 6] |= 1u64 << (i & 63);
        }
        Err(e) => return Err(if !any_changed || last_changed <= last_deferred { deferred_err.unwrap_or(e) } else { e }),
      }
    }
    if let Some(err) = deferred_err
      && (!any_changed || last_changed <= last_deferred)
    {
      return Err(err);
    }
    if any_changed && last_changed > 0 {
      let mut last_reval_changed = None::<usize>;
      for (i, &(var, _)) in variants[..last_changed].iter().enumerate() {
        let bit = 1u64 << (i & 63);
        consume_step(steps)?;
        if (deferred[i >> 6] & bit) != 0 {
          if self.eval_node_owned::<SILENT>(var, v, d + 1, steps)? {
            if (self.node_flags[var as usize] & FLAG_CUSTOM_TRANSFORM) != 0 {
              transformed[i >> 6] |= bit;
            }
            last_reval_changed = Some(i);
          }
        } else if self.reval_all_of_branch_owned::<SILENT>(var, (transformed[i >> 6] & bit) != 0, v, d, steps)? {
          last_reval_changed = Some(i);
        }
      }
      while let Some(last_rc) = last_reval_changed.take() {
        for (i, &(var, _)) in variants.iter().enumerate() {
          if i == last_rc {
            continue;
          }
          consume_step(steps)?;
          if self.reval_all_of_branch_owned::<SILENT>(var, (transformed[i >> 6] & (1u64 << (i & 63))) != 0, v, d, steps)? {
            last_reval_changed = Some(i);
          }
        }
      }
    }
    Ok(any_changed)
  }
}
