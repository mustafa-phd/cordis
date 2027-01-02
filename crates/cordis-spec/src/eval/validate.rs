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
#[cfg_attr(not(debug_assertions), inline(always))]
pub(super) fn bitmask_slice<'a, const N: usize>(stack: &'a mut [u64; N], large: &'a mut Vec<u64>, words: usize) -> &'a mut [u64] {
  if words <= N {
    &mut stack[..words]
  } else {
    large.resize(words, 0);
    &mut large[..]
  }
}
#[cfg_attr(not(debug_assertions), inline(always))]
fn run_refine_hook<const SILENT: bool>(f: &dyn Fn(&ConfigValue, &mut RefinementContext), val: &ConfigValue) -> Result<(), EvalErr> {
  let mut ctx = RefinementContext::default();
  f(val, &mut ctx);
  ctx.into_issue().map_or(Ok(()), |(rel_path, msg)| Err(err_custom::<SILENT>(rel_path, msg)))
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
    check_depth(d)?;
    if self.validate_leaf(node, val) { Ok(()) } else { self.eval_node::<SILENT, ()>(node, val, d, steps) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn eval_mode<const SILENT: bool, M: EvalMode>(&self, node: u32, val: &ConfigValue, d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    if !M::CARRY_VALUE { self.eval_val::<SILENT>(node, val, d, steps).map(|()| M::default()) } else { self.eval_node::<SILENT, M>(node, val, d, steps) }
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  fn pick_conditional_branch(&self, (if_n, then_n, else_n): (u32, u32, u32), target: &ConfigValue, child_depth: usize, steps: &mut usize) -> Result<u32, EvalErr> {
    match self.eval_val::<true>(if_n, target, child_depth, steps) {
      Ok(()) => Ok(then_n),
      Err(e) if e.is_fatal() => Err(e),
      Err(_) => Ok(else_n),
    }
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
  pub(super) fn find_in_str_set(&self, (sp, l): &CompiledStrSet, s: &str) -> Option<usize> {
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
    let max_err = || err_plain::<SILENT>(SchemaErrorCode::MaxLength, || format!("string longer than {} chars", rule.max_len));
    if rule.max_len < usize::MAX {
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
            return Err(max_err());
          }
        }
        if folded_len < rule.min_len {
          return Err(err_plain::<SILENT>(SchemaErrorCode::MinLength, || format!("string shorter than {} chars", rule.min_len)));
        }
        if folded_len > rule.max_len {
          return Err(max_err());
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
  fn num_bounds_ok(num: CompiledNumber, v: f64) -> bool {
    ((num.flags & NUM_MIN) == 0 || if (num.flags & NUM_EMIN) != 0 { v > num.min } else { v >= num.min })
      && ((num.flags & NUM_MAX) == 0 || if (num.flags & NUM_EMAX) != 0 { v < num.max } else { v <= num.max })
  }
  #[cfg_attr(not(debug_assertions), inline(always))]
  pub(super) fn validate_leaf(&self, node: u32, val: &ConfigValue) -> bool {
    use ConfigValue as V;
    match (self.nodes[node as usize], val) {
      (CompiledNode::Any, _) | (CompiledNode::Null, V::Null) | (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => true,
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
    check_depth(d + 1)?;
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
  #[inline(never)]
  pub(super) fn reval_node<const SILENT: bool>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<(), EvalErr> {
    loop {
      if (self.node_flags[node as usize] & FLAG_CUSTOM_TRANSFORM) == 0 {
        return self.eval_val::<SILENT>(node, val, d, steps);
      }
      check_depth(d)?;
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
              run_refine_hook::<SILENT>(f.as_ref(), val)?;
            }
          }
          Ok(())
        }
        CompiledNode::Object(oid, _) => {
          let ConfigValue::Object(entries) = val else {
            return Err(err_type::<SILENT>("object", val));
          };
          self.reval_object::<SILENT>(&self.objects[oid as usize], val, entries, d, steps, true)
        }
        CompiledNode::Tuple(tid) => {
          let ConfigValue::Array(arr) = val else {
            return Err(err_type::<SILENT>("array", val));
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
          check_depth(d + 1)?;
          let branch = self.pick_conditional_branch(self.conditionals[ci as usize], val, d + 1, steps)?;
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
            check_depth(d + 1)?;
            let (_, _, var) = self.resolve_discriminated_variant::<SILENT>(union, val)?;
            return self.reval_node::<SILENT>(var, val, d + 1, steps);
          }
          let mut matched = false;
          for &(var, _) in self.variant_slice(union.variants) {
            consume_step(steps)?;
            match self.reval_node::<true>(var, val, d + 1, steps) {
              Ok(()) if !union.exclusive => return Ok(()),
              Ok(()) if matched => return Err(err_one_of_ambiguous::<SILENT>(val)),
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
  pub(super) fn eval_node<const SILENT: bool, M: EvalMode>(&self, mut node: u32, val: &ConfigValue, mut d: usize, steps: &mut usize) -> Result<M, EvalErr> {
    use ConfigValue as V;
    loop {
      if M::CARRY_VALUE && (self.node_flags[node as usize] & M::NEEDED_FLAGS) == 0 {
        return self.eval_node::<SILENT, ()>(node, val, d, steps).map(|()| M::default());
      }
      check_depth(d)?;
      return match (self.nodes[node as usize], val) {
        (CompiledNode::Any, _) | (CompiledNode::Null, V::Null) | (CompiledNode::Boolean, V::Bool(_)) | (CompiledNode::Optional(_), V::Null) => Ok(M::default()),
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
                cow_vec(&mut out, &arr[..i], arr.len()).push(io);
              } else if let Some(v_out) = &mut out {
                v_out.push(item.clone());
              }
            }
            if let Some(v_out) = &mut out
              && head < arr.len()
            {
              v_out.extend_from_slice(&arr[head..]);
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
            return self.eval_object_slow::<SILENT, TransformOut>(obj, val, entries, d, steps, 0, None).map(|_| M::default());
          }
          if Self::obj_fast_ok(obj, d) {
            self.eval_object_fast::<SILENT, M>(obj, self.field_slice(obj.fields), val, entries, d, steps)
          } else {
            self.eval_object_slow::<SILENT, M>(obj, val, entries, d, steps, 0, None)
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
          check_depth(d + 1)?;
          let cond = self.conditionals[ci as usize];
          let branch = self.pick_conditional_branch(cond, v, d + 1, steps)?;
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
            let new_branch = self.pick_conditional_branch(cond, resolved, d + 1, steps)?;
            if new_branch != branch && new_branch != NO_IDX {
              if (self.node_flags[new_branch as usize] & needed) == 0 {
                self.eval_val::<SILENT>(new_branch, resolved, d + 1, steps)?;
              } else if let Some(resolved2) = self.eval_carrying::<SILENT, M>(new_branch, resolved, d + 1, steps)? {
                consume_step(steps)?;
                let final_branch = self.pick_conditional_branch(cond, &resolved2, d + 1, steps)?;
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
          check_depth(d + 1)?;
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
            match &hook.0 {
              SchemaHook::Refine(f) => run_refine_hook::<SILENT>(f.as_ref(), cur.as_ref().unwrap_or(v))?,
              SchemaHook::Transform(f) => {
                let mut ctx = RefinementContext::default();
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
            Ok(f) => Err(err_non_finite::<SILENT>(f)),
            Err(_) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to number"))),
          },
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::String(_)) => self.eval_node::<SILENT, M>(inner, v, d, steps),
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::Bool(_) | V::Int(_) | V::Float(_)) => {
            let coerced = V::String(match *v {
              V::Bool(b) => if b { "true" } else { "false" }.to_owned(),
              V::Int(i) => i.to_string(),
              V::Float(f) if f.is_finite() => f.to_string(),
              V::Float(f) => return Err(err_non_finite::<SILENT>(f)),
              _ => String::new(),
            });
            let out = self.eval_node::<SILENT, M>(inner, &coerced, d, steps)?.into_opt();
            Ok(M::from_opt(Some(out.unwrap_or(coerced))))
          }
          (_, got) => Err(err_type::<SILENT>(self.node_names[node as usize], got)),
        },
        (CompiledNode::UnresolvedRef(sp), _) => Err(EvalErr::Fatal(FatalKind::UnresolvedRef(sp))),
        (CompiledNode::InvalidSchema(sp), _) => Err(EvalErr::Fatal(FatalKind::InvalidSchema(sp))),
        (CompiledNode::Limit(node), _) => Err(EvalErr::Fatal(if node { FatalKind::MaxNodes } else { FatalKind::MaxDepth })),
        (_, got) => Err(err_type::<SILENT>(self.node_names[node as usize], got)),
      };
    }
  }
  pub(super) fn eval_node_owned<const SILENT: bool>(&self, mut node: u32, val: &mut ConfigValue, mut d: usize, steps: &mut usize) -> Result<bool, EvalErr> {
    use ConfigValue as V;
    let mut mutated = false;
    loop {
      if (self.node_flags[node as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
        return self.eval_val::<SILENT>(node, val, d, steps).map(|()| mutated);
      }
      check_depth(d)?;
      return match (self.nodes[node as usize], &mut *val) {
        (CompiledNode::Optional(_), V::Null) => Ok(mutated),
        (CompiledNode::Optional(inner) | CompiledNode::Ref(inner), _) => {
          matches!(self.nodes[node as usize], CompiledNode::Ref(_)).then(|| consume_step(steps)).transpose()?;
          (node, d) = (inner, d + 1);
          continue;
        }
        (CompiledNode::StringRule(ri), v @ V::String(_)) => {
          if let V::String(s) = v
            && let Some(new_v) = self.eval_str_rule::<SILENT, Option<ConfigValue>>(ri, s)?
          {
            *v = new_v;
            mutated = true;
          }
          Ok(mutated)
        }
        (CompiledNode::Tuple(tid), V::Array(arr)) => {
          let tuple = self.tuples[tid as usize];
          check_len::<SILENT>(arr.len(), tuple.min_items, tuple.max_items, true)?;
          let ps = self.variant_slice(tuple.prefix);
          let head = if tuple.rest != NO_IDX { arr.len() } else { arr.len().min(ps.len()) };
          if head > 0 {
            consume_steps(steps, head)?;
            for (i, item) in arr[..head].iter_mut().enumerate() {
              let n = ps.get(i).map_or(tuple.rest, |&(n, _)| n);
              mutated |= self.eval_node_owned::<SILENT>(n, item, d + 1, steps).map_err(|e| err_idx::<SILENT>(e, i))?;
            }
          }
          tuple.unique_items.then(|| check_unique::<SILENT>(arr, d, steps)).transpose()?;
          if tuple.contains != NO_IDX {
            self.check_contains::<SILENT>(tuple.contains, arr, d, steps)?;
          }
          Ok(mutated)
        }
        (CompiledNode::Object(oid, _), v @ V::Object(_)) => {
          let obj = &self.objects[oid as usize];
          if matches!(v, V::Object(e) if e.is_unique()) {
            self.eval_object_owned::<SILENT>(obj, v, d, steps).map(|c| mutated || c)
          } else if let Some(next) = self.eval_node::<SILENT, Option<ConfigValue>>(node, v, d, steps)? {
            *v = next;
            Ok(true)
          } else {
            Ok(mutated)
          }
        }
        (CompiledNode::Pipe(pid), v) => {
          let (from, to) = self.pipes[pid as usize];
          mutated |= self.eval_node_owned::<SILENT>(from, v, d + 1, steps)?;
          (node, d) = (to, d + 1);
          continue;
        }
        (CompiledNode::Refine(rid), v) => {
          let r = self.refines[rid as usize];
          mutated |= self.eval_node_owned::<SILENT>(r.inner, v, d + 1, steps)?;
          for hook in &self.refine_fns[r.funcs.0 as usize..r.funcs.1 as usize] {
            consume_step(steps)?;
            match &hook.0 {
              SchemaHook::Refine(f) => run_refine_hook::<SILENT>(f.as_ref(), v)?,
              SchemaHook::Transform(f) => {
                let mut ctx = RefinementContext::default();
                let input = std::mem::replace(v, V::Null);
                let res = f(input, &mut ctx);
                if let Some((rel_path, msg)) = ctx.into_issue() {
                  return Err(err_custom::<SILENT>(rel_path, msg));
                }
                *v = res.ok_or_else(|| err_custom::<SILENT>(Vec::new(), "transform failed".to_owned()))?;
                mutated = true;
              }
            }
          }
          Ok(mutated)
        }
        (CompiledNode::Union(uid), v) => self.eval_union_owned::<SILENT>(uid, v, d, steps).map(|c| mutated || c),
        (CompiledNode::AllOf(vspan), v) => {
          consume_step(steps)?;
          self.eval_all_of_owned::<SILENT>(vspan, v, d, steps).map(|c| mutated || c)
        }
        (CompiledNode::Conditional(ci), v) => {
          consume_step(steps)?;
          check_depth(d + 1)?;
          let cond = self.conditionals[ci as usize];
          let branch = self.pick_conditional_branch(cond, v, d + 1, steps)?;
          if branch == NO_IDX {
            return Ok(mutated);
          }
          if (self.node_flags[branch as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
            (node, d) = (branch, d + 1);
            continue;
          }
          if self.eval_node_owned::<SILENT>(branch, v, d + 1, steps)? {
            mutated = true;
            consume_step(steps)?;
            let new_branch = self.pick_conditional_branch(cond, v, d + 1, steps)?;
            if new_branch != branch && new_branch != NO_IDX {
              if (self.node_flags[new_branch as usize] & (FLAG_RESOLVE | FLAG_TRANSFORM)) == 0 {
                self.eval_val::<SILENT>(new_branch, v, d + 1, steps)?;
              } else if self.eval_node_owned::<SILENT>(new_branch, v, d + 1, steps)? {
                consume_step(steps)?;
                let final_branch = self.pick_conditional_branch(cond, v, d + 1, steps)?;
                if final_branch != new_branch && final_branch != NO_IDX {
                  self.reval_node::<SILENT>(final_branch, v, d + 1, steps)?;
                }
              }
            }
          }
          Ok(mutated)
        }
        (CompiledNode::Fallback(fi), v) => {
          consume_step(steps)?;
          let (inner, ref fb) = self.fallbacks[fi as usize];
          match self.eval_node_owned::<true>(inner, v, d + 1, steps) {
            Ok(c) => Ok(mutated || c),
            Err(e) if e.is_fatal() => Err(e),
            Err(_) => {
              *v = fb.clone();
              Ok(true)
            }
          }
        }
        (CompiledNode::Coerce(inner), v) => match (self.nodes[inner as usize], &mut *v) {
          (CompiledNode::Boolean, V::Bool(_)) => Ok(mutated),
          (CompiledNode::Boolean, V::String(s)) => match coerce_bool_str(s) {
            Some(b) => {
              *v = V::Bool(b);
              Ok(true)
            }
            None => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to boolean"))),
          },
          (CompiledNode::Integer32(..) | CompiledNode::Integer(_) | CompiledNode::Number(_), V::Int(_) | V::Float(_)) => self.eval_val::<SILENT>(inner, v, d, steps).map(|()| mutated),
          (CompiledNode::Integer32(..) | CompiledNode::Integer(_), V::String(s)) => match s.trim().parse::<i64>() {
            Ok(i) => {
              let coerced = V::Int(i);
              self.eval_val::<SILENT>(inner, &coerced, d, steps)?;
              *v = coerced;
              Ok(true)
            }
            Err(_) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to integer"))),
          },
          (CompiledNode::Number(_), V::String(s)) => match s.trim().parse::<f64>() {
            Ok(f) if f.is_finite() => {
              let coerced = V::Float(f);
              self.eval_val::<SILENT>(inner, &coerced, d, steps)?;
              *v = coerced;
              Ok(true)
            }
            Ok(f) => Err(err_non_finite::<SILENT>(f)),
            Err(_) => Err(err_plain::<SILENT>(SchemaErrorCode::TypeMismatch, || format!("cannot coerce string {s:?} to number"))),
          },
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::String(_)) => {
            node = inner;
            continue;
          }
          (CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_), V::Bool(_) | V::Int(_) | V::Float(_)) => {
            let mut coerced = V::String(match *v {
              V::Bool(b) => if b { "true" } else { "false" }.to_owned(),
              V::Int(i) => i.to_string(),
              V::Float(f) if f.is_finite() => f.to_string(),
              V::Float(f) => return Err(err_non_finite::<SILENT>(f)),
              _ => String::new(),
            });
            self.eval_node_owned::<SILENT>(inner, &mut coerced, d, steps)?;
            *v = coerced;
            Ok(true)
          }
          (_, got) => Err(err_type::<SILENT>(self.node_names[node as usize], got)),
        },
        (_, v) => {
          if let Some(next) = self.eval_node::<SILENT, Option<ConfigValue>>(node, v, d, steps)? {
            *v = next;
            Ok(true)
          } else {
            Ok(mutated)
          }
        }
      };
    }
  }
}
