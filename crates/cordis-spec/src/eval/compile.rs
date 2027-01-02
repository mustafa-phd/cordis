use super::*;

fn tag_of(f: &Field) -> Option<&str> {
  (f.required && f.default.is_none() && !f.schema.has_refinements() && !f.schema.is_coercing() && f.schema.fallback_value().is_none()).then(|| match f.schema.kind() {
    SchemaKind::String { min_len, max_len, one_of: Some(vs), format, starts_with, ends_with, contains, trim, case }
      if !*trim
        && case.is_none()
        && vs.len() == 1
        && ((min_len.is_none() && max_len.is_none() && format.is_none() && starts_with.is_none() && ends_with.is_none() && contains.is_none())
          || (check_str::<true>(&vs[0], min_len.unwrap_or(0), max_len.unwrap_or(usize::MAX), *format).is_ok()
            && check_str_affixes::<true>(&vs[0], starts_with.as_deref(), ends_with.as_deref(), contains.as_deref()).is_ok())) =>
    {
      Some(vs[0].as_str())
    }
    SchemaKind::Const(ConfigValue::String(s)) => Some(s.as_str()),
    _ => None,
  })?
}
fn validate_discriminated_tag<'a>(discriminator: &'a str, variants: &'a [SchemaType]) -> Result<DetectedTag<'a>, String> {
  if discriminator.is_empty() {
    return Err("discriminated union discriminator field must not be empty".to_owned());
  }
  if variants.is_empty() {
    return Err("discriminated union must have at least one variant".to_owned());
  }
  let seed = hash_seed();
  let mut tags = Vec::with_capacity(variants.len());
  let mut table = SlotTable::with_capacity(variants.len());
  for (i, var) in variants.iter().enumerate() {
    let SchemaKind::Object { fields, .. } = var.kind() else {
      return Err(format!("discriminated union variant {i} must be an object schema"));
    };
    let Some(tag) = fields.get(discriminator).and_then(tag_of) else {
      return Err(format!("discriminated union variant {i} must declare required string literal field \"{discriminator}\""));
    };
    let h = hash_str_with_seed(tag, seed);
    let Err(pos) = table.lookup_or_empty(h, |idx| tags[idx] == tag) else {
      return Err(format!("discriminated union has duplicate discriminator value \"{tag}\""));
    };
    table.set_slot(pos, h, tags.len());
    tags.push(tag);
  }
  Ok((discriminator, hash_str_with_seed(discriminator, seed), tags, Some((seed, table))))
}
fn detect_tag(variants: &[SchemaType]) -> Option<DetectedTag<'_>> {
  let SchemaKind::Object { fields: first, .. } = (variants.len() >= 2).then(|| variants.first()).flatten()?.kind() else { return None };
  let seed = hash_seed();
  'cand: for (k, _) in first.iter().filter(|(_, f)| tag_of(f).is_some()) {
    let (mut tags, mut table) = (Vec::with_capacity(variants.len()), (variants.len() >= INDEX_THRESHOLD).then(|| SlotTable::with_capacity(variants.len())));
    for var in variants {
      if var.has_refinements() || var.fallback_value().is_some() {
        return None;
      }
      let SchemaKind::Object { fields, .. } = var.kind() else { return None };
      let Some(tag) = fields.get(k).and_then(tag_of) else { continue 'cand };
      if let Some(t) = &mut table {
        let h = hash_str_with_seed(tag, seed);
        let Err(pos) = t.lookup_or_empty(h, |i| tags[i] == tag) else { continue 'cand };
        t.set_slot(pos, h, tags.len());
      } else if tags.contains(&tag) {
        continue 'cand;
      }
      tags.push(tag);
    }
    return Some((k.as_str(), hash_str_with_seed(k, seed), tags, table.map(|t| (seed, t))));
  }
  None
}
impl CompiledSchema {
  fn push_str(&mut self, s: &str) -> Span {
    let st = self.strings.len() as u32;
    self.strings.push_str(s);
    (st, self.strings.len() as u32)
  }
  fn push_str_set<'a>(&mut self, vals: impl IntoIterator<Item = &'a str, IntoIter: ExactSizeIterator>, lookup: Option<(u64, SlotTable)>) -> CompiledStrSet {
    let (iter, start) = (vals.into_iter(), self.str_spans.len() as u32);
    self.str_spans.reserve(iter.len());
    for v in iter {
      let sp = self.push_str(v);
      self.str_spans.push(sp);
    }
    ((start, self.str_spans.len() as u32), lookup)
  }
  fn push_indexed_str_set(&mut self, vs: &[String]) -> CompiledStrSet {
    let s = hash_seed();
    self.push_str_set(vs.iter().map(String::as_str), (vs.len() >= INDEX_THRESHOLD).then(|| (s, SlotTable::build(vs.len(), |i| hash_str_with_seed(&vs[i], s)))))
  }
  fn alloc_node(&mut self) -> u32 {
    (self.node_names.push("schema"), self.node_flags.push(0), push_idx(&mut self.nodes, CompiledNode::Boolean)).2
  }
  fn try_alloc_node(&mut self) -> Option<u32> {
    (self.nodes.len() < MAX_SCHEMA_NODES).then(|| self.alloc_node())
  }
  fn check_depth_limit(&mut self, idx: usize, depth: usize) -> bool {
    if depth >= MAX_SCHEMA_DEPTH {
      self.nodes[idx] = CompiledNode::Limit(false);
      self.node_names[idx] = "schema";
      true
    } else {
      false
    }
  }
  fn resolve_dep_trigger(&mut self, fs: usize, flen: usize, key: &str) -> (u32, Span) {
    let trig_field = self.find_field_idx(fs, flen, key).unwrap_or(NO_IDX);
    let trig_span = if trig_field != NO_IDX { self.fields[fs + trig_field as usize].0 } else { self.push_str(key) };
    (trig_field, trig_span)
  }
  pub(super) fn compile_from(schema: &SchemaType) -> Self {
    let mut c = Self {
      nodes: Vec::with_capacity(64),
      node_names: Vec::with_capacity(64),
      node_flags: Vec::with_capacity(64),
      fields: Vec::with_capacity(32),
      bitmasks: Vec::with_capacity(64),
      strings: String::with_capacity(256),
      ..Self::default()
    };
    let (mut defs, mut has_refs) = (HashMap::new(), false);
    if c.compile_node(schema, 0, &mut defs, &mut has_refs).is_none() {
      return Self { nodes: vec![CompiledNode::Limit(true)], node_names: vec!["schema"], node_flags: vec![0], ..Self::default() };
    }
    _ = has_refs.then(|| c.propagate_node_flags());
    c.compute_union_kind_masks(has_refs);
    if !c.defaults.is_empty() {
      let static_depths: Vec<u8> = c.defaults.iter_mut().map(|d| std::mem::replace(&mut d.cache_until, 0)).collect();
      let mut default_budget = MAX_EVAL_STEPS;
      for di in (0..c.defaults.len()).rev() {
        let (node, sd) = (c.defaults[di].node, usize::from(static_depths[di]));
        if c.node_flags[node as usize] == 0 && sd < MAX_SCHEMA_DEPTH && c.validate_leaf(node, &c.defaults[di].raw) {
          c.defaults[di].cached = Some(c.defaults[di].raw.clone());
          c.defaults[di].cache_until = MAX_SCHEMA_DEPTH as u8;
        } else if default_budget > 0
          && let Ok(out) = c.eval_node::<true, Option<ConfigValue>>(node, &c.defaults[di].raw, sd, &mut default_budget)
        {
          c.defaults[di].cached = Some(out.unwrap_or_else(|| c.defaults[di].raw.clone()));
          c.defaults[di].cache_until = (sd + 1).min(MAX_SCHEMA_DEPTH) as u8;
        }
      }
    }
    c
  }
  fn kind_mask_child(&self, u: usize, idx: usize) -> Option<u32> {
    match self.nodes[u] {
      CompiledNode::Ref(t) | CompiledNode::Optional(t) | CompiledNode::Not(t) | CompiledNode::Coerce(t) => (idx == 0).then_some(t),
      CompiledNode::Refine(rid) => (idx == 0).then_some(self.refines[rid as usize].inner),
      CompiledNode::Fallback(fi) => (idx == 0).then_some(self.fallbacks[fi as usize].0),
      CompiledNode::Pipe(pid) => {
        let (from, to) = self.pipes[pid as usize];
        [from, to].get(idx).copied()
      }
      CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].variants).get(idx).map(|&(v, _)| v),
      CompiledNode::AllOf(vspan) => self.variant_slice(vspan).get(idx).map(|&(v, _)| v),
      CompiledNode::Conditional(ci) => {
        let (ic, tc, ec) = self.conditionals[ci as usize];
        [ic, tc, ec].into_iter().filter(|&x| x != NO_IDX).nth(idx)
      }
      _ => None,
    }
  }
  fn eval_kind_mask(&self, i: usize, masks: &[u8]) -> u8 {
    match self.nodes[i] {
      CompiledNode::Null => 1,
      CompiledNode::Any => 63,
      CompiledNode::Never => 0,
      CompiledNode::Boolean => 2,
      CompiledNode::Integer32(..) | CompiledNode::Integer(_) | CompiledNode::Number(_) => 4,
      CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_) => 8,
      CompiledNode::Tuple(_) => 16,
      CompiledNode::Object(..) => 32,
      CompiledNode::Optional(inner) => 1 | masks[inner as usize],
      CompiledNode::Ref(t) => masks[t as usize],
      CompiledNode::Refine(rid) => masks[self.refines[rid as usize].inner as usize],
      CompiledNode::Fallback(fi) => 63 | (masks[self.fallbacks[fi as usize].0 as usize] & MASK_FATAL),
      CompiledNode::Pipe(pid) => {
        let (from, to) = self.pipes[pid as usize];
        masks[from as usize] | (masks[to as usize] & MASK_FATAL)
      }
      CompiledNode::Coerce(inner) => match self.nodes[inner as usize] {
        CompiledNode::Boolean => 2 | 8,
        CompiledNode::Number(_) | CompiledNode::Integer32(..) | CompiledNode::Integer(_) => 4 | 8,
        CompiledNode::String(..) | CompiledNode::StringConst(_) | CompiledNode::StringEnum(_) | CompiledNode::StringRule(_) => 2 | 4 | 8,
        _ => masks[inner as usize],
      },
      CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].variants).iter().fold(0u8, |a, &(v, _)| a | masks[v as usize]),
      CompiledNode::AllOf(vspan) => {
        let (mut kind, mut tf_kind, mut fatal, mut has_tf) = (63u8, 0u8, 0u8, false);
        for &(v, _) in self.variant_slice(vspan) {
          let m = masks[v as usize];
          fatal |= m & MASK_FATAL;
          if (self.node_flags[v as usize] & FLAG_TRANSFORM) != 0 {
            has_tf = true;
            tf_kind |= m & 63;
          } else {
            kind &= m;
          }
        }
        (if has_tf { tf_kind } else { kind }) | fatal
      }
      CompiledNode::Const(ci) => 1u8 << self.vals[ci as usize].kind_idx(),
      CompiledNode::Enum(ei) => self.enums[ei as usize].1,
      CompiledNode::Conditional(ci) => {
        let (ic, tc, ec) = self.conditionals[ci as usize];
        let (im, tm, em) = (masks[ic as usize], if tc != NO_IDX { masks[tc as usize] } else { 63 }, if ec != NO_IDX { masks[ec as usize] } else { 63 });
        (((im & tm) | em) & 63) | ((im | tm | em) & MASK_FATAL)
      }
      CompiledNode::Not(inner) => 63 | (masks[inner as usize] & MASK_FATAL),
      CompiledNode::InvalidSchema(_) | CompiledNode::UnresolvedRef(_) | CompiledNode::Limit(_) => 63 | MASK_FATAL,
    }
  }
  fn compute_union_kind_masks(&mut self, has_refs: bool) {
    if self.unions.iter().all(|u| u.tag_idx != NO_IDX) {
      return;
    }
    let n = self.nodes.len();
    let mut masks = vec![0u8; n];
    if !has_refs {
      for i in (0..n).rev() {
        masks[i] = self.eval_kind_mask(i, &masks);
      }
    } else {
      let (mut index, mut low, mut on_stack, mut hops) = (vec![0u32; n], vec![0u32; n], vec![false; n], vec![0u8; n]);
      let (mut scc_stack, mut dfs_stack, mut timer) = (Vec::<u32>::with_capacity(n), Vec::<(usize, usize)>::new(), 0u32);
      for start in 0..n {
        if index[start] != 0 {
          continue;
        }
        timer += 1;
        (index[start], low[start], on_stack[start]) = (timer, timer, true);
        scc_stack.push(start as u32);
        dfs_stack.push((start, 0));
        while let Some(&mut (u, ref mut ei)) = dfs_stack.last_mut() {
          let idx = *ei;
          if let Some(v) = self.kind_mask_child(u, idx) {
            *ei += 1;
            let v = v as usize;
            if index[v] == 0 {
              timer += 1;
              (index[v], low[v], on_stack[v]) = (timer, timer, true);
              scc_stack.push(v as u32);
              dfs_stack.push((v, 0));
            } else if on_stack[v] {
              low[u] = low[u].min(index[v]);
            }
          } else {
            dfs_stack.pop();
            if let Some(&(p, _)) = dfs_stack.last() {
              low[p] = low[p].min(low[u]);
            }
            if low[u] == index[u] {
              let start_pos = scc_stack.iter().rposition(|&x| x as usize == u).unwrap_or(0);
              let scc = &scc_stack[start_pos..];
              if scc.len() > 1 {
                for &w in scc {
                  let w = w as usize;
                  (on_stack[w], hops[w], masks[w]) = (false, MAX_SCHEMA_DEPTH as u8, 63 | MASK_FATAL);
                }
              } else {
                on_stack[u] = false;
                let (mut self_loop, mut h, mut ci) = (false, 0u8, 0usize);
                while let Some(v) = self.kind_mask_child(u, ci) {
                  let v = v as usize;
                  if v == u {
                    self_loop = true;
                  } else {
                    h = h.max(hops[v].saturating_add(1));
                  }
                  ci += 1;
                }
                if self_loop {
                  (hops[u], masks[u]) = (MAX_SCHEMA_DEPTH as u8, 63 | MASK_FATAL);
                } else {
                  hops[u] = h;
                  masks[u] = (if h >= MAX_SCHEMA_DEPTH as u8 { MASK_FATAL } else { 0 }) | self.eval_kind_mask(u, &masks);
                }
              }
              scc_stack.truncate(start_pos);
            }
          }
        }
      }
    }
    self.propagate_ancestors::<true, _>(&mut masks, |&m| (m & MASK_FATAL) != 0, |m| *m |= MASK_FATAL);
    for u in self.unions.iter_mut().filter(|u| u.tag_idx == NO_IDX) {
      let (s, e, mut all, mut twice) = (u.variants.0 as usize, u.variants.1 as usize, 0u8, 0u8);
      self.variants[s..e].iter_mut().for_each(|(v, vm)| {
        let m = masks[*v as usize];
        let m = if (m & MASK_FATAL) != 0 { 63 | MASK_FATAL } else { m };
        (*vm, twice, all) = (m, twice | (all & m), all | m);
      });
      u.all_mask = all;
      u.unique_by_kind =
        std::array::from_fn(|k| (((all & !twice) & (1u8 << k)) != 0).then(|| self.variants[s..e].iter().find_map(|&(v, m)| ((m & (1u8 << k)) != 0).then_some(v))).flatten().unwrap_or(NO_IDX));
    }
  }
  fn find_field_idx(&self, fs: usize, flen: usize, key: &str) -> Option<u32> {
    let bytes = self.strings.as_bytes();
    self.fields[fs..fs + flen].binary_search_by(|cf| bytes[cf.0.0 as usize..cf.0.1 as usize].cmp(key.as_bytes())).ok().map(|i| i as u32)
  }
  fn for_each_child<const ALL: bool>(&self, i: usize, mut f: impl FnMut(u32)) {
    let mut emit = |n: u32| {
      if n < ADDL_STRIP {
        f(n);
      }
    };
    match self.nodes[i] {
      CompiledNode::Ref(t) | CompiledNode::Optional(t) | CompiledNode::Coerce(t) => emit(t),
      CompiledNode::Refine(rid) => emit(self.refines[rid as usize].inner),
      CompiledNode::Fallback(fi) => emit(self.fallbacks[fi as usize].0),
      CompiledNode::Pipe(pid) => {
        let (from, to) = self.pipes[pid as usize];
        emit(from);
        emit(to);
      }
      CompiledNode::Not(t) if ALL => emit(t),
      CompiledNode::Object(oid, _) => {
        let obj = self.objects[oid as usize];
        self.field_slice(obj.fields).iter().for_each(|cf| emit(cf.1));
        emit(obj.addl);
        self.dep_schemas[obj.dep_schemas.0 as usize..obj.dep_schemas.1 as usize].iter().for_each(|ds| emit(ds.sub_node));
      }
      CompiledNode::Union(uid) => self.variant_slice(self.unions[uid as usize].variants).iter().for_each(|&(v, _)| emit(v)),
      CompiledNode::AllOf(vspan) => self.variant_slice(vspan).iter().for_each(|&(v, _)| emit(v)),
      CompiledNode::Tuple(tid) => {
        let tuple = self.tuples[tid as usize];
        self.variant_slice(tuple.prefix).iter().for_each(|&(v, _)| emit(v));
        emit(tuple.rest);
        if ALL && tuple.contains != NO_IDX {
          emit(self.tuple_contains[tuple.contains as usize].0);
        }
      }
      CompiledNode::Conditional(ci) => {
        let (ic, tc, ec) = self.conditionals[ci as usize];
        if ALL {
          emit(ic);
        }
        emit(tc);
        emit(ec);
      }
      _ => {}
    }
  }
  fn propagate_ancestors<const ALL: bool, T>(&self, state: &mut [T], is_set: impl Fn(&T) -> bool, set: impl Fn(&mut T)) {
    if !state.iter().any(&is_set) {
      return;
    }
    let n = self.nodes.len();
    let mut offsets = vec![0u32; n + 1];
    for i in 0..n {
      self.for_each_child::<ALL>(i, |v| offsets[v as usize + 1] += 1);
    }
    for i in 1..=n {
      offsets[i] += offsets[i - 1];
    }
    let (mut cursor, mut rev) = (offsets[..n].to_vec(), vec![0u32; offsets[n] as usize]);
    for i in 0..n {
      self.for_each_child::<ALL>(i, |v| {
        let pos = cursor[v as usize] as usize;
        rev[pos] = i as u32;
        cursor[v as usize] += 1;
      });
    }
    let mut worklist: Vec<u32> = (0..n).filter(|&i| is_set(&state[i])).map(|i| i as u32).collect();
    while let Some(v) = worklist.pop() {
      let (s, e) = (offsets[v as usize] as usize, offsets[v as usize + 1] as usize);
      for &u in &rev[s..e] {
        if !is_set(&state[u as usize]) {
          set(&mut state[u as usize]);
          worklist.push(u);
        }
      }
    }
  }
  fn propagate_node_flags(&mut self) {
    let mut flags = std::mem::take(&mut self.node_flags);
    for bit in [FLAG_RESOLVE, FLAG_TRANSFORM, FLAG_CUSTOM_TRANSFORM] {
      self.propagate_ancestors::<false, _>(&mut flags, |&f| (f & bit) != 0, |f| *f |= bit);
    }
    self.node_flags = flags;
  }
  fn compile_node<'a>(&mut self, s: &'a SchemaType, d: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(u32, u8)> {
    let idx = self.try_alloc_node()?;
    Some((idx, self.compile_into_slot(idx as usize, s, d, defs, hr)?))
  }
  fn compile_contains<'a>(
    &mut self, contains: Option<&'a SchemaType>, min_contains: Option<usize>, max_contains: Option<usize>, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool,
  ) -> Option<u32> {
    let Some(cs) = contains else { return Some(NO_IDX) };
    let (cn, _) = self.compile_node(cs, depth + 1, defs, hr)?;
    Some(push_idx(&mut self.tuple_contains, (cn, min_contains.unwrap_or(1), max_contains.unwrap_or(usize::MAX))))
  }
  fn compile_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<u8> {
    if self.check_depth_limit(idx, depth) {
      return Some(0);
    }
    if let Some(fb) = schema.fallback_value() {
      let inner_idx = self.try_alloc_node()?;
      let flags = self.compile_hooks_into_slot(inner_idx as usize, schema, depth + 1, defs, hr)? | FLAG_TRANSFORM;
      let fi = push_idx(&mut self.fallbacks, (inner_idx, fb.clone()));
      (self.node_names[idx], self.nodes[idx], self.node_flags[idx]) = (schema.name(), CompiledNode::Fallback(fi), flags);
      return Some(flags);
    }
    self.compile_hooks_into_slot(idx, schema, depth, defs, hr)
  }
  fn compile_hooks_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<u8> {
    if self.check_depth_limit(idx, depth) {
      return Some(0);
    }
    if let Some(hooks) = schema.hooks() {
      let inner_idx = self.try_alloc_node()?;
      let mut flags = self.compile_kind_into_slot(inner_idx as usize, schema, depth + 1, defs, hr)?;
      if hooks.iter().any(|h| matches!(h, SchemaHook::Transform(_))) {
        flags |= FLAG_TRANSFORM | FLAG_CUSTOM_TRANSFORM;
      }
      let start = self.refine_fns.len() as u32;
      self.refine_fns.extend(hooks.iter().cloned().map(RefineHook));
      let rid = push_idx(&mut self.refines, CompiledRefine { inner: inner_idx, funcs: (start, self.refine_fns.len() as u32) });
      (self.node_names[idx], self.nodes[idx], self.node_flags[idx]) = (schema.name(), CompiledNode::Refine(rid), flags);
      return Some(flags);
    }
    self.compile_kind_into_slot(idx, schema, depth, defs, hr)
  }
  fn compile_kind_into_slot<'a>(&mut self, idx: usize, schema: &'a SchemaType, depth: usize, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<u8> {
    if self.check_depth_limit(idx, depth) {
      return Some(0);
    }
    self.node_names[idx] = schema.name();
    let coerce = schema.is_coercing();
    let (node, flags) = match schema.kind() {
      SchemaKind::Null => (CompiledNode::Null, 0),
      SchemaKind::Any => (CompiledNode::Any, 0),
      SchemaKind::Never => (CompiledNode::Never, 0),
      SchemaKind::Boolean => (CompiledNode::Boolean, 0),
      SchemaKind::Number { min, max, exclusive_min, exclusive_max, multiple_of } => {
        if min.is_some_and(|x| x.is_nan()) || exclusive_min.is_some_and(|x| x.is_nan()) {
          (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str("invalid minimum bound NaN")), 0);
          return Some(0);
        }
        if max.is_some_and(|x| x.is_nan()) || exclusive_max.is_some_and(|x| x.is_nan()) {
          (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str("invalid maximum bound NaN")), 0);
          return Some(0);
        }
        if let Some(step) = *multiple_of
          && !(step.is_finite() && step > 0.0)
        {
          let msg = format!("invalid multipleOf {step}: expected positive finite number");
          (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str(&msg)), 0);
          return Some(0);
        }
        let pick = |incl: Option<f64>, excl: Option<f64>, hb: u8, eb: u8, is_min: bool| match (incl, excl) {
          (Some(a), Some(b)) if if is_min { b >= a } else { b <= a } => (b, hb | eb),
          (Some(a), _) => (a, hb),
          (None, Some(b)) => (b, hb | eb),
          _ => (0.0, 0),
        };
        let ((lo, fl), (hi, fh)) = (pick(*min, *exclusive_min, NUM_MIN, NUM_EMIN, true), pick(*max, *exclusive_max, NUM_MAX, NUM_EMAX, false));
        let mult_idx = multiple_of.map_or(NO_IDX, |step| push_idx(&mut self.mults, CompiledMult::compile(step)));
        (CompiledNode::Number(push_idx(&mut self.numbers, CompiledNumber { min: lo, max: hi, flags: fl | fh, mult: mult_idx })), 0)
      }
      SchemaKind::Integer { min, max, exclusive_min, exclusive_max, multiple_of } => {
        if let Some(step) = *multiple_of
          && step <= 0
        {
          let msg = format!("invalid multipleOf {step}: expected positive integer");
          (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str(&msg)), 0);
          return Some(0);
        }
        let (a, b) = (min.unwrap_or(i64::MIN), max.unwrap_or(i64::MAX));
        let (lo, hi) =
          if *exclusive_min == Some(i64::MAX) || *exclusive_max == Some(i64::MIN) { (1, 0) } else { (exclusive_min.map_or(a, |e| a.max(e + 1)), exclusive_max.map_or(b, |e| b.min(e - 1))) };
        let n = multiple_of.is_none().then(|| i32::try_from(lo).ok().zip(i32::try_from(hi).ok())).flatten();
        (n.map_or_else(|| CompiledNode::Integer(push_idx(&mut self.integers, (lo, hi, *multiple_of))), |(a, b)| CompiledNode::Integer32(a, b)), 0)
      }
      SchemaKind::String { min_len: None, max_len: None, one_of: Some(vs), format: None, starts_with: None, ends_with: None, contains: None, trim: false, case: None } if vs.len() == 1 => {
        (CompiledNode::StringConst(self.push_str(&vs[0])), 0)
      }
      SchemaKind::String { min_len: None, max_len: None, one_of: Some(vs), format: None, starts_with: None, ends_with: None, contains: None, trim: false, case: None } => {
        let set = self.push_indexed_str_set(vs);
        (CompiledNode::StringEnum(push_idx(&mut self.str_enums, set)), 0)
      }
      SchemaKind::String { min_len, max_len, one_of: None, format: None, starts_with: None, ends_with: None, contains: None, trim: false, case: None }
        if min_len.is_none_or(|n| n <= u32::MAX as usize) && max_len.is_none_or(|n| n < u32::MAX as usize) =>
      {
        (CompiledNode::String(min_len.unwrap_or(0) as u32, max_len.map_or(u32::MAX, |n| n as u32)), 0)
      }
      SchemaKind::String { min_len, max_len, one_of, format, starts_with, ends_with, contains, trim, case } => {
        let one_of = one_of.as_deref().map(|vs| self.push_indexed_str_set(vs));
        let (starts_with, ends_with, contains) = (starts_with.as_deref().map(|v| self.push_str(v)), ends_with.as_deref().map(|v| self.push_str(v)), contains.as_deref().map(|v| self.push_str(v)));
        (
          CompiledNode::StringRule(push_idx(
            &mut self.str_rules,
            CompiledStrRule { min_len: min_len.unwrap_or(0), max_len: max_len.unwrap_or(usize::MAX), format: *format, one_of, starts_with, ends_with, contains, trim: *trim, case: *case },
          )),
          if *trim || case.is_some() { FLAG_TRANSFORM } else { 0 },
        )
      }
      SchemaKind::Array { items, max_items, min_items, unique_items, contains, min_contains, max_contains } => {
        if contains.is_some() {
          let (min_c, max_c) = (min_contains.unwrap_or(1), max_contains.unwrap_or(usize::MAX));
          if min_c > max_c {
            let msg = format!("unsatisfiable contains bounds (minContains {min_c} > maxContains {max_c})");
            (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str(&msg)), 0);
            return Some(0);
          }
        }
        let (c, fl) = self.compile_node(items, depth + 1, defs, hr)?;
        let cidx = self.compile_contains(contains.as_deref(), *min_contains, *max_contains, depth, defs, hr)?;
        (
          CompiledNode::Tuple(push_idx(
            &mut self.tuples,
            CompiledTuple { prefix: (0, 0), rest: c, min_items: min_items.unwrap_or(0), max_items: max_items.unwrap_or(usize::MAX), unique_items: *unique_items, contains: cidx },
          )),
          fl,
        )
      }
      SchemaKind::Optional { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, fl)| (CompiledNode::Optional(c), fl))?,
      SchemaKind::Map { values, min_properties, max_properties } => {
        let ((c, fl), ms) = (self.compile_node(values, depth + 1, defs, hr)?, (self.bitmasks.extend_from_slice(&[0, 0]), self.bitmasks.len() as u32 - 2).1);
        let obj = CompiledObject {
          fields: (0, 0),
          addl: c,
          dep_reqs: (0, 0),
          dep_schemas: (0, 0),
          min_props: min_properties.unwrap_or(0),
          max_props: max_properties.unwrap_or(usize::MAX),
          lookup: NO_IDX,
          masks: ms,
        };
        (CompiledNode::Object(push_idx(&mut self.objects, obj), true), fl)
      }
      SchemaKind::Object { fields, additional, min_properties, max_properties, dependent_required, dependent_schemas } => {
        let (fs, flen, ms, mut any_flags) = (self.fields.len(), fields.len(), self.bitmasks.len(), 0u8);
        (self.nodes.len().saturating_add(flen) <= MAX_SCHEMA_NODES).then_some(())?;
        let words = flen.div_ceil(64).max(1);
        self.bitmasks.resize(ms + words * 2, 0);
        self.fields.resize(fs + flen, ((0, 0), 0, NO_IDX));
        self.nodes.reserve(flen);
        for (i, (k, f)) in fields.iter().enumerate() {
          let (bit, sp, (cn, cfl)) = (1u64 << (i & 63), self.push_str(k), self.compile_node(&f.schema, depth + 1, defs, hr)?);
          _ = f.required.then(|| self.bitmasks[ms + (i >> 6)] |= bit);
          let def_idx = f.default.as_ref().map_or(NO_IDX, |d| {
            any_flags |= FLAG_RESOLVE;
            self.bitmasks[ms + words + (i >> 6)] |= bit;
            push_idx(&mut self.defaults, CompiledDefault { node: cn, raw: d.clone(), cached: None, cache_until: (depth + 1) as u8 })
          });
          any_flags |= cfl;
          self.fields[fs + i] = (sp, cn, def_idx);
        }
        let addl = match additional {
          ObjectAdditional::Closed => NO_IDX,
          ObjectAdditional::Open => ADDL_OPEN,
          ObjectAdditional::Strip => {
            any_flags |= FLAG_RESOLVE;
            ADDL_STRIP
          }
          ObjectAdditional::Schema(s) => {
            let (n, fl) = self.compile_node(s, depth + 1, defs, hr)?;
            any_flags |= fl;
            n
          }
        };
        let (fs_s, st) = (&self.fields[fs..fs + flen], &self.strings);
        let lookup = (flen > INDEX_THRESHOLD)
          .then(hash_seed)
          .map_or(NO_IDX, |s| push_idx(&mut self.obj_lookups, (s, SlotTable::build(flen, |i| hash_str_with_seed(&st[fs_s[i].0.0 as usize..fs_s[i].0.1 as usize], s)))));
        let dep_start = self.dep_reqs.len() as u32;
        for (t, r) in dependent_required.iter().filter(|(_, r)| !r.is_empty()) {
          let (trig_field, trig_span) = self.resolve_dep_trigger(fs, flen, t);
          let (mut req_mask_off, extra_start) = (NO_IDX, self.str_spans.len() as u32);
          for req in r {
            if let Some(fi) = self.find_field_idx(fs, flen, req) {
              if req_mask_off == NO_IDX {
                req_mask_off = self.bitmasks.len() as u32;
                self.bitmasks.resize(self.bitmasks.len() + words, 0);
              }
              self.bitmasks[req_mask_off as usize + (fi as usize >> 6)] |= 1u64 << (fi & 63);
            } else {
              let sp = self.push_str(req);
              self.str_spans.push(sp);
            }
          }
          self.dep_reqs.push(CompiledDepReq { trig_field, trig_span, req_mask_off, extra_reqs: (extra_start, self.str_spans.len() as u32) });
        }
        let dep_s_start = self.dep_schemas.len() as u32;
        for (t, ds) in dependent_schemas {
          let (trig_field, trig_span) = self.resolve_dep_trigger(fs, flen, t);
          let (cn, cfl) = self.compile_node(ds, depth + 1, defs, hr)?;
          any_flags |= cfl;
          self.dep_schemas.push(CompiledDepSchema { trig_field, trig_span, sub_node: cn });
        }
        let obj = CompiledObject {
          fields: (fs as u32, (fs + flen) as u32),
          addl,
          dep_reqs: (dep_start, self.dep_reqs.len() as u32),
          dep_schemas: (dep_s_start, self.dep_schemas.len() as u32),
          min_props: min_properties.unwrap_or(0),
          max_props: max_properties.unwrap_or(usize::MAX),
          lookup,
          masks: ms as u32,
        };
        (CompiledNode::Object(push_idx(&mut self.objects, obj), false), any_flags)
      }
      SchemaKind::Union { variants } | SchemaKind::OneOf { variants } => {
        let detected = detect_tag(variants);
        let fm = if detected.is_some() { 32 } else { 0 };
        if detected.is_some() {
          self.objects.reserve(variants.len());
        }
        let (vspan, any_flags) = self.compile_variants(variants, depth + 1, fm, defs, hr)?;
        let tag_idx = detected.map_or(NO_IDX, |tag| self.push_union_tag(vspan, variants.len(), tag));
        (
          CompiledNode::Union(push_idx(
            &mut self.unions,
            CompiledUnion { variants: vspan, exclusive: matches!(schema.kind(), SchemaKind::OneOf { .. }), discriminated: false, all_mask: fm, unique_by_kind: [NO_IDX; 6], tag_idx },
          )),
          any_flags,
        )
      }
      SchemaKind::DiscriminatedUnion { discriminator, variants } => match validate_discriminated_tag(discriminator, variants) {
        Err(msg) => (CompiledNode::InvalidSchema(self.push_str(&msg)), 0),
        Ok(tag) => {
          self.objects.reserve(variants.len());
          let (vspan, any_flags) = self.compile_variants(variants, depth + 1, 32, defs, hr)?;
          let tag_idx = self.push_union_tag(vspan, variants.len(), tag);
          (CompiledNode::Union(push_idx(&mut self.unions, CompiledUnion { variants: vspan, exclusive: true, discriminated: true, all_mask: 32, unique_by_kind: [NO_IDX; 6], tag_idx })), any_flags)
        }
      },
      SchemaKind::AllOf { variants } => self.compile_variants(variants, depth + 1, 63, defs, hr).map(|(v, fl)| (CompiledNode::AllOf(v), fl))?,
      SchemaKind::Tuple { prefix_items, rest, min_items, max_items, unique_items, contains, min_contains, max_contains } => {
        if contains.is_some() {
          let (min_c, max_c) = (min_contains.unwrap_or(1), max_contains.unwrap_or(usize::MAX));
          if min_c > max_c {
            let msg = format!("unsatisfiable contains bounds (minContains {min_c} > maxContains {max_c})");
            (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::InvalidSchema(self.push_str(&msg)), 0);
            return Some(0);
          }
        }
        let ((prefix, mut any_flags), max) = (self.compile_variants(prefix_items, depth + 1, 63, defs, hr)?, max_items.unwrap_or(usize::MAX));
        let (rest_node, fmax) = rest
          .as_opt()
          .map_or(Some((NO_IDX, max)), |o| o.map_or(Some((NO_IDX, max.min(prefix_items.len()))), |s| self.compile_node(s, depth + 1, defs, hr).map(|(rn, rfl)| (any_flags |= rfl, (rn, max)).1)))?;
        let cidx = self.compile_contains(contains.as_deref(), *min_contains, *max_contains, depth, defs, hr)?;
        (
          CompiledNode::Tuple(push_idx(&mut self.tuples, CompiledTuple { prefix, rest: rest_node, min_items: min_items.unwrap_or(0), max_items: fmax, unique_items: *unique_items, contains: cidx })),
          any_flags,
        )
      }
      SchemaKind::Const(v) => (CompiledNode::Const(push_idx(&mut self.vals, v.clone())), 0),
      SchemaKind::Enum(vals) => {
        let (start, mask) = (self.vals.len() as u32, vals.iter().fold(0u8, |a, v| a | (1u8 << v.kind_idx())));
        let tbl = (vals.len() >= INDEX_THRESHOLD)
          .then(|| {
            let (seed, mut budget) = (hash_seed(), vals.len().saturating_add(MAX_EVAL_STEPS));
            vals.iter().map(|v| hash_config_value_budgeted(v, depth, seed, &mut budget)).collect::<Result<Vec<_>, _>>().ok().map(|hs| (seed, SlotTable::build(hs.len(), |i| hs[i])))
          })
          .flatten();
        (self.vals.extend_from_slice(vals), (CompiledNode::Enum(push_idx(&mut self.enums, ((start, self.vals.len() as u32), mask, tbl))), 0)).1
      }
      SchemaKind::Conditional { if_schema, then_schema, else_schema } => {
        let mut opt = |s: Option<&'a SchemaType>| s.map_or(Some((NO_IDX, 0)), |s| self.compile_node(s, depth + 1, defs, hr));
        let ((if_n, _), (then_n, tfl), (else_n, efl)) = (opt(Some(if_schema))?, opt(then_schema.as_deref())?, opt(else_schema.as_deref())?);
        (CompiledNode::Conditional(push_idx(&mut self.conditionals, (if_n, then_n, else_n))), tfl | efl)
      }
      SchemaKind::Ref(name) => {
        if let Some(t) = defs.get(name.as_str()).copied() {
          (*hr = true, (CompiledNode::Ref(t), self.node_flags[t as usize])).1
        } else {
          (CompiledNode::UnresolvedRef(self.push_str(name)), 0)
        }
      }
      SchemaKind::Defs { defs: local, root } => {
        (self.nodes.len().saturating_add(local.len()) <= MAX_SCHEMA_NODES).then_some(())?;
        let (mut undo, mut slots) = (Vec::with_capacity(local.len()), Vec::with_capacity(local.len()));
        for (name, def_s) in local {
          let slot = self.alloc_node();
          undo.push((name.as_str(), defs.insert(name.as_str(), slot)));
          slots.push((slot as usize, def_s));
        }
        slots.into_iter().try_for_each(|(s, ds)| self.compile_into_slot(s, ds, depth + 1, defs, hr).map(|_| ()))?;
        let fl = self.compile_into_slot(idx, root, depth + 1, defs, hr)?;
        undo.into_iter().rev().for_each(|(k, p)| _ = if let Some(p) = p { defs.insert(k, p) } else { defs.remove(k) });
        return Some(fl);
      }
      SchemaKind::Not { inner } => self.compile_node(inner, depth + 1, defs, hr).map(|(c, _)| (CompiledNode::Not(c), 0))?,
      SchemaKind::Pipe { from, to } => {
        let (fn_idx, f_flags) = self.compile_node(from, depth + 1, defs, hr)?;
        let (tn_idx, t_flags) = self.compile_node(to, depth + 1, defs, hr)?;
        let pid = push_idx(&mut self.pipes, (fn_idx, tn_idx));
        let non_idem = if (t_flags & FLAG_TRANSFORM) != 0 { FLAG_CUSTOM_TRANSFORM } else { 0 };
        (CompiledNode::Pipe(pid), f_flags | t_flags | non_idem)
      }
    };
    if coerce && schema.kind().is_coercible() {
      let inner_idx = self.try_alloc_node()?;
      (self.node_names[inner_idx as usize], self.nodes[inner_idx as usize], self.node_flags[inner_idx as usize]) = (schema.name(), node, flags);
      let cflags = flags | FLAG_TRANSFORM;
      (self.nodes[idx], self.node_flags[idx]) = (CompiledNode::Coerce(inner_idx), cflags);
      return Some(cflags);
    }
    (self.nodes[idx], self.node_flags[idx]) = (node, flags);
    Some(flags)
  }
  fn push_union_tag(&mut self, vspan: Span, variant_len: usize, (f, h, tags, l): DetectedTag<'_>) -> u32 {
    let fi_start = self.tag_field_indices.len() as u32;
    self.tag_field_indices.reserve(variant_len);
    for vi in vspan.0 as usize..vspan.1 as usize {
      let fi = if let CompiledNode::Object(oid, false) = self.nodes[self.variants[vi].0 as usize] {
        let (ofs, ofe) = self.objects[oid as usize].fields;
        self.find_field_idx(ofs as usize, (ofe - ofs) as usize, f).unwrap_or(NO_IDX)
      } else {
        NO_IDX
      };
      self.tag_field_indices.push(fi);
    }
    let (field, tags) = (self.push_str(f), self.push_str_set(tags, l));
    push_idx(&mut self.union_tags, CompiledUnionTag { field, hash: h, tags, field_indices: fi_start })
  }
  fn compile_variants<'a>(&mut self, variants: &'a [SchemaType], child_depth: usize, fixed_mask: u8, defs: &mut HashMap<&'a str, u32>, hr: &mut bool) -> Option<(Span, u8)> {
    let (start, len, mut any_flags) = (self.variants.len(), variants.len(), 0u8);
    (self.nodes.len().saturating_add(len) <= MAX_SCHEMA_NODES).then_some(())?;
    self.variants.resize(start + len, (0, fixed_mask));
    self.nodes.reserve(len);
    for (i, v) in variants.iter().enumerate() {
      let (vn, vfl) = self.compile_node(v, child_depth, defs, hr)?;
      any_flags |= vfl;
      self.variants[start + i].0 = vn;
    }
    Some(((start as u32, (start + len) as u32), any_flags))
  }
}
