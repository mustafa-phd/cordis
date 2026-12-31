use super::{
  BlockBatch, DEFAULT_SLOT, ExecOp, ExecProgram, ExprInstr, FastPropArg, GuardedExec, GuardedTarget, InlineSummary, MAX_EXPR_ARITY, MAX_EXPR_INSTRS, MAX_EXPR_NODES, MAX_EXPR_STACK, OpRange,
  SimpleRef, StrSpan, check_max, compute_component_prop_meta, depth_err,
};
use crate::error::TemplateError;
use cordis_ssr::{
  __internal::{CleanHtmlScanState, CleanHtmlValidator, scan_clean_html_chunk},
  TemplateChunkFlags, TemplateValue,
};
use std::collections::HashSet;

pub(super) fn check_ternary_pre_clean(validator: &mut CleanHtmlValidator, then_str: &str, else_str: &str) {
  if !validator.is_clean() {
    return;
  }
  let saved = validator.snapshot();
  for s in [then_str, else_str] {
    let mut st = saved;
    if !scan_clean_html_chunk(s, &mut st) || st != saved {
      validator.mark_dirty();
      break;
    }
  }
}
pub(super) fn check_guarded_attr_clean(validator: &mut CleanHtmlValidator, pq_str: &str, quote: char) {
  if !validator.is_clean() {
    return;
  }
  let saved = validator.snapshot();
  if !saved.in_unquoted_tag() || pq_str.as_bytes().contains(&b'>') {
    validator.mark_dirty();
    return;
  }
  validator.feed_chunk(pq_str);
  if !validator.is_clean() || !validator.in_quoted_attr() {
    validator.mark_dirty();
  } else {
    validator.feed_chunk(if quote == '"' { "\"" } else { "'" });
    if !validator.is_clean() || !validator.in_unquoted_tag() {
      validator.mark_dirty();
    }
  }
  validator.restore(saved);
}
#[inline]
pub(super) fn with_clean_branch_scope<C, T>(
  ctx: &mut C, val: fn(&mut C) -> &mut CleanHtmlValidator, f: impl FnOnce(&mut C, CleanHtmlScanState) -> Result<T, TemplateError>,
) -> Result<T, TemplateError> {
  let saved = val(ctx).snapshot();
  let res = f(ctx, saved);
  val(ctx).restore(saved);
  res
}
#[inline]
pub(super) fn with_clean_branch<C, T>(
  ctx: &mut C, val: fn(&mut C) -> &mut CleanHtmlValidator, saved: CleanHtmlScanState, track_html: bool, f: impl FnOnce(&mut C) -> Result<T, TemplateError>,
) -> Result<T, TemplateError> {
  val(ctx).restore(saved);
  let res = f(ctx)?;
  let v = val(ctx);
  if track_html && v.snapshot() != saved {
    v.mark_dirty();
  }
  v.restore(saved);
  Ok(res)
}
#[inline]
pub(super) fn with_clean_root_scope<C, T>(ctx: &mut C, val: fn(&mut C) -> &mut CleanHtmlValidator, track_html: bool, f: impl FnOnce(&mut C) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
  let v = val(ctx);
  let saved = v.snapshot();
  if track_html && !v.is_root_data() {
    v.mark_dirty();
  }
  let res = f(ctx);
  val(ctx).restore(saved);
  res
}
#[inline]
pub(super) fn with_clean_isolated_block<C, T>(
  ctx: &mut C, val: fn(&mut C) -> &mut CleanHtmlValidator, track_html: bool, f: impl FnOnce(&mut C) -> Result<T, TemplateError>,
) -> Result<T, TemplateError> {
  val(ctx).restore(CleanHtmlScanState::default());
  let res = f(ctx)?;
  let v = val(ctx);
  if track_html && !v.is_root_data() {
    v.mark_dirty();
  }
  Ok(res)
}
#[inline]
fn check_pool_span(pool: &str, (off, len): StrSpan) -> Result<(), TemplateError> {
  let start = off as usize;
  let end = start.checked_add(len as usize).ok_or_else(|| TemplateError::Codec("string pool span overflow".into()))?;
  check_max(end <= pool.len() && pool.is_char_boundary(start) && pool.is_char_boundary(end), || format!("string pool span ({off}, {len}) out of bounds (len {})", pool.len()))
}
#[inline]
fn check_table_idx(idx: u32, len: usize, label: &'static str) -> Result<usize, TemplateError> {
  let i = idx as usize;
  check_max(i < len, || format!("{label} index {idx} out of bounds (len {len})"))?;
  Ok(i)
}

impl ExecProgram {
  fn check_str_span(&self, span: StrSpan) -> Result<(), TemplateError> {
    check_pool_span(&self.pool, span)
  }
  fn check_op_range(table_len: usize, (start, end): OpRange, label: &'static str) -> Result<std::ops::Range<usize>, TemplateError> {
    let (s, e) = (start as usize, end as usize);
    check_max(s <= e && e <= table_len, || format!("{label} range ({start}, {end}) out of bounds (len {table_len})"))?;
    Ok(s..e)
  }
  fn verify_batch(&self, range: OpRange, batch: BlockBatch) -> Result<(), TemplateError> {
    if !batch.straight_line {
      return Ok(());
    }
    let r = Self::check_op_range(self.ops.len(), range, "op")?;
    let mut expected = BlockBatch { straight_line: true, ..Default::default() };
    for op in &self.ops[r] {
      let Some((f, b, d)) = self.straight_line_op_cost(op) else {
        return Err(TemplateError::Codec("non-straight-line op inside straight-line batch".into()));
      };
      expected.add(f, b, d);
    }
    check_max(batch.static_fuel >= expected.static_fuel && batch.static_bytes >= expected.static_bytes && batch.max_depth >= expected.max_depth, || {
      "straight-line batch metadata under-reported".into()
    })
  }
  fn check_span(&self, idx: u32) -> Result<(), TemplateError> {
    check_max((idx as usize) <= self.spans.len(), || format!("span index {idx} out of bounds (len {})", self.spans.len()))
  }
  fn check_prop(&self, pid: u32) -> Result<(), TemplateError> {
    check_table_idx(pid, self.prop_names.len(), "prop").map(|_| ())
  }
  fn check_expr(&self, idx: u32) -> Result<(), TemplateError> {
    check_table_idx(idx, self.expr_progs.len(), "expr_prog").map(|_| ())
  }
  fn check_expr_budget(&self, idx: u32, max_fuel: u32, max_depth: u16) -> Result<(), TemplateError> {
    self.check_expr(idx)?;
    let ep = self.expr_progs[idx as usize];
    check_max(ep.static_fuel <= max_fuel && ep.max_depth <= max_depth, || format!("expr_prog {idx} budget ({}, {}) exceeds precharge ({max_fuel}, {max_depth})", ep.static_fuel, ep.max_depth))
  }
  fn check_slot(&self, slot: u32) -> Result<(), TemplateError> {
    check_max(slot < self.max_slots, || format!("local slot {slot} out of bounds ({})", self.max_slots))
  }
  fn check_sref(&self, r: SimpleRef) -> Result<(), TemplateError> {
    match r {
      SimpleRef::Local(slot) => self.check_slot(slot),
      SimpleRef::LocalField(slot, f) => {
        self.check_slot(slot)?;
        self.check_str_span(f)
      }
      SimpleRef::PropField(pid, _) => self.check_prop(pid),
    }
  }
  pub(super) fn validate_decoded(&mut self, fm_slots: u32, depth_limit: usize) -> Result<(InlineSummary, usize, TemplateChunkFlags), TemplateError> {
    check_max(self.expr_instrs.len() <= MAX_EXPR_INSTRS, || format!("compiled expression bytecode length {} exceeds maximum of {MAX_EXPR_INSTRS}", self.expr_instrs.len()))?;
    check_max(self.expr_progs.len() <= MAX_EXPR_NODES, || format!("expression program count {} exceeds maximum of {MAX_EXPR_NODES}", self.expr_progs.len()))?;
    check_max(fm_slots as usize <= self.fm_bindings.len(), || format!("frontmatter slot count {fm_slots} exceeds binding count {}", self.fm_bindings.len()))?;
    check_max(fm_slots <= self.max_slots, || format!("frontmatter slot count {fm_slots} exceeds max_slots {}", self.max_slots))?;
    let max_allowed_slots = (fm_slots as u64).saturating_add((depth_limit as u64).saturating_add(1).saturating_mul(2)).min(u32::MAX as u64) as u32;
    check_max(self.max_slots <= max_allowed_slots, || format!("max_slots {} exceeds maximum {max_allowed_slots}", self.max_slots))?;
    for &sp in &self.prop_names {
      check_pool_span(&self.pool, sp)?;
    }
    for comp in &mut self.components {
      check_pool_span(&self.pool, comp.name)?;
      for &(k, _) in &comp.props {
        check_pool_span(&self.pool, k)?;
      }
      (comp.has_dup_props, comp.has_props_key, comp.prop_order) = compute_component_prop_meta(&self.pool, &comp.props);
    }
    let (mut has_host_call, mut expr_lit_bytes, mut min_credit) = (false, 0usize, Vec::<u64>::new());
    for &ep in &self.expr_progs {
      let r = Self::check_op_range(self.expr_instrs.len(), ep.range, "expr_instrs")?;
      if !r.is_empty() && depth_limit == 0 {
        return Err(depth_err(0));
      }
      if usize::from(ep.max_depth) > depth_limit {
        return Err(depth_err(depth_limit));
      }
      check_max(usize::from(ep.max_stack) <= MAX_EXPR_STACK, || format!("expression stack depth {} exceeds maximum of {MAX_EXPR_STACK}", ep.max_stack))?;
      let slice = &self.expr_instrs[r];
      if !slice.is_empty() {
        min_credit.clear();
        min_credit.resize(slice.len(), u64::MAX);
        min_credit[0] = u64::from(ep.static_fuel).saturating_mul(3).min(u64::MAX - 1);
      }
      for (pc, &instr) in slice.iter().enumerate() {
        match instr {
          ExprInstr::PushStr(sp) => {
            self.check_str_span(sp)?;
            expr_lit_bytes = expr_lit_bytes.saturating_add(sp.1 as usize);
          }
          ExprInstr::PushConst(idx) => check_max((idx as usize) < self.consts.len(), || format!("const index {idx} out of bounds (len {})", self.consts.len()))?,
          ExprInstr::LoadLocal(slot) => self.check_slot(slot)?,
          ExprInstr::LoadLocalField(slot, f) => {
            self.check_slot(slot)?;
            self.check_str_span(f)?;
          }
          ExprInstr::LoadPropField(pid, _) => self.check_prop(pid)?,
          ExprInstr::Field(f) => self.check_str_span(f)?,
          ExprInstr::CheckHost(n) => {
            self.check_str_span(n)?;
            has_host_call = true;
          }
          ExprInstr::Call(n, argc) => {
            self.check_str_span(n)?;
            check_max((argc as usize) <= MAX_EXPR_ARITY, || format!("expression arity {argc} exceeds maximum of {MAX_EXPR_ARITY}"))?;
            has_host_call = true;
          }
          ExprInstr::MakeList(count) => check_max((count as usize) <= MAX_EXPR_ARITY, || format!("expression arity {count} exceeds maximum of {MAX_EXPR_ARITY}"))?,
          ExprInstr::JumpIfFalse(target) | ExprInstr::ShortCircuit(_, target) | ExprInstr::Jump(target) => {
            let t = target as usize;
            check_max(t > pc && t <= slice.len(), || format!("expression jump target {target} out of bounds for pc {pc} (len {})", slice.len()))?;
          }
          ExprInstr::BranchGuard(_, bd) => {
            if usize::from(bd) > depth_limit {
              return Err(depth_err(depth_limit));
            }
          }
          ExprInstr::OobErr(id) => return Err(TemplateError::Codec(format!("expression index {id} out of bounds"))),
          ExprInstr::StackOverflowErr => return Err(TemplateError::Codec(format!("expression stack depth exceeds maximum of {MAX_EXPR_STACK}"))),
          _ => {}
        }
        let cur = min_credit[pc];
        if cur != u64::MAX {
          let cost = match instr {
            ExprInstr::CheckHost(_) | ExprInstr::Call(_, _) | ExprInstr::JumpIfFalse(_) | ExprInstr::Jump(_) | ExprInstr::ShortCircuit(_, _) | ExprInstr::BranchGuard(_, _) => 1u64,
            _ => 3u64,
          };
          let mut rem = cur.checked_sub(cost).ok_or_else(|| TemplateError::Codec(format!("expression fuel underflow at pc {pc}")))?;
          if let ExprInstr::BranchGuard(bf, _) = instr {
            rem = rem.saturating_add(u64::from(bf).saturating_mul(3)).min(u64::MAX - 1);
          }
          match instr {
            ExprInstr::Jump(target) => {
              let t = target as usize;
              if t < slice.len() {
                min_credit[t] = min_credit[t].min(rem);
              }
            }
            ExprInstr::JumpIfFalse(target) | ExprInstr::ShortCircuit(_, target) => {
              let t = target as usize;
              if t < slice.len() {
                min_credit[t] = min_credit[t].min(rem);
              }
              if pc + 1 < slice.len() {
                min_credit[pc + 1] = min_credit[pc + 1].min(rem);
              }
            }
            _ => {
              if pc + 1 < slice.len() {
                min_credit[pc + 1] = min_credit[pc + 1].min(rem);
              }
            }
          }
        }
      }
    }
    for &(slot, prog_idx, sp_idx) in &self.fm_bindings {
      check_max(slot < fm_slots, || format!("frontmatter slot {slot} out of bounds ({fm_slots})"))?;
      self.check_expr(prog_idx)?;
      self.check_span(sp_idx)?;
    }
    struct WalkState<'a> {
      prog: &'a ExecProgram,
      fm_slots: u32,
      max_depth: usize,
      visited_ops: usize,
      summary: InlineSummary,
      est: usize,
      validator: CleanHtmlValidator,
      seen_slot_outlets: Vec<bool>,
    }
    impl WalkState<'_> {
      #[inline]
      fn check_write_clean(&mut self, track_html: bool, is_raw: bool) {
        self.est = self.est.saturating_add(32);
        if track_html && (is_raw || self.validator.in_unquoted_tag()) {
          self.validator.mark_dirty();
        }
      }
      fn walk_range(&mut self, range: OpRange, depth: usize, in_batch: bool, track_html: bool) -> Result<(), TemplateError> {
        if depth > self.max_depth {
          return Err(depth_err(self.max_depth));
        }
        let r = ExecProgram::check_op_range(self.prog.ops.len(), range, "op")?;
        self.visited_ops = self.visited_ops.saturating_add(r.len());
        check_max(self.visited_ops <= self.prog.ops.len(), || format!("op graph visits {} ops exceeding table length {}", self.visited_ops, self.prog.ops.len()))?;
        for &op in &self.prog.ops[r] {
          if !matches!(op, ExecOp::BatchRun(_)) {
            self.summary.op_count = self.summary.op_count.saturating_add(1);
          }
          match op {
            ExecOp::StaticHtml(sp) => {
              self.prog.check_str_span(sp)?;
              self.est = self.est.saturating_add(sp.1 as usize);
              if track_html {
                self.validator.feed_chunk(self.prog.pool_str(sp));
              }
            }
            ExecOp::CspNonceAttr | ExecOp::CspNonceAttrIfMissing => self.est = self.est.saturating_add(40),
            ExecOp::CspNonceMark(_) => {}
            ExecOp::WriteLocalField { slot, field, ctx, span } => {
              self.prog.check_slot(slot)?;
              self.prog.check_str_span(field)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::WriteRef { target, ctx, span } => {
              self.prog.check_sref(target)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::WriteLocalAddInt { slot, fallback_prog, ctx, span, .. } => {
              self.prog.check_slot(slot)?;
              self.prog.check_expr_budget(fallback_prog, 3, 2)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::WriteLocalFieldTernary(idx) => {
              let t = self.prog.ternaries[check_table_idx(idx, self.prog.ternaries.len(), "ternary")?];
              self.prog.check_slot(t.slot)?;
              self.prog.check_str_span(t.field)?;
              self.prog.check_expr_budget(t.then_prog, 1, 2)?;
              self.prog.check_expr_budget(t.else_prog, 1, 2)?;
              self.prog.check_str_span(t.then_str)?;
              self.prog.check_str_span(t.else_str)?;
              self.prog.check_span(t.span)?;
              self.check_write_clean(track_html, t.ctx.is_none());
              if t.has_pre && track_html {
                check_ternary_pre_clean(&mut self.validator, self.prog.pool_str(t.then_str), self.prog.pool_str(t.else_str));
              }
            }
            ExecOp::WriteExpr { prog_idx, ctx, span } => {
              self.prog.check_expr(prog_idx)?;
              self.prog.check_span(span)?;
              self.check_write_clean(track_html, ctx.is_none());
            }
            ExecOp::BatchRun(idx) => {
              check_max(!in_batch, || "nested BatchRun op is not allowed".into())?;
              let (br, batch) = self.prog.batches[check_table_idx(idx, self.prog.batches.len(), "batch")?];
              check_max(batch.straight_line, || "BatchRun must be marked straight-line".into())?;
              self.walk_range(br, depth, true, track_html)?;
              self.prog.verify_batch(br, batch)?;
            }
            ExecOp::Cond(idx) => {
              let (branches, else_range, default_span) = &self.prog.conds[check_table_idx(idx, self.prog.conds.len(), "cond")?];
              self.prog.check_span(*default_span)?;
              with_clean_branch_scope(
                self,
                |ws| &mut ws.validator,
                |ws, saved| {
                  for &(cprog, sp, brange) in branches {
                    ws.prog.check_expr(cprog)?;
                    ws.prog.check_span(sp)?;
                    with_clean_branch(ws, |w| &mut w.validator, saved, track_html, |w| w.walk_range(brange, depth + 1, false, track_html))?;
                  }
                  with_clean_branch(ws, |w| &mut w.validator, saved, track_html, |w| w.walk_range(*else_range, depth + 1, false, track_html))
                },
              )?;
            }
            ExecOp::Loop(idx) => {
              self.summary.has_loop = true;
              let lp = self.prog.loops[check_table_idx(idx, self.prog.loops.len(), "loop")?];
              self.prog.check_expr(lp.iterable_prog)?;
              self.prog.check_span(lp.span)?;
              let max_slot = (self.fm_slots as u64).saturating_add((depth as u64 + 1) * 2).min(u32::MAX as u64 - 1) as u32;
              check_max(lp.item_slot < max_slot && lp.item_slot < self.prog.max_slots, || format!("loop item_slot {} out of bounds (max {max_slot})", lp.item_slot))?;
              if let Some(is) = lp.index_slot {
                check_max(is < max_slot && is < self.prog.max_slots, || format!("loop index_slot {is} out of bounds (max {max_slot})"))?;
              }
              with_clean_branch_scope(
                self,
                |ws| &mut ws.validator,
                |ws, saved| {
                  with_clean_branch(ws, |w| &mut w.validator, saved, track_html, |w| w.walk_range(lp.body, depth + 1, false, track_html))?;
                  ws.prog.verify_batch(lp.body, lp.batch)?;
                  with_clean_branch(ws, |w| &mut w.validator, saved, track_html, |w| w.walk_range(lp.else_range, depth + 1, false, track_html))
                },
              )?;
            }
            ExecOp::SanitizedAttr(idx) => {
              let (_, parts, span) = self.prog.sanitized[check_table_idx(idx, self.prog.sanitized.len(), "sanitized")?];
              self.prog.check_span(span)?;
              self.est = self.est.saturating_add(32);
              if track_html && self.validator.in_unquoted_tag() {
                self.validator.mark_dirty();
              }
              self.walk_range(parts, depth + 1, false, false)?;
            }
            ExecOp::GuardedAttr(idx) => {
              let GuardedExec { prefix_quote: pq, quote, target, span } = self.prog.guarded[check_table_idx(idx, self.prog.guarded.len(), "guarded")?];
              check_max(matches!(quote, '"' | '\''), || format!("guarded attr quote {quote:?} must be '\"' or '\\''"))?;
              self.prog.check_str_span(pq)?;
              let pq_str = self.prog.pool_str(pq);
              check_max(pq_str.ends_with(quote), || "guarded attr prefix must end with matching quote".into())?;
              self.prog.check_span(span)?;
              self.est = self.est.saturating_add((pq.1 as usize).saturating_add(1));
              if track_html {
                check_guarded_attr_clean(&mut self.validator, pq_str, quote);
              }
              match target {
                GuardedTarget::Ref(r) => self.prog.check_sref(r)?,
                GuardedTarget::Parts(parts) => self.walk_range(parts, depth + 1, false, false)?,
              }
            }
            ExecOp::SlotOutlet(idx) => {
              let slot_idx = check_table_idx(idx, self.prog.slots.len(), "slot")?;
              if self.prog.single_use_slots {
                check_max(!self.seen_slot_outlets[slot_idx], || format!("single_use_slots cannot be true with duplicate SlotOutlet({idx})"))?;
              }
              self.seen_slot_outlets[slot_idx] = true;
              let (name, fallback) = self.prog.slots[slot_idx];
              if let Some(n) = name {
                self.prog.check_str_span(n)?;
              }
              with_clean_root_scope(
                self,
                |ws| &mut ws.validator,
                track_html,
                |ws| with_clean_isolated_block(ws, |w| &mut w.validator, track_html, |w| w.walk_range(fallback, depth + 1, false, track_html)),
              )?;
            }
            ExecOp::ComponentCall(idx) => {
              self.summary.has_comp = true;
              let comp = &self.prog.components[check_table_idx(idx, self.prog.components.len(), "component")?];
              self.summary.op_count = self.summary.op_count.saturating_add(comp.props.len());
              for (_, arg) in &comp.props {
                match arg {
                  FastPropArg::Static(TemplateValue::String(st)) => self.est = self.est.saturating_add(st.len()),
                  FastPropArg::Static(_) => {}
                  FastPropArg::Ref { target, span } => {
                    self.prog.check_sref(*target)?;
                    self.prog.check_span(*span)?;
                  }
                  FastPropArg::Expr { prog_idx, span } => {
                    self.prog.check_expr(*prog_idx)?;
                    self.prog.check_span(*span)?;
                  }
                }
              }
              with_clean_root_scope(
                self,
                |ws| &mut ws.validator,
                track_html,
                |ws| {
                  for &(sname, srange, sbatch) in &comp.slots {
                    ws.prog.check_str_span(sname)?;
                    with_clean_isolated_block(ws, |w| &mut w.validator, track_html, |w| w.walk_range(srange, depth + 1, false, track_html))?;
                    ws.prog.verify_batch(srange, sbatch)?;
                  }
                  Ok(())
                },
              )?;
            }
          }
        }
        Ok(())
      }
    }
    let mut ws = WalkState {
      prog: self,
      fm_slots,
      max_depth: depth_limit,
      visited_ops: 0,
      summary: InlineSummary { has_host: has_host_call, has_loop: false, has_comp: false, op_count: self.fm_bindings.len().saturating_add(self.expr_progs.len()) },
      est: expr_lit_bytes,
      validator: CleanHtmlValidator::default(),
      seen_slot_outlets: vec![false; self.slots.len()],
    };
    ws.walk_range(self.root_range, 0, false, true)?;
    self.verify_batch(self.root_range, self.root_batch)?;
    if self.single_use_slots {
      check_max(self.loops.is_empty(), || "single_use_slots cannot be true when loops are present".into())?;
      if self.slots.len() > 1 {
        let mut seen = HashSet::with_capacity(self.slots.len());
        for s in &self.slots {
          if let Some(n) = s.0 {
            self.check_str_span(n)?;
          }
          check_max(seen.insert(s.0.map_or(DEFAULT_SLOT, |n| self.pool_str(n))), || "single_use_slots cannot be true with duplicate slot names".into())?;
        }
      }
    }
    let chunk_flags = ws.validator.finish();
    Ok((ws.summary, ws.est.max(64), chunk_flags))
  }
}
